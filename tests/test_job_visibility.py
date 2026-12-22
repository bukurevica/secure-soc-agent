"""Owner isolation through the real protected pipeline and temporary SQLite stores."""

import io
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch
from uuid import uuid4

from src import investigation_repository as history, job_repository as jobs
from src import investigation_worker as worker
from src.api import create_app
from src.deployment import provision_storage
from src.job_api_schemas import JobResult
from tests.fixtures.analyst_api import AnalystFixture, HISTORY, JOBS, METRICS, headers
from tests.fixtures.investigation_jobs import investigation_snapshot, scripted_model
from tests.test_api_auth import synthetic, verifier


class VisibilityTests(AnalystFixture):
    def complete(self, key="test", user=1):
        job = self.post(key, user=user).json()
        with jobs.worker_claim() as claim:
            self.assertEqual(claim.job_id, job["job_id"])
            claim.complete(investigation_snapshot({"investigation_id": claim.investigation_id}))
            return claim.investigation_id

    def assert_hidden(self, route, target, user):
        actual = self.get(route+"/"+target, user)
        missing = self.get(route+"/"+str(uuid4()), user)
        self.assertEqual((actual.status_code, missing.status_code), (404, 404))
        self.assertEqual(actual.content, missing.content)
        self.assertEqual({k: v for k, v in actual.headers.items() if k != "x-request-id"},
                         {k: v for k, v in missing.headers.items() if k != "x-request-id"})
        self.assertNotIn(target, actual.text)
        self.assertNotIn("location", actual.headers)

    def test_two_analysts_real_worker_and_rotation(self):
        from src import investigation_agent as agent

        subprocess.run([sys.executable, "-B", "-m", "src.build_database"],
                       check=True, capture_output=True, timeout=15)
        # A standalone CLI snapshot and a completed unassigned historical job.
        cli, old, old_job = (str(uuid4()) for _ in range(3))
        for key in (cli, old):
            history.save_investigation(investigation_snapshot({"investigation_id": key}))
        stamp = "2026-01-01T00:00:00.000000+00:00"
        self.sql("""INSERT INTO investigation_jobs
            (job_id, investigation_id, status, created_at, updated_at, started_at,
             completed_at, attempt_count, duration_ms)
            VALUES (?,?,'completed',?,?,?,?,1,0)""", (old_job, old, stamp, stamp, stamp, stamp))

        a, b = self.post(), self.post(user=3, text="PRIVATE-second")
        self.assertEqual((a.status_code, b.status_code), (202, 202))
        self.assertNotEqual(a.json()["job_id"], b.json()["job_id"])
        self.assertEqual(self.post(user=2).json(), a.json())
        self.assertEqual(len(self.rows()), 3)
        for user, own, other in ((1, a, b), (3, b, a)):
            self.assertEqual(self.get(JOBS, user).json()["jobs"], [own.json()])
            self.assert_hidden(JOBS, other.json()["job_id"], user)
            self.assert_hidden(JOBS, old_job, user)
        self.assertEqual(self.get(JOBS, 4).json()["total"], 0)
        self.assertEqual(self.post(user=4).status_code, 403)
        self.assertNotIn(b.json()["job_id"], str([e for e in self.events(self.security)
                         if e["event_type"] == "api_access_denied"]))

        def calls(*numbers):
            return [dict(name="get_security_event", id=f"read-{n}",
                         args={"event_id": f"EVT-{n:06d}"}) for n in numbers]

        models = [scripted_model(calls(1), verdict="CLOSE_AS_BENIGN"),
                  scripted_model(calls(2, 3), verdict="ESCALATE_TO_TIER_2")]
        with patch.object(agent, "create_local_model", side_effect=models), \
                patch.object(agent, "perf_counter", side_effect=[0, 0.125, 0, 0.375]):
            self.assertTrue(worker.run_once())
            self.assertTrue(worker.run_once())
            self.assertFalse(worker.run_once())
        _, first, second = self.rows()
        for user, own, foreign, expected, duration, count in (
            (1, first, second, "CLOSE_AS_BENIGN", 125, 1),
            (3, second, first, "ESCALATE_TO_TIER_2", 375, 2),
        ):
            self.assertEqual(own["submitted_by"], self.ids[user])
            self.assertEqual(own["status"], "completed")
            self.assertIsNone(own["owner"])
            summary = self.get(JOBS+"/"+own["job_id"], user).json()
            self.assertNotIn("investigation_id", summary)
            self.assertNotIn("submitted_by", summary)
            page = self.get(HISTORY, user).json()
            self.assertEqual(page["total"], 1)
            self.assertEqual(page["investigations"][0]["investigation_id"], own["investigation_id"])
            detail = self.get(HISTORY+"/"+own["investigation_id"], user).json()
            self.assertEqual(detail["verdict"], expected)
            self.assertEqual(len(detail["timeline"]), count)
            self.assertEqual(len(detail["tools"]), count)
            metrics = self.get(METRICS, user).json()
            self.assertEqual(metrics["total_investigations"], 1)
            self.assertEqual(metrics["verdict_distribution"][expected], 1)
            self.assertEqual(metrics["average_duration_ms"], duration)
            self.assertEqual(metrics["total_evidence_events"], count)
            self.assertEqual(metrics["total_tool_calls"], count)
            for invisible in (foreign["investigation_id"], old, cli):
                self.assert_hidden(HISTORY, invisible, user)

        for route in (HISTORY, METRICS, HISTORY+"/"+first["investigation_id"]):
            self.assertEqual(self.get(route, 4).status_code, 403)
        self.entries[0]["credentials"][0]["enabled"] = False
        self.save_registry()
        self.restart()
        self.assertEqual(self.get(HISTORY).status_code, 401)
        self.assertEqual(self.get(HISTORY, 2).json()["total"], 1)
        self.assertEqual(self.post(user=2).json()["job_id"], first["job_id"])
        self.assertEqual(self.get(JOBS, 2).json()["jobs"][0]["status"], "completed")
        self.assertEqual(self.get(METRICS, 5).json()["total_investigations"], 0)
        self.assertEqual(self.sql("PRAGMA integrity_check"), [{"integrity_check": "ok"}])
        operational = self.events(self.operational)
        self.assertEqual(sum(e["event_type"] == "job_submitted" for e in operational), 2)
        self.assertEqual(sum(e["event_type"] == "job_completed" for e in operational), 2)
        security = self.events(self.security)
        self.assertEqual({e["action"] for e in security if e["event_type"] == "api_read"},
                         {"list", "status", "history", "metrics"})
        for event in security:
            if event["outcome"] == "denied":
                self.assertFalse({"job_id", "investigation_id"}.intersection(event))
            if event["event_type"] == "investigation_result_access":
                self.assertIn((event["principal_id"], event["investigation_id"]),
                              [(r["submitted_by"], r["investigation_id"]) for r in (first, second)])
        logs = self.security.read_text()+self.operational.read_text()
        for sentinel in ("PRIVATE", "same-key", synthetic(1), verifier(2)["sha256"], "EVT-000001",
                         "VERDICT:", first["key_hash"], second["fingerprint"]):
            self.assertNotIn(sentinel, logs)

    def test_job_pages_pending_and_terminal_states(self):
        stamp = "2026-01-01T00:00:00.000000+00:00"
        with patch.object(jobs, "_now", return_value=stamp):
            self.complete()
            first = self.post("failed").json()["job_id"]
            with jobs.worker_claim() as claim:
                claim.fail("MODEL_TIMEOUT")
            self.post("cancelled")
            jobs.cancel_job(self.rows()[-1]["job_id"])
            running = self.post("running").json()["job_id"]
            with jobs.worker_claim() as claim:
                jobs.request_cancellation(running)
                self.post("queued")
                self.post("other", user=3)
                before = self.rows()
                all_jobs = self.get(JOBS).json()
                self.assertEqual(all_jobs["total"], 5)
                self.assertEqual([j["status"] for j in all_jobs["jobs"]],
                                 ["queued", "running", "cancelled", "failed", "completed"])
                for job in all_jobs["jobs"]:
                    page = self.get(JOBS+"?status="+job["status"]).json()
                    self.assertEqual(page["total"], 1)
                    self.assertEqual(page["jobs"], [job])
                    self.assertEqual(self.get(JOBS+"/"+job["job_id"]).json(), job)
                self.assertEqual(self.get(JOBS+"/"+first).json()["error_code"], "model_timeout")
                self.assertEqual(self.get(JOBS+"/"+running).json()["cancel_requested_at"], stamp)
                page = self.get(JOBS+"?limit=2&offset=1").json()
                self.assertEqual(page["jobs"], all_jobs["jobs"][1:3])
                self.assertTrue(page["has_more"])
                self.assertEqual(self.get(JOBS+"?offset=10000").json()["count"], 0)
                self.assertEqual(self.rows(), before)
                claim.fail("MODEL_TIMEOUT")

    def test_history_ties_pagination_and_unfinished_snapshot(self):
        self.complete("a")
        self.complete("b", 3)
        self.complete("c")
        self.post("unfinished")
        orphan = self.rows()[-1]["investigation_id"]
        history.save_investigation(investigation_snapshot({"investigation_id": orphan}))
        self.sql("UPDATE investigations SET timestamp=?", ("2026-01-01T00:00:00+00:00",))
        self.assert_hidden(HISTORY, orphan, 1)
        for index, iid in enumerate(sorted(r["investigation_id"] for r in self.rows()[0:3:2])):
            page = self.get(HISTORY+f"?limit=1&offset={index}").json()
            self.assertEqual((page["total"], page["count"], page["has_more"]), (2, 1, index == 0))
            self.assertEqual(page["investigations"][0]["investigation_id"], iid)
        self.assertEqual(self.get(HISTORY+"?offset=10000").json()["count"], 0)
        self.assertEqual(self.get(METRICS).json()["total_investigations"], 2)

    def test_corrupt_or_missing_snapshot_fails_only_affected_owner(self):
        iid = self.complete()
        other = self.complete(user=3)
        for update in ("UPDATE investigations SET timestamp='PRIVATE'",
                       "UPDATE investigations SET timeline_json='PRIVATE'",
                       "UPDATE investigations SET event_count=3",
                       "UPDATE investigations SET report='PRIVATE'",
                       "DELETE FROM investigations"):
            with self.subTest(update=update):
                # Restore the original valid values to isolate each corruption.
                self.sql("""UPDATE investigations SET timestamp=?, timeline_json='[]',
                            event_count=0, report='VERDICT: CLOSE_AS_BENIGN' WHERE investigation_id=?""",
                         ("2026-01-01T00:00:00+00:00", iid))
                self.sql(update+" WHERE investigation_id=?", (iid,))
                for route in (HISTORY, HISTORY+"/"+iid, METRICS):
                    response = self.get(route)
                    self.assertEqual(response.status_code, 503)
                    self.assertNotIn("PRIVATE", response.text)
                self.assert_hidden(HISTORY, iid, 3)
                for route in (HISTORY, HISTORY+"/"+other, METRICS):
                    self.assertEqual(self.get(route, 3).status_code, 200)

    def test_validation_permissions_and_missing_identity(self):
        for route in (JOBS, HISTORY, METRICS, JOBS+"/"+str(uuid4()), HISTORY+"/"+str(uuid4())):
            self.assertEqual(self.client.get(route).status_code, 401)
            self.assertEqual(self.get(route+"?principal_id=other").status_code, 422)
            self.assertEqual(self.client.request("GET", route, content=b"x", headers=headers(1)).status_code, 422)
        for route in (JOBS+"/bad", HISTORY+"/bad", HISTORY+"?status=queued", HISTORY+"?limit=1&limit=2",
                      HISTORY+"?offset=10001", METRICS+"?limit=1"):
            self.assertEqual(self.get(route).status_code, 422)
        self.assertEqual(self.get(HISTORY+"/bad", 4).status_code, 403)
        for principal in (None, "", "not-a-principal"):
            with self.assertRaises(ValueError):
                jobs.list_owned_jobs(principal)
            with self.assertRaises(ValueError):
                history.owned_investigation_statistics(principal, project=JobResult.from_snapshot)

    def test_all_reads_share_one_allowance_and_disclosure_gate(self):
        iid = self.complete()
        routes = (JOBS, JOBS+"/"+self.rows()[0]["job_id"], HISTORY, HISTORY+"/"+iid, METRICS)
        with patch.object(self.app.state.security_audit, "record", side_effect=OSError("PRIVATE")), \
                redirect_stderr(io.StringIO()):
            for route in routes:
                self.assertEqual(self.get(route).status_code, 503)
        for _ in range(115):
            self.app.state.attempts.charge(self.app.state.credentials[0].principal, "list")
        for route in routes:
            self.assertEqual(self.get(route, 2).status_code, 429)
        self.assertEqual(self.get(HISTORY, 3).status_code, 200)

    def test_worker_commit_during_read_uses_one_snapshot(self):
        self.sql("PRAGMA journal_mode=WAL")
        connect = sqlite3.connect
        for i, route in enumerate((JOBS+"?status=completed", HISTORY, METRICS)):
            self.post(str(i))
            entered, resume = Event(), Event()

            def trace(statement):
                if "FROM investigation_jobs" in statement and "submitted_by" in statement:
                    entered.set()
                    resume.wait(timeout=10)

            def traced(path, *args, **kwargs):
                db = connect(path, *args, **kwargs)
                if "mode=ro" in str(path):
                    db.set_trace_callback(trace)
                return db

            with jobs.worker_claim() as claim, patch.object(sqlite3, "connect", traced), \
                    ThreadPoolExecutor(1) as pool:
                future = pool.submit(self.get, route)
                try:
                    self.assertTrue(entered.wait(timeout=10))
                    claim.complete(investigation_snapshot({"investigation_id": claim.investigation_id}))
                finally:
                    resume.set()
                key = "total_investigations" if route == METRICS else "total"
                self.assertEqual(future.result(timeout=10).json()[key], i)
            self.assertEqual(self.get(route).json()[key], i+1)

    def test_routes_are_isolated_and_import_has_no_side_effects(self):
        expected = {("post", JOBS), ("get", JOBS), ("get", JOBS+"/{job_id}"),
                    ("get", HISTORY), ("get", HISTORY+"/{investigation_id}"), ("get", METRICS)}

        def operations(app):
            return {(method, path) for path, methods in app.openapi()["paths"].items() for method in methods}

        health = {("get", "/api/v1/health")}
        self.assertEqual(operations(self.app), expected | health)
        self.assertEqual(operations(create_app()), health)
        with patch.dict(os.environ):
            for key in ("ABI_API_PROFILE", "ABI_STORAGE_ROOT", "ABI_PRINCIPALS_FILE"):
                os.environ.pop(key)
            self.assertEqual(operations(create_app()), health)
            demo = Path(self.enterContext(TemporaryDirectory())).resolve()
            provision_storage("legacy_demo", demo)
            os.environ.update(ABI_API_PROFILE="legacy_demo", ABI_STORAGE_ROOT=str(demo))
            legacy = operations(create_app())
            self.assertEqual(len(legacy), 10)
            self.assertFalse(any(path.startswith(JOBS) for _, path in legacy))
        subprocess.run([sys.executable, "-B", "-c", """
from unittest.mock import patch
import sys
with patch("sqlite3.connect", side_effect=AssertionError):
    from src.api import app
    assert "src.job_api" not in sys.modules
    import src.job_api
    assert list(app.openapi()["paths"]) == ["/api/v1/health"]
    for name in ("src.investigation_agent", "src.investigation_worker", "src.local_model",
                 "langchain", "langgraph", "ollama"):
        assert name not in sys.modules
"""], check=True, timeout=15)
