"""End-to-end HTTP, worker and audit checks without external inference."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch
from uuid import uuid4

from src import agent_tools, investigation_agent as agent, investigation_repository as history
from src import investigation_middleware as middleware, investigation_worker as worker, job_repository as jobs
from src.execution_control import ExecutionControl
from tests.fixtures.analyst_api import AnalystFixture, HISTORY, JOBS, METRICS
from tests.fixtures.investigation_jobs import scripted_model
from tests.test_api_auth import synthetic, verifier


def calls(*numbers):
    return [dict(name="get_security_event", id=f"read-{n}",
                 args={"event_id": f"EVT-{n:06d}"}) for n in numbers]


class LifecycleTests(AnalystFixture):
    # A uses credentials 1 and 2. B uses 3. C has read only. D can read and submit.
    submit_without_results = {5}

    def setUp(self):
        super().setUp()
        constructor = self.enterContext(patch("src.local_model.ChatOllama", side_effect=AssertionError))
        self.addCleanup(constructor.assert_not_called)

    def test_four_analysts_from_submission_to_results(self):
        self.build_events()
        old_job, old, cli = self.seed_unowned_history()
        a, b = self.post(), self.post(user=3, text="PRIVATE-second")
        self.assertEqual((a.status_code, b.status_code), (202, 202))
        a_id, b_id = a.json()["job_id"], b.json()["job_id"]
        self.assertNotEqual(a_id, b_id)
        for operation in (self.cancel, self.result):
            missing = operation(str(uuid4()), 3)
            self.assertEqual(missing.status_code, 404)
            for target in (a_id, old_job, cli):
                reply = operation(target, 3)
                self.assertEqual(reply.status_code, 404)
                self.assertEqual(reply.content, missing.content)

        cancelled = self.cancel(a_id, 2)
        self.assertEqual(cancelled.status_code, 200)
        self.assertEqual(cancelled.json()["status"], "cancelled")
        self.assertEqual(self.cancel(a_id).content, cancelled.content)
        self.assertEqual(self.post(user=2).content, cancelled.content)

        # Hold B inside an actual graph model call until the API commits the marker.
        entered, resume = Event(), Event()
        model = scripted_model(calls(1))
        generate = type(model)._generate

        def paused(*args, **kwargs):
            entered.set()
            if not resume.wait(20):
                raise TimeoutError
            return generate(*args, **kwargs)

        with patch.object(agent, "create_local_model", return_value=model), \
                patch.object(type(model), "_generate", paused), ThreadPoolExecutor(1) as pool:
            future = pool.submit(worker.run_once)
            try:
                self.assertTrue(entered.wait(15))
                running = self.rows()[-1]
                self.assertEqual(running["job_id"], b_id)
                self.assertIsNotNone(running["owner"])
                pending = self.cancel(b_id, 3)
                self.assertEqual(pending.status_code, 202)
                stamp = pending.json()["cancel_requested_at"]
                self.assertIsNotNone(stamp)
                self.assertEqual(self.rows()[-1], dict(running, cancel_requested_at=stamp, updated_at=stamp))
                self.assertFalse(worker.run_once())
                self.assertEqual(self.result(b_id, 3).status_code, 409)
            finally:
                resume.set()
            self.assertTrue(future.result(timeout=15))
        _, first, second = self.rows()
        self.assertEqual([r["status"] for r in (first, second)], ["cancelled"]*2)
        self.assertEqual((first["attempt_count"], second["attempt_count"]), (0, 1))
        self.assertIsNone(second["owner"])
        self.assertEqual(self.sql("SELECT COUNT(*) AS n FROM investigations"), [{"n": 2}])
        self.assertEqual(self.get(METRICS, 3).json()["total_investigations"], 0)

        fresh_a = self.post("fresh", user=2).json()["job_id"]
        fresh_b = self.post("fresh", user=3).json()["job_id"]
        models = [scripted_model(calls(1)), scripted_model(calls(2, 3), verdict="ESCALATE_TO_TIER_2")]
        with patch.object(agent, "create_local_model", side_effect=models), \
                patch.object(agent, "perf_counter", side_effect=[0, 0.125, 0, 0.375]):
            self.assertTrue(worker.run_once())
            self.assertTrue(worker.run_once())
            self.assertFalse(worker.run_once())
        for user, job_id, foreign, verdict, count, duration in (
            (1, fresh_a, fresh_b, "CLOSE_AS_BENIGN", 1, 125),
            (3, fresh_b, fresh_a, "ESCALATE_TO_TIER_2", 2, 375),
        ):
            reply = self.result(job_id, user)
            self.assertEqual(reply.status_code, 200)
            result = reply.json()
            self.assertEqual(reply.content, self.get(HISTORY+"/"+result["investigation_id"], user).content)
            self.assertEqual((result["verdict"], result["duration_ms"]), (verdict, duration))
            self.assertEqual((len(result["timeline"]), len(result["tools"])), (count, count))
            self.assertEqual(self.result(foreign, user).status_code, 404)
            self.assertEqual(self.cancel(foreign, user).status_code, 404)
            for invisible in (old, cli):
                self.assertEqual(self.get(HISTORY+"/"+invisible, user).status_code, 404)
            metrics = self.get(METRICS, user).json()
            self.assertEqual(metrics["total_investigations"], 1)
            self.assertEqual(metrics["verdict_distribution"][verdict], 1)
            self.assertEqual(metrics["total_evidence_events"], count)
            self.assertEqual(metrics["total_tool_calls"], count)
            self.assertEqual(metrics["average_duration_ms"], duration)
        self.assertEqual(self.result(fresh_a, 4).status_code, 403)
        self.assertEqual(self.cancel(fresh_a, 4).status_code, 403)
        d = self.post("restricted", user=5)
        self.assertEqual(d.status_code, 202)
        d_id = d.json()["job_id"]
        self.assertEqual(self.cancel(d_id, 5).status_code, 403)
        with patch.object(agent, "create_local_model", return_value=scripted_model()):
            self.assertTrue(worker.run_once())
        self.assertEqual(self.get(JOBS+"/"+d_id, 5).json()["status"], "completed")
        self.assertEqual(self.result(d_id, 5).status_code, 403)
        self.assertEqual(self.get(HISTORY+"/"+self.rows()[-1]["investigation_id"], 5).status_code, 403)

        expected = self.result(fresh_a)
        self.entries[0]["credentials"][0]["enabled"] = False
        self.save_registry()
        self.restart()
        self.assertEqual(self.result(fresh_a).status_code, 401)
        self.assertEqual(self.cancel(a_id).status_code, 401)
        self.assertEqual(self.result(fresh_a, 2).content, expected.content)
        self.assertEqual(self.cancel(a_id, 2).content, cancelled.content)
        self.assertEqual(self.post("fresh", user=2).json()["job_id"], fresh_a)
        self.assertEqual(self.sql("PRAGMA integrity_check"), [{"integrity_check": "ok"}])
        self.assertEqual(self.sql("PRAGMA foreign_key_check"), [])

        operational = self.events(self.operational)
        for name, count in (("job_submitted", 5), ("job_cancelled", 2),
                            ("job_cancellation_requested", 1), ("job_completed", 3),
                            ("job_failed", 0), ("investigation_cancelled", 1)):
            self.assertEqual(sum(e["event_type"] == name for e in operational), count)
        self.assertFalse(any(e["event_type"].startswith("tool_") and
                             e["investigation_id"] == second["investigation_id"] for e in operational))
        security = self.events(self.security)
        owned = {row["job_id"]: row["submitted_by"] for row in self.rows()}
        for event in security:
            if event["outcome"] == "denied":
                self.assertFalse({"job_id", "investigation_id"}.intersection(event))
            if "job_id" in event:
                self.assertEqual(event["principal_id"], owned[event["job_id"]])
        self.assertEqual([e["reason"] for e in security if e["event_type"] == "job_cancel_resolved"],
                         ["immediate", "repeated", "pending", "repeated"])
        logs = self.security.read_text()+self.operational.read_text()
        for value in ("PRIVATE", "same-key", "EVT-000001", "VERDICT:", synthetic(2), verifier(1)["sha256"],
                      running["owner"], first["key_hash"], second["fingerprint"], old_job, old, cli):
            self.assertNotIn(value, logs)

    def test_http_marker_stops_pipeline_at_cooperative_boundaries(self):
        self.build_events()
        # Pause inside each real operation or immediately after it, before the next check.
        # Each row fixes the number of tool requests allowed to have started.
        stages = (
            (jobs, "_claim", True, 0),
            (agent, "create_local_model", False, 0),
            (ExecutionControl, "consume", False, 0),
            (agent_tools, "get_event_by_id", False, 1),
            (agent_tools, "get_event_by_id", True, 1),
            (middleware, "audit_invocation", True, 1),
            (ExecutionControl, "finish", True, 1),
            (agent, "build_evidence_timeline", False, 2),
            (agent, "enforce_correlation_policy", False, 2),
            (history, "prepare_snapshot", True, 2),
        )
        for index, (module, name, after, tool_count) in enumerate(stages):
            with self.subTest(stage=name, after=after):
                user = 1 if index < 5 else 3
                job_id = self.post(str(index), user=user).json()["job_id"]
                replies = []

                def interrupt(*args, **kwargs):
                    if after:
                        value = original(*args, **kwargs)
                    replies.append(self.cancel(job_id, user))
                    return value if after else original(*args, **kwargs)

                model = scripted_model(calls(1), calls(2))
                with patch.object(agent, "create_local_model", return_value=model) as create:
                    # Intercept only after model substitution, including the preparation case.
                    original = getattr(module, name)
                    with patch.object(module, name, interrupt):
                        self.assertTrue(worker.run_once())
                self.assertEqual([r.status_code for r in replies], [202])
                if name == "_claim":
                    create.assert_not_called()
                else:
                    create.assert_called_once_with()
                row = self.rows()[-1]
                self.assertEqual((row["status"], row["attempt_count"], row["error_code"]),
                                 ("cancelled", 1, None))
                self.assertIsNone(row["owner"])
                self.assertEqual(self.sql("SELECT COUNT(*) AS n FROM investigations"), [{"n": 0}])
                events = [entry["event_type"] for entry in self.events(self.operational)
                          if entry["investigation_id"] == row["investigation_id"]]
                self.assertEqual(events.count("investigation_cancelled"), 1)
                self.assertNotIn("investigation_failed", events)
                self.assertEqual(events.count("tool_requested"), tool_count)
