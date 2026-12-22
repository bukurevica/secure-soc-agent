"""Owned job access, result integrity and history parity in an isolated API."""

import io
import sqlite3
from contextlib import closing, redirect_stderr
from unittest.mock import patch
from uuid import uuid4

from src import investigation_repository as history, job_repository as jobs
from src.job_api_schemas import CancellationResponse, JobResult
from tests.fixtures.analyst_api import AnalystFixture, HISTORY, JOBS, headers
from tests.fixtures.investigation_jobs import investigation_snapshot


class JobAccessTests(AnalystFixture):
    def test_authority_and_input_rejected_before_sql(self):
        job_id = self.post().json()["job_id"]
        before = self.rows()
        with patch.object(jobs, "_connection", side_effect=AssertionError) as lookup:
            for method, action in (("POST", "cancel"), ("GET", "result")):
                path = f"{JOBS}/{job_id}/{action}"
                for auth in ({}, {"Authorization": "Bearer invalid"}, headers(99)):
                    self.assertEqual(self.client.request(method, path, headers=auth).status_code, 401)
                for invalid in ("bad", "ABCD1234-ABCD-4567-ABCD-ABCD12345678",
                                "10000000-1000-1000-8000-100000000000"):
                    url = f"{JOBS}/{invalid}/{action}"
                    self.assertEqual(self.client.request(method, url, headers=headers(4)).status_code, 403)
                    self.assertEqual(self.client.request(method, url, headers=headers(1)).status_code, 422)
                for query, extra, body in (
                    ("?status=cancelled", {}, b""), ("?investigation_id=other", {}, b""),
                    ("", {"Idempotency-Key": "PRIVATE-key"}, b""),
                    ("", {"X-Submitted-By": self.ids[3]}, b""),
                    ("", {}, b'{"owner":"PRIVATE","cancel_requested_at":"now"}'),
                    ("", {}, b" "),
                ):
                    response = self.client.request(method, path+query, headers={**headers(1), **extra},
                                                   content=body)
                    self.assertEqual(response.status_code, 422)
                    self.assertNotIn("PRIVATE", response.text)
            lookup.assert_not_called()
        for principal in (None, "", "bad"):
            with self.assertRaises(ValueError):
                jobs.cancel_owned_job(principal, job_id, project=CancellationResponse.from_record)
            with self.assertRaises(ValueError):
                jobs.get_owned_result(principal, job_id, project=JobResult.from_snapshot)
        self.assertEqual(self.rows(), before)
        self.assertNotIn("job_cancel_requested", self.security.read_text())

    def test_invisible_targets_share_one_scoped_lookup_and_error_contract(self):
        foreign = self.post(user=3).json()["job_id"]
        old, missing = str(uuid4()), str(uuid4())
        self.sql("""INSERT INTO investigation_jobs
            (job_id, investigation_id, status, created_at, updated_at, request, fingerprint, attempt_count)
            SELECT ?, ?, status, created_at, updated_at, request, fingerprint, 0
            FROM investigation_jobs WHERE job_id=?""", (old, str(uuid4()), foreign))
        before = self.rows()
        connect = sqlite3.connect
        queries = []

        def traced(*args, **kwargs):
            db = connect(*args, **kwargs)
            db.set_trace_callback(lambda s: queries.append(s) if "FROM investigation_jobs" in s else None)
            return db

        with patch.object(sqlite3, "connect", traced):
            for operation in (self.cancel, self.result):
                responses = []
                for target in (missing, old, foreign):
                    queries.clear()
                    reply = operation(target)
                    self.assertEqual(reply.status_code, 404)
                    self.assertEqual(reply.json(), {"detail": "Job not found."})
                    responses.append((reply.content, {k: v for k, v in reply.headers.items()
                                                       if k != "x-request-id"}))
                    self.assertEqual(len(queries), 1)
                    self.assertIn("submitted_by=", queries[0])
                    self.assertIn("job_id=", queries[0])
                self.assertEqual(responses, responses[:1]*3)
        self.assertEqual(self.rows(), before)
        denied = [e for e in self.events(self.security) if e["action"] in ("cancel", "result")]
        self.assertEqual({e["reason"] for e in denied}, {"intent", "invisible"})
        for target in (missing, old, foreign, self.ids[3], before[0]["investigation_id"]):
            self.assertNotIn(target, str(denied))

    def test_disclosure_outage_does_not_authorize_denied_requests(self):
        job_id = self.post().json()["job_id"]
        before = self.rows()
        with patch.object(self.app.state.security_audit, "record", side_effect=OSError("PRIVATE")), \
                redirect_stderr(io.StringIO()) as errors:
            for operation in (self.cancel, self.result):
                self.assertEqual(operation(job_id, 4).status_code, 403)
                self.assertEqual(operation(job_id, 99).status_code, 401)
            self.assertEqual(self.result(job_id, 3).status_code, 404)
            # Mandatory intent cannot be written, so no cancellation lookup occurs.
            self.assertEqual(self.cancel(job_id, 3).status_code, 503)
        self.assertEqual(errors.getvalue().splitlines(), ["API security audit degraded."])
        self.assertEqual(self.rows(), before)


class ResultTests(AnalystFixture):
    def complete(self):
        row = self.post().json()
        with jobs.worker_claim() as claim:
            snapshot = investigation_snapshot({"investigation_id": claim.investigation_id})
            snapshot.update(report="VERDICT: INSUFFICIENT_EVIDENCE\nPRIVATE-report",
                            verdict="INSUFFICIENT_EVIDENCE")
            claim.complete(snapshot)
        return row["job_id"], HISTORY+"/"+claim.investigation_id

    def test_unfinished_and_terminal_results_do_not_read_snapshots(self):
        job_id = self.post().json()["job_id"]

        def check(target, pending):
            with patch.object(history, "read_owned_snapshot") as read:
                response = self.result(target)
                read.assert_not_called()
            self.assertEqual(response.status_code, 409)
            self.assertEqual(response.json(), {"detail": "Result not ready." if pending else "Job has no result."})
            event = self.events(self.security)[-1]
            self.assertEqual((event["event_type"], event["action"], event["reason"]),
                             ("job_transition_denied", "result", "pending" if pending else "unavailable"))
            self.assertNotIn("job_id", event)

        check(job_id, True)
        with jobs.worker_claim() as claim:
            check(job_id, True)
            self.assertEqual(self.cancel(job_id).status_code, 202)
            check(job_id, True)
            claim.fail("MODEL_TIMEOUT")
        check(job_id, False)
        failed = self.post("failure").json()["job_id"]
        with jobs.worker_claim() as claim:
            claim.fail("MODEL_TIMEOUT")
        check(failed, False)
        queued = self.post("queue").json()["job_id"]
        self.assertEqual(self.cancel(queued).status_code, 200)
        check(queued, False)
        self.assertEqual(self.sql("SELECT * FROM investigations"), [])

    def test_both_paths_reject_missing_mismatched_and_malformed_snapshots(self):
        job_id, detail = self.complete()
        snapshot, = self.sql("SELECT * FROM investigations")
        iid = snapshot["investigation_id"]
        for field, invalid in (
            ("verdict", "CLOSE_AS_BENIGN"), ("report", "PRIVATE"), ("timestamp", "PRIVATE"),
            ("timeline_json", '[{"event_id":"PRIVATE"}]'), ("timeline_json", "["*2000+"]"*2000),
            ("tools_json", "PRIVATE"), ("tools_json", '[{"tool_name":"shell"}]'),
            ("event_count", 1), ("tool_call_count", 1), ("investigation_id", str(uuid4())),
            (None, None),
        ):
            with self.subTest(field=field):
                if field:
                    self.sql(f"UPDATE investigations SET {field}=?", (invalid,))
                else:
                    self.sql("DELETE FROM investigations")
                for reply in (self.result(job_id), self.get(detail)):
                    self.assertEqual(reply.status_code, 503)
                    self.assertEqual(reply.json(), {"detail": "Investigation service unavailable."})
                self.assertEqual(self.result(job_id, 3).status_code, 404)
                self.assertEqual(self.get(detail, 3).status_code, 404)
                self.sql("DELETE FROM investigations")
                self.sql("INSERT INTO investigations VALUES (?,?,?,?,?,?,?,?,?)", tuple(snapshot.values()))
        self.assertEqual(self.result(job_id).json()["investigation_id"], iid)
        self.assertEqual(self.result(job_id).content, self.get(detail).content)
        self.assertNotIn("PRIVATE", self.security.read_text())

    def test_stored_invalid_verdict_rejected_even_if_check_constraint_bypassed(self):
        job_id, detail = self.complete()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA ignore_check_constraints=ON")
            db.execute("UPDATE investigations SET verdict='PRIVATE'")
        for reply in (self.result(job_id), self.get(detail)):
            self.assertEqual(reply.status_code, 503)
            self.assertNotIn("PRIVATE", reply.text)

    def test_same_read_snapshot_during_competing_change(self):
        self.sql("PRAGMA journal_mode=WAL")
        job_id, detail = self.complete()
        expected = self.get(detail)
        self.assertEqual(expected.status_code, 200)
        read = history.read_owned_snapshot

        def remove_before_join(db, *args, **kwargs):
            self.assertTrue(db.in_transaction)
            self.assertEqual(db.execute("PRAGMA query_only").fetchone()[0], 1)
            self.sql("DELETE FROM investigations")
            return read(db, *args, **kwargs)

        with patch.object(history, "read_owned_snapshot", remove_before_join):
            self.assertEqual(self.result(job_id).content, expected.content)
        self.assertEqual(self.result(job_id).status_code, 503)
        self.assertEqual(self.get(detail).status_code, 503)

    def test_mandatory_disclosure_and_successful_access_audits(self):
        job_id, detail = self.complete()
        before = self.rows()
        with patch.object(self.app.state.security_audit, "record", side_effect=OSError("PRIVATE")), \
                redirect_stderr(io.StringIO()) as errors:
            for reply in (self.result(job_id), self.get(detail)):
                self.assertEqual(reply.status_code, 503)
                self.assertEqual(reply.json(), {"detail": "Investigation service unavailable."})
        self.assertNotIn("PRIVATE", errors.getvalue())
        result = self.result(job_id, 2)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.content, self.get(detail).content)
        self.assertEqual(result.json()["verdict"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(self.rows(), before)
        accesses = [e for e in self.events(self.security) if e["event_type"] == "investigation_result_access"]
        self.assertEqual([a["action"] for a in accesses], ["result", "detail"])
        self.assertEqual(accesses[0]["job_id"], job_id)
        self.assertEqual(accesses[1]["investigation_id"], result.json()["investigation_id"])
        self.assertNotIn("PRIVATE", self.security.read_text())

    def test_history_and_result_share_read_budget_across_rotated_keys(self):
        job_id, detail = self.complete()
        limits = self.app.state.attempts
        limits.clock = lambda: 0
        for _ in range(116):
            limits.charge(self.app.state.credentials[0].principal, "status")
        for user in (1, 2):
            self.assertEqual(self.result(job_id, user).status_code, 200)
            self.assertEqual(self.get(detail, user).status_code, 200)
        self.assertEqual(self.result(job_id, 2).status_code, 429)
        self.assertEqual(self.get(detail).status_code, 429)
        self.assertEqual(self.cancel(job_id).status_code, 409)
        self.assertEqual(self.result(job_id, 3).status_code, 404)
