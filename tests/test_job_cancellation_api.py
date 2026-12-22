"""Cancellation through the isolated analyst router, using real SQLite transactions."""

import io
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stderr
from threading import Event
from unittest.mock import patch
from uuid import uuid4

from src import audit_logger, investigation_worker as worker, job_repository as jobs
from src.execution_control import ExecutionStopped
from src.file_lock import try_lock
from src.job_api_schemas import CancellationResponse
from tests.fixtures.analyst_api import AnalystFixture, JOBS, headers
from tests.fixtures.investigation_jobs import investigation_snapshot


class CancellationTests(AnalystFixture):
    def setUp(self):
        super().setUp()
        self.job_id = self.post().json()["job_id"]
        self.original, = self.rows()
        self.path_cancel = f"{JOBS}/{self.job_id}/cancel"

    def assert_replay(self, summary):
        before = self.rows()
        response = self.post(user=2, text=" PRIVATE-prompt ")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), summary)
        self.assertEqual(self.rows(), before)
        self.assertEqual(sum(e["event_type"] == "job_submitted"
                             for e in self.events(self.operational)), 1)

    def test_immediate_and_repeat_preserve_identity_and_remove_private_input(self):
        response = self.cancel(self.job_id, 2)
        self.assertEqual(response.status_code, 200)
        row, = self.rows()
        self.assertEqual(row["status"], "cancelled")
        self.assertEqual(row["attempt_count"], 0)
        self.assertIsNotNone(row["completed_at"])
        for field in ("request", "owner", "started_at", "duration_ms", "cancel_requested_at"):
            self.assertIsNone(row[field])
        for field in ("submitted_by", "fingerprint", "key_hash", "investigation_id", "sequence"):
            self.assertEqual(row[field], self.original[field])
        self.assertEqual(response.json(), CancellationResponse.from_record(row).model_dump())
        self.assertFalse(worker.run_once())
        self.restart()
        repeated = self.cancel(self.job_id)
        self.assertEqual(repeated.status_code, 200)
        self.assertEqual(repeated.json(), response.json())
        self.assertEqual(self.rows(), [row])
        self.assert_replay(response.json())
        self.assertEqual([e["event_type"] for e in self.events(self.operational)],
                         ["job_submitted", "job_cancelled"])
        with self.assertRaisesRegex(jobs.JobError, "INVALID_TRANSITION"):
            jobs.request_cancellation(self.job_id)

    def test_pending_marker_retains_lease_and_blocks_late_completion(self):
        with jobs.worker_claim() as claim:
            running, = self.rows()
            response = self.cancel(self.job_id)
            self.assertEqual(response.status_code, 202)
            pending, = self.rows()
            stamp = pending["cancel_requested_at"]
            self.assertIsNotNone(stamp)
            self.assertEqual(pending, dict(running, updated_at=stamp, cancel_requested_at=stamp))
            self.assertEqual(pending["owner"], claim.owner)
            self.assertFalse(worker.run_once())
            self.assertTrue(claim.cancellation_pending())
            self.assertEqual(self.cancel(self.job_id, 2).json(), response.json())
            self.assertEqual(self.rows(), [pending])
            self.assert_replay(response.json())
            with self.assertRaises(ExecutionStopped):
                claim.complete(investigation_snapshot(pending))
            claim.fail("MODEL_TIMEOUT")
        final, = self.rows()
        self.assertEqual(final["cancel_requested_at"], stamp)
        self.assertEqual(final["attempt_count"], 1)
        self.assertIsNone(final["error_code"])
        self.assertIsNone(final["request"])
        self.assertIsNone(final["owner"])
        self.assertIsNotNone(final["duration_ms"])
        self.assertEqual(self.sql("SELECT * FROM investigations"), [])
        reply = self.cancel(self.job_id)
        self.assertEqual(reply.status_code, 200)
        self.assertEqual(reply.json(), CancellationResponse.from_record(final).model_dump())
        self.assertEqual(self.rows(), [final])
        self.assert_replay(reply.json())
        self.assertEqual([e["reason"] for e in self.events(self.security) if e["action"] == "cancel"],
                         ["intent", "pending", "intent", "still_pending", "intent", "repeated"])

    def test_concurrent_requests_one_change_and_audit_per_disclosure(self):
        for running in (False, True):
            job_id = self.post("second").json()["job_id"] if running else self.job_id
            if running:
                claim = self.enterContext(jobs.worker_claim())
                self.assertEqual(claim.job_id, job_id)
            replies = self.race([(job_id, i) for i in (1, 2)*3], self.cancel)
            self.assertEqual({r.status_code for r in replies}, {202 if running else 200})
            self.assertEqual(len({r.content for r in replies}), 1)
            events = [e for e in self.events(self.security) if e.get("job_id") == job_id
                      and e["event_type"] == "job_cancel_resolved"]
            self.assertEqual({e["request_id"] for e in events}, {r.headers["x-request-id"] for r in replies})
            self.assertCountEqual([e["reason"] for e in events],
                                  ["pending"]+["still_pending"]*5 if running else ["immediate"]+["repeated"]*5)
            event = "job_cancellation_requested" if running else "job_cancelled"
            self.assertEqual(sum(e["event_type"] == event for e in self.events(self.operational)), 1)
            if running:
                claim.fail("EXECUTION_FAILURE")

    def test_http_writer_first_fences_waiting_completion_and_failure(self):
        for fail in (False, True):
            job_id = self.post("second").json()["job_id"] if fail else self.job_id
            begin = Event()
            connect = sqlite3.connect
            project = CancellationResponse.from_record
            futures = []

            def finish():
                if not fail:
                    with self.assertRaises(ExecutionStopped) as stop:
                        claim.complete(investigation_snapshot({"investigation_id": claim.investigation_id}))
                    self.assertEqual(stop.exception.code, "INVESTIGATION_CANCELLED")
                return claim.fail("MODEL_TIMEOUT")

            def traced(*args, **kwargs):
                db = connect(*args, **kwargs)
                db.set_trace_callback(lambda sql: begin.set() if sql == "BEGIN IMMEDIATE" else None)
                return db

            def contend(record):
                # The marker exists but has not committed. The worker must wait for this writer.
                with patch.object(sqlite3, "connect", traced):
                    futures.append(pool.submit(finish))
                    self.assertTrue(begin.wait(10))
                return project(record)

            with jobs.worker_claim() as claim, ThreadPoolExecutor(1) as pool:
                with patch.object(CancellationResponse, "from_record", side_effect=contend):
                    self.assertEqual(self.cancel(job_id).status_code, 202)
                final = futures[0].result(timeout=10)
                self.assertEqual(final["status"], "cancelled")
                self.assertIsNone(final["error_code"])
            self.assertEqual(self.sql("SELECT * FROM investigations"), [])

    def test_busy_writer_fails_without_mutation(self):
        with closing(sqlite3.connect(self.path)) as db, patch.object(jobs, "_SQLITE_TIMEOUT_SECONDS", 0.05):
            db.execute("BEGIN IMMEDIATE")
            reply = self.cancel(self.job_id)
            self.assertEqual(reply.status_code, 503)
            self.assertEqual(reply.json(), {"detail": "Investigation service unavailable."})
        self.assertEqual(self.rows(), [self.original])
        self.assertEqual(self.events(self.security)[-1]["event_type"], "api_operation_failed")
        self.assertEqual(self.cancel(self.job_id).status_code, 200)

    def test_terminal_writer_first(self):
        # Signal just before the competing HTTP writer executes BEGIN IMMEDIATE.
        for outcome in ("completed", "failed"):
            if outcome == "failed":
                job_id = self.post("failed").json()["job_id"]
            else:
                job_id = self.job_id
            begin = Event()
            connect = sqlite3.connect

            def traced(*args, **kwargs):
                db = connect(*args, **kwargs)
                db.set_trace_callback(lambda sql: begin.set() if sql == "BEGIN IMMEDIATE" else None)
                return db

            transition = jobs._transition
            futures = []

            def contend(*args, **kwargs):
                with patch.object(sqlite3, "connect", traced):
                    futures.append(pool.submit(self.cancel, job_id))
                    self.assertTrue(begin.wait(10))
                return transition(*args, **kwargs)

            with jobs.worker_claim() as claim, ThreadPoolExecutor(1) as pool:
                with patch.object(jobs, "_transition", contend):
                    if outcome == "completed":
                        claim.complete(investigation_snapshot(self.original))
                    else:
                        claim.fail("MODEL_TIMEOUT")
                reply = futures[0].result(timeout=10)
            self.assertEqual(reply.status_code, 409)
            self.assertEqual(reply.json(), {"detail": "Job cannot be cancelled."})
            before = self.rows()
            self.assertEqual(before[-1]["status"], outcome)
            self.assertEqual(before[-1]["error_code"], "MODEL_TIMEOUT" if outcome == "failed" else None)
            snapshot, = self.sql("SELECT * FROM investigations")
            self.assertEqual(snapshot["investigation_id"], self.original["investigation_id"])
            self.assertEqual(snapshot["report"], "VERDICT: CLOSE_AS_BENIGN")
            self.assertEqual(self.cancel(job_id).content, reply.content)
            self.assertEqual(self.rows(), before)
            self.assertEqual(self.sql("SELECT * FROM investigations"), [snapshot])
            replay = self.post("failed" if outcome == "failed" else "same-key", user=2)
            self.assertEqual(replay.status_code, 200)
            self.assertEqual(replay.json()["status"], outcome)
            self.assertEqual(self.rows(), before)
        self.assertEqual(sum(e["event_type"] == "job_transition_denied"
                             for e in self.events(self.security)), 4)

    def test_durable_marker_beats_latched_deadline_during_failure(self):
        with jobs.worker_claim() as claim:
            claim.control.clock = lambda: claim.control.deadline
            with self.assertRaises(ExecutionStopped) as stopped:
                claim.control.check()
            self.assertEqual(stopped.exception.code, "INVESTIGATION_DEADLINE_EXCEEDED")
            self.assertEqual(self.cancel(self.job_id).status_code, 202)
            final = claim.fail(stopped.exception.code)
            self.assertEqual(final["status"], "cancelled")
            self.assertIsNone(final["error_code"])
        self.assertEqual(self.sql("SELECT * FROM investigations"), [])

    def test_worker_exits_abruptly_after_http_acceptance(self):
        script = """
import os, sys
from src import job_repository as jobs
with jobs.worker_claim() as claim:
    print('claimed' if claim else 'empty', flush=True)
    if sys.stdin.readline().strip() == 'stop' and claim.cancellation_pending():
        os._exit(17)
"""
        with subprocess.Popen([sys.executable, "-B", "-c", script], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as child:
            try:
                with ThreadPoolExecutor(1) as pool:
                    ready = pool.submit(child.stdout.readline)
                    try:
                        self.assertEqual(ready.result(timeout=15).strip(), "claimed")
                    except TimeoutError:
                        child.kill()
                        raise
                response = self.cancel(self.job_id)
                self.assertEqual(response.status_code, 202)
                self.assertFalse(worker.run_once())
                child.communicate("stop\n", timeout=15)
                self.assertEqual(child.returncode, 17)
            finally:
                if child.poll() is None:
                    child.kill()
        self.assertEqual(self.rows()[0]["status"], "running")
        self.assertFalse(worker.run_once())
        self.assertFalse(worker.run_once())
        row, = self.rows()
        self.assertEqual((row["status"], row["attempt_count"], row["owner"]), ("cancelled", 1, None))
        self.assertEqual(row["submitted_by"], self.ids[1])
        self.assertEqual(row["cancel_requested_at"], response.json()["cancel_requested_at"])
        self.assertEqual(self.sql("SELECT * FROM investigations"), [])
        self.assertEqual([e["event_type"] for e in self.events(self.operational)],
                         ["job_submitted", "job_claimed", "job_cancellation_requested", "job_recovered"])

    def test_disconnect_then_retry(self):
        self.disconnect(self.path_cancel, headers(1), 200)
        row, = self.rows()
        self.assertEqual(row["status"], "cancelled")
        self.assertEqual(self.cancel(self.job_id, 2).status_code, 200)
        self.assertEqual(self.rows(), [row])
        self.assertEqual(len(self.events(self.operational)), 2)

    def test_intent_and_projection_fail_closed(self):
        with self.security.with_suffix(".jsonl.lock").open("a+b") as lock, redirect_stderr(io.StringIO()):
            self.assertTrue(try_lock(lock))
            self.assertEqual(self.cancel(self.job_id).status_code, 503)
        with patch.object(CancellationResponse, "from_record", side_effect=ValueError("PRIVATE")):
            self.assertEqual(self.cancel(self.job_id).status_code, 503)
        self.assertEqual(self.rows(), [self.original])
        with jobs.worker_claim() as claim:
            before = self.rows()
            with patch.object(CancellationResponse, "from_record", side_effect=ValueError("PRIVATE")):
                self.assertEqual(self.cancel(self.job_id).status_code, 503)
            self.assertEqual(self.rows(), before)
            self.assertFalse(claim.cancellation_pending())
            claim.fail("MODEL_TIMEOUT")

    def test_outcome_failure_preserves_commit_but_blocks_repeated_disclosure(self):
        stream = self.app.state.security_audit
        stream.clock = lambda: 0
        record = stream.record

        def append(name, *args, **kwargs):
            with closing(sqlite3.connect(self.path, timeout=0)) as db:
                db.execute("BEGIN IMMEDIATE")
            if name == "job_cancel_resolved":
                raise OSError("PRIVATE")
            record(name, *args, **kwargs)

        for running in (False, True):
            job_id = self.post("second").json()["job_id"] if running else self.job_id
            if running:
                claim = self.enterContext(jobs.worker_claim())
            with patch.object(stream, "record", append), redirect_stderr(io.StringIO()) as errors:
                first = self.cancel(job_id)
                self.assertEqual(first.status_code, 202 if running else 200)
                before = self.rows()
                repeat = self.cancel(job_id)
                self.assertEqual(repeat.status_code, 503)
                self.assertEqual(repeat.json(), {"detail": "Investigation service unavailable."})
                self.assertEqual(self.rows(), before)
                self.assertEqual(errors.getvalue().splitlines(),
                                 [] if running else ["API security audit degraded."])
            self.assertEqual(self.cancel(job_id).json(), first.json())
            self.assertEqual(self.rows(), before)
            if running:
                claim.fail("MODEL_TIMEOUT")
        self.assertEqual([e["event_type"] for e in self.events(self.operational)],
                         ["job_submitted", "job_cancelled", "job_submitted", "job_claimed",
                          "job_cancellation_requested", "job_cancelled"])

    def test_operational_lock_timeout_is_post_commit(self):
        with audit_logger._writer, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(self.cancel(self.job_id).status_code, 200)
        self.assertEqual(errors.getvalue().splitlines(), ["Job audit append failed."])
        self.assertEqual(self.cancel(self.job_id).status_code, 200)
        self.assertEqual(self.rows()[0]["status"], "cancelled")
        self.assertEqual(len(self.events(self.operational)), 1)

    def test_cancel_and_replay_at_durable_creation_limit(self):
        with patch.object(jobs, "_now", return_value=self.original["created_at"]):
            for index in range(5):
                job_id = self.post(str(index)).json()["job_id"]
                self.assertEqual(self.cancel(job_id).status_code, 200)
                self.assertEqual(self.post(str(index), user=2).json()["job_id"], job_id)
            self.assertEqual(self.post("over-limit").status_code, 429)
            cancelled = self.cancel(self.job_id)
            self.assertEqual(cancelled.status_code, 200)
            self.assertEqual(self.post(user=2).content, cancelled.content)
            self.assertEqual(self.post("over-limit").status_code, 429)
        self.assertEqual(len(self.rows()), 6)
        self.assertEqual(len(self.events(self.operational)), 12)

    def test_attempts_are_independent_and_shared_between_credentials(self):
        limits = self.app.state.attempts
        now = limits.clock()
        limits.clock = lambda: now
        principal = self.app.state.credentials[0].principal
        for _ in range(29):
            limits.charge(principal, "submit")
        for _ in range(120):
            limits.charge(principal, "list")
        self.assertEqual(self.post().status_code, 429)
        self.assertEqual(self.get(JOBS).status_code, 429)
        self.assertEqual(self.cancel("bad", 2).status_code, 422)
        for _ in range(29):
            self.assertEqual(self.cancel(self.job_id).status_code, 200)
        self.assertEqual(self.cancel(self.job_id, 2).status_code, 429)
        self.assertEqual(self.cancel(str(uuid4()), 3).status_code, 404)
        self.assertEqual(len(self.events(self.operational)), 2)
