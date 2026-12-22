import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

from src import investigation_agent as agent, investigation_repository as history
from src import investigation_worker as worker, job_repository as jobs
from src.execution_control import ExecutionStopped
from src.investigation_errors import InvestigationError
from tests.fixtures.investigation_jobs import (
    InvestigationJobTestCase,
    agent_response,
    investigation_snapshot,
)


class CancellationTests(InvestigationJobTestCase):
    def setUp(self):
        super().setUp()
        self.job = jobs.submit_job("private")
        self.job_id = self.job["job_id"]
        self.mock_investigation = self.enterContext(
            patch.object(agent, "run_investigation", return_value=agent_response())
        )

    def assert_cancelled(self):
        final = jobs.get_job(self.job_id)
        self.assertEqual(final["status"], "cancelled")
        self.assertEqual(final["attempt_count"], 1)
        self.assertIsNone(final["error_code"])
        self.assertLessEqual(final["started_at"], final["cancel_requested_at"])
        self.assertLessEqual(final["cancel_requested_at"], final["completed_at"])
        self.assertGreaterEqual(final["duration_ms"], 0)
        self.assertEqual(history.list_investigations()["total"], 0)
        self.assertEqual(self.sql("SELECT request,owner,fingerprint FROM investigation_jobs "
                                  "WHERE job_id=?", (self.job_id,)), [(None, None, None)])

    def test_queued_request_is_immediate(self):
        self.assertEqual(jobs.request_cancellation(self.job_id)["status"], "cancelled")
        self.assertFalse(worker.run_once())
        self.mock_investigation.assert_not_called()

    def test_pending_is_durable_idempotent_and_exclusive(self):
        with jobs.worker_claim() as claim:
            pending = jobs.request_cancellation(self.job_id)
            self.assertEqual(pending, jobs.request_cancellation(self.job_id))
            self.assertEqual(pending, jobs.get_job(self.job_id))
            self.assertEqual(pending["status"], "running")
            self.assertFalse(worker.run_once())
            with self.assertRaises(ExecutionStopped):
                claim.complete(investigation_snapshot(self.job))
            claim.fail("INVALID_EVIDENCE")
        self.assert_cancelled()
        self.assertEqual(self.log.read_text().count("job_cancellation_requested"), 1)
        self.assert_job_error("INVALID_TRANSITION", jobs.request_cancellation, self.job_id)

    def race(self, fail):
        entered, release = Event(), Event()

        def invoke(_):
            entered.set()
            if not release.wait(15):
                raise TimeoutError
            if fail:
                raise InvestigationError("MODEL_TIMEOUT", "private")
            return agent_response()

        self.mock_investigation.side_effect = invoke
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(worker.run_once)
            try:
                self.assertTrue(entered.wait(10))
                jobs.request_cancellation(self.job_id)
                self.assertFalse(worker.run_once())
                self.assertEqual(jobs.get_job(self.job_id)["status"], "running")
            finally:
                release.set()
            self.assertTrue(future.result(timeout=10))
        self.assert_cancelled()
        self.assertEqual(self.log.read_text().count("investigation_cancelled"), 1)
        self.assertNotIn("investigation_failed", self.log.read_text())

    def test_cancel_races_successful_inference(self):
        self.race(False)

    def test_cancel_races_model_failure(self):
        self.race(True)

    def test_cancellation_after_last_checkpoint_before_completion_transaction(self):
        original = history.prepare_snapshot

        def prepare(result):
            values = original(result)
            jobs.request_cancellation(self.job_id)
            return values

        with patch.object(history, "prepare_snapshot", side_effect=prepare):
            worker.run_once()
        self.assert_cancelled()

    def test_cancellation_after_exception_before_failure_transaction(self):
        original = jobs._Claim.fail

        def fail(claim, code):
            jobs.request_cancellation(self.job_id)
            return original(claim, code)

        self.mock_investigation.side_effect = InvestigationError("TOOL_FAILURE", "private")
        with patch.object(jobs._Claim, "fail", new=fail):
            worker.run_once()
        self.assert_cancelled()

    def test_completion_and_failure_commit_first(self):
        worker.run_once()
        self.assert_job_error("INVALID_TRANSITION", jobs.request_cancellation, self.job_id)
        self.assertEqual(jobs.completed_investigation_id(self.job_id), self.job["investigation_id"])
        other = jobs.submit_job("other")
        self.mock_investigation.side_effect = InvestigationError("MODEL_TIMEOUT", "private")
        worker.run_once()
        self.assert_job_error("INVALID_TRANSITION", jobs.request_cancellation, other["job_id"])
        self.assertEqual(jobs.get_job(other["job_id"])["error_code"], "MODEL_TIMEOUT")

    def test_crash_during_pending_cancellation(self):
        child = subprocess.run([sys.executable, "-c", """
import os,sys
from pathlib import Path
from src import investigation_repository as h, job_repository as j, audit_logger as a
h.INVESTIGATION_DATABASE_PATH = Path(sys.argv[1])
a.LOG_DIRECTORY = h.INVESTIGATION_DATABASE_PATH.parent
a.AUDIT_LOG_PATH = a.LOG_DIRECTORY / 'audit.jsonl'
with j.worker_claim() as claim:
    j.request_cancellation(claim.job_id)
    os._exit(17)
""", str(self.db)], timeout=15)
        self.assertEqual(child.returncode, 17)
        self.assertFalse(worker.run_once())
        self.assert_cancelled()
        self.mock_investigation.assert_not_called()
        self.assertEqual(self.log.read_text().count("job_recovered"), 1)

    def test_recovery_rejects_contradictory_snapshot(self):
        with jobs.worker_claim():
            jobs.request_cancellation(self.job_id)
            history.save_investigation(investigation_snapshot(self.job))
        self.assert_job_error("JOB_STORAGE_FAILURE", worker.run_once)
        self.assertEqual(jobs.get_job(self.job_id)["status"], "running")

    def test_cancellation_before_inference(self):
        original = jobs._claim

        def claim(lock):
            value = original(lock)
            jobs.request_cancellation(self.job_id)
            return value

        with patch.object(jobs, "_claim", side_effect=claim):
            worker.run_once()
        self.mock_investigation.assert_not_called()
        self.assert_cancelled()

    def test_cancel_competes_with_locked_terminal_transaction(self):
        # Signal from the trace callback just before the other connection executes BEGIN.
        for failure in (False, True):
            with self.subTest(failure=failure), ThreadPoolExecutor(1) as pool:
                job = self.job if not failure else jobs.submit_job("another")
                began = Event()
                original_connect = sqlite3.connect
                transition = jobs._transition
                attempts = []

                def cancellation():
                    def connect(*args, **kwargs):
                        db = original_connect(*args, **kwargs)
                        db.set_trace_callback(lambda sql: began.set() if sql == "BEGIN IMMEDIATE" else None)
                        return db

                    with patch.object(sqlite3, "connect", side_effect=connect):
                        self.assert_job_error(
                            "INVALID_TRANSITION", jobs.request_cancellation, job["job_id"]
                        )

                def terminal(db, state, target, **kwargs):
                    if target in ("failed", "completed"):
                        attempts.append(pool.submit(cancellation))
                        self.assertTrue(began.wait(10))
                    return transition(db, state, target, **kwargs)

                if failure:
                    self.mock_investigation.side_effect = InvestigationError("MODEL_TIMEOUT", "private")
                with patch.object(jobs, "_transition", new=terminal):
                    worker.run_once()
                self.assertEqual(len(attempts), 1)
                attempts[0].result(timeout=10)
                self.assertEqual(jobs.get_job(job["job_id"])["status"],
                                 "failed" if failure else "completed")
        self.assertEqual(history.list_investigations()["total"], 1)
