import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Event
from unittest.mock import patch
from uuid import uuid4

from src import investigation_agent as agent
from src import investigation_repository as history
from src import investigation_worker as worker
from src import job_repository as jobs
from tests.fixtures.investigation_jobs import (
    InvestigationJobTestCase,
    agent_response,
    investigation_snapshot,
)


# A second interpreter holds the actual worker lease while the parent competes.
# os._exit simulates abrupt loss without unwinding the claim context manager.
CRASHING_WORKER_SCRIPT = """
import os, sys
from pathlib import Path
from unittest.mock import patch
from src import investigation_repository as history, investigation_worker as worker
from src import audit_logger as audit
history.INVESTIGATION_DATABASE_PATH = Path(sys.argv[1])
audit.LOG_DIRECTORY = history.INVESTIGATION_DATABASE_PATH.parent
audit.AUDIT_LOG_PATH = audit.LOG_DIRECTORY / 'audit.jsonl'
def block(request):
    print('claimed', flush=True)
    sys.stdin.readline()
    os._exit(17)
with patch('src.investigation_agent.run_investigation', side_effect=block):
    worker.run_once()
"""


class RecoveryTests(InvestigationJobTestCase):
    def setUp(self):
        super().setUp()
        self.mock_investigation = self.enterContext(
            patch.object(agent, "run_investigation", return_value=agent_response())
        )

    def test_process_death_releases_lease_and_queued_work_survives(self):
        first = jobs.submit_job("first")
        next_job = jobs.submit_job("next")
        with subprocess.Popen([sys.executable, "-c", CRASHING_WORKER_SCRIPT, str(self.db)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            with ThreadPoolExecutor(max_workers=1) as pool:
                try:
                    self.assertEqual(pool.submit(child.stdout.readline).result(timeout=30), "claimed\n")
                    self.assertFalse(worker.run_once())
                    self.mock_investigation.assert_not_called()
                    self.assertEqual(jobs.get_job(first["job_id"])["status"], "running")
                    self.assertEqual(jobs.get_job(next_job["job_id"]), next_job)
                    child.stdin.write("exit\n")
                    child.stdin.flush()
                    self.assertEqual(child.wait(timeout=10), 17)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=10)
        worker.run_worker(Event(), once=True)
        self.mock_investigation.assert_called_once_with("next")
        self.assertEqual(jobs.get_job(first["job_id"])["error_code"], "WORKER_INTERRUPTED")
        self.assertEqual(jobs.get_job(next_job["job_id"])["status"], "completed")
        self.assertEqual(self.log.read_text().count("job_recovered"), 1)
        self.assertFalse(worker.run_once())

    def test_restart_preserves_fifo_for_waiting_jobs_after_clock_rollback(self):
        interrupted = jobs.submit_job("interrupted")
        with jobs.worker_claim() as claim:
            self.assertEqual(claim.job_id, interrupted["job_id"])
            with patch.object(jobs, "_now", side_effect=[
                "2026-01-01T12:00:00.000000+00:00",
                "2026-01-01T11:00:00.000000+00:00",
            ]):
                first = jobs.submit_job("first")
                second = jobs.submit_job("second")
        # Release the lease without finalizing, then restart with the same storage.
        worker.run_worker(Event(), once=True)
        self.assertEqual(jobs.get_job(interrupted["job_id"])["error_code"], "WORKER_INTERRUPTED")
        self.mock_investigation.assert_called_once_with("first")
        self.assertEqual(jobs.get_job(first["job_id"])["status"], "completed")
        self.assertEqual(jobs.get_job(second["job_id"]), second)
        worker.run_worker(Event(), once=True)
        self.assertEqual(self.mock_investigation.call_count, 2)
        self.mock_investigation.assert_called_with("second")
        self.assertEqual(jobs.get_job(second["job_id"])["status"], "completed")

    def test_competing_threads_same_and_different_jobs_and_no_db_lock(self):
        entered, release = Event(), Event()

        def block(_):
            entered.set()
            if not release.wait(20):
                raise TimeoutError
            return agent_response()

        self.mock_investigation.side_effect = block
        first = jobs.submit_job("first")
        with ThreadPoolExecutor(max_workers=6) as pool:
            future = pool.submit(worker.run_once)
            try:
                self.assertTrue(entered.wait(10))
                self.assertFalse(worker.run_once())
                second = jobs.submit_job("second", max_pending=1)
                with patch.object(jobs, "_now", return_value="2099-01-01T00:00:00.000000+00:00"):
                    competitors = [pool.submit(worker.run_once) for _ in range(5)]
                    self.assertEqual([c.result(timeout=5) for c in competitors], [False]*5)
                self.assertEqual(jobs.get_job(first["job_id"])["status"], "running")
                self.assertEqual(jobs.get_job(second["job_id"]), second)
            finally:
                release.set()
            self.assertTrue(future.result(timeout=10))
        self.mock_investigation.assert_called_once_with("first")
        self.assertEqual(jobs.get_job(first["job_id"])["status"], "completed")

    def test_expired_claim_cannot_finish_before_or_after_recovery(self):
        job = jobs.submit_job("private")
        with jobs.worker_claim() as stale:
            pass
        self.assert_job_error("OWNERSHIP_LOST", stale.complete, investigation_snapshot(job))
        self.assert_job_error("OWNERSHIP_LOST", stale.fail, "MODEL_TIMEOUT")
        self.assertFalse(worker.run_once())
        self.assert_job_error("OWNERSHIP_LOST", stale.complete, investigation_snapshot(job))
        self.assertEqual(jobs.get_job(job["job_id"])["error_code"], "WORKER_INTERRUPTED")
        self.mock_investigation.assert_not_called()

    def test_wrong_token_and_inference_ownership_loss(self):
        job = jobs.submit_job("first")
        with jobs.worker_claim() as claim:
            wrong = replace(claim, owner=str(uuid4()))
            self.assert_job_error("OWNERSHIP_LOST", wrong.complete, investigation_snapshot(job))
            self.assert_job_error("OWNERSHIP_LOST", wrong.fail, "TOOL_FAILURE")
            claim.fail("TOOL_FAILURE")

        def lose_token(_):
            self.sql("UPDATE investigation_jobs SET owner=? WHERE status='running'", (str(uuid4()),))
            return agent_response()

        self.mock_investigation.side_effect = lose_token
        second = jobs.submit_job("second")
        self.assert_job_error("OWNERSHIP_LOST", worker.run_once)
        self.assertEqual(history.list_investigations()["total"], 0)
        self.assertFalse(worker.run_once())
        self.assertEqual(jobs.get_job(second["job_id"])["error_code"], "WORKER_INTERRUPTED")

    def test_reconcile_existing_immutable_snapshot(self):
        job = jobs.submit_job("private", idempotency_key="same")
        with jobs.worker_claim():
            history.save_investigation(investigation_snapshot(job))
        before = history.get_investigation_by_id(job["investigation_id"])
        self.assertFalse(worker.run_once())
        self.assertFalse(worker.run_once())
        self.assertEqual(jobs.completed_investigation_id(job["job_id"]), job["investigation_id"])
        self.assertEqual(jobs.submit_job("private", idempotency_key="same")["status"], "completed")
        self.assertEqual(before, history.get_investigation_by_id(job["investigation_id"]))
        self.assertEqual(self.log.read_text().count("job_recovered"), 1)
        self.assertNotIn("investigation_completed", self.log.read_text())
        self.mock_investigation.assert_not_called()

    def test_corrupt_snapshot_blocks_recovery(self):
        job = jobs.submit_job("private")
        with jobs.worker_claim():
            history.save_investigation(investigation_snapshot(job))
        self.sql("UPDATE investigations SET report='PRIVATE'")
        self.assert_job_error("JOB_STORAGE_FAILURE", worker.run_once)
        self.assertEqual(jobs.get_job(job["job_id"])["status"], "running")
        self.mock_investigation.assert_not_called()

    def test_corrupt_queue_and_private_payload_fail_closed(self):
        job = jobs.submit_job("private")
        self.sql("UPDATE investigation_jobs SET request='tampered'")
        self.assert_job_error("JOB_STORAGE_FAILURE", worker.run_once)
        self.sql("UPDATE investigation_jobs SET updated_at='PRIVATE'")
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.list_jobs)
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.get_job, job["job_id"])
        self.assertNotIn("PRIVATE", self.log.read_text())
        self.mock_investigation.assert_not_called()

    def test_malformed_database(self):
        broken = self.root / "broken.db"
        broken.write_bytes(b"not a database")
        with patch.object(history, "INVESTIGATION_DATABASE_PATH", broken):
            self.assert_job_error("JOB_STORAGE_FAILURE", jobs.list_jobs)
            self.assert_job_error("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
            self.assert_job_error("JOB_STORAGE_FAILURE", worker.run_once)
        self.mock_investigation.assert_not_called()

    def test_contention_before_claim(self):
        job = jobs.submit_job("private")
        with closing(sqlite3.connect(self.db)) as db, patch.object(jobs, "_SQLITE_TIMEOUT_SECONDS", 0):
            db.execute("BEGIN IMMEDIATE")
            self.assert_job_error("JOB_STORAGE_FAILURE", worker.run_once)
            self.assert_job_error("JOB_STORAGE_FAILURE", jobs.submit_job, "other")
            self.assertEqual(jobs.list_jobs()["jobs"], [job])
        self.mock_investigation.assert_not_called()
        self.assertTrue(worker.run_once())

    def test_failure_to_record_failure_leaves_recoverable_claim(self):
        job = jobs.submit_job("private")
        self.mock_investigation.side_effect = RuntimeError("PRIVATE")
        self.sql("""CREATE TRIGGER abort_failure BEFORE UPDATE ON investigation_jobs
                    WHEN NEW.status='failed' BEGIN SELECT RAISE(ABORT, 'PRIVATE'); END""")
        self.assert_job_error("JOB_STORAGE_FAILURE", worker.run_once)
        self.assertEqual(jobs.get_job(job["job_id"])["status"], "running")
        self.sql("DROP TRIGGER abort_failure")
        self.assertFalse(worker.run_once())
        self.assertEqual(jobs.get_job(job["job_id"])["error_code"], "WORKER_INTERRUPTED")
        self.mock_investigation.assert_called_once()

    def test_failed_record_with_unrecognized_code_is_not_exposed(self):
        job = jobs.submit_job("private")
        with jobs.worker_claim() as claim:
            claim.fail("MODEL_TIMEOUT")
        self.sql("UPDATE investigation_jobs SET error_code='PRIVATE'")
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.list_jobs)
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.get_job, job["job_id"])

    def test_ignored_job_update_does_not_leave_orphan_snapshot(self):
        job = jobs.submit_job("private")
        self.sql("""CREATE TRIGGER ignore_update BEFORE UPDATE ON investigation_jobs
                    WHEN NEW.status='completed' BEGIN SELECT RAISE(IGNORE); END""")
        self.assertTrue(worker.run_once())
        self.assertEqual(jobs.get_job(job["job_id"])["error_code"], "INVESTIGATION_STORAGE_FAILURE")
        self.assertEqual(history.list_investigations()["total"], 0)
