import os
import secrets
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from threading import Barrier
from unittest.mock import patch
from uuid import UUID, uuid4

from src import audit_logger as audit
from src import investigation_repository as history
from src import job_repository as jobs
from tests.fixtures.investigation_jobs import InvestigationJobTestCase, investigation_snapshot


class JobRepositoryTests(InvestigationJobTestCase):
    def test_normalization_and_summary(self):
        job = jobs.submit_job("  synthetic request \n", idempotency_key="example-1")
        for key in ("job_id", "investigation_id"):
            value = UUID(job[key])
            self.assertEqual(value.version, 4)
            self.assertEqual(str(value), job[key])
        self.assertNotEqual(job["job_id"], job["investigation_id"])
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["created_at"], job["updated_at"])
        self.assertEqual(datetime.fromisoformat(job["created_at"]).utcoffset(), timedelta(0))
        self.assertEqual(set(job), {"job_id", "investigation_id", "status", "attempt_count",
                                    "created_at", "updated_at", "started_at", "completed_at",
                                    "error_code", "duration_ms"})
        self.assertEqual(jobs.get_job(job["job_id"]), job)
        self.assertEqual(jobs.list_jobs()["jobs"], [job])
        self.assertEqual(self.sql("SELECT request FROM investigation_jobs"), [("synthetic request",)])
        self.assertNotIn("example-1", self.db.read_bytes().decode(errors="ignore"))
        self.assertNotIn("synthetic request", self.log.read_text())

    def test_input_rejection_before_storage(self):
        with patch("sqlite3.connect", side_effect=AssertionError):
            for bad in ("", "  \n", "x"*1001, "\x00", "\ud800", 1, None, {}, True, b"x"):
                with self.subTest(bad=bad), self.assertRaises((ValueError, TypeError)):
                    jobs.submit_job(bad)
            for key in ("", "x"*129, "key with space", "\n", "?", "é", 1, [], True):
                with self.assertRaises(ValueError):
                    jobs.submit_job("test", idempotency_key=key)
            for limit in (False, -1, 0, 1.5, 2**63):
                with self.assertRaises(ValueError):
                    jobs.submit_job("test", max_pending=limit)
        self.assertFalse(self.log.exists())
        jobs.submit_job("x"*1000, idempotency_key="x"*128)

    def test_idempotency_precedes_capacity_and_outlives_cancellation(self):
        def submit(text):
            return jobs.submit_job(text, idempotency_key="a", max_pending=1)
        job = submit("one")
        self.assertEqual(submit("\tone "), job)
        self.assert_job_error("IDEMPOTENCY_CONFLICT", submit, "two")
        self.assert_job_error("QUEUE_FULL", jobs.submit_job, "one", max_pending=1)
        cancelled = jobs.cancel_job(job["job_id"])
        self.assertEqual(submit("one"), cancelled)
        self.assertEqual(self.log.read_text().count("job_submitted"), 1)
        self.assertIsNone(self.sql("SELECT request FROM investigation_jobs")[0][0])
        self.assertNotEqual(jobs.submit_job("one"), jobs.submit_job("one"))

    def test_concurrent_capacity_and_duplicate_submissions(self):
        def submit(key):
            barrier.wait(timeout=10)
            try:
                return jobs.submit_job("synthetic", idempotency_key=key, max_pending=3)["job_id"]
            except jobs.JobError as error:
                return error.code

        with ThreadPoolExecutor(max_workers=8) as pool:
            barrier = Barrier(8)
            keyed = list(pool.map(submit, ["same"] * 8))
            self.assertEqual(len(set(keyed)), 1)
            self.assertEqual(jobs.list_jobs()["total"], 1)
            barrier = Barrier(8)
            results = list(pool.map(submit, [None] * 8))
        self.assertEqual(results.count("QUEUE_FULL"), 6)
        self.assertEqual(jobs.list_jobs()["total"], 3)

    def test_restart_preserves_history_and_queue(self):
        prior = investigation_snapshot({"investigation_id": str(uuid4())})
        history.save_investigation(prior)
        before = history.get_investigation_by_id(prior["investigation_id"])
        job = jobs.submit_job("synthetic")
        jobs.initialize_job_database()
        self.assertEqual(jobs.list_jobs()["jobs"], [job])
        self.assertEqual(history.get_investigation_by_id(prior["investigation_id"]), before)

    def test_missing_and_invalid_ids(self):
        missing = str(uuid4())
        self.assertIsNone(jobs.get_job(missing))
        self.assertIsNone(jobs.completed_investigation_id(missing))
        self.assert_job_error("JOB_NOT_FOUND", jobs.cancel_job, missing)
        for value in ([], "abc", missing.upper(), None, 1):
            for method in (jobs.get_job, jobs.cancel_job, jobs.completed_investigation_id):
                with self.assertRaises(ValueError):
                    method(value)

    def test_pagination_filters_and_stable_ties(self):
        with patch.object(jobs, "_now", return_value="2026-01-01T00:00:00.000000+00:00"):
            submitted = [jobs.submit_job(str(n), max_pending=30) for n in range(26)]
        first = jobs.list_jobs()
        self.assertEqual(first["jobs"], submitted[:0:-1])
        self.assertTrue(first["has_more"])
        self.assertEqual(jobs.list_jobs(limit=100, offset=25)["jobs"], submitted[:1])
        self.assertEqual(jobs.list_jobs(offset=2**63-1)["jobs"], [])
        cancelled = jobs.cancel_job(submitted[0]["job_id"])
        self.assertEqual(jobs.list_jobs(status="cancelled")["jobs"], [cancelled])
        self.assertEqual(jobs.list_jobs(status="queued")["total"], 25)
        for state in ("running", "completed", "failed"):
            self.assertEqual(jobs.list_jobs(status=state)["total"], 0)
        for name, invalid in (("limit", (True, 0, 101, 1.5)), ("offset", (-1, 2**63, False, "1")),
                              ("status", ("unknown", [], 0, "queued' OR 1=1"))):
            for value in invalid:
                with self.assertRaises(ValueError):
                    jobs.list_jobs(**{name: value})

    def test_read_only_no_initialization(self):
        target = self.root / "missing" / "jobs.db"
        with patch.object(history, "INVESTIGATION_DATABASE_PATH", target):
            self.assert_job_error("JOB_STORAGE_FAILURE", jobs.list_jobs)
            self.assert_job_error("JOB_STORAGE_FAILURE", jobs.get_job, str(uuid4()))
            self.assertFalse(target.parent.exists())
            history.initialize_investigation_database()
            self.assert_job_error("JOB_STORAGE_FAILURE", jobs.list_jobs)
        with patch("sqlite3.connect", wraps=sqlite3.connect) as connect:
            with jobs._connection() as db, self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM investigation_jobs")
            jobs.list_jobs()
            jobs.get_job(str(uuid4()))
            self.assertTrue(all("mode=ro" in call.args[0] for call in connect.call_args_list))

    def test_transition_matrix(self):
        allowed = {("queued", "running"), ("queued", "cancelled"),
                   ("running", "completed"), ("running", "failed")}
        self.assertEqual(set(jobs.TRANSITIONS), {"queued", "running", "cancelled", "failed", "completed"})
        for source in jobs.TRANSITIONS:
            for target in jobs.TRANSITIONS:
                if (source, target) not in allowed:
                    self.assert_job_error("INVALID_TRANSITION", jobs._transition, None,
                                          {"status": source}, target)

    def test_cancellation_is_terminal(self):
        job = jobs.submit_job("private")
        result = jobs.cancel_job(job["job_id"])
        self.assertEqual(result["attempt_count"], 0)
        self.assertIsNone(result["started_at"])
        self.assertIsNone(result["duration_ms"])
        self.assertEqual(result["updated_at"], result["completed_at"])
        self.assert_job_error("INVALID_TRANSITION", jobs.cancel_job, job["job_id"])
        self.assertIsNone(jobs.completed_investigation_id(job["job_id"]))
        with jobs.worker_claim() as claim:
            self.assertIsNone(claim)
        self.assertEqual(jobs.get_job(job["job_id"]), result)
        self.assertEqual(self.sql("SELECT request,fingerprint,owner FROM investigation_jobs"),
                         [(None, None, None)])

    def test_only_owner_can_finalize_once(self):
        job = jobs.submit_job("private")
        job_id = job["job_id"]
        with jobs.worker_claim() as claim:
            self.assertNotIn("private", repr(claim))
            self.assertNotIn(claim.owner, repr(claim))
            self.assert_job_error("INVALID_TRANSITION", jobs.cancel_job, job_id)
            self.assertIsNone(jobs.completed_investigation_id(job_id))
            claim.complete(investigation_snapshot(job))
            final = jobs.get_job(job_id)
            self.assert_job_error("OWNERSHIP_LOST", claim.complete, investigation_snapshot(job))
            self.assert_job_error("OWNERSHIP_LOST", claim.fail, "MODEL_TIMEOUT")
        self.assert_job_error("INVALID_TRANSITION", jobs.cancel_job, job_id)
        self.assertEqual(jobs.get_job(job_id), final)
        self.assertEqual(jobs.completed_investigation_id(job_id), job["investigation_id"])
        self.assertEqual(final["attempt_count"], 1)
        self.assertLessEqual(final["created_at"], final["started_at"])
        self.assertLessEqual(final["started_at"], final["completed_at"])
        self.assertGreaterEqual(final["duration_ms"], 0)
        self.assertEqual(self.sql("SELECT COUNT(*) FROM investigations"), [(1,)])

    def test_failed_job_is_terminal_and_sanitized(self):
        job = jobs.submit_job("private")
        with jobs.worker_claim() as claim:
            claim.fail("PRIVATE EXCEPTION")
            result = jobs.get_job(job["job_id"])
            self.assert_job_error("OWNERSHIP_LOST", claim.complete, investigation_snapshot(job))
            self.assert_job_error("OWNERSHIP_LOST", claim.fail, "MODEL_TIMEOUT")
        self.assertEqual(result["error_code"], "EXECUTION_FAILURE")
        self.assertNotIn("PRIVATE", self.log.read_text())
        self.assertEqual(jobs.list_jobs(status="failed")["jobs"], [result])
        self.assertEqual(self.sql("SELECT request,fingerprint,owner FROM investigation_jobs"),
                         [(None, None, None)])

    def test_strict_job_audit_fields(self):
        job = jobs.submit_job("private")
        for key, value in (("status", "failed"), ("job_id", "secret"),
                           ("attempt_count", False), ("investigation_id", "bad")):
            with self.assertRaises(ValueError):
                audit.write_job_event("job_submitted", {**job, key: value})
        with self.assertRaises(ValueError):
            audit.write_job_event("job_unknown", job)
        audit.write_job_event("job_submitted", {**job, "request": "private"})
        self.assertNotIn("private", self.log.read_text())

    def test_submission_and_idle_worker_import_isolation(self):
        subprocess.run([sys.executable, "-c", """
import sys
from pathlib import Path
from src import audit_logger as audit, investigation_repository as history
from src import investigation_worker as worker, job_repository as jobs
history.INVESTIGATION_DATABASE_PATH = Path(sys.argv[1])
audit.LOG_DIRECTORY = history.INVESTIGATION_DATABASE_PATH.parent
audit.AUDIT_LOG_PATH = audit.LOG_DIRECTORY / 'subprocess.jsonl'
assert not worker.run_once()
jobs.submit_job('example')
assert jobs.list_jobs()['total'] == 1
assert not {'src.investigation_agent','src.local_model','ollama','src.api'} & sys.modules.keys()
""", str(self.db)], check=True, timeout=20)

    def test_environment_credentials_are_not_ingested(self):
        secret = secrets.token_hex(32)
        with patch.dict(os.environ, ABI_ALERT_WRITE_TOKEN=secret, ABI_ALERT_WRITES="1"):
            job = jobs.submit_job("synthetic")
            with jobs.worker_claim() as claim:
                self.assertNotIn(secret, self.db.read_bytes().decode(errors="ignore"))
                claim.complete(investigation_snapshot(job))
        self.assertNotIn(secret, self.log.read_text())
        self.assertNotIn(secret, str(jobs.list_jobs()))

    def test_default_pending_limit(self):
        for index in range(8):
            jobs.submit_job(str(index))
        self.assert_job_error("QUEUE_FULL", jobs.submit_job, "overflow")
        with jobs.worker_claim() as claim:
            jobs.submit_job("one freed slot")
            self.assertEqual(jobs.list_jobs(status="queued")["total"], 8)
            self.assert_job_error("QUEUE_FULL", jobs.submit_job, "overflow")
            claim.fail("MODEL_TIMEOUT")

    def test_concurrent_conflicting_requests_have_one_winner(self):
        barrier = Barrier(2)

        def submit(value):
            barrier.wait(timeout=10)
            try:
                return jobs.submit_job(value, idempotency_key="one")["status"]
            except jobs.JobError as error:
                return error.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(submit, ["one", "two"]))
        self.assertCountEqual(results, ["queued", "IDEMPOTENCY_CONFLICT"])
        self.assertEqual(jobs.list_jobs()["total"], 1)
