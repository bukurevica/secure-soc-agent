"""Only the test fixture inserts owned jobs. No submission service or live storage."""

import os
import sqlite3
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch
from uuid import uuid4

from src import job_repository as jobs
from src.deployment import provision_storage
from tests.fixtures.investigation_jobs import investigation_snapshot


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        provision_storage("analyst", self.root)
        self.enterContext(patch.dict(os.environ, ABI_API_PROFILE="analyst", ABI_STORAGE_ROOT=str(self.root)))
        jobs._prepare_queue()
        jobs.upgrade_job_ownership()
        self.user = str(uuid4())
        self.path = self.root / "data/investigations.db"
        self.clock = self.enterContext(patch.object(jobs, "_now", return_value=self.stamp(0)))

    @staticmethod
    def stamp(seconds):
        return (NOW + timedelta(seconds=seconds)).isoformat(timespec="microseconds")

    def insert(self, key, user=None, request="example"):
        user = user or self.user
        with jobs._admission(user, key, request) as (db, decision):
            self.assertTrue(db.in_transaction)
            if decision.replay:
                return decision.replay["job_id"], False
            job_id = str(uuid4())
            db.execute("""INSERT INTO investigation_jobs
                (job_id,investigation_id,status,created_at,updated_at,request,
                 fingerprint,key_hash,attempt_count,submitted_by)
                VALUES (?,?,'queued',?,?,?,?,?,0,?)""",
                (job_id, str(uuid4()), decision.created_at, decision.created_at, request.strip(),
                 decision.fingerprint, decision.key_hash, user))
            return job_id, True

    def deny(self, code, key, **options):
        with self.assertRaisesRegex(jobs.JobError, "^"+code+"$"):
            self.insert(key, **options)

    def test_replay_and_conflict_precede_capacity(self):
        first, _ = self.insert("X")
        self.insert("x")
        self.deny("PRINCIPAL_FULL", "y")
        self.assertEqual(self.insert("X", request=" example "), (first, False))
        self.deny("IDEMPOTENCY_CONFLICT", "X", request="EXAMPLE")
        self.assertTrue(self.insert("X", str(uuid4()))[1])
        self.assertEqual(jobs.list_jobs()["total"], 3)

    def test_pending_cancel_counts_running_and_global_counts_unowned(self):
        first, _ = self.insert("first")
        with jobs.worker_claim() as claim:
            self.assertEqual(claim.job_id, first)
            jobs.request_cancellation(first)
            second, _ = self.insert("second")
            self.deny("PRINCIPAL_FULL", "third")
            with closing(sqlite3.connect(self.path)) as db, db:
                for _ in range(7):
                    db.execute("""INSERT INTO investigation_jobs
                        (job_id, investigation_id, status, created_at, updated_at, request,
                         fingerprint, attempt_count)
                        SELECT ?, ?, status, created_at, updated_at, request, fingerprint, 0
                        FROM investigation_jobs WHERE job_id=?""", (str(uuid4()), str(uuid4()), second))
            self.deny("QUEUE_FULL", "new", user=str(uuid4()))
            self.assertEqual(self.insert("second"), (second, False))
            claim.fail("WORKER_INTERRUPTED")
        with jobs.worker_claim() as claim:
            self.assertEqual(claim.job_id, second)
            claim.fail("EXECUTION_FAILURE")

    def test_window_persists_all_terminal_states_and_rollback_clock(self):
        first, _ = self.insert("finished")
        with jobs.worker_claim() as claim:
            claim.complete(investigation_snapshot(jobs.get_job(first)))
        self.insert("failed")
        with jobs.worker_claim() as claim:
            claim.fail("MODEL_TIMEOUT")
        for i in range(4):
            jobs.cancel_job(self.insert(str(i))[0])
        jobs.initialize_job_database()
        self.assertEqual(self.insert("finished"), (first, False))
        subprocess.run([sys.executable, "-B", "-c", """
import sys
from unittest.mock import patch
from src import job_repository as jobs
with patch.object(jobs, "_now", return_value=sys.argv[2]):
    try:
        with jobs._admission(sys.argv[1], "next", "example"):
            raise AssertionError("Quota lost on restart")
    except jobs.JobError as error:
        assert error.code == "CREATION_LIMIT"
""", self.user, self.stamp(1)], check=True, timeout=15)
        for delta in (-120, 0, 59.999999):
            self.clock.return_value = self.stamp(delta)
            self.deny("CREATION_LIMIT", "next")
        self.clock.return_value = self.stamp(60)
        self.assertTrue(self.insert("next")[1])

    def test_bad_insert_or_replay_write_rolls_back(self):
        first, _ = self.insert("one")
        for key in ("one", "new"):
            with self.assertRaisesRegex(jobs.JobError, "JOB_STORAGE_FAILURE"):
                with jobs._admission(self.user, key, "example") as (db, _):
                    db.execute("DELETE FROM investigation_jobs")
            self.assertEqual(jobs.get_job(first)["status"], "queued")

    def test_writer_serialization_for_distinct_and_identical_keys(self):
        def race(keys, user):
            barrier = Barrier(len(keys))
            def call(key):
                barrier.wait(timeout=10)
                try:
                    return self.insert(key, user)
                except jobs.JobError as error:
                    return error.code
            with ThreadPoolExecutor(len(keys)) as pool:
                return list(pool.map(call, keys))

        replies = race(["key"]*6, self.user)
        self.assertEqual(len({job for job, _ in replies}), 1)
        self.assertEqual(sum(new for _, new in replies), 1)
        replies = race(list("abcdef"), str(uuid4()))
        self.assertEqual(replies.count("PRINCIPAL_FULL"), 4)
        self.assertEqual(jobs.list_jobs()["total"], 3)

    def test_clock_sample_follows_writer_lock_and_plans_use_indexes(self):
        with closing(sqlite3.connect(self.path, timeout=0)) as observer:
            def stamp():
                with self.assertRaises(sqlite3.OperationalError):
                    observer.execute("BEGIN IMMEDIATE")
                return self.stamp(0)

            self.clock.side_effect = stamp
            self.insert("one")
            self.clock.assert_called_once()
            for clause, index in (("created_at>?", "jobs_submitter_created"),
                                  ("status IN ('running',?)", "jobs_submitter_status_created")):
                plan = observer.execute("EXPLAIN QUERY PLAN SELECT 1 FROM investigation_jobs "
                                        "WHERE submitted_by=? AND "+clause+" LIMIT 1 OFFSET 1",
                                        (self.user, "queued")).fetchall()
                self.assertIn(index, str(plan))
