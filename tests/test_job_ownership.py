"""Disposable v2 and v3 stores. Owned rows are seeded only in these tests."""

import os
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from src import investigation_repository as history
from src import investigation_worker as worker
from src import job_repository as jobs, job_schema
from src.api import create_app
from src.deployment import provision_storage
from tests.fixtures.investigation_jobs import investigation_snapshot


FIXTURES = Path(__file__).parent / "fixtures"


class JobOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        provision_storage("analyst", self.root)
        self.enterContext(patch.dict(os.environ, {
            "ABI_API_PROFILE": "analyst", "ABI_STORAGE_ROOT": str(self.root),
        }))
        self.path = self.root / "data" / "investigations.db"
        self.principal = str(uuid4())

    def sql(self, sql, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            return db.execute(sql, args).fetchall()

    def load(self, name="investigation_jobs_schema_v2.sql"):
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript((FIXTURES / name).read_text(encoding="utf-8"))

    def version(self):
        return self.sql("PRAGMA user_version")[0][0]

    def state(self):
        return (
            self.version(), self.sql("SELECT * FROM sqlite_schema ORDER BY name"),
            self.sql("SELECT * FROM investigation_jobs ORDER BY sequence"),
            self.sql("SELECT * FROM investigations ORDER BY investigation_id"),
        )

    def reject(self, action=jobs.upgrade_job_ownership):
        with self.assertRaisesRegex(jobs.JobError, "^JOB_STORAGE_FAILURE$"):
            action()

    def seed(self, sequence, status="queued", *, owned=False, pending=False, keyed=True):
        active = status in ("queued", "running")
        started = status not in ("queued", "cancelled") or pending
        stamp = f"2026-01-01T00:00:{59-sequence:02d}.000000+00:00"
        job_id, investigation_id = str(uuid4()), str(uuid4())
        key = f"key-{sequence}"
        if owned:
            key = "job-api-v1\x00" + self.principal + "\x00" + key
        values = (
            sequence, job_id, investigation_id, status, stamp, stamp, stamp if started else None,
            None if active else stamp, "example" if active else None,
            jobs._digest("example") if active or keyed else None,
            jobs._digest(key) if keyed else None, int(started),
            str(uuid4()) if status == "running" else None,
            "MODEL_TIMEOUT" if status == "failed" else None, 0 if started and not active else None,
            stamp if pending else None, 600 if started else None, 8 if started else None,
        )
        if self.version() == 3:
            values += (self.principal if owned else None,)
        self.sql("INSERT INTO investigation_jobs VALUES (" + ",".join("?" for _ in values) + ")", values)
        if status == "completed":
            history.save_investigation(investigation_snapshot({"investigation_id": investigation_id}))
        return job_id

    def test_explicit_fresh_setup_and_worker_refuses_unprepared_storage(self):
        self.reject()
        self.reject(jobs.initialize_job_database)
        self.assertFalse(self.path.exists())
        for option, version in (("--prepare-queue", 2), ("--upgrade-ownership", 3)):
            subprocess.run([sys.executable, "-B", "-m", "src.job_repository", option],
                           check=True, timeout=15)
            self.assertEqual(self.version(), version)
            if version == 2:
                self.reject(lambda: worker.run_worker(worker.Event(), once=True))
                self.assertEqual(self.version(), 2)
        worker.run_worker(worker.Event(), once=True)
        self.assertEqual(jobs.list_jobs()["total"], 0)
        self.reject(lambda: jobs.submit_job("unscoped", idempotency_key="test"))

    def test_unversioned_upgrade_requires_explicit_intermediate_step(self):
        self.load("legacy_investigation_jobs_schema.sql")
        self.reject()
        self.assertEqual(self.version(), 0)
        jobs._prepare_queue()
        self.assertEqual(self.version(), 2)
        jobs.upgrade_job_ownership()
        self.assertEqual(self.version(), 3)

    def test_exact_preservation_all_states_fifo_and_pending_recovery(self):
        self.load()
        first = self.seed(2)
        self.seed(5, "cancelled", keyed=False)
        self.seed(7, "cancelled", pending=True)
        self.seed(11, "completed")
        self.seed(13, "failed")
        pending = self.seed(17, "running", pending=True)
        second = self.seed(25, keyed=False)
        history.save_investigation(investigation_snapshot({"investigation_id": str(uuid4())}))
        before = self.state()
        jobs.upgrade_job_ownership()
        after = self.state()
        self.assertEqual(after[0], 3)
        self.assertEqual([row[:-1] for row in after[2]], before[2])
        self.assertTrue(all(row[-1] is None for row in after[2]))
        self.assertEqual(after[3], before[3])
        self.assertEqual(self.sql("PRAGMA integrity_check"), [("ok",)])
        jobs.initialize_job_database()
        jobs.upgrade_job_ownership()
        self.assertEqual(after, self.state())
        for expected in (first, second):
            with jobs.worker_claim() as claim:
                self.assertEqual(claim.job_id, expected)
                claim.fail("MODEL_TIMEOUT")
        self.assertEqual(jobs.get_job(pending)["status"], "cancelled")
        self.assertEqual(jobs.get_job(pending)["cancel_requested_at"], before[2][5][15])
        self.assertEqual(self.sql("SELECT count(*) FROM investigations"), [(2,)])

    def test_active_worker_excluded_and_post_ddl_failure_rolls_back(self):
        self.load()
        self.seed(4, "completed")
        before = self.state()
        with jobs._worker_slot() as lock:
            self.assertIsNotNone(lock)
            self.reject()
        self.assertEqual(self.state(), before)
        check = job_schema.check_integrity

        def fail_after_ddl(db):
            check(db)
            if db.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger'").fetchone():
                raise sqlite3.OperationalError("PRIVATE")

        with patch.object(job_schema, "check_integrity", side_effect=fail_after_ddl):
            self.reject()
        self.assertEqual(self.state(), before)
        self.assertEqual(self.sql("PRAGMA integrity_check"), [("ok",)])

    def test_corrupt_snapshot_and_contradictory_cancellation_preserved(self):
        self.load()
        self.seed(1, "running", pending=True)
        key = self.sql("SELECT investigation_id FROM investigation_jobs")[0][0]
        history.save_investigation(investigation_snapshot({"investigation_id": key}))
        before = self.state()
        self.reject()
        self.assertEqual(before, self.state())
        self.sql("UPDATE investigation_jobs SET cancel_requested_at=NULL")
        self.sql("UPDATE investigations SET timeline_json='PRIVATE'")
        self.reject()
        self.assertEqual(self.version(), 2)

    def test_reject_unsupported_storage_and_invalid_payload(self):
        self.load()
        self.seed(1)
        for change in (
            "PRAGMA user_version=4",
            "CREATE VIEW unexpected AS SELECT 1",
            "CREATE TABLE unrelated (x)",
            "ALTER TABLE investigation_jobs ADD COLUMN shadow TEXT",
            "DROP INDEX idx_investigation_timestamp",
            "DROP INDEX jobs_queued_sequence",
            "CREATE INDEX extra ON investigations(timestamp)",
            "UPDATE investigation_jobs SET request='tampered'",
            "UPDATE investigation_jobs SET fingerprint=upper(fingerprint)",
        ):
            with self.subTest(change=change):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(change)
                before = self.state()
                self.reject()
                self.assertEqual(before, self.state())
                self.path.unlink()
                self.load()
                self.seed(1)

    def test_principal_and_key_constraints_and_no_reassignment(self):
        self.load()
        self.seed(1)
        jobs.upgrade_job_ownership()
        valid = self.principal
        for value in ("", valid + "\x00", valid.replace("-", ""), str(uuid4()).upper() + "X",
                      "01234567-89ab-1def-8123-456789abcdef", "01234567-89ab-4def-7123-456789abcdef",
                      "01234567-89ab-4def-8123-456789abcdeF", "01234567-89ab-4def-8123-456789abcdeg"):
            with self.subTest(value=value), self.assertRaises(sqlite3.IntegrityError):
                self.principal = value
                self.seed(2, owned=True)
        self.principal = valid
        with self.assertRaises(sqlite3.IntegrityError):
            self.seed(2, owned=True, keyed=False)
        self.seed(2, owned=True)
        for field, value in (("submitted_by", None), ("submitted_by", str(uuid4())),
                             ("key_hash", None), ("key_hash", "Q"*64), ("fingerprint", "Z"*64)):
            with self.assertRaises(sqlite3.IntegrityError):
                self.sql(f"UPDATE investigation_jobs SET {field}=? WHERE sequence=2", (value,))
        with self.assertRaises(sqlite3.IntegrityError):
            self.sql("UPDATE investigation_jobs SET submitted_by=? WHERE sequence=1", (valid,))

    def test_lease_is_distinct_and_never_overwrites_submitter(self):
        self.load()
        jobs.upgrade_job_ownership()
        for i, outcome in enumerate(("completed", "failed", "cancelled", "interrupted"), 1):
            job_id = self.seed(i, owned=True)
            with jobs.worker_claim() as claim:
                job = jobs.get_job(job_id)
                self.assertNotIn("submitted_by", job)
                self.assertNotIn("owner", job)
                self.assertNotEqual(claim.owner, self.principal)
                self.assertEqual(self.sql("SELECT owner,submitted_by FROM investigation_jobs "
                                          "WHERE job_id=?", (job_id,)), [(claim.owner, self.principal)])
                if outcome == "completed":
                    claim.complete(investigation_snapshot(job))
                elif outcome == "failed":
                    claim.fail("MODEL_TIMEOUT")
                elif outcome == "cancelled":
                    jobs.request_cancellation(job_id)
                    claim.fail("EXECUTION_FAILURE")
            if outcome == "interrupted":
                with jobs.worker_claim() as recovered:
                    self.assertIsNone(recovered)
                self.assertEqual(jobs.get_job(job_id)["error_code"], "WORKER_INTERRUPTED")
            else:
                self.assertEqual(jobs.get_job(job_id)["status"], outcome)
            self.assertEqual(self.sql("SELECT owner,submitted_by FROM investigation_jobs "
                                      "WHERE job_id=?", (job_id,)), [(None, self.principal)])
        self.assertNotIn(self.principal, (self.root / "logs/investigations.jsonl").read_text())
        before = self.state()
        jobs.upgrade_job_ownership()
        self.assertEqual(before, self.state())

    def test_v3_verification_and_demo_visibility(self):
        self.load()
        self.seed(1, "completed")
        jobs.upgrade_job_ownership()
        demo = Path(self.enterContext(TemporaryDirectory())).resolve()
        provision_storage("legacy_demo", demo)
        (demo / "data/investigations.db").write_bytes(self.path.read_bytes())
        with patch.dict(os.environ, ABI_API_PROFILE="legacy_demo", ABI_STORAGE_ROOT=str(demo)):
            with TestClient(create_app()) as client:
                self.assertEqual(client.get("/api/v1/investigations").status_code, 503)
                self.assertEqual(client.get("/api/v1/dashboard/investigations").status_code, 503)
            self.reject(jobs.initialize_job_database)
            self.reject()
        self.sql("DROP INDEX jobs_submitter_created")
        self.reject(jobs.initialize_job_database)
        self.reject(jobs.list_jobs)
        self.reject()

    def test_repeat_and_worker_start_validate_owned_rows_without_mutation(self):
        self.load()
        jobs.upgrade_job_ownership()
        self.seed(1, owned=True)
        self.sql("UPDATE investigation_jobs SET fingerprint=?", ("f" * 64,))
        before = self.state()
        self.reject(jobs.initialize_job_database)
        self.reject(lambda: worker.run_worker(worker.Event(), once=True))
        self.reject()
        self.assertEqual(before, self.state())

    def test_indexed_owner_reads(self):
        self.load()
        jobs.upgrade_job_ownership()
        self.seed(1, owned=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executemany("""
                INSERT INTO investigation_jobs
                    (job_id, investigation_id, status, created_at, updated_at, request,
                     fingerprint, key_hash, attempt_count, submitted_by)
                SELECT ?, ?, status, created_at, updated_at, request, fingerprint, ?, 0, ?
                FROM investigation_jobs WHERE sequence=1
            """, ((str(uuid4()), str(uuid4()), jobs._digest(str(i)),
                   self.principal if i % 25 == 0 else str(uuid4())) for i in range(1000)))
        for predicate, index in (("", "jobs_submitter_created"),
                                 (" AND status='queued'", "jobs_submitter_status_created")):
            plan = self.sql("EXPLAIN QUERY PLAN SELECT job_id FROM investigation_jobs "
                            "WHERE submitted_by=?" + predicate +
                            " ORDER BY created_at DESC, sequence DESC LIMIT 25", (self.principal,))
            self.assertIn(index, str(plan))
            self.assertNotIn("TEMP B-TREE", str(plan))
