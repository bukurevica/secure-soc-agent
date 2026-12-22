import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from src import investigation_repository as history, job_repository as jobs, job_schema
from tests.job_support import JobFixture, snapshot


class MigrationTests(JobFixture):
    def setUp(self):
        super().setUp()
        self.db = self.root / "legacy.db"
        self.enterContext(patch.object(history, "INVESTIGATION_DATABASE_PATH", self.db))
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript(Path(__file__).with_name("phase5a.sql").read_text())

    def populate(self):
        self.ids = {}
        for i, state in enumerate(("queued", "cancelled", "completed", "failed", "running", "queued")):
            key = str(uuid4())
            iid = str(uuid4())
            self.ids[i] = key
            stamp = f"2026-01-01T0{5-i}:00:00.000000+00:00"
            active = state in ("queued", "running")
            started = state not in ("queued", "cancelled")
            self.sql("INSERT INTO investigation_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (i*3+1, key, iid, state, stamp, stamp, stamp if started else None,
                      None if active else stamp, str(i) if active else None, jobs._digest(str(i)),
                      jobs._digest("key-"+str(i)), int(started),
                      str(uuid4()) if state == "running" else None,
                      "MODEL_TIMEOUT" if state == "failed" else None,
                      0 if started and not active else None))
            if state == "completed":
                history.save_investigation(snapshot({"investigation_id": iid}))

    def contents(self):
        return (self.sql("SELECT " + job_schema._COLUMNS + " FROM investigation_jobs ORDER BY sequence"),
                self.sql("SELECT * FROM investigations"),
                self.sql("SELECT name FROM sqlite_schema WHERE type='index' ORDER BY name"))

    def test_exact_upgrade_repeat_and_fifo(self):
        self.populate()
        before = self.contents()
        for _ in range(2):
            jobs.initialize_job_database()
            self.assertEqual(self.contents(), before)
            self.assertEqual(self.sql("PRAGMA user_version"), [(2,)])
        for i, key in self.ids.items():
            self.assertEqual(jobs.submit_job(str(i), idempotency_key="key-"+str(i))["job_id"], key)
        for i in (0, 5):
            with jobs.worker_claim() as claim:
                self.assertEqual(claim.job_id, self.ids[i])
                claim.fail("MODEL_TIMEOUT")
        self.assertEqual(jobs.get_job(self.ids[4])["error_code"], "WORKER_INTERRUPTED")

    def test_rollback_after_replacement(self):
        self.populate()
        before = self.contents()
        schema = self.sql("SELECT name,sql FROM sqlite_schema ORDER BY name")
        with patch.object(job_schema, "_create_indexes", side_effect=sqlite3.OperationalError):
            self.assertCode("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.contents(), before)
        self.assertEqual(self.sql("SELECT name,sql FROM sqlite_schema ORDER BY name"), schema)
        self.assertEqual(self.sql("PRAGMA user_version"), [(0,)])

    def test_active_lock_prevents_migration(self):
        with jobs._worker_slot() as handle:
            self.assertIsNotNone(handle)
            self.assertCode("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.sql("PRAGMA user_version"), [(0,)])

    def test_unknown_version(self):
        self.sql("PRAGMA user_version=99")
        self.assertCode("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.sql("PRAGMA user_version"), [(99,)])

    def test_unrecognized_schema(self):
        self.sql("ALTER TABLE investigation_jobs ADD COLUMN unknown TEXT")
        self.assertCode("JOB_STORAGE_FAILURE", jobs.initialize_job_database)

    def test_invalid_legacy_payload_preserved(self):
        self.populate()
        self.sql("UPDATE investigation_jobs SET request='changed' WHERE status='queued'")
        before = self.contents()
        self.assertCode("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.contents(), before)

    def test_unknown_history_schema(self):
        self.sql("ALTER TABLE investigations ADD COLUMN unknown TEXT")
        self.assertCode("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.sql("PRAGMA user_version"), [(0,)])

    def test_unknown_index(self):
        self.sql("CREATE INDEX custom ON investigation_jobs(status)")
        self.assertCode("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.sql("PRAGMA user_version"), [(0,)])

    def test_old_queue_requires_explicit_initialization(self):
        self.assertCode("JOB_STORAGE_FAILURE", jobs.submit_job, "example")
        self.assertEqual(self.sql("SELECT COUNT(*) FROM investigation_jobs"), [(0,)])
