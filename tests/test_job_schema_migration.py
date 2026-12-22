import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from src import investigation_repository as history, job_repository as jobs, job_schema
from tests.fixtures.investigation_jobs import InvestigationJobTestCase, investigation_snapshot


class MigrationTests(InvestigationJobTestCase):
    def setUp(self):
        super().setUp()
        self.db = self.root / "legacy.db"
        self.enterContext(patch.object(history, "INVESTIGATION_DATABASE_PATH", self.db))
        with closing(sqlite3.connect(self.db)) as db:
            schema = Path(__file__).parent / "fixtures" / "legacy_investigation_jobs_schema.sql"
            db.executescript(schema.read_text(encoding="utf-8"))

    def populate_legacy_jobs(self):
        self.job_ids = {}
        for i, state in enumerate(("queued", "cancelled", "completed", "failed", "running", "queued")):
            job_id = str(uuid4())
            investigation_id = str(uuid4())
            self.job_ids[i] = job_id
            stamp = f"2026-01-01T0{5-i}:00:00.000000+00:00"
            active = state in ("queued", "running")
            started = state not in ("queued", "cancelled")
            self.sql("INSERT INTO investigation_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (i*3+1, job_id, investigation_id, state, stamp, stamp, stamp if started else None,
                      None if active else stamp, str(i) if active else None, jobs._digest(str(i)),
                      jobs._digest("key-"+str(i)), int(started),
                      str(uuid4()) if state == "running" else None,
                      "MODEL_TIMEOUT" if state == "failed" else None,
                      0 if started and not active else None))
            if state == "completed":
                history.save_investigation(investigation_snapshot({"investigation_id": investigation_id}))

    def read_migration_state(self):
        return (
            self.sql("SELECT " + job_schema._LEGACY_JOB_COLUMNS
                     + " FROM investigation_jobs ORDER BY sequence"),
            self.sql("SELECT * FROM investigations"),
            self.sql("SELECT name FROM sqlite_schema WHERE type='index' ORDER BY name"),
        )

    def test_exact_upgrade_repeat_and_fifo(self):
        self.populate_legacy_jobs()
        before = self.read_migration_state()
        for _ in range(2):
            jobs.initialize_job_database()
            self.assertEqual(self.read_migration_state(), before)
            self.assertEqual(self.sql("PRAGMA user_version"), [(2,)])
        for i, job_id in self.job_ids.items():
            self.assertEqual(jobs.submit_job(str(i), idempotency_key="key-"+str(i))["job_id"], job_id)
        for i in (0, 5):
            with jobs.worker_claim() as claim:
                self.assertEqual(claim.job_id, self.job_ids[i])
                claim.fail("MODEL_TIMEOUT")
        self.assertEqual(jobs.get_job(self.job_ids[4])["error_code"], "WORKER_INTERRUPTED")

    def test_rollback_after_replacement(self):
        self.populate_legacy_jobs()
        before = self.read_migration_state()
        schema = self.sql("SELECT name,sql FROM sqlite_schema ORDER BY name")
        with patch.object(job_schema, "_create_indexes", side_effect=sqlite3.OperationalError):
            self.assert_job_error("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.read_migration_state(), before)
        self.assertEqual(self.sql("SELECT name,sql FROM sqlite_schema ORDER BY name"), schema)
        self.assertEqual(self.sql("PRAGMA user_version"), [(0,)])

    def test_active_lock_prevents_migration(self):
        with jobs._worker_slot() as handle:
            self.assertIsNotNone(handle)
            self.assert_job_error("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.sql("PRAGMA user_version"), [(0,)])

    def test_unknown_version(self):
        self.sql("PRAGMA user_version=99")
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.sql("PRAGMA user_version"), [(99,)])

    def test_unrecognized_schema(self):
        self.sql("ALTER TABLE investigation_jobs ADD COLUMN unknown TEXT")
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.initialize_job_database)

    def test_invalid_legacy_payload_preserved(self):
        self.populate_legacy_jobs()
        self.sql("UPDATE investigation_jobs SET request='changed' WHERE status='queued'")
        before = self.read_migration_state()
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.read_migration_state(), before)

    def test_unknown_history_schema(self):
        self.sql("ALTER TABLE investigations ADD COLUMN unknown TEXT")
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.sql("PRAGMA user_version"), [(0,)])

    def test_unknown_index(self):
        self.sql("CREATE INDEX custom ON investigation_jobs(status)")
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.initialize_job_database)
        self.assertEqual(self.sql("PRAGMA user_version"), [(0,)])

    def test_old_queue_requires_explicit_initialization(self):
        self.assert_job_error("JOB_STORAGE_FAILURE", jobs.submit_job, "example")
        self.assertEqual(self.sql("SELECT COUNT(*) FROM investigation_jobs"), [(0,)])
