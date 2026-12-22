"""Exercise storage boundaries using isolated installations only."""

import os
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from src import alert_repository, audit_logger, investigation_repository as history
from src import job_repository as jobs
from src.api import create_app
from src.deployment import ConfigurationError, configured_storage, provision_storage, runtime_path
from tests.fixtures.investigation_jobs import investigation_snapshot


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.demo = self.base / "demo"
        self.protected = self.base / "protected"
        for root, profile in ((self.demo, "legacy_demo"), (self.protected, "analyst")):
            root.mkdir(mode=0o700)
            provision_storage(profile, root)
        self.enterContext(patch.dict(os.environ, {
            "ABI_API_PROFILE": "legacy_demo", "ABI_STORAGE_ROOT": str(self.demo),
        }))
        os.environ.pop("ABI_PRINCIPALS_FILE", None)

    def test_same_nested_wrong_and_unmarked_roots_are_refused(self):
        with self.assertRaises(ConfigurationError):
            provision_storage("analyst", self.demo)
        nested = self.protected / "nested"
        nested.mkdir(mode=0o700)
        with self.assertRaises(ConfigurationError):
            provision_storage("legacy_demo", nested)
        for root in (self.protected, self.base, ".", self.demo / ".." / "protected"):
            with patch.dict(os.environ, ABI_STORAGE_ROOT=str(root)):
                with self.assertRaises(ConfigurationError):
                    create_app()
        with patch.dict(os.environ, ABI_API_PROFILE="analyst"):
            with self.assertRaises(ConfigurationError):
                configured_storage()

    def test_real_paths_and_post_start_profile_change(self):
        history.initialize_investigation_database()
        alert_repository.initialize_alert_database()
        app = create_app()
        with patch.dict(os.environ, ABI_API_PROFILE="analyst", ABI_STORAGE_ROOT=str(self.protected)):
            self.assertEqual(history.database_path(), self.protected / "data/investigations.db")
            self.assertEqual(runtime_path(alert_repository.ALERT_DATABASE_PATH),
                             self.protected / "data/alerts.db")
            for relative in ("logs/investigations.jsonl", "logs/api-security.jsonl",
                             "data/investigations.db.worker.lock", "data/alerts.db-wal"):
                path = Path(relative)
                self.assertEqual(runtime_path(self.protected / path, path.parent.name),
                                 self.protected / path)
            with self.assertRaises(ConfigurationError):
                runtime_path(self.demo / "data/alerts.db")
            history.initialize_investigation_database()
            key = str(uuid4())
            history.save_investigation(investigation_snapshot({"investigation_id": key}))
            audit_logger.write_audit_event(key, "investigation_started", status="started")
            with TestClient(app) as client:
                self.assertEqual(client.get("/api/v1/investigations").json()["total"], 0)
                self.assertEqual(client.get("/api/v1/investigations/" + key).status_code, 404)
                self.assertEqual(client.get("/api/v1/dashboard/investigations").json()
                                 ["total_investigations"], 0)
        self.assertFalse((self.demo / "logs/investigations.jsonl").exists())
        self.assertTrue((self.protected / "logs/investigations.jsonl").is_file())
        os.environ["ABI_STORAGE_ROOT"] = str(self.protected)
        with self.assertRaises(ConfigurationError):
            create_app()

    def test_recheck_hard_links_including_sidecars_and_log_locks(self):
        app = create_app()
        for name in ("data/investigations.db", "data/alerts.db", "data/investigations.db-wal",
                     "data/investigations.db-shm", "data/alerts.db-journal",
                     "data/investigations.db.worker.lock", "logs/investigations.jsonl",
                     "logs/investigations.jsonl.lock", "logs/api-security.jsonl"):
            with self.subTest(name=name):
                target = self.protected / name
                target.write_bytes(b"PRIVATE")
                alias = self.demo / name
                alias.hardlink_to(target)
                try:
                    with self.assertRaises(ConfigurationError):
                        configured_storage()
                    with TestClient(app) as client:
                        self.assertEqual(client.get("/api/v1/alerts").status_code, 503)
                        self.assertEqual(client.get("/api/v1/health").status_code, 200)
                    self.assertEqual(target.read_bytes(), b"PRIVATE")
                finally:
                    alias.unlink()

    def test_directory_alias_rejected(self):
        alias = self.base / "alias"
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(self.demo), str(alias))
        else:
            alias.symlink_to(self.demo, target_is_directory=True)
        with patch.dict(os.environ, ABI_STORAGE_ROOT=str(alias)):
            with self.assertRaises(ConfigurationError):
                configured_storage()

    def test_protected_schema_guard_survives_version_spoofing(self):
        jobs.initialize_job_database()
        path = history.database_path()
        with TestClient(create_app()) as client:
            self.assertEqual(client.get("/api/v1/investigations").status_code, 200)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("ALTER TABLE investigation_jobs ADD COLUMN submitted_by TEXT")
            for version in (0, 2, 3, 99):
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute(f"PRAGMA user_version={version}")
                for route in ("investigations", "investigations/" + str(uuid4()),
                              "dashboard/investigations"):
                    self.assertEqual(client.get("/api/v1/" + route).status_code, 503)
