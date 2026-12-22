"""Isolated, disposable analyst installations for the gated route tests."""

import json
import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from src import job_repository as jobs
from src.api import create_app
from src.deployment import provision_storage
from src.job_api import router
from tests.test_api_auth import synthetic, verifier


JOBS = "/api/v1/jobs"
HISTORY = "/api/v1/investigations"
METRICS = "/api/v1/dashboard/investigations"


def headers(index, key=None):
    result = {"Authorization": "Bearer " + synthetic(index)}
    if key is not None:
        result["Idempotency-Key"] = key
    return result


class AnalystFixture(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = base / "private"
        self.root.mkdir(mode=0o700)
        provision_storage("analyst", self.root)
        self.registry = base / "registry.json"
        self.entries = []
        self.ids = {}
        for i in (1, 3, 4, 5, 6, 7, 8, 9):
            principal = self.ids[i] = str(uuid4())
            permissions = ["jobs:read"]
            if i != 4:
                permissions += ["jobs:submit", "results:read"]
            self.entries.append(dict(principal_id=principal, permissions=permissions, enabled=True,
                                     credentials=[verifier(i), verifier(2)] if i == 1 else [verifier(i)]))
        self.ids[2] = self.ids[1]
        self.save_registry()
        self.enterContext(patch.dict(os.environ, ABI_API_PROFILE="analyst",
                                     ABI_STORAGE_ROOT=str(self.root), ABI_PRINCIPALS_FILE=str(self.registry)))
        self.path = self.root / "data/investigations.db"
        self.operational = self.root / "logs/investigations.jsonl"
        self.security = self.root / "logs/api-security.jsonl"
        jobs._prepare_queue()
        jobs.upgrade_job_ownership()
        self.restart()

    def save_registry(self):
        self.registry.write_text(json.dumps({"principals": self.entries}), encoding="utf-8")
        self.registry.chmod(0o600)

    def restart(self):
        self.app = create_app()
        self.assertEqual(self.app.state.storage.profile, "analyst")
        self.assertEqual(self.app.state.storage.root, self.root)
        self.app.include_router(router)
        self.client = self.enterContext(TestClient(
            self.app, base_url="https://127.0.0.1", client=("127.0.0.1", 12345),
        ))

    def post(self, key="same-key", text="PRIVATE-prompt", user=1):
        return self.client.post(JOBS, headers=headers(user, key), json={"request": text})

    def get(self, path, user=1):
        return self.client.get(path, headers=headers(user))

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(statement, args)]

    def rows(self):
        return self.sql("SELECT * FROM investigation_jobs ORDER BY sequence")

    @staticmethod
    def events(path):
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def race(self, calls):
        gate = Barrier(len(calls))

        def send(args):
            gate.wait(timeout=10)
            return self.post(*args)

        with ThreadPoolExecutor(len(calls)) as pool:
            return list(pool.map(send, calls))
