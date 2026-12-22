"""Run the complete boundary with a synthetic handler on a separate app instance."""

import io
import json
import os
import sqlite3
import unittest
from contextlib import closing, redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from uuid import uuid4

from fastapi import Request
from fastapi.testclient import TestClient

from src.api import create_app
from src.api_auth import PERMISSIONS
from src.api_security_audit import AuditUnavailable
from src.deployment import provision_storage
from src.job_api_schemas import CancellationResponse, JobPage, JobResult, JobSummary
from src.job_api_security import protected_operation
from src.job_repository import JobError
from tests.test_api_auth import synthetic, verifier
from tests.test_job_api_schemas import CASE, DONE, JOB, PENDING, QUEUED, T3


def temporary_installation(root):
    storage = root / "private"
    storage.mkdir(mode=0o700)
    provision_storage("analyst", storage)
    registry = root / "registry.json"
    registry.write_text(json.dumps({"principals": [
        dict(principal_id=str(uuid4()), enabled=True, permissions=sorted(PERMISSIONS),
             credentials=[verifier(1), verifier(2)]),
        dict(principal_id=str(uuid4()), enabled=True, permissions=["jobs:read"],
             credentials=[verifier(3)]),
    ]}), encoding="utf-8")
    registry.chmod(0o600)
    return dict(ABI_API_PROFILE="analyst", ABI_STORAGE_ROOT=str(storage),
                ABI_PRINCIPALS_FILE=str(registry))


def with_probe(handler):
    app = create_app()

    @app.api_route("/probe/{action}/{job_id}", methods=["POST", "GET"])
    async def probe(request: Request, action: str):
        return await protected_operation(request, action, handler)

    return app


def auth(index=1):
    return {"Authorization": "Bearer " + synthetic(index)}


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, temporary_installation(self.root)))
        self.log = self.root / "private/logs/api-security.jsonl"
        self.handler = Mock(return_value=("created", JobSummary.from_record(QUEUED)))
        self.app = with_probe(self.handler)
        self.client = self.enterContext(TestClient(self.app, base_url="https://127.0.0.1",
                                                    client=("127.0.0.1", 4567)))
        self.stream = self.app.state.security_audit

    def submit(self, index=1, **kwargs):
        return self.client.post("/probe/submit/"+JOB,
                                headers={**auth(index), "Idempotency-Key": "PRIVATE-KEY",
                                         "X-Request-ID": "PRIVATE-ID"}, **kwargs)

    def status(self, job_id=JOB):
        return self.client.get("/probe/status/"+job_id, headers=auth())

    def events(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_submission_and_replay_without_sensitive_content(self):
        for reason, code, credential in (("created", 202, 1), ("replay", 200, 2)):
            self.handler.return_value = (reason, JobSummary.from_record(QUEUED))
            reply = self.submit(credential, json={"request": " PRIVATE-PROMPT "})
            self.assertEqual(reply.status_code, code)
            self.assertEqual(reply.headers["location"], "/api/v1/jobs/"+JOB)
            self.assertEqual(self.handler.call_args.args[0].submission.request, "PRIVATE-PROMPT")
            self.assertEqual(reply.headers["x-request-id"], self.events()[-1]["request_id"])
        self.assertEqual([event["event_type"] for event in self.events()], [
            "job_submission_requested", "job_submission_accepted",
            "job_submission_requested", "job_submission_replayed",
        ])
        self.assertEqual(len({event["principal_id"] for event in self.events()}), 1)
        self.assertEqual(len({event["request_id"] for event in self.events()}), 2)
        for value in ("PRIVATE", synthetic(1), synthetic(2), verifier(1)["sha256"], CASE):
            self.assertNotIn(value, self.log.read_text()+reply.text)

    def test_authentication_and_permission_before_body_or_lookup(self):
        with patch("src.job_api_requests._read", side_effect=AssertionError):
            response = self.client.post("/probe/submit/bad", content=b"PRIVATE")
            self.assertEqual(response.status_code, 401)
            self.assertEqual(self.submit(3, content=b"PRIVATE").status_code, 403)
            self.assertEqual(self.client.get("/probe/result/bad", headers=auth(3)).status_code, 403)
        self.handler.assert_not_called()
        self.assertNotIn("PRIVATE", self.log.read_text())
        self.assertNotIn("principal_id", self.events()[0])

    def test_failed_authentication_flood_does_not_block_valid_users(self):
        for i in range(121):
            response = self.client.get("/probe/status/"+JOB, headers=auth(i+10))
            self.assertEqual(response.status_code, 401 if i < 120 else 429)
        self.handler.return_value = ("disclosure", JobSummary.from_record(DONE))
        self.assertEqual(self.status().status_code, 200)
        self.assertEqual(len(self.events()), 3)
        self.assertEqual(len(self.app.state.attempts.buckets), 6)

    def test_malformed_conflict_replay_and_rotation_share_allowance(self):
        self.assertEqual(self.submit(content=b"PRIVATE").status_code, 415)
        self.handler.side_effect = JobError("IDEMPOTENCY_CONFLICT")
        self.assertEqual(self.submit(json={"request": "PRIVATE"}).status_code, 409)
        self.handler.side_effect = None
        self.handler.return_value = ("replay", JobSummary.from_record(DONE))
        for _ in range(28):
            self.assertEqual(self.submit(2, json={"request": "PRIVATE"}).status_code, 200)
        denied = self.submit(json={"request": "PRIVATE"})
        self.assertEqual(denied.status_code, 429)
        self.assertIn("retry-after", denied.headers)
        self.handler.return_value = ("pending", CancellationResponse.from_record(PENDING))
        cancel = self.client.post("/probe/cancel/"+JOB, headers=auth())
        self.assertEqual(cancel.status_code, 202)
        self.assertNotIn("PRIVATE", self.log.read_text())

    def test_equivalent_object_misses_and_generic_capacity_failures(self):
        self.handler.side_effect = JobError("JOB_NOT_FOUND")
        for target in (JOB, str(uuid4())):
            reply = self.status(target)
            self.assertEqual(reply.status_code, 404)
            self.assertEqual(reply.json(), {"detail": "Job not found."})
            self.assertNotIn(target, self.log.read_text())
            self.assertNotIn("location", reply.headers)
        for code in ("QUEUE_FULL", "PRINCIPAL_FULL", "CREATION_LIMIT"):
            self.handler.side_effect = JobError(code)
            reply = self.submit(json={"request": "ok"})
            self.assertEqual(reply.status_code, 429)
            self.assertEqual(reply.json(), {"detail": "Request limit reached."})
            self.assertEqual(reply.headers["retry-after"], "10")

    def test_required_audit_prevents_mutations_and_disclosure(self):
        snapshot = dict(investigation_id=CASE, timestamp=T3, duration_ms=1,
                        report="VERDICT: CLOSE_AS_BENIGN\nPRIVATE", verdict="CLOSE_AS_BENIGN",
                        event_count=0, timeline=[], tools=[], tool_call_count=0)
        with (patch.object(self.stream, "record", side_effect=AuditUnavailable("PRIVATE")),
              redirect_stderr(io.StringIO()) as diagnostics):
            self.assertEqual(self.submit(json={"request": "ok"}).status_code, 503)
            self.assertEqual(self.client.post("/probe/cancel/"+JOB, headers=auth()).status_code, 503)
            self.handler.assert_not_called()
            self.handler.return_value = ("disclosure", JobResult.from_snapshot(DONE, snapshot))
            reply = self.client.get("/probe/result/"+JOB, headers=auth())
            self.assertEqual(reply.status_code, 503)
            self.assertNotIn("PRIVATE", reply.text)
            self.handler.return_value = ("disclosure", JobPage(jobs=[], limit=25, offset=0,
                                                              total=0, count=0, has_more=False))
            self.assertEqual(self.client.get("/probe/list/"+JOB, headers=auth()).status_code, 503)
            self.assertEqual(self.client.get("/probe/status/"+JOB).status_code, 401)
            self.assertEqual(self.submit(3, content=b"PRIVATE").status_code, 403)
            self.assertNotIn("PRIVATE", diagnostics.getvalue())
            self.assertEqual(diagnostics.getvalue().splitlines(), ["API security audit degraded."])

    def test_no_commit_requires_successful_disclosure_even_on_replay(self):
        self.handler.return_value = ("replay", JobSummary.from_record(DONE))
        with (patch.object(self.stream, "record", side_effect=[None, OSError("PRIVATE")]),
              redirect_stderr(io.StringIO())):
            reply = self.submit(json={"request": "ok"})
        self.assertEqual(reply.status_code, 503)
        self.assertNotIn(JOB, reply.text)
        self.assertNotIn("location", reply.headers)

    def test_post_commit_failure_does_not_repeat_transaction(self):
        path = self.root / "synthetic.db"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE example(value INT)")

        def transaction(command):
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("INSERT INTO example VALUES(1)")
            return "created", JobSummary.from_record(QUEUED)

        def audit(event, *args, **kwargs):
            with closing(sqlite3.connect(path, timeout=0)) as db, db:
                db.execute("BEGIN IMMEDIATE")
            if event == "job_submission_accepted":
                raise OSError("PRIVATE")

        self.handler.side_effect = transaction
        with (patch.object(self.stream, "record", side_effect=audit) as decision,
              redirect_stderr(io.StringIO()) as diagnostics):
            reply = self.submit(json={"request": "ok"})
            self.assertEqual(reply.status_code, 202)
            self.assertEqual(decision.call_count, 2)
            self.assertEqual(diagnostics.getvalue().strip(), "API security audit degraded.")
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT * FROM example").fetchall(), [(1,)])
        self.handler.assert_called_once()

    def test_sanitized_failures_and_no_raw_rows(self):
        self.handler.return_value = ("disclosure", dict(DONE, owner="PRIVATE"))
        self.assertEqual(self.status().status_code, 503)
        for error, status in ((JobError("JOB_STORAGE_FAILURE"), 503),
                              (ValueError("PRIVATE"), 503), (sqlite3.Error("PRIVATE"), 503),
                              (RuntimeError("PRIVATE"), 500)):
            self.handler.side_effect = error
            reply = self.status()
            self.assertEqual(reply.status_code, status)
            self.assertNotIn("PRIVATE", reply.text+self.log.read_text())
            self.assertEqual(reply.headers["cache-control"], "no-store")

    def test_probe_never_registered_on_fresh_application(self):
        self.assertEqual(list(create_app().openapi()["paths"]), ["/api/v1/health"])
