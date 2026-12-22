"""Authenticated HTTP submissions against real temporary v3 queues."""

import asyncio
import io
import json
import sqlite3
from contextlib import closing, redirect_stderr
from unittest.mock import patch
from uuid import UUID

from src import audit_logger, job_repository as jobs
from src.file_lock import try_lock
from src.investigation_request import scoped_key_hash
from src.job_api_schemas import JobSummary
from tests.fixtures.analyst_api import AnalystFixture, JOBS, headers
from tests.fixtures.investigation_jobs import investigation_snapshot


class SubmissionTests(AnalystFixture):
    def test_creation_and_restart_replay(self):
        created = self.post(text="  PRIVATE-prompt  ")
        self.assertEqual(created.status_code, 202)
        row, = self.rows()
        self.assertEqual(row["submitted_by"], self.ids[1])
        self.assertEqual(row["request"], "PRIVATE-prompt")
        self.assertEqual(row["key_hash"], scoped_key_hash(self.ids[1], "same-key"))
        self.assertEqual(row["fingerprint"], jobs._digest("PRIVATE-prompt"))
        self.assertIsNone(row["owner"])
        self.assertEqual(row["attempt_count"], 0)
        self.assertNotEqual(row["job_id"], row["investigation_id"])
        self.assertEqual(created.json(), JobSummary.from_record(row).model_dump())
        self.restart()
        replay = self.post(user=2)
        self.assertEqual(replay.status_code, 200)
        self.assertEqual(created.json(), replay.json())
        self.assertEqual(self.rows(), [row])
        self.assertNotEqual(created.headers["x-request-id"], replay.headers["x-request-id"])
        for reply in (created, replay):
            self.assertEqual(reply.headers["location"], JOBS+"/"+row["job_id"])
            self.assertEqual(reply.headers["cache-control"], "no-store")
            self.assertEqual(UUID(reply.headers["x-request-id"]).version, 4)
        self.assertEqual([r["event_type"] for r in self.events(self.security)], [
            "job_submission_requested", "job_submission_accepted",
            "job_submission_requested", "job_submission_replayed",
        ])
        self.assertEqual([r["event_type"] for r in self.events(self.operational)], ["job_submitted"])
        for value in ("PRIVATE", "same-key", row["key_hash"], row["fingerprint"]):
            self.assertNotIn(value, self.security.read_text()+self.operational.read_text()+created.text)

    def test_rejected_before_admission(self):
        for response, code in (
            (self.client.post(JOBS), 401), (self.post(user=4), 403),
            (self.client.post(JOBS, headers=headers(1, "x"), json={"request": "x", "owner": "x"}), 422),
            (self.client.post(JOBS, headers=headers(1), json={"request": "x"}), 422),
            (self.client.post(JOBS, headers={**headers(1, "x"), "Content-Type": "application/json"},
                              content=b"{"), 400),
        ):
            self.assertEqual(response.status_code, code)
        self.assertEqual(self.rows(), [])
        self.assertFalse(self.operational.exists())
        self.assertNotIn("job_submission_requested", self.security.read_text())

    def test_scope_conflict_and_global_contention(self):
        self.assertEqual(self.post().status_code, 202)
        self.assertEqual(self.post(text="other").status_code, 409)
        self.assertEqual(self.post(user=3, text="other").status_code, 202)
        for user in (5, 6, 7, 8, 9):
            self.assertEqual(self.post(user=user).status_code, 202)
        replies = self.race([("second", "x", user) for user in (1, 3, 5, 6)])
        self.assertEqual(sorted(r.status_code for r in replies), [202, 429, 429, 429])
        self.assertEqual(len(self.rows()), 8)
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(self.post(text="different").status_code, 409)
        events = self.security.read_text()
        self.assertIn("job_submission_conflict", events)
        self.assertIn("job_capacity_denied", events)

    def test_concurrent_keys_and_individual_capacity(self):
        replies = self.race([("same-key", "PRIVATE-prompt", i) for i in (1, 2)*3])
        self.assertEqual(sorted(r.status_code for r in replies), [200]*5+[202])
        self.assertEqual(len({r.json()["job_id"] for r in replies}), 1)
        self.assertEqual(len(self.events(self.operational)), 1)
        replies = self.race([("x", "a"), ("x", "b"), ("x", "a"), ("x", "b")])
        self.assertEqual(sorted(r.status_code for r in replies), [200, 202, 409, 409])
        self.assertEqual(self.post("third").status_code, 429)
        self.assertEqual(len(self.rows()), 2)
        self.assertEqual(len(self.events(self.operational)), 2)

    def test_simultaneous_creation_window_and_replay(self):
        for i in range(5):
            jobs.cancel_job(self.post(str(i)).json()["job_id"])
        replies = self.race([("a", "x"), ("b", "x"), ("c", "x")])
        self.assertEqual(sorted(r.status_code for r in replies), [202, 429, 429])
        self.assertEqual(self.post("0").status_code, 200)
        self.assertEqual(len(self.rows()), 6)
        self.assertIn("api_rate_limited", self.security.read_text())

    def test_terminal_states_replay_without_restarting(self):
        for state in ("completed", "failed", "cancelled"):
            job = self.post(state).json()
            if state == "cancelled":
                jobs.cancel_job(job["job_id"])
            else:
                with jobs.worker_claim() as claim:
                    if state == "completed":
                        claim.complete(investigation_snapshot(jobs.get_job(job["job_id"])))
                    else:
                        claim.fail("MODEL_TIMEOUT")
            reply = self.post(state)
            self.assertEqual(reply.status_code, 200)
            self.assertEqual(reply.json()["status"], state)
            self.assertEqual(reply.json()["job_id"], job["job_id"])
        self.assertEqual(len(self.rows()), 3)
        self.assertEqual(len(self.sql("SELECT * FROM investigations")), 1)

    def test_missing_storage_and_locked_writer(self):
        with closing(sqlite3.connect(self.path)) as db, patch.object(jobs, "_SQLITE_TIMEOUT_SECONDS", 0.05):
            db.execute("BEGIN IMMEDIATE")
            self.assertEqual(self.post().status_code, 503)
        self.assertEqual(self.rows(), [])
        self.path.rename(self.path.with_name("offline.db"))
        self.assertEqual(self.post().status_code, 503)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.operational.exists())

    def test_projection_rollback_and_mandatory_intent(self):
        with patch.object(JobSummary, "from_record", side_effect=ValueError("PRIVATE")):
            self.assertEqual(self.post().status_code, 503)
        with patch.object(self.app.state.security_audit, "record", side_effect=OSError("PRIVATE")), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(self.post().status_code, 503)
        self.assertFalse(self.operational.exists())
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.sql("SELECT * FROM investigations"), [])

    def test_post_commit_and_replay_audit_failures(self):
        stream = self.app.state.security_audit
        append = stream.record

        def write(event, *args, **kwargs):
            with closing(sqlite3.connect(self.path, timeout=0)) as db:
                db.execute("BEGIN IMMEDIATE")
            if event != "job_submission_requested":
                raise OSError("PRIVATE")
            append(event, *args, **kwargs)

        with patch.object(stream, "record", side_effect=write), redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(self.post().status_code, 202)
            replay = self.post()
            self.assertEqual(replay.status_code, 503)
            self.assertNotIn("location", replay.headers)
            self.assertNotIn("PRIVATE", errors.getvalue())
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual(len(self.events(self.operational)), 1)

    def test_operational_audit_lock_does_not_hold_response(self):
        with redirect_stderr(io.StringIO()) as errors:
            with self.operational.with_suffix(".jsonl.lock").open("a+b") as handle:
                self.assertTrue(try_lock(handle))
                self.assertEqual(self.post().status_code, 202)
            with audit_logger._writer:
                self.assertEqual(self.post("second").status_code, 202)
        self.assertEqual(errors.getvalue().splitlines(), ["Job audit append failed."]*2)
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(len(self.rows()), 2)

    def test_disconnect_after_commit_recovers_by_same_key(self):
        async def disconnect():
            data = json.dumps({"request": "PRIVATE-prompt"}).encode()
            fields = {**headers(1, "same-key"), "Host": "127.0.0.1", "Content-Type": "application/json"}
            scope = dict(type="http", asgi={"version": "3.0", "spec_version": "2.4"},
                         method="POST", scheme="https", path=JOBS, raw_path=JOBS.encode(),
                         http_version="1.1", server=("127.0.0.1", 8000), client=("127.0.0.1", 1234),
                         headers=[(k.lower().encode(), v.encode()) for k, v in fields.items()],
                         query_string=b"")
            sent = []

            async def receive():
                return {"type": "http.request", "body": data, "more_body": False}

            async def send(message):
                sent.append(message["status"])
                raise ConnectionResetError("disconnected")

            await self.app(scope, receive, send)
            self.assertEqual(sent, [202])

        asyncio.run(disconnect())
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual(len(self.events(self.operational)), 1)
