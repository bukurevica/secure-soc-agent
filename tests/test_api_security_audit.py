"""Private disposable installations, including real process coordination."""

import json
import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import UUID, uuid4

from src import api_security_audit as audit
from src.alert_processor import load_audit_events
from src.api_auth import PERMISSIONS, Principal
from src.deployment import configured_storage, provision_storage
from src.file_lock import try_lock


def write_reads(count):
    stream = audit.SecurityAudit(configured_storage())
    user = Principal(str(uuid4()), PERMISSIONS)
    for _ in range(count):
        stream.record("api_read", "status", str(uuid4()), "disclosure",
                      principal=user, object_id=str(uuid4()))


class SecurityAuditTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        provision_storage("analyst", self.root)
        self.enterContext(patch.dict(os.environ, ABI_API_PROFILE="analyst", ABI_STORAGE_ROOT=str(self.root)))
        self.now = 0
        self.stream = audit.SecurityAudit(configured_storage(), clock=lambda: self.now)
        self.path = self.root / "logs/api-security.jsonl"
        self.user = Principal(str(uuid4()), PERMISSIONS)
        self.reference = str(uuid4())

    def records(self):
        return [json.loads(line) for line in self.path.read_bytes().splitlines()]

    def read(self):
        self.stream.record("api_read", "history", str(uuid4()), "disclosure", principal=self.user)

    def test_shapes_and_stream_separation(self):
        cases = (
            ("api_authentication_failed", "list", "credentials", False),
            ("api_access_denied", "status", "invisible", False),
            ("api_request_invalid", "submit", "invalid", False),
            ("api_rate_limited", "list", "attempt", False),
            ("job_submission_requested", "submit", "intent", False),
            ("job_submission_accepted", "submit", "created", True),
            ("job_submission_replayed", "submit", "replay", True),
            ("job_submission_conflict", "submit", "conflict", False),
            ("job_capacity_denied", "submit", "queue", False),
            ("job_cancel_requested", "cancel", "intent", False),
            ("job_cancel_resolved", "cancel", "still_pending", True),
            ("job_transition_denied", "cancel", "terminal", False),
            ("investigation_result_access", "result", "disclosure", True),
            ("investigation_result_access", "detail", "disclosure", True),
            ("api_read", "list", "disclosure", False),
            ("api_read", "history", "disclosure", False),
            ("api_read", "metrics", "disclosure", False),
            ("api_read", "status", "disclosure", True),
            ("api_operation_failed", "result", "storage", False),
        )
        for name, action, reason, reference in cases:
            self.stream.record(name, action, str(uuid4()), reason,
                               principal=self.user if reason != "credentials" else None,
                               object_id=self.reference if reference else None, duration_ms=0)
        records = self.records()
        self.assertEqual(len(records), len(cases))
        for record, (name, action, reason, reference) in zip(records, cases):
            self.assertEqual((record["event_type"], record["action"], record["reason"]),
                             (name, action, reason))
            self.assertEqual(UUID(record["event_id"]).version, 4)
            self.assertTrue(record["timestamp"].endswith("+00:00"))
            self.assertEqual("principal_id" in record, reason != "credentials")
            self.assertEqual(self.reference in record.values(), reference)
        self.assertNotIn("investigation_id", records[0])
        with self.assertRaises(FileNotFoundError):
            load_audit_events()
        self.assertFalse((self.path.parent / "investigations.jsonl").exists())

    def test_forbidden_metadata_and_unauthorized_references(self):
        params = dict(name="api_access_denied", action="status", request_id=str(uuid4()),
                      reason="invisible", principal=self.user)
        for extra in (dict(principal="PRIVATE"), dict(reason="PRIVATE"), dict(name="PRIVATE"),
                      dict(action="PRIVATE"), dict(duration_ms=True), dict(duration_ms=-1),
                      dict(request_id="PRIVATE"), dict(object_id=self.reference), dict(token="PRIVATE"),
                      dict(name="api_authentication_failed", reason="credentials"),
                      dict(name="api_read", reason="disclosure"), dict(owner="PRIVATE")):
            with self.assertRaises((ValueError, TypeError)):
                self.stream.record(**{**params, **extra})
        self.assertFalse(self.path.exists())

    def test_flood_aggregation_and_disclosures(self):
        def reject():
            self.stream.record("api_authentication_failed", "submit", str(uuid4()), "credentials")
            self.stream.record("api_request_invalid", "status", str(uuid4()), "invalid",
                               principal=self.user)

        for _ in range(101):
            reject()
        self.assertEqual(len(self.records()), 2)
        self.now = 60
        reject()
        self.assertEqual([r["suppressed"] for r in self.records()[2:]], [100, 100])
        self.assertEqual(len(self.stream._windows), 2)
        for _ in range(3):
            self.read()
            self.stream.record("job_submission_accepted", "submit", str(uuid4()), "created",
                               principal=self.user, object_id=str(uuid4()))
        self.assertEqual(len(self.records()), 10)

    def test_contention_timeout_releases_thread_and_file_locks(self):
        with patch.object(audit, "LOCK_SECONDS", 0.03):
            with audit._writer, self.assertRaises(audit.AuditUnavailable):
                self.read()
            with self.path.with_suffix(".jsonl.lock").open("a+b") as handle:
                self.assertTrue(try_lock(handle))
                with self.assertRaises(audit.AuditUnavailable):
                    self.read()
        with patch.object(os, "fsync", side_effect=OSError("PRIVATE")):
            with self.assertRaises(audit.AuditUnavailable):
                self.read()
        self.read()
        self.assertEqual(len(self.records()), 2)
        self.assertNotIn(b"PRIVATE", self.path.read_bytes())

    def test_cross_process_lock_timeout_and_recovery(self):
        script = """
from pathlib import Path
import sys
from src.file_lock import try_lock
with Path(sys.argv[1]).open("a+b") as handle:
    assert try_lock(handle)
    print("locked", flush=True)
    sys.stdin.readline()
"""
        lock = self.path.with_suffix(".jsonl.lock")
        with subprocess.Popen([sys.executable, "-B", "-c", script, str(lock)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            try:
                self.assertEqual(child.stdout.readline().strip(), b"locked")
                with patch.object(audit, "LOCK_SECONDS", 0.05), self.assertRaises(audit.AuditUnavailable):
                    self.read()
                self.assertFalse(self.path.exists())
            finally:
                child.communicate(b"release\n", timeout=10)
        self.read()
        self.assertEqual(len(self.records()), 1)

    def test_unwritable_destination_and_incomplete_tail(self):
        self.path.mkdir()
        with self.assertRaises(audit.AuditUnavailable):
            self.read()
        self.path.rmdir()
        self.path.write_bytes(b'{"partial"')
        with self.assertRaises(audit.AuditUnavailable):
            self.read()
        self.assertEqual(self.path.read_bytes(), b'{"partial"')

    def test_demo_storage_refused(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        provision_storage("legacy_demo", root)
        with patch.dict(os.environ, ABI_API_PROFILE="legacy_demo", ABI_STORAGE_ROOT=str(root)):
            self.stream = audit.SecurityAudit(configured_storage())
            with self.assertRaises(audit.AuditUnavailable):
                self.read()
        self.assertFalse((root / "logs/api-security.jsonl").exists())

    def test_process_and_thread_appends_keep_all_records(self):
        script = "from tests.test_api_security_audit import write_reads; write_reads(8)"
        processes = [self.enterContext(subprocess.Popen([sys.executable, "-B", "-c", script]))
                     for _ in range(2)]
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(write_reads, [5]*4))
        for process in processes:
            self.assertEqual(process.wait(timeout=20), 0)
        records = self.records()
        self.assertEqual(len(records), 36)
        self.assertEqual(len({row["event_id"] for row in records}), 36)
        self.assertEqual(len({row["request_id"] for row in records}), 36)
