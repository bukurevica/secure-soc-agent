import sqlite3
import unittest

from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from src.investigation_repository import (
    _connect_read_only,
    initialize_investigation_database,
    save_investigation,
    get_investigation_by_id,
    list_investigations,
)


class InvestigationRepositoryTests(unittest.TestCase):

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        self.database = (
            Path(self.directory.name) / "investigations.db"
        )

        self.patcher = patch(
            "src.investigation_repository.INVESTIGATION_DATABASE_PATH",
            self.database,
        )

        self.patcher.start()
        self.addCleanup(self.patcher.stop)

        initialize_investigation_database()

        self.investigation_id = str(uuid4())

        self.investigation = {
            "investigation_id": self.investigation_id,
            "verdict": "ESCALATE_TO_TIER_2",
            "report": (
                "VERDICT: ESCALATE_TO_TIER_2\n\n"
                "CONFIDENCE: HIGH\n\n"
                "SUMMARY:\n"
                "Suspicious authentication activity detected."
            ),
            "duration_ms": 8838,
            "timeline": [
                {
                    "event_id": "EVT-000052",
                    "timestamp": "2026-11-24T10:15:00Z",
                    "event_type": "authentication",
                    "source": "windows_security",
                    "source_event_id": "4625",
                    "severity": "low",
                    "host": "WS-104",
                    "user": "a.hassan",
                    "action": "logon",
                    "outcome": "failure",
                }
            ],
            "audit_entries": [
                {
                    "tool": "search_security_events",
                    "arguments": {
                        "host": "WS-104",
                        "text_contains": "SENSITIVE_TEST_VALUE",
                    },
                    "call_id": "test-call",
                }
            ],
        }

    def test_database_created(self):
        self.assertTrue(self.database.exists())

    def test_history_connection_rejects_writes(self):
        with closing(_connect_read_only()) as connection:
            with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
                connection.execute(
                    "UPDATE investigations SET report = report WHERE 0"
                )

    def test_save_investigation(self):
        self.assertTrue(
            save_investigation(self.investigation)
        )

    def test_duplicate_investigation_rejected(self):
        save_investigation(self.investigation)

        self.assertFalse(
            save_investigation(self.investigation)
        )

        self.assertEqual(list_investigations()["total"], 1)

    def test_existing_report_preserved(self):
        save_investigation(self.investigation)

        original = self.investigation["report"]

        self.investigation["report"] += "\nModified report."

        save_investigation(self.investigation)

        stored = get_investigation_by_id(
            self.investigation_id
        )

        self.assertEqual(stored["report"], original)

    def test_complete_investigation_retrieval(self):
        save_investigation(self.investigation)

        stored = get_investigation_by_id(
            self.investigation_id
        )

        self.assertEqual(
            stored["investigation_id"],
            self.investigation_id,
        )
        self.assertEqual(stored["event_count"], 1)
        self.assertEqual(stored["tool_call_count"], 1)
        self.assertEqual(stored["duration_ms"], 8838)
        self.assertEqual(stored["verdict"], "ESCALATE_TO_TIER_2")
        self.assertEqual(
            stored["report"],
            self.investigation["report"],
        )

    def test_unknown_investigation_returns_none(self):
        self.assertIsNone(
            get_investigation_by_id(str(uuid4()))
        )

    def test_invalid_uuid_rejected(self):
        self.investigation["investigation_id"] = "invalid"

        with self.assertRaises(ValueError):
            save_investigation(self.investigation)

    def test_invalid_verdict_rejected(self):
        self.investigation["verdict"] = "UNKNOWN"

        with self.assertRaises(ValueError):
            save_investigation(self.investigation)

    def test_conflicting_verdict_rejected(self):
        self.investigation["verdict"] = "CLOSE_AS_BENIGN"

        with self.assertRaises(ValueError):
            save_investigation(self.investigation)

    def test_empty_report_rejected(self):
        self.investigation["report"] = ""

        with self.assertRaises(ValueError):
            save_investigation(self.investigation)

    def test_negative_duration_rejected(self):
        self.investigation["duration_ms"] = -1

        with self.assertRaises(ValueError):
            save_investigation(self.investigation)

    def test_boolean_duration_rejected(self):
        self.investigation["duration_ms"] = True

        with self.assertRaises(ValueError):
            save_investigation(self.investigation)

    def test_unapproved_tool_rejected(self):
        self.investigation["audit_entries"][0]["tool"] = (
            "unapproved_tool"
        )

        with self.assertRaises(ValueError):
            save_investigation(self.investigation)

    def test_raw_tool_arguments_excluded(self):
        save_investigation(self.investigation)

        stored = get_investigation_by_id(
            self.investigation_id
        )

        self.assertNotIn("SENSITIVE_TEST_VALUE", str(stored))
        self.assertNotIn("arguments", stored["tools"][0])

    def test_raw_evidence_fields_excluded(self):
        event = self.investigation["timeline"][0]

        event["command_line"] = "SENSITIVE_COMMAND"
        event["message"] = "SENSITIVE_MESSAGE"
        event["ground_truth"] = "SENSITIVE_LABEL"

        save_investigation(self.investigation)

        stored = get_investigation_by_id(
            self.investigation_id
        )

        timeline = stored["timeline"][0]

        self.assertNotIn("command_line", timeline)
        self.assertNotIn("message", timeline)
        self.assertNotIn("ground_truth", timeline)

    def test_duplicate_evidence_rejected(self):
        event = self.investigation["timeline"][0]

        self.investigation["timeline"].append(event.copy())

        with self.assertRaises(ValueError):
            save_investigation(self.investigation)

    def test_empty_investigation_history(self):
        result = list_investigations()

        self.assertEqual(result["total"], 0)
        self.assertEqual(result["investigations"], [])
        self.assertFalse(result["has_more"])

    def test_verdict_filter(self):
        save_investigation(self.investigation)

        result = list_investigations(
            verdict="ESCALATE_TO_TIER_2"
        )

        self.assertEqual(result["total"], 1)

        result = list_investigations(
            verdict="CLOSE_AS_BENIGN"
        )

        self.assertEqual(result["total"], 0)

    def test_investigation_pagination(self):
        for _ in range(5):
            self.investigation["investigation_id"] = str(uuid4())
            save_investigation(self.investigation)

        result = list_investigations(limit=2)

        self.assertEqual(result["total"], 5)
        self.assertEqual(result["count"], 2)
        self.assertTrue(result["has_more"])

        final_page = list_investigations(limit=2, offset=4)

        self.assertEqual(final_page["count"], 1)
        self.assertFalse(final_page["has_more"])

    def test_excessive_page_size_rejected(self):
        with self.assertRaises(ValueError):
            list_investigations(limit=101)

    def test_summary_excludes_full_report(self):
        save_investigation(self.investigation)

        result = list_investigations()

        summary = result["investigations"][0]

        self.assertNotIn("report", summary)
        self.assertNotIn("timeline_json", summary)
        self.assertNotIn("tools_json", summary)


if __name__ == "__main__":
    unittest.main()