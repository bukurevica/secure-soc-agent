import json
import unittest

from types import SimpleNamespace

from src.evidence_processor import (
    build_evidence_timeline,
    format_evidence_timeline,
    validate_evidence_event,
)
from src.investigation_errors import InvestigationError


class EvidenceProcessorTests(unittest.TestCase):

    def setUp(self):
        self.event = {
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

    def create_message(self, events):
        return SimpleNamespace(
            type="tool",
            status="success",
            content=json.dumps({
                "ok": True,
                "events": events,
            }),
        )

    def test_valid_event_is_accepted(self):
        validate_evidence_event(self.event)

    def test_invalid_event_id_is_rejected(self):
        self.event["event_id"] = "INVALID"

        with self.assertRaises(InvestigationError):
            validate_evidence_event(self.event)

    def test_missing_timestamp_is_rejected(self):
        del self.event["timestamp"]

        with self.assertRaises(InvestigationError):
            validate_evidence_event(self.event)

    def test_invalid_timestamp_is_rejected(self):
        self.event["timestamp"] = "invalid-date"

        with self.assertRaises(InvestigationError):
            validate_evidence_event(self.event)

    def test_timestamp_without_timezone_is_rejected(self):
        self.event["timestamp"] = "2026-11-24T10:15:00"

        with self.assertRaises(InvestigationError):
            validate_evidence_event(self.event)

    def test_missing_required_field_is_rejected(self):
        del self.event["event_type"]

        with self.assertRaises(InvestigationError):
            validate_evidence_event(self.event)

    def test_duplicate_events_are_removed(self):
        messages = [
            self.create_message([self.event]),
            self.create_message([self.event]),
        ]

        timeline = build_evidence_timeline(messages)

        self.assertEqual(len(timeline), 1)

    def test_events_are_sorted_chronologically(self):
        earlier_event = {
            **self.event,
            "event_id": "EVT-000042",
            "timestamp": "2026-11-24T10:00:00Z",
        }

        messages = [
            self.create_message([self.event, earlier_event])
        ]

        timeline = build_evidence_timeline(messages)

        self.assertEqual(timeline[0]["event_id"], "EVT-000042")
        self.assertEqual(timeline[1]["event_id"], "EVT-000052")

    def test_same_timestamp_preserves_event_identity(self):
        powershell_event = {
            **self.event,
            "event_id": "EVT-000054",
            "event_type": "powershell_execution",
            "source": "powershell",
            "source_event_id": "4104",
            "action": "execute_script",
            "outcome": "success",
        }

        messages = [
            self.create_message([
                powershell_event,
                self.event,
            ])
        ]

        timeline = build_evidence_timeline(messages)

        self.assertEqual(len(timeline), 2)

        self.assertEqual(
            timeline[0]["event_type"],
            "authentication",
        )
        self.assertEqual(
            timeline[0]["source_event_id"],
            "4625",
        )
        self.assertEqual(
            timeline[1]["event_type"],
            "powershell_execution",
        )
        self.assertEqual(
            timeline[1]["source_event_id"],
            "4104",
        )

    def test_raw_event_content_is_excluded(self):
        self.event["message"] = "Untrusted event content"
        self.event["command_line"] = "Synthetic command"

        timeline = build_evidence_timeline(
            [self.create_message([self.event])]
        )

        self.assertNotIn("message", timeline[0])
        self.assertNotIn("command_line", timeline[0])

    def test_empty_timeline(self):
        self.assertEqual(build_evidence_timeline([]), [])

    def test_empty_timeline_formatting(self):
        self.assertEqual(
            format_evidence_timeline([]),
            "No security events were retrieved.",
        )


if __name__ == "__main__":
    unittest.main()