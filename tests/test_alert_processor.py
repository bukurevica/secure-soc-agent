import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.alert_processor import (
    load_audit_events,
    generate_alerts,
    process_audit_log,
)

from src.alert_repository import (
    search_alerts,
    get_alert_history,
    update_alert_status,
)


class AlertProcessorTests(unittest.TestCase):

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        directory = Path(self.directory.name)

        self.database = directory / "test_alerts.db"
        self.log_path = directory / "test_audit.jsonl"

        self.patcher = patch(
            "src.alert_repository.ALERT_DATABASE_PATH",
            self.database,
        )

        self.patcher.start()
        self.addCleanup(self.patcher.stop)

        self.event = {
            "timestamp": "2026-12-20T10:00:00+00:00",
            "investigation_id": "test-investigation",
            "event_type": "policy_enforced",
            "status": "denied",
            "metadata": {
                "original_verdict": "CLOSE_AS_BENIGN",
                "verdict": "INSUFFICIENT_EVIDENCE",
                "missing_anchor_count": 1,
                "policy_overridden": True,
            },
        }

    def write_events(self, events):
        with self.log_path.open("w", encoding="utf-8") as file:
            for event in events:
                file.write(json.dumps(event) + "\n")

    def test_valid_audit_log_loading(self):
        self.write_events([self.event])

        events, invalid = load_audit_events(self.log_path)

        self.assertEqual(len(events), 1)
        self.assertEqual(invalid, 0)

    def test_missing_log_file(self):
        with self.assertRaises(FileNotFoundError):
            load_audit_events(self.log_path)

    def test_empty_log_file(self):
        self.write_events([])

        summary = process_audit_log(self.log_path)

        self.assertEqual(summary["events_processed"], 0)
        self.assertEqual(summary["alerts_generated"], 0)

    def test_malformed_json_is_skipped(self):
        self.log_path.write_text(
            "invalid json\n" + json.dumps(self.event) + "\n",
            encoding="utf-8",
        )

        events, invalid = load_audit_events(self.log_path)

        self.assertEqual(len(events), 1)
        self.assertEqual(invalid, 1)

    def test_missing_required_fields(self):
        self.write_events([{"status": "success"}])

        events, invalid = load_audit_events(self.log_path)

        self.assertEqual(len(events), 0)
        self.assertEqual(invalid, 1)

    def test_invalid_timestamp(self):
        self.event["timestamp"] = "invalid"

        self.write_events([self.event])

        events, invalid = load_audit_events(self.log_path)

        self.assertEqual(len(events), 0)
        self.assertEqual(invalid, 1)

    def test_invalid_metadata(self):
        self.event["metadata"] = "invalid"

        self.write_events([self.event])

        events, invalid = load_audit_events(self.log_path)

        self.assertEqual(len(events), 0)
        self.assertEqual(invalid, 1)

    def test_invalid_lines_count_once_and_do_not_interrupt_the_batch(self):
        valid = json.dumps(self.event).encode()
        bad = json.dumps(dict(self.event, timestamp="bad", investigation_id="case three")).encode()
        self.log_path.write_bytes(b"\n".join([valid, b" ", b"\xff", bad, b"{", valid]))
        result = process_audit_log(self.log_path)
        self.assertEqual(result["invalid_records"], 3)
        self.assertEqual(result["events_processed"], 2)
        self.assertEqual(result["alerts_inserted"], 1)
        self.assertEqual(result["duplicates_skipped"], 1)

    def test_single_event_detection(self):
        alerts = generate_alerts([self.event])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-001")

    def test_complete_processing_pipeline(self):
        self.write_events([self.event])

        summary = process_audit_log(self.log_path)

        self.assertEqual(summary["events_processed"], 1)
        self.assertEqual(summary["alerts_generated"], 1)
        self.assertEqual(summary["alerts_inserted"], 1)
        self.assertEqual(summary["duplicates_skipped"], 0)
        self.assertEqual(search_alerts()["total"], 1)

    def test_duplicate_processing_is_safe(self):
        self.write_events([self.event])

        process_audit_log(self.log_path)
        summary = process_audit_log(self.log_path)

        self.assertEqual(summary["alerts_inserted"], 0)
        self.assertEqual(summary["duplicates_skipped"], 1)
        self.assertEqual(search_alerts()["total"], 1)

    def test_duplicate_processing_preserves_history(self):
        self.write_events([self.event])

        process_audit_log(self.log_path)
        process_audit_log(self.log_path)

        alert_id = search_alerts()["alerts"][0]["alert_id"]

        self.assertEqual(len(get_alert_history(alert_id)), 1)

    def test_reprocessing_preserves_analyst_decision(self):
        self.write_events([self.event])

        process_audit_log(self.log_path)

        alert_id = search_alerts()["alerts"][0]["alert_id"]

        update_alert_status(alert_id, "acknowledged")
        update_alert_status(alert_id, "investigating")
        update_alert_status(alert_id, "closed", "Resolved.")

        process_audit_log(self.log_path)

        alert = search_alerts()["alerts"][0]

        self.assertEqual(alert["status"], "closed")
        self.assertEqual(len(get_alert_history(alert_id)), 4)

    def test_stateful_detection_pipeline(self):
        events = []

        for index in range(3):
            events.append({
                "timestamp": (
                    f"2026-12-20T10:0{index}:00+00:00"
                ),
                "investigation_id": "test-investigation",
                "event_type": "tool_failed",
                "status": "failure",
                "metadata": {
                    "tool_call_id": f"call-{index}",
                    "tool_name": "search_security_events",
                },
            })

        self.write_events(events)

        summary = process_audit_log(self.log_path)

        self.assertEqual(summary["alerts_inserted"], 1)
        self.assertEqual(summary["rule_counts"]["AI-003"], 1)

    def test_multiple_detection_rules(self):
        second_event = {
            "timestamp": "2026-12-20T10:01:00+00:00",
            "investigation_id": "test-investigation",
            "event_type": "investigation_failed",
            "status": "failure",
            "metadata": {
                "error_code": "INVALID_EVIDENCE",
            },
        }

        self.write_events([self.event, second_event])

        summary = process_audit_log(self.log_path)

        self.assertEqual(summary["alerts_inserted"], 2)
        self.assertEqual(summary["rule_counts"]["AI-001"], 1)
        self.assertEqual(summary["rule_counts"]["AI-008"], 1)

    def test_normal_activity_generates_no_alerts(self):
        event = {
            "timestamp": "2026-12-20T10:00:00+00:00",
            "investigation_id": "normal-investigation",
            "event_type": "investigation_completed",
            "status": "success",
            "metadata": {
                "verdict": "CLOSE_AS_BENIGN",
            },
        }

        self.write_events([event])

        summary = process_audit_log(self.log_path)

        self.assertEqual(summary["alerts_generated"], 0)
        self.assertEqual(summary["alerts_inserted"], 0)


if __name__ == "__main__":
    unittest.main()