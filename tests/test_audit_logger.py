import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import UUID

from src.audit_logger import (
    generate_investigation_id,
    get_utc_timestamp,
    validate_metadata,
    write_audit_event,
)


class AuditLoggerTests(unittest.TestCase):

    def test_invalid_investigation_id_rejected_before_log_creation(self):
        with TemporaryDirectory() as root:
            folder = Path(root) / "logs"
            with patch("src.audit_logger.LOG_DIRECTORY", folder), patch(
                "src.audit_logger.AUDIT_LOG_PATH", folder / "audit.jsonl"
            ):
                with self.assertRaises(ValueError):
                    write_audit_event("case three", "request_rejected", status="denied")
            self.assertFalse(folder.exists())

    def test_investigation_id_is_valid_uuid(self):
        investigation_id = generate_investigation_id()

        self.assertEqual(UUID(investigation_id).version, 4)

    def test_investigation_ids_are_unique(self):
        first = generate_investigation_id()
        second = generate_investigation_id()

        self.assertNotEqual(first, second)

    def test_timestamp_is_utc(self):
        timestamp = datetime.fromisoformat(get_utc_timestamp())

        self.assertEqual(timestamp.tzinfo, timezone.utc)

    def test_valid_metadata_is_accepted(self):
        metadata = {
            "tool_name": "search_security_events",
            "result_count": 5,
            "duration_ms": 142,
            "correlation_required": True,
        }

        self.assertEqual(validate_metadata(metadata), metadata)

    def test_sensitive_metadata_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_metadata({"password": "test123"})

    def test_unapproved_tool_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_metadata({"tool_name": "unapproved_tool"})

    def test_invalid_verdict_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_metadata({"verdict": "UNKNOWN"})

    def test_negative_count_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_metadata({"result_count": -1})

    def test_boolean_count_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_metadata({"result_count": True})

    def test_invalid_error_code_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_metadata({"error_code": "UNKNOWN_ERROR"})

    def test_invalid_event_type_is_rejected(self):
        with self.assertRaises(ValueError):
            write_audit_event(
                generate_investigation_id(),
                "unknown_event",
                status="success",
            )

    def test_invalid_status_is_rejected(self):
        with self.assertRaises(ValueError):
            write_audit_event(
                generate_investigation_id(),
                "investigation_started",
                status="unknown",
            )

    def test_audit_event_is_written(self):
        with TemporaryDirectory() as directory:
            log_directory = Path(directory)
            log_path = log_directory / "audit.jsonl"

            with (
                patch("src.audit_logger.LOG_DIRECTORY", log_directory),
                patch("src.audit_logger.AUDIT_LOG_PATH", log_path),
            ):
                investigation_id = generate_investigation_id()

                write_audit_event(
                    investigation_id,
                    "investigation_started",
                    status="started",
                    metadata={"request_length": 50},
                )

                event = json.loads(log_path.read_text(encoding="utf-8"))

                self.assertEqual(
                    event["investigation_id"],
                    investigation_id,
                )
                self.assertEqual(
                    event["event_type"],
                    "investigation_started",
                )
                self.assertEqual(event["status"], "started")
                self.assertEqual(
                    event["metadata"]["request_length"],
                    50,
                )

    def test_audit_events_are_appended(self):
        with TemporaryDirectory() as directory:
            log_directory = Path(directory)
            log_path = log_directory / "audit.jsonl"

            with (
                patch("src.audit_logger.LOG_DIRECTORY", log_directory),
                patch("src.audit_logger.AUDIT_LOG_PATH", log_path),
            ):
                investigation_id = generate_investigation_id()
                write_audit_event(
                    investigation_id,
                    "investigation_started",
                    status="started",
                )

                write_audit_event(
                    investigation_id,
                    "investigation_completed",
                    status="success",
                )

                lines = log_path.read_text(
                    encoding="utf-8"
                ).splitlines()

                self.assertEqual(len(lines), 2)

                for line in lines:
                    event = json.loads(line)
                    self.assertEqual(
                        event["investigation_id"],
                        investigation_id,
                    )


if __name__ == "__main__":
    unittest.main()