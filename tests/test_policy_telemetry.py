import json
import unittest

from types import SimpleNamespace
from unittest.mock import patch

from src.investigation_agent import extract_final_report
from src.correlation_policy import extract_verdict


class PolicyTelemetryTests(unittest.TestCase):

    def setUp(self):
        self.investigation_id = "test-investigation"

        self.events = [
            {
                "event_id": "EVT-000048",
                "timestamp": "2026-11-24T10:06:00Z",
                "event_type": "authentication",
                "host": "WS-104",
                "user": "a.hassan",
                "src_ip": "203.0.113.45",
                "outcome": "failure",
            },
            {
                "event_id": "EVT-000049",
                "timestamp": "2026-11-24T10:08:00Z",
                "event_type": "authentication",
                "host": "WS-104",
                "user": "a.hassan",
                "src_ip": "203.0.113.45",
                "outcome": "failure",
            },
            {
                "event_id": "EVT-000050",
                "timestamp": "2026-11-24T10:11:00Z",
                "event_type": "authentication",
                "host": "WS-104",
                "user": "a.hassan",
                "src_ip": "203.0.113.45",
                "outcome": "success",
            },
        ]

    def create_result(self, verdict, events=None):
        if events is None:
            events = self.events

        return {
            "messages": [
                SimpleNamespace(
                    type="tool",
                    name="search_security_events",
                    status="success",
                    content=json.dumps({
                        "ok": True,
                        "events": events,
                    }),
                ),
                SimpleNamespace(
                    type="ai",
                    tool_calls=[],
                    content=f"VERDICT: {verdict}",
                ),
            ]
        }

    @patch("src.investigation_agent.write_audit_event")
    def test_correlation_check_is_logged(self, mock_log):
        result = self.create_result("CLOSE_AS_BENIGN")

        extract_final_report(result, self.investigation_id)

        check = mock_log.call_args_list[0]

        self.assertEqual(check.args[0], self.investigation_id)
        self.assertEqual(check.args[1], "correlation_checked")

        metadata = check.kwargs["metadata"]

        self.assertTrue(metadata["correlation_required"])
        self.assertEqual(metadata["missing_anchor_count"], 1)

    @patch("src.investigation_agent.write_audit_event")
    def test_policy_override_is_logged(self, mock_log):
        result = self.create_result("CLOSE_AS_BENIGN")

        report = extract_final_report(
            result,
            self.investigation_id,
        )

        self.assertEqual(mock_log.call_count, 2)

        enforcement = mock_log.call_args_list[1]

        self.assertEqual(enforcement.args[1], "policy_enforced")
        self.assertEqual(enforcement.kwargs["status"], "denied")

        metadata = enforcement.kwargs["metadata"]

        self.assertTrue(metadata["policy_overridden"])
        self.assertEqual(
            metadata["original_verdict"],
            "CLOSE_AS_BENIGN",
        )
        self.assertEqual(
            metadata["verdict"],
            "INSUFFICIENT_EVIDENCE",
        )
        self.assertEqual(
            extract_verdict(report),
            "INSUFFICIENT_EVIDENCE",
        )

    @patch("src.investigation_agent.write_audit_event")
    def test_escalation_is_preserved(self, mock_log):
        result = self.create_result("ESCALATE_TO_TIER_2")

        report = extract_final_report(
            result,
            self.investigation_id,
        )

        self.assertEqual(
            extract_verdict(report),
            "ESCALATE_TO_TIER_2",
        )
        self.assertEqual(mock_log.call_count, 1)

        metadata = mock_log.call_args.kwargs["metadata"]

        self.assertFalse(metadata["policy_overridden"])

    @patch("src.investigation_agent.write_audit_event")
    def test_no_required_correlation(self, mock_log):
        result = self.create_result(
            "CLOSE_AS_BENIGN",
            events=[self.events[0]],
        )

        report = extract_final_report(
            result,
            self.investigation_id,
        )

        self.assertEqual(
            extract_verdict(report),
            "CLOSE_AS_BENIGN",
        )
        self.assertEqual(mock_log.call_count, 1)

        metadata = mock_log.call_args.kwargs["metadata"]

        self.assertFalse(metadata["correlation_required"])
        self.assertFalse(metadata["policy_overridden"])
        self.assertEqual(metadata["missing_anchor_count"], 0)

    @patch("src.investigation_agent.write_audit_event")
    def test_no_logging_without_investigation_id(self, mock_log):
        result = self.create_result("ESCALATE_TO_TIER_2")

        extract_final_report(result)

        mock_log.assert_not_called()


if __name__ == "__main__":
    unittest.main()