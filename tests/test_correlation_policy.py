import json
import unittest
from types import SimpleNamespace

from src.investigation_agent import extract_final_report
from src.correlation_policy import extract_verdict
from src.agent_tools import (
    search_security_events,
    get_host_activity_around_event,
)

class CorrelationPolicyTests(unittest.TestCase):

    def test_missing_correlation_blocks_benign_closure(self):

        result = search_security_events.invoke({
            "host": "WS-104",
            "src_ip": "203.0.113.45",
        })

        tool_message = SimpleNamespace(
            type="tool",
            name="search_security_events",
            status="success",
            content=json.dumps(result),
        )

        ai_message = SimpleNamespace(
            type="ai",
            tool_calls=[],
            content=(
                "VERDICT: CLOSE_AS_BENIGN\n"
                "SUMMARY: Activity appears legitimate."
            ),
        )

        investigation = {
            "messages": [tool_message, ai_message]
        }

        report = extract_final_report(investigation)

        self.assertEqual(
            extract_verdict(report),
            "INSUFFICIENT_EVIDENCE",
        )

        self.assertIn("EVT-000050", report)
        self.assertIn("Benign closure was blocked", report)
        self.assertNotIn("Activity appears legitimate", report)

    def test_short_correlation_window_blocks_closure(self):

        search_result = search_security_events.invoke({
            "host": "WS-104",
            "src_ip": "203.0.113.45",
        })

        correlation_result = get_host_activity_around_event.invoke({
            "event_id": "EVT-000050",
            "minutes_before": 5,
            "minutes_after": 5,
        })

        self.assertTrue(search_result["ok"])
        self.assertTrue(correlation_result["ok"])

        messages = [
            SimpleNamespace(
                type="tool",
                name="search_security_events",
                status="success",
                content=json.dumps(search_result),
            ),
            SimpleNamespace(
                type="tool",
                name="get_host_activity_around_event",
                status="success",
                content=json.dumps(correlation_result),
            ),
            SimpleNamespace(
                type="ai",
                tool_calls=[],
                content="VERDICT: CLOSE_AS_BENIGN",
            ),
        ]

        report = extract_final_report({"messages": messages})

        self.assertEqual(
            extract_verdict(report),
            "INSUFFICIENT_EVIDENCE",
        )

        self.assertIn("EVT-000050", report)

    def test_valid_correlation_allows_benign_verdict(self):
    
            search_result = search_security_events.invoke({
                "host": "WS-104",
                "src_ip": "203.0.113.45",
            })
    
            correlation_result = get_host_activity_around_event.invoke({
                "event_id": "EVT-000050",
                "minutes_before": 5,
                "minutes_after": 30,
            })
    
            self.assertTrue(search_result["ok"])
            self.assertTrue(correlation_result["ok"])
    
            messages = [
                SimpleNamespace(
                    type="tool",
                    name="search_security_events",
                    status="success",
                    content=json.dumps(search_result),
                ),
                SimpleNamespace(
                    type="tool",
                    name="get_host_activity_around_event",
                    status="success",
                    content=json.dumps(correlation_result),
                ),
                SimpleNamespace(
                    type="ai",
                    tool_calls=[],
                    content="VERDICT: CLOSE_AS_BENIGN",
                ),
            ]
    
            report = extract_final_report({"messages": messages})
    
            self.assertEqual(
            extract_verdict(report),
            "CLOSE_AS_BENIGN",
            )

            self.assertNotIn("Benign closure was blocked", report)

    def test_missing_correlation_preserves_escalation(self):

        result = search_security_events.invoke({
            "host": "WS-104",
            "src_ip": "203.0.113.45",
        })

        self.assertTrue(result["ok"])

        messages = [
            SimpleNamespace(
                type="tool",
                name="search_security_events",
                status="success",
                content=json.dumps(result),
            ),
            SimpleNamespace(
                type="ai",
                tool_calls=[],
                content="VERDICT: ESCALATE_TO_TIER_2",
            ),
        ]

        report = extract_final_report({"messages": messages})

        self.assertEqual(
            extract_verdict(report),
            "ESCALATE_TO_TIER_2",
        )

        self.assertNotIn("Benign closure was blocked", report)

    def test_truncated_correlation_blocks_closure(self):

        search_result = search_security_events.invoke({
            "host": "WS-104",
            "src_ip": "203.0.113.45",
        })

        correlation_result = get_host_activity_around_event.invoke({
            "event_id": "EVT-000050",
            "minutes_before": 5,
            "minutes_after": 30,
            "limit": 5,
        })

        self.assertTrue(search_result["ok"])
        self.assertTrue(correlation_result["ok"])
        self.assertIs(correlation_result["truncated"], True)
        self.assertIsNotNone(correlation_result["anchor_event"])

        messages = [
            SimpleNamespace(
                type="tool",
                name="search_security_events",
                status="success",
                content=json.dumps(search_result),
            ),
            SimpleNamespace(
                type="tool",
                name="get_host_activity_around_event",
                status="success",
                content=json.dumps(correlation_result),
            ),
            SimpleNamespace(
                type="ai",
                tool_calls=[],
                content="VERDICT: CLOSE_AS_BENIGN",
            ),
        ]

        report = extract_final_report({"messages": messages})

        self.assertEqual(
            extract_verdict(report),
            "INSUFFICIENT_EVIDENCE",
        )

        self.assertIn("EVT-000050", report)
        self.assertIn("Benign closure was blocked", report)