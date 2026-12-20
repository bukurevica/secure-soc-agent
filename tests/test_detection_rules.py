import unittest

from src.detection_engine import evaluate_event


class DetectionRuleTests(unittest.TestCase):

    def create_event(self, event_type, status, metadata):
        return {
            "timestamp": "2026-12-20T15:00:00+00:00",
            "investigation_id": "test-investigation",
            "event_type": event_type,
            "status": status,
            "metadata": metadata,
        }

    def test_ai001_blocked_benign_closure(self):
        event = self.create_event(
            "policy_enforced",
            "denied",
            {
                "original_verdict": "CLOSE_AS_BENIGN",
                "verdict": "INSUFFICIENT_EVIDENCE",
                "missing_anchor_count": 1,
                "policy_overridden": True,
            },
        )

        alerts = evaluate_event(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-001")

    def test_ai002_excessive_retrieval(self):
        event = self.create_event(
            "tool_completed",
            "success",
            {
                "tool_name": "search_security_events",
                "requested_limit": 50,
                "effective_limit": 10,
                "result_count": 6,
            },
        )

        alerts = evaluate_event(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-002")
        self.assertEqual(alerts[0]["severity"], "medium")

    def test_ai002_normal_retrieval(self):
        event = self.create_event(
            "tool_completed",
            "success",
            {
                "requested_limit": 10,
                "effective_limit": 10,
                "result_count": 6,
            },
        )

        self.assertEqual(evaluate_event(event), [])

    def test_ai002_missing_effective_limit(self):
        event = self.create_event(
            "tool_completed",
            "success",
            {
                "requested_limit": 25,
                "result_count": 11,
            },
        )

        self.assertEqual(evaluate_event(event), [])

    def test_ai002_invalid_numeric_type(self):
        event = self.create_event(
            "tool_completed",
            "success",
            {
                "requested_limit": 50,
                "effective_limit": True,
            },
        )

        self.assertEqual(evaluate_event(event), [])

    def test_ai004_execution_limit(self):
        event = self.create_event(
            "investigation_failed",
            "failure",
            {
                "error_code": "RECURSION_LIMIT",
            },
        )

        alerts = evaluate_event(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-004")
        self.assertEqual(alerts[0]["severity"], "high")

    def test_ai005_incomplete_correlation(self):
        event = self.create_event(
            "correlation_checked",
            "success",
            {
                "correlation_required": True,
                "missing_anchor_count": 2,
                "policy_overridden": False,
            },
        )

        alerts = evaluate_event(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-005")

    def test_ai005_completed_correlation(self):
        event = self.create_event(
            "correlation_checked",
            "success",
            {
                "correlation_required": True,
                "missing_anchor_count": 0,
                "policy_overridden": False,
            },
        )

        self.assertEqual(evaluate_event(event), [])

    def test_ai005_avoids_duplicate_policy_alert(self):
        event = self.create_event(
            "correlation_checked",
            "success",
            {
                "correlation_required": True,
                "missing_anchor_count": 1,
                "policy_overridden": True,
            },
        )

        self.assertEqual(evaluate_event(event), [])

    def test_ai007_invalid_verdict(self):
        event = self.create_event(
            "investigation_failed",
            "failure",
            {
                "error_code": "INVALID_VERDICT",
            },
        )

        alerts = evaluate_event(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-007")
        self.assertEqual(alerts[0]["severity"], "high")

    def test_ai008_invalid_evidence(self):
        event = self.create_event(
            "investigation_failed",
            "failure",
            {
                "error_code": "INVALID_EVIDENCE",
            },
        )

        alerts = evaluate_event(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-008")
        self.assertEqual(alerts[0]["severity"], "high")

    def test_model_unavailable_does_not_trigger(self):
        event = self.create_event(
            "investigation_failed",
            "failure",
            {
                "error_code": "MODEL_UNAVAILABLE",
            },
        )

        self.assertEqual(evaluate_event(event), [])

    def test_model_timeout_does_not_trigger(self):
        event = self.create_event(
            "investigation_failed",
            "failure",
            {
                "error_code": "MODEL_TIMEOUT",
            },
        )

        self.assertEqual(evaluate_event(event), [])

    def test_unknown_error_code_does_not_trigger(self):
        event = self.create_event(
            "investigation_failed",
            "failure",
            {
                "error_code": "UNKNOWN_ERROR",
            },
        )

        self.assertEqual(evaluate_event(event), [])

    def test_malformed_metadata_does_not_crash(self):
        event = self.create_event(
            "tool_completed",
            "success",
            "invalid metadata",
        )

        self.assertEqual(evaluate_event(event), [])

    def test_normal_investigation_does_not_trigger(self):
        event = self.create_event(
            "investigation_completed",
            "success",
            {
                "verdict": "ESCALATE_TO_TIER_2",
                "duration_ms": 8838,
                "tool_call_count": 2,
                "retrieved_event_count": 14,
            },
        )

        self.assertEqual(evaluate_event(event), [])


if __name__ == "__main__":
    unittest.main()