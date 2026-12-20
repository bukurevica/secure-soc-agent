import unittest

from src.detection_engine import evaluate_event


class DetectionEngineTests(unittest.TestCase):

    def setUp(self):
        self.event = {
            "timestamp": "2026-12-20T14:45:58+00:00",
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

    def test_premature_closure_generates_alert(self):
        alerts = evaluate_event(self.event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-001")
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertEqual(alerts[0]["status"], "open")

    def test_investigation_id_is_preserved(self):
        alerts = evaluate_event(self.event)

        self.assertEqual(
            alerts[0]["investigation_id"],
            self.event["investigation_id"],
        )

    def test_source_timestamp_is_preserved(self):
        alerts = evaluate_event(self.event)

        self.assertEqual(
            alerts[0]["source_timestamp"],
            self.event["timestamp"],
        )

    def test_alert_id_is_deterministic(self):
        first = evaluate_event(self.event)
        second = evaluate_event(self.event)

        self.assertEqual(
            first[0]["alert_id"],
            second[0]["alert_id"],
        )

    def test_normal_correlation_does_not_trigger(self):
        self.event["event_type"] = "correlation_checked"
        self.event["status"] = "success"
        self.event["metadata"]["policy_overridden"] = False
        self.event["metadata"]["missing_anchor_count"] = 0

        self.assertEqual(evaluate_event(self.event), [])

    def test_no_override_does_not_trigger(self):
        self.event["metadata"]["policy_overridden"] = False

        self.assertEqual(evaluate_event(self.event), [])

    def test_zero_missing_anchors_does_not_trigger(self):
        self.event["metadata"]["missing_anchor_count"] = 0

        self.assertEqual(evaluate_event(self.event), [])

    def test_boolean_anchor_count_is_rejected(self):
        self.event["metadata"]["missing_anchor_count"] = True

        self.assertEqual(evaluate_event(self.event), [])

    def test_missing_metadata_does_not_trigger(self):
        del self.event["metadata"]

        self.assertEqual(evaluate_event(self.event), [])

    def test_invalid_event_type_is_rejected(self):
        with self.assertRaises(TypeError):
            evaluate_event("invalid")

    def test_missing_investigation_id_is_rejected(self):
        del self.event["investigation_id"]

        with self.assertRaises(ValueError):
            evaluate_event(self.event)

    def test_missing_timestamp_is_rejected(self):
        del self.event["timestamp"]

        with self.assertRaises(ValueError):
            evaluate_event(self.event)


if __name__ == "__main__":
    unittest.main()