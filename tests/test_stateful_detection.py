import unittest

from datetime import datetime, timedelta, timezone

from src.stateful_detection import (
    evaluate_stateful_rules,
    parse_timestamp,
)


class StatefulDetectionTests(unittest.TestCase):

    def setUp(self):
        self.start = datetime(
            2026, 12, 18, 10, 0, 0,
            tzinfo=timezone.utc,
        )

    def create_failure(
        self,
        index,
        seconds,
        investigation_id="investigation-001",
    ):
        return {
            "timestamp": (
                self.start + timedelta(seconds=seconds)
            ).isoformat(),
            "investigation_id": investigation_id,
            "event_type": "tool_failed",
            "status": "failure",
            "metadata": {
                "tool_name": "search_security_events",
                "tool_call_id": f"call-{index}",
            },
        }

    def create_rejection(self, index, seconds):
        return {
            "timestamp": (
                self.start + timedelta(seconds=seconds)
            ).isoformat(),
            "investigation_id": f"rejected-{index}",
            "event_type": "request_rejected",
            "status": "denied",
            "metadata": {},
        }

    def test_ai003_triggers_at_threshold(self):
        events = [
            self.create_failure(i, i * 30)
            for i in range(3)
        ]

        alerts = evaluate_stateful_rules(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-003")
        self.assertEqual(alerts[0]["event_count"], 3)
        self.assertEqual(alerts[0]["window_seconds"], 300)

    def test_ai003_below_threshold(self):
        events = [
            self.create_failure(i, i * 30)
            for i in range(2)
        ]

        self.assertEqual(evaluate_stateful_rules(events), [])

    def test_ai003_outside_window(self):
        events = [
            self.create_failure(1, 0),
            self.create_failure(2, 200),
            self.create_failure(3, 301),
        ]

        self.assertEqual(evaluate_stateful_rules(events), [])

    def test_ai003_exact_window_boundary(self):
        events = [
            self.create_failure(1, 0),
            self.create_failure(2, 150),
            self.create_failure(3, 300),
        ]

        alerts = evaluate_stateful_rules(events)

        self.assertEqual(len(alerts), 1)

    def test_ai003_separate_investigations(self):
        events = [
            self.create_failure(i, i * 30, f"case-{i}")
            for i in range(3)
        ]

        self.assertEqual(evaluate_stateful_rules(events), [])

    def test_ai003_duplicate_tool_calls(self):
        event = self.create_failure(1, 0)

        events = [event, event, event]

        self.assertEqual(evaluate_stateful_rules(events), [])

    def test_ai003_alert_suppression(self):
        events = [
            self.create_failure(i, i * 10)
            for i in range(10)
        ]

        alerts = evaluate_stateful_rules(events)

        self.assertEqual(len(alerts), 1)

    def test_ai006_triggers_at_threshold(self):
        events = [
            self.create_rejection(i, i * 30)
            for i in range(5)
        ]

        alerts = evaluate_stateful_rules(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AI-006")
        self.assertEqual(alerts[0]["event_count"], 5)
        self.assertEqual(alerts[0]["window_seconds"], 600)

    def test_ai006_below_threshold(self):
        events = [
            self.create_rejection(i, i * 30)
            for i in range(4)
        ]

        self.assertEqual(evaluate_stateful_rules(events), [])

    def test_ai006_outside_window(self):
        events = [
            self.create_rejection(i, i * 200)
            for i in range(5)
        ]

        self.assertEqual(evaluate_stateful_rules(events), [])

    def test_ai006_duplicate_rejections(self):
        event = self.create_rejection(1, 0)

        events = [event] * 10

        self.assertEqual(evaluate_stateful_rules(events), [])

    def test_ai006_alert_suppression(self):
        events = [
            self.create_rejection(i, i * 10)
            for i in range(10)
        ]

        alerts = evaluate_stateful_rules(events)

        self.assertEqual(len(alerts), 1)

    def test_ai006_reactivation_after_window(self):
        first = [
            self.create_rejection(i, i * 10)
            for i in range(5)
        ]

        second = [
            self.create_rejection(i + 5, 900 + i * 10)
            for i in range(5)
        ]

        alerts = evaluate_stateful_rules(first + second)

        self.assertEqual(len(alerts), 2)

    def test_out_of_order_events(self):
        events = [
            self.create_failure(3, 120),
            self.create_failure(1, 0),
            self.create_failure(2, 60),
        ]

        alerts = evaluate_stateful_rules(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["source_timestamp"],
            events[0]["timestamp"],
        )

    def test_invalid_timestamp_is_skipped(self):
        event = self.create_failure(1, 0)
        event["timestamp"] = "invalid"

        self.assertEqual(evaluate_stateful_rules([event]), [])

    def test_timezone_normalization(self):
        timestamp = parse_timestamp(
            "2026-12-18T13:00:00+03:00"
        )

        self.assertEqual(timestamp, self.start)
        self.assertEqual(timestamp.tzinfo, timezone.utc)

    def test_timezone_required(self):
        with self.assertRaises(ValueError):
            parse_timestamp("2026-12-18T10:00:00")

    def test_empty_event_collection(self):
        self.assertEqual(evaluate_stateful_rules([]), [])

    def test_invalid_collection_type(self):
        with self.assertRaises(TypeError):
            evaluate_stateful_rules("invalid")

    def test_unrelated_events_are_ignored(self):
        events = [
            {
                "timestamp": self.start.isoformat(),
                "investigation_id": "normal",
                "event_type": "investigation_completed",
                "status": "success",
                "metadata": {},
            }
        ]

        self.assertEqual(evaluate_stateful_rules(events), [])


if __name__ == "__main__":
    unittest.main()