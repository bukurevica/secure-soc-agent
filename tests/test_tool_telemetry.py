import json
import unittest

from types import SimpleNamespace
from unittest.mock import patch

from src.tool_telemetry import (
    get_result_count,
    log_tool_activity,
    parse_tool_response,
)


class ToolTelemetryTests(unittest.TestCase):

    def setUp(self):
        self.investigation_id = "test-investigation"

        self.request = SimpleNamespace(
            type="ai",
            tool_calls=[
                {
                    "name": "search_security_events",
                    "id": "call_001",
                    "args": {"limit": 50},
                }
            ],
        )

        self.response = SimpleNamespace(
            type="tool",
            name="search_security_events",
            tool_call_id="call_001",
            status="success",
            content=json.dumps({
                "ok": True,
                "count": 2,
                "result_limit": 10,
                "events": [{}, {}],
            }),
        )

    def test_valid_response_is_parsed(self):
        result = parse_tool_response(self.response)

        self.assertTrue(result["ok"])

    def test_invalid_json_is_rejected(self):
        self.response.content = "invalid json"

        self.assertIsNone(
            parse_tool_response(self.response)
        )

    def test_error_response_is_rejected(self):
        self.response.status = "error"

        self.assertIsNone(
            parse_tool_response(self.response)
        )

    def test_non_tool_message_is_rejected(self):
        self.assertIsNone(
            parse_tool_response(self.request)
        )

    def test_actual_result_count_is_used(self):
        result = {
            "ok": True,
            "count": 500,
            "events": [{}, {}, {}],
        }

        self.assertEqual(get_result_count(result), 3)

    def test_empty_search_returns_zero(self):
        result = {"ok": True, "events": []}

        self.assertEqual(get_result_count(result), 0)

    def test_single_event_returns_one(self):
        result = {"ok": True, "event": {}}

        self.assertEqual(get_result_count(result), 1)

    def test_failed_response_has_no_count(self):
        result = {"ok": False, "events": []}

        self.assertIsNone(get_result_count(result))

    @patch("src.tool_telemetry.write_audit_event")
    def test_tool_request_and_completion(self, mock_log):
        log_tool_activity(
            self.investigation_id,
            [self.request, self.response],
        )

        self.assertEqual(mock_log.call_count, 2)

        requested, completed = mock_log.call_args_list

        self.assertEqual(requested.args[1], "tool_requested")
        self.assertEqual(completed.args[1], "tool_completed")

        self.assertEqual(
            requested.kwargs["metadata"]["tool_call_id"],
            completed.kwargs["metadata"]["tool_call_id"],
        )

        metadata = completed.kwargs["metadata"]

        self.assertEqual(metadata["requested_limit"], 50)
        self.assertEqual(metadata["effective_limit"], 10)
        self.assertEqual(metadata["result_count"], 2)

    @patch("src.tool_telemetry.write_audit_event")
    def test_missing_response_is_logged(self, mock_log):
        log_tool_activity(
            self.investigation_id,
            [self.request],
        )

        self.assertEqual(mock_log.call_count, 2)

        self.assertEqual(
            mock_log.call_args.args[1],
            "tool_failed",
        )

    @patch("src.tool_telemetry.write_audit_event")
    def test_mismatched_tool_is_rejected(self, mock_log):
        self.response.name = "get_security_event"

        log_tool_activity(
            self.investigation_id,
            [self.request, self.response],
        )

        self.assertEqual(
            mock_log.call_args.args[1],
            "tool_failed",
        )

    @patch("src.tool_telemetry.write_audit_event")
    def test_raw_arguments_are_not_logged(self, mock_log):
        self.request.tool_calls[0]["args"] = {
            "limit": 10,
            "text_contains": "SENSITIVE_TEST_VALUE",
        }

        log_tool_activity(
            self.investigation_id,
            [self.request, self.response],
        )

        self.assertEqual(mock_log.call_count, 2)

        for call in mock_log.call_args_list:
            self.assertNotIn(
                "SENSITIVE_TEST_VALUE",
                str(call),
            )


if __name__ == "__main__":
    unittest.main()