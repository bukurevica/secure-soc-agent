import unittest

from src.agent_tools import (
    APPROVED_AGENT_TOOLS,
    get_security_event,
    search_security_events,
)


class AgentToolTests(unittest.TestCase):
    def test_only_approved_tools_are_exposed(self) -> None:
        tool_names = [
            tool.name for tool in APPROVED_AGENT_TOOLS
        ]

        self.assertEqual(
            tool_names,
            [
                "get_security_event",
                "search_security_events",
            ],
        )

    def test_search_schema_does_not_expose_sql(self) -> None:
        schema = (
            search_security_events
            .args_schema
            .model_json_schema()
        )
        schema_fields = set(schema["properties"])

        forbidden_fields = {
            "sql",
            "query",
            "database",
            "database_path",
            "ground_truth",
        }

        self.assertTrue(
            schema_fields.isdisjoint(forbidden_fields)
        )

    def test_search_tool_returns_limited_events(self) -> None:
        result = search_security_events.invoke(
            {
                "host": "WS-104",
                "limit": 3,
            }
        )

        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 3)
        self.assertTrue(
            all(
                event["host"] == "WS-104"
                for event in result["events"]
            )
        )
        self.assertIn("security_notice", result)

    def test_get_tool_returns_public_event(self) -> None:
        result = get_security_event.invoke(
            {"event_id": "EVT-000003"}
        )

        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(
            result["event"]["event_id"],
            "EVT-000003",
        )
        self.assertNotIn(
            "_malicious",
            result["event"],
        )

    def test_search_without_filter_returns_safe_error(self) -> None:
        result = search_security_events.invoke({})

        self.assertFalse(result["ok"])
        self.assertEqual(result["events"], [])
        self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()