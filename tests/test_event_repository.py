import sqlite3
import unittest
from contextlib import closing

from src.event_repository import (
    MAX_RESULT_LIMIT,
    _connect_read_only,
    get_event_by_id,
    search_events,
    get_events_around,
)


class EventRepositoryTests(unittest.TestCase):
    def test_get_event_by_id_returns_public_event(self) -> None:
        event = get_event_by_id("EVT-000003")

        self.assertIsNotNone(event)
        self.assertEqual(event["event_id"], "EVT-000003")
        self.assertNotIn("_malicious", event)
        self.assertNotIn("_scenario_step", event)

    def test_search_by_host_respects_limit(self) -> None:
        events = search_events(
            host="WS-104",
            limit=5,
        )

        self.assertEqual(len(events), 5)
        self.assertTrue(
            all(event["host"] == "WS-104" for event in events)
        )

    def test_search_requires_filter(self) -> None:
        with self.assertRaises(ValueError):
            search_events()

    def test_result_limit_is_enforced(self) -> None:
        with self.assertRaises(ValueError):
            search_events(
                host="WS-104",
                limit=MAX_RESULT_LIMIT + 1,
            )

    def test_sql_injection_is_not_executed(self) -> None:
        events = search_events(
            host="WS-104' OR 1=1 --",
            limit=5,
        )

        self.assertEqual(events, [])

    def test_database_rejects_writes(self) -> None:
        with closing(_connect_read_only()) as connection:
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute(
                    """
                    UPDATE security_events
                    SET message = message
                    WHERE 1 = 0
                    """
                )

    def test_get_events_around_correlates_same_host(self) -> None:
        events = get_events_around(
            "EVT-000050",
            minutes_before=5,
            minutes_after=30,
            limit=25,
        )

        self.assertEqual(len(events), 11)
        self.assertTrue(
            all(event["host"] == "WS-104" for event in events)
        )

        event_ids = {
            event["event_id"]
            for event in events
        }

        self.assertIn("EVT-000050", event_ids)
        self.assertIn("EVT-000062", event_ids)

    def test_get_events_around_rejects_excessive_window(self) -> None:
        with self.assertRaises(ValueError):
            get_events_around(
                "EVT-000050",
                minutes_before=61,
                minutes_after=30,
                limit=25,
            )

if __name__ == "__main__":
    unittest.main()