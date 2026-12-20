import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.alert_repository import (
    initialize_alert_database,
    insert_alert,
    get_alert_by_id,
    get_alert_history,
    update_alert_status,
    add_analyst_note,
    search_alerts,
    get_alert_statistics,
)

from src.detection_engine import create_alert


class AlertRepositoryTests(unittest.TestCase):

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        self.database = Path(
            self.directory.name
        ) / "test_alerts.db"

        self.patcher = patch(
            "src.alert_repository.ALERT_DATABASE_PATH",
            self.database,
        )

        self.patcher.start()
        self.addCleanup(self.patcher.stop)

        initialize_alert_database()

        self.alert = self.make_alert(
            "AI-001",
            "investigation-001",
        )

        self.alert_id = self.alert["alert_id"]

    def make_alert(self, rule_id, investigation_id):
        return create_alert(
            rule_id,
            {
                "timestamp": "2026-12-20T10:00:00+00:00",
                "investigation_id": investigation_id,
            },
        )

    def test_database_created(self):
        self.assertTrue(self.database.exists())

    def test_database_initialization_is_repeatable(self):
        insert_alert(self.alert)

        initialize_alert_database()

        self.assertEqual(search_alerts()["total"], 1)

    def test_insert_alert(self):
        self.assertTrue(insert_alert(self.alert))

    def test_duplicate_alert_is_rejected(self):
        insert_alert(self.alert)

        self.assertFalse(insert_alert(self.alert))
        self.assertEqual(search_alerts()["total"], 1)

    def test_duplicate_does_not_duplicate_history(self):
        insert_alert(self.alert)
        insert_alert(self.alert)

        history = get_alert_history(self.alert_id)

        self.assertEqual(len(history), 1)

    def test_get_alert_by_id(self):
        insert_alert(self.alert)

        stored = get_alert_by_id(self.alert_id)

        self.assertEqual(stored["rule_id"], "AI-001")
        self.assertEqual(stored["status"], "open")

    def test_unknown_alert_returns_none(self):
        self.assertIsNone(get_alert_by_id("unknown"))

    def test_invalid_severity_rejected(self):
        self.alert["severity"] = "extreme"

        with self.assertRaises(ValueError):
            insert_alert(self.alert)

    def test_invalid_rule_rejected(self):
        self.alert["rule_id"] = "AI-999"

        with self.assertRaises(ValueError):
            insert_alert(self.alert)

    def test_invalid_alert_identifier_rejected(self):
        self.alert["alert_id"] = "invalid"

        with self.assertRaises(ValueError):
            insert_alert(self.alert)

    def test_matching_but_unretrievable_alert_keys_are_rejected_before_write(self):
        for suffix in ("case three", " case", "x" * 129, "a/b", "a\\b", "a?", "b#", "a\x00"):
            with self.subTest(suffix=suffix):
                alert = dict(self.alert, investigation_id=suffix, alert_id=f"AI-001-{suffix}")
                with self.assertRaises(ValueError):
                    insert_alert(alert)
        self.assertEqual(search_alerts()["total"], 0)

    def test_invalid_stored_time_inputs_are_rejected_before_write(self):
        for field in ("timestamp", "source_timestamp"):
            for value in ("invalid", "2026-01-01T12:00:00"):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    insert_alert(dict(self.alert, **{field: value}))
        self.assertEqual(search_alerts()["total"], 0)

    def test_fractional_bound_uses_utc_without_changing_stored_text(self):
        instant = "2026-01-01T13:00:00.000100+01:00"
        self.alert["timestamp"] = instant
        insert_alert(self.alert)
        later = self.make_alert("AI-001", "later")
        later["timestamp"] = "2026-01-01T07:00:00.000101-05:00"
        insert_alert(later)
        page = search_alerts(start_time="2026-01-01T12:00:00.0001Z", end_time=instant)
        self.assertEqual(page["total"], 1)
        self.assertEqual(page["alerts"][0]["timestamp"], instant)
        self.assertEqual(search_alerts(limit=1)["alerts"][0]["alert_id"], later["alert_id"])

    def test_new_alert_must_be_open(self):
        self.alert["status"] = "closed"

        with self.assertRaises(ValueError):
            insert_alert(self.alert)

    def test_acknowledge_alert(self):
        insert_alert(self.alert)

        update_alert_status(
            self.alert_id,
            "acknowledged",
        )

        stored = get_alert_by_id(self.alert_id)

        self.assertEqual(stored["status"], "acknowledged")

    def test_direct_closure_rejected(self):
        insert_alert(self.alert)

        with self.assertRaises(ValueError):
            update_alert_status(
                self.alert_id,
                "closed",
                "Attempted direct closure.",
            )

    def test_identical_status_rejected(self):
        insert_alert(self.alert)

        with self.assertRaises(ValueError):
            update_alert_status(self.alert_id, "open")

    def test_invalid_status_rejected(self):
        insert_alert(self.alert)

        with self.assertRaises(ValueError):
            update_alert_status(self.alert_id, "invalid")

    def test_closure_requires_note(self):
        insert_alert(self.alert)

        update_alert_status(self.alert_id, "acknowledged")
        update_alert_status(self.alert_id, "investigating")

        with self.assertRaises(ValueError):
            update_alert_status(self.alert_id, "closed")

    def test_complete_alert_lifecycle(self):
        insert_alert(self.alert)

        update_alert_status(self.alert_id, "acknowledged")
        update_alert_status(self.alert_id, "investigating")

        update_alert_status(
            self.alert_id,
            "closed",
            "Investigation completed.",
        )

        stored = get_alert_by_id(self.alert_id)
        history = get_alert_history(self.alert_id)

        self.assertEqual(stored["status"], "closed")
        self.assertEqual(len(history), 4)
        self.assertEqual(history[-1]["new_status"], "closed")

    def test_reopening_requires_note(self):
        insert_alert(self.alert)

        update_alert_status(self.alert_id, "acknowledged")
        update_alert_status(self.alert_id, "investigating")
        update_alert_status(self.alert_id, "closed", "Resolved.")

        with self.assertRaises(ValueError):
            update_alert_status(self.alert_id, "acknowledged")

    def test_reopen_closed_alert(self):
        insert_alert(self.alert)

        update_alert_status(self.alert_id, "acknowledged")
        update_alert_status(self.alert_id, "investigating")
        update_alert_status(self.alert_id, "closed", "Resolved.")

        update_alert_status(
            self.alert_id,
            "acknowledged",
            "Additional evidence received.",
        )

        stored = get_alert_by_id(self.alert_id)

        self.assertEqual(stored["status"], "acknowledged")

    def test_analyst_note_preserves_status(self):
        insert_alert(self.alert)

        add_analyst_note(
            self.alert_id,
            "Additional investigation required.",
        )

        stored = get_alert_by_id(self.alert_id)
        history = get_alert_history(self.alert_id)

        self.assertEqual(stored["status"], "open")
        self.assertEqual(history[-1]["action"], "note_added")

    def test_empty_note_rejected(self):
        insert_alert(self.alert)

        with self.assertRaises(ValueError):
            add_analyst_note(self.alert_id, "   ")

    def test_excessive_note_rejected(self):
        insert_alert(self.alert)

        with self.assertRaises(ValueError):
            add_analyst_note(self.alert_id, "A" * 2001)

    def test_duplicate_preserves_closed_status(self):
        insert_alert(self.alert)

        update_alert_status(self.alert_id, "acknowledged")
        update_alert_status(self.alert_id, "investigating")
        update_alert_status(self.alert_id, "closed", "Resolved.")

        self.assertFalse(insert_alert(self.alert))

        stored = get_alert_by_id(self.alert_id)

        self.assertEqual(stored["status"], "closed")

    def test_search_by_severity(self):
        insert_alert(self.alert)

        self.assertEqual(
            search_alerts(severity="high")["total"],
            1,
        )

        self.assertEqual(
            search_alerts(severity="low")["total"],
            0,
        )

    def test_search_by_status(self):
        insert_alert(self.alert)

        self.assertEqual(
            search_alerts(status="open")["total"],
            1,
        )

    def test_search_by_rule(self):
        insert_alert(self.alert)

        self.assertEqual(
            search_alerts(rule_id="AI-001")["total"],
            1,
        )

    def test_keyword_search(self):
        insert_alert(self.alert)

        self.assertEqual(
            search_alerts(keyword="BENIGN")["total"],
            1,
        )

    def test_combined_filters(self):
        insert_alert(self.alert)

        result = search_alerts(
            severity="high",
            status="open",
            rule_id="AI-001",
        )

        self.assertEqual(result["total"], 1)

    def test_pagination(self):
        for index in range(5):
            insert_alert(
                self.make_alert("AI-001", f"case-{index}")
            )

        result = search_alerts(limit=2, offset=0)

        self.assertEqual(result["total"], 5)
        self.assertEqual(result["count"], 2)
        self.assertTrue(result["has_more"])

        final_page = search_alerts(limit=2, offset=4)

        self.assertEqual(final_page["count"], 1)
        self.assertFalse(final_page["has_more"])

    def test_excessive_page_size_rejected(self):
        with self.assertRaises(ValueError):
            search_alerts(limit=101)

    def test_negative_offset_rejected(self):
        with self.assertRaises(ValueError):
            search_alerts(offset=-1)

    def test_invalid_sort_rejected(self):
        with self.assertRaises(ValueError):
            search_alerts(sort_by="invalid")

    def test_invalid_date_range_rejected(self):
        with self.assertRaises(ValueError):
            search_alerts(
                start_time="2026-12-21T00:00:00Z",
                end_time="2026-12-20T00:00:00Z",
            )

    def test_empty_dashboard_statistics(self):
        stats = get_alert_statistics()

        self.assertEqual(stats["total_alerts"], 0)
        self.assertEqual(stats["priority_alerts"], 0)
        self.assertEqual(stats["closure_rate_percent"], 0.0)

    def test_dashboard_statistics(self):
        insert_alert(self.alert)

        insert_alert(
            self.make_alert("AI-002", "investigation-001")
        )

        stats = get_alert_statistics()

        self.assertEqual(stats["total_alerts"], 2)
        self.assertEqual(stats["affected_investigations"], 1)
        self.assertEqual(stats["priority_alerts"], 1)
        self.assertEqual(stats["unresolved_alerts"], 2)
        self.assertEqual(stats["severity_distribution"]["high"], 1)
        self.assertEqual(stats["severity_distribution"]["medium"], 1)

    def test_dashboard_closure_rate(self):
        insert_alert(self.alert)

        insert_alert(
            self.make_alert("AI-002", "investigation-002")
        )

        update_alert_status(self.alert_id, "acknowledged")
        update_alert_status(self.alert_id, "investigating")
        update_alert_status(self.alert_id, "closed", "Resolved.")

        stats = get_alert_statistics()

        self.assertEqual(stats["closure_rate_percent"], 50.0)
        self.assertEqual(stats["unresolved_alerts"], 1)
        self.assertEqual(stats["priority_alerts"], 0)


if __name__ == "__main__":
    unittest.main()