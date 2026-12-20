import asyncio
import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import quote

import httpx
from fastapi.testclient import TestClient

from src import alert_repository as repo
from src.alert_processor import process_audit_log
from src.api import create_app
from src.detection_engine import DETECTION_RULES, create_alert
from src.stateful_detection import evaluate_stateful_rules


ALERTS = "/api/v1/alerts"
STAMP = "2026-01-01T12:00:00+00:00"
SOURCE = "2026-01-01T11:59:59Z"
SUMMARY_KEYS = {
    "alert_id", "rule_id", "investigation_id", "timestamp", "source_timestamp",
    "name", "severity", "category", "status", "updated_at",
}
DETAIL_KEYS = SUMMARY_KEYS | {
    "description", "recommended_action", "event_count", "window_seconds",
}
HISTORY_KEYS = {
    "alert_id", "timestamp", "action", "previous_status", "new_status", "analyst_note",
}


class AlertApiTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.path = root / "alert history.db"
        self.enterContext(patch.object(repo, "ALERT_DATABASE_PATH", self.path))
        repo.initialize_alert_database()
        self.client = self.enterContext(TestClient(create_app()))

    def save(self, suffix="case-1", rule="AI-001", timestamp=STAMP, **fields):
        alert = create_alert(rule, {"timestamp": SOURCE, "investigation_id": suffix})
        alert.update(timestamp=timestamp, **fields)
        self.assertTrue(repo.insert_alert(alert))
        return alert["alert_id"]

    def execute(self, sql, values=()):
        with closing(repo.get_alert_connection()) as db:
            with db:
                db.execute(sql, values)

    def get(self, path=ALERTS, expected_status=200, **filters):
        response = self.client.get(path, params=filters or None)
        self.assertEqual(response.status_code, expected_status)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.headers["content-type"], "application/json")
        data = response.json()
        if expected_status != 200:
            message = {
                404: "Alert not found.",
                422: "Invalid request parameters.",
                503: "Alert data unavailable.",
            }[expected_status]
            self.assertEqual(data, {"detail": message})
        return data

    def ids(self, **filters):
        return [a["alert_id"] for a in self.get(**filters)["alerts"]]

    def test_empty_page_and_defaults(self):
        self.assertEqual(self.get(), {
            "total": 0, "count": 0, "limit": 25, "offset": 0,
            "has_more": False, "alerts": [],
        })

    def test_list_and_detail_field_allowlists(self):
        key = self.save()
        repo.add_analyst_note(key, "PRIVATE_NOTE")
        self.execute("ALTER TABLE alerts ADD COLUMN raw_payload TEXT DEFAULT 'PRIVATE'")
        page = self.get()
        self.assertEqual(set(page["alerts"][0]), SUMMARY_KEYS)
        detail = self.get(f"{ALERTS}/{key}")
        self.assertEqual(set(detail), DETAIL_KEYS)
        self.assertEqual(detail, repo.get_alert_by_id(key))
        self.assertEqual(detail["timestamp"], STAMP)
        self.assertEqual(detail["source_timestamp"], SOURCE)
        self.assertEqual(detail["alert_id"], key)
        self.assertNotIn("PRIVATE", str((detail, page)))

    def test_filters_individually_and_combined(self):
        first = self.save("incident_x")
        second = self.save("incident_y", "AI-002")
        repo.update_alert_status(first, "acknowledged")
        repo.add_analyst_note(second, "needle-only-in-note")
        filters = dict(severity="high", status="acknowledged", rule_id="AI-001",
                       investigation_id=" incident_x ", keyword=" BenIgN ")
        for field, value in filters.items():
            with self.subTest(field=field):
                self.assertEqual(self.ids(**{field: value}), [first])
        self.assertEqual(self.ids(**filters, start_time=STAMP, end_time=STAMP), [first])
        self.assertEqual(self.ids(status="open", severity="high"), [])
        self.assertEqual(self.ids(keyword="needle-only-in-note"), [])

    def test_literal_wildcards_and_bound_parameters(self):
        key = self.save(name="review 10%_done")
        self.save("other", name="review 10XXdone")
        self.assertEqual(self.ids(keyword="%_"), [key])
        self.assertEqual(self.ids(keyword="' OR 1=1 --"), [])
        self.get(ALERTS, 422, investigation_id="' OR 1=1 --")
        # A valid ID containing SQL punctuation must still bind as one value.
        literal = "'OR'1'='1"
        self.assertEqual(self.ids(investigation_id=literal), [])
        self.assertEqual(self.get()["total"], 2)
        key = self.save(literal)
        self.assertEqual(self.ids(investigation_id=literal), [key])

    def test_mixed_audit_batch_counts_bad_ids_and_serves_every_valid_alert(self):
        log = self.path.with_suffix(".jsonl")
        event = dict(timestamp=SOURCE, event_type="tool_completed", status="success",
                     metadata={"requested_limit": 101, "effective_limit": 100})
        valid = ["00000000-0000-4000-8000-000000000001", "case-3", "a" * 128,
                 "case_4.5", "a+b", "caf\u00e9"]
        invalid = ["case three", " padded", "padded ", "a\tb", "a/b", "a\\b",
                   "a?b", "a#b", "a\x00b", "\ud800", "x" * 129, "", None, 3]
        events = [dict(event, investigation_id=i)
                  for i in [valid[0], *invalid, *valid[1:]]]
        log.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")

        summary = process_audit_log(log)
        self.assertEqual(summary, {
            "events_processed": len(valid), "invalid_records": len(invalid),
            "alerts_generated": len(valid), "alerts_inserted": len(valid),
            "duplicates_skipped": 0, "rule_counts": {"AI-002": len(valid)},
        })
        self.assertCountEqual(self.ids(), [f"AI-002-{i}" for i in valid])
        for suffix in valid:
            with self.subTest(suffix=suffix):
                key = f"AI-002-{suffix}"
                path = f"{ALERTS}/{quote(key, safe='')}"
                self.assertEqual(self.ids(investigation_id=suffix), [key])
                self.assertEqual(self.get(path)["investigation_id"], suffix)
                self.assertEqual(self.get(path + "/history")["history"][0]["alert_id"], key)
        replay = process_audit_log(log)
        self.assertEqual(replay["invalid_records"], len(invalid))
        self.assertEqual(replay["alerts_inserted"], 0)
        self.assertEqual(replay["duplicates_skipped"], len(valid))

    def test_literal_percent_escape_remains_part_of_the_identifier(self):
        # TestClient unquotes the decoded URL path again. ASGITransport passes
        # the once-decoded path used by Uvicorn, preserving a literal "%42".
        literal = self.save("a+b%42")
        self.save("a+bB")
        path = f"{ALERTS}/{quote(literal, safe='')}"

        async def retrieve():
            transport = httpx.ASGITransport(app=self.client.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                detail = await client.get(path)
                history = await client.get(path + "/history")
                self.assertEqual(detail.status_code, 200)
                self.assertEqual(history.status_code, 200)
                self.assertEqual(detail.json()["alert_id"], literal)
                self.assertEqual(history.json()["history"][0]["alert_id"], literal)

        asyncio.run(retrieve())

    def test_invalid_rejections_do_not_count_toward_stateful_threshold(self):
        log = self.path.with_suffix(".jsonl")
        event = dict(timestamp=SOURCE, event_type="request_rejected", status="denied")
        ids = ["rejected-0", "case three", "rejected-1", "rejected-2", "rejected-3"]
        log.write_text("".join(json.dumps(dict(event, investigation_id=i)) + "\n"
                               for i in ids), encoding="utf-8")
        self.assertEqual(process_audit_log(log)["alerts_generated"], 0)
        with log.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(dict(event, investigation_id="rejected-4")) + "\n")
        result = process_audit_log(log)
        self.assertEqual((result["events_processed"], result["invalid_records"]), (5, 1))
        self.assertEqual(result["rule_counts"], {"AI-006": 1})
        self.assertEqual(self.ids(), ["AI-006-rejected-4"])
        detail = self.get(ALERTS + "/AI-006-rejected-4")
        self.assertEqual(detail["event_count"], 5)

    def test_legacy_invalid_id_is_preserved_and_fails_closed(self):
        healthy = self.save()
        key = "AI-002-case three"
        self.execute(
            f"INSERT INTO alerts ({repo.ALERT_COLUMNS}) VALUES "
            "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (key, "AI-002", "case three", STAMP, SOURCE, "Legacy", "medium", "category",
             "Description", "Review", "open", None, None, STAMP),
        )
        before = self.path.read_bytes()
        self.get(ALERTS, 503)
        self.get(f"{ALERTS}/{quote(key)}", 422)
        self.get(f"{ALERTS}/{quote(key)}/history", 422)
        self.assertEqual(self.ids(rule_id="AI-001"), [healthy])
        self.assertEqual(self.get(f"{ALERTS}/{healthy}")["alert_id"], healthy)
        self.assertEqual(repo.get_alert_by_id(key)["investigation_id"], "case three")
        self.assertEqual(self.path.read_bytes(), before)

    def test_creation_time_boundaries_and_normalization(self):
        first = self.save()
        second = self.save("later", timestamp="2026-01-01T12:01:00Z")
        self.assertEqual(self.ids(start_time="2026-01-01T14:00:00+02:00",
                                  end_time="2026-01-01T07:00:00-05:00"), [first])
        self.assertEqual(self.ids(start_time="2026-01-01T12:01:00Z"), [second])
        self.assertEqual(self.ids(end_time=SOURCE), [])

    def test_exact_microsecond_boundaries(self):
        a = "2026-01-01T12:00:00.000100Z"
        b = "2026-01-01T12:00:00.000200Z"
        first = self.save("a", timestamp=a)
        second = self.save("b", timestamp=b)
        self.assertEqual(self.ids(end_time=a), [first])
        self.assertEqual(self.ids(start_time=b), [second])
        self.assertEqual(self.ids(start_time=a, end_time=b), [second, first])
        self.assertEqual(self.ids(start_time="2026-01-01T12:00:00.000101Z",
                                  end_time="2026-01-01T12:00:00.000199Z"), [])
        self.get(ALERTS, 422, start_time=b, end_time=a)

    def test_same_instant_across_offsets_and_whole_seconds(self):
        a = self.save("a", timestamp="2026-01-02T01:30:00+13:30")
        b = self.save("b", timestamp="2026-01-01T07:00:00.000000-05:00")
        c = self.save("c", timestamp="2026-01-01T12:00:00Z")
        before = self.save("d", timestamp="2026-01-01T13:59:59.999999+02:00")
        after = self.save("e", timestamp="2026-01-01T08:00:00.000001-04:00")
        self.assertEqual(self.ids(), [after, a, b, c, before])
        self.assertEqual(self.ids(sort_by="oldest"), [before, a, b, c, after])
        self.assertEqual(self.ids(sort_by="severity"), [after, a, b, c, before])
        self.assertEqual(self.ids(start_time=STAMP, end_time="2026-01-01T13:00:00+01:00"),
                         [a, b, c])
        self.assertEqual(self.get(f"{ALERTS}/{a}")["timestamp"], "2026-01-02T01:30:00+13:30")

    def test_combined_microsecond_range_and_pagination(self):
        self.save("early", timestamp="2026-01-01T12:00:00.099999Z")
        a = self.save("a", timestamp="2026-01-01T12:00:00.1Z")
        b = self.save("b", timestamp="2026-01-01T11:00:00.100000-01:00")
        c = self.save("c", timestamp="2026-01-01T09:00:00.100001-03:00")
        self.save("late", timestamp="2026-01-01T12:00:00.100002Z")
        self.save("other", timestamp="2026-01-01T12:00:00.1Z", severity="low")
        filters = dict(start_time="2026-01-01T14:00:00.100+02:00",
                       end_time="2026-01-01T12:00:00.100001Z",
                       status="open", severity="high", keyword="benign", limit=2)
        first = self.get(**filters)
        last = self.get(**filters, offset=2)
        self.assertEqual((first["total"], first["count"], first["has_more"]), (3, 2, True))
        self.assertEqual((last["total"], last["count"], last["has_more"]), (3, 1, False))
        self.assertEqual([r["alert_id"] for r in first["alerts"] + last["alerts"]], [c, a, b])

    def test_sort_modes_and_stable_ties(self):
        b = self.save("b")
        a = self.save("a")
        c = self.save("c", timestamp="2026-01-01T13:00:00Z", severity="low")
        d = self.save("d", severity="critical")
        self.assertEqual(self.ids(), [c, a, b, d])
        self.assertEqual(self.ids(sort_by="oldest"), [a, b, d, c])
        self.assertEqual(self.ids(sort_by="severity"), [d, a, b, c])

    def test_page_edges_and_beyond_total(self):
        keys = sorted(self.save(str(i)) for i in range(3))
        self.assertEqual(self.ids(limit=1), keys[:1])
        self.assertEqual(self.ids(limit=100), keys)
        first = self.get(limit=2)
        self.assertEqual(first["total"], 3)
        self.assertEqual(first["count"], 2)
        self.assertTrue(first["has_more"])
        last = self.get(offset=2, limit=2)
        self.assertEqual(last["alerts"][0]["alert_id"], keys[2])
        self.assertFalse(last["has_more"])
        self.assertEqual(self.ids(offset=2**63 - 1), [])

    def test_detections_including_stateful_and_rejected_identifiers(self):
        failures = [
            dict(event_type="tool_failed", status="failure", investigation_id="case-A",
                 timestamp=SOURCE, metadata={"tool_call_id": str(i)})
            for i in range(3)
        ]
        rejected = [
            dict(event_type="request_rejected", status="denied",
                 investigation_id=f"rejected-{i}", timestamp=SOURCE)
            for i in range(5)
        ]
        for alert in evaluate_stateful_rules(failures + rejected):
            self.assertTrue(repo.insert_alert(alert))
        for rule in DETECTION_RULES.keys() - {"AI-003", "AI-006"}:
            self.save(rule=rule)
        self.assertEqual(self.get()["total"], 8)
        for rule in DETECTION_RULES:
            with self.subTest(rule=rule):
                key, = self.ids(rule_id=rule)
                detail = self.get(f"{ALERTS}/{key}")
                self.assertEqual(detail["rule_id"], rule)
                expected = {"AI-003": (3, 300), "AI-006": (5, 600)}
                self.assertEqual(
                    (detail["event_count"], detail["window_seconds"]),
                    expected.get(rule, (None, None)),
                )
        self.assertEqual(self.ids(investigation_id="rejected-4"), ["AI-006-rejected-4"])

    def test_valid_missing_alert_and_history(self):
        for path in ("AI-008-rejected-1", "AI-003-" + "a" * 128):
            self.get(f"{ALERTS}/{path}", 404)
            self.get(f"{ALERTS}/{path}/history", 404)

    def test_uuid_and_non_uuid_identifiers_round_trip(self):
        for suffix in ("00000000-0000-4000-8000-000000000001", "A_b-3.4", "a" * 128):
            with self.subTest(suffix=suffix):
                key = self.save(suffix)
                self.assertEqual(self.ids(investigation_id=suffix), [key])
                self.assertEqual(self.get(f"{ALERTS}/{key}")["investigation_id"], suffix)
                history = self.get(f"{ALERTS}/{key}/history")["history"]
                self.assertEqual(history[0]["alert_id"], key)

    def test_invalid_identifiers_before_database_access(self):
        with patch.object(repo, "_connect_read_only") as connect:
            for key in ("bad", "AI-009-x", "ai-001-x", "AI-001", "AI-001-",
                        "AI-001- ", "AI-001-\x00", "AI-001-\\x", "AI-001-" + "a" * 129):
                with self.subTest(key=key):
                    path = f"{ALERTS}/{quote(key)}"
                    self.get(path, 422)
                    self.get(path + "/history", 422)
            connect.assert_not_called()

    def test_invalid_filters_before_database_access(self):
        with patch.object(repo, "_connect_read_only") as connect:
            for filters in (
                {"severity": "urgent"}, {"status": "resolved"}, {"rule_id": "AI-000"},
                {"sort_by": "timestamp DESC"}, {"investigation_id": " "},
                {"investigation_id": "case three"}, {"investigation_id": "x/y"},
                {"investigation_id": "x" * 129}, {"keyword": ""}, {"keyword": " "},
                {"keyword": "x" * 201}, {"keyword": "\x1c"}, {"start_time": "PRIVATE"},
                {"start_time": "2026-01-01T12:00:00"}, {"end_time": "2026-02-30T00:00:00Z"},
                {"start_time": STAMP, "end_time": "2026-01-01T13:59:59+02:00"},
            ):
                with self.subTest(filters=filters):
                    self.get(ALERTS, 422, **filters)
            connect.assert_not_called()

    def test_bad_query_shapes_before_database_access(self):
        history = f"{ALERTS}/AI-001-x/history"
        with patch.object(repo, "_connect_read_only") as connect:
            for path in (ALERTS, history):
                for query in (
                    "limit=-1", "offset=-1", "limit=0", "limit=101", f"offset={2**63}",
                    "limit=1.0", "offset=1e2", "limit=+2", "offset=", "limit=1&limit=1",
                    "offset=-1&offset=0", "unexpected=PRIVATE",
                ):
                    with self.subTest(query=query, path=path):
                        self.get(f"{path}?{query}", 422)
            self.get(ALERTS + "?severity=high&severity=low", 422)
            self.get(history + "?status=open", 422)
            self.get(ALERTS + "/AI-001-x?limit=1", 422)
            connect.assert_not_called()

    def test_history_lifecycle_notes_and_stable_order(self):
        key = self.save()
        note = "<script>untrusted</script>\nSecond line"
        with patch.object(repo, "get_utc_timestamp", return_value=STAMP):
            repo.update_alert_status(key, "acknowledged")
            repo.update_alert_status(key, "investigating")
            repo.add_analyst_note(key, note)
            repo.update_alert_status(key, "acknowledged")
            repo.update_alert_status(key, "investigating")
            repo.update_alert_status(key, "closed", "Resolved.")
            repo.update_alert_status(key, "acknowledged", "Reopened.")
        self.execute("ALTER TABLE alert_history ADD COLUMN internal TEXT DEFAULT 'PRIVATE'")
        path = f"{ALERTS}/{key}/history"
        page = self.get(path)
        self.assertEqual((page["total"], page["limit"], page["offset"]), (8, 25, 0))
        rows = page["history"]
        self.assertEqual(rows[3]["analyst_note"], note)
        self.assertEqual(rows[0]["action"], "created")
        self.assertEqual(rows[-1]["previous_status"], "closed")
        self.assertEqual(rows[-1]["new_status"], "acknowledged")
        self.assertEqual(rows, [
            {name: entry[name] for name in HISTORY_KEYS}
            for entry in repo.get_alert_history(key)
        ])
        first = self.get(path, limit=1)
        self.assertTrue(first["has_more"])
        last = self.get(path, limit=100, offset=1)
        self.assertEqual(first["history"] + last["history"], rows)
        self.assertFalse(last["has_more"])
        self.assertEqual(self.get(path, offset=2**63 - 1)["history"], [])

    def test_existing_alert_with_empty_history(self):
        # Simulate an imported alert without a creation row.
        key = "AI-001-imported"
        self.execute(
            f"INSERT INTO alerts ({repo.ALERT_COLUMNS}) VALUES "
            "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (key, "AI-001", "imported", STAMP, SOURCE, "Example", "high", "category",
             "Description", "Review", "open", None, None, STAMP),
        )
        self.assertEqual(self.get(f"{ALERTS}/{key}/history"), {
            "total": 0, "count": 0, "limit": 25, "offset": 0,
            "has_more": False, "history": [],
        })

    def test_history_uses_one_snapshot_during_concurrent_insert(self):
        key = self.save()
        path = f"{ALERTS}/{key}/history"
        with closing(repo.get_alert_connection()) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            connect = repo._connect_read_only
            statements = []

            def trace(sql):
                statements.append(sql)
                if "COUNT(*)" in sql:
                    repo.add_analyst_note(key, "Committed after the existence check")

            def traced_reader():
                db = connect()
                db.set_trace_callback(trace)
                return db

            with patch.object(repo, "_connect_read_only", side_effect=traced_reader) as read:
                page = self.get(path, limit=2)
                read.assert_called_once()
            self.assertEqual((page["total"], len(page["history"])), (1, 1))
            self.assertTrue(any("LIMIT 2 OFFSET 0" in sql for sql in statements))
            self.assertEqual(self.get(path)["total"], 2)

    def test_history_repository_bounds_before_opening(self):
        with patch.object(repo, "_connect_read_only") as read:
            for args in ({"limit": True}, {"limit": 101}, {"offset": -1}, {"offset": 2**63}):
                with self.assertRaises(ValueError):
                    repo.list_alert_history("AI-001-test", **args)
            read.assert_not_called()

    def test_reads_are_query_only_and_paginated_in_sql(self):
        key = self.save()
        statements = []
        connect = repo._connect_read_only

        def reader():
            db = connect()
            self.assertEqual(db.execute("PRAGMA query_only").fetchone()[0], 1)
            db.set_trace_callback(statements.append)
            return db

        with patch.object(repo, "_connect_read_only", side_effect=reader) as read:
            self.get(limit=1, offset=0)
            self.get(f"{ALERTS}/{key}")
            self.get(f"{ALERTS}/{key}/history", limit=1)
            self.assertEqual(read.call_count, 3)
        self.assertEqual(sum("LIMIT 1 OFFSET 0" in s for s in statements), 2)
        self.assertFalse(any("SELECT *" in s for s in statements))
        with closing(connect()) as db:
            db.execute("PRAGMA query_only=OFF")
            with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
                db.execute("UPDATE alerts SET name=name WHERE 0")

    def test_missing_and_uninitialized_storage_stays_unchanged(self):
        missing = self.path.parent / "missing" / "data.db"
        empty = self.path.parent / "empty.db"
        empty.touch()
        for path in (missing, empty):
            with patch.object(repo, "ALERT_DATABASE_PATH", path):
                for suffix in ("", "/AI-001-x", "/AI-001-x/history"):
                    self.get(ALERTS + suffix, 503)
        self.assertFalse(missing.parent.exists())
        self.assertEqual(empty.read_bytes(), b"")

    def test_database_failure_is_sanitized_on_all_routes(self):
        with patch.object(repo, "_connect_read_only",
                          side_effect=sqlite3.DatabaseError("private/path SELECT secret")):
            for suffix in ("", "/AI-001-x", "/AI-001-x/history"):
                self.get(ALERTS + suffix, 503)

    def test_corrupt_alert_rows_fail_closed(self):
        healthy = self.save("healthy")
        for i, (field, invalid) in enumerate((
            ("timestamp", "PRIVATE"), ("source_timestamp", "2026-01-01T12:00:00"),
            ("updated_at", "invalid"), ("name", " "), ("category", ""),
            ("rule_id", "AI-999"), ("investigation_id", "wrong"),
            ("window_seconds", -1), ("event_count", 0), ("description", ""),
            ("recommended_action", " "),
        )):
            with self.subTest(field=field):
                key = self.save(f"damaged-{i}")
                self.execute(f"UPDATE alerts SET {field}=? WHERE alert_id=?", (invalid, key))
                self.get(f"{ALERTS}/{key}", 503)
                self.get(ALERTS, 503, keyword=key)
        self.get(ALERTS, 503)
        self.assertEqual(self.get(f"{ALERTS}/{healthy}")["alert_id"], healthy)

    def test_invalid_creation_time_cannot_be_silently_excluded_by_a_bound(self):
        key = self.save()
        healthy = self.save("healthy")
        self.execute("UPDATE alerts SET timestamp=? WHERE alert_id=?", ("bad", key))
        self.get(ALERTS, 503, end_time=STAMP, limit=1)
        self.get(ALERTS, 503, start_time=STAMP, limit=1)
        self.assertEqual(self.get(f"{ALERTS}/{healthy}")["alert_id"], healthy)

    def test_corrupt_history_fails_closed(self):
        for i, (field, invalid) in enumerate((
            ("timestamp", "PRIVATE"), ("new_status", "closed"),
            ("action", "unknown"), ("analyst_note", "unexpected"),
        )):
            with self.subTest(field=field):
                key = self.save(str(i))
                self.execute(f"UPDATE alert_history SET {field}=? WHERE alert_id=?",
                             (invalid, key))
                self.get(f"{ALERTS}/{key}/history", 503)

    def test_invalid_status_changes_and_notes_fail_only_the_affected_page(self):
        key = self.save()
        path = f"{ALERTS}/{key}/history"
        repo.update_alert_status(key, "acknowledged")
        repo.update_alert_status(key, "investigating")
        repo.update_alert_status(key, "closed", "Reviewed")
        for previous, note in (("open", "Skipped steps"), ("investigating", None),
                               ("investigating", "x" * 2001)):
            with self.subTest(previous=previous, length=len(note or "")):
                self.execute(
                    "UPDATE alert_history SET previous_status=?, analyst_note=? "
                    "WHERE alert_id=? AND new_status='closed'",
                    (previous, note, key),
                )
                self.get(path, 503)
                self.get(path, 503, offset=3)
                self.assertEqual(self.get(path, limit=3)["count"], 3)

    def test_write_methods_and_cross_origin_access(self):
        key = self.save()
        for suffix in ("", f"/{key}", f"/{key}/history"):
            path = ALERTS + suffix
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                response = self.client.request(method, path)
                self.assertEqual(response.status_code, 405)
                self.assertEqual(response.headers["cache-control"], "no-store")
            for method in ("GET", "OPTIONS"):
                response = self.client.request(
                    method, path, headers={"Origin": "https://example.org",
                                            "Access-Control-Request-Method": "GET"}
                )
                self.assertNotIn("access-control-allow-origin", response.headers)
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertEqual(self.client.get(path).status_code, 404)
