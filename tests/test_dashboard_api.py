import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from src import alert_repository as alerts
from src import investigation_repository as cases
from src.api import create_app
from src.correlation_policy import enforce_correlation_policy
from src.detection_engine import DETECTION_RULES, create_alert


ALERTS = "/api/v1/dashboard/alerts"
CASES = "/api/v1/dashboard/investigations"
ESCALATE = "ESCALATE_TO_TIER_2"
BENIGN = "CLOSE_AS_BENIGN"
INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
STAMP = "2026-01-01T12:00:00Z"
EVENT = {
    "event_id": "EVT-000052", "timestamp": STAMP, "event_type": "authentication",
    "source": "windows_security", "source_event_id": "4625", "severity": "low",
    "host": "TEST-01", "user": "PRIVATE", "action": "logon", "outcome": "failure",
}
DATABASES = (
    (ALERTS, alerts, "ALERT_DATABASE_PATH", "get_alert_statistics"),
    (CASES, cases, "INVESTIGATION_DATABASE_PATH", "get_investigation_statistics"),
)


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        for _, module, attr, _ in DATABASES:
            self.enterContext(patch.object(module, attr, self.root / (attr + ".db")))
        alerts.initialize_alert_database()
        cases.initialize_investigation_database()
        self.client = self.enterContext(TestClient(create_app()))

    def get(self, url, status=200):
        response = self.client.get(url)
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.headers["cache-control"], "no-store")
        body = response.json()
        if status == 503:
            domain = "Alert" if url == ALERTS else "Investigation"
            self.assertEqual(body, {"detail": f"{domain} statistics unavailable."})
        elif status == 422:
            self.assertEqual(body, {"detail": "Invalid request parameters."})
        return body

    def alert(self, suffix="rejected-4", rule="AI-001", severity="high", status="open"):
        item = create_alert(rule, {"timestamp": STAMP, "investigation_id": suffix})
        item["severity"] = severity
        self.assertTrue(alerts.insert_alert(item))
        key = item["alert_id"]
        for step in ("acknowledged", "investigating", "closed"):
            if status == "open":
                break
            alerts.update_alert_status(key, step, "PRIVATE note")
            if step == status:
                break
        return key

    def save(self, verdict=ESCALATE, duration=0, evidence=False, calls=0):
        key = str(uuid4())
        self.assertTrue(cases.save_investigation({
            "investigation_id": key, "duration_ms": duration, "verdict": verdict,
            "report": f"VERDICT: {verdict}\n\nPRIVATE report",
            "timeline": [EVENT.copy()] if evidence else [],
            "audit_entries": [{"tool": "search_security_events"} for _ in range(calls)],
        }))
        return key

    def test_empty_alert_contract(self):
        self.assertEqual(self.get(ALERTS), {
            "total_alerts": 0, "unresolved_alerts": 0, "priority_alerts": 0,
            "affected_investigations": 0, "investigations_with_unresolved_alerts": 0,
            "closure_rate_percent": 0.0,
            "severity_distribution": dict(critical=0, high=0, medium=0, low=0),
            "status_distribution": dict(open=0, acknowledged=0, investigating=0, closed=0),
            "rule_frequency": dict.fromkeys(DETECTION_RULES, 0),
        })

    def test_empty_investigation_contract(self):
        self.assertEqual(self.get(CASES), {
            "total_investigations": 0, "escalated_investigations": 0,
            "benign_investigations": 0, "insufficient_evidence_investigations": 0,
            "escalation_rate_percent": 0.0, "benign_rate_percent": 0.0,
            "insufficient_evidence_rate_percent": 0.0,
            "verdict_distribution": {ESCALATE: 0, BENIGN: 0, INSUFFICIENT: 0},
            "average_duration_ms": None, "minimum_duration_ms": None,
            "maximum_duration_ms": None, "total_evidence_events": 0,
            "average_evidence_events": None, "total_tool_calls": 0, "average_tool_calls": None,
        })

    def test_rejected_id_needs_no_saved_case(self):
        self.alert(rule="AI-006", severity="medium")
        stats = self.get(ALERTS)
        self.assertEqual(stats["affected_investigations"], 1)
        self.assertEqual(stats["investigations_with_unresolved_alerts"], 1)
        self.assertEqual(stats["rule_frequency"], dict.fromkeys(DETECTION_RULES, 0) | {"AI-006": 1})
        self.assertEqual(self.get(CASES)["total_investigations"], 0)

    def test_new_registry_key_is_present_even_without_matches(self):
        with patch.dict(DETECTION_RULES, {"TEST-ONLY": {}}):
            self.assertEqual(self.get(ALERTS)["rule_frequency"]["TEST-ONLY"], 0)

    def test_entirely_closed_alert_set(self):
        self.alert(status="closed")
        stats = self.get(ALERTS)
        self.assertEqual(stats["closure_rate_percent"], 100.0)
        self.assertEqual(stats["priority_alerts"], 0)
        self.assertEqual(stats["unresolved_alerts"], 0)
        self.assertEqual(stats["investigations_with_unresolved_alerts"], 0)

    def test_all_rules_severities_and_statuses(self):
        levels = ("critical", "high", "medium", "low")
        states = ("closed", "investigating", "acknowledged", "open")
        for i, rule in enumerate(sorted(DETECTION_RULES)):
            self.alert(f"group-{i // 2}", rule, levels[i % 4], states[i % 4])
        self.assertEqual(self.get(ALERTS), {
            "total_alerts": 8, "unresolved_alerts": 6, "priority_alerts": 2,
            "affected_investigations": 4, "investigations_with_unresolved_alerts": 4,
            "closure_rate_percent": 25.0, "severity_distribution": dict.fromkeys(levels, 2),
            "status_distribution": dict.fromkeys(states, 2),
            "rule_frequency": dict.fromkeys(DETECTION_RULES, 1),
        })

    def test_closed_priority_alert_and_reopening(self):
        key = self.alert(status="closed")
        self.alert("second", severity="low")
        self.alert("second", "AI-002", severity="critical")
        stats = self.get(ALERTS)
        self.assertEqual(stats["closure_rate_percent"], 33.33)
        self.assertEqual(stats["priority_alerts"], 1)
        self.assertEqual(stats["investigations_with_unresolved_alerts"], 1)
        alerts.update_alert_status(key, "acknowledged", "Check again")
        stats = self.get(ALERTS)
        self.assertEqual(stats["priority_alerts"], 2)
        self.assertEqual(stats["closure_rate_percent"], 0.0)
        self.assertEqual(stats["investigations_with_unresolved_alerts"], 2)

    def test_zero_duration_and_final_policy_verdict(self):
        final = enforce_correlation_policy(BENIGN, {"EVT-000052"})
        self.assertEqual(final, INSUFFICIENT)
        self.save(final)
        stats = self.get(CASES)
        self.assertEqual(stats["total_investigations"], 1)
        self.assertEqual(stats["verdict_distribution"], {ESCALATE: 0, BENIGN: 0, INSUFFICIENT: 1})
        self.assertEqual(stats["insufficient_evidence_rate_percent"], 100.0)
        for field in ("minimum_duration_ms", "maximum_duration_ms", "average_duration_ms",
                      "average_evidence_events", "average_tool_calls"):
            self.assertEqual(stats[field], 0)

    def test_repeated_evidence_and_independently_rounded_rates(self):
        self.save(ESCALATE, 0, True, 2)
        self.save(BENIGN, 10, True, 1)
        self.save(INSUFFICIENT, 21, False, 1)
        self.assertEqual(self.get(CASES), {
            "total_investigations": 3, "escalated_investigations": 1,
            "benign_investigations": 1, "insufficient_evidence_investigations": 1,
            "escalation_rate_percent": 33.33, "benign_rate_percent": 33.33,
            "insufficient_evidence_rate_percent": 33.33,
            "verdict_distribution": {ESCALATE: 1, BENIGN: 1, INSUFFICIENT: 1},
            "average_duration_ms": 10.33, "minimum_duration_ms": 0, "maximum_duration_ms": 21,
            "total_evidence_events": 2, "average_evidence_events": 0.67,
            "total_tool_calls": 4, "average_tool_calls": 1.33,
        })

    def test_no_record_fields_or_snapshot_decoding(self):
        key = self.alert(status="closed")
        case_id = self.save(evidence=True, calls=1)
        with closing(cases.get_investigation_connection()) as db, db:
            db.execute("UPDATE investigations SET timeline_json='PRIVATE', tools_json='PRIVATE'")
        with patch.object(cases, "prepare_timeline", side_effect=AssertionError):
            both = str((self.get(CASES), self.get(ALERTS)))
        for secret in (key, case_id, "rejected-4", "EVT-000052", "PRIVATE", "search_security_events"):
            self.assertNotIn(secret, both)

    def test_corrupt_stored_alert_categories_and_ids(self):
        self.alert()
        with closing(alerts.get_alert_connection()) as db:
            db.execute("PRAGMA ignore_check_constraints=ON")
            for field, bad, valid in (
                ("severity", "PRIVATE", "high"), ("status", "PRIVATE", "open"),
                ("rule_id", "AI-999", "AI-001"), ("investigation_id", "bad id", "rejected-4"),
                ("investigation_id", b"blob", "rejected-4"),
            ):
                with self.subTest(field=field, bad=bad):
                    with db:
                        db.execute(f"UPDATE alerts SET {field}=?", (bad,))
                    self.get(ALERTS, 503)
                    with db:
                        db.execute(f"UPDATE alerts SET {field}=?", (valid,))
        self.get(ALERTS)

    def test_corrupt_verdict_or_counter_cannot_hide_in_a_valid_total(self):
        self.save(duration=100, evidence=True, calls=3)
        key = self.save(duration=100, evidence=True, calls=3)
        with closing(cases.get_investigation_connection()) as db:
            db.execute("PRAGMA ignore_check_constraints=ON")
            for field, original in (("verdict", ESCALATE), ("duration_ms", 100),
                                    ("event_count", 1), ("tool_call_count", 3)):
                for bad in ("PRIVATE", -1, 1.5, b"blob", float("inf")):
                    with self.subTest(field=field, bad=bad):
                        sql = f"UPDATE investigations SET {field}=? WHERE investigation_id=?"
                        with db:
                            db.execute(sql, (bad, key))
                        self.get(CASES, 503)
                        with db:
                            db.execute(sql, (original, key))
        self.get(CASES)

    def test_invalid_alert_aggregates(self):
        self.alert()
        stats = alerts.get_alert_statistics()
        for changes in (
            {"priority_alerts": 2}, {"unresolved_alerts": 2}, {"affected_investigations": 0},
            {"investigations_with_unresolved_alerts": 2}, {"closure_rate_percent": 0.01},
            {"total_alerts": True}, {"priority_alerts": -1}, {"status_distribution": {}},
            {"severity_distribution": stats["severity_distribution"] | {"low": 1}},
            {"rule_frequency": stats["rule_frequency"] | {"PRIVATE": 0}},
            {"rule_frequency": stats["rule_frequency"] | {"AI-001": 0}},
            {"rule_frequency": {"AI-001": 1}},
            {"analyst_note": "PRIVATE"},
        ):
            with self.subTest(changes=changes), patch.object(
                alerts, "get_alert_statistics", return_value=stats | changes
            ):
                self.get(ALERTS, 503)

    def test_invalid_case_aggregates(self):
        self.save(duration=12)
        stats = cases.get_investigation_statistics()
        for changes in (
            {"average_duration_ms": float("nan")}, {"average_duration_ms": 13.0},
            {"average_evidence_events": float("inf")}, {"average_tool_calls": -1.0},
            {"maximum_duration_ms": None}, {"minimum_duration_ms": 13},
            {"total_tool_calls": "0"}, {"total_evidence_events": 1},
            {"benign_investigations": 1}, {"escalation_rate_percent": 99.99},
            {"benign_rate_percent": 101.0}, {"verdict_distribution": {ESCALATE: 1}},
            {"report": "PRIVATE"},
        ):
            with self.subTest(changes=changes), patch.object(
                cases, "get_investigation_statistics", return_value=stats | changes
            ):
                self.get(CASES, 503)

    def test_invalid_empty_aggregates(self):
        for url, module, _, method in DATABASES:
            for key in (("affected_investigations", "closure_rate_percent") if url == ALERTS
                        else ("average_duration_ms", "minimum_duration_ms", "total_tool_calls")):
                with self.subTest(key=key), patch.object(
                    module, method, return_value=getattr(module, method)() | {key: 1}
                ):
                    self.get(url, 503)

    def test_null_in_legacy_counter_is_not_treated_as_zero(self):
        path = self.root / "legacy.db"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE investigations "
                       "(verdict TEXT, duration_ms INTEGER, event_count INTEGER, tool_call_count INTEGER)")
            db.execute("INSERT INTO investigations VALUES (?, 0, NULL, 0)", (BENIGN,))
        with patch.object(cases, "INVESTIGATION_DATABASE_PATH", path):
            self.get(CASES, 503)

    def test_integer_sum_overflow_is_sanitized(self):
        self.save()
        self.save()
        with closing(cases.get_investigation_connection()) as db, db:
            db.execute("UPDATE investigations SET tool_call_count=?", (2**63 - 1,))
        self.get(CASES, 503)

    def test_missing_storage_never_created_and_endpoints_are_independent(self):
        self.alert()
        self.save()
        missing = self.root / "missing" / "test.db"
        for url, module, attr, _ in DATABASES:
            with patch.object(module, attr, missing):
                self.get(url, 503)
                if url == ALERTS:
                    self.assertEqual(self.get(CASES)["total_investigations"], 1)
                else:
                    self.assertEqual(self.get(ALERTS)["total_alerts"], 1)
                self.assertFalse(missing.parent.exists())

    def test_uninitialized_and_corrupt_databases(self):
        for url, module, attr, _ in DATABASES:
            for content in (b"", b"PRIVATE corrupt file"):
                file = self.root / "invalid.db"
                file.write_bytes(content)
                with patch.object(module, attr, file):
                    self.get(url, 503)
                    self.get(ALERTS if url == CASES else CASES)
                    self.assertEqual(file.read_bytes(), content)

    def test_storage_exceptions_are_sanitized(self):
        for url, module, _, _ in DATABASES:
            with patch.object(module, "_connect_read_only",
                              side_effect=sqlite3.DatabaseError("PRIVATE /path SELECT *")):
                self.get(url, 503)

    def test_query_parameters_rejected_before_storage(self):
        with patch("sqlite3.connect", side_effect=AssertionError) as connect:
            for url in (ALERTS, CASES):
                for query in ("?limit=1", "?unknown=PRIVATE", "?x=1&x=1", "?empty"):
                    self.get(url + query, 422)
            connect.assert_not_called()

    def test_methods_and_origin_restrictions(self):
        for url in (ALERTS, CASES):
            for method in ("POST", "PATCH", "PUT", "DELETE", "OPTIONS", "GET"):
                response = self.client.request(method, url, headers={
                    "Origin": "https://example.org", "Access-Control-Request-Method": "GET"
                })
                self.assertEqual(response.status_code, 200 if method == "GET" else 405)
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertNotIn("access-control-allow-origin", response.headers)

    def test_read_only_bounded_queries_and_column_access(self):
        self.alert()
        self.save()
        for url, module, _, _ in DATABASES:
            connect = module._connect_read_only
            statements = []
            columns = set()

            def authorize(action, table, column, *unused):
                if action == sqlite3.SQLITE_READ and column:
                    columns.add((table, column))
                return sqlite3.SQLITE_OK

            def traced_connection():
                db = connect()
                self.assertEqual(db.execute("PRAGMA query_only").fetchone()[0], 1)
                db.set_authorizer(authorize)
                db.set_trace_callback(statements.append)
                return db

            with patch.object(module, "_connect_read_only", side_effect=traced_connection) as spy:
                self.get(url)
                spy.assert_called_once()
            selects = [s for s in statements if s.strip().upper().startswith("SELECT")]
            self.assertEqual(len(selects), 4 if url == ALERTS else 1)
            if url == ALERTS:
                allowed = ("severity", "status", "rule_id", "investigation_id")
                self.assertEqual(columns, {("alerts", c) for c in allowed})
            else:
                allowed = ("verdict", "duration_ms", "event_count", "tool_call_count")
                self.assertEqual(columns, {("investigations", c) for c in allowed})
            with closing(connect()) as db:
                db.execute("PRAGMA query_only=OFF")
                table = "alerts" if url == ALERTS else "investigations"
                with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
                    db.execute(f"UPDATE {table} SET investigation_id=investigation_id WHERE 0")

    def test_alert_summary_and_groups_share_snapshot(self):
        self.alert()
        with closing(alerts.get_alert_connection()) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            connect = alerts._connect_read_only

            def trace(sql):
                if "GROUP BY severity" in sql:
                    self.alert("concurrent", severity="critical")

            def reader():
                db = connect()
                db.set_trace_callback(trace)
                return db

            with patch.object(alerts, "_connect_read_only", side_effect=reader):
                first = self.get(ALERTS)
            self.assertEqual(first["total_alerts"], 1)
            self.assertEqual(first["severity_distribution"]["critical"], 0)
            self.assertEqual(self.get(ALERTS)["total_alerts"], 2)
