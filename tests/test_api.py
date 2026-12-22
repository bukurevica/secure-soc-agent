import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from src import investigation_repository as repository
from src.api import create_app
from tests.fixtures.deployment import legacy_data


HISTORY = "/api/v1/investigations"
SAVED_AT = "2026-11-24T10:22:14.123000+00:00"
EVENT = {
    "event_id": "EVT-000009",
    "timestamp": "2026-11-24T10:15:00Z",
    "event_type": "authentication",
    "source": "windows_security",
    "source_event_id": "4625",
    "severity": "low",
    "host": "TEST-01",
    "user": "test.user",
    "src_ip": "192.0.2.1",
    "dest_ip": None,
    "process_name": None,
    "parent_process_name": None,
    "action": "logon",
    "outcome": "failure",
}


class ApiStartupTests(unittest.TestCase):
    def test_import_and_health_are_independent_of_storage_and_inference(self):
        # Use a fresh interpreter because CLI tests import the model modules.
        check = dedent("""
            import sys
            from pathlib import Path
            from tempfile import TemporaryDirectory
            from unittest.mock import patch
            from fastapi.testclient import TestClient

            import os
            from src.deployment import provision_storage
            installation = TemporaryDirectory()
            root = Path(installation.name).resolve()
            provision_storage("legacy_demo", root)
            os.environ.update(ABI_API_PROFILE="legacy_demo", ABI_STORAGE_ROOT=str(root))
            os.environ.pop("ABI_PRINCIPALS_FILE", None)
            with patch("sqlite3.connect", side_effect=AssertionError) as connect:
                from src.api import app
                with TestClient(app) as client:
                    response = client.get("/api/v1/health")
                    assert response.status_code == 200
                    assert response.json() == {"status": "ok"}
                connect.assert_not_called()
                assert sum(len(item) for item in app.openapi()["paths"].values()) == 10
                assert "src.job_repository" not in sys.modules
                assert "src.investigation_worker" not in sys.modules

            from src import alert_repository as alerts
            from src import investigation_repository as cases
            from src.detection_engine import create_alert
            root = root / "data"
            with patch.object(
                alerts, "ALERT_DATABASE_PATH", Path(root) / "test.db"
            ), patch.object(
                cases, "INVESTIGATION_DATABASE_PATH", Path(root) / "cases.db"
            ), TestClient(app) as client:
                cases.initialize_investigation_database()
                alerts.initialize_alert_database()
                alerts.insert_alert(create_alert("AI-001", {
                    "timestamp": "2026-01-01T00:00:00Z", "investigation_id": "example"
                }))
                for suffix in ("", "/AI-001-example", "/AI-001-example/history"):
                    assert client.get("/api/v1/alerts" + suffix).status_code == 200
                for name in ("alerts", "investigations"):
                    assert client.get("/api/v1/dashboard/" + name).status_code == 200

            for module in ("src.investigation_agent", "src.local_model", "ollama",
                           "src.alert_processor", "src.stateful_detection"):
                assert module not in sys.modules, module
        """)
        subprocess.run(
            [sys.executable, "-c", check],
            cwd=Path(__file__).resolve().parents[1],
            check=True,
            timeout=15,
        )


class InvestigationApiTests(unittest.TestCase):
    def setUp(self):
        directory = legacy_data(self)
        self.database = Path(directory) / "case history.db"
        self.enterContext(
            patch.object(repository, "INVESTIGATION_DATABASE_PATH", self.database)
        )
        repository.initialize_investigation_database()
        self.client = self.enterContext(TestClient(create_app()))

    def save_case(self, verdict="ESCALATE_TO_TIER_2"):
        case_id = str(uuid4())
        case = {
            "investigation_id": case_id,
            "verdict": verdict,
            "report": f"VERDICT: {verdict}\n\nEvidence: EVT-000009.",
            "duration_ms": 712,
            "timeline": [EVENT.copy()],
            "audit_entries": [
                {
                    "tool": "search_security_events",
                    "arguments": {"text_contains": "PRIVATE"},
                }
            ],
        }
        with patch.object(repository, "get_utc_timestamp", return_value=SAVED_AT):
            self.assertTrue(repository.save_investigation(case))
        return case_id

    def get(self, url, status=200):
        response = self.client.get(url)
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.headers["content-type"], "application/json")
        return response.json()

    def test_empty_history_defaults(self):
        self.assertEqual(
            self.get(HISTORY),
            {
                "total": 0,
                "count": 0,
                "limit": 25,
                "offset": 0,
                "has_more": False,
                "investigations": [],
            },
        )

    def test_pages_use_repository_limit_offset_and_stable_order(self):
        case_ids = sorted(self.save_case() for _ in range(3))
        with patch.object(
            repository, "list_investigations", wraps=repository.list_investigations
        ) as read:
            first = self.get(f"{HISTORY}?limit=2&offset=0")
            read.assert_called_once_with(limit=2, offset=0)

        self.assertEqual(first["total"], 3)
        self.assertEqual(first["count"], 2)
        self.assertTrue(first["has_more"])
        last = self.get(f"{HISTORY}?limit=2&offset=2")
        self.assertEqual(last["count"], 1)
        self.assertFalse(last["has_more"])
        rows = first["investigations"] + last["investigations"]
        self.assertEqual([row["investigation_id"] for row in rows], case_ids)
        self.assertEqual(
            rows[0],
            {
                "investigation_id": case_ids[0],
                "timestamp": SAVED_AT,
                "verdict": "ESCALATE_TO_TIER_2",
                "duration_ms": 712,
                "event_count": 1,
                "tool_call_count": 1,
            },
        )

    def test_pagination_boundaries(self):
        self.save_case()
        self.assertEqual(self.get(f"{HISTORY}?limit=1")["count"], 1)
        page = self.get(f"{HISTORY}?limit=100&offset={2**63 - 1}")
        self.assertEqual(page["limit"], 100)
        self.assertEqual(page["offset"], 2**63 - 1)
        self.assertEqual(page["total"], 1)
        self.assertEqual(page["investigations"], [])
        self.assertFalse(page["has_more"])

    def test_invalid_pagination_rejected_before_reading_history(self):
        with patch.object(repository, "list_investigations") as read:
            for query in (
                "limit=0", "limit=-1", "limit=101", "limit=1.5", "limit=",
                "offset=-1", "offset=1.0", "offset=PRIVATE", f"offset={2**63}",
                "limit=101&limit=1", "offset=-1&offset=0", "sort=PRIVATE",
            ):
                with self.subTest(query=query):
                    error = self.get(f"{HISTORY}?{query}", 422)
                    self.assertNotIn("PRIVATE", str(error))
            read.assert_not_called()

    def test_detail_preserves_stored_verdict_timestamps_and_evidence(self):
        for verdict in (
            "ESCALATE_TO_TIER_2", "CLOSE_AS_BENIGN", "INSUFFICIENT_EVIDENCE"
        ):
            with self.subTest(verdict=verdict):
                case_id = self.save_case(verdict)
                self.assertEqual(
                    self.get(f"{HISTORY}/{case_id}"),
                    {
                        "investigation_id": case_id,
                        "timestamp": SAVED_AT,
                        "verdict": verdict,
                        "report": f"VERDICT: {verdict}\n\nEvidence: EVT-000009.",
                        "duration_ms": 712,
                        "event_count": 1,
                        "tool_call_count": 1,
                        "timeline": [EVENT],
                        "tools": [{"tool_name": "search_security_events"}],
                    },
                )

    def test_schemas_filter_extra_fields_even_if_repository_returns_them(self):
        case_id = self.save_case()
        page = repository.list_investigations()
        page["investigations"][0].update(report="PRIVATE", timeline_json="PRIVATE")
        with patch.object(repository, "list_investigations", return_value=page):
            self.assertNotIn("PRIVATE", str(self.get(HISTORY)))

        detail = repository.get_investigation_by_id(case_id)
        detail.update(audit_entries="PRIVATE", tools_json="PRIVATE")
        detail["timeline"][0].update(command_line="PRIVATE", message="PRIVATE")
        detail["tools"][0].update(arguments="PRIVATE", call_id="PRIVATE")
        with patch.object(repository, "get_investigation_by_id", return_value=detail):
            self.assertNotIn("PRIVATE", str(self.get(f"{HISTORY}/{case_id}")))

    def test_unknown_canonical_id(self):
        self.assertEqual(
            self.get(f"{HISTORY}/{uuid4()}", 404),
            {"detail": "Investigation not found."},
        )

    def test_noncanonical_or_wrong_version_id_rejected_before_lookup(self):
        with patch.object(repository, "get_investigation_by_id") as read:
            for invalid in (
                "PRIVATE",
                "bf78cf2e-76a3-11ee-b962-0242ac120002",
                "BF78CF2E-76A3-41EE-B962-0242AC120002",
                uuid4().hex,
                "{" + str(uuid4()) + "}",
            ):
                with self.subTest(invalid=invalid):
                    error = self.get(f"{HISTORY}/{invalid}", 422)
                    self.assertNotIn(invalid, str(error))
            read.assert_not_called()

    def test_missing_database_is_not_created(self):
        path = self.database.parent / "absent" / "history.db"
        with patch.object(repository, "INVESTIGATION_DATABASE_PATH", path):
            for url in (HISTORY, f"{HISTORY}/{uuid4()}"):
                self.assertEqual(
                    self.get(url, 503), {"detail": "Investigation history unavailable."}
                )
            self.assertFalse(path.parent.exists())
            self.assertEqual(self.get("/api/v1/health"), {"status": "ok"})

    def test_existing_empty_file_is_not_initialized(self):
        path = self.database.parent / "uninitialized.db"
        path.touch()
        with patch.object(repository, "INVESTIGATION_DATABASE_PATH", path):
            self.get(HISTORY, 503)
            self.get(f"{HISTORY}/{uuid4()}", 503)
        self.assertEqual(path.read_bytes(), b"")

    def test_storage_errors_never_expose_paths_sql_or_internal_details(self):
        for method, url, failure in (
            ("list_investigations", HISTORY, sqlite3.OperationalError),
            ("get_investigation_by_id", f"{HISTORY}/{uuid4()}", OSError),
        ):
            with self.subTest(method=method), patch.object(
                repository, method, side_effect=failure("SELECT * FROM private /db")
            ):
                self.assertEqual(
                    self.get(url, 503), {"detail": "Investigation history unavailable."}
                )

    def test_invalid_timestamp_fails_affected_page_and_detail_only(self):
        healthy_id = self.save_case()
        damaged_id = self.save_case()
        # Year zero is invalid and sorts after the healthy row, newest first.
        with closing(repository.get_investigation_connection()) as connection:
            with connection:
                connection.execute(
                    "UPDATE investigations SET timestamp = ? "
                    "WHERE investigation_id = ?",
                    ("0000-01-01T00:00:00Z", damaged_id),
                )

        unavailable = {"detail": "Investigation history unavailable."}
        self.assertEqual(self.get(HISTORY, 503), unavailable)
        self.assertEqual(self.get(f"{HISTORY}/{damaged_id}", 503), unavailable)

        healthy = self.get(f"{HISTORY}/{healthy_id}")
        self.assertEqual(healthy["investigation_id"], healthy_id)
        self.assertEqual(healthy["timestamp"], SAVED_AT)
        self.assertEqual(healthy["timeline"], [EVENT])

        page = self.get(f"{HISTORY}?limit=1")
        self.assertEqual(page["total"], 2)
        self.assertTrue(page["has_more"])
        self.assertEqual(page["investigations"][0]["investigation_id"], healthy_id)
        self.assertEqual(self.get(f"{HISTORY}?limit=1&offset=1", 503), unavailable)

    def test_damaged_detail_json_does_not_prevent_listing_summaries(self):
        case_id = self.save_case()
        with closing(repository.get_investigation_connection()) as connection:
            with connection:
                connection.execute(
                    "UPDATE investigations SET timeline_json = ? WHERE investigation_id = ?",
                    ("INVALID_PRIVATE_JSON", case_id),
                )
        self.assertEqual(self.get(HISTORY)["count"], 1)
        self.assertEqual(
            self.get(f"{HISTORY}/{case_id}", 503),
            {"detail": "Investigation history unavailable."},
        )

    def test_invalid_stored_fields_and_inconsistent_snapshots_fail_closed(self):
        case_id = self.save_case()
        detail = repository.get_investigation_by_id(case_id)
        for changes in (
            {"tools": [{"tool_name": "PRIVATE"}]},
            {"timeline": [{"event_id": "PRIVATE"}]},
            {"event_count": 2},
            {"tool_call_count": 0},
            {"report": "VERDICT: CLOSE_AS_BENIGN"},
        ):
            with self.subTest(changes=changes), patch.object(
                repository, "get_investigation_by_id", return_value=detail | changes
            ):
                self.assertEqual(
                    self.get(f"{HISTORY}/{case_id}", 503),
                    {"detail": "Investigation history unavailable."},
                )

    def test_only_approved_routes_and_no_cross_origin_access(self):
        paths = self.client.app.openapi()["paths"]
        writes = {
            "/api/v1/alerts/{alert_id}/status": "patch",
            "/api/v1/alerts/{alert_id}/notes": "post",
        }
        self.assertEqual(
            set(paths),
            {
                "/api/v1/health",
                HISTORY,
                HISTORY + "/{investigation_id}",
                "/api/v1/alerts",
                "/api/v1/alerts/{alert_id}",
                "/api/v1/alerts/{alert_id}/history",
                "/api/v1/dashboard/alerts",
                "/api/v1/dashboard/investigations",
                *writes,
            },
        )
        for path, operations in paths.items():
            self.assertEqual(set(operations), {writes.get(path, "get")})
        self.assertEqual(self.client.post(HISTORY).status_code, 405)
        response = self.client.get(HISTORY, headers={"Origin": "https://example.org"})
        self.assertNotIn("access-control-allow-origin", response.headers)
