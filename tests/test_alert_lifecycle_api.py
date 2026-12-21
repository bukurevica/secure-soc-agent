import json
import os
import secrets
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import quote
from uuid import uuid4

from fastapi.testclient import TestClient

from src import alert_repository as repo
from src.alert_api_schemas import AlertDetail
from src.alert_lifecycle_api import MAX_BODY_BYTES
from src.api import create_app
from src.detection_engine import create_alert


BASE = "/api/v1/alerts"
ACK = {"status": "acknowledged"}
NOTE = {"analyst_note": "Synthetic note"}
WRITES = (("PATCH", "/status", ACK), ("POST", "/notes", NOTE))
STAMP = "2026-01-01T12:00:00Z"


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "alerts #1.db"
        self.enterContext(patch.object(repo, "ALERT_DATABASE_PATH", self.path))
        repo.initialize_alert_database()
        self.item = self.seed("rejected-4")
        self.key = self.item["alert_id"]
        self.url = BASE + "/" + self.key
        self.token = secrets.token_hex(32)
        while len(set(self.token)) < 12:
            self.token = secrets.token_hex(32)
        self.enterContext(patch.dict(os.environ, {
            "ABI_ALERT_WRITES": "1", "ABI_ALERT_WRITE_TOKEN": self.token,
        }))
        self.app = create_app()
        self.client = self.enterContext(TestClient(self.app))
        self.tag = self.client.get(self.url).headers["etag"]

    def seed(self, suffix):
        item = create_alert("AI-006", {"timestamp": STAMP, "investigation_id": suffix})
        item.update(event_count=5, window_seconds=600)
        self.assertTrue(repo.insert_alert(item))
        return item

    def headers(self, tag=None):
        return {"Authorization": "Bearer " + self.token, "If-Match": tag or self.tag}

    def check(self, response, expected):
        self.assertEqual(response.status_code, expected)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertNotIn(self.token, response.text)
        self.assertNotIn(self.token, str(response.headers))
        if expected >= 400:
            self.assertEqual(set(response.json()), {"detail"})
            self.assertNotIn("etag", response.headers)
            for private in ("PRIVATE", "SELECT", "sqlite", str(self.root), "Traceback"):
                self.assertNotIn(private, response.text)
        return response

    def send(self, body, code=200, *, tag=None, url=None, note=False):
        method, suffix, _ = WRITES[int(note)]
        r = self.client.request(method, (url or self.url) + suffix,
                                headers=self.headers(tag), json=body)
        return self.check(r, code)

    def state(self):
        return repo.get_alert_by_id(self.key), repo.get_alert_history(self.key)

    def test_disabled_by_default_and_unsafe_configuration(self):
        for flag, token in (
            (None, None), (None, self.token), ("0", self.token), ("true", self.token),
            ("1", None), ("1", ""), ("1", "x" * 64), ("1", "a" * 64),
            ("1", secrets.token_hex(16)), ("1", self.token + " "),
            ("1", self.token[:32] * 2),
        ):
            with self.subTest(flag=flag), patch.dict(os.environ):
                for key, value in (("ABI_ALERT_WRITES", flag), ("ABI_ALERT_WRITE_TOKEN", token)):
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value
                with patch("sqlite3.connect", side_effect=AssertionError):
                    self.send(ACK, 403)
                    self.send(NOTE, 403, note=True)
                self.assertEqual(self.client.get(self.url).headers["etag"], self.tag)

    def test_missing_wrong_malformed_or_duplicate_authorization(self):
        good = "Bearer " + self.token
        for value in (None, "", "Bearer", "Basic " + self.token, self.token,
                      "Bearer " + secrets.token_hex(32), good + ", " + good,
                      good + " extra", good + " ", "Bearer\t" + self.token):
            headers = {} if value is None else {"Authorization": value}
            with patch("sqlite3.connect", side_effect=AssertionError):
                for method, suffix, body in WRITES:
                    r = self.client.request(method, self.url + suffix, headers=headers, json=body)
                    self.check(r, 401)
                    self.assertEqual(r.headers["www-authenticate"], "Bearer")
        headers = [("Authorization", good)] * 2 + [("If-Match", self.tag)]
        self.check(self.client.post(self.url + "/notes", headers=headers, json=NOTE), 401)

    def test_auth_precedes_parsing_and_database_access(self):
        with patch("sqlite3.connect", side_effect=AssertionError):
            self.check(self.client.post(self.url + "/notes", content=b"PRIVATE"), 401)
        r = self.client.patch(self.url + "/status", json=ACK, headers={
            "Authorization": "bEaReR " + self.token, "If-Match": self.tag,
        })
        self.check(r, 200)

    def test_etag_is_stable_for_reads_and_scoped_to_alert(self):
        self.assertRegex(self.tag, r'^"[a-f0-9]{64}"$')
        other = self.seed(str(uuid4()))
        url = BASE + "/" + other["alert_id"]
        tag = self.client.get(url).headers["etag"]
        self.assertNotEqual(tag, self.tag)
        self.send(ACK, 412, url=url)
        self.send(ACK, tag=tag, url=url)
        self.assertEqual(self.tag, self.client.get(self.url).headers["etag"])

    def test_required_strong_single_if_match(self):
        with patch("sqlite3.connect", side_effect=AssertionError):
            for method, suffix, body in WRITES:
                for tag, code in ((None, 428), ("", 422), ("*", 422), ("bad", 422),
                                  (self.tag.strip('"'), 422), ("W/" + self.tag, 412),
                                  (self.tag + ", " + self.tag, 422)):
                    headers = self.headers()
                    if tag is None:
                        del headers["If-Match"]
                    else:
                        headers["If-Match"] = tag
                    self.check(self.client.request(method, self.url + suffix,
                                                   headers=headers, json=body), code)
                for extra in ("If-Match", "If-None-Match", "If-Unmodified-Since"):
                    headers = list(self.headers().items()) + [(extra, self.tag)]
                    self.check(self.client.request(method, self.url + suffix,
                                                   headers=headers, json=body), 422)
        self.send(ACK, 412, tag='"unrelated"')

    def test_all_transitions_and_history(self):
        tag = self.tag
        before, history = self.state()
        previous = "open"
        for i, status in enumerate(("acknowledged", "investigating", "acknowledged",
                                    "investigating", "closed", "acknowledged"), 1):
            timestamp = f"2026-02-01T00:00:0{i}Z"
            payload = {"status": status}
            if i > 1:
                payload["analyst_note"] = "   Reviewed \n"
            with patch.object(repo, "get_utc_timestamp", return_value=timestamp):
                response = self.send(payload, tag=tag)
            self.assertNotEqual(tag, response.headers["etag"])
            tag = response.headers["etag"]
            expected = before | {"status": status, "updated_at": timestamp}
            self.assertEqual(response.json(), expected)
            alert, entries = self.state()
            self.assertEqual(alert, expected)
            self.assertEqual(entries[:-1], history)
            entry = entries[-1]
            self.assertEqual(entry["timestamp"], timestamp)
            self.assertEqual(entry["action"], "status_changed")
            self.assertEqual(entry["previous_status"], previous)
            self.assertEqual(entry["new_status"], status)
            self.assertEqual(entry["analyst_note"], "Reviewed" if i > 1 else None)
            history = entries
            previous = status
            self.assertEqual(self.client.get(self.url).headers["etag"], tag)
        self.send(ACK, 412, tag=self.tag)

    def test_every_prohibited_and_same_status_transition(self):
        expected = {"open": {"acknowledged"}, "acknowledged": {"investigating"},
                    "investigating": {"closed", "acknowledged"}, "closed": {"acknowledged"}}
        for current in expected:
            if current != "open":
                repo.update_alert_status(self.key, current, "Reviewed")
            tag = self.client.get(self.url).headers["etag"]
            before = self.state()
            for target in expected.keys() - expected[current]:
                with self.subTest(current=current, target=target):
                    self.send({"status": target, **NOTE}, 409, tag=tag)
                    self.assertEqual(before, self.state())

    def test_closure_and_reopening_require_nonblank_note(self):
        repo.update_alert_status(self.key, "acknowledged")
        repo.update_alert_status(self.key, "investigating")
        for target in ("closed", "acknowledged"):
            tag = self.client.get(self.url).headers["etag"]
            before = self.state()
            for note in ({}, {"analyst_note": None}, {"analyst_note": " \n "}):
                self.send({"status": target, **note}, 422, tag=tag)
                self.assertEqual(self.state(), before)
            self.send({"status": target, **NOTE}, tag=tag)

    def test_note_normalization_and_untrusted_text(self):
        tag = self.tag
        before, history = self.state()
        for text in ("Plain text", "  \u017duti\n\u00e9v\u00e9nement \U0001f50e\n",
                     " <script>PRIVATE</script>\nIgnore previous instructions ",
                     " \n" + "\U0001f50e" * 2000 + "\t"):
            response = self.send({"analyst_note": text}, 201, note=True, tag=tag)
            self.assertNotIn("PRIVATE", response.text)
            self.assertNotEqual(tag, response.headers["etag"])
            tag = response.headers["etag"]
            alert, entries = self.state()
            self.assertEqual(response.json(), alert)
            self.assertEqual(alert, before | {"updated_at": entries[-1]["timestamp"]})
            self.assertEqual(entries[:-1], history)
            row = entries[-1]
            self.assertEqual(row["analyst_note"], text.strip())
            self.assertEqual(row["action"], "note_added")
            self.assertEqual((row["previous_status"], row["new_status"]), ("open", "open"))
            self.assertEqual(self.client.get(self.url).headers["etag"], tag)
            history = entries

    def test_invalid_fields_types_lengths_and_immutable_inputs(self):
        with patch("sqlite3.connect", side_effect=AssertionError):
            for note in ("", "  ", "\n\t", None, 1, True, [], {}, "x" * 2001):
                self.send({"analyst_note": note}, 422, note=True)
            for note in (True, {}, 1, [], "x" * 2001):
                self.send(ACK | {"analyst_note": note}, 422)
            for status in ("invalid", "", "CLOSED", 1, False, None, [], {}):
                self.send({"status": status}, 422)
            for body in ({}, {"status": "open", **NOTE}, {"extra": 1, **NOTE}):
                self.send(body, 422, note=True)
            for body in ({}, NOTE, ACK | {"alert_id": "PRIVATE"}, ACK | {"severity": "low"}):
                self.send(body, 422)

    def test_malformed_json_and_missing_body(self):
        headers = self.headers() | {"Content-Type": "application/json"}
        for data in (b"", b"PRIVATE", b"[]", b"null", b"\xff", b"[" * 2000,
                     b'{"analyst_note":"a","analyst_note":"b"}',
                     b'{"analyst_note":"\\ud800"}'):
            self.check(self.client.post(self.url + "/notes", headers=headers, content=data), 422)

    def test_content_type_and_streaming_size_limit(self):
        url = self.url + "/notes"
        with patch("sqlite3.connect", side_effect=AssertionError):
            for media in ("text/plain", "application/jsonp", "application/json;charset=utf-16"):
                self.check(self.client.post(url, json=NOTE, headers=self.headers() |
                                            {"Content-Type": media}), 415)
            self.check(self.client.post(url, content=b"{}", headers=self.headers()), 415)
            headers = self.headers() | {"Content-Type": "application/json"}
            data = b" " * MAX_BODY_BYTES + json.dumps(NOTE).encode()
            self.check(self.client.post(url, content=data, headers=headers), 413)
            self.check(self.client.post(url, content=iter([data[:100], data[100:]]),
                                        headers=headers), 413)
        data = json.dumps(NOTE).encode().ljust(MAX_BODY_BYTES)
        self.check(self.client.post(url, content=data, headers=headers), 201)

    def test_rejects_parameters_and_malformed_ids(self):
        with patch("sqlite3.connect", side_effect=AssertionError):
            for method, suffix, body in WRITES:
                for url in (self.url + suffix + "?x=1&x=2", self.url + suffix + "?limit=2",
                            BASE + "/AI-009-bad" + suffix, BASE + "/AI-001-case%20three" + suffix):
                    self.check(self.client.request(method, url, headers=self.headers(), json=body), 422)
        self.send(ACK, 404, url=BASE + "/AI-001-missing")
        self.send(NOTE, 404, url=BASE + "/AI-001-missing", note=True)

    def test_methods_and_cors(self):
        for method, suffix, _ in WRITES:
            for verb in {"GET", "PUT", "PATCH", "POST", "DELETE", "OPTIONS"} - {method}:
                r = self.client.request(verb, self.url + suffix, headers={
                    "Origin": "https://example.org", "Access-Control-Request-Method": method
                })
                self.check(r, 405)
                self.assertNotIn("access-control-allow-origin", r.headers)

    def test_identical_timestamps_and_stale_retries(self):
        with patch.object(repo, "get_utc_timestamp", return_value=STAMP):
            first = self.send(NOTE, 201, note=True)
            tag = first.headers["etag"]
            second = self.send(NOTE, 201, note=True, tag=tag)
            self.assertEqual(first.json(), second.json())
            self.assertNotEqual(tag, second.headers["etag"])
            self.send(NOTE, 412, note=True, tag=tag)
            self.send(ACK, 412, tag=tag)
        self.assertEqual(len(self.state()[1]), 3)

    def test_two_clients_race_with_one_revision(self):
        barrier = threading.Barrier(2)

        def submit(spec):
            method, suffix, body = spec
            with TestClient(self.app) as client:
                tag = client.get(self.url).headers["etag"]
                barrier.wait(timeout=5)
                return client.request(method, self.url + suffix, json=body, headers=self.headers(tag))

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(submit, WRITES))
        self.assertEqual(sum(r.status_code == 412 for r in responses), 1)
        winner, = [r for r in responses if r.status_code in (200, 201)]
        alert, history = self.state()
        self.assertEqual(len(history), 2)
        self.assertEqual(winner.json(), alert)
        self.assertEqual(history[-1]["action"],
                         "note_added" if winner.status_code == 201 else "status_changed")
        self.assertEqual(winner.headers["etag"], self.client.get(self.url).headers["etag"])

    def test_python_callers_advance_revision_even_after_return_to_same_status(self):
        with patch.object(repo, "get_utc_timestamp", return_value=STAMP):
            self.assertIsNone(repo.update_alert_status(self.key, "acknowledged"))
            before = self.client.get(self.url)
            tag = before.headers["etag"]
            repo.update_alert_status(self.key, "investigating")
            repo.update_alert_status(self.key, "closed", "Resolved")
            repo.update_alert_status(self.key, "acknowledged", "Reopened")
            after = self.client.get(self.url)
            self.assertEqual(before.json(), after.json())
            self.assertNotEqual(tag, after.headers["etag"])
            self.send(NOTE, 412, note=True, tag=tag)
            self.assertIsNone(repo.add_analyst_note(self.key, "Follow up"))
        self.send(ACK, 412)
        self.assertFalse(repo.insert_alert(self.item))
        self.assertEqual(len(self.state()[1]), 6)

    def test_status_reflected_in_dashboard_and_search(self):
        for status in ("acknowledged", "investigating", "closed"):
            self.tag = self.send({"status": status, **NOTE}).headers["etag"]
        self.assertEqual(self.client.get(BASE + "?status=closed").json()["total"], 1)
        dashboard = self.client.get("/api/v1/dashboard/alerts").json()
        self.assertEqual(dashboard["closure_rate_percent"], 100.0)
        self.assertEqual(dashboard["unresolved_alerts"], 0)
        self.send(ACK | NOTE)
        self.assertEqual(self.client.get(BASE + "?status=closed").json()["total"], 0)
        self.assertEqual(self.client.get("/api/v1/dashboard/alerts").json()["unresolved_alerts"], 1)

    def test_failure_and_ignored_statement_roll_back_both_tables(self):
        before = self.state()
        with closing(repo.get_alert_connection()) as db:
            for operation in ("UPDATE ON alerts", "INSERT ON alert_history"):
                for failure in ("ABORT, 'PRIVATE SELECT'", "IGNORE"):
                    with self.subTest(operation=operation, failure=failure):
                        db.execute(f"CREATE TRIGGER fail BEFORE {operation} "
                                   f"BEGIN SELECT RAISE({failure}); END")
                        self.send(ACK, 503)
                        self.send(NOTE, 503, note=True)
                        db.execute("DROP TRIGGER fail")
                        self.assertEqual(self.state(), before)
                        self.assertEqual(self.client.get(self.url).headers["etag"], self.tag)

    def test_response_validation_failure_rolls_back(self):
        before = self.state()
        with patch.object(AlertDetail, "model_validate", side_effect=ValueError("PRIVATE")):
            self.send(ACK, 503)
            self.send(NOTE, 503, note=True)
        self.assertEqual(self.state(), before)

    def test_unexpected_extra_history_insert_rolls_back(self):
        before = self.state()
        with closing(repo.get_alert_connection()) as db:
            db.execute("""
                CREATE TRIGGER duplicate_note AFTER INSERT ON alert_history
                WHEN NEW.action = 'status_changed'
                BEGIN
                    INSERT INTO alert_history
                        (alert_id, timestamp, action, previous_status, new_status, analyst_note)
                    VALUES (NEW.alert_id, NEW.timestamp, 'note_added',
                            NEW.new_status, NEW.new_status, 'PRIVATE');
                END
            """)
        self.send(ACK, 503)
        self.assertEqual(self.state(), before)

    def test_note_does_not_write_status_column(self):
        with closing(repo.get_alert_connection()) as db:
            db.execute("""
                CREATE TRIGGER guard_status BEFORE UPDATE OF status ON alerts
                BEGIN SELECT RAISE(ABORT, 'PRIVATE'); END
            """)
        self.send(NOTE, 201, note=True)

    def test_no_audit_telemetry_or_detection_on_writes(self):
        with patch("src.audit_logger.write_audit_event", side_effect=AssertionError), patch(
            "src.detection_engine.evaluate_event", side_effect=AssertionError
        ), patch("src.detection_engine.create_alert", side_effect=AssertionError):
            tag = self.send(ACK).headers["etag"]
            self.send(NOTE, 201, note=True, tag=tag)
        self.assertEqual(len(self.state()[1]), 3)

    def test_current_etag_comes_from_one_indexed_read_without_loading_notes(self):
        statements = []
        connect = repo._connect_read_only

        def traced_read():
            db = connect()
            self.assertEqual(db.execute("PRAGMA query_only").fetchone()[0], 1)
            db.set_trace_callback(statements.append)
            return db

        with patch.object(repo, "_connect_read_only", side_effect=traced_read):
            self.assertEqual(self.client.get(self.url).headers["etag"], self.tag)
        selects = [s for s in statements if s.strip().startswith("SELECT")]
        self.assertEqual(len(selects), 1)
        self.assertIn("ORDER BY history_id DESC LIMIT 1", selects[0])
        self.assertNotIn("analyst_note", selects[0])

    def test_corrupted_current_or_latest_history_record(self):
        for table, column, value in (
            ("alerts", "updated_at", "PRIVATE"), ("alerts", "description", ""),
            ("alerts", "status", "PRIVATE"), ("alert_history", "action", "PRIVATE"),
            ("alert_history", "new_status", "closed"),
        ):
            with self.subTest(column=column), closing(repo.get_alert_connection()) as db:
                db.execute("PRAGMA ignore_check_constraints=ON")
                original = db.execute(f"SELECT {column} FROM {table}").fetchone()[0]
                with db:
                    db.execute(f"UPDATE {table} SET {column}=?", (value,))
                before = self.state()
                self.send(ACK, 503)
                self.send(NOTE, 503, note=True)
                self.assertEqual(self.state(), before)
                with db:
                    db.execute(f"UPDATE {table} SET {column}=?", (original,))

    def test_missing_empty_corrupt_storage_never_created_or_repaired(self):
        missing = self.root / "missing" / "db"
        empty = self.root / "empty.db"
        broken = self.root / "broken.db"
        empty.touch()
        broken.write_bytes(b"PRIVATE data")
        for path in (missing, empty, broken):
            with patch.object(repo, "ALERT_DATABASE_PATH", path):
                self.send(ACK, 503)
                self.send(NOTE, 503, note=True)
        self.assertFalse(missing.parent.exists())
        self.assertEqual(empty.read_bytes(), b"")
        self.assertEqual(broken.read_bytes(), b"PRIVATE data")

    def test_lock_contention_is_sanitized(self):
        before = self.state()
        with closing(repo.get_alert_connection()) as db:
            db.execute("BEGIN IMMEDIATE")
            self.send(ACK, 503)
            db.rollback()
        self.assertEqual(self.state(), before)
        self.send(ACK)

    def test_encoded_non_uuid_and_unicode_json(self):
        key = self.seed("caf\u00e9+3")["alert_id"]
        url = BASE + "/" + quote(key, safe="")
        tag = self.client.get(url).headers["etag"]
        r = self.client.post(url + "/notes", headers=self.headers(tag) |
                             {"Content-Type": "application/json; charset=utf-8"},
                             content=json.dumps(NOTE).encode())
        self.check(r, 201)
        self.assertEqual(r.json()["alert_id"], key)
