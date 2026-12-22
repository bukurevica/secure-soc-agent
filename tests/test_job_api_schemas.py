"""Exercise protected contracts directly. No application routes are added."""

import asyncio
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi import Request
from pydantic import ValidationError

from src.api_auth import PERMISSIONS, Principal
from src.api_errors import Error, ErrorBody, Rejection, error_response
from src.audit_logger import JOB_FAILURES
from src.investigation_request import scoped_key_hash
from src.job_api_requests import MAX_BODY, parse_authorized
from src.job_api_schemas import CancellationResponse, JobPage, JobResult, JobSummary


JOB, CASE, USER = (str(uuid4()) for _ in range(3))
T0, T1, T2, T3 = (f"2026-01-01T00:00:0{i}.000000+00:00" for i in range(4))
QUEUED = dict(job_id=JOB, investigation_id=CASE, status="queued", created_at=T0, updated_at=T0,
              started_at=None, completed_at=None, attempt_count=0, error_code=None, duration_ms=None)
RUNNING = dict(QUEUED, status="running", started_at=T1, updated_at=T1, attempt_count=1)
PENDING = dict(RUNNING, cancel_requested_at=T2, updated_at=T2)
DONE = dict(RUNNING, status="completed", updated_at=T3, completed_at=T3, duration_ms=2000)
CANCELLED = dict(QUEUED, status="cancelled", updated_at=T1, completed_at=T1)
JSON = ("content-type", "application/json")
KEY = ("idempotency-key", "Test_1.x-2")
BODY = b'{"request":" hello "}'


def incoming(chunks=(BODY,), headers=(JSON, KEY), query=b"", job_id=JOB, receive=None):
    pieces = iter(enumerate(chunks))

    async def read():
        i, part = next(pieces)
        if part is None:
            return {"type": "http.disconnect"}
        return {"type": "http.request", "body": part, "more_body": i+1 < len(chunks)}

    return Request({"type": "http", "query_string": query, "path_params": {"job_id": job_id},
                    "headers": [(k.encode(), v.encode()) for k, v in headers]}, receive or read)


class ResponseTests(unittest.TestCase):
    def test_every_state_and_failure_mapping(self):
        states = [QUEUED, RUNNING, PENDING, DONE, CANCELLED,
                  dict(DONE, status="cancelled", cancel_requested_at=T2)]
        for record in states + [dict(DONE, status="failed", error_code=x) for x in JOB_FAILURES]:
            summary = JobSummary.from_record(dict(record, request="PRIVATE", owner="PRIVATE",
                                                 key_hash="PRIVATE", submitted_by=USER))
            self.assertEqual(set(summary.model_dump()), {
                "job_id", "status", "created_at", "updated_at", "started_at", "completed_at",
                "duration_ms", "cancel_requested_at", "error_code",
            })
            self.assertNotIn("PRIVATE", summary.model_dump_json())
            self.assertEqual(summary.status, record["status"])
            if record["status"] == "failed":
                self.assertTrue(summary.error_code.islower())
            if record in (PENDING, CANCELLED, states[-1]):
                CancellationResponse.from_record(record)
            else:
                with self.assertRaises(ValueError):
                    CancellationResponse.from_record(record)

    def test_invalid_stored_data(self):
        for record in (
            dict(DONE, duration_ms=True), dict(DONE, duration_ms=-1), dict(DONE, duration_ms=2**63),
            dict(DONE, attempt_count=False), dict(DONE, attempt_count=0), dict(DONE, started_at=None),
            dict(DONE, completed_at=T0), dict(DONE, updated_at=T2), dict(DONE, cancel_requested_at=T2),
            dict(DONE, status="failed"), dict(DONE, status="failed", error_code="SECRET"),
            dict(CANCELLED, duration_ms=0), dict(PENDING, cancel_requested_at=T0),
            dict(QUEUED, error_code="MODEL_TIMEOUT"), dict(RUNNING, completed_at=T2),
            dict(QUEUED, job_id=JOB.upper()), dict(QUEUED, investigation_id="other"),
            dict(QUEUED, status="rejected"), dict(QUEUED, created_at=T0.replace("+00:00", "Z")),
            dict(RUNNING, started_at=T1[:-6]), dict(RUNNING, updated_at=T2),
        ):
            with self.subTest(record=record), self.assertRaises(ValueError):
                JobSummary.from_record(record)

    def test_wire_fields_required_and_private_fields_forbidden(self):
        public = JobSummary.from_record(DONE).model_dump()
        for name in public:
            with self.assertRaises(ValidationError):
                JobSummary.model_validate({k: v for k, v in public.items() if k != name})
        for name in ("submitted_by", "owner", "fingerprint", "key_hash", "attempt_count",
                     "request", "tool_call_budget", "investigation_id", "execution_timeout_seconds"):
            with self.assertRaises(ValidationError):
                JobSummary.model_validate({**public, name: "PRIVATE"})

    def test_page_consistency(self):
        job = JobSummary.from_record(DONE)
        page = dict(jobs=[job], total=2, count=1, limit=1, offset=0, has_more=True)
        JobPage(**page)
        JobPage(jobs=[], total=0, count=0, limit=100, offset=10000, has_more=False)
        for changes in (dict(has_more=False), dict(count=0), dict(total=0), dict(total="2"),
                        dict(limit=101), dict(offset=10001), dict(count=2, jobs=[job, job], limit=2)):
            with self.assertRaises(ValidationError):
                JobPage(**{**page, **changes})

    def test_completed_result_requires_exact_snapshot(self):
        snapshot = dict(investigation_id=CASE, timestamp=T3, duration_ms=1,
                        report="VERDICT: CLOSE_AS_BENIGN", verdict="CLOSE_AS_BENIGN", event_count=0,
                        timeline=[], tools=[{"tool_name": "get_security_event"}], tool_call_count=1)
        self.assertEqual(JobResult.from_snapshot(DONE, snapshot).investigation_id, CASE)
        for changes in (dict(verdict="unknown"), dict(verdict="INSUFFICIENT_EVIDENCE"),
                        dict(investigation_id=JOB), dict(timestamp="invalid"), dict(duration_ms=-1),
                        dict(event_count=1), dict(request="PRIVATE"), dict(timeline=[{}]),
                        dict(tools=[{"tool_name": "get_security_event", "args": "PRIVATE"}])):
            with self.assertRaises(ValueError):
                JobResult.from_snapshot(DONE, {**snapshot, **changes})
        with self.assertRaises(ValueError):
            JobResult.from_snapshot(RUNNING, snapshot)
        with self.assertRaises(ValueError):
            JobResult.from_snapshot(DONE, None)

    def test_result_timeline_is_strict_and_revalidates(self):
        from src.investigation_repository import TIMELINE_FIELDS

        event = dict.fromkeys(TIMELINE_FIELDS, "field")
        event.update(event_id="EVT-000001", timestamp=T1)
        snapshot = dict(investigation_id=CASE, timestamp=T3, duration_ms=0, event_count=1,
                        verdict="CLOSE_AS_BENIGN", report="VERDICT: CLOSE_AS_BENIGN",
                        timeline=[event], tools=[], tool_call_count=0)
        result = JobResult.from_snapshot(DONE, snapshot)
        self.assertEqual(JobResult.model_validate(result.model_dump()), result)
        event["secret"] = "PRIVATE"
        with self.assertRaises(ValueError):
            JobResult.from_snapshot(DONE, snapshot)

    def test_closed_errors_and_generated_correlation(self):
        with self.assertRaises(ValueError):
            ErrorBody(detail="PRIVATE")
        ids = set()
        for code in Error:
            request = incoming(headers=(("x-request-id", "PRIVATE"),))
            response = error_response(request, Rejection(code))
            self.assertEqual(response.status_code, code.status)
            self.assertEqual(json.loads(response.body), {"detail": code.value[1]})
            self.assertEqual(response.headers["cache-control"], "no-store")
            ids.add(UUID(response.headers["x-request-id"]))
            self.assertNotIn("PRIVATE", str(response.headers))
            if code is Error.LIMITED:
                self.assertEqual(response.headers["retry-after"], "10")
            if code is Error.AUTH:
                self.assertEqual(response.headers["www-authenticate"], "Bearer")
        self.assertEqual(len(ids), len(Error))
        self.assertTrue(all(i.version == 4 for i in ids))


class RequestTests(unittest.IsolatedAsyncioTestCase):
    async def parse(self, action="submit", **options):
        return await parse_authorized(incoming(**options), action, Principal(USER, PERMISSIONS))

    async def reject(self, code, **options):
        with self.assertRaises(Rejection) as error:
            await self.parse(**options)
        self.assertIs(error.exception.error, code)

    async def test_bounded_stream_and_lengths(self):
        for size in (1, 1000):
            data = json.dumps({"request": "  " + "x"*size + "\t"}).encode()
            obj = await self.parse(chunks=(data[:1], data[1:]),
                                   headers=(JSON, KEY, ("transfer-encoding", "chunked")))
            self.assertEqual(obj.submission.request, "x"*size)
            self.assertNotIn(KEY[1], repr(obj))
        padding = b" "*(MAX_BODY-len(BODY))
        self.assertEqual((await self.parse(chunks=(padding, BODY))).submission.request, "hello")
        await self.reject(Error.LARGE, chunks=(padding, BODY, b"x", None))
        await self.reject(Error.LARGE, headers=(JSON, KEY, ("content-length", "9"*5000)), chunks=())
        for n in ("+1", " 0", "-1", "", "1,1", "1", "200"):
            await self.reject(Error.MALFORMED, headers=(JSON, KEY, ("content-length", n)))
        length = ("content-length", str(len(BODY)))
        await self.parse(headers=(JSON, KEY, length))
        for extra in (length, ("transfer-encoding", "chunked")):
            await self.reject(Error.MALFORMED, headers=(JSON, KEY, length, extra))

    async def test_invalid_json_and_encoding(self):
        for data in (b"", b"{", b"\xff", br'{"request":"x","reque\u0073t":"y"}', b'{"request":"\\ud800"}', b'{"request":"\\u0000"}',
                b"["*9+b"]"*9, b"["*2000+b"]"*2000, b"NaN", b"-Infinity", b"Infinity", b"1e999"):
            await self.reject(Error.MALFORMED, chunks=(data,))

    async def test_exact_shape_and_no_overrides(self):
        for value in [None, [], {}, "x", *({"request": item} for item in
                      (True, 1, 1.1, None, [], {}, " ", "x"*1001))]:
            await self.reject(Error.INVALID, chunks=(json.dumps(value).encode(),))
        for key in ("principal_id submitted_by owner username role permissions job_id investigation_id "
                    "status priority model timeout tool_budget recursion_limit capacity database_path "
                    "audit idempotency_key").split():
            data = json.dumps({"request": "ok", key: "PRIVATE"}).encode()
            await self.reject(Error.INVALID, chunks=(data,))

    async def test_media(self):
        await self.parse(headers=(KEY, ("content-type", 'Application/JSON; charset="UTF-8"')))
        for headers in ((KEY,), (KEY, JSON, JSON), (KEY, JSON, ("content-encoding", "gzip")),
                        (KEY, ("content-type", "text/plain")),
                        (KEY, ("content-type", "application/json;charset=utf-16"))):
            await self.reject(Error.MEDIA, headers=headers)

    async def test_header_and_scoped_digest(self):
        for headers in ((JSON,), (KEY, KEY, JSON), (KEY, JSON, ("x-user", "other")),
                        (KEY, JSON, ("x-role", "admin"))):
            await self.reject(Error.INVALID, headers=headers)
        for value in ("", "a b", "x"*129, " x", "x ", "a,b", "a/b"):
            await self.reject(Error.INVALID, headers=(JSON, ("idempotency-key", value)))
        await self.reject(Error.INVALID, query=b"idempotency-key=z")
        expected = hashlib.sha256(b"job-api-v1\x00"+USER.encode()+b"\x00A").hexdigest()
        self.assertEqual(scoped_key_hash(USER, "A"), expected)
        self.assertNotEqual(scoped_key_hash(USER, "a"), expected)
        self.assertNotEqual(scoped_key_hash(CASE, "A"), expected)

    async def test_ids_and_empty_bodies(self):
        for action in ("list", "status", "cancel", "result"):
            await self.parse(action, chunks=(b"",), headers=())
            await self.reject(Error.INVALID, action=action, headers=(), chunks=(b"", b"x"))
            await self.reject(Error.INVALID, action=action, headers=(KEY,), chunks=(b"",))
        for job in (JOB.upper(), JOB.replace("-", ""), "{"+JOB+"}", "x", JOB[:14]+"1"+JOB[15:],
                    JOB[:19]+"7"+JOB[20:]):
            await self.reject(Error.INVALID, action="status", job_id=job, headers=())

    async def test_pagination_and_status(self):
        for query in (b"", b"limit=1", b"limit=100&offset=10000&status=cancelled"):
            page = (await self.parse("list", query=query, headers=(), chunks=(b"",))).query
            if not query:
                self.assertEqual((page.limit, page.offset, page.status), (25, 0, None))
        for query in (b"limit=1&%6cimit=1", b"limit=0", b"limit=101", b"offset=10001", b"limit=-1",
                      b"offset=000000", b"offset=%D9%A1", b"status=Queued", b"status=x&status=y",
                      b"status=running,queued", b"sort=x", b"limit="+b"9"*6000):
            await self.reject(Error.INVALID, action="list", query=query, headers=())

    async def test_timeout_disconnect_and_permission_before_read(self):
        async def hang():
            await asyncio.Event().wait()

        with patch("src.job_api_requests.BODY_SECONDS", 0.01):
            await self.reject(Error.TIMEOUT, receive=hang)
        await self.reject(Error.MALFORMED, chunks=(BODY, None))
        with self.assertRaises(Rejection) as denied:
            await parse_authorized(incoming(chunks=()), "submit", Principal(USER, frozenset()))
        self.assertIs(denied.exception.error, Error.DENIED)
