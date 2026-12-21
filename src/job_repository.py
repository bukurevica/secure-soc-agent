"""Persistent local investigation jobs. No inference or HTTP imports."""

import errno
import hashlib
import os
import re
import sqlite3
import sys
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import BinaryIO
from uuid import uuid4

from src import audit_logger as audit
from src import investigation_repository as history
from src.investigation_errors import InvestigationError
from src.investigation_request import MAX_REQUEST_LENGTH, validate_request


DEFAULT_MAX_PENDING = 8
TRANSITIONS = {
    "queued": {"running", "cancelled"},
    "running": {"completed", "failed"},
    "completed": set(),
    "cancelled": set(),
    "failed": set(),
}
_PUBLIC = ("job_id", "investigation_id", "status", "created_at", "updated_at",
           "started_at", "completed_at", "attempt_count", "error_code", "duration_ms")
_FIELDS = ", ".join(_PUBLIC)
_TIMEOUT = 2


class JobError(Exception):
    """Controlled queue failure with a fixed, non-sensitive code."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@contextmanager
def _storage():
    try:
        yield
    except (sqlite3.Error, OSError, TypeError, ValueError, KeyError, OverflowError,
            RecursionError, InvestigationError):
        raise JobError("JOB_STORAGE_FAILURE") from None


@contextmanager
def _connection(*, write=False):
    with _storage():
        mode = "rw" if write else "ro"
        uri = history.INVESTIGATION_DATABASE_PATH.resolve().as_uri()
        with closing(sqlite3.connect(f"{uri}?mode={mode}", uri=True, timeout=_TIMEOUT)) as db:
            db.row_factory = sqlite3.Row
            with db:
                if write:
                    db.execute("BEGIN IMMEDIATE")
                else:
                    db.execute("PRAGMA query_only = ON")
                    db.execute("BEGIN")
                yield db


def initialize_job_database():
    """Explicit additive setup, safe for existing investigation history."""
    with _storage():
        history.initialize_investigation_database()
    with _connection(write=True) as db:
        db.execute(f"""
            CREATE TABLE IF NOT EXISTS investigation_jobs (
                sequence INTEGER PRIMARY KEY,
                job_id TEXT NOT NULL UNIQUE CHECK(length(job_id) = 36),
                investigation_id TEXT NOT NULL UNIQUE CHECK(length(investigation_id) = 36),
                status TEXT NOT NULL CHECK(status IN
                    ('queued','running','completed','failed','cancelled')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL CHECK(updated_at >= created_at),
                started_at TEXT,
                completed_at TEXT,
                request TEXT CHECK(length(request) BETWEEN 1 AND {MAX_REQUEST_LENGTH}),
                fingerprint TEXT CHECK(length(fingerprint) = 64),
                key_hash TEXT UNIQUE CHECK(length(key_hash) = 64),
                attempt_count INTEGER NOT NULL CHECK(attempt_count IN (0,1)),
                owner TEXT CHECK(length(owner) = 36),
                error_code TEXT,
                duration_ms INTEGER CHECK(duration_ms >= 0),
                CHECK((request IS NOT NULL) = (status IN ('queued','running'))),
                CHECK((fingerprint IS NOT NULL) = (request IS NOT NULL OR key_hash IS NOT NULL)),
                CHECK((owner IS NOT NULL) = (status = 'running')),
                CHECK((error_code IS NOT NULL) = (status = 'failed')),
                CHECK((started_at IS NOT NULL) = attempt_count),
                CHECK(attempt_count = (status IN ('running','completed','failed'))),
                CHECK((completed_at IS NOT NULL) = (status IN ('completed','failed','cancelled'))),
                CHECK((duration_ms IS NOT NULL) = (status IN ('completed','failed')))
            )
        """)
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS one_running_job
                      ON investigation_jobs(status) WHERE status='running'""")
        # Keep the original jobs_fifo index for status-filtered chronological pages.
        db.execute("""CREATE INDEX IF NOT EXISTS jobs_queued_sequence
                      ON investigation_jobs(status, sequence) WHERE status='queued'""")
        db.execute("""CREATE INDEX IF NOT EXISTS jobs_fifo
                      ON investigation_jobs(status, created_at, sequence)""")
        db.execute("""CREATE INDEX IF NOT EXISTS jobs_created
                      ON investigation_jobs(created_at, sequence)""")


def _summary(row):
    """Fail closed on invalid stored public fields, including arbitrary error text."""
    result = {key: row[key] for key in _PUBLIC}
    history.validate_investigation_id(row["job_id"])
    history.validate_investigation_id(row["investigation_id"])
    state = row["status"]
    start, end = row["started_at"], row["completed_at"]
    created, updated = row["created_at"], row["updated_at"]
    for stamp in (created, updated, start, end):
        if stamp is not None:
            parsed = datetime.fromisoformat(stamp)
            if parsed.utcoffset() != timedelta(0) or parsed.isoformat(timespec="microseconds") != stamp:
                raise ValueError
    attempted = state in {"running", "completed", "failed"}
    finished = state in {"completed", "failed"}
    duration = row["duration_ms"]
    if (
        state not in TRANSITIONS or created is None or updated is None
        or not created <= (start or updated) <= updated
        or updated != (end or start or created)
        or attempted != (start is not None)
        or row["attempt_count"] != int(attempted)
        or (end is not None) != (finished or state == "cancelled")
        or (duration is not None) != finished
        or finished and (type(duration) is not int or duration < 0)
        or row["error_code"] not in (audit.JOB_FAILURES if state == "failed" else {None})
    ):
        raise ValueError
    return result


def _find(db, job_id):
    row = db.execute(f"SELECT {_FIELDS} FROM investigation_jobs WHERE job_id=?",
                     (job_id,)).fetchone()
    return _summary(row) if row else None


def _emit(event, job):
    try:
        audit.write_job_event(event, job)
    except Exception:
        # The database transaction has already committed. Never retry it for JSONL.
        print("Job audit append failed.", file=sys.stderr)


def submit_job(request: str, *, idempotency_key: str | None = None,
               max_pending: int = DEFAULT_MAX_PENDING) -> dict:
    """Submit to initialized storage. Callers supply capacity from trusted configuration."""
    request = validate_request(request)
    if type(max_pending) is not int or not 1 <= max_pending <= 2**63 - 1:
        raise ValueError("Invalid pending limit.")
    key = None
    if idempotency_key is not None:
        if not isinstance(idempotency_key, str) or not re.fullmatch(
            r"[a-zA-Z0-9._-]{1,128}", idempotency_key
        ):
            raise ValueError("Invalid idempotency key.")
        key = _digest(idempotency_key)
    fingerprint = _digest(request)
    with _connection(write=True) as db:
        if key:
            row = db.execute(f"""SELECT {_FIELDS}, fingerprint FROM investigation_jobs
                                 WHERE key_hash=?""", (key,)).fetchone()
            if row:
                if row["fingerprint"] != fingerprint:
                    raise JobError("IDEMPOTENCY_CONFLICT")
                return _summary(row)
        if db.execute("""SELECT COUNT(*) FROM investigation_jobs
                         WHERE status='queued'""").fetchone()[0] >= max_pending:
            raise JobError("QUEUE_FULL")
        job_id = str(uuid4())
        stamp = _now()
        db.execute("""INSERT INTO investigation_jobs
                      (job_id, investigation_id, status, created_at, updated_at,
                       request, fingerprint, key_hash, attempt_count)
                      VALUES (?, ?, 'queued', ?, ?, ?, ?, ?, 0)""",
                   (job_id, audit.generate_investigation_id(), stamp, stamp,
                    request, fingerprint, key))
        job = _find(db, job_id)
        if db.total_changes != 1 or not job or job["status"] != "queued":
            raise JobError("JOB_STORAGE_FAILURE")
    _emit("job_submitted", job)
    return job


def get_job(job_id: str) -> dict | None:
    history.validate_investigation_id(job_id)
    with _connection() as db:
        return _find(db, job_id)


def list_jobs(*, status: str | None = None, limit: int = 25, offset: int = 0) -> dict:
    if status is not None and (not isinstance(status, str) or status not in TRANSITIONS):
        raise ValueError("Invalid status.")
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Invalid limit.")
    if type(offset) is not int or not 0 <= offset <= 2**63 - 1:
        raise ValueError("Invalid offset.")
    where = " WHERE status=?" if status else ""
    args = [status] if status else []
    with _connection() as db:
        total = db.execute("SELECT COUNT(*) FROM investigation_jobs" + where, args).fetchone()[0]
        rows = db.execute(f"""SELECT {_FIELDS} FROM investigation_jobs{where}
                              ORDER BY created_at DESC, sequence DESC LIMIT ? OFFSET ?""",
                          [*args, limit, offset])
        jobs = [_summary(row) for row in rows]
    return dict(total=total, count=len(jobs), limit=limit, offset=offset,
                has_more=offset + len(jobs) < total, jobs=jobs)


def completed_investigation_id(job_id: str) -> str | None:
    history.validate_investigation_id(job_id)
    with _connection() as db:
        job = _find(db, job_id)
        if job is None or job["status"] != "completed":
            return None
        if not _valid_snapshot(db, job):
            raise JobError("JOB_STORAGE_FAILURE")
        return job["investigation_id"]


def _valid_snapshot(db, job):
    """A matching ID alone does not establish a recoverable result."""
    saved = history.read_snapshot(db, job["investigation_id"])
    if saved is None:
        return False
    tools = saved["tools"]
    if (
        type(saved["event_count"]) is not int
        or type(saved["tool_call_count"]) is not int
        or not isinstance(tools, list)
        or any(not isinstance(t, dict) or set(t) != {"tool_name"} for t in tools)
        or datetime.fromisoformat(saved["timestamp"]).tzinfo is None
        or saved["event_count"] != len(saved["timeline"])
        or saved["tool_call_count"] != len(tools)
    ):
        raise ValueError
    history.prepare_snapshot({**saved, "audit_entries": [{"tool": t["tool_name"]} for t in tools]})
    return True


def _transition(db, job, target, *, owner=None, error=None):
    """All transitions run under BEGIN IMMEDIATE. Owner is fenced again in SQL."""
    if job is None:
        raise JobError("JOB_NOT_FOUND")
    current = job["status"]
    if target not in TRANSITIONS[current]:
        raise JobError("INVALID_TRANSITION")
    before = db.total_changes
    now = max(_now(), job["updated_at"])
    if target == "running":
        cursor = db.execute("""UPDATE investigation_jobs SET status='running', owner=?,
                               updated_at=?, started_at=?, attempt_count=1
                               WHERE job_id=? AND status='queued' AND owner IS NULL""",
                            (owner, now, now, job["job_id"]))
    else:
        duration = None
        if current == "running":
            elapsed = datetime.fromisoformat(now) - datetime.fromisoformat(job["started_at"])
            duration = elapsed // timedelta(milliseconds=1)
        cursor = db.execute("""UPDATE investigation_jobs SET status=?, updated_at=?,
                               completed_at=?, duration_ms=?, error_code=?, request=NULL,
                               fingerprint=CASE WHEN key_hash IS NULL THEN NULL ELSE fingerprint END,
                               owner=NULL WHERE job_id=? AND status=? AND owner IS ?""",
                            (target, now, now, duration, error, job["job_id"], current, owner))
    result = _find(db, job["job_id"])
    if (cursor.rowcount != 1 or db.total_changes != before + 1
            or not result or result["status"] != target
            or result["investigation_id"] != job["investigation_id"]):
        raise JobError("JOB_STORAGE_FAILURE")
    return result


def cancel_job(job_id: str) -> dict:
    history.validate_investigation_id(job_id)
    with _connection(write=True) as db:
        result = _transition(db, _find(db, job_id), "cancelled")
    _emit("job_cancelled", result)
    return result


def _recover():
    """Called once under a newly acquired exclusive process lock, before claiming."""
    with _connection(write=True) as db:
        row = db.execute(f"""SELECT {_FIELDS}, owner FROM investigation_jobs
                             WHERE status='running'""").fetchone()
        if not row:
            return
        job = _summary(row)
        history.validate_investigation_id(row["owner"])
        saved = _valid_snapshot(db, job)
        result = _transition(db, job, "completed" if saved else "failed",
                             owner=row["owner"], error=None if saved else "WORKER_INTERRUPTED")
    _emit("job_recovered", result)


@dataclass(frozen=True)
class _Claim:
    """Private capability. Closing the session invalidates it even before recovery."""
    job_id: str
    investigation_id: str
    request: str = field(repr=False)
    owner: str = field(repr=False)
    lock: BinaryIO = field(repr=False)
    pid: int = field(default_factory=os.getpid)

    def _owned(self, db):
        if self.lock.closed or self.pid != os.getpid():
            raise JobError("OWNERSHIP_LOST")
        row = db.execute(f"""SELECT {_FIELDS} FROM investigation_jobs
                             WHERE job_id=? AND investigation_id=? AND status='running'
                             AND owner=?""", (self.job_id, self.investigation_id,
                                              self.owner)).fetchone()
        if not row:
            raise JobError("OWNERSHIP_LOST")
        return _summary(row)

    def complete(self, investigation):
        """Persistence callback used by the shared pipeline."""
        try:
            with _storage():
                values = history.prepare_snapshot(investigation)
                if values[0] != self.investigation_id:
                    raise ValueError
            with _connection(write=True) as db:
                job = self._owned(db)
                if not history.insert_snapshot(db, values):
                    raise ValueError
                result = _transition(db, job, "completed", owner=self.owner)
                if db.total_changes != 2:
                    raise ValueError
        except JobError as error:
            if error.code == "OWNERSHIP_LOST":
                raise
            raise InvestigationError("INVESTIGATION_STORAGE_FAILURE",
                                     "Investigation storage failed.") from None
        _emit("job_completed", result)
        return True

    def fail(self, code):
        if not isinstance(code, str) or code not in audit.JOB_FAILURES:
            code = "EXECUTION_FAILURE"
        with _connection(write=True) as db:
            job = self._owned(db)
            if _valid_snapshot(db, job):
                # Never classify an already saved result as a failed run.
                raise JobError("JOB_STORAGE_FAILURE")
            result = _transition(db, job, "failed", owner=self.owner, error=code)
        _emit("job_failed", result)


def _claim(lock):
    with _connection(write=True) as db:
        row = db.execute(f"""SELECT {_FIELDS}, request, fingerprint FROM investigation_jobs
                             WHERE status='queued' ORDER BY sequence ASC LIMIT 1""").fetchone()
        if not row:
            return None
        job = _summary(row)
        request = validate_request(row["request"])
        if (request != row["request"] or _digest(request) != row["fingerprint"]
                or _valid_snapshot(db, job)):
            raise ValueError
        claim = _Claim(job["job_id"], job["investigation_id"], request, str(uuid4()), lock)
        result = _transition(db, job, "running", owner=claim.owner)
    _emit("job_claimed", result)
    return claim


def _try_lock(handle):
    """Lock byte zero on Windows, or the whole file on Unix. Close releases it."""
    handle.seek(0)
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EAGAIN):
            return False
        raise
    return True


@contextmanager
def worker_claim():
    """Hold an OS lease across recovery and one execution, never an open DB writer."""
    with _storage():
        path = history.INVESTIGATION_DATABASE_PATH.resolve()
        handle = path.with_name(path.name + ".worker.lock").open("a+b")
    with handle:
        with _storage():
            acquired = _try_lock(handle)
        if not acquired:
            yield None
            return
        _recover()
        yield _claim(handle)
