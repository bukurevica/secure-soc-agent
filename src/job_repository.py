"""Persistent local investigation jobs. No inference or HTTP imports."""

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

from src.deployment import current_storage
from src.file_lock import try_lock
from src import audit_logger as audit, job_schema
from src import investigation_repository as history
from src.investigation_errors import InvestigationError
from src.execution_control import ExecutionControl, ExecutionStopped, MAX_CALLS, TIMEOUT_SECONDS
from src.investigation_request import scoped_key_hash, validate_idempotency_key, validate_request


DEFAULT_MAX_PENDING = 8
TRANSITIONS = {
    "queued": {"running", "cancelled"},
    "running": {"completed", "failed", "cancelled"},
    "completed": set(),
    "cancelled": set(),
    "failed": set(),
}
_REQUIRED_SUMMARY_FIELDS = (
    "job_id", "investigation_id", "status", "created_at", "updated_at",
    "started_at", "completed_at", "attempt_count", "error_code", "duration_ms",
)
_SUMMARY_COLUMNS = ", ".join(_REQUIRED_SUMMARY_FIELDS) + ", cancel_requested_at"
_SQLITE_TIMEOUT_SECONDS = 2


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
    except ExecutionStopped:
        raise
    except (sqlite3.Error, OSError, TypeError, ValueError, KeyError, OverflowError,
            RecursionError, InvestigationError):
        raise JobError("JOB_STORAGE_FAILURE") from None


@contextmanager
def _connection(*, write=False):
    with _storage():
        mode = "rw" if write else "ro"
        uri = history.database_path().resolve().as_uri()
        with closing(sqlite3.connect(
            f"{uri}?mode={mode}", uri=True, timeout=_SQLITE_TIMEOUT_SECONDS
        )) as db:
            db.row_factory = sqlite3.Row
            with db:
                if write:
                    db.execute("BEGIN IMMEDIATE")
                else:
                    db.execute("PRAGMA query_only = ON")
                    db.execute("BEGIN")
                if _analyst_storage():
                    job_schema.check_queue(db, analyst=True)
                elif db.execute("PRAGMA user_version").fetchone()[0] != job_schema.V2:
                    raise ValueError
                yield db


def _analyst_storage():
    storage = current_storage()
    return storage is not None and storage.profile == "analyst"


def verify_worker_database():
    """A worker can validate an existing queue, never migrate or create one."""
    with _connection() as db:
        if _analyst_storage():
            # The connection has already checked the v3 schema.
            job_schema.check_integrity(db)
            _validate_upgrade_data(db)
        else:
            job_schema.check_queue(db, analyst=False)


def initialize_job_database():
    """Explicit v2 setup for trusted local use. An analyst installation must be v3."""
    if _analyst_storage():
        verify_worker_database()
        return
    _prepare_queue()


def _prepare_queue():
    with _storage():
        history.database_path().parent.mkdir(parents=True, exist_ok=True)
        with _worker_slot() as handle:
            if handle is None:
                raise JobError("JOB_STORAGE_FAILURE")
            with closing(history.get_investigation_connection()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                if not db.execute("SELECT 1 FROM sqlite_schema WHERE type='table'").fetchone():
                    history.initialize_snapshot_tables(db)
                job_schema.initialize(db, exclusive=True, validate=_validate_legacy)


def upgrade_job_ownership():
    """Offline only. Never create missing storage or adopt an unmarked database."""
    with _storage():
        if not _analyst_storage():
            raise JobError("JOB_STORAGE_FAILURE")
        with _worker_slot() as handle:
            if handle is None:
                raise JobError("JOB_STORAGE_FAILURE")
            uri = history.database_path().as_uri() + "?mode=rw"
            with closing(sqlite3.connect(uri, uri=True, timeout=_SQLITE_TIMEOUT_SECONDS)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute("BEGIN IMMEDIATE")
                job_schema.upgrade_ownership(db, exclusive=True, validate=_validate_upgrade_data)


def _validate_upgrade_data(db):
    for row in db.execute("SELECT * FROM investigation_jobs"):
        _validate_legacy(db, row)
        if row["cancel_requested_at"] is not None and history.read_snapshot(db, row["investigation_id"]):
            raise ValueError
        timeout, budget = row["execution_timeout_seconds"], row["tool_call_budget"]
        if timeout is not None and (type(timeout) is not int or type(budget) is not int):
            raise ValueError
        if "submitted_by" in row.keys() and row["submitted_by"] is not None:
            history.validate_investigation_id(row["submitted_by"])
            if not row["key_hash"] or not row["fingerprint"]:
                raise ValueError
    # Include direct CLI snapshots which have no corresponding job.
    for row in db.execute("SELECT investigation_id FROM investigations"):
        history.validate_investigation_id(row["investigation_id"])
        if not _valid_snapshot(db, row):
            raise ValueError


def _validate_legacy(db, row):
    job = _summary(row)
    if row["sequence"] <= 0:
        raise ValueError
    for key in ("key_hash", "fingerprint"):
        if row[key] is not None and not re.fullmatch("[0-9a-f]{64}", row[key]):
            raise ValueError
    if row["request"] is not None:
        request = validate_request(row["request"])
        if request != row["request"] or _digest(request) != row["fingerprint"]:
            raise ValueError
    if row["owner"] is not None:
        history.validate_investigation_id(row["owner"])
    saved = _valid_snapshot(db, job)
    if job["status"] != "running" and saved != (job["status"] == "completed"):
        raise ValueError


def _summary(row):
    """Fail closed on invalid stored public fields, including arbitrary error text."""
    result = {key: row[key] for key in _REQUIRED_SUMMARY_FIELDS}
    history.validate_investigation_id(row["job_id"])
    history.validate_investigation_id(row["investigation_id"])
    state = row["status"]
    start, end = row["started_at"], row["completed_at"]
    created, updated = row["created_at"], row["updated_at"]
    cancelled = row["cancel_requested_at"] if "cancel_requested_at" in row.keys() else None
    if cancelled is not None:
        if state not in ("running", "cancelled") or not start or not start <= cancelled <= updated:
            raise ValueError
        result["cancel_requested_at"] = cancelled
    for stamp in (created, updated, start, end, cancelled):
        if stamp is not None:
            parsed = datetime.fromisoformat(stamp)
            if parsed.utcoffset() != timedelta(0) or parsed.isoformat(timespec="microseconds") != stamp:
                raise ValueError
    finished = state in {"completed", "failed"} or (state == "cancelled" and cancelled is not None)
    attempted = finished or state == "running"
    duration = row["duration_ms"]
    if (
        state not in TRANSITIONS or created is None or updated is None
        or not created <= (start or updated) <= updated
        or updated != (end or cancelled or start or created)
        or attempted != (start is not None)
        or row["attempt_count"] != int(attempted)
        or (end is not None) != (finished or state == "cancelled")
        or (duration is not None) != finished
        or finished and (type(duration) is not int or duration < 0)
        or row["error_code"] not in (audit.JOB_FAILURES if state == "failed" else {None})
    ):
        raise ValueError
    return result


# Only trusted local callers may omit the permanent submitter predicate.
_LOCAL_SCOPE = ("", ())


def _owned_scope(principal_id):
    _require_analyst(principal_id)
    return " AND submitted_by=?", (principal_id,)


def _find(db, job_id, *, scope=_LOCAL_SCOPE):
    clause, args = scope
    row = db.execute(f"SELECT {_SUMMARY_COLUMNS} FROM investigation_jobs WHERE job_id=?" + clause,
                     (job_id, *args)).fetchone()
    return _summary(row) if row else None


def _emit(event, job, **options):
    try:
        audit.write_job_event(event, job, **options)
    except Exception:
        # The database transaction has already committed. Never retry it for JSONL.
        try:
            print("Job audit append failed.", file=sys.stderr)
        except OSError:
            pass


@dataclass(frozen=True)
class _Admission:
    key_hash: str = field(repr=False)
    fingerprint: str = field(repr=False)
    created_at: str
    replay: dict | None = field(repr=False)


def _at_limit(db, where, args, limit):
    # Stop as soon as the last permitted row is found.
    return db.execute(
        f"SELECT 1 FROM investigation_jobs WHERE {where} LIMIT 1 OFFSET ?",
        (*args, limit - 1),
    ).fetchone() is not None


@contextmanager
def _admission(principal_id, key, request):
    """Only for a trusted writer. It must insert on this connection or return the replay.

    No callbacks outside SQLite, audit I/O or manual transaction control inside the block.
    """
    key_hash = scoped_key_hash(principal_id, key)
    normalized = validate_request(request)
    fingerprint = _digest(normalized)
    with _connection(write=True) as db:
        if not _analyst_storage():
            raise JobError("JOB_STORAGE_FAILURE")
        lookup = f"""SELECT {_SUMMARY_COLUMNS}, fingerprint FROM investigation_jobs
                     WHERE submitted_by=? AND key_hash=?"""
        identity = (principal_id, key_hash)
        row = db.execute(lookup, identity).fetchone()
        if row:
            replay = _summary(row)
            if not re.fullmatch("[0-9a-f]{64}", row["fingerprint"]):
                raise JobError("JOB_STORAGE_FAILURE")
            if row["fingerprint"] != fingerprint:
                raise JobError("IDEMPOTENCY_CONFLICT")
            yield db, _Admission(key_hash, fingerprint, row["created_at"], replay)
            if db.total_changes:
                raise JobError("JOB_STORAGE_FAILURE")
            return

        stamp = _now()
        cutoff = (datetime.fromisoformat(stamp) - timedelta(seconds=60)).isoformat(timespec="microseconds")
        if _at_limit(db, "status='queued'", (), DEFAULT_MAX_PENDING):
            raise JobError("QUEUE_FULL")
        if _at_limit(db, "submitted_by=? AND status IN ('queued','running')", (principal_id,), 2):
            raise JobError("PRINCIPAL_FULL")
        if _at_limit(db, "submitted_by=? AND created_at>?", (principal_id, cutoff), 6):
            raise JobError("CREATION_LIMIT")

        yield db, _Admission(key_hash, fingerprint, stamp, None)
        inserted = db.execute(lookup + " AND request=? AND created_at=? AND status='queued'",
                              (*identity, normalized, stamp)).fetchone()
        if db.total_changes != 1 or not inserted or inserted["fingerprint"] != fingerprint:
            raise JobError("JOB_STORAGE_FAILURE")
        _summary(inserted)


def submit_owned_job(principal_id: str, key: str, request: str, *, project):
    """Trusted analyst writer. Run the pure public projection before commit."""
    normalized = validate_request(request)
    with _admission(principal_id, key, normalized) as (db, decision):
        if decision.replay is not None:
            return False, project(decision.replay)

        job_id, investigation_id = str(uuid4()), audit.generate_investigation_id()
        if job_id == investigation_id or db.execute(
            "SELECT 1 FROM investigations WHERE investigation_id=?", (investigation_id,)
        ).fetchone():
            raise JobError("JOB_STORAGE_FAILURE")
        row = db.execute(f"""INSERT INTO investigation_jobs
            (job_id, investigation_id, submitted_by, status, created_at, updated_at,
             request, fingerprint, key_hash, attempt_count)
            VALUES (?, ?, ?, 'queued', ?, ?, ?, ?, ?, 0)
            RETURNING {_SUMMARY_COLUMNS}, submitted_by, owner""",
            (job_id, investigation_id, principal_id, decision.created_at, decision.created_at,
             normalized, decision.fingerprint, decision.key_hash)).fetchone()
        if (not row or row["job_id"] != job_id or row["investigation_id"] != investigation_id
                or row["submitted_by"] != principal_id or row["owner"] is not None
                or row["status"] != "queued" or row["attempt_count"] != 0):
            raise JobError("JOB_STORAGE_FAILURE")
        job = _summary(row)
        public = project(job)

    # Database state is authoritative even if the operational log is unavailable.
    _emit("job_submitted", job, lock_timeout=0.5)
    return True, public


def submit_job(request: str, *, idempotency_key: str | None = None,
               max_pending: int = DEFAULT_MAX_PENDING) -> dict:
    """Submit to initialized storage. Callers supply capacity from trusted configuration."""
    request = validate_request(request)
    if type(max_pending) is not int or not 1 <= max_pending <= 2**63 - 1:
        raise ValueError("Invalid pending limit.")
    key = None
    if idempotency_key is not None:
        key = _digest(validate_idempotency_key(idempotency_key))
    # No unscoped submissions into protected storage. Owned admission is not yet exposed.
    if _analyst_storage():
        raise JobError("JOB_STORAGE_FAILURE")
    fingerprint = _digest(request)
    with _connection(write=True) as db:
        if key:
            row = db.execute(f"""SELECT {_SUMMARY_COLUMNS}, fingerprint FROM investigation_jobs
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
    return _job_page(where, args, limit, offset)


def _job_page(where, args, limit, offset):
    with _connection() as db:
        total = db.execute("SELECT COUNT(*) FROM investigation_jobs" + where, args).fetchone()[0]
        rows = db.execute(f"""SELECT {_SUMMARY_COLUMNS} FROM investigation_jobs{where}
                              ORDER BY created_at DESC, sequence DESC LIMIT ? OFFSET ?""",
                          [*args, limit, offset])
        jobs = [_summary(row) for row in rows]
    return dict(total=total, count=len(jobs), limit=limit, offset=offset,
                has_more=offset + len(jobs) < total, jobs=jobs)


def _require_analyst(principal_id):
    history.validate_investigation_id(principal_id)
    if not _analyst_storage():
        raise JobError("JOB_STORAGE_FAILURE")


def list_owned_jobs(principal_id, *, status=None, limit=25, offset=0):
    _require_analyst(principal_id)
    if (type(limit) is not int or not 1 <= limit <= 100
            or type(offset) is not int or not 0 <= offset <= 10_000):
        raise ValueError
    where = " WHERE submitted_by=?"
    args = [principal_id]
    if status is not None:
        if type(status) is not str or status not in TRANSITIONS:
            raise ValueError
        where += " AND status=?"
        args.append(status)
    return _job_page(where, args, limit, offset)


@contextmanager
def _owned_job_reader(principal_id, job_id):
    scope = _owned_scope(principal_id)
    history.validate_investigation_id(job_id)
    with _connection() as db:
        job = _find(db, job_id, scope=scope)
        if job is None:
            raise JobError("JOB_NOT_FOUND")
        yield db, job


def get_owned_job(principal_id, job_id):
    with _owned_job_reader(principal_id, job_id) as (_, job):
        return job


def get_owned_result(principal_id, job_id, *, project):
    """Classify state and verify the linked result in the same read snapshot."""
    with _owned_job_reader(principal_id, job_id) as (db, job):
        if job["status"] in ("queued", "running"):
            raise JobError("RESULT_NOT_READY")
        if job["status"] != "completed":
            raise JobError("RESULT_UNAVAILABLE")
        result = history.read_owned_snapshot(db, principal_id, job["investigation_id"],
                                             job_id=job_id, project=project)
        if result is None:
            raise JobError("JOB_STORAGE_FAILURE")
        return result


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


def _transition(db, job, target, *, owner=None, error=None, scope=_LOCAL_SCOPE):
    """All transitions run under BEGIN IMMEDIATE. Owner is fenced again in SQL."""
    if job is None:
        raise JobError("JOB_NOT_FOUND")
    current = job["status"]
    if target not in TRANSITIONS[current] or (
        current == "running" and (not owner or
            (target == "cancelled") != ("cancel_requested_at" in job))
    ):
        raise JobError("INVALID_TRANSITION")
    before = db.total_changes
    now = max(_now(), job["updated_at"])
    if target == "running":
        cursor = db.execute("""UPDATE investigation_jobs SET status='running', owner=?,
                               updated_at=?, started_at=?, attempt_count=1,
                               execution_timeout_seconds=?, tool_call_budget=?
                               WHERE job_id=? AND status='queued' AND owner IS NULL""",
                            (owner, now, now, TIMEOUT_SECONDS, MAX_CALLS, job["job_id"]))
    else:
        clause, args = scope
        duration = None
        if current == "running":
            elapsed = datetime.fromisoformat(now) - datetime.fromisoformat(job["started_at"])
            duration = elapsed // timedelta(milliseconds=1)
        cursor = db.execute("""UPDATE investigation_jobs SET status=?, updated_at=?,
                               completed_at=?, duration_ms=?, error_code=?, request=NULL,
                               fingerprint=CASE WHEN key_hash IS NULL THEN NULL ELSE fingerprint END,
                               owner=NULL WHERE job_id=? AND status=? AND owner IS ?
                               AND cancel_requested_at IS ?""" + clause,
                            (target, now, now, duration, error, job["job_id"], current,
                             owner, job.get("cancel_requested_at"), *args))
    result = _find(db, job["job_id"], scope=scope)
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


def _cancel(db, job_id, scope):
    """Resolve the decision under one writer lock. Only owned calls replay cancelled jobs."""
    job = _find(db, job_id, scope=scope)
    if not job:
        raise JobError("JOB_NOT_FOUND")
    if job["status"] == "queued":
        return "job_cancelled", _transition(db, job, "cancelled", scope=scope)
    if job["status"] == "cancelled" and scope != _LOCAL_SCOPE:
        return None, job
    if job["status"] != "running":
        raise JobError("INVALID_TRANSITION")
    if "cancel_requested_at" in job:
        return None, job

    # A pre-existing snapshot must be reconciled by recovery, never cancelled.
    clause, args = scope
    if scope == _LOCAL_SCOPE:
        saved = _valid_snapshot(db, job)
    else:
        saved = db.execute("""SELECT 1 FROM investigation_jobs AS j
                              JOIN investigations AS i ON i.investigation_id=j.investigation_id
                              WHERE j.job_id=? AND j.submitted_by=?""", (job_id, *args)).fetchone()
    if saved:
        raise JobError("INVALID_TRANSITION")
    stamp = max(job["updated_at"], _now())
    cursor = db.execute("""UPDATE investigation_jobs SET cancel_requested_at=?, updated_at=?
                           WHERE job_id=? AND status='running'
                           AND cancel_requested_at IS NULL""" + clause, (stamp, stamp, job_id, *args))
    result = _find(db, job_id, scope=scope)
    if (cursor.rowcount != 1 or db.total_changes != 1 or not result
            or result.get("cancel_requested_at") != stamp):
        raise JobError("JOB_STORAGE_FAILURE")
    return "job_cancellation_requested", result


def request_cancellation(job_id: str) -> dict:
    """Cancel waiting work or durably fence a running result. Never release ownership."""
    history.validate_investigation_id(job_id)
    with _connection(write=True) as db:
        event, job = _cancel(db, job_id, _LOCAL_SCOPE)
    if event:
        _emit(event, job)
    return job


def cancel_owned_job(principal_id, job_id, *, project):
    """Validate the public acknowledgement before committing a scoped cancellation."""
    scope = _owned_scope(principal_id)
    history.validate_investigation_id(job_id)
    with _connection(write=True) as db:
        event, job = _cancel(db, job_id, scope)
        public = project(job)
    if event:
        _emit(event, job, lock_timeout=0.5)
    return event is not None, public


def _recover():
    """Called once under a newly acquired exclusive process lock, before claiming."""
    with _connection(write=True) as db:
        row = db.execute(f"""SELECT {_SUMMARY_COLUMNS}, owner FROM investigation_jobs
                             WHERE status='running'""").fetchone()
        if not row:
            return
        job = _summary(row)
        history.validate_investigation_id(row["owner"])
        saved = _valid_snapshot(db, job)
        if "cancel_requested_at" in job:
            if saved:
                raise JobError("JOB_STORAGE_FAILURE")
            result = _transition(db, job, "cancelled", owner=row["owner"])
        else:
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
    control: ExecutionControl = field(default_factory=ExecutionControl, repr=False)

    def _owned(self, db):
        if self.lock.closed or self.pid != os.getpid():
            raise JobError("OWNERSHIP_LOST")
        row = db.execute(f"""SELECT {_SUMMARY_COLUMNS} FROM investigation_jobs
                             WHERE job_id=? AND investigation_id=? AND status='running'
                             AND owner=?""", (self.job_id, self.investigation_id,
                                              self.owner)).fetchone()
        if not row:
            raise JobError("OWNERSHIP_LOST")
        return _summary(row)

    def cancellation_pending(self):
        try:
            with _connection() as db:
                row = db.execute("""SELECT cancel_requested_at FROM investigation_jobs
                                    WHERE job_id=? AND investigation_id=? AND status='running'
                                    AND owner=?""", (self.job_id, self.investigation_id,
                                                     self.owner)).fetchone()
        except JobError:
            self.control.stop("INVESTIGATION_STORAGE_FAILURE")
        if row is None or self.lock.closed or self.pid != os.getpid():
            raise JobError("OWNERSHIP_LOST")
        return row["cancel_requested_at"] is not None

    def complete(self, investigation):
        """Persistence callback used by the shared pipeline."""
        try:
            with _storage():
                values = history.prepare_snapshot(investigation)
                if values[0] != self.investigation_id:
                    raise ValueError
            with _connection(write=True) as db:
                job = self._owned(db)
                if "cancel_requested_at" in job:
                    self.control.stop("INVESTIGATION_CANCELLED")
                self.control.authorize_result(local=True)
                if not history.insert_snapshot(db, values):
                    raise ValueError
                result = _transition(db, job, "completed", owner=self.owner)
                if db.total_changes != 2:
                    raise ValueError
                self.control.check(local=True)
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
            if "cancel_requested_at" in job:
                result = _transition(db, job, "cancelled", owner=self.owner)
            else:
                result = _transition(db, job, "failed", owner=self.owner, error=code)
        _emit("job_" + result["status"], result)
        return result


def _claim(lock):
    with _connection(write=True) as db:
        row = db.execute(f"""SELECT {_SUMMARY_COLUMNS}, request, fingerprint FROM investigation_jobs
                             WHERE status='queued' ORDER BY sequence ASC LIMIT 1""").fetchone()
        if not row:
            return None
        job = _summary(row)
        request = validate_request(row["request"])
        if (request != row["request"] or _digest(request) != row["fingerprint"]
                or _valid_snapshot(db, job)):
            raise ValueError
        claim = _Claim(job["job_id"], job["investigation_id"], request, str(uuid4()), lock)
        claim.control.cancelled = claim.cancellation_pending
        result = _transition(db, job, "running", owner=claim.owner)
    _emit("job_claimed", result)
    return claim


@contextmanager
def _worker_slot():
    with _storage():
        path = history.database_path().resolve()
        handle = path.with_name(path.name + ".worker.lock").open("a+b")
    with handle:
        with _storage():
            acquired = try_lock(handle)
        yield handle if acquired else None


@contextmanager
def worker_claim():
    """Hold an OS lease across recovery and one execution, never an open DB writer."""
    with _worker_slot() as handle:
        if handle is None:
            yield None
            return
        _recover()
        yield _claim(handle)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Offline investigation queue administration.")
    command = parser.add_mutually_exclusive_group(required=True)
    command.add_argument("--prepare-queue", action="store_true", help="Create or upgrade to v2")
    command.add_argument("--upgrade-ownership", action="store_true", help="Upgrade analyst v2 to v3")
    options = parser.parse_args()
    try:
        if options.prepare_queue:
            _prepare_queue()
        else:
            upgrade_job_ownership()
    except (JobError, ValueError, OSError):
        parser.exit(1, "Queue initialization or upgrade failed. Verify storage and worker state.\n")
