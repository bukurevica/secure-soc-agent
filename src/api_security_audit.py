"""Separate, closed API decision records. Never call while holding a database writer."""

import json
import os
import sys
import time
from threading import Lock
from uuid import uuid4

from src.api_auth import Principal
from src.audit_logger import get_utc_timestamp
from src.deployment import Storage
from src.file_lock import try_lock
from src.investigation_repository import validate_investigation_id


LOCK_SECONDS = 0.5
_ACTIONS = frozenset({"submit", "cancel", "status", "list", "result", "history", "detail", "metrics"})
# Each rule binds allowed actions and a fixed reason to its outcome and HTTP status.
_RULES = {
    "api_authentication_failed": (_ACTIONS, {"credentials": ("denied", 401)}),
    "api_access_denied": (_ACTIONS, {"permission": ("denied", 403), "invisible": ("denied", 404)}),
    "api_request_invalid": (_ACTIONS, {
        "malformed": ("denied", 400), "timeout": ("denied", 408), "large": ("denied", 413),
        "media": ("denied", 415), "invalid": ("denied", 422),
    }),
    "api_rate_limited": (_ACTIONS, {
        "anonymous": ("denied", 429), "attempt": ("denied", 429), "creation": ("denied", 429),
    }),
    "job_submission_requested": ({"submit"}, {"intent": ("requested", None)}),
    "job_submission_accepted": ({"submit"}, {"created": ("accepted", 202)}),
    "job_submission_replayed": ({"submit"}, {"replay": ("replayed", 200)}),
    "job_submission_conflict": ({"submit"}, {"conflict": ("denied", 409)}),
    "job_capacity_denied": ({"submit"}, {"queue": ("denied", 429), "principal": ("denied", 429)}),
    "job_cancel_requested": ({"cancel"}, {"intent": ("requested", None)}),
    "job_cancel_resolved": ({"cancel"}, {
        "immediate": ("cancelled", 200), "pending": ("pending", 202),
        "repeated": ("unchanged", 200), "still_pending": ("unchanged", 202),
    }),
    "job_transition_denied": ({"cancel", "result"}, {
        "terminal": ("denied", 409), "pending": ("denied", 409), "unavailable": ("denied", 409),
    }),
    "investigation_result_access": ({"result", "detail"}, {"disclosure": ("allowed", 200)}),
    "api_read": ({"status", "list", "history", "metrics"}, {"disclosure": ("allowed", 200)}),
    "api_operation_failed": (_ACTIONS, {
        "storage": ("failed", 503), "internal": ("failed", 500), "audit": ("failed", 503),
    }),
}
_REFERENCES = {"job_submission_accepted", "job_submission_replayed", "job_cancel_resolved",
               "investigation_result_access"}
_FLOOD = {"api_authentication_failed", "api_request_invalid", "api_rate_limited", "api_access_denied"}
_writer = Lock()


class AuditUnavailable(Exception):
    pass


def _event(name, action, request_id, reason, principal, object_id, duration_ms):
    actions, reasons = _RULES[name]
    if action not in actions or reason not in reasons:
        raise ValueError
    if (reason == "creation" and action != "submit"
            or reason == "invisible" and action not in ("status", "result", "detail", "cancel")
            or (name == "job_transition_denied" and (reason == "terminal") != (action == "cancel"))):
        raise ValueError
    validate_investigation_id(request_id)
    outcome, status = reasons[reason]
    record = dict(event_type=name, action=action, request_id=request_id, outcome=outcome,
                  reason=reason, status=status)
    anonymous = name == "api_authentication_failed" or reason == "anonymous"
    if anonymous:
        if principal is not None:
            raise ValueError
    else:
        if type(principal) is not Principal:
            raise ValueError
        record["principal_id"] = principal.principal_id

    if name in _REFERENCES or (name == "api_read" and action == "status"):
        validate_investigation_id(object_id)
        record["investigation_id" if action == "detail" else "job_id"] = object_id
    elif object_id is not None:
        raise ValueError
    if duration_ms is not None:
        if type(duration_ms) is not int or not 0 <= duration_ms <= 2**63 - 1:
            raise ValueError
        record["duration_ms"] = duration_ms
    return record


def _append(storage, record, deadline):
    if storage.profile != "analyst":
        raise ValueError
    path = storage.file(storage.root / "logs/api-security.jsonl", "logs")
    lock_path = storage.file(path.with_suffix(".jsonl.lock"), "logs")
    with lock_path.open("a+b") as handle:
        while not try_lock(handle):
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            time.sleep(min(left, 0.01))
        if time.monotonic() >= deadline:
            raise TimeoutError
        record.update(event_id=str(uuid4()), timestamp=get_utc_timestamp())
        line = (json.dumps(record, allow_nan=False, separators=(",", ":")) + "\n").encode("ascii")
        with path.open("a+b", buffering=0) as stream:
            end = stream.seek(0, os.SEEK_END)
            if end:
                stream.seek(-1, os.SEEK_END)
                if stream.read(1) != b"\n":
                    raise ValueError
            try:
                if stream.write(line) != len(line):
                    raise OSError
                os.fsync(stream.fileno())
            except OSError:
                # Under the same lock, undo only our own incomplete append where possible.
                if stream.seek(0, os.SEEK_END) < end + len(line):
                    stream.truncate(end)
                raise


class SecurityAudit:
    """One per analyst installation in the supported single API process."""

    def __init__(self, storage: Storage, *, clock=time.monotonic):
        self.storage = storage
        self.clock = clock
        self._windows = {}
        self._diagnostic_lock = Lock()
        self._next_diagnostic = float("-inf")

    def degraded(self):
        """Bound stderr even if the destination stays unavailable during a flood."""
        with self._diagnostic_lock:
            now = self.clock()
            if now < self._next_diagnostic:
                return
            self._next_diagnostic = now + 60
        try:
            print("API security audit degraded.", file=sys.stderr)
        except Exception:
            pass

    def record(self, name, action, request_id, reason, *, principal=None, object_id=None,
               duration_ms=None):
        try:
            record = _event(name, action, request_id, reason, principal, object_id, duration_ms)
        except (KeyError, TypeError, ValueError):
            raise ValueError("Invalid API security event.") from None
        deadline = time.monotonic() + LOCK_SECONDS
        if not _writer.acquire(timeout=LOCK_SECONDS):
            raise AuditUnavailable
        try:
            # Rejection counters are global per fixed category, never keyed by client input.
            key = (name, action, reason)
            now = self.clock()
            if name in _FLOOD and key in self._windows:
                start, count = self._windows[key]
                if now - start < 60:
                    self._windows[key] = (start, min(count + 1, 2**63 - 1))
                    return
                if count:
                    record["suppressed"] = count
            _append(self.storage, record, deadline)
            if name in _FLOOD:
                self._windows[key] = (now, 0)
        except Exception:
            raise AuditUnavailable from None
        finally:
            _writer.release()
