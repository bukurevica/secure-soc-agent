from __future__ import annotations
import re
import os
import time
from threading import Lock
import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4
from typing import Any

from src.deployment import runtime_path
from src.file_lock import lock_until


PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_DIRECTORY = PROJECT_ROOT / "logs"
AUDIT_LOG_PATH = LOG_DIRECTORY / "investigations.jsonl"
MAX_INVESTIGATION_ID_LENGTH = 128


def validate_audit_investigation_id(value: object) -> str:
    """Preserve the exact audit key used in composite alert identifiers."""
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= MAX_INVESTIGATION_ID_LENGTH
        or not value.isprintable()
        or any(c.isspace() or c in "/\\?#" for c in value)
    ):
        raise ValueError("Invalid audit investigation identifier.")
    return value


def generate_investigation_id() -> str:
    """Generate a unique identifier for an investigation."""

    return str(uuid4())


def get_utc_timestamp() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""

    return datetime.now(timezone.utc).isoformat()

ALLOWED_EVENT_TYPES = {
    "investigation_started",
    "request_validated",
    "request_rejected",
    "tool_requested",
    "tool_blocked",
    "tool_completed",
    "tool_failed",
    "correlation_checked",
    "policy_enforced",
    "investigation_completed",
    "investigation_failed",
    "investigation_cancelled",
}

ALLOWED_METADATA_FIELDS = {
    "request_length",
    "tool_call_number",
    "tool_name",
    "result_count",
    "duration_ms",
    "verdict",
    "error_code",
    "correlation_required",
    "missing_anchor_count",
    "tool_call_count",
    "retrieved_event_count",
    "requested_limit",
    "effective_limit",
    "tool_call_id",
    "truncated",
    "original_verdict",
    "policy_overridden",
}

ALLOWED_TOOL_NAMES = {
    "get_security_event",
    "search_security_events",
    "get_host_activity_around_event",
}

ALLOWED_VERDICTS = {
    "ESCALATE_TO_TIER_2",
    "CLOSE_AS_BENIGN",
    "INSUFFICIENT_EVIDENCE",
}

ALLOWED_ERROR_CODES = {
    "TOOL_BUDGET_EXCEEDED",
    "TOOL_DISPATCH_REJECTED",
    "TOOL_AUDIT_FAILURE",
    "INVESTIGATION_DEADLINE_EXCEEDED",
    "MISSING_REPORT",
    "INVALID_VERDICT",
    "MODEL_UNAVAILABLE",
    "MODEL_NOT_FOUND",
    "MODEL_CONNECTION_LOST",
    "MODEL_TIMEOUT",
    "RECURSION_LIMIT",
    "TOOL_FAILURE",
    "INVALID_EVIDENCE",
    "INVESTIGATION_STORAGE_FAILURE",
}

INTEGER_FIELDS = {
    "request_length",
    "tool_call_number",
    "result_count",
    "duration_ms",
    "missing_anchor_count",
    "tool_call_count",
    "retrieved_event_count",
    "requested_limit",
    "effective_limit",
}

def validate_metadata(
    metadata: dict[str, Any],
) -> dict[str, Any]:
    """Enforce field-specific audit metadata validation."""

    if not isinstance(metadata, dict):
        raise TypeError("Audit metadata must be a dictionary.")

    validated: dict[str, Any] = {}

    for key, value in metadata.items():
        if key not in ALLOWED_METADATA_FIELDS:
            raise ValueError("Unsupported audit metadata field.")

        if key in INTEGER_FIELDS:
            if type(value) is not int or value < 0:
                raise ValueError(
                    f"{key} must be a non-negative integer."
                )

        elif key in {
            "correlation_required",
            "truncated",
            "policy_overridden",
        }:

            if type(value) is not bool:
                raise ValueError(
                    f"{key} must be a boolean."
                )

        elif key == "tool_name":
            if not isinstance(value, str) or value not in ALLOWED_TOOL_NAMES:
                raise ValueError("Unsupported tool name.")

        elif key in {"verdict", "original_verdict"}:
            if not isinstance(value, str) or value not in ALLOWED_VERDICTS:
                raise ValueError("Unsupported investigation verdict.")

        elif key == "error_code":
            if not isinstance(value, str) or value not in ALLOWED_ERROR_CODES:
                raise ValueError("Unsupported investigation error code.")

        elif key == "tool_call_id":
            if (
                not isinstance(value, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value)
            ):
                raise ValueError("Invalid tool call ID.")

        else:
            raise ValueError("Missing metadata validation rule.")

        validated[key] = value

    return validated

def write_audit_event(
    investigation_id: str,
    event_type: str,
    *,
    status: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Write a structured audit event to the local JSONL log."""

    if event_type not in ALLOWED_EVENT_TYPES:
        raise ValueError("Unsupported audit event type.")

    if status not in {"started", "success", "failure", "denied"}:
        raise ValueError("Unsupported audit status.")

    _append(investigation_id, event_type, status, validate_metadata(
        metadata if metadata is not None else {}
    ))


JOB_FAILURES = ALLOWED_ERROR_CODES | {"WORKER_INTERRUPTED", "EXECUTION_FAILURE"}
_JOB_EVENTS = {
    "job_submitted": {"queued"},
    "job_cancelled": {"cancelled"},
    "job_cancellation_requested": {"running"},
    "job_claimed": {"running"},
    "job_completed": {"completed"},
    "job_failed": {"failed"},
    "job_recovered": {"completed", "failed", "cancelled"},
}


def write_job_event(event_type: str, summary: dict, *, lock_timeout=None) -> None:
    """Project only validated operational fields. Never serialize the input."""
    state = summary["status"]
    if state not in _JOB_EVENTS.get(event_type, ()):
        raise ValueError("Invalid job event.")
    for key in ("job_id", "investigation_id"):
        value = summary[key]
        if not isinstance(value, str) or str(UUID(value, version=4)) != value:
            raise ValueError("Invalid job identifier.")
    attempts = summary["attempt_count"]
    attempted = state not in {"queued", "cancelled"} or (
        state == "cancelled" and summary.get("started_at") is not None
    )
    if type(attempts) is not int or attempts != int(attempted):
        raise ValueError("Invalid job attempt count.")
    fields = {"job_id": summary["job_id"], "job_status": state, "attempt_count": attempts}
    if attempted and state != "running":
        fields.update(validate_metadata({"duration_ms": summary["duration_ms"]}))
    if state == "failed":
        if summary["error_code"] not in JOB_FAILURES:
            raise ValueError("Invalid job failure.")
        fields["error_code"] = summary["error_code"]
    status = {"running": "started", "failed": "failure"}.get(state, "success")
    _append(summary["investigation_id"], event_type, status, fields, lock_timeout=lock_timeout)


_writer = Lock()


def _append(investigation_id: str, event_type: str, status: str, metadata: dict,
            *, lock_timeout=None) -> None:
    event = {
        "timestamp": get_utc_timestamp(),
        "investigation_id": validate_audit_investigation_id(investigation_id),
        "event_type": event_type,
        "status": status,
        "metadata": metadata,
    }

    path = runtime_path(AUDIT_LOG_PATH, "logs")
    path.parent.mkdir(parents=True, exist_ok=True)

    line = json.dumps(event, allow_nan=False) + "\n"
    # Serialize complete appends, including open/flush/close, across local writers.
    lock_path = path.with_suffix(".jsonl.lock")
    deadline = None if lock_timeout is None else time.monotonic() + lock_timeout
    if not _writer.acquire(timeout=-1 if lock_timeout is None else lock_timeout):
        raise TimeoutError
    try:
        with lock_path.open("a+b") as handle:
            if deadline is not None:
                lock_until(handle, deadline)
            elif os.name == "nt":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX)
            with path.open("a", encoding="utf-8") as log_file:
                log_file.write(line)
    finally:
        _writer.release()
