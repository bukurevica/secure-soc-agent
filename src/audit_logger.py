from __future__ import annotations
import re
import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from typing import Any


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
    "tool_completed",
    "tool_failed",
    "correlation_checked",
    "policy_enforced",
    "investigation_completed",
    "investigation_failed",
}

ALLOWED_METADATA_FIELDS = {
    "request_length",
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

    event = {
        "timestamp": get_utc_timestamp(),
        "investigation_id": validate_audit_investigation_id(investigation_id),
        "event_type": event_type,
        "status": status,
        "metadata": validate_metadata(
            metadata if metadata is not None else {}
        ),
    }

    LOG_DIRECTORY.mkdir(parents=True, exist_ok=True)

    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(event, allow_nan=False) + "\n")