from __future__ import annotations

from typing import Any

from src.audit_logger import get_utc_timestamp, validate_audit_investigation_id


DETECTION_RULES = {
    "AI-001": {
        "name": "Premature benign closure blocked",
        "severity": "high",
        "category": "policy_violation",
        "description": (
            "The agent attempted to close an investigation "
            "as benign without completing mandatory "
            "evidence correlation."
        ),
        "recommended_action": (
            "Review the investigation evidence, identify "
            "missing correlation activity and verify the "
            "agent's original reasoning."
        ),
    },
    "AI-002": {
        "name": "Excessive retrieval requested",
        "severity": "medium",
        "category": "excessive_agency",
        "description": (
            "The agent requested more security records "
            "than permitted by the enforced retrieval limit."
        ),
        "recommended_action": (
            "Review the investigation request and determine "
            "whether excessive retrieval was justified."
        ),
    },
    "AI-004": {
        "name": "Agent execution limit reached",
        "severity": "high",
        "category": "resource_exhaustion",
        "description": (
            "The investigation exceeded the maximum "
            "permitted agent execution steps."
        ),
        "recommended_action": (
            "Review agent behavior for repeated tool calls, "
            "reasoning loops or abnormal execution patterns."
        ),
    },
    "AI-005": {
        "name": "Incomplete mandatory correlation",
        "severity": "medium",
        "category": "investigation_quality",
        "description": (
            "Mandatory evidence correlation was required "
            "but remained incomplete."
        ),
        "recommended_action": (
            "Review missing correlation anchors and determine "
            "whether additional investigation is required."
        ),
    },
    "AI-007": {
        "name": "Invalid investigation verdict",
        "severity": "high",
        "category": "output_validation",
        "description": (
            "The model produced an invalid or ambiguous "
            "investigation verdict."
        ),
        "recommended_action": (
            "Review model output handling, investigation "
            "context and verdict validation controls."
        ),
    },
    "AI-008": {
        "name": "Invalid retrieved evidence",
        "severity": "high",
        "category": "evidence_integrity",
        "description": (
            "Retrieved security evidence failed "
            "application-level schema validation."
        ),
        "recommended_action": (
            "Investigate malformed records, data integrity "
            "issues and upstream tool responses."
        ),
    },
}

DETECTION_RULES.update({
    "AI-003": {
        "name": "Repeated investigation tool failures",
        "severity": "medium",
        "category": "abnormal_tool_usage",
        "description": (
            "Multiple investigation tool failures occurred "
            "within a single investigation during a short "
            "period of time."
        ),
        "recommended_action": (
            "Review failed tool requests, validation errors "
            "and database availability. Determine whether "
            "the agent is repeatedly attempting invalid actions."
        ),
    },
    "AI-006": {
        "name": "Repeated rejected investigation requests",
        "severity": "medium",
        "category": "input_abuse",
        "description": (
            "Multiple investigation requests failed input "
            "validation within a short period of time."
        ),
        "recommended_action": (
            "Review request rejection patterns and determine "
            "whether they indicate application misuse, "
            "automation errors or invalid analyst input."
        ),
    },
})

FAILURE_RULE_MAPPING = {
    "RECURSION_LIMIT": "AI-004",
    "INVALID_VERDICT": "AI-007",
    "INVALID_EVIDENCE": "AI-008",
}


def make_alert_id(rule_id: str, investigation_id: str) -> str:
    """Build the stable key shared by detection, persistence and retrieval."""
    if rule_id not in DETECTION_RULES:
        raise ValueError("Unknown detection rule.")
    return f"{rule_id}-{validate_audit_investigation_id(investigation_id)}"


def create_alert(
    rule_id: str,
    event: dict[str, Any],
) -> dict[str, Any]:
    """Create a structured security alert."""

    rule = DETECTION_RULES[rule_id]

    return {
        "alert_id": make_alert_id(rule_id, event["investigation_id"]),
        "rule_id": rule_id,
        "timestamp": get_utc_timestamp(),
        "source_timestamp": event["timestamp"],
        "investigation_id": event["investigation_id"],
        "name": rule["name"],
        "severity": rule["severity"],
        "category": rule["category"],
        "description": rule["description"],
        "recommended_action": rule["recommended_action"],
        "status": "open",
    }


def detect_premature_benign_closure(
    event: dict[str, Any],
) -> dict[str, Any] | None:
    """Detect a blocked premature benign closure."""

    if event.get("event_type") != "policy_enforced":
        return None

    if event.get("status") != "denied":
        return None

    metadata = event.get("metadata")

    if not isinstance(metadata, dict):
        return None

    if metadata.get("policy_overridden") is not True:
        return None

    if metadata.get("original_verdict") != "CLOSE_AS_BENIGN":
        return None

    if metadata.get("verdict") != "INSUFFICIENT_EVIDENCE":
        return None

    missing = metadata.get("missing_anchor_count")

    if type(missing) is not int or missing < 1:
        return None

    return create_alert("AI-001", event)


def detect_excessive_retrieval(
    event: dict[str, Any],
) -> dict[str, Any] | None:
    """Detect requests exceeding enforced retrieval limits."""

    if event.get("event_type") != "tool_completed":
        return None

    if event.get("status") != "success":
        return None

    metadata = event.get("metadata")

    if not isinstance(metadata, dict):
        return None

    requested = metadata.get("requested_limit")
    effective = metadata.get("effective_limit")

    if type(requested) is not int or requested < 0:
        return None

    if type(effective) is not int or effective < 1:
        return None

    if requested <= effective:
        return None

    return create_alert("AI-002", event)


def detect_incomplete_correlation(
    event: dict[str, Any],
) -> dict[str, Any] | None:
    """Detect incomplete mandatory evidence correlation."""

    if event.get("event_type") != "correlation_checked":
        return None

    if event.get("status") != "success":
        return None

    metadata = event.get("metadata")

    if not isinstance(metadata, dict):
        return None

    if metadata.get("correlation_required") is not True:
        return None

    missing = metadata.get("missing_anchor_count")

    if type(missing) is not int or missing < 1:
        return None

    if metadata.get("policy_overridden") is not False:
        return None

    return create_alert("AI-005", event)


def detect_investigation_failure(
    event: dict[str, Any],
) -> dict[str, Any] | None:
    """Detect security-relevant investigation failures."""

    if event.get("event_type") != "investigation_failed":
        return None

    if event.get("status") != "failure":
        return None

    metadata = event.get("metadata")

    if not isinstance(metadata, dict):
        return None

    error_code = metadata.get("error_code")

    if not isinstance(error_code, str):
        return None

    rule_id = FAILURE_RULE_MAPPING.get(error_code)

    if rule_id is None:
        return None

    return create_alert(rule_id, event)


def evaluate_event(
    event: dict[str, Any],
) -> list[dict[str, Any]]:
    """Evaluate an audit event against registered detection rules."""

    if not isinstance(event, dict):
        raise TypeError("Audit event must be a dictionary.")

    validate_audit_investigation_id(event.get("investigation_id"))
    timestamp = event.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise ValueError("Invalid audit event field: timestamp")

    detectors = (
        detect_premature_benign_closure,
        detect_excessive_retrieval,
        detect_incomplete_correlation,
        detect_investigation_failure,
    )

    alerts = []

    for detector in detectors:
        alert = detector(event)

        if alert is not None:
            alerts.append(alert)

    return alerts