from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from src.investigation_errors import InvestigationError
from src.correlation_policy import extract_retrieved_events

def validate_evidence_event(event: dict[str, Any]) -> None:
    """Validate required evidence fields before processing."""

    if not isinstance(event, dict):
        raise InvestigationError(
            "INVALID_EVIDENCE",
            "Security event must be a dictionary.",
        )

    event_id = event.get("event_id")

    if (
        not isinstance(event_id, str)
        or not re.fullmatch(r"EVT-[0-9]{6}", event_id)
    ):
        raise InvestigationError(
            "INVALID_EVIDENCE",
            "Invalid security event identifier.",
        )

    timestamp = event.get("timestamp")

    if not isinstance(timestamp, str):
        raise InvestigationError(
            "INVALID_EVIDENCE",
            "Missing or invalid event timestamp.",
        )

    try:
        parsed_timestamp = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        if parsed_timestamp.tzinfo is None:
            raise ValueError("Timezone is required.")

    except ValueError as error:
        raise InvestigationError(
            "INVALID_EVIDENCE",
            "Invalid security event timestamp.",
        ) from error

    required_fields = (
        "event_type",
        "source",
        "source_event_id",
        "severity",
        "host",
        "action",
        "outcome",
    )

    for field in required_fields:

        value = event.get(field)

        if not isinstance(value, str) or not value.strip():
            raise InvestigationError(
                "INVALID_EVIDENCE",
                f"Missing or invalid evidence field: {field}",
            )

def build_evidence_timeline(
    messages: list[Any],
) -> list[dict[str, Any]]:
    """Build a chronological timeline from retrieved evidence."""

    events = extract_retrieved_events(messages)

    timeline = []

    for event in events:

        validate_evidence_event(event)

        timeline.append(
            {
                "event_id": event["event_id"],
                "timestamp": event["timestamp"],
                "event_type": event["event_type"],
                "source": event.get("source"),
                "source_event_id": event.get("source_event_id"),
                "severity": event.get("severity"),
                "host": event.get("host"),
                "user": event.get("user"),
                "src_ip": event.get("src_ip"),
                "dest_ip": event.get("dest_ip"),
                "process_name": event.get("process_name"),
                "parent_process_name": event.get(
                    "parent_process_name"
                ),
                "action": event.get("action"),
                "outcome": event.get("outcome"),
            }
        )

    return sorted(
        timeline,
        key=lambda event: (
            datetime.fromisoformat(
                event["timestamp"].replace("Z", "+00:00")
            ),
            event["event_id"],
        ),
    )

def format_evidence_timeline(
    timeline: list[dict[str, Any]],
) -> str:
    """Format retrieved evidence for terminal display."""

    if not timeline:
        return "No security events were retrieved."

    lines = []

    for event in timeline:

        line = (
            f"{event['timestamp']} | "
            f"{event['event_id']} | "
            f"{event['event_type']} | "
            f"{event['source_event_id']} | "
            f"{event['outcome']} | "
            f"{event['severity']}"
        )

        lines.append(line)

    return "\n".join(lines)