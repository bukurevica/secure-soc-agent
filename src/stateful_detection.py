from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

from src.detection_engine import create_alert


TOOL_FAILURE_THRESHOLD = 3
TOOL_FAILURE_WINDOW = timedelta(minutes=5)

REQUEST_REJECTION_THRESHOLD = 5
REQUEST_REJECTION_WINDOW = timedelta(minutes=10)


def parse_timestamp(value: str) -> datetime:
    """Parse an audit timestamp and normalize it to UTC."""

    if not isinstance(value, str):
        raise ValueError("Invalid audit timestamp.")

    timestamp = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if timestamp.tzinfo is None:
        raise ValueError("Audit timestamp must include a timezone.")

    return timestamp.astimezone(timezone.utc)


def evaluate_stateful_rules(
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Evaluate time-based detection rules across audit events."""

    if not isinstance(events, list):
        raise TypeError("Audit events must be a list.")

    alerts = []

    tool_failures = defaultdict(deque)
    request_rejections = deque()

    seen_tool_calls = set()
    seen_rejections = set()
    alerted_investigations = set()

    rejection_alert_active = False

    validated_events = []

    for event in events:

        if not isinstance(event, dict):
            continue

        event_type = event.get("event_type")

        if event_type not in (
            "tool_failed",
            "request_rejected",
        ):
            continue

        investigation_id = event.get("investigation_id")

        if (
            not isinstance(investigation_id, str)
            or not investigation_id.strip()
        ):
            continue

        try:
            timestamp = parse_timestamp(
                event.get("timestamp")
            )
        except (TypeError, ValueError, OverflowError):
            continue

        validated_events.append((timestamp, event))

    validated_events.sort(key=lambda item: item[0])

    for timestamp, event in validated_events:

        investigation_id = event["investigation_id"]
        event_type = event["event_type"]
        status = event.get("status")

        # AI-003: Repeated tool failures

        if event_type == "tool_failed" and status == "failure":

            metadata = event.get("metadata")

            if not isinstance(metadata, dict):
                continue

            tool_call_id = metadata.get("tool_call_id")

            if (
                not isinstance(tool_call_id, str)
                or not tool_call_id.strip()
            ):
                continue

            call_key = (investigation_id, tool_call_id)

            if call_key in seen_tool_calls:
                continue

            seen_tool_calls.add(call_key)

            failures = tool_failures[investigation_id]

            while (
                failures
                and timestamp - failures[0] > TOOL_FAILURE_WINDOW
            ):
                failures.popleft()

            failures.append(timestamp)

            if (
                len(failures) >= TOOL_FAILURE_THRESHOLD
                and investigation_id not in alerted_investigations
            ):
                alert = create_alert("AI-003", event)

                alert["event_count"] = len(failures)
                alert["window_seconds"] = int(
                    TOOL_FAILURE_WINDOW.total_seconds()
                )

                alerts.append(alert)
                alerted_investigations.add(investigation_id)

        # AI-006: Repeated rejected requests

        elif (
            event_type == "request_rejected"
            and status == "denied"
        ):

            if investigation_id in seen_rejections:
                continue

            seen_rejections.add(investigation_id)

            while (
                request_rejections
                and timestamp - request_rejections[0]
                > REQUEST_REJECTION_WINDOW
            ):
                request_rejections.popleft()

            if len(request_rejections) < REQUEST_REJECTION_THRESHOLD:
                rejection_alert_active = False

            request_rejections.append(timestamp)

            if (
                len(request_rejections)
                >= REQUEST_REJECTION_THRESHOLD
                and not rejection_alert_active
            ):
                alert = create_alert("AI-006", event)

                alert["event_count"] = len(request_rejections)
                alert["window_seconds"] = int(
                    REQUEST_REJECTION_WINDOW.total_seconds()
                )

                alerts.append(alert)
                rejection_alert_active = True

    return alerts