import json
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any


MIN_FAILED_LOGONS = 2
FAILURE_WINDOW_MINUTES = 15
MIN_MINUTES_BEFORE = 5
MIN_MINUTES_AFTER = 30

VALID_VERDICTS = {
    "ESCALATE_TO_TIER_2",
    "CLOSE_AS_BENIGN",
    "INSUFFICIENT_EVIDENCE",
}


def extract_verdict(report: str) -> str | None:
    lines = [
        line.replace("**", "").strip()
        for line in report.splitlines()
        if line.strip()
    ]
    verdicts: list[str] = []

    for index, line in enumerate(lines):
        heading, _, value = line.lstrip("# ").partition(":")
        if heading.strip().upper() != "VERDICT":
            continue

        if not value.strip() and index + 1 < len(lines):
            value = lines[index + 1]

        verdicts.append(value.strip(" `\t").upper())

    if len(verdicts) == 1 and verdicts[0] in VALID_VERDICTS:
        return verdicts[0]

    return None

def required_anchors(
    events: list[dict[str, Any]],
) -> set[str]:
    """Identify successful logons requiring mandatory correlation."""

    failures = defaultdict(dict)
    anchors = set()

    for event in sorted(events, key=lambda e: e["timestamp"]):

        if event["event_type"] != "authentication":
            continue

        key = (
            event["host"],
            event["user"],
            event["src_ip"],
        )

        if not all(key):
            continue

        timestamp = datetime.fromisoformat(event["timestamp"])

        if event["outcome"] == "failure":
            failures[key][event["event_id"]] = timestamp

        elif event["outcome"] == "success":
            previous_failures = failures.pop(key, {})

            recent_failures = sum(
                timedelta(0) < timestamp - failure_time
                <= timedelta(minutes=FAILURE_WINDOW_MINUTES)
                for failure_time in previous_failures.values()
            )

            if recent_failures >= MIN_FAILED_LOGONS:
                anchors.add(event["event_id"])

    return anchors

def completed_anchors(messages: list[Any]) -> set[str]:
    """Identify successfully correlated anchor events."""

    completed = set()

    for message in messages:

        if getattr(message, "type", None) != "tool":
            continue

        if getattr(message, "name", None) != "get_host_activity_around_event":
            continue

        if getattr(message, "status", None) == "error":
            continue

        content = getattr(message, "content", None)

        if not isinstance(content, str):
            continue

        try:
            result = json.loads(content)
        except json.JSONDecodeError:
            continue

        if not isinstance(result, dict) or result.get("ok") is not True:
            continue

        if result.get("truncated") is not False:
            continue

        anchor = result.get("anchor_event")
        window = result.get("window")
        events = result.get("events")

        if not isinstance(anchor, dict):
            continue

        if not isinstance(window, dict):
            continue

        if not isinstance(events, list):
            continue

        anchor_id = anchor.get("event_id")

        if not isinstance(anchor_id, str) or not anchor_id:
            continue

        before = window.get("minutes_before")
        after = window.get("minutes_after")

        if type(before) is not int or before < MIN_MINUTES_BEFORE:
            continue

        if type(after) is not int or after < MIN_MINUTES_AFTER:
            continue

        if any(
            isinstance(event, dict)
            and event.get("event_id") == anchor_id
            for event in events
        ):
            completed.add(anchor_id)

    return completed

def missing_anchors(
    events: list[dict[str, Any]],
    messages: list[Any],
) -> set[str]:
    """Identify mandatory correlations that remain incomplete."""

    required = required_anchors(events)
    completed = completed_anchors(messages)

    return required - completed

def enforce_correlation_policy(
    verdict: str,
    missing: set[str],
) -> str:
    """Prevent benign closure when mandatory correlation is missing."""

    if missing and verdict == "CLOSE_AS_BENIGN":
        return "INSUFFICIENT_EVIDENCE"

    return verdict

def extract_retrieved_events(
    messages: list[Any],
) -> list[dict[str, Any]]:
    """Extract unique security events from successful tool responses."""

    events_by_id = {}

    for message in messages:

        if getattr(message, "type", None) != "tool":
            continue

        if getattr(message, "status", None) == "error":
            continue

        content = getattr(message, "content", None)

        if not isinstance(content, str):
            continue

        try:
            result = json.loads(content)
        except json.JSONDecodeError:
            continue

        if not isinstance(result, dict) or result.get("ok") is not True:
            continue

        events = result.get("events", [result.get("event")])

        if not isinstance(events, list):
            continue

        for event in events:

            if not isinstance(event, dict):
                continue

            event_id = event.get("event_id")

            if isinstance(event_id, str) and event_id:
                events_by_id[event_id] = event

    return list(events_by_id.values())