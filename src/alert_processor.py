from __future__ import annotations

import json

from pathlib import Path
from typing import Any

from src.deployment import runtime_path
from src.audit_logger import AUDIT_LOG_PATH, validate_audit_investigation_id

from src.alert_repository import (
    initialize_alert_database,
    insert_alert,
)

from src.detection_engine import evaluate_event

from src.stateful_detection import (
    evaluate_stateful_rules,
    parse_timestamp,
)


def load_audit_events(
    log_path: Path = AUDIT_LOG_PATH,
) -> tuple[list[dict[str, Any]], int]:
    """Load structured audit events from a JSONL file."""

    log_path = runtime_path(log_path, "logs")
    if not log_path.is_file():
        raise FileNotFoundError(
            f"Audit log not found: {log_path}"
        )

    events = []
    invalid_records = 0

    # Decode per record so an invalid byte cannot abort the rest of the batch.
    with log_path.open("rb") as log_file:

        for raw_line in log_file:
            try:
                line = raw_line.decode("utf-8")
                if not line.strip():
                    continue
                event = json.loads(line)

            except (ValueError, RecursionError):
                invalid_records += 1
                continue

            if not isinstance(event, dict):
                invalid_records += 1
                continue

            required_fields = (
                "timestamp",
                "event_type",
                "status",
            )

            if any(
                not isinstance(event.get(field), str)
                or not event[field].strip()
                for field in required_fields
            ):
                invalid_records += 1
                continue

            if not isinstance(event.get("metadata", {}), dict):
                invalid_records += 1
                continue

            try:
                validate_audit_investigation_id(event.get("investigation_id"))
                parse_timestamp(event["timestamp"])

            except (ValueError, TypeError, OverflowError):
                invalid_records += 1
                continue

            events.append(event)

    return events, invalid_records


def generate_alerts(
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Evaluate audit events using all detection rules."""

    alerts = []

    for event in events:
        alerts.extend(evaluate_event(event))

    alerts.extend(evaluate_stateful_rules(events))

    return alerts


def process_audit_log(
    log_path: Path = AUDIT_LOG_PATH,
) -> dict[str, Any]:
    """Process audit telemetry and persist generated alerts."""

    initialize_alert_database()

    events, invalid_records = load_audit_events(log_path)

    alerts = generate_alerts(events)

    inserted = 0
    duplicates = 0

    rule_counts: dict[str, int] = {}

    for alert in alerts:

        rule_id = alert["rule_id"]

        rule_counts[rule_id] = (
            rule_counts.get(rule_id, 0) + 1
        )

        if insert_alert(alert):
            inserted += 1
        else:
            duplicates += 1

    return {
        "events_processed": len(events),
        "invalid_records": invalid_records,
        "alerts_generated": len(alerts),
        "alerts_inserted": inserted,
        "duplicates_skipped": duplicates,
        "rule_counts": rule_counts,
    }


def main() -> None:
    """Run the audit log processing pipeline."""

    summary = process_audit_log()

    print("\n=== Detection Processing Summary ===\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()