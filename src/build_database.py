from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from src.deployment import runtime_path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
EVENTS_FILE = PROJECT_ROOT / "data" / "security_events.json"
DATABASE_FILE = PROJECT_ROOT / "data" / "security_events.db"

EVENT_FIELDS = (
    "event_id",
    "timestamp",
    "source",
    "source_event_id",
    "event_type",
    "severity",
    "host",
    "user",
    "src_ip",
    "dest_ip",
    "process_name",
    "parent_process_name",
    "command_line",
    "action",
    "outcome",
    "message",
)

CREATE_TABLE_SQL = """
CREATE TABLE security_events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    host TEXT NOT NULL,
    user TEXT,
    src_ip TEXT,
    dest_ip TEXT,
    process_name TEXT,
    parent_process_name TEXT,
    command_line TEXT,
    action TEXT,
    outcome TEXT NOT NULL,
    message TEXT NOT NULL
)
"""

INSERT_EVENT_SQL = """
INSERT INTO security_events (
    event_id,
    timestamp,
    source,
    source_event_id,
    event_type,
    severity,
    host,
    user,
    src_ip,
    dest_ip,
    process_name,
    parent_process_name,
    command_line,
    action,
    outcome,
    message
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

INDEX_STATEMENTS = (
    """
    CREATE INDEX idx_events_timestamp
    ON security_events(timestamp)
    """,
    """
    CREATE INDEX idx_events_host_timestamp
    ON security_events(host, timestamp)
    """,
    """
    CREATE INDEX idx_events_user_timestamp
    ON security_events(user, timestamp)
    """,
    """
    CREATE INDEX idx_events_event_type
    ON security_events(event_type)
    """,
    """
    CREATE INDEX idx_events_src_ip
    ON security_events(src_ip)
    """,
    """
    CREATE INDEX idx_events_dest_ip
    ON security_events(dest_ip)
    """,
)


def load_events() -> list[dict[str, Any]]:
    """Load and validate the synthetic JSON events."""

    if not EVENTS_FILE.exists():
        raise FileNotFoundError(
            f"{EVENTS_FILE} does not exist. "
            "Run generate_events.py first."
        )

    events = json.loads(EVENTS_FILE.read_text(encoding="utf-8"))

    if not isinstance(events, list):
        raise ValueError("The events JSON must contain a list.")

    expected_fields = set(EVENT_FIELDS)

    for position, event in enumerate(events, start=1):
        if not isinstance(event, dict):
            raise ValueError(
                f"Event {position} is not a JSON object."
            )

        event_fields = set(event)
        missing_fields = expected_fields - event_fields
        unexpected_fields = event_fields - expected_fields

        if missing_fields or unexpected_fields:
            raise ValueError(
                f"Event {position} has invalid fields. "
                f"Missing: {sorted(missing_fields)}. "
                f"Unexpected: {sorted(unexpected_fields)}."
            )

    return events


def build_database(events: list[dict[str, Any]]) -> int:
    """Create the SQLite database and insert validated events."""

    path = runtime_path(DATABASE_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(path) as connection:
        connection.execute("DROP TABLE IF EXISTS security_events")
        connection.execute(CREATE_TABLE_SQL)

        event_rows = [
            tuple(event[field] for field in EVENT_FIELDS)
            for event in events
        ]

        connection.executemany(INSERT_EVENT_SQL, event_rows)

        for statement in INDEX_STATEMENTS:
            connection.execute(statement)

        inserted_count = connection.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()[0]

    if inserted_count != len(events):
        raise RuntimeError(
            f"Expected {len(events)} database rows, "
            f"but found {inserted_count}."
        )

    return inserted_count


def main() -> None:
    events = load_events()
    inserted_count = build_database(events)

    print(f"Loaded {len(events)} events from: {EVENTS_FILE}")
    print(f"Created SQLite database: {runtime_path(DATABASE_FILE)}")
    print(f"Inserted {inserted_count} rows into security_events.")


if __name__ == "__main__":
    main()