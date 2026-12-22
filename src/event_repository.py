from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any
from datetime import datetime, timedelta

from src.deployment import runtime_path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATABASE_FILE = PROJECT_ROOT / "data" / "security_events.db"

DEFAULT_RESULT_LIMIT = 20
MAX_RESULT_LIMIT = 50
MAX_CORRELATION_WINDOW_MINUTES = 60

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

SELECT_COLUMNS = ", ".join(EVENT_FIELDS)

FILTER_COLUMNS = {
    "host": "host",
    "user": '"user"',
    "source": "source",
    "source_event_id": "source_event_id",
    "event_type": "event_type",
    "severity": "severity",
    "src_ip": "src_ip",
    "dest_ip": "dest_ip",
    "process_name": "process_name",
}


def _connect_read_only() -> sqlite3.Connection:
    """Open SQLite without write permission."""

    path = runtime_path(DATABASE_FILE)
    if not path.exists():
        raise FileNotFoundError(
            f"{path} does not exist. "
            "Run build_database.py first."
        )

    database_uri = f"{path.resolve().as_uri()}?mode=ro"

    connection = sqlite3.connect(database_uri, uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")

    return connection


def _validate_text(
    field_name: str,
    value: str | None,
) -> str | None:
    """Validate and normalize a text filter."""

    if value is None:
        return None

    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string.")

    normalized_value = value.strip()

    if not normalized_value:
        raise ValueError(f"{field_name} cannot be empty.")

    if len(normalized_value) > 200:
        raise ValueError(
            f"{field_name} cannot exceed 200 characters."
        )

    return normalized_value


def _validate_limit(limit: int) -> int:
    """Prevent excessively large query results."""

    if isinstance(limit, bool) or not isinstance(limit, int):
        raise TypeError("limit must be an integer.")

    if not 1 <= limit <= MAX_RESULT_LIMIT:
        raise ValueError(
            f"limit must be between 1 and {MAX_RESULT_LIMIT}."
        )

    return limit


def get_event_by_id(
    event_id: str,
) -> dict[str, Any] | None:
    """Retrieve one event using its project event ID."""

    normalized_event_id = _validate_text("event_id", event_id)

    query = f"""
        SELECT {SELECT_COLUMNS}
        FROM security_events
        WHERE event_id = ?
    """

    with closing(_connect_read_only()) as connection:
        row = connection.execute(
            query,
            (normalized_event_id,),
        ).fetchone()

    if row is None:
        return None

    return dict(row)


def search_events(
    *,
    host: str | None = None,
    user: str | None = None,
    source: str | None = None,
    source_event_id: str | None = None,
    event_type: str | None = None,
    severity: str | None = None,
    src_ip: str | None = None,
    dest_ip: str | None = None,
    process_name: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    text_contains: str | None = None,
    limit: int = DEFAULT_RESULT_LIMIT,
) -> list[dict[str, Any]]:
    """Search events using approved filters only."""

    validated_limit = _validate_limit(limit)

    filters = {
        "host": host,
        "user": user,
        "source": source,
        "source_event_id": source_event_id,
        "event_type": event_type,
        "severity": severity,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "process_name": process_name,
    }

    clauses: list[str] = []
    parameters: list[Any] = []

    for filter_name, raw_value in filters.items():
        value = _validate_text(filter_name, raw_value)

        if value is not None:
            column_name = FILTER_COLUMNS[filter_name]
            clauses.append(f"{column_name} = ?")
            parameters.append(value)

    validated_start = _validate_text("start_time", start_time)
    validated_end = _validate_text("end_time", end_time)

    if validated_start is not None:
        clauses.append("timestamp >= ?")
        parameters.append(validated_start)

    if validated_end is not None:
        clauses.append("timestamp <= ?")
        parameters.append(validated_end)

    if (
        validated_start is not None
        and validated_end is not None
        and validated_start > validated_end
    ):
        raise ValueError(
            "start_time cannot be later than end_time."
        )

    validated_text = _validate_text(
        "text_contains",
        text_contains,
    )

    if validated_text is not None:
        clauses.append(
            "("
            "instr(lower(coalesce(message, '')), lower(?)) > 0 "
            "OR instr(lower(coalesce(command_line, '')), lower(?)) > 0 "
            "OR instr(lower(coalesce(process_name, '')), lower(?)) > 0 "
            "OR instr(lower(coalesce(parent_process_name, '')), "
            "lower(?)) > 0"
            ")"
        )
        parameters.extend([validated_text] * 4)

    if not clauses:
        raise ValueError(
            "At least one approved search filter is required."
        )

    events, _ = _fetch_event_page(clauses, parameters, validated_limit)
    return events


def _fetch_event_page(
    clauses: list[str],
    parameters: list[Any],
    validated_limit: int,
) -> tuple[list[dict[str, Any]], bool]:
    query = f"""
        SELECT {SELECT_COLUMNS}
        FROM security_events
        WHERE {" AND ".join(clauses)}
        ORDER BY timestamp ASC, event_id ASC
        LIMIT ?
    """

    parameters.append(validated_limit + 1)

    with closing(_connect_read_only()) as connection:
        rows = connection.execute(
            query,
            parameters,
        ).fetchall()

    return [dict(row) for row in rows[:validated_limit]], len(rows) > validated_limit


def get_events_around(
    event_id: str,
    *,
    minutes_before: int = 5,
    minutes_after: int = 30,
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Retrieve same-host activity surrounding a known event."""

    events, _ = get_events_around_page(
        event_id,
        minutes_before=minutes_before,
        minutes_after=minutes_after,
        limit=limit,
    )
    return events


def get_events_around_page(
    event_id: str,
    *,
    minutes_before: int = 5,
    minutes_after: int = 30,
    limit: int = 25,
) -> tuple[list[dict[str, Any]], bool]:
    """Return same-host events and whether the row limit omitted any matches."""

    if (
        isinstance(minutes_before, bool)
        or not isinstance(minutes_before, int)
    ):
        raise TypeError("minutes_before must be an integer.")

    if (
        isinstance(minutes_after, bool)
        or not isinstance(minutes_after, int)
    ):
        raise TypeError("minutes_after must be an integer.")

    if not 0 <= minutes_before <= MAX_CORRELATION_WINDOW_MINUTES:
        raise ValueError(
            "minutes_before must be between 0 and "
            f"{MAX_CORRELATION_WINDOW_MINUTES}."
        )

    if not 0 <= minutes_after <= MAX_CORRELATION_WINDOW_MINUTES:
        raise ValueError(
            "minutes_after must be between 0 and "
            f"{MAX_CORRELATION_WINDOW_MINUTES}."
        )

    if minutes_before == 0 and minutes_after == 0:
        raise ValueError(
            "At least one correlation window must be greater than zero."
        )

    anchor_event = get_event_by_id(event_id)

    if anchor_event is None:
        raise ValueError(
            f"Event {event_id!r} was not found."
        )

    anchor_timestamp = datetime.fromisoformat(
        anchor_event["timestamp"].replace("Z", "+00:00")
    )

    start_timestamp = (
        anchor_timestamp - timedelta(minutes=minutes_before)
    )
    end_timestamp = (
        anchor_timestamp + timedelta(minutes=minutes_after)
    )

    start_time = (
        start_timestamp.isoformat().replace("+00:00", "Z")
    )
    end_time = (
        end_timestamp.isoformat().replace("+00:00", "Z")
    )

    return _fetch_event_page(
        ["host = ?", "timestamp >= ?", "timestamp <= ?"],
        [anchor_event["host"], start_time, end_time],
        _validate_limit(limit),
    )
