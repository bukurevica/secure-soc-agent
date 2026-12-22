from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.deployment import runtime_path
from src.audit_logger import (
    MAX_INVESTIGATION_ID_LENGTH,
    get_utc_timestamp,
    validate_audit_investigation_id,
)
from src.detection_engine import DETECTION_RULES, make_alert_id


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIRECTORY = PROJECT_ROOT / "data"
ALERT_DATABASE_PATH = DATA_DIRECTORY / "alerts.db"

ALERT_COLUMNS = """
    alert_id, rule_id, investigation_id, timestamp, source_timestamp,
    name, severity, category, description, recommended_action, status,
    event_count, window_seconds, updated_at
"""
HISTORY_COLUMNS = """
    history_id, alert_id, timestamp, action, previous_status,
    new_status, analyst_note
"""
MAX_ALERT_PAGE_SIZE = 100
MAX_KEYWORD_LENGTH = 200


ALLOWED_SEVERITIES = {
    "low",
    "medium",
    "high",
    "critical",
}


ALLOWED_ALERT_STATUSES = {
    "open",
    "acknowledged",
    "investigating",
    "closed",
}


def get_alert_connection() -> sqlite3.Connection:
    """Create a connection to the alert database."""

    path = runtime_path(ALERT_DATABASE_PATH)
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    connection = sqlite3.connect(
        path,
        timeout=10,
    )

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def _connect_read_only() -> sqlite3.Connection:
    """Open existing alert storage without creating files or directories."""
    uri = f"{runtime_path(ALERT_DATABASE_PATH).resolve().as_uri()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")
    return connection


def initialize_alert_database() -> None:
    """Initialize alert storage and history tables."""

    with closing(get_alert_connection()) as connection:
        with connection:

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY NOT NULL,
                    rule_id TEXT NOT NULL,
                    investigation_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    source_timestamp TEXT NOT NULL,
                    name TEXT NOT NULL,
                    severity TEXT NOT NULL CHECK (
                        severity IN (
                            'low',
                            'medium',
                            'high',
                            'critical'
                        )
                    ),
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN (
                            'open',
                            'acknowledged',
                            'investigating',
                            'closed'
                        )
                    ),
                    event_count INTEGER,
                    window_seconds INTEGER,
                    updated_at TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alert_history (
                    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    action TEXT NOT NULL,
                    previous_status TEXT,
                    new_status TEXT,
                    analyst_note TEXT,
                    FOREIGN KEY (alert_id)
                        REFERENCES alerts(alert_id)
                )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_alert_status
                ON alerts(status)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_alert_severity
                ON alerts(severity)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_alert_investigation
                ON alerts(investigation_id)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_alert_timestamp
                ON alerts(timestamp)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_alert_history
                ON alert_history(alert_id)
                """
            )


def validate_alert(alert: dict[str, Any]) -> None:
    """Validate a generated alert before storing it."""
    _validate_alert_fields(alert)
    if alert["status"] != "open":
        raise ValueError("New alerts must have open status.")


def _validate_alert_fields(alert: dict[str, Any]) -> None:

    if not isinstance(alert, dict):
        raise TypeError("Alert must be a dictionary.")

    required_fields = (
        "alert_id",
        "rule_id",
        "investigation_id",
        "timestamp",
        "source_timestamp",
        "name",
        "severity",
        "category",
        "description",
        "recommended_action",
        "status",
    )

    for field in required_fields:

        value = alert.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Invalid or missing alert field: {field}"
            )

    normalize_alert_timestamp(alert["timestamp"])
    normalize_alert_timestamp(alert["source_timestamp"])

    if alert["severity"] not in ALLOWED_SEVERITIES:
        raise ValueError("Invalid alert severity.")

    if alert["status"] not in ALLOWED_ALERT_STATUSES:
        raise ValueError("Invalid alert status.")

    expected_alert_id = make_alert_id(alert["rule_id"], alert["investigation_id"])

    if alert["alert_id"] != expected_alert_id:
        raise ValueError("Invalid alert identifier.")

    for field in ("event_count", "window_seconds"):

        value = alert.get(field)

        if value is not None:
            if type(value) is not int or value < 1:
                raise ValueError(
                    f"{field} must be a positive integer."
                )


def insert_alert(alert: dict[str, Any]) -> bool:
    """Store a new alert without overwriting existing alerts."""

    validate_alert(alert)

    timestamp = get_utc_timestamp()

    with closing(get_alert_connection()) as connection:
        with connection:

            cursor = connection.execute(
                """
                INSERT INTO alerts (
                    alert_id,
                    rule_id,
                    investigation_id,
                    timestamp,
                    source_timestamp,
                    name,
                    severity,
                    category,
                    description,
                    recommended_action,
                    status,
                    event_count,
                    window_seconds,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO NOTHING
                """,
                (
                    alert["alert_id"],
                    alert["rule_id"],
                    alert["investigation_id"],
                    alert["timestamp"],
                    alert["source_timestamp"],
                    alert["name"],
                    alert["severity"],
                    alert["category"],
                    alert["description"],
                    alert["recommended_action"],
                    alert["status"],
                    alert.get("event_count"),
                    alert.get("window_seconds"),
                    timestamp,
                ),
            )

            if cursor.rowcount == 0:
                return False

            connection.execute(
                """
                INSERT INTO alert_history (
                    alert_id,
                    timestamp,
                    action,
                    previous_status,
                    new_status,
                    analyst_note
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["alert_id"],
                    timestamp,
                    "created",
                    None,
                    "open",
                    None,
                ),
            )

            return True


def get_alert_by_id(
    alert_id: str,
) -> dict[str, Any] | None:
    """Retrieve an individual security alert."""

    if not isinstance(alert_id, str) or not alert_id.strip():
        raise ValueError("Invalid alert identifier.")

    with closing(_connect_read_only()) as connection:

        row = connection.execute(
            f"""
            SELECT {ALERT_COLUMNS}
            FROM alerts
            WHERE alert_id = ?
            """,
            (alert_id,),
        ).fetchone()

        return dict(row) if row is not None else None


def get_alert_history(
    alert_id: str,
) -> list[dict[str, Any]]:
    """Retrieve chronological alert history."""

    if not isinstance(alert_id, str) or not alert_id.strip():
        raise ValueError("Invalid alert identifier.")

    with closing(_connect_read_only()) as connection:

        rows = connection.execute(
            f"""
            SELECT {HISTORY_COLUMNS}
            FROM alert_history
            WHERE alert_id = ?
            ORDER BY history_id ASC
            """,
            (alert_id,),
        ).fetchall()

        return [dict(row) for row in rows]


def _validate_pagination(limit: int, offset: int) -> None:
    if type(limit) is not int or not 1 <= limit <= MAX_ALERT_PAGE_SIZE:
        raise ValueError(f"Limit must be between 1 and {MAX_ALERT_PAGE_SIZE}.")
    if type(offset) is not int or not 0 <= offset <= 2**63 - 1:
        raise ValueError("Offset must be a non-negative SQLite integer.")


def list_alert_history(
    alert_id: str, *, limit: int = 25, offset: int = 0
) -> dict[str, Any] | None:
    """Read existence, count and history page from one SQLite snapshot."""
    if not isinstance(alert_id, str) or not alert_id.strip():
        raise ValueError("Invalid alert identifier.")
    _validate_pagination(limit, offset)

    with closing(_connect_read_only()) as connection:
        with connection:
            connection.execute("BEGIN")
            exists = connection.execute(
                "SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            if exists is None:
                return None

            total = connection.execute(
                "SELECT COUNT(*) FROM alert_history WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()[0]
            rows = connection.execute(
                f"""
                SELECT {HISTORY_COLUMNS}
                FROM alert_history
                WHERE alert_id = ?
                ORDER BY history_id ASC
                LIMIT ? OFFSET ?
                """,
                (alert_id, limit, offset),
            ).fetchall()

    return {
        "total": total,
        "count": len(rows),
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(rows) < total,
        "history": [dict(row) for row in rows],
    }


ALLOWED_STATUS_TRANSITIONS = {
    "open": {"acknowledged"},
    "acknowledged": {"investigating"},
    "investigating": {"acknowledged", "closed"},
    "closed": {"acknowledged"},
}

MAX_ANALYST_NOTE_LENGTH = 2000


def validate_analyst_note(
    note: str | None,
) -> str | None:
    """Validate and normalize an analyst note."""

    if note is None:
        return None

    if not isinstance(note, str):
        raise TypeError("Analyst note must be a string.")

    normalized = note.strip()

    if not normalized:
        return None

    if len(normalized) > MAX_ANALYST_NOTE_LENGTH:
        raise ValueError(
            f"Analyst note cannot exceed "
            f"{MAX_ANALYST_NOTE_LENGTH} characters."
        )

    # JSON escapes can contain an unpaired surrogate that SQLite cannot store.
    normalized.encode("utf-8")
    return normalized


class AlertNotFound(ValueError):
    pass


class StaleRevision(ValueError):
    pass


class InvalidTransition(ValueError):
    pass


class NoteRequired(ValueError):
    pass


@dataclass(frozen=True)
class AlertRevision:
    alert: dict[str, Any]
    sequence: int

    @property
    def token(self) -> str:
        # Include the alert identity and representation as well as the append
        # sequence. A same-clock note or return to a prior state still advances it.
        data = json.dumps([self.alert, self.sequence], sort_keys=True, allow_nan=False)
        return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _read_revision(connection: sqlite3.Connection, alert_id: str) -> AlertRevision | None:
    row = connection.execute(
        f"""
        SELECT {ALERT_COLUMNS},
               (SELECT history_id FROM alert_history
                WHERE alert_id = alerts.alert_id
                ORDER BY history_id DESC LIMIT 1) AS sequence
        FROM alerts WHERE alert_id = ?
        """,
        (alert_id,),
    ).fetchone()
    if row is None:
        return None
    alert = dict(row)
    sequence = alert.pop("sequence")
    if sequence is not None and (type(sequence) is not int or sequence <= 0):
        raise ValueError("Invalid alert revision.")
    return AlertRevision(alert, sequence or 0)


def get_alert_revision(alert_id: str) -> AlertRevision | None:
    """Read detail and its revision from the same SQLite statement."""
    with closing(_connect_read_only()) as connection:
        return _read_revision(connection, alert_id)


def _connect_existing() -> sqlite3.Connection:
    """Lifecycle changes require initialized storage, never a new database."""
    uri = f"{runtime_path(ALERT_DATABASE_PATH).resolve().as_uri()}?mode=rw"
    connection = sqlite3.connect(uri, uri=True, timeout=1)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _check_transition(previous: str | None, new: str, note: str | None) -> None:
    if previous is None or new not in ALLOWED_STATUS_TRANSITIONS.get(previous, set()):
        raise InvalidTransition("Invalid alert transition.")
    if "closed" in (previous, new) and note is None:
        raise NoteRequired("Closing or reopening requires a note.")


def _latest_entry(connection: sqlite3.Connection, state: AlertRevision) -> dict[str, Any]:
    row = connection.execute(
        f"SELECT {HISTORY_COLUMNS} FROM alert_history WHERE history_id = ? AND alert_id = ?",
        (state.sequence, state.alert["alert_id"]),
    ).fetchone()
    if (
        row is None
        or row["new_status"] != state.alert["status"]
        or row["timestamp"] != state.alert["updated_at"]
    ):
        raise ValueError("Inconsistent lifecycle history.")
    return dict(row)


def _check_current(connection: sqlite3.Connection, state: AlertRevision) -> None:
    alert = state.alert
    _validate_alert_fields(alert)
    normalize_alert_timestamp(alert["updated_at"])
    if not state.sequence:
        return  # Imported alerts can predate lifecycle history.

    entry = _latest_entry(connection, state)
    note = entry["analyst_note"]
    if note is not None and (
        validate_analyst_note(note) is None or len(note) > MAX_ANALYST_NOTE_LENGTH
    ):
        raise ValueError("Invalid stored note.")
    validate_history_action(entry["action"], entry["previous_status"], entry["new_status"], note)


def validate_history_action(
    action: str, previous: str | None, new: str, note: str | None,
) -> None:
    """Stored inconsistencies are storage failures, never client conflicts."""
    if action == "created" and previous is None and new == "open" and note is None:
        return
    if action == "note_added" and previous == new and note is not None:
        return
    if action == "status_changed":
        try:
            _check_transition(previous, new, note)
        except (InvalidTransition, NoteRequired):
            raise ValueError("Invalid historical transition.") from None
        return
    raise ValueError("Invalid alert history action.")


@contextmanager
def change_alert(
    alert_id: str, *, expected_revision: str | None, new_status: str | None,
    analyst_note: str | None,
) -> Iterator[AlertRevision]:
    """Yield the resulting state before commit so response validation can roll back."""
    if not isinstance(alert_id, str) or not alert_id.strip():
        raise ValueError("Invalid alert identifier.")
    if new_status is not None and (
        not isinstance(new_status, str) or new_status not in ALLOWED_ALERT_STATUSES
    ):
        raise ValueError("Invalid alert status.")

    with closing(_connect_existing()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        current = _read_revision(connection, alert_id)
        if current is None:
            raise AlertNotFound("Alert does not exist.")
        _check_current(connection, current)
        if expected_revision is not None and current.token != expected_revision:
            raise StaleRevision("Alert revision changed.")

        previous = current.alert["status"]
        note = validate_analyst_note(analyst_note)
        if new_status is None:
            if note is None:
                raise NoteRequired("Analyst note cannot be empty.")
            action = "note_added"
            new_status = previous
        else:
            _check_transition(previous, new_status, note)
            action = "status_changed"

        timestamp = get_utc_timestamp()
        if action == "note_added":
            updated = connection.execute(
                "UPDATE alerts SET updated_at = ? WHERE alert_id = ?",
                (timestamp, alert_id),
            )
        else:
            updated = connection.execute(
                "UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id = ?",
                (new_status, timestamp, alert_id),
            )
        if updated.rowcount != 1:
            raise ValueError("Alert update failed.")
        entry = {
            "alert_id": alert_id, "timestamp": timestamp, "action": action,
            "previous_status": previous, "new_status": new_status, "analyst_note": note,
        }
        inserted = connection.execute(
            """
            INSERT INTO alert_history
                (alert_id, timestamp, action, previous_status, new_status, analyst_note)
            VALUES
                (:alert_id, :timestamp, :action, :previous_status, :new_status, :analyst_note)
            """,
            entry,
        )
        result = _read_revision(connection, alert_id)
        # This connection belongs to one operation. Even an ignored statement
        # or an extra trigger write must not produce a successful response.
        if (
            inserted.rowcount != 1 or connection.total_changes != 2 or result is None
            or result.sequence <= current.sequence or result.sequence != inserted.lastrowid
            or result.alert != current.alert | {"status": new_status, "updated_at": timestamp}
            or _latest_entry(connection, result) != entry | {"history_id": result.sequence}
        ):
            raise ValueError("Inconsistent lifecycle update.")
        yield result


def update_alert_status(
    alert_id: str,
    new_status: str,
    analyst_note: str | None = None,
) -> None:
    """Preserve the existing unconditional Python operation."""
    if new_status is None:
        raise ValueError("Invalid alert status.")
    with change_alert(
        alert_id, expected_revision=None, new_status=new_status, analyst_note=analyst_note
    ):
        pass


def add_analyst_note(alert_id: str, analyst_note: str) -> None:
    """Attach an analyst note without changing alert status."""
    with change_alert(
        alert_id, expected_revision=None, new_status=None, analyst_note=analyst_note
    ):
        pass


ALLOWED_SORT_OPTIONS = {
    "newest": "alert_utc(timestamp) DESC, alert_id ASC",
    "oldest": "alert_utc(timestamp) ASC, alert_id ASC",
    "severity": """
        CASE severity
            WHEN 'critical' THEN 1
            WHEN 'high' THEN 2
            WHEN 'medium' THEN 3
            WHEN 'low' THEN 4
        END ASC,
        alert_utc(timestamp) DESC,
        alert_id ASC
    """,
}


def normalize_investigation_filter(value: str) -> str:
    """Allow outer padding in searches only, within the original input limit."""
    if not isinstance(value, str) or len(value) > MAX_INVESTIGATION_ID_LENGTH:
        raise ValueError("Invalid investigation identifier.")
    return validate_audit_investigation_id(value.strip())


def normalize_alert_timestamp(value: str) -> str:
    """Produce a fixed-width UTC key for exact SQL comparisons and sorting."""

    if not isinstance(value, str) or not value.strip():
        raise ValueError("Invalid timestamp.")

    try:
        timestamp = datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            raise ValueError("Timestamp must include a timezone.")

        return timestamp.astimezone(
            timezone.utc
        ).isoformat(timespec="microseconds")

    except (ValueError, OverflowError) as error:
        raise ValueError(
            "Invalid alert search timestamp."
        ) from error


def search_alerts(
    *,
    severity: str | None = None,
    status: str | None = None,
    rule_id: str | None = None,
    investigation_id: str | None = None,
    keyword: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    sort_by: str = "newest",
    limit: int = 25,
    offset: int = 0,
) -> dict[str, Any]:
    """Search stored security alerts using approved filters."""

    _validate_pagination(limit, offset)

    if (
        not isinstance(sort_by, str)
        or sort_by not in ALLOWED_SORT_OPTIONS
    ):
        raise ValueError("Invalid sorting option.")

    conditions = []
    parameters: list[Any] = []

    if severity is not None:

        if (
            not isinstance(severity, str)
            or severity not in ALLOWED_SEVERITIES
        ):
            raise ValueError("Invalid alert severity.")

        conditions.append("severity = ?")
        parameters.append(severity)

    if status is not None:

        if (
            not isinstance(status, str)
            or status not in ALLOWED_ALERT_STATUSES
        ):
            raise ValueError("Invalid alert status.")

        conditions.append("status = ?")
        parameters.append(status)

    if rule_id is not None:

        if (
            not isinstance(rule_id, str)
            or rule_id not in DETECTION_RULES
        ):
            raise ValueError("Unknown detection rule.")

        conditions.append("rule_id = ?")
        parameters.append(rule_id)

    if investigation_id is not None:
        conditions.append("investigation_id = ?")
        parameters.append(normalize_investigation_filter(investigation_id))

    if keyword is not None:

        if (
            not isinstance(keyword, str)
            or not keyword.strip()
            or len(keyword) > MAX_KEYWORD_LENGTH
        ):
            raise ValueError(
                "Keyword must contain between 1 and 200 characters."
            )

        keyword = keyword.strip()

        conditions.append(
            """
            (
                instr(lower(name), lower(?)) > 0
                OR instr(lower(description), lower(?)) > 0
                OR instr(lower(category), lower(?)) > 0
                OR instr(lower(rule_id), lower(?)) > 0
                OR instr(lower(alert_id), lower(?)) > 0
            )
            """
        )

        parameters.extend([keyword] * 5)

    if start_time is not None:
        start_time = normalize_alert_timestamp(start_time)
    if end_time is not None:
        end_time = normalize_alert_timestamp(end_time)

    if start_time is not None and end_time is not None:
        if start_time > end_time:
            raise ValueError("Start time cannot be later than end time.")
        conditions.append("alert_utc(timestamp) BETWEEN ? AND ?")
        parameters.extend((start_time, end_time))
    elif start_time is not None:
        conditions.append("alert_utc(timestamp) >= ?")
        parameters.append(start_time)
    elif end_time is not None:
        conditions.append("alert_utc(timestamp) <= ?")
        parameters.append(end_time)

    where_clause = ""

    if conditions:
        where_clause = " WHERE " + " AND ".join(conditions)

    order_clause = ALLOWED_SORT_OPTIONS[sort_by]

    with closing(_connect_read_only()) as connection:
        # Only scalar timestamps cross this boundary. SQLite counts, sorts and
        # pages the result without rounding through floating-point Julian days.
        connection.create_function(
            "alert_utc", 1, normalize_alert_timestamp, deterministic=True
        )
        with connection:

            connection.execute("BEGIN")

            total = connection.execute(
                f"""
                SELECT COUNT(*)
                FROM alerts
                {where_clause}
                """,
                parameters,
            ).fetchone()[0]

            rows = connection.execute(
                f"""
                SELECT {ALERT_COLUMNS}
                FROM alerts
                {where_clause}
                ORDER BY {order_clause}
                LIMIT ? OFFSET ?
                """,
                [*parameters, limit, offset],
            ).fetchall()

    alerts = [dict(row) for row in rows]

    return {
        "total": total,
        "count": len(alerts),
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(alerts) < total,
        "alerts": alerts,
    }


def get_alert_statistics() -> dict[str, Any]:
    """Return aggregated security dashboard statistics."""

    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    status_counts = {
        "open": 0,
        "acknowledged": 0,
        "investigating": 0,
        "closed": 0,
    }

    rule_counts = {
        rule_id: 0
        for rule_id in sorted(DETECTION_RULES)
    }

    with closing(_connect_read_only()) as connection:
        # Validate the keys used for distinct counts without returning them.
        connection.create_function(
            "checked_audit_id", 1, validate_audit_investigation_id, deterministic=True
        )
        with connection:

            connection.execute("BEGIN")

            summary = connection.execute(
                """
                SELECT
                    COUNT(*) AS total_alerts,

                    COUNT(DISTINCT checked_audit_id(investigation_id))
                        AS affected_investigations,

                    COUNT(
                        CASE
                            WHEN status != 'closed'
                            THEN 1
                        END
                    ) AS unresolved_alerts,

                    COUNT(
                        CASE
                            WHEN severity IN ('high', 'critical')
                            AND status != 'closed'
                            THEN 1
                        END
                    ) AS priority_alerts,

                    COUNT(
                        DISTINCT CASE
                            WHEN status != 'closed'
                            THEN investigation_id
                        END
                    ) AS investigations_with_unresolved_alerts

                FROM alerts
                """
            ).fetchone()

            # Only these fixed column names enter SQL. Reject unexpected groups
            # before they can become response keys, even in legacy storage.
            for column, counts in (
                ("severity", severity_counts),
                ("status", status_counts),
                ("rule_id", rule_counts),
            ):
                for key, count in connection.execute(
                    f"SELECT {column}, COUNT(*) FROM alerts GROUP BY {column}"
                ):
                    if key not in counts:
                        raise ValueError("Unsupported alert category.")
                    counts[key] = count

    total_alerts = summary["total_alerts"]
    closed_alerts = status_counts["closed"]

    closure_rate = (
        round((closed_alerts / total_alerts) * 100, 2)
        if total_alerts
        else 0.0
    )

    return {
        "total_alerts": total_alerts,
        "unresolved_alerts": summary["unresolved_alerts"],
        "priority_alerts": summary["priority_alerts"],
        "affected_investigations": (
            summary["affected_investigations"]
        ),
        "investigations_with_unresolved_alerts": (
            summary["investigations_with_unresolved_alerts"]
        ),
        "closure_rate_percent": closure_rate,
        "severity_distribution": severity_counts,
        "status_distribution": status_counts,
        "rule_frequency": rule_counts,
    }