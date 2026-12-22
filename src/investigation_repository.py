from __future__ import annotations

import json
import sqlite3

from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any
from uuid import UUID

from src.deployment import current_storage, runtime_path
from src.audit_logger import (
    ALLOWED_TOOL_NAMES,
    ALLOWED_VERDICTS,
    get_utc_timestamp,
)

from src.correlation_policy import extract_verdict
from src.evidence_processor import validate_evidence_event


PROJECT_ROOT = Path(__file__).resolve().parent.parent

INVESTIGATION_DATABASE_PATH = (
    PROJECT_ROOT / "data" / "investigations.db"
)

MAX_INVESTIGATION_PAGE_SIZE = 100
MAX_INVESTIGATION_OFFSET = 2**63 - 1
MAX_REPORT_LENGTH = 100_000


TIMELINE_FIELDS = (
    "event_id",
    "timestamp",
    "event_type",
    "source",
    "source_event_id",
    "severity",
    "host",
    "user",
    "src_ip",
    "dest_ip",
    "process_name",
    "parent_process_name",
    "action",
    "outcome",
)


def database_path() -> Path:
    return runtime_path(INVESTIGATION_DATABASE_PATH)


def get_investigation_connection() -> sqlite3.Connection:
    """Create a connection to the investigation database."""

    path = database_path()
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    connection = sqlite3.connect(
        path,
        timeout=10,
    )

    connection.row_factory = sqlite3.Row

    return connection


def _connect_read_only() -> sqlite3.Connection:
    """Read existing history without creating a file or its parent."""

    uri = f"{database_path().resolve().as_uri()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA query_only = ON")
        connection.execute("BEGIN")
        storage = current_storage()
        if storage and storage.profile == "legacy_demo":
            from src.job_schema import check_demo_history
            check_demo_history(connection)
    except Exception:
        connection.close()
        raise
    return connection


def initialize_investigation_database() -> None:
    """Initialize persistent investigation storage."""

    with closing(get_investigation_connection()) as connection:
        with connection:

            initialize_snapshot_tables(connection)


def initialize_snapshot_tables(connection: sqlite3.Connection) -> None:
    """Use the caller's transaction when initializing the job database."""
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS investigations (
            investigation_id TEXT PRIMARY KEY NOT NULL,
            timestamp TEXT NOT NULL,

            verdict TEXT NOT NULL CHECK (
                verdict IN (
                    'ESCALATE_TO_TIER_2',
                    'CLOSE_AS_BENIGN',
                    'INSUFFICIENT_EVIDENCE'
                )
            ),

            report TEXT NOT NULL,

            duration_ms INTEGER NOT NULL
                CHECK (duration_ms >= 0),

            event_count INTEGER NOT NULL
                CHECK (event_count >= 0),

            tool_call_count INTEGER NOT NULL
                CHECK (tool_call_count >= 0),

            timeline_json TEXT NOT NULL,
            tools_json TEXT NOT NULL
        )
        """
    )

    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_investigation_timestamp
        ON investigations(timestamp)
        """
    )

    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_investigation_verdict
        ON investigations(verdict)
        """
    )


def validate_investigation_id(
    investigation_id: str,
) -> None:
    """Require a canonical UUID version 4 identifier."""

    if not isinstance(investigation_id, str):
        raise ValueError("Invalid investigation identifier.")

    try:
        parsed = UUID(investigation_id)

    except ValueError as error:
        raise ValueError(
            "Invalid investigation identifier."
        ) from error

    if parsed.version != 4 or str(parsed) != investigation_id:
        raise ValueError(
            "Investigation identifier must be a canonical UUID4."
        )


def prepare_timeline(
    timeline: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Validate and retain only approved evidence fields."""

    if not isinstance(timeline, list):
        raise TypeError("Timeline must be a list.")

    prepared = []
    seen_ids = set()

    for event in timeline:

        validate_evidence_event(event)

        event_id = event["event_id"]

        if event_id in seen_ids:
            raise ValueError(
                "Duplicate evidence identifier in timeline."
            )

        seen_ids.add(event_id)

        record = {
            field: event.get(field)
            for field in TIMELINE_FIELDS
        }

        for value in record.values():

            if value is not None and not isinstance(value, str):
                raise ValueError(
                    "Invalid timeline field value."
                )

        prepared.append(record)

    return prepared


def prepare_tool_history(
    audit_entries: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Retain approved tool names without raw arguments."""

    if not isinstance(audit_entries, list):
        raise TypeError("Tool audit must be a list.")

    tools = []

    for entry in audit_entries:

        if not isinstance(entry, dict):
            raise ValueError("Invalid tool audit entry.")

        tool_name = entry.get("tool")

        if (
            not isinstance(tool_name, str)
            or tool_name not in ALLOWED_TOOL_NAMES
        ):
            raise ValueError("Unknown investigation tool.")

        tools.append({
            "tool_name": tool_name,
        })

    return tools


def save_investigation(
    investigation: dict[str, Any], *, control=None,
) -> bool:
    """Persist a completed investigation without overwriting it."""

    values = prepare_snapshot(investigation)
    with closing(get_investigation_connection()) as connection:
        with connection:
            if control:
                connection.execute("BEGIN IMMEDIATE")
                control.check()
            saved = insert_snapshot(connection, values)
            if control:
                control.check()
            return saved


def prepare_snapshot(investigation: dict[str, Any]) -> tuple:
    """Validate and serialize before taking the write lock."""
    if not isinstance(investigation, dict):
        raise TypeError("Investigation must be a dictionary.")

    investigation_id = investigation.get("investigation_id")

    validate_investigation_id(investigation_id)

    verdict = investigation.get("verdict")
    report = investigation.get("report")
    duration_ms = investigation.get("duration_ms")

    if (
        not isinstance(verdict, str)
        or verdict not in ALLOWED_VERDICTS
    ):
        raise ValueError("Invalid investigation verdict.")

    if (
        not isinstance(report, str)
        or not report.strip()
        or len(report) > MAX_REPORT_LENGTH
    ):
        raise ValueError("Invalid investigation report.")

    if extract_verdict(report) != verdict:
        raise ValueError(
            "Report verdict does not match investigation verdict."
        )

    if (
        type(duration_ms) is not int
        or not 0 <= duration_ms <= 2**63 - 1
    ):
        raise ValueError("Invalid investigation duration.")

    timeline = prepare_timeline(
        investigation.get("timeline")
    )

    tools = prepare_tool_history(
        investigation.get("audit_entries")
    )

    timestamp = get_utc_timestamp()

    timeline_json = json.dumps(
        timeline,
        allow_nan=False,
        ensure_ascii=False,
    )

    tools_json = json.dumps(
        tools,
        allow_nan=False,
        ensure_ascii=False,
    )

    return (
        investigation_id, timestamp, verdict, report, duration_ms,
        len(timeline), len(tools), timeline_json, tools_json,
    )


def insert_snapshot(connection: sqlite3.Connection, values: tuple) -> bool:
    """Insert in the caller's transaction without committing it."""
    cursor = connection.execute(
        """
        INSERT INTO investigations (
            investigation_id,
            timestamp,
            verdict,
            report,
            duration_ms,
            event_count,
            tool_call_count,
            timeline_json,
            tools_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(investigation_id) DO NOTHING
        """,
        values,
    )
    return cursor.rowcount == 1


def get_investigation_by_id(
    investigation_id: str,
) -> dict[str, Any] | None:
    """Retrieve a complete investigation snapshot."""

    validate_investigation_id(investigation_id)

    with closing(_connect_read_only()) as connection:

        return read_snapshot(connection, investigation_id)


def read_snapshot(connection: sqlite3.Connection, investigation_id: str) -> dict | None:
    """Read within an existing transaction, including during job recovery."""
    row = connection.execute(
        """
        SELECT
            investigation_id,
            timestamp,
            verdict,
            report,
            duration_ms,
            event_count,
            tool_call_count,
            timeline_json,
            tools_json
        FROM investigations
        WHERE investigation_id = ?
        """,
        (investigation_id,),
    ).fetchone()

    if row is None:
        return None

    return _decode_snapshot(dict(row))


def _decode_snapshot(values, **options):
    values["timeline"] = json.loads(values.pop("timeline_json"), **options)
    values["tools"] = json.loads(values.pop("tools_json"), **options)
    return values


def get_investigation_statistics() -> dict[str, Any]:
    """Summarize final saved verdicts and counters in one read snapshot."""
    with closing(_connect_read_only()) as connection:
        return _statistics(connection, "investigations AS i", (), "1")


def _statistics(connection, source, parameters, valid):
    """Only fixed SQL fragments from this module. Both profiles share the arithmetic."""
    row = connection.execute(
        f"""
        SELECT COUNT(*) AS total,
               COUNT(CASE WHEN verdict = 'ESCALATE_TO_TIER_2' THEN 1 END) AS escalated,
               COUNT(CASE WHEN verdict = 'CLOSE_AS_BENIGN' THEN 1 END) AS benign,
               COUNT(CASE WHEN verdict = 'INSUFFICIENT_EVIDENCE' THEN 1 END) AS insufficient,
               COUNT(CASE WHEN typeof(i.duration_ms) = 'integer' AND i.duration_ms >= 0
                           AND typeof(event_count) = 'integer' AND event_count >= 0
                           AND typeof(tool_call_count) = 'integer' AND tool_call_count >= 0
                          AND ({valid}) THEN 1 END) AS valid_counters,
               AVG(i.duration_ms) AS mean_duration,
               MIN(i.duration_ms) AS shortest,
               MAX(i.duration_ms) AS longest,
               COALESCE(SUM(event_count), 0) AS events,
               COALESCE(SUM(tool_call_count), 0) AS calls
        FROM {source}
        """, parameters
    ).fetchone()

    total = row["total"]
    distribution = {
        "ESCALATE_TO_TIER_2": row["escalated"],
        "CLOSE_AS_BENIGN": row["benign"],
        "INSUFFICIENT_EVIDENCE": row["insufficient"],
    }
    # SQLite aggregates can coerce malformed inputs or ignore NULLs.
    if row["valid_counters"] != total or sum(distribution.values()) != total:
        raise ValueError("Invalid saved investigation metrics.")

    def rate(count: int) -> float:
        return round(count / total * 100, 2) if total else 0.0

    return {
        "total_investigations": total,
        "escalated_investigations": row["escalated"],
        "benign_investigations": row["benign"],
        "insufficient_evidence_investigations": row["insufficient"],
        "escalation_rate_percent": rate(row["escalated"]),
        "benign_rate_percent": rate(row["benign"]),
        "insufficient_evidence_rate_percent": rate(row["insufficient"]),
        "verdict_distribution": distribution,
        "average_duration_ms": round(row["mean_duration"], 2) if total else None,
        "minimum_duration_ms": row["shortest"],
        "maximum_duration_ms": row["longest"],
        "total_evidence_events": row["events"],
        "average_evidence_events": round(row["events"] / total, 2) if total else None,
        "total_tool_calls": row["calls"],
        "average_tool_calls": round(row["calls"] / total, 2) if total else None,
    }


# LEFT JOIN preserves broken links for explicit rejection. Scoping is in SQL
# before every aggregate, before sorting and before reading any snapshot.
_OWNED = """investigation_jobs AS j LEFT JOIN investigations AS i
            ON i.investigation_id = j.investigation_id
            WHERE j.submitted_by=? AND j.status='completed'"""
_JOB_FIELDS = ("job_id", "investigation_id", "status", "created_at", "updated_at", "started_at",
               "completed_at", "attempt_count", "error_code", "duration_ms", "cancel_requested_at")
_SNAPSHOT_FIELDS = ("investigation_id", "timestamp", "verdict", "duration_ms", "event_count",
                    "tool_call_count", "report", "timeline_json", "tools_json")
_JOINED = ", ".join([f"j.{name}" for name in _JOB_FIELDS] + [f"i.{name}" for name in _SNAPSHOT_FIELDS])
_VALID = f"valid_snapshot({_JOINED})"


def _unique_fields(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("Duplicate snapshot field.")
    return value


def _project_owned(values, project):
    job = dict(zip(_JOB_FIELDS, values))
    snapshot = dict(zip(_SNAPSHOT_FIELDS, values[len(_JOB_FIELDS):], strict=True))
    if snapshot["investigation_id"] is None:
        raise ValueError("Missing snapshot.")
    return project(job, _decode_snapshot(snapshot, object_pairs_hook=_unique_fields))


@contextmanager
def _owned_reader(principal_id, project):
    validate_investigation_id(principal_id)
    storage = current_storage()
    if not storage or storage.profile != "analyst":
        raise ValueError("Analyst storage required.")
    with closing(_connect_read_only()) as db:
        from src.job_schema import check_queue
        check_queue(db, analyst=True)

        # Validate one joined row at a time, never build a collection of reports
        # or issue additional queries per job. SQLite aborts on a validation error.
        def validate(*values):
            _project_owned(values, project)
            return 1

        db.create_function("valid_snapshot", len(_JOB_FIELDS)+len(_SNAPSHOT_FIELDS), validate)
        yield db


def get_owned_snapshot(principal_id, investigation_id, *, project):
    validate_investigation_id(investigation_id)
    with _owned_reader(principal_id, project) as db:
        return read_owned_snapshot(db, principal_id, investigation_id, project=project)


def read_owned_snapshot(db, principal_id, investigation_id, *, project, job_id=None):
    """Read an owned completed snapshot inside the caller's validated analyst transaction."""
    query = f"SELECT {_JOINED} FROM {_OWNED} AND j.investigation_id=?"
    args = (principal_id, investigation_id)
    if job_id is not None:
        query += " AND j.job_id=?"
        args += (job_id,)
    row = db.execute(query, args).fetchone()
    if row is None:
        return None
    try:
        return _project_owned(tuple(row), project)
    except RecursionError:
        raise ValueError("Invalid snapshot nesting.") from None


def list_owned_investigations(principal_id, *, limit, offset, project):
    if (type(limit) is not int or not 1 <= limit <= MAX_INVESTIGATION_PAGE_SIZE
            or type(offset) is not int or not 0 <= offset <= 10_000):
        raise ValueError
    with _owned_reader(principal_id, project) as db:
        total, valid = db.execute(f"SELECT COUNT(*), COUNT({_VALID}) FROM {_OWNED}",
                                  (principal_id,)).fetchone()
        if total != valid:
            raise ValueError("Invalid history.")
        rows = db.execute(f"""SELECT i.investigation_id, i.timestamp, i.verdict, i.duration_ms,
                                     i.event_count, i.tool_call_count
                              FROM {_OWNED}
                              ORDER BY i.timestamp DESC, i.investigation_id ASC
                              LIMIT ? OFFSET ?""", (principal_id, limit, offset))
        page = [dict(row) for row in rows]
        if len(page) != min(limit, max(0, total - offset)):
            raise ValueError("Incomplete history.")
    return dict(investigations=page, count=len(page), total=total, limit=limit, offset=offset,
                has_more=offset + len(page) < total)


def owned_investigation_statistics(principal_id, *, project):
    with _owned_reader(principal_id, project) as db:
        return _statistics(db, _OWNED, (principal_id,), _VALID)


def list_investigations(
    *,
    verdict: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> dict[str, Any]:
    """Retrieve paginated investigation summaries."""

    if (
        type(limit) is not int
        or not 1 <= limit <= MAX_INVESTIGATION_PAGE_SIZE
    ):
        raise ValueError(
            f"Limit must be between 1 and "
            f"{MAX_INVESTIGATION_PAGE_SIZE}."
        )

    if (
        type(offset) is not int
        or not 0 <= offset <= MAX_INVESTIGATION_OFFSET
    ):
        raise ValueError("Invalid investigation offset.")

    conditions = []
    parameters: list[Any] = []

    if verdict is not None:

        if (
            not isinstance(verdict, str)
            or verdict not in ALLOWED_VERDICTS
        ):
            raise ValueError("Invalid investigation verdict.")

        conditions.append("verdict = ?")
        parameters.append(verdict)

    where_clause = ""

    if conditions:
        where_clause = " WHERE " + " AND ".join(conditions)

    with closing(_connect_read_only()) as connection:
        with connection:
            total = connection.execute(
                f"""
                SELECT COUNT(*)
                FROM investigations
                {where_clause}
                """,
                parameters,
            ).fetchone()[0]

            rows = connection.execute(
                f"""
                SELECT
                    investigation_id,
                    timestamp,
                    verdict,
                    duration_ms,
                    event_count,
                    tool_call_count
                FROM investigations
                {where_clause}
                ORDER BY timestamp DESC, investigation_id ASC
                LIMIT ? OFFSET ?
                """,
                [*parameters, limit, offset],
            ).fetchall()

    investigations = [dict(row) for row in rows]

    return {
        "total": total,
        "count": len(investigations),
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(investigations) < total,
        "investigations": investigations,
    }