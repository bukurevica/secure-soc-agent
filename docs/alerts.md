# Alert review, lifecycle and metrics

[AbI Secure SOC](../README.md) · [Detection rules](detections.md#rule-reference) · [Storage ownership](architecture.md#storage-ownership)

HTTP examples and data routes apply only to the [isolated synthetic demo](deployment-profiles.md#synthetic-demo). Runtime paths are relative to the configured installation root, or the checkout for standalone commands without deployment settings.

Run the [audit processor](detections.md#process-the-audit-log) to populate `data/alerts.db`. The [HTTP API](api.md#alert-list) supports search, detail, lifecycle history and [aggregate statistics](dashboard.md#alert-metrics). Add notes or change status through the [Python repository](../src/alert_repository.py) or the [opt-in lifecycle API](alert-lifecycle.md).

## Identity and persistence

`alerts.alert_id` is the rule ID joined to the investigation ID with a hyphen. The first insertion creates an `open` alert and a `created` history row in one transaction. On conflict, `insert_alert` returns `False` and leaves the row and existing history intact. Multiple matches for the same rule and investigation share one persisted alert.

The [audit identifier validator](../src/audit_logger.py) accepts 1–128 printable characters, excluding whitespace, `/`, `\`, `?` and `#`. It preserves case and punctuation without trimming or rewriting the key. UUIDs, `case-3` and `rejected-4` are valid. The [alert ID builder](../src/detection_engine.py) combines a registered rule with that key. The writer, audit loader, detectors, alert insertion and HTTP contracts share these checks. A rejected request can produce `AI-006-rejected-4` without a saved investigation.

An invalid key such as `case three` counts once as an invalid audit record and never enters a detection window. Direct insertion rejects it before writing. Creation and source timestamps must also be timezone-aware and convertible to UTC.

| Field group | Meaning |
| --- | --- |
| `alert_id`, `rule_id`, `investigation_id` | Stable identity, matched rule and triggering investigation |
| `timestamp`, `source_timestamp`, `updated_at` | Alert creation time, source audit time and most recent repository update |
| `name`, `category`, `severity`, `description`, `recommended_action` | Rule information copied when the alert is created |
| `status`, `event_count`, `window_seconds` | Current state and optional positive integer window measurements |

The repository enables foreign keys on write connections. `alert_history` references `alerts` by ID. Each history row has an increasing `history_id`, timestamp, action, previous and new status and optional analyst note. Indexes support lookups by status, severity, investigation, alert creation time and history parent ID.

### Legacy records

Existing IDs, timestamps and lifecycle rows are left intact. Replaying the audit log does not repair an incompatible stored ID. A page containing that ID returns a sanitized 503. A malformed ID supplied to a matched detail or history route returns 422. Healthy IDs remain directly readable. For local inspection, the Python `get_alert_by_id` function still accepts an exact nonblank legacy key. Review incompatible data separately before any migration. Changing a key would also affect its history and deduplication.

## Search and inspect

From PowerShell, this example prints counts and the rule and status of the first matching alert. Run the processor first. Repository reads use SQLite `mode=ro` with `PRAGMA query_only = ON`. A missing database fails the read without creating a file or directory.

```powershell
@'
from src.alert_repository import list_alert_history, get_alert_statistics, search_alerts

page = search_alerts(status="open", severity="high", sort_by="newest", limit=10)
print("Matching alerts", page["total"])
if page["alerts"]:
    alert = page["alerts"][0]
    history = list_alert_history(alert["alert_id"], limit=1)
    print(alert["rule_id"], alert["status"], history["total"])
print("Unresolved across all alerts", get_alert_statistics()["unresolved_alerts"])
'@ | .\.venv\Scripts\python.exe -
```

All `search_alerts` parameters are optional keyword arguments. Supplied filters combine with AND. The repository binds values and chooses ordering from a fixed map.

| Argument | Behavior |
| --- | --- |
| `severity`, `status`, `rule_id` | Exact matches. Severity accepts `critical`, `high`, `medium` or `low`. Use a lifecycle state below and a registered rule ID. |
| `investigation_id` | Exact match after trimming outer whitespace from the search value. The 128-character input limit applies before trimming. The remaining key must satisfy the audit identifier contract. |
| `keyword` | Nonblank, up to 200 input characters. Literal substring via SQLite `lower` and `instr` across name, description, category, rule ID or alert ID. Notes are excluded. |
| `start_time`, `end_time` | Inclusive bounds on alert creation time. Supply timezone-aware ISO timestamps. Comparisons use UTC with microsecond precision. Reversed ranges are rejected. |
| `sort_by` | `newest` by default or `oldest` by UTC instant. `severity` ranks critical, high, medium and low, then newest first. Equal instants within a rank use ascending alert ID, including across different offsets. |
| `limit`, `offset` | Defaults 25 and 0. Accept integers from 1 to 100 and 0 to 2⁶³ − 1 respectively. |

The result contains `total`, `count`, `limit`, `offset`, `has_more` and `alerts`. SQLite calculates total and page in one transaction. `get_alert_by_id` returns a row or `None`. `get_alert_history` returns rows in increasing history ID order or an empty list.

For bounded reads use `list_alert_history(alert_id, limit=25, offset=0)`. It checks the parent, counts matching rows and selects the page within one read transaction. It returns `None` for a missing alert or page metadata and a `history` list for an existing one. The API omits the internal history ID. Each page request gets its own snapshot, so updates between requests can change results.

## Timestamp comparisons

For each search connection, the repository registers `alert_utc(timestamp)` as a deterministic SQLite scalar function. It converts a single timestamp to a fixed-width UTC string with six fractional digits, using the same Python normalization as the bound parameters. SQL compares and orders these keys without floating-point date conversion. Whole seconds compare as zero microseconds. Precision beyond six fractional digits is discarded. The original strings are returned unchanged.

For example, an inclusive end time of `2026-01-01T12:00:00.000100Z` includes `2026-01-01T07:00:00.000100-05:00` and excludes `2026-01-01T12:00:00.000200Z`. A malformed stored creation timestamp encountered while evaluating a bound or ordering rows fails the query, even if pagination would have placed that row on a later page.

## Query costs

The history index supports lookups by alert ID with the integer primary key as the ordering key. Alert searches can use individual indexes, but there is no dedicated rule ID index. Literal substring matching with `instr(lower(...))` can require a scan. The raw timestamp index cannot directly provide the normalized UTC range or ordering. SQLite may scan candidates, invoke the Python function repeatedly and use a temporary sort. Selective indexed filters can reduce this work.

SQL performs filtering, counts, ordering and pagination. Only the requested rows are fetched. Exact counts and deep offsets can still visit many rows. For larger datasets, benchmark an indexed UTC key maintained at write time with a separately reviewed backfill. An expression index on a custom function would require registering that function on writing connections as well.

## Status transitions

```mermaid
stateDiagram-v2
    [*] --> open
    open --> acknowledged
    acknowledged --> investigating
    investigating --> acknowledged
    investigating --> closed: Note required
    closed --> acknowledged: Note required
```

Only the arrows shown are allowed. Repeating the current state or skipping directly from open to closed raises `ValueError`. `update_alert_status` records `status_changed`. `add_analyst_note` records `note_added` without changing state. Both update `updated_at` and write history in the same transaction using `BEGIN IMMEDIATE`.

Notes are trimmed and limited to 2,000 characters. Standalone notes, closure and reopening require nonblank text. Avoid secrets or identifying information. The repository does not authenticate an analyst or record an operator identity.

Both Python operations remain unconditional and return `None` on success. They advance the revision used by HTTP writers. Only the HTTP interface enforces the bearer gate and `If-Match`. Each operation requires existing storage and checks the current alert and latest history entry when present. The lifecycle history belongs to the alert database. [Investigation telemetry](detections.md#audit-event-contract) is a separate record of agent behavior and receives no analyst note text.

The following example **writes to a temporary database only**. It uses a synthetic failure and shows acknowledgement, investigation, closure and reopening.

```powershell
@'
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from src import alert_repository as repo
from src.detection_engine import evaluate_event

event = {
    "timestamp": "2026-01-01T12:00:00Z",
    "investigation_id": "demo-only",
    "event_type": "investigation_failed",
    "status": "failure",
    "metadata": {"error_code": "INVALID_VERDICT"},
}
with TemporaryDirectory() as tmp, patch.object(
    repo, "ALERT_DATABASE_PATH", Path(tmp) / "demo.db"
):
    repo.initialize_alert_database()
    alert = evaluate_event(event)[0]
    repo.insert_alert(alert)
    key = alert["alert_id"]
    repo.update_alert_status(key, "acknowledged")
    repo.update_alert_status(key, "investigating")
    repo.add_analyst_note(key, "Checked the synthetic report format.")
    repo.update_alert_status(key, "closed", "Finished the sample review.")
    repo.update_alert_status(key, "acknowledged", "Reopened for a second review.")
    print([row["action"] for row in repo.get_alert_history(key)])
'@ | .\.venv\Scripts\python.exe -
```

## Aggregate statistics

`get_alert_statistics()` powers `GET /api/v1/dashboard/alerts`. It summarizes all stored alerts independently of search filters. Each response reflects one read transaction. An invalid triggering investigation ID or unrecognized category fails the request.

- `total_alerts` counts rows. `unresolved_alerts` includes every status except closed. `priority_alerts` counts unresolved high and critical rows.
- `affected_investigations` counts distinct triggering investigation IDs. `investigations_with_unresolved_alerts` counts those with an unresolved alert.
- `closure_rate_percent` is closed rows divided by all rows times 100, rounded to two decimal places, or 0.0 for empty storage.
- `severity_distribution`, `status_distribution` and `rule_frequency` include zero counts for unused configured values. Frequencies count persisted alerts after deduplication.

Reopening an alert reduces the current closed count. The closure rate says nothing about analyst performance or time to resolution. Affected IDs can include attempts that produced no [saved investigation](dashboard.md#investigation-metrics).
