# Alert review, lifecycle and metrics

[AbI Secure SOC](../README.md) · [Detection rules](detections.md#rule-reference) · [Storage ownership](implementation.md#storage-ownership)

Run the [audit processor](detections.md#process-the-audit-log) to populate `data/alerts.db`. Use the [Python repository](../src/alert_repository.py) for search, notes, transitions and statistics. The current HTTP API covers investigation history only.

## Identity and persistence

`alerts.alert_id` is the rule ID joined to the investigation ID with a hyphen. The first insertion creates an `open` alert and a `created` history row in one transaction. On conflict, `insert_alert` returns `False` and leaves the row and existing history intact. Multiple matches for the same rule and investigation share one persisted alert.

| Field group | Meaning |
| --- | --- |
| `alert_id`, `rule_id`, `investigation_id` | Stable identity, matched rule and triggering investigation |
| `timestamp`, `source_timestamp`, `updated_at` | Alert creation time, source audit time and most recent repository update |
| `name`, `category`, `severity`, `description`, `recommended_action` | Rule information copied when the alert is created |
| `status`, `event_count`, `window_seconds` | Current state and optional positive integer window measurements |

The repository enables foreign keys on its connections. `alert_history` references `alerts` by ID. Each history row has an increasing `history_id`, timestamp, action, previous and new status and optional analyst note. Indexes support lookups by status, severity, investigation, alert creation time and history parent ID.

## Search and inspect

From PowerShell, this example prints counts and the rule and status of the first matching alert. Run the processor first. The repository opens a write-capable connection, so querying a missing database can create an empty file without creating its tables.

```powershell
@'
from src.alert_repository import get_alert_history, get_alert_statistics, search_alerts

page = search_alerts(status="open", severity="high", sort_by="newest", limit=10)
print("Matching alerts", page["total"])
if page["alerts"]:
    alert = page["alerts"][0]
    history = get_alert_history(alert["alert_id"])
    print(alert["rule_id"], alert["status"], len(history))
print("Unresolved across all alerts", get_alert_statistics()["unresolved_alerts"])
'@ | .\.venv\Scripts\python.exe -
```

All `search_alerts` parameters are optional keyword arguments. Supplied filters combine with AND. The repository binds values and chooses ordering from a fixed map.

| Argument | Behavior |
| --- | --- |
| `severity`, `status`, `rule_id` | Exact matches. Severity accepts `critical`, `high`, `medium` or `low`. Use a lifecycle state below and a registered rule ID. |
| `investigation_id` | Exact match after trimming. Nonblank string, up to 128 input characters. No UUID4 requirement for this filter. |
| `keyword` | Nonblank, up to 200 input characters. Literal substring via SQLite `lower` and `instr` across name, description, category, rule ID or alert ID. Notes are excluded. |
| `start_time`, `end_time` | Inclusive bounds on alert creation time. Supply timezone-aware ISO timestamps. Bounds normalize to UTC. Reversed ranges are rejected. |
| `sort_by` | `newest` by default or `oldest`. `severity` ranks critical, high, medium and low, then newest first. All options break ties by alert ID ascending. |
| `limit`, `offset` | Defaults 25 and 0. Accept integers from 1 to 100 and 0 to 2⁶³ − 1 respectively. |

The result contains `total`, `count`, `limit`, `offset`, `has_more` and `alerts`. SQLite calculates total and page in one transaction. `get_alert_by_id` returns a row or `None`. `get_alert_history` returns rows in increasing history ID order or an empty list.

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

`get_alert_statistics()` summarizes all stored alerts, independently of search filters.

- `total_alerts` counts rows. `unresolved_alerts` includes every status except closed. `priority_alerts` counts unresolved high and critical rows.
- `affected_investigations` counts distinct triggering investigation IDs. `investigations_with_unresolved_alerts` counts those with an unresolved alert.
- `closure_rate_percent` is closed rows divided by all rows times 100, rounded to two decimal places, or 0.0 for empty storage.
- `severity_distribution`, `status_distribution` and `rule_frequency` include zero counts for unused configured values. Frequencies count persisted alerts after deduplication.
