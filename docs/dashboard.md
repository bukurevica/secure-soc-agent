# AbI Secure SOC dashboard metrics

[API guide](api.md) · [Storage ownership](architecture.md#storage-ownership) · [Tests](testing.md)

HTTP examples and data routes apply only to the [isolated synthetic demo](deployment-profiles.md#synthetic-demo). Runtime paths are relative to the configured installation root, or the checkout for standalone commands without deployment settings.

These endpoints return current aggregates across all persisted rows. Each reads a separate SQLite database. Neither accepts filters, pagination or any other query parameters. They do not run investigations, process audit logs or calculate trends.

Start the [loopback server](api.md#start-on-loopback). Run either PowerShell request independently.

```powershell
$api = "http://127.0.0.1:8000/api/v1"
$alerts = Invoke-RestMethod "$api/dashboard/alerts"
$alerts | Select-Object total_alerts, unresolved_alerts, priority_alerts, closure_rate_percent
$alerts.rule_frequency
```

```powershell
$api = "http://127.0.0.1:8000/api/v1"
$cases = Invoke-RestMethod "$api/dashboard/investigations"
$cases | Select-Object total_investigations, average_duration_ms, total_evidence_events
$cases.verdict_distribution
```

## Alert metrics

`GET /api/v1/dashboard/alerts` uses [persisted agent alerts](alerts.md#aggregate-statistics). The following synthetic example has three alerts across two investigation IDs.

```json
{
  "total_alerts": 3,
  "unresolved_alerts": 2,
  "priority_alerts": 1,
  "affected_investigations": 2,
  "investigations_with_unresolved_alerts": 2,
  "closure_rate_percent": 33.33,
  "severity_distribution": {"critical": 0, "high": 2, "medium": 1, "low": 0},
  "status_distribution": {"open": 1, "acknowledged": 1, "investigating": 0, "closed": 1},
  "rule_frequency": {
    "AI-001": 2, "AI-002": 1, "AI-003": 0, "AI-004": 0,
    "AI-005": 0, "AI-006": 0, "AI-007": 0, "AI-008": 0
  }
}
```

| Field | Definition |
| --- | --- |
| `total_alerts` | Persisted alerts after deduplication |
| `unresolved_alerts` | Alerts currently open, acknowledged or investigating |
| `priority_alerts` | Unresolved alerts with high or critical severity |
| `affected_investigations` | Distinct triggering investigation IDs with at least one alert |
| `investigations_with_unresolved_alerts` | Distinct triggering IDs with at least one unresolved alert |
| `closure_rate_percent` | Currently closed alerts divided by all alerts, multiplied by 100 |
| `severity_distribution`, `status_distribution` | Counts by severity and current lifecycle state across all alerts |
| `rule_frequency` | Count for each [registered detection rule](detections.md#rule-reference), including zero matches |

A rejected or failed attempt can have a valid non-UUID identifier and trigger an alert without a saved case. Affected IDs therefore cannot be used as the count of completed investigations. Reopening changes the current closure rate. This percentage measures neither analyst performance nor average resolution time.

## Investigation metrics

`GET /api/v1/dashboard/investigations` uses [saved investigations](architecture.md#investigation-snapshots) only. A failed attempt without a saved snapshot contributes nothing. These synthetic cases include one of each final verdict.

```json
{
  "total_investigations": 3,
  "escalated_investigations": 1,
  "benign_investigations": 1,
  "insufficient_evidence_investigations": 1,
  "escalation_rate_percent": 33.33,
  "benign_rate_percent": 33.33,
  "insufficient_evidence_rate_percent": 33.33,
  "verdict_distribution": {
    "ESCALATE_TO_TIER_2": 1,
    "CLOSE_AS_BENIGN": 1,
    "INSUFFICIENT_EVIDENCE": 1
  },
  "average_duration_ms": 10.33,
  "minimum_duration_ms": 0,
  "maximum_duration_ms": 21,
  "total_evidence_events": 2,
  "average_evidence_events": 0.67,
  "total_tool_calls": 4,
  "average_tool_calls": 1.33
}
```

| Field | Definition |
| --- | --- |
| `total_investigations` | Number of saved rows and denominator for all investigation rates and means |
| `escalated_investigations`, `escalation_rate_percent` | Count and percentage with `ESCALATE_TO_TIER_2` |
| `benign_investigations`, `benign_rate_percent` | Count and percentage with `CLOSE_AS_BENIGN` |
| `insufficient_evidence_investigations`, `insufficient_evidence_rate_percent` | Count and percentage with `INSUFFICIENT_EVIDENCE` |
| `verdict_distribution` | The same counts keyed by final stored verdict, including zeros |
| `average_duration_ms`, `minimum_duration_ms`, `maximum_duration_ms` | Mean, shortest and longest saved `duration_ms` in milliseconds, including zero |
| `total_evidence_events`, `average_evidence_events` | Sum and per-case mean of `event_count`. One event in two cases contributes twice. |
| `total_tool_calls`, `average_tool_calls` | Sum and per-case mean of `tool_call_count`, including cases with no calls |

The verdicts reflect the final decision after correlation policy enforcement. Their distribution does not measure model accuracy. See [evaluation methodology](testing.md#live-evaluation) for comparisons with expected outcomes.

## Empty results and rounding

An initialized empty table returns HTTP 200. All counts, distribution entries and rates are zero. The three averages and both duration extrema are `null` for empty investigation storage. A saved zero-duration case gives numeric zero for all three duration fields when it is the only case.

Counts and extrema are nonnegative integers. Percentages are numbers from 0 to 100. Python `round(value, 2)` rounds each percentage and average independently. Trailing zeros are optional in JSON. A split into thirds gives three values of 33.33, so the displayed rates can sum to 99.99. The [response schemas](../src/dashboard_api_schemas.py) check the individual rates against the counts.

## Storage and limits

- Each request opens one `mode=ro` connection with `query_only` enabled. The two requests can observe different moments. No cross-database transaction ties them together.
- The alert summary validates triggering IDs and computes distinct counts. Three grouped queries count severities, statuses and rules in the same transaction. The status and severity indexes can cover their groups. Distinct counts and rule grouping may use temporary B-trees.
- A single SQL statement reads the saved verdict and three counters. It checks SQLite storage types and nonnegative values before accepting the result. It never retrieves reports, timeline JSON or tool JSON. Both endpoints return aggregates only. No IDs, notes or raw events are included.
- Validation covers metric inputs and consistency of the resulting counts, categories and rates. It cannot confirm that otherwise valid counters match the underlying JSON, reconstruct lifecycle history or detect every form of tampering.
- Result sizes and statement counts are bounded independently of row count for the current registry. Full scans, distinct counts and identifier validation still cost more as the stores grow. There is no cache.
- Keep the service on loopback. Dashboard reads remain unauthenticated, including when [lifecycle writes](alert-lifecycle.md) are enabled. Each fresh alert query reflects changes committed before its snapshot. HTTP responses use `Cache-Control: no-store`. Unsupported methods return 405 and any query parameter returns 422, including duplicates. Missing or unreadable storage, unsupported categories, invalid metric inputs, integer sum overflow and inconsistent aggregates return a [sanitized 503](api.md#errors-and-data-handling) for that endpoint. A failed request never substitutes zero values or a partial result.
