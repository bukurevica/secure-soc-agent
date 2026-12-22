# Investigation, alert and dashboard API

[AbI Secure SOC](../README.md) · [Local setup](setup.md) · [Snapshot storage](architecture.md#investigation-snapshots)

By default only `GET /api/v1/health` is registered. The [analyst deployment](deployment-profiles.md#analyst-setup) also exposes only health and requires direct loopback HTTPS. No protected job or result routes are available. The [protected contracts and limits](protected-api.md) describe eight operations exercised only through an isolated test router.

The rest of this guide describes the **isolated synthetic demo**. With `ABI_API_PROFILE=legacy_demo` the [FastAPI application](../src/api.py) serves health, saved investigations, [agent alerts](#alert-list) and [dashboard metrics](#dashboard-metrics) under `/api/v1`. Eight GET routes and two [opt-in alert writes](#alert-lifecycle-writes) run independently of Ollama and the batch alert processor. The [Python job queue](investigation-jobs.md) runs separately. There are no investigation submission, alert deletion, bulk update or raw audit-log routes.

## Start on loopback

After [provisioning the demo](deployment-profiles.md#synthetic-demo), launch from the repository root with its profile and root set. Running this command without deployment settings gives only health.

```powershell
.\.venv\Scripts\python.exe -m src.api_server
```

Keep the service on `127.0.0.1`. The launch command selects the bind address and disables Uvicorn access logging. Use only this launcher. Demo GET requests require no credentials. Leave the [write configuration](alert-lifecycle.md#local-authorization) unset for read-only use. No CORS middleware is configured. The OpenAPI URL and default interactive documentation routes are disabled.

With demo history initialized, use another PowerShell window to verify health, list summaries and inspect selected fields without printing a report.

```powershell
$api = "http://127.0.0.1:8000/api/v1"
Invoke-RestMethod "$api/health"
$page = Invoke-RestMethod "$api/investigations?limit=25&offset=0"
$page | Select-Object total, count, limit, offset, has_more
if ($page.count -gt 0) {
    $id = $page.investigations[0].investigation_id
    $case = Invoke-RestMethod "$api/investigations/$id"
    $case | Select-Object timestamp, verdict, duration_ms, event_count, tool_call_count
}
```

Stop Uvicorn with Ctrl+C. The detail request transfers the full snapshot to the client even when PowerShell displays only selected fields.

## Process health

`GET /api/v1/health` returns HTTP 200 with `{"status":"ok"}`. This verifies process liveness only. It opens no database and checks no model, log file or downstream service.

## Dashboard metrics

| Route | Response |
| --- | --- |
| `GET /api/v1/dashboard/alerts` | [Current alert counts and distributions](dashboard.md#alert-metrics) from alert storage only |
| `GET /api/v1/dashboard/investigations` | [Verdicts, durations, evidence and tool use](dashboard.md#investigation-metrics) from saved investigations only |

Both return a single object over all persisted rows. They accept no query parameters. An initialized empty table returns 200 with zero counts and rates, and null averages and extrema. A failure in one store leaves the other route available. See [examples and validation limits](dashboard.md).

## Investigation list

`GET /api/v1/investigations?limit=25&offset=0` returns HTTP 200 for a valid page, including an empty page. Each optional parameter may appear once. Values must use ASCII decimal digits. Unknown parameters, signs, decimal points and duplicates are rejected.

| Parameter | Default | Range |
| --- | --- | --- |
| `limit` | 25 | 1 through 100 |
| `offset` | 0 | 0 through 9,223,372,036,854,775,807 |

The repository applies `LIMIT` and `OFFSET` before loading rows. Results use descending save timestamp and ascending investigation ID for ties. The repository's optional verdict filter is available only to Python callers.

An initialized empty database produces this page.

```json
{
  "total": 0,
  "count": 0,
  "limit": 25,
  "offset": 0,
  "has_more": false,
  "investigations": []
}
```

`total` counts all matching rows. `count` is the number on this page. `has_more` is true when `offset + count < total`. The list includes only summary objects.

| Summary field | JSON contract |
| --- | --- |
| `investigation_id` | Canonical lowercase, hyphenated UUID version 4 string |
| `timestamp` | Stored timezone-aware ISO timestamp string |
| `verdict` | `ESCALATE_TO_TIER_2`, `CLOSE_AS_BENIGN` or `INSUFFICIENT_EVIDENCE` |
| `duration_ms`, `event_count`, `tool_call_count` | Nonnegative integers giving saved duration, distinct evidence count and number of recorded tool requests |

## Investigation detail

`GET /api/v1/investigations/{investigation_id}` accepts a canonical UUID4 from the list. HTTP 200 returns the six summary fields plus these three fields.

| Additional field | JSON contract |
| --- | --- |
| `report` | Final report string, at most 100,000 characters. Its parsed verdict must match the stored verdict. |
| `timeline` | Array of [14-field evidence objects](event-schema.md#field-reference). Each ID is unique and the length must equal `event_count`. |
| `tools` | Array of objects with only `tool_name`, one of the [three approved names](investigation.md#approved-tools). Length must equal `tool_call_count`. |

This synthetic example shows one attempted lookup with no retrieved records. Use an ID from your own list when calling the endpoint.

```json
{
  "investigation_id": "00000000-0000-4000-8000-000000000001",
  "timestamp": "2026-01-01T12:00:00+00:00",
  "verdict": "INSUFFICIENT_EVIDENCE",
  "duration_ms": 1200,
  "event_count": 0,
  "tool_call_count": 1,
  "report": "VERDICT: INSUFFICIENT_EVIDENCE\n\nSUMMARY:\nThe lookup returned no matching event.",
  "timeline": [],
  "tools": [{"tool_name": "get_security_event"}]
}
```

[Response schemas](../src/api_schemas.py) project approved fields. Tool arguments, internal JSON columns and raw event messages are excluded from the structured evidence. Treat report text and all evidence strings as untrusted. Render them as text. Reading a snapshot does not rerun inference or the original correlation workflow.

## Alert list

`GET /api/v1/alerts` returns stored agent detections. Supply any combination of these optional parameters once each. Filters combine with AND. Unknown keys and repeated keys fail validation before database access.

| Parameter | Contract |
| --- | --- |
| `severity` | Exact `critical`, `high`, `medium` or `low` |
| `status` | Exact `open`, `acknowledged`, `investigating` or `closed` |
| `rule_id` | One registered [detection rule](detections.md#rule-reference), `AI-001` through `AI-008` |
| `investigation_id` | At most 128 input characters. Outer whitespace is trimmed for search only. The remaining key must meet the [audit identifier contract](alerts.md#identity-and-persistence). Internal spaces are invalid. |
| `keyword` | Nonblank string up to 200 characters, trimmed. SQLite `lower` and `instr` match a literal substring of the name, description, category, rule ID or alert ID. Percent and underscore are literal. Notes are excluded. |
| `start_time`, `end_time` | Inclusive alert creation bounds at [microsecond precision](alerts.md#timestamp-comparisons). Use timezone-aware ISO timestamps such as `2026-01-01T12:00:00.000100Z`. Bounds normalize to UTC and start must not exceed end. Encode a positive offset's `+` as `%2B` in a URL. |
| `sort_by` | `newest` (default) or `oldest` by UTC creation instant. `severity` orders critical through low, then newest first. Equal instants with different offsets still tie. The final key is ascending alert ID. |
| `limit`, `offset` | ASCII decimal digits. Defaults 25 and 0. Ranges 1–100 and 0–9,223,372,036,854,775,807 respectively. |

The response contains `total` matches, `count` returned, `limit`, `offset`, `has_more` and an `alerts` array. Empty results and offsets beyond the last match return HTTP 200 with an empty array. SQLite counts and pages within one transaction. See [query costs and ordering limits](alerts.md#query-costs).

Each [alert summary](../src/alert_api_schemas.py) has these string fields.

| Fields | Meaning |
| --- | --- |
| `alert_id`, `rule_id`, `investigation_id` | Composite identifier, registered rule and triggering investigation identifier |
| `timestamp`, `source_timestamp`, `updated_at` | Creation, source audit event and last update. Stored timezone-aware strings are preserved. |
| `name`, `severity`, `category`, `status` | Rule name, priority, classification and current lifecycle state |

## Alert detail

`GET /api/v1/alerts/{alert_id}` takes no query parameters. Use the exact ID returned by search. The path segment combines a registered rule ID, a hyphen and a 1–128 character printable suffix without whitespace, slash, backslash, `?` or `#`. For example, `AI-006-rejected-4` can identify a stateful detection without a saved investigation. The stored ID must match its rule and investigation fields.

Encode the ID once as a URL path segment, including any literal percent signs. See [legacy behavior](alerts.md#legacy-records) for previously stored keys outside the contract.

The result includes all summary fields plus `description` and `recommended_action` (nonblank strings), `event_count` and `window_seconds` (positive integers or null). The latter two capture window measurements for stateful detections. Neither list nor detail includes notes or raw audit payloads.

Alert detail also returns an opaque quoted `ETag`. Preserve the quotes and send the entire value as `If-Match` when modifying that same alert. Listing and history responses do not supply the write precondition.

## Alert lifecycle writes

| Route | Strict JSON input | Success |
| --- | --- | --- |
| `PATCH /api/v1/alerts/{alert_id}/status` | Required `status` and optional `analyst_note`. Closure and reopening require a nonblank note. | 200 with updated alert detail and new `ETag` |
| `POST /api/v1/alerts/{alert_id}/notes` | Required nonblank `analyst_note` | 201 with updated alert detail and new `ETag` |

Both require local write enablement, bearer authorization, one strong `If-Match` and UTF-8 JSON. They accept no query parameters. See the [lifecycle guide](alert-lifecycle.md) for the body limit, allowed transitions, examples, rollback behavior and write-specific error table.

## Alert history

`GET /api/v1/alerts/{alert_id}/history` accepts only `limit` and `offset` with the alert list defaults and bounds. It returns the same page metadata with a `history` array. The parent lookup, count and page share a SQLite snapshot. A missing alert returns 404. An existing alert with no history returns 200 with an empty array.

Rows follow recording order by increasing internal history ID, including when timestamps tie. Each row exposes `alert_id`, `timestamp`, `action` (`created`, `status_changed` or `note_added`), `previous_status` (null at creation), `new_status` and `analyst_note` (text or null). The internal ID is omitted. [Lifecycle rules](alerts.md#status-transitions) require notes for closure, reopening and standalone notes. Render all strings as untrusted text. Never execute or render notes as HTML.

With [alert storage initialized](setup.md), start the loopback server as above. This PowerShell example selects a matching alert and displays its history without printing note contents. The history response still transfers notes.

```powershell
$api = "http://127.0.0.1:8000/api/v1"
$matchesPage = Invoke-RestMethod "$api/alerts?severity=high&sort_by=newest&limit=25&offset=0"
$matchesPage | Select-Object total, count, has_more
if ($matchesPage.count -gt 0) {
    $key = [uri]::EscapeDataString($matchesPage.alerts[0].alert_id)
    $alert = Invoke-RestMethod "$api/alerts/$key"
    $alert | Select-Object rule_id, severity, status, event_count, window_seconds
    $changes = Invoke-RestMethod "$api/alerts/$key/history?limit=25&offset=0"
    $changes.history | Select-Object timestamp, action, previous_status, new_status
}
```

## Errors and data handling

Handled errors return a JSON object with a `detail` string. The [write error table](alert-lifecycle.md#errors-and-retries) covers authorization, preconditions, conflicts and input errors for PATCH and POST.

| HTTP status | When | Detail |
| --- | --- | --- |
| 404 | Valid investigation ID with no matching row | `Investigation not found.` |
| 404 | Valid alert ID missing from detail or history | `Alert not found.` |
| 405 | Unsupported method on a known route | `Method Not Allowed` |
| 422 | Malformed ID or invalid query input | `Invalid request parameters.` |
| 422 | Repeated pagination key detected by the investigation list handler | `Duplicate pagination parameter.` |
| 503 | Investigation storage, decoding or snapshot validation failure | `Investigation history unavailable.` |
| 503 | Alert storage or stored alert or history validation failure | `Alert data unavailable.` |
| 503 | Alert dashboard storage or aggregate validation failure | `Alert statistics unavailable.` |
| 503 | Investigation dashboard storage or aggregate validation failure | `Investigation statistics unavailable.` |

Missing required files or tables return 503. The API never initializes or migrates them. Run a successful [CLI investigation](setup.md#first-investigation) or initialize [job storage](investigation-jobs.md) for case history and run the [batch processor](detections.md#process-the-audit-log) separately for alerts.

The app sets `Cache-Control: no-store` on responses, including handled errors. GET handlers use per-operation SQLite connections with `mode=ro` and `query_only`, explicit columns, bound values and fixed ordering options. Authorized lifecycle changes open existing alert storage with `mode=rw`. Handled failures omit SQL, paths and exception text.

### Invalid stored timestamps

The [alert routes](../src/alert_api.py) validate complete alert rows before projecting summaries. An inconsistent identity or other schema failure on a selected row fails the whole page or detail with 503. A malformed creation timestamp encountered during SQL filtering or sorting can fail a search before pagination. Invalid lifecycle entries fail the affected history page. No invalid rows are silently skipped.

The API validates every summary on the requested page. If one stored `timestamp` is invalid or lacks a time zone, the entire page returns HTTP 503. The API never silently skips that row or returns a partial page. Fetching the malformed investigation by ID returns the same 503. Both responses contain only `{"detail":"Investigation history unavailable."}` and disclose no stored value, SQL, database path or validation details.

A healthy investigation remains directly retrievable by ID, even if it shares the affected page. Pages containing only valid summaries also remain readable. A malformed timeline affects only the detail request because the list query does not load timeline data.
