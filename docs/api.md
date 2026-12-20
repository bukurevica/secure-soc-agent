# Read-only investigation API

[AbI Secure SOC](../README.md) · [Local setup](setup.md) · [Snapshot storage](implementation.md#investigation-snapshots)

The [FastAPI application](../src/api.py) exposes three GET routes under `/api/v1`. It serves previously saved cases independently of Ollama. There are no submission, alert, audit-log or mutation routes.

## Start on loopback

From the repository root in PowerShell, after installing the [dependencies](../requirements.txt), run the following command.

```powershell
.\.venv\Scripts\python.exe -m uvicorn src.api:app --host 127.0.0.1 --port 8000 --no-access-log
```

Keep this unauthenticated service on `127.0.0.1`. The launch command selects the bind address and disables Uvicorn access logging. The app does not restrict the address an operator can supply to the server. No CORS middleware is configured. The OpenAPI URL and default interactive documentation routes are disabled.

In another PowerShell window, verify health, list summaries and inspect selected fields without printing a report.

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
| `timeline` | Array of [14-field evidence objects](event_schema.md#field-reference). Each ID is unique and the length must equal `event_count`. |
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

## Errors and data handling

Handled errors return a JSON object with a `detail` string.

| HTTP status | When | Detail |
| --- | --- | --- |
| 404 | Valid ID with no matching row | `Investigation not found.` |
| 405 | Unsupported method on a known route | `Method Not Allowed` |
| 422 | Malformed ID or invalid query input | `Invalid request parameters.` |
| 422 | Repeated pagination key detected by the handler | `Duplicate pagination parameter.` |
| 503 | Handled storage, decoding or snapshot validation failure | `Investigation history unavailable.` |

Missing files or tables return 503. The API never initializes or migrates them. Run a successful [CLI investigation](setup.md#first-investigation) to create history.

The app factory registers a versioned router and sets `Cache-Control: no-store` on responses, including handled errors. Synchronous history handlers use per-operation SQLite connections. The [API tests](../tests/test_api.py) exercise validation, field exclusion, failure responses, liveness and temporary database round trips.

### Invalid stored timestamps

The API validates every summary on the requested page. If one stored `timestamp` is invalid or lacks a time zone, the entire page returns HTTP 503. The API never silently skips that row or returns a partial page. Fetching the malformed investigation by ID returns the same 503. Both responses contain only `{"detail":"Investigation history unavailable."}` and disclose no stored value, SQL, database path or validation details.

A healthy investigation remains directly retrievable by ID, even if it shares the affected page. Pages containing only valid summaries also remain readable. A malformed timeline affects only the detail request because the list query does not load timeline data.
