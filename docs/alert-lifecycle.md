# Alert lifecycle writes

[AbI Secure SOC](../README.md) · [API guide](api.md) · [Alert history and transitions](alerts.md#status-transitions)

Only the [isolated legacy demo](deployment-profiles.md#synthetic-demo) supports two conditional operations on a single existing alert. HTTP writes are **disabled by default**. No route creates or deletes alerts, edits past entries or runs detections. The eight GET routes remain available without credentials.

## Local authorization

Enable writes only for a trusted local session on `127.0.0.1`. Start the server with both process environment variables set.

| Variable | Requirement |
| --- | --- |
| `ABI_ALERT_WRITES` | Exactly `1` |
| `ABI_ALERT_WRITE_TOKEN` | Generate 32 random bytes and encode as 64 lowercase hexadecimal characters. The gate also rejects fewer than 12 distinct symbols and repeated halves. |

The format checks cannot establish randomness. Use an operating-system cryptographic random generator. Keep the secret out of files, command arguments, URLs, notes, logs and source control. The [shared dependency](../src/alert_write_auth.py) checks one `Authorization: Bearer <token>` header with a constant-time secret comparison before storage access. Missing or unsafe configuration disables writes. Restart without the variables to disable them, or use a fresh random key to rotate access.

This shared key grants both operations to anyone who holds it. It establishes no individual analyst identity, roles or attribution. Local processes with sufficient privileges may inspect environment variables. Plain HTTP offers no transport encryption. Keep access logging off, avoid request tracing and do not proxy or expose the service. GET access includes analyst notes in history. Future network use requires authenticated identities, role-based authorization, transport protection and an audit design that binds changes to users.

## Requests and responses

1. Read `GET /api/v1/alerts/{alert_id}`. Save the entire quoted `ETag` header and review the current state.
2. Send the exact tag as `If-Match` to either operation on the same alert. Include the bearer header and `Content-Type: application/json`. UTF-8 is required. An explicit UTF-8 charset is accepted. Content encodings, query parameters, extra JSON fields and duplicate JSON members are unsupported.
3. After success, use the returned `ETag` for the next change. Both responses contain the updated [alert detail](api.md#alert-detail) with the same fields as GET. Read [history](api.md#alert-history) separately for notes. The response omits internal history identifiers.

The maximum request body is 32 KiB (32,768 bytes), including whitespace and JSON escapes. The service checks declared length and actual streamed bytes. Notes are trimmed before applying the 2,000-character limit. Unicode and internal line breaks are preserved. Notes are untrusted plain text. Never render them as HTML or interpret them as instructions.

### Change status

`PATCH /api/v1/alerts/{alert_id}/status` returns HTTP 200. Supply a required status string and an optional `analyst_note`. This example requires an acknowledged alert.

```json
{
  "status": "investigating",
  "analyst_note": "Reviewing correlated evidence."
}
```

| Current state | Allowed next state | Note |
| --- | --- | --- |
| `open` | `acknowledged` | Optional |
| `acknowledged` | `investigating` | Optional |
| `investigating` | `acknowledged` | Optional |
| `investigating` | `closed` | Required |
| `closed` | `acknowledged` | Required |

All other transitions, including a repeated status, conflict with the current state. An omitted, null or blank optional note becomes absent. Closing and reopening require nonblank text. A successful PATCH appends one `status_changed` entry containing both statuses and the normalized note.

### Add a note

`POST /api/v1/alerts/{alert_id}/notes` returns HTTP 201. The only field is a required nonblank string. Null and other types are invalid.

```json
{
  "analyst_note": "Reviewed authentication evidence."
}
```

A note updates `updated_at` and appends one `note_added` entry with the current status in both status fields. It leaves the status unchanged, including on a closed alert.

## PowerShell example

Use PowerShell 7.2 or newer on Windows from the repository root, in a fresh shell with the write variables unset. Set the demo profile and root first. Ensure port 8000 is free and use existing [synthetic alert storage](setup.md). The example **changes a selected open alert and appends a note**. Use a disposable copy for practice. Enter its ID when prompted. The server runs in a background PowerShell job for this example only.

```powershell
$ErrorActionPreference = "Stop"
$id = [uri]::EscapeDataString((Read-Host "Open synthetic alert ID"))
$api = "http://127.0.0.1:8000/api/v1"
$server = $null
try {
    do {
        $bytes = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
        $token = [Convert]::ToHexString($bytes).ToLowerInvariant()
    } while (($token.ToCharArray() | Sort-Object -Unique).Count -lt 12 -or
             $token.Substring(0, 32) -eq $token.Substring(32))
    $env:ABI_ALERT_WRITES = "1"
    $env:ABI_ALERT_WRITE_TOKEN = $token
    $server = Start-Job -WorkingDirectory $PWD.Path -ScriptBlock {
        .\.venv\Scripts\python.exe -m src.api_server
    }
    $env:ABI_ALERT_WRITES = $null
    $env:ABI_ALERT_WRITE_TOKEN = $null
    for ($i = 0; $i -lt 50; $i++) {
        if ($server.State -ne "Running") { throw "Server stopped" }
        try {
            $null = Invoke-RestMethod "$api/health" -TimeoutSec 1 -NoProxy
            break
        } catch { Start-Sleep -Milliseconds 200 }
    }
    if ($i -eq 50) { throw "Server unavailable" }

    $uri = "$api/alerts/$id"
    $current = Invoke-WebRequest $uri -NoProxy
    if (($current.Content | ConvertFrom-Json).status -ne "open") { throw "Expected an open alert" }
    $headers = @{ Authorization = "Bearer $token"; "If-Match" = $current.Headers.ETag[0] }
    $body = @{ status = "acknowledged" } | ConvertTo-Json
    $changed = Invoke-WebRequest "$uri/status" -Method Patch -Headers $headers -NoProxy -MaximumRedirection 0 -ContentType "application/json" -Body $body
    $headers["If-Match"] = $changed.Headers.ETag[0]
    $body = @{ analyst_note = "Reviewed authentication evidence." } | ConvertTo-Json
    $noted = Invoke-WebRequest "$uri/notes" -Method Post -Headers $headers -NoProxy -MaximumRedirection 0 -ContentType "application/json" -Body $body
    $noted.Content | ConvertFrom-Json | Select-Object status, updated_at
} finally {
    $env:ABI_ALERT_WRITES = $null
    $env:ABI_ALERT_WRITE_TOKEN = $null
    if ($server) { Stop-Job $server; Remove-Job $server }
    Remove-Variable token, bytes, headers, changed, noted -ErrorAction SilentlyContinue
}
```

Close the temporary shell when finished. Clearing variables does not guarantee memory erasure.

## Revisions and transactions

The quoted tag is an opaque SHA-256 digest of the alert detail and latest per-alert history sequence. The detail query reads both in one statement using a bounded latest-entry lookup. An imported alert without history starts at sequence zero. A change to a different alert does not invalidate this tag. A new history entry changes it even if timestamps tie or the prior status recurs. Knowledge of the tag grants no write access.

Both write paths open existing storage with SQLite `mode=rw`, enable foreign keys and start `BEGIN IMMEDIATE`. The repository checks existence, current alert fields, the latest history entry when present, the expected revision and the requested action under the write lock. It updates the row, appends history and re-reads the resulting state. It verifies the exact changes and validates the response before commit. Failure rolls back the transaction. No history scan, inference, external call or operational audit-log write is involved.

Direct Python calls still accept their original arguments without HTTP authorization or a precondition. They advance the same revision. History is append-only through the application. The latest-entry check does not validate every older record. Direct database edits and backup restoration are outside the revision guarantee. Refresh clients after a restore. Lifecycle history is separate from [agent telemetry](detections.md#audit-event-contract).

## Errors and retries

Errors use a sanitized `detail` string and `Cache-Control: no-store`. Only one strong quoted entity tag is supported. Header lists, duplicate preconditions, wildcards and other conditional headers are rejected. Weak validators never match.

| Status | Meaning |
| --- | --- |
| 401 | Missing, malformed, repeated or incorrect bearer authorization. The challenge is `WWW-Authenticate: Bearer`. |
| 403 | Writes disabled, including incomplete or unsafe configuration |
| 404 | Valid alert ID with no matching alert |
| 405 | Unsupported method |
| 409 | Current state does not permit the transition |
| 412 | Stale, unrelated or weak tag |
| 413 | Body exceeds the byte limit |
| 415 | Missing or unsupported media type, charset or content encoding |
| 422 | Invalid ID, parameters, JSON, fields, note or unsupported conditional format |
| 428 | Missing `If-Match` |
| 503 | Missing, invalid, locked or unavailable storage, or failed integrity check |

After 412, fetch the detail and history again, review intervening actions and decide whether to submit with the new revision. Never blindly retry with a fresh tag. If the connection fails after commit, inspect history before resubmitting. A retry with the old tag cannot append the same action twice.
