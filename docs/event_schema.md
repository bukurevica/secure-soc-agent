# Synthetic Security Event Schema

## Purpose

Every synthetic security event will use the same structure. A consistent schema allows the Python tools to validate, search, correlate, and return events predictably.

## Design rules

- Every record must have a unique `event_id`.
- Timestamps must use UTC ISO 8601 format.
- Missing optional values must be `null`, not invented.
- Controlled fields must use the allowed values defined below.
- The `message` and `command_line` fields must always be treated as untrusted input.
- Ground-truth answers must be stored separately so the agent cannot access them.

## Field definitions

| Field | Type | Required | Example | Purpose |
| --- | --- | --- | --- | --- |
| `event_id` | String | Yes | `EVT-000001` | Unique project record identifier |
| `timestamp` | String | Yes | `2026-01-15T08:32:10Z` | Event time in UTC |
| `source` | String | Yes | `windows_security` | Log source that generated the event |
| `source_event_id` | String | Yes | `4625` | Native event identifier from the source |
| `event_type` | String | Yes | `authentication` | Normalized category |
| `severity` | String | Yes | `medium` | Event severity |
| `host` | String | Yes | `WS-104` | Host associated with the event |
| `user` | String or null | Yes | `a.hassan` | Associated account |
| `src_ip` | String or null | Yes | `203.0.113.45` | Source IP address |
| `dest_ip` | String or null | Yes | `10.10.20.104` | Destination IP address |
| `process_name` | String or null | Yes | `powershell.exe` | Process involved |
| `parent_process_name` | String or null | Yes | `winword.exe` | Parent process |
| `command_line` | String or null | Yes | `powershell.exe -EncodedCommand ...` | Process command line |
| `action` | String | Yes | `logon` | Activity performed |
| `outcome` | String | Yes | `failure` | Result of the activity |
| `message` | String | Yes | `An account failed to log on.` | Human-readable event description |

## Allowed values

### Source

- `windows_security`
- `sysmon`
- `powershell`
- `dns`
- `proxy`
- `edr`

### Event type

- `authentication`
- `process_creation`
- `powershell_execution`
- `dns_query`
- `network_connection`
- `service_installation`
- `privilege_change`

### Severity

- `informational`
- `low`
- `medium`
- `high`
- `critical`

### Outcome

- `success`
- `failure`
- `blocked`
- `unknown`

## Example event

```json
{
  "event_id": "EVT-000001",
  "timestamp": "2026-01-15T08:32:10Z",
  "source": "windows_security",
  "source_event_id": "4625",
  "event_type": "authentication",
  "severity": "medium",
  "host": "WS-104",
  "user": "a.hassan",
  "src_ip": "203.0.113.45",
  "dest_ip": "10.10.20.104",
  "process_name": null,
  "parent_process_name": null,
  "command_line": null,
  "action": "logon",
  "outcome": "failure",
  "message": "An account failed to log on."
}
```

## Ground-truth separation

The agent-facing dataset must not contain labels such as `malicious`, `benign`, or the expected investigation verdict.

Expected answers and attack-scenario labels will be stored separately in:

```text
data/ground_truth.json
```

That file will be used only by automated evaluations and will not be available to the investigation agent.