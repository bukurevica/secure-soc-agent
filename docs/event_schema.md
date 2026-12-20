# Synthetic events and deterministic evidence

[AbI Secure SOC](../README.md) · [Investigation controls](investigation.md) · [Scenario walkthrough](attack_scenario.md)

The [generator](../src/generate_events.py) uses a fixed seed of 42, sorts by timestamp, assigns sequential project IDs and removes its internal `_malicious` and `_scenario_step` keys. The bundled [event export](../data/security_events.json) contains 151 unique records, with 140 background events and 11 scenario events identified by the separate [answer key](../data/ground_truth.json).

The [database builder](../src/build_database.py) expects a list of objects with exactly the 16 keys below. It checks field names before insertion and compares the inserted row count to the input length. SQLite stores text values with `event_id` as the primary key. Import does not enforce every property checked later by the evidence processor.

## Field reference

Every key is present in the export. A nullable value can be JSON `null`. The timeline column describes the structured snapshot returned by the [detail API](api.md#investigation-detail).

| Field | Meaning | Timeline |
| --- | --- | --- |
| `event_id` | Project identifier such as `EVT-000050` | Required string |
| `timestamp` | Event time, UTC with `Z` in the fixture | Required string |
| `source` | Producing log source | Required string |
| `source_event_id` | Source-specific event code such as `4624` | Required string |
| `event_type` | Normalized activity category | Required string |
| `severity` | Severity of this event | Required string |
| `host` | Recording endpoint | Required string |
| `user` | Account associated with the event | String or null |
| `src_ip` | Source address | String or null |
| `dest_ip` | Destination address | String or null |
| `process_name` | Process associated with the event | String or null |
| `parent_process_name` | Recorded parent process | String or null |
| `command_line` | Optional raw command text | Excluded |
| `action` | Recorded operation | Required string |
| `outcome` | Recorded outcome | Required string |
| `message` | Raw event description | Excluded |

The SQLite schema permits a null `action`, while timeline validation requires nonblank text. Raw `message` and `command_line` values can reach the model through the approved tools. Exclusion from structured timeline fields does not redact free-form report text.

## Values in the bundled export

| Field | Observed values |
| --- | --- |
| `source` | `windows_security`, `sysmon`, `powershell`, `dns` |
| `event_type` | `authentication`, `process_creation`, `powershell_execution`, `dns_query`, `network_connection`, `service_installation` |
| `severity` | `informational`, `low`, `medium`, `high`, `critical` |
| `outcome` | `success`, `failure` |

These are fixture values. The builder does not enforce enumerations for them. Indexes cover timestamp, host with timestamp, user with timestamp, event type, source IP and destination IP.

## From tool output to timeline

1. [Extraction](../src/correlation_policy.py) considers non-error tool messages with string content that parses as a JSON object with `ok=true`. It accepts a list under `events` or an individual `event`. Invalid envelopes, non-object entries and entries without a nonempty string ID are skipped.
2. Events are keyed by `event_id` across tool results. The last record for a repeated ID wins. Two IDs at the same instant remain distinct.
3. [Evidence processing](../src/evidence_processor.py) requires the pattern `EVT-` followed by six ASCII digits, a parseable timezone-aware ISO timestamp and nonblank strings for event type, source, source code, severity, host, action and outcome. A retained event that fails these checks raises `INVALID_EVIDENCE`.
4. Python projects the 14 timeline fields and sorts by parsed time, then event ID. Timestamp text and source codes are preserved. The CLI formatter shows timestamp, ID, type, code, outcome and severity. The full structured timeline retains the remaining context.
5. [Persistence](../src/investigation_repository.py) rechecks event validity, rejects duplicate IDs within the proposed snapshot and requires each retained value to be a string or null. The detail API validates the stored events and preserves their order. It does not sort them again or reconstruct the original tool responses.

An empty set of accepted events yields an empty timeline. Timeline order alone cannot establish cause, a shared session or a shared actor. For examples, see the [timeline tests](../tests/test_evidence_processor.py).
