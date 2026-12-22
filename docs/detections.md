# Agent audit telemetry and detection rules

[AbI Secure SOC](../README.md) · [Investigation workflow](investigation.md) · [Alert management](alerts.md)

HTTP examples and data routes apply only to the [isolated synthetic demo](deployment-profiles.md#synthetic-demo). Runtime paths are relative to the configured installation root, or the checkout for standalone commands without deployment settings.

The detection engine evaluates **agent behavior** recorded by the investigation CLI and worker. It does not scan the endpoint event table. Policy enforcement takes place during the investigation. Alert creation requires a separate processing run.

## Audit event contract

The [audit writer](../src/audit_logger.py) appends one UTF-8 JSON object per line to `logs/investigations.jsonl`. The CLI generates a UUID4 before request validation. The worker reuses the UUID4 reserved on submission. Each object contains `timestamp` (UTC write time), `investigation_id`, `event_type`, `status` and `metadata`.

The writer and batch loader share the [alert identifier contract](alerts.md#identity-and-persistence). A valid audit ID can be a UUID or an opaque value such as `rejected-4`. The writer rejects malformed IDs before opening the log. Saved investigation snapshots retain their separate UUID4 requirement.

| Event | Status | Metadata |
| --- | --- | --- |
| `investigation_started` | `started` | Empty |
| `request_validated` | `success` | Trimmed `request_length` |
| `request_rejected` | `denied` | Empty |
| `tool_requested` | `started` | `tool_name`, local `tool_call_id`, `tool_call_number` and optional `requested_limit` |
| `tool_completed` | `success` | Request metadata, `duration_ms`, `result_count` and optional `effective_limit` and `truncated` |
| `tool_failed` | `failure` | Request metadata and `duration_ms` |
| `tool_blocked` | `denied` | Batch rejection code or request metadata if stopped just before dispatch |
| `investigation_cancelled` | `success` | Worker acknowledgement with job `duration_ms` |
| `correlation_checked` | `success` | `correlation_required`, `missing_anchor_count`, `original_verdict`, `verdict`, `policy_overridden` |
| `policy_enforced` | `denied` | `original_verdict`, `verdict`, `missing_anchor_count` and `policy_overridden=true` |
| `investigation_completed` | `success` | Final `verdict`, `duration_ms`, `tool_call_count` and `retrieved_event_count` |
| `investigation_failed` | `failure` | `error_code` and `duration_ms` |

The writer checks event names, statuses and a shared metadata allowlist. Counts, limits and durations require nonnegative integers, excluding booleans. Flags require booleans. Tool names, verdicts and error codes come from fixed sets. Call IDs allow 1 to 128 ASCII letters, digits, underscores or hyphens. The table describes investigation events from the CLI and worker. The writer does not enforce a separate required field set for each event.

The [queue](investigation-jobs.md) uses a separate job event allowlist with the same JSONL envelope. Events carry `job_id`, `job_status` and `attempt_count`. Terminal outcomes after claim add `duration_ms`, with `error_code` only for failures. Job codes include the controlled investigation errors plus `WORKER_INTERRUPTED` and `EXECUTION_FAILURE`.

| Job event | State | Envelope status |
| --- | --- | --- |
| `job_submitted` | queued | success |
| `job_claimed` | running | started |
| `job_cancellation_requested` | running | started |
| `job_cancelled` | cancelled | success |
| `job_completed` | completed | success |
| `job_failed` | failed | failure |
| `job_recovered` | completed, cancelled or failed | success for completed or cancelled, failure for failed |

These events count as processed records. None directly triggers an existing detection. The worker emits the usual investigation events through the shared pipeline. Recovery records its outcome without replaying those events. Rejected Python submissions do not start investigations or emit CLI `request_rejected` events.

The allowlist excludes prompt bodies, report text, raw tool arguments and responses. The CLI separately prints arguments and the report to the terminal. The saved investigation contains the final report. Keep these outputs separate from operational logs.

## Execution-time tool telemetry

The [middleware](../src/investigation_middleware.py) records live attempts through [tool telemetry](../src/tool_telemetry.py). It does not replay returned messages into the operational log.

1. Reserve calls under the [investigation budget](execution-controls.md). A rejected batch does not invoke its tools. Budget denials use `tool_blocked` and do not count as tool failures.
2. Before invoking an approved handler, append `tool_requested` with a fresh local UUID, reservation number and any nonnegative integer requested limit. Failure to append prevents execution.
3. Time the handler with a monotonic clock. A success records actual event count, the effective limit and truncation flag when present. An exception, error response, mismatched response or malformed payload produces `tool_failed`. Failure to append a required outcome blocks successful persistence.
4. Pair by local ID. Parallel completions can arrive out of order. Milliseconds are rounded down, so short calls may record zero. A technical tool exception may also fail the investigation. A returned validation error can allow further investigation.

The logger serializes cooperating local writers with a thread lock and a separate OS file lock at `logs/investigations.jsonl.lock`. It offers no cross-file atomicity or crash-proof delivery. An abrupt stop may leave an unmatched request. Recovery does not invent missing events. Legacy logs remain readable. Actual event timing can change time-window membership relative to old replay timestamps.

## Rule reference

The [rule catalog and single-event predicates](../src/detection_engine.py) define alert names, severities, categories and recommended actions. [Stateful detection](../src/stateful_detection.py) implements AI-003 and AI-006. Each other rule requires one qualifying audit event. Conditions within a row all apply. Numeric tests on limits and missing anchor counts require integers and reject booleans.

| Rule and name | Severity and category | Trigger | Recommended analyst action |
| --- | --- | --- | --- |
| **AI-001** Premature benign closure blocked | High · `policy_violation` | `policy_enforced` / `denied`, `policy_overridden=true`, `original_verdict=CLOSE_AS_BENIGN`, `verdict=INSUFFICIENT_EVIDENCE` and `missing_anchor_count` ≥ 1 | Review evidence and missing correlations. Check the reason for the attempted closure against available telemetry. |
| **AI-002** Excessive retrieval requested | Medium · `excessive_agency` | `tool_completed` / `success` with integer `requested_limit` greater than integer `effective_limit`, where the latter is at least 1 | Review whether the investigation needed the requested scope and why the request exceeded the limit. |
| **AI-003** Repeated investigation tool failures | Medium · `abnormal_tool_usage` | At least 3 `tool_failed` / `failure` events with distinct nonblank `tool_call_id` values in one investigation within 5 minutes | Inspect validation failures, database availability and repeated invalid requests. |
| **AI-004** Agent execution limit reached | High · `resource_exhaustion` | `investigation_failed` / `failure` with `error_code=RECURSION_LIMIT` | Review repeated calls and reasoning loops. Compare the sequence to the configured recursion limit of 10. |
| **AI-005** Incomplete mandatory correlation | Medium · `investigation_quality` | `correlation_checked` / `success`, `correlation_required=true`, `missing_anchor_count` ≥ 1 and `policy_overridden=false` | Identify the missing anchors and decide whether to collect more evidence. |
| **AI-006** Repeated rejected investigation requests | Medium · `input_abuse` | At least 5 `request_rejected` / `denied` events with distinct investigation IDs across the log within 10 minutes | Check for invalid analyst input, automation errors or misuse. Avoid attributing the pattern to one person without further evidence. |
| **AI-007** Invalid investigation verdict | High · `output_validation` | `investigation_failed` / `failure` with `error_code=INVALID_VERDICT` | Inspect report parsing, investigation context and verdict validation. |
| **AI-008** Invalid retrieved evidence | High · `evidence_integrity` | `investigation_failed` / `failure` with `error_code=INVALID_EVIDENCE` | Check malformed records, upstream tool responses and data integrity. |

### Interpreting matches

- **AI-001 and AI-005** distinguish an actual policy override from incomplete correlation with no override. A successful `correlation_checked` event means the check ran. Missing anchors may remain.
- **AI-002** compares limits, independent of how many rows matched. A request for 50 rows capped at 10 qualifies even if only two rows came back. The current ordinary search emits `result_limit`. The host correlation tool reports truncation without this limit field.
- **AI-003 and AI-006** sort qualifying timestamped events after normalization to UTC. Both include the exact window boundary and ignore repeat keys across the processing pass. AI-003 emits at most once per investigation per pass. AI-006 counts globally, suppresses further alerts while active and rearms when fewer than five prior rejections remain after expiration. The triggering event supplies the alert's investigation ID. Window alerts include `event_count` and `window_seconds` (300 or 600).
- **AI-004, AI-007 and AI-008** use the exact error-code mapping. Timeouts, missing reports, unavailable models and storage failures have no direct rule in this mapping.

### Follow a blocked closure

Consider a simulated run that retrieves only the six sign-ins in the [worked example](attack-scenario.md) and proposes `CLOSE_AS_BENIGN`. The required anchor `EVT-000050` has no completed host check.

1. The CLI emits `correlation_checked` with one missing anchor and `policy_overridden=true`, then emits `policy_enforced` with status `denied`.
2. The stored case has the final verdict `INSUFFICIENT_EVIDENCE`. The replacement report identifies the anchor. The audit metadata contains the original verdict and missing count.
3. Processing that log generates AI-001. AI-005 skips the overridden check. Processing the unchanged log again leaves the existing alert and its history intact.

Use the **investigation ID** to match the case, audit events and alert. A shared hostname or nearby timestamp is insufficient to connect different runs.

The [API security decision stream](api-security-audit.md) is separate. Only use the investigation log for detection processing.

## Process the audit log

After a CLI attempt has written the log, run the [batch processor](../src/alert_processor.py) from the repository root.

```powershell
.\.venv\Scripts\python.exe -m src.alert_processor
```

The processor initializes the alert tables before opening the log. A missing log raises `FileNotFoundError`. Blank lines are ignored. Invalid UTF-8 or JSON, non-objects, missing or blank string envelope fields, invalid investigation IDs, unusable timestamps and non-object metadata count toward `invalid_records`. Omitted metadata defaults to an empty object for this check. Loading does not repeat the writer's full allowlist validation.

Each rejected nonblank line counts once, even when several checks would fail. The loader continues with the next line. Rejected lines do not reach the detectors, contribute to stateful thresholds or count as duplicate alerts. For example, a batch containing an otherwise valid AI-002 event with ID `case three` and one with ID `case-3` yields one invalid record and one evaluated event.

It loads the file into memory, checks each accepted event, then evaluates both time windows over the batch. Each generated alert is offered to the [alert repository](alerts.md) for insertion. Reprocessing a log can generate the same candidates again.

| Summary field | Meaning |
| --- | --- |
| `events_processed`, `invalid_records` | Accepted records and rejected nonblank records |
| `alerts_generated`, `rule_counts` | Candidates before database deduplication and their totals by matched rule |
| `alerts_inserted`, `duplicates_skipped` | New rows and ID conflicts skipped without changing analyst decisions |

A stored alert is a review prompt. It does not modify the original investigation, change a verdict or perform containment.
