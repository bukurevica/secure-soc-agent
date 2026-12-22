# Investigation workflow and decision controls

[AbI Secure SOC](../README.md) · [Setup](setup.md) · [Worked scenario](attack_scenario.md)

The [CLI](../src/investigation_agent.py) accepts a natural-language request. The model selects tools and proposes an interpretation. Python validates retrieved evidence, constructs the timeline and applies the correlation policy before saving or returning a successful result.

```mermaid
flowchart TD
    Start["Assign UUID4 and log start"] --> Valid{"Valid trimmed request?"}
    Valid -->|No| Reject["Log rejection and exit"]
    Valid -->|Yes| Agent["Run agent with bounded, audited tools"]
    Agent --> Trace["Verify dispatch accounting"]
    Trace --> Timeline["Build validated evidence timeline"]
    Timeline --> Verdict{"One valid verdict?"}
    Verdict -->|No| Fail["Controlled failure"]
    Verdict -->|Yes| Check["Compare required and completed anchors"]
    Check --> Override{"Benign verdict with missing anchors?"}
    Override -->|Yes| Replace["Record override and replace report"]
    Override -->|No| Keep["Keep proposed report"]
    Replace --> Save["Validate and save final snapshot"]
    Keep --> Save
    Save -->|Success| Done["Log completion and display result"]
    Agent -->|Controlled error| Fail
    Timeline -->|Invalid evidence| Fail
    Save -->|Storage failure| Fail
```

## Request and execution limits

The [background worker](investigation-jobs.md) uses the same validation, model invocation, telemetry, timeline and policy functions as direct execution. It supplies the investigation UUID reserved at submission and commits the snapshot with job completion. Direct execution generates its own UUID and bypasses the queue.

`execute_investigation` starts the audit trail before validation. Requests must be strings with 1 to 1,000 characters after trimming. The shared validator also rejects NUL and text that cannot be encoded as UTF-8. `run_investigation` invokes the agent with a LangGraph recursion limit of 10. The [execution controls](execution-controls.md) enforce up to eight calls across four tool-call rounds and a 600-second cooperative deadline. [Model timeouts](setup.md#local-inference) apply separately.

The prompt asks for a verdict, confidence, summary, cited evidence, gaps and recommended action. The program extracts the last usable non-tool AI report, accepting text and supported text blocks. It validates the verdict explicitly. Analysts still need to check individual claims and citations.

## Approved tools

The [tool registry](../src/agent_tools.py) exposes only these functions. The [event repository](../src/event_repository.py) selects fixed columns, binds query values and opens the event database read-only. Results include a warning that event content is untrusted.

| Tool | Inputs and enforced behavior |
| --- | --- |
| `get_security_event` | Exact lookup by trimmed `event_id`. A missing row returns `ok=true`, `found=false` and `event=null`. Lookup itself checks text, while timeline validation enforces the event ID format. |
| `search_security_events` | Requires at least one approved filter. Defaults to 10 rows and clamps higher requested limits to 10. A limit below 1 fails validation. The result includes the applied `result_limit` and actual `count`. |
| `get_host_activity_around_event` | Requires an existing anchor. Returns events for its host in an inclusive time window, defaulting to 5 minutes before and 30 after. Either side can range from 0 to 60 minutes, with at least one positive. Default limit 25, accepted range 1 to 50. |

### Search filters

- Equality filters are `host`, `user`, `source`, `source_event_id`, `event_type`, `severity`, `src_ip`, `dest_ip` and `process_name`.
- `start_time` and `end_time` are inclusive. Use the export's UTC format, such as `2026-11-24T10:00:00Z`. These bounds use text comparison and reject reversed ranges. They do not parse or normalize arbitrary time zones.
- `text_contains` performs a literal substring search with SQLite `lower` and `instr` over the message, command line, process name and parent process name.
- Supplied text filters are trimmed and must contain 1 to 200 characters. Filters combine with AND. A limit alone is insufficient.

Direct repository search defaults to 20 and accepts 1 to 50 rows. The narrower agent cap applies to ordinary searches only. Both search and host correlation order by timestamp and event ID ascending and fetch one additional row to detect omitted matches. Only host correlation exposes `truncated`. An ordinary search cannot establish completeness.

A host result contains `anchor_event`, `window`, `events`, `count` and `truncated`. The anchor may be absent from a limited page. A tool-level validation failure can return `ok=false`. SQLite errors or a missing event database raise `TOOL_FAILURE`.

## Mandatory correlation

The [policy](../src/correlation_policy.py) operates on unique events extracted from successful tool messages. Its trigger depends on what was retrieved.

1. Process authentication events in timestamp order. Group by the exact combination of host, user and source IP. Skip groups with a missing or empty key value.
2. Track failures by distinct event ID. On a success, consume that group's prior failures. Count failures strictly before the success and at most 15 minutes earlier. Two or more make the successful event ID a **required anchor**. Earlier failures do not carry over to a later success.
3. A **completed anchor** requires a non-error `get_host_activity_around_event` tool message with a JSON object, `ok=true` and explicit `truncated=false`. The reported integer window must cover at least 5 minutes before and 30 minutes after. The nonempty anchor ID must also occur in the returned events.
4. Subtract completed IDs from required IDs. Missing truncation metadata, shortened windows and omitted anchors leave that check incomplete.

A smaller window can be valid for a tool query and still fail the mandatory check. Completion verifies returned metadata and anchor presence. It cannot establish the completeness of upstream telemetry.

## Verdict enforcement

Exactly one recognized `VERDICT` heading and value must resolve to an allowed verdict. The parser accepts a value on the heading line or the next nonempty line, normalizes case and tolerates supported Markdown formatting.

| Proposed verdict | With missing required anchors | Otherwise |
| --- | --- | --- |
| `CLOSE_AS_BENIGN` | `INSUFFICIENT_EVIDENCE` | Unchanged |
| `ESCALATE_TO_TIER_2` | Unchanged | Unchanged |
| `INSUFFICIENT_EVIDENCE` | Unchanged | Unchanged |

For an override, Python generates a low-confidence report listing missing anchor IDs and requesting further correlation. The saved report is the replacement. [Audit metadata](detections.md) records the proposed and final verdicts, missing count and override flag. The original model narrative is not archived by this path.

## Controlled failures

See [execution failure codes](execution-controls.md#failure-classifications) for budget, dispatch, audit and deadline errors.

The [error class](../src/investigation_errors.py) represents technical failures separately from a completed `INSUFFICIENT_EVIDENCE` verdict. The CLI prints JSON with `status=INVESTIGATION_FAILED`, `error_code` and `message` and exits with code 1 for a handled `InvestigationError`. Its `TypeError` and `ValueError` handler prints `REQUEST_REJECTED` with a message and also exits with code 1. Both handlers use standard error.

| Error code | Condition |
| --- | --- |
| `MODEL_UNAVAILABLE` | Connection failure during model initialization |
| `MODEL_NOT_FOUND` | Initialization identifies a missing Ollama model |
| `MODEL_CONNECTION_LOST` | Connection failure during invocation |
| `MODEL_TIMEOUT` | HTTP timeout during initialization or invocation |
| `RECURSION_LIMIT` | LangGraph execution limit reached |
| `TOOL_FAILURE` | Controlled failure reading the event database |
| `INVALID_EVIDENCE` | A retained event fails required evidence validation |
| `MISSING_REPORT` | No usable final report |
| `INVALID_VERDICT` | Absent, unsupported or ambiguous verdict in a report |
| `INVESTIGATION_STORAGE_FAILURE` | Duplicate case ID or handled initialization, validation or save failure |

Unexpected exceptions can still propagate. In particular, audit file operations and SQLite saves are separate operations. See [limitations](project_scope.md).
