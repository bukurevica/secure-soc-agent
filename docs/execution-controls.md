# Investigation execution controls

[AbI Secure SOC](../README.md) · [Worker guide](investigation-jobs.md) · [Investigation policy](investigation.md) · [Telemetry](detections.md)

Direct investigations, worker claims and evaluation runs use a fresh [execution control](../src/execution_control.py). Trusted Python code supplies the limits. Analyst text, model responses and tool arguments cannot raise them. FastAPI never initializes an agent or starts a worker.

| Control | Scope |
| --- | --- |
| 8 individual calls | Total reservations across all approved tools in one run |
| 4 rounds | Model responses containing at least one tool call |
| 600 seconds | Monotonic cooperative deadline, including model setup and result validation |
| 10 graph recursion steps | Independent LangGraph recursion limit |
| One queued worker | Local OS lease and SQLite owner checks, held until execution returns |

## Dispatch and evidence

The [middleware](../src/investigation_middleware.py) wraps synchronous model and tool calls inside the graph. It checks an entire proposed batch before parallel execution. A lock protects the counters and reservations. Nine calls in the first response or two calls with one slot remaining reject the whole batch. Failed calls and invalid arguments that reach dispatch spend their reservations. The model may still return a report after the last permitted call. No automatic retry follows a terminal failure.

Each approved call has a single-use reservation for its name and model call ID. Duplicate, reused or missing IDs and unapproved tools are rejected. Audit events use independently generated UUIDs. A latched violation blocks subsequent calls and result authorization even if an exception is converted into a message. A fresh investigation starts with its own budget.

The normal pipeline checks for unfinished calls, validates retrieved evidence, builds the timeline and applies the [mandatory correlation policy](investigation.md#verdict-enforcement). A blocked attempt cannot be saved as a benign or insufficient-evidence report. A valid insufficient-evidence verdict remains a successful outcome.

## Cancellation and deadlines

```mermaid
flowchart TD
    Start["Begin claim or direct investigation"] --> Check{"Controls permit execution?"}
    Check -->|Yes| Model["Model invocation"]
    Model -->|Tool batch| Reserve{"Reserve whole batch?"}
    Reserve -->|Yes| Tool["Check each call, audit request, invoke, audit outcome"]
    Tool --> Check
    Model -->|Report| Policy["Timeline, verdict and correlation checks"]
    Policy --> Gate{"Authorized to save?"}
    Gate -->|Yes| Save["Insert, update claimed job when applicable, check deadline again"]
    Save -->|Allowed| Commit["Commit SQLite transaction"]
    Save -->|Expired| Abort["Roll back proposed result"]
    Check -->|No| Stop["Stop execution"]
    Reserve -->|No| Stop
    Gate -->|No| Abort
    Abort --> Stop
    Stop --> Resolve["Resolve cancellation or failure under ownership"]
```

For jobs, the timer starts during claim, excluding queue wait. The direct CLI starts it before execution. UTC timestamps describe events, while monotonic elapsed time determines expiry. Equality with the cutoff is expired. The timer is never resumed from a wall-clock timestamp after restart.

Checkpoints surround model initialization, model responses, tool dispatch and return, evidence construction, policy and saving. A running worker checks the durable cancellation marker at checkpoints using short read connections. Inside the completion transaction it checks the owner and cancellation on the existing connection. No external audit or model call runs under that write lock.

**Cancellation is cooperative.** A call already authorized can continue, including a blocked Ollama operation or another tool already in flight. There is no polling-latency promise or server-side termination guarantee. The worker keeps the slot until synchronous execution unwinds. The separate HTTP operation timeouts still apply. Ctrl+C requests worker shutdown after the current pass.

An accepted request prevents completion. If failure handling races it, the final transaction resolves cancellation before recording an ordinary failure. A transaction that commits a terminal outcome first wins. Deadline checks after acquiring the writer and just before commit authorization roll back late results, including an inserted snapshot. Filesystem commit latency can extend beyond that last check. An unavailable database can delay terminal recording until [recovery](investigation-jobs.md#ownership-and-recovery).

## Failure classifications

| Outcome | Meaning |
| --- | --- |
| `TOOL_BUDGET_EXCEEDED` | Batch exceeds remaining calls or rounds |
| `TOOL_DISPATCH_REJECTED` | Invalid dispatch, reservation or call accounting |
| `TOOL_AUDIT_FAILURE` | Required request or outcome audit failed |
| `INVESTIGATION_DEADLINE_EXCEEDED` | Overall monotonic deadline reached |
| `INVESTIGATION_CANCELLED` | Internal stop signal. Acknowledgement produces a cancelled job with no failure code. |
| `MODEL_TIMEOUT`, `RECURSION_LIMIT` | Existing individual model timeout and graph step controls |
| `INVESTIGATION_STORAGE_FAILURE` | Investigation storage or cancellation read failure |
| `JOB_STORAGE_FAILURE`, `OWNERSHIP_LOST` | Queue unavailable or stale worker. Resolve state before retrying. |

An audit append after commit cannot reverse a completed result. SQLite state determines recovery. Evaluation uses the same graph controls without normal operational logging or persistence. See [verification](testing.md) for simulated failure and concurrency tests.
