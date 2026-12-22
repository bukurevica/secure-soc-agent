# AbI Secure SOC architecture

[Overview](../README.md) · [Setup](setup.md) · [Scope and security](project-scope.md)

One Python codebase provides separate entry points for direct investigation, queued execution, evaluation, audit processing and the local API. The CLI and [separate worker](investigation-jobs.md) share an execution pipeline. The alert processor runs on demand over a JSONL file. The diagram shows the isolated [synthetic demo](deployment-profiles.md). The default and analyst applications register only health. Analyst storage is separate from every demo data path.

## Data flow

```mermaid
flowchart TD
    Export["Synthetic event JSON"] --> Builder["Database builder"]
    Builder --> Events[("security_events.db")]
    Analyst["Analyst question"] --> CLI["Investigation CLI"]
    Python -->|Submit jobs| Cases
    Cases <-->|Claim and finalize| Worker["Single local worker"]
    Worker --> Pipeline["Shared execution"]
    CLI --> Pipeline
    Pipeline <--> Agent["LangChain agent and local Ollama"]
    Agent <--> Tools["Three approved event tools"]
    Tools -->|Read only| Events
    Pipeline -->|Returned messages| Review["Evidence timeline and correlation policy"]
    Review -->|Final snapshot| Cases[("investigations.db")]
    Pipeline --> Audit["Investigation audit JSONL"]
    Worker --> Audit
    Python -->|Job events| Audit
    Review --> Audit
    Audit --> Processor["Batch detection rules"]
    Processor --> Alerts[("alerts.db")]
    Python["Analyst Python functions"] -->|Review and update| Alerts
    API["Demo FastAPI application"] -->|Read only| Cases
    API --> Router["Alert router"]
    Router -->|Read only| Alerts
    API --> Gate["Local bearer authorization"]
    Gate -->|Opt-in writes| Lifecycle["Status and note handlers"]
    Lifecycle -->|Revision check and atomic append| Alerts
    API --> Dashboard["Dashboard router"]
    Dashboard -->|Alert aggregates only| Alerts
    Dashboard -->|Investigation aggregates only| Cases
    CasesInput["Evaluation requests"] --> Eval["Evaluation harness"]
    Eval <--> Agent
    Labels["Expected answers"] --> Eval
    Eval --> Scores["Final report policy and evaluation scores"]
```

Arrows labeled *Read only* show which database a component queries. The diagram omits the return path to the analyst. Evaluation runs the agent and final report policy directly, bypassing normal CLI persistence and audit emission. See [evaluation methodology](testing.md).

The [original architecture sketch](assets/initial-architecture.png) is a historical design asset. It predates persistent history, agent detections and the API. Its last box omits benign closure and conflates insufficient evidence with closure. The [current decision table](investigation.md#verdict-enforcement) supersedes it.

## Repository map

```text
README.md             Portfolio overview and quick start
requirements.txt      Pinned Python dependencies
data/                 Tracked synthetic JSON and locally generated SQLite files
docs/                 Technical guides and the original sketch in assets/
logs/                 Local audit JSONL created at runtime
src/                  Python modules and entry points
tests/                Automated regression tests
tests/fixtures/       Deployment and job helpers, unversioned and v2 SQLite schemas
```

The [ignore rules](../.gitignore) exclude the local virtual environment, logs directory, generated database files, SQLite sidecars and the worker lock. Check the working tree before sharing changes. Local files can still contain case data.

| Responsibility | Modules |
| --- | --- |
| Create labeled fixtures and load the public event export | [generate_events](../src/generate_events.py), [build_database](../src/build_database.py) |
| Configure ChatOllama, run the CLI and classify controlled failures | [local_model](../src/local_model.py), [investigation_agent](../src/investigation_agent.py), [investigation_errors](../src/investigation_errors.py) |
| Validate requests, persist jobs, claim work and recover on restart | [investigation_request](../src/investigation_request.py), [job_repository](../src/job_repository.py), [investigation_worker](../src/investigation_worker.py) |
| Enforce execution controls and instrument model and tool dispatch | [execution_control](../src/execution_control.py), [investigation_middleware](../src/investigation_middleware.py) |
| Verify schemas and upgrade job storage offline to v2 and v3 | [job_schema](../src/job_schema.py) |
| Restrict tool calls and execute filtered SQLite lookups | [agent_tools](../src/agent_tools.py), [event_repository](../src/event_repository.py) |
| Extract retrieved records, validate verdicts, enforce correlation and build the timeline | [correlation_policy](../src/correlation_policy.py), [evidence_processor](../src/evidence_processor.py) |
| Write structured events and measure live tool execution | [audit_logger](../src/audit_logger.py), [tool_telemetry](../src/tool_telemetry.py) |
| Evaluate individual events and time windows, then process the log | [detection_engine](../src/detection_engine.py), [stateful_detection](../src/stateful_detection.py), [alert_processor](../src/alert_processor.py) |
| Save and read cases, manage alerts and their history | [investigation_repository](../src/investigation_repository.py), [alert_repository](../src/alert_repository.py) |
| Provision and bind storage, enforce process locks and launch the server | [deployment](../src/deployment.py), [file_lock](../src/file_lock.py), [api_server](../src/api_server.py) |
| Validate the analyst registry, transport and permissions | [api_auth](../src/api_auth.py) |
| Assemble the app, serve health and saved investigations, define shared pagination | [api](../src/api.py), [api_schemas](../src/api_schemas.py) |
| Exercise protected submission, cancellation and six authorized reads only in tests | [job_api](../src/job_api.py), [isolated installation](../tests/fixtures/analyst_api.py) |
| Validate protected contracts | [job_api_schemas](../src/job_api_schemas.py), [job_api_requests](../src/job_api_requests.py), [api_errors](../src/api_errors.py) |
| Enforce protected request ordering, limits and security decisions | [job_api_security](../src/job_api_security.py), [api_rate_limit](../src/api_rate_limit.py), [api_security_audit](../src/api_security_audit.py) |
| Serve alert search, details and history and validate public fields | [alert_api](../src/alert_api.py), [alert_api_schemas](../src/alert_api_schemas.py) |
| Authorize conditional writes and bound UTF-8 JSON requests | [alert_write_auth](../src/alert_write_auth.py), [alert_lifecycle_api](../src/alert_lifecycle_api.py) |
| Serve independent dashboard aggregates and check category totals, rates and ranges | [dashboard_api](../src/dashboard_api.py), [dashboard_api_schemas](../src/dashboard_api_schemas.py) |
| Reject duplicate query parameters and translate storage exceptions | [api_common](../src/api_common.py) |
| Run and score evaluation cases | [evaluate_investigation](../src/evaluate_investigation.py) |

The [app factory](../src/api.py) mounts four data routers under `/api/v1` only for `legacy_demo`. Synchronous database handlers run in FastAPI's thread pool. Each operation opens and closes its own connection. Both paginated alert queries take a consistent snapshot within a request. Neither needs a query per result. See [alert query costs](alerts.md#query-costs) for the remaining limits.

The [lifecycle router](alert-lifecycle.md) checks the local write gate and required precondition before database access. Its asynchronous body reader enforces a byte limit while streaming. The repository owns the write transaction and checks the expected revision under the SQLite write lock. The HTTP handler validates the resulting detail inside the transaction context. Exiting the context successfully commits before the HTTP response is sent.

Each [dashboard route](dashboard.md) calls one repository. `get_alert_statistics` uses four aggregate statements in one transaction. `get_investigation_statistics` uses a single statement over the saved verdict and three integer columns. The routes share error handling and validate the aggregate before serialization. They never join the two databases.

## Storage ownership

These paths are relative to the [deployment root](deployment-profiles.md#storage-boundary) or the checkout for standalone CLI use. HTTP never falls back to checkout storage. The demo checks the history schema within the same read transaction before querying reports or aggregates. In v3 the permanent job submitter is separate from the transient worker lease. No snapshot is assigned directly to a user.

| Local path | Writer and content | Reader |
| --- | --- | --- |
| `data/security_events.db` | The builder replaces `security_events` from the [event export](../data/security_events.json). | Event repository using SQLite `mode=ro` and `query_only` |
| `data/investigations.db` | The CLI and worker save policy-checked snapshots to `investigations`. The job repository [initializes or upgrades](investigation-jobs.md#upgrading-the-legacy-job-schema) `investigation_jobs` and commits worker results with job completion. | Job repository for claims and recovery. History and job summaries use `mode=ro` and `query_only` |
| `logs/investigations.jsonl` | The CLI, worker and queue serialize writes with a local lock and append UTF-8 [audit events](detections.md) with a shared investigation ID. | Batch alert processor |
| `logs/api-security.jsonl` | The [protected security writer](api-security-audit.md) appends bounded decisions for isolated protected operations. No writes on startup or health. | Restricted operator review only |
| `data/alerts.db` | The processor initializes `alerts` and `alert_history`. Python and authorized HTTP lifecycle operations use `mode=rw` on existing storage. | [Alert repository](alerts.md) and GET routes using `mode=ro` and `query_only` |

The alert history table references its parent alert by foreign key. An investigation ID links records across files by convention. There is no cross-file transaction or foreign key. A rejected or failed attempt can produce audit events and alerts without a saved case.

The audit writer defines the [shared investigation ID validator](alerts.md#identity-and-persistence). Detection code builds the composite alert key. Both persistence and HTTP schemas reuse that logic without importing FastAPI into the detectors or repository. The alert repository also owns [UTC comparison keys](alerts.md#timestamp-comparisons) for SQL filtering and sorting. Alert timestamp storage and the alert schema remain unchanged.

## Investigation snapshots

The [history repository](../src/investigation_repository.py) uses a canonical lowercase UUID4 primary key. It stores a UTC save timestamp, the final verdict and report, duration in milliseconds, event and tool call counts, and two JSON strings, `timeline_json` and `tools_json`. Indexes cover timestamp and verdict.

- `save_investigation` checks the report against the stored verdict, rejects blank reports or more than 100,000 characters and requires an integer duration from 0 through 2⁶³ − 1. It validates timeline entries and requires unique event IDs and approved tool names.
- A duplicate ID returns `False` without replacing the original snapshot. The CLI converts that result to a storage failure.
- The timestamp describes the save operation. The duration ends before database initialization and insertion. Event timestamps describe the source activity.
- `event_count` counts distinct timeline records. `tool_call_count` counts extracted calls, including requests that may have failed. The saved tool list preserves names and order. Per-call outcomes live in audit telemetry.
- `list_investigations` accepts optional `verdict`, `limit` and `offset` keyword arguments. It counts and pages summaries in one transaction. `get_investigation_by_id` decodes the JSON fields or returns `None` for an absent valid ID. The [API](api.md) exposes pagination and adds response validation.

After a successful CLI run, this PowerShell example reads summary fields without printing reports.

```powershell
@'
from src.investigation_repository import list_investigations

page = list_investigations(verdict="INSUFFICIENT_EVIDENCE", limit=5)
print(page["total"], page["has_more"])
for case in page["investigations"]:
    print(case["timestamp"], case["event_count"], case["tool_call_count"])
'@ | .\.venv\Scripts\python.exe -
```
