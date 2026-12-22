# Investigation jobs and local worker

[AbI Secure SOC](../README.md) · [Setup](setup.md) · [Investigation controls](investigation.md) · [Architecture](architecture.md)

The queue lets a trusted local Python caller persist a request and return immediately after submission and audit handling. A separate process runs one queued investigation at a time. The supported server exposes no job operations and starts no worker. Only the [isolated demo](deployment-profiles.md) exposes saved results in normal deployments. Unscoped Python submission is disabled on analyst storage.

## Upgrading the legacy job schema

**Stop API processes, workers, submitters, alert processing and all direct writers before upgrade.** Take a protected, SQLite-consistent backup, accounting for journals and WAL contents. Test restoration on a disposable copy with the matching application version. Record the original schema and counts. Never copy a live main file alone or expose a protected copy to an older demo server.

Use the [correct installation settings](deployment-profiles.md#storage-boundary) in every process. For fresh storage or an exact unversioned database, first prepare v2 offline. Skip this step for an existing exact v2 database.

```powershell
.\.venv\Scripts\python.exe -m src.job_repository --prepare-queue
```

The [migration](../src/job_schema.py) recognizes the [legacy job schema](../tests/fixtures/legacy_investigation_jobs_schema.sql) with SQLite `user_version = 0` and upgrades it to version 2. It requires the exclusive worker slot. New installations and existing history without a queue can also initialize. Job operations require the initialized version. HTTP reads do not run migrations.

A single immediate transaction checks the legacy definition and indexes, validates jobs, rebuilds the job table with new constraints, compares both sets of original column values including insertion sequences and recreates indexes. Existing snapshots stay in place. The version changes in the same transaction. Unsupported definitions, an active lease during upgrade or failed validation stop the upgrade. Resolve the cause before retrying. To revert software versions, restore the matching pre-upgrade backup with all writers stopped. There is no downgrade routine.

### Analyst ownership upgrade

Only for an analyst installation, check that v2 preparation succeeded before proceeding. The [frozen v2 schema](../tests/fixtures/investigation_jobs_schema_v2.sql) describes the required input. Leave demo storage at v2.

```powershell
.\.venv\Scripts\python.exe -m src.job_repository --upgrade-ownership
```

The two commands commit separately. The second opens existing storage under the exclusive worker slot and `BEGIN IMMEDIATE`. It checks the complete schema, indexes, SQLite integrity, jobs, snapshots, request fingerprints, cancellation markers and their relationships. A pending cancellation with a saved result is contradictory and blocks upgrade. The migration never claims work.

- `submitted_by` is a permanent canonical lowercase UUID4 or NULL. Every prior row remains NULL, including running jobs. Direct CLI snapshots have no implied analyst. A trigger rejects reassignment. The existing `owner` is a transient worker lease that clears on completion.
- Owned rows require a key hash and request fingerprint. Existing key uniqueness and historical NULL behavior remain intact. Two indexes cover submitter with descending creation time and sequence, with or without status. The existing sequence index still determines FIFO claims.
- The upgrade compares ordered digests of all 18 original job fields and all snapshots before and after the additive changes. It verifies NULL ownership, schema and integrity before setting `user_version = 3` last. Failure rolls back the v2-to-v3 step. Repeating the command on v3 validates in place.
- Verify `PRAGMA integrity_check`, the version, row counts, snapshots and expected ownership on a protected copy. Start the matching worker only after verification. Recovery can process historical jobs. Keep ingress closed during recovery. For a post-commit rollback, stop writers, preserve and reconcile subsequent changes and restore a matched backup and software set in isolation. Never reset the version manually.

`initialize_job_database()` prepares v2 for standalone or demo use. In analyst mode it only validates v3. Worker startup requires prepared v2 for standalone or demo use and validated v3 for analyst use. It never upgrades either schema.

New claims capture `execution_timeout_seconds` and `tool_call_budget`. Attempts predating v2 have null policy settings. These private values record the configured policy. They do not resume elapsed time or tool reservations after an interruption.

## Protected admission

The [internal writer boundary](protected-api.md#durable-admission) checks scoped replay, capacity and creation quotas inside one immediate transaction. [Owned submission, cancellation and result retrieval](protected-api.md#isolated-http-operations) are mounted only in disposable tests. Normal HTTP applications expose no job endpoints. The following examples retain the standalone and demo contracts.

## Try a synthetic job

Use a disposable standalone checkout or an isolated demo with the [event database and Python dependencies](setup.md). Submission, cancellation and idle polling need no model. Actual execution requires the [local model](setup.md#local-inference). Use only synthetic questions without secrets or personal data.

Start Python from the project root with `.\.venv\Scripts\python.exe`. The following example creates the tables if needed, cancels a practice submission and leaves a job for execution. Stop other workers first so that the cancellation example can run before a claim.

```python
from src import job_repository as jobs

jobs.initialize_job_database()
practice = jobs.submit_job("Review synthetic event EVT-000050")
jobs.cancel_job(practice["job_id"])
job = jobs.submit_job("Review sign-ins on WS-104", idempotency_key="demo-01")
print(job["job_id"], job["status"])
print(jobs.list_jobs(status="queued", limit=10)["total"])
```

In a second PowerShell terminal with the same deployment settings, run one pass. **This can execute the first request still queued in insertion order**, including one submitted previously.

```powershell
.\.venv\Scripts\python.exe -m src.investigation_worker --once
```

Back in the original Python session, check the saved state.

```python
current = jobs.get_job(job["job_id"])
print(current["status"], current["error_code"])
case_id = jobs.completed_investigation_id(job["job_id"])
if case_id:
    print(case_id)
```

For continuous operation, use the following command instead.

```powershell
.\.venv\Scripts\python.exe -m src.investigation_worker --poll-interval 2
```

The [worker](../src/investigation_worker.py) validates storage on startup. It waits on a stop event between idle or busy polls. The default is two seconds, configurable from 0.1 to 3,600 seconds. Ctrl+C requests graceful shutdown. The worker finishes its current pass before leaving the loop. A stuck model call can delay exit. A forced process stop requires recovery. The worker never launches alert processing.

A single pass checks for interruptions and claims at most one queued job. It can return without claiming if the worker slot is busy. Exit code 0 means the loop finished normally, including a handled investigation failure. Check the job summary for the outcome. A queue or ownership error stops the command with code 1. Invalid CLI options return code 2.

## Submission and reads

The [job repository](../src/job_repository.py) exposes Python functions. Initialize explicitly once before using them. Repeated initialization preserves existing history. Reads use SQLite `mode=ro` with `query_only` and never bootstrap missing storage.

- `submit_job(request, *, idempotency_key=None, max_pending=8)` uses the [shared validator](../src/investigation_request.py). Trimmed UTF-8 text must contain 1–1,000 characters and no NUL. Invalid arguments raise `TypeError` or `ValueError`. Validation precedes persistence. No model or agent is created.
- The default bound allows eight waiting jobs plus one running job. Set the same positive integer bound on **all** trusted submitters. The limit is caller configuration, so a future HTTP adapter must supply it server-side. Key lookup, capacity check and insert share a `BEGIN IMMEDIATE` transaction. A full queue returns `JobError` with code `QUEUE_FULL`.
- Keys are case-sensitive, 1–128 ASCII letters, digits, periods, underscores or hyphens. One namespace covers the database. Matching key and trimmed request return the existing summary even when full or terminal. Different content under the same key raises `IDEMPOTENCY_CONFLICT`. Omitting the key creates independent jobs. Keys and request fingerprints use SHA-256 for equality. Neither authenticates a caller.
- `get_job(job_id)` returns a summary or `None`. `completed_investigation_id(job_id)` returns the verified saved UUID only after completion, otherwise `None` for missing or unfinished jobs. Use canonical lowercase UUID4 strings. The reserved investigation ID in every summary does not establish that a snapshot exists.
- `list_jobs(*, status=None, limit=25, offset=0)` optionally filters by one exact state. Integer limits are 1–100 and offsets 0 through 2⁶³ − 1. Booleans are rejected. SQLite counts and pages in one read transaction, newest creation first with descending insertion sequence for ties. The page includes `jobs`, `total`, `count`, `limit`, `offset` and `has_more`. Later pages can shift between requests.
- `cancel_job(job_id)` returns the cancelled summary. Unknown IDs raise `JOB_NOT_FOUND`. Running or terminal jobs raise `INVALID_TRANSITION`. Claim and cancellation serialize in SQLite. Use the separate function below for a running job.
- `request_cancellation(job_id)` cancels a queued job immediately. For running work it commits `cancel_requested_at`, returns a running summary and leaves the owner in place. Repeated pending requests return the original timestamp. A terminal job rejects a new request. A cancellation accepted before completion or failure takes precedence in both transactions.

The separate [HTTP cancellation contract](protected-api.md#cancellation-and-result-states) treats an already cancelled job as a successful read. This exception applies only to an authenticated owner. The trusted Python functions above keep their terminal conflicts. See the [restricted operator procedure](api-security-audit.md#restricted-emergency-cancellation) for an audit outage.

From another trusted Python session on the same database, call `jobs.request_cancellation(job_id)` with a job ID returned by the queue. Inspect `jobs.get_job(job_id)` for acknowledgement. The [cooperative checks](execution-controls.md#cancellation-and-deadlines) cannot interrupt a blocked call immediately.

Public fields are `job_id`, `investigation_id`, `status`, `created_at`, `updated_at`, `started_at`, `completed_at`, `attempt_count`, `error_code` and `duration_ms`. A requested running cancellation also exposes `cancel_requested_at`, retained on acknowledgement. Times are UTC ISO 8601 with six fractional digits. The start is absent before claim. Completion time marks any terminal transition. Duration measures wall time from claim through the terminal update, including downtime for recovered jobs. It is absent on cancellation before claim. Cancellation after claim retains one attempt, its start and elapsed duration. The investigation's own duration ends before storage. Clock changes can affect durations and chronological order.

## State machine

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> running : claim
    queued --> cancelled : cancel before claim
    running --> running : durable cancellation request
    running --> cancelled : owner or recovery acknowledges
    running --> completed : atomic save or verified recovery
    running --> failed : error or interruption without snapshot
    completed --> [*]
    failed --> [*]
    cancelled --> [*]
```

A job has zero or one execution attempt. Terminal transitions clear the request and owner and cannot be reversed through the repository. A technically successful investigation with an insufficient evidence verdict is still a completed job.

## Submission and execution workflow

```mermaid
flowchart TD
    Input["Validate and trim"] --> Submit["Check key and capacity in SQLite"]
    Submit -->|Matching retry| Existing["Return existing summary"]
    Submit -->|Accepted| Queue[("Queued job and reserved UUIDs")]
    Worker["Separate worker process"] --> Lock{"Exclusive local lock?"}
    Lock -->|Busy| Wait["Wait or exit"]
    Lock -->|Acquired| Recover["Resolve abandoned running job"]
    Recover --> Claim["Claim lowest queued sequence in a short transaction"]
    Queue --> Claim
    Claim -->|Empty| Release["Release process lock"]
    Claim -->|Claimed| Pipeline["Shared agent, tools, timeline and policy"]
    Pipeline -->|Cancellation wins| Cancel["Acknowledge and discard result"]
    Cancel --> Release
    Pipeline -->|Authorized success| Save["Commit snapshot and completion together"]
    Pipeline -->|Failure| Fail["Record sanitized failure if still owned"]
    Save --> Release
    Fail --> Release
```

## Storage, ownership and recovery

The `investigation_jobs` table shares `data/investigations.db` with immutable [investigation snapshots](architecture.md#investigation-snapshots). This permits a single commit without a cross-database protocol. A job reserves its investigation ID before the snapshot exists. The database enforces unique job and investigation IDs, unique non-null key hashes, state-dependent fields and one running row via a partial unique index.

### Execution order and listing order

The worker claims the queued row with the smallest `sequence`. SQLite assigns this integer primary key when the submission is inserted. Concurrent submissions follow the order of successful database writes. Equal timestamps and backward clock adjustments cannot reorder execution. Cancelling a job removes it from consideration. Restart recovery preserves the relative order of the remaining jobs.

The partial index `jobs_queued_sequence` on `(status, sequence)` covers queued rows only. This lets SQLite find the next job without sorting by time or scanning terminal history. The migration checks for this index before rebuilding the legacy job table. The original `jobs_fifo` and `jobs_created` indexes still support filtered and unfiltered chronological pages. A page ordered by `created_at DESC, sequence DESC` shows recorded creation times and does not predict execution order.

### Ownership and recovery

Each pass takes a nonblocking OS file lock on `data/investigations.db.worker.lock` before recovery. Windows locks byte zero with `msvcrt`. Unix uses `flock`. The open handle holds the lease through inference. The OS releases it on close or process death. An empty file left behind does not indicate ownership. **Do not remove or replace the lock file or database while workers run.** Use a single trusted local filesystem with working locks, one database path and no inherited worker handles. This design has no cross-host coordination or time-based expiry. Suspended or hung processes can hold the slot indefinitely. Long inference alone never triggers takeover.

The claim transaction checks the private request and fingerprint, changes state, increments the attempt count and stores a fresh private owner UUID. The worker closes the transaction before importing the agent, contacting Ollama or invoking tools. The shared [execution pipeline](../src/investigation_agent.py) receives the reserved investigation ID and a persistence callback. Completion and failure require a live claim in the same process and a matching running row, investigation ID and owner under the write lock. Ownership loss rejects the result. These checks coordinate cooperating processes. Direct filesystem access can bypass them.

| Interruption or failure | Outcome |
| --- | --- |
| Before the claim commits | Unclaimed requests remain queued across restarts. |
| After claim, including during model calls or tools | A new exclusive holder checks the abandoned job before claiming more work. A pending cancellation without a snapshot yields cancellation. A cancellation marker together with a snapshot blocks recovery for inspection. Otherwise a valid existing snapshot yields completion and a missing snapshot yields `WORKER_INTERRUPTED`. No inference is repeated for that job. |
| Controlled model, tool, evidence or verdict exception | The job fails with the [allowlisted investigation code](investigation.md). A failed tool message alone can still be followed by a valid report. Unexpected execution or policy errors use `EXECUTION_FAILURE`. |
| Snapshot insert or completion update fails | Both roll back. A separate owned failure update attempts to record `INVESTIGATION_STORAGE_FAILURE`. If that also fails, leave the running row for restart recovery. No existing snapshot is overwritten. |
| After commit, before final audit append | The completed job and snapshot survive together. Recovery skips terminal work. Missing telemetry is not reconstructed. |
| Storage missing, malformed, busy beyond the SQLite timeout or inconsistent | Queue operations can raise `JOB_STORAGE_FAILURE`. A corrupt head request or invalid recovery snapshot can block processing. Stop workers and inspect protected backups before restarting. No automatic deletion, repair or skip occurs. |

Recovery validates a stored result against the reserved ID, timestamp, verdict, report, evidence, counts and approved tool names. Normal completion has no separate save-to-completion crash window. Recovery also handles a pre-existing valid snapshot for a running row. SQLite cannot prove the origin of externally inserted data. There is no exactly-once inference guarantee. After a failure, inspect the summary and history before deliberately submitting a fresh job with a new key or no key.

## Privacy and audit

The queue stores the normalized request in plaintext only while queued or running. Terminal updates set it to SQL NULL. Unkeyed fingerprints are cleared at the same time. Key hashes and keyed request fingerprints remain with the summary indefinitely for replay checks. No automatic purge is implemented. Logical clearing cannot erase SQLite free pages, journals or backups. Hashes can reveal equality or support guessing. Protect the database directory, sidecars, audit trail and backups. Reports can echo input. Never put credentials in requests or keys.

[Job telemetry](detections.md#audit-event-contract) follows database commits. Job event failures produce a generic diagnostic. Failure writing the investigation trail before persistence can fail the execution. After commit an audit error cannot undo the result. JSONL and SQLite are separate resources, so events can be missing or observed out of commit order. State in SQLite determines recovery.

The direct CLI and evaluation harness run outside the worker limit. Concurrent local GPU use is possible. Existing recursion and individual [model timeouts](setup.md#local-inference) still apply. The [execution controls](execution-controls.md) also enforce a total call budget and a cooperative deadline. Future HTTP integration must authorize job operations, scope idempotency and keep requests and ownership data private. See the [roadmap](project-scope.md#planned-work).
