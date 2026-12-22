# Protected API contracts and controls

[AbI Secure SOC](../README.md) · [Deployment profiles](deployment-profiles.md) · [API security audit](api-security-audit.md) · [Legacy demo API](api.md)

**Test-only integration.** The [protected router](../src/job_api.py) connects eight operations to the existing [security boundary](../src/job_api_security.py). Only the [isolated analyst fixture](../tests/fixtures/analyst_api.py) mounts it. The supported launcher and normal factory have no activation switch. Analyst and unconfigured applications still serve only health. No request starts a worker or model.

## Isolated HTTP operations

All paths below are relative to `/api/v1`. All eight require `jobs:read`. They return 404 in the normal analyst application on valid loopback HTTPS.

| Method and path | Additional permission | Success |
| --- | --- | --- |
| POST `/jobs` | `jobs:submit` | 202 queued or 200 current summary for a replay. Both include `Location` |
| GET `/jobs` | None | 200 `JobPage` for this principal |
| GET `/jobs/{job_id}` | None | 200 `JobSummary` including pending cancellation and terminal outcomes |
| POST `/jobs/{job_id}/cancel` | `jobs:cancel` | 200 cancelled or 202 still running with a durable marker. Both use `CancellationResponse` |
| GET `/jobs/{job_id}/result` | `results:read` | 200 validated `JobResult` for a completed job |
| GET `/investigations` | `results:read` | 200 `InvestigationPage` of completed owned cases |
| GET `/investigations/{investigation_id}` | `results:read` | 200 validated `JobResult` with the investigation detail shape |
| GET `/dashboard/investigations` | `results:read` | 200 `InvestigationStatistics` over the same completed ownership relation |

No protected alert operation exists.

The server authenticates first, charges the appropriate attempt bucket and checks permission before parsing protected inputs. No permission means 403 before lookup. Object queries select by authenticated principal and object ID in one transaction. Missing, foreign and unassigned IDs share the same 404, including headers except for fresh request IDs. No second global lookup is permitted. Authorization must precede counting, ordering and paging. Authentication does not authorize a result by itself.

## Request and response validation

[Input processing](../src/job_api_requests.py) accepts one submission field, for example `{"request":"Review synthetic sign-ins on WS-104"}`. The value must be a string. The shared [validator](../src/investigation_request.py) trims surrounding whitespace and requires 1–1,000 characters without changing case or internal whitespace. Extra keys, including identity, execution settings and queue overrides, are forbidden. No prompt keyword filtering is added.

- A submission needs exactly one `application/json` content type with optional UTF-8 charset, no content encoding and one case-sensitive `Idempotency-Key` matching `[a-zA-Z0-9._-]{1,128}`. No key in a URL or body. Other actions reject that header and nonempty bodies.
- The parser checks visible framing headers, counts each chunk before extending its buffer and compares the final length to any declaration. UTF-8 JSON must have unique object members, finite numbers and at most eight container levels. NUL and lone surrogates fail. A disconnected client may receive no response.
- Job and investigation IDs must be canonical lowercase hyphenated UUID4 strings. Authority-like headers such as `X-User` and `X-Role` are rejected. A client-supplied request ID never determines correlation.
- Only the job and investigation lists accept a query. `limit` defaults to 25 and ranges from 1 to 100. `offset` defaults to zero and ranges from 0 to 10,000. Both require one to five ASCII decimal digits before conversion. Only the job list accepts an optional `status` with exactly `queued`, `running`, `completed`, `failed` or `cancelled`. Unknown and duplicate decoded keys fail.

The [strict models](../src/job_api_schemas.py) expose nine summary fields. They are `job_id`, `status`, `created_at`, `updated_at`, `started_at`, `completed_at`, `cancel_requested_at`, `duration_ms` and `error_code`. Nullable fields remain present. Timestamps use UTC with six fractional digits and `+00:00`. A claimed job has one attempt. Only a claimed terminal job has a duration. A pending marker belongs to running or subsequently cancelled work. Only failed jobs have a public failure classification.

The projection checks attempt count and internal IDs, then omits them. It maps known stored errors to `deadline_exceeded`, `tool_budget_exceeded`, `model_timeout`, `recursion_limit`, `interrupted`, `storage_failure` or `execution_failed`. An unknown stored code is an integrity failure.

Pages validate `jobs`, `total`, `count`, `limit`, `offset` and `has_more`, including unique job IDs and descending creation time. SQL must break ties by descending insertion sequence. The result contract reuses [investigation detail](../src/api_schemas.py) with strict tool and timeline fields, counts, verdict consistency and a matching investigation ID. A successful response never serializes a database row directly. Report and evidence text remain untrusted.

## Sanitized errors

Application-generated responses use `Cache-Control: no-store` and server-generated UUID4 `X-Request-ID`. The [error body](../src/api_errors.py) has only `detail`. Client inputs, token values, capacity counts and exception details are excluded.

| HTTP | Condition | Fixed public detail |
| --- | --- | --- |
| 400 | Invalid framing, encoding, JSON, duplicate members, non-finite numbers or disconnection | Malformed request. |
| 401 | Missing or invalid credentials, including disabled and repeated headers | Authorization required. Includes a Bearer challenge |
| 403 | Invalid analyst transport or missing permission | Operation not permitted. |
| 404 | Missing or invisible job | Job not found. Investigation lookups return `Investigation not found.` |
| 408 | Whole body read exceeded five seconds | Request timed out. Connection closes |
| 409 | Key mismatch, terminal cancellation, unfinished result or terminal job without result | `Idempotency key already used for another request.`, `Job cannot be cancelled.`, `Result not ready.` or `Job has no result.` |
| 413 | Size limit exceeded | Request too large. |
| 415 | Unsupported submission media or content encoding | UTF-8 JSON required. |
| 422 | Invalid schema, matched ID, key, query, authority header or forbidden body | Invalid request parameters. |
| 429 | Attempt, creation or capacity refusal | Request limit reached. Includes `Retry-After` in seconds |
| 500 | Unexpected operation failure | Internal service error. |
| 503 | Saturation, storage failure, inconsistent stored data or required audit failure | Investigation service unavailable. |

Unregistered paths and unsupported methods retain framework 404 and 405 behavior. Legacy error handling is unchanged. Transport errors before ASGI can close the connection or return server-specific errors without application headers.

## Limits and enforcement

| Resource | Limit | Enforcement point |
| --- | --- | --- |
| HTTP requests | 16 active | Nonblocking analyst ASGI slots held through the response send. Excess gets 503 |
| Target | 8 KiB | ASGI raw path plus query and separator when present |
| Total headers | 16 KiB | ASGI names and values plus four bytes per field and two final bytes |
| Body | 16 KiB, five seconds | Declared and streamed bytes, one cooperative deadline across the full read |
| Submission attempts | 30 per principal per 60 seconds | Process-local sliding window |
| Reads | 120 per principal per 60 seconds | Shared across read actions |
| Cancellation attempts | 30 per principal per 60 seconds | Separate allowance |
| Failed authentication | 120 per instance per 60 seconds | After credential verification. Valid credentials bypass the failure bucket |
| Global queue | Eight waiting plus one running | SQLite writer checks all waiting jobs including unowned jobs. Existing unique running index remains authoritative |
| Principal capacity | Two queued or running combined | Includes pending cancellation |
| Durable creation rate | Six per principal per rolling 60 seconds | Counts every owned creation, including completed, failed and cancelled jobs |

The [attempt limiter](../src/api_rate_limit.py) uses a monotonic clock and a lock. Fixed buckets come from enabled registry identities. No key is derived from unknown credentials or IP addresses. Rotation shares a principal bucket within the same process. Restart, including registry reload, resets these buckets. Malformed authenticated attempts, conflicts and replays consume attempts. A 429 advises the remaining attempt window or a conservative ten seconds for SQLite refusals. The hint cannot guarantee availability. Support is limited to one API process.

### Transport limitations

The [launcher](../src/api_server.py) provides loopback TLS for analyst mode, disables proxy trust and access logging and selects one process. Uvicorn parses HTTP before ASGI. The application cannot cap raw TCP connections, TLS handshakes, slow header delivery, raw wire headers or buffering already performed by the server. The 16 slots count parsed HTTP requests. The five-second deadline starts when protected body reading begins. Backpressure and h11's incomplete-event buffer limit do not establish individual wire limits.

The [live test](../tests/verify_api_transport.py) observed a 413 for oversized parsed headers and a 400 before ASGI for conflicting lengths on the verified installation. The server collapsed identical duplicate `Content-Length` values into one field. The application rejects duplicates it sees but cannot recover stripped whitespace, a lost trailing question mark or collapsed field lines. Other parsers may behave differently.

**Protected API release requirement.** Before exposing protected data routes, verify that the TLS-terminating HTTP parser rejects duplicate framing fields before normalization. Test identical and conflicting `Content-Length` headers over HTTPS. The current deployment cannot enforce strict raw HTTP framing. Verify request line, cumulative header size, connection and read time limits at that same boundary and retain the ASGI checks. No proxy or new parser is installed here.

## Durable admission

The [owned writer](../src/job_repository.py) uses the same private admission context as the quota tests. Unscoped submission stays disabled in analyst storage. The context validates normalized text, computes its UTF-8 SHA-256 fingerprint and hashes the ASCII bytes `job-api-v1`, a zero byte, the canonical principal ID, another zero byte and the exact key. Credential material is absent from the digest.

Under `BEGIN IMMEDIATE`, the context checks principal and digest first. A matching fingerprint replays without creation or a quota charge. A mismatch conflicts. A miss samples one UTC instant after writer acquisition. Indexed existence checks apply the limits above. The cutoff is exclusive, so future-dated rows after a backward clock adjustment still count. Wall-clock jumps can distort the window. Worker FIFO continues to use insertion sequence.

The writer generates independent job and investigation UUIDs, checks for snapshot collisions and uses SQLite `INSERT ... RETURNING` on the same connection with the sampled timestamp and normalized request. It validates the persisted ownership, empty lease, zero attempts and public projection before commit. SQLite must support `RETURNING` for this isolated operation. Authentication, body reading and audit file I/O remain outside the writer transaction. The context verifies a single matching new row or zero replay writes before commit. The durable counters survive restart because they use retained rows. No schema change, new service or unscoped analyst submission was introduced.

A genuine creation emits `job_submitted` once under normal logging conditions. It returns immediately after post-commit auditing without waiting for a claim. A caller recovering from a lost response can retry with the same principal, key and normalized request. A replay returns current authorized state even after a terminal transition, consumes an HTTP attempt and requires a disclosure audit. It does not requeue, repeat the lifecycle event or consume a new creation slot.

## Cancellation and result states

Use the returned job ID for both operations. Send an empty body without query parameters or an `Idempotency-Key`. The server supplies all timestamps, transitions and ownership information. The table describes each operation independently at the time it reads the owned row.

| Owned job state | POST cancel | GET result |
| --- | --- | --- |
| Queued | 200, cancel immediately | 409, result not ready |
| Running without a marker | 202, persist the first marker and keep the lease | 409, result not ready |
| Running with a marker | 202, return the same marker | 409, result not ready |
| Cancelled | 200, return the unchanged summary | 409, job has no result |
| Failed | 409, preserve failure | 409, job has no result |
| Completed | 409, preserve snapshot | 200, return validated detail. Missing or corrupt content gives 503 |

After the mandatory [security intent](api-security-audit.md), `cancel_owned_job` acquires `BEGIN IMMEDIATE`. The initial lookup, writes and verification select by both job ID and authenticated `submitted_by`. The repository validates the acknowledgement before commit. A queued cancellation clears the private request, sets completion time and retains zero attempts with no start or duration. A running marker changes only `cancel_requested_at` and `updated_at`. A pre-existing snapshot on an unmarked running job blocks cancellation for [worker reconciliation](investigation-jobs.md#ownership-and-recovery).

**202 means a durable request.** Work already authorized can continue until a [cooperative checkpoint](execution-controls.md#cancellation-and-deadlines). The lease and worker slot stay held. There is no guaranteed stop time. If the marker commits first, completion cannot save a result and the failure transaction acknowledges cancellation even after a deadline or ordinary error. Recovery also honors the marker. If completion or failure commits first, cancellation returns 409.

A repeat has no database or operational log effect and must pass disclosure auditing. Cancellation preserves the permanent owner, key digest, fingerprint and creation charge. Replaying the original submission with a replacement credential for the same principal returns the current summary without a new attempt at execution. Authenticated repeats still consume HTTP attempts. A failed post-commit append or disconnected client cannot undo a committed change.

## Owned read transactions

The [job repository](../src/job_repository.py) applies `submitted_by` before count, page or detail lookup. List order is `created_at DESC, sequence DESC`. The same transaction supplies total and page. The shared read allowance spans all six GET operations, including replacement credentials for a principal.

The [history repository](../src/investigation_repository.py) starts from completed jobs for one principal and left joins snapshots by the unique investigation ID. An absent, unowned, foreign or noncompleted case has no visible detail. A completed owned row with a missing or malformed snapshot fails closed with 503. Standalone CLI snapshots are never joined. A failure in one principal's stored content does not trigger an unscoped fallback.

For `GET /jobs/{job_id}/result`, `get_owned_result` first reads the scoped job summary. Only a completed job reaches the shared `read_owned_snapshot` projection. Within that same read-only SQLite transaction the join checks the principal, job ID, completed state and registered investigation ID. Investigation detail uses that reader with the principal and investigation ID. Both paths return the same saved content, including the investigation duration, without rerunning the agent or policy. Unfinished cases remain invisible by investigation ID. A known owned job without an available result uses the 409 responses above.

History orders by `timestamp DESC, investigation_id ASC`. Its count statement also validates the entire owned completed set, including rows outside the page. The aggregate uses the same validation and the existing dashboard arithmetic. A connection-local SQLite function checks one joined row at a time with the strict job and detail models. No collection of reports is returned to the dashboard or built in memory. The check still reads and decodes each owned report, timeline and tool list. Cost therefore grows with owned content size. A bad owned record can make the whole history list and metrics unavailable while healthy details remain directly retrievable.

### Query plan observations

The [disposable plan check](../tests/verify_owned_queries.py) traced actual repository statements on SQLite 3.50.4 with 1,200 jobs spread over three owners and 300 unassigned jobs. The sample includes 1,192 completed jobs with three verdicts, seven queued jobs and one running job.

- Job pages used `jobs_submitter_created` or `jobs_submitter_status_created`. Counts used a covering index. No job page needed temporary ordering.
- Job and investigation detail used unique ID indexes with owner predicates. History and metrics started at the owner/status index and looked up snapshots by their primary key.
- Job and history pages and the completed job result each issued two data statements. Job status, investigation detail and metrics issued one each. Schema checks run separately. No data statement required a global table scan or a separate SQL query per result.
- History alone used a temporary B-tree for the cross-table save-time order. The existing job creation indexes cannot provide that ordering. No new index or schema change was made.

The review package includes local medians for seven warm calls per case. These include connection, path and schema checks and use minimal synthetic reports. They do not establish production capacity. Measure representative large reports and concurrent loads before changing indexing or validation policy.
