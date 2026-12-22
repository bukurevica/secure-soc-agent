# Protected API contracts and controls

[AbI Secure SOC](../README.md) · [Deployment profiles](deployment-profiles.md) · [API security audit](api-security-audit.md) · [Legacy demo API](api.md)

**No job endpoint is registered.** Analyst and unconfigured applications still serve only health. The analyst application installs [ingress limits](../src/api_rate_limit.py) and constructs the process-local limiter and audit writer. The [operation boundary](../src/job_api_security.py) runs only in isolated tests. It does not start workers, submit jobs, fetch reports or grant access to any row. Future handlers must implement ownership-scoped SQL and transaction-specific authorization before any route can be released.

## Planned HTTP operations

All paths below are relative to `/api/v1`. The table describes the contracts exercised with synthetic handlers. The real analyst application returns 404 for these paths on valid loopback HTTPS.

| Method and path | Permission in addition to `jobs:read` | Success contract |
| --- | --- | --- |
| POST `/jobs` | `jobs:submit` | 202 queued or 200 current summary for a replay. Both include `Location` |
| GET `/jobs` | None | 200 `JobPage` |
| GET `/jobs/{job_id}` | None | 200 `JobSummary` including failed jobs |
| POST `/jobs/{job_id}/cancel` | `jobs:cancel` | 200 cancelled or 202 running with a durable cancellation marker. Repeated outcomes use the same status |
| GET `/jobs/{job_id}/result` | `results:read` | 200 `JobResult` matching a completed job and snapshot |

The server authenticates first, charges the appropriate attempt bucket and checks permission before parsing protected inputs. No permission means 403 before lookup. A future handler must select by both authenticated principal and object ID within the same transaction. Missing, foreign and unassigned IDs share the same 404, including headers except for fresh request IDs. No second global lookup is permitted. Authorization must precede counting, ordering and paging. Authentication does not authorize a result by itself.

## Request and response validation

[Input processing](../src/job_api_requests.py) accepts one submission field, for example `{"request":"Review synthetic sign-ins on WS-104"}`. The value must be a string. The shared [validator](../src/investigation_request.py) trims surrounding whitespace and requires 1–1,000 characters without changing case or internal whitespace. Extra keys, including identity, execution settings and queue overrides, are forbidden. No prompt keyword filtering is added.

- A submission needs exactly one `application/json` content type with optional UTF-8 charset, no content encoding and one case-sensitive `Idempotency-Key` matching `[a-zA-Z0-9._-]{1,128}`. No key in a URL or body. Other actions reject that header and nonempty bodies.
- The parser checks visible framing headers, counts each chunk before extending its buffer and compares the final length to any declaration. UTF-8 JSON must have unique object members, finite numbers and at most eight container levels. NUL and lone surrogates fail. A disconnected client may receive no response.
- Job IDs must be canonical lowercase hyphenated UUID4 strings. Authority-like headers such as `X-User` and `X-Role` are rejected. A client-supplied request ID never determines correlation.
- Only lists accept a query. `limit` defaults to 25 and ranges from 1 to 100. `offset` defaults to zero and ranges from 0 to 10,000. Both require one to five ASCII decimal digits before conversion. Optional `status` accepts exactly `queued`, `running`, `completed`, `failed` or `cancelled`. Unknown and duplicate decoded keys fail.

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
| 404 | Missing or invisible job | Job not found. Investigation lookups reserve `Investigation not found.` |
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

The private [repository context](../src/job_repository.py) is a prerequisite for a future writer. Tests supply the only owned insertion code. The context validates normalized text, computes its UTF-8 SHA-256 fingerprint and hashes the ASCII bytes `job-api-v1`, a zero byte, the canonical principal ID, another zero byte and the exact key. Credential material is absent from the digest.

Under `BEGIN IMMEDIATE`, the context checks principal and digest first. A matching fingerprint replays without creation or a quota charge. A mismatch conflicts. A miss samples one UTC instant after writer acquisition. Indexed existence checks apply the limits above. The cutoff is exclusive, so future-dated rows after a backward clock adjustment still count. Wall-clock jumps can distort the window. Worker FIFO continues to use insertion sequence.

The trusted caller must insert on the yielded connection using that same timestamp and normalized request, with no manual commit, network calls or audit I/O. The context verifies a single matching new row or zero replay writes before commit. The durable counters survive restart because they use retained rows. No schema change, new service or unscoped analyst submission was introduced.
