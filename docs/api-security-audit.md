# API security audit

[Protected contracts](protected-api.md) · [Deployment](deployment-profiles.md) · [Investigation telemetry](detections.md)

The [security writer](../src/api_security_audit.py) records decisions made by the [protected operation boundary](../src/job_api_security.py) in `logs/api-security.jsonl` under the validated analyst installation. It uses its own `.jsonl.lock` file. Only the isolated test installation mounts protected routes. Startup and liveness do not append records. Unmatched routes, transport rejections and requests refused before operation dispatch do not enter the decision stream. Keep it separate from `investigations.jsonl` and never pass it to the detection processor. Existing job and investigation events and AI-001 through AI-008 are unchanged.

## Event envelope

Each JSON line has a UTC `timestamp`, server-generated UUID4 `event_id` and `request_id`, `event_type`, `action`, `outcome`, `reason` and `status`. Intent status is null. A request ID links decisions for one attempt. Authenticated events carry a registry `principal_id`. Failed authentication and anonymous throttling carry no identity. Optional `duration_ms` is a bounded nonnegative integer. Only fixed event, action and reason combinations are permitted. Status and outcome are derived from the rule.

Only approved successful object operations include `job_id`, or `investigation_id` for a direct investigation detail. The eventual handler must verify ownership before returning an object. A valid UUID alone proves no permission. Denial records never include a raw target. No prompts, evidence, notes, tokens, credentials, hashes, routes, query strings, worker leases, SQL, exception details or free-text metadata belong here.

| Event | Action and allowed reason | Outcome |
| --- | --- | --- |
| `api_authentication_failed` | Any operation, `credentials` | Denied 401 |
| `api_access_denied` | `permission` or `invisible` for an object miss | Denied 403 or 404 |
| `api_request_invalid` | `malformed`, `timeout`, `large`, `media` or `invalid` | Denied 400, 408, 413, 415 or 422 |
| `api_rate_limited` | `anonymous`, `attempt` or submission `creation` | Denied 429 |
| `job_submission_requested` | Submit intent | Requested before action |
| `job_submission_accepted` | `created` | Accepted 202 |
| `job_submission_replayed` | `replay` | Replayed 200 |
| `job_submission_conflict` | `conflict` | Denied 409 |
| `job_capacity_denied` | `queue` or `principal` | Denied 429 with the same public error |
| `job_cancel_requested` | Cancel intent | Requested before action |
| `job_cancel_resolved` | `immediate`, `pending`, `repeated` or `still_pending` | Cancelled, pending or unchanged, 200 or 202 |
| `job_transition_denied` | Cancellation `terminal` or result `pending` or `unavailable` | Denied 409 |
| `api_read` | `status`, `list`, `history` or `metrics` disclosure | Allowed 200 |
| `investigation_result_access` | `result` or `detail` disclosure | Allowed 200 |
| `api_operation_failed` | `storage`, `internal` or reserved `audit` | Failed 503 or 500 |

The [isolated handlers](protected-api.md#isolated-http-operations) audit history and metrics as `api_read` and both authorized report paths as `investigation_result_access`. The `result` action records the authorized job ID, while `detail` records the investigation ID. A cancellation intent contains neither. Only a successful cancellation outcome identifies the job. Permission denials, missing objects and state conflicts omit object references. An allowed read means disclosure was authorized. It cannot establish client receipt.

## Ordering and availability

1. Reject invalid credentials, permissions and input before invoking an operation. Failure to log a denial leaves the original refusal in place.
2. Require a successful intent append before submission or cancellation can mutate state. A failed mandatory append returns 503. Run the synchronous database operation outside the event loop. Its transaction must close before any outcome append.
3. Require successful audit before releasing reads, reports, replayed summaries or repeated cancellation responses. The implementation records each successful status read. It does not sample disclosures.
4. After a confirmed creation or cancellation change, an outcome logging failure emits the fixed diagnostic `API security audit degraded.` and preserves the committed result. Never rerun a committed operation to repair the log. If a response is lost, check status or retry an intentional submission with the same key and normalized request under the same principal.

Cancellation uses a fresh intent even on a repeat. A new queued cancellation emits `job_cancelled` and resolves as `immediate`. A new running marker emits `job_cancellation_requested` and resolves as `pending`. A repeated response (`repeated` or `still_pending`) requires a successful security outcome append before disclosure. The worker or recovery records subsequent acknowledgement independently. After a dropped response, read authorized status or repeat the cancellation. No idempotency key is accepted on that path.

After a genuine owned insertion or cancellation change commits, the operational job event append to `investigations.jsonl` uses a separate 500 ms total thread and process lock acquisition budget. A failed append emits a fixed job audit diagnostic and does not undo, retry or reclassify the committed change. A replay never repairs a missing lifecycle event. The security outcome append follows with its own budget. Existing worker and standalone audit calls retain their original locking behavior.

The security writer uses a thread lock and the [local process lock](../src/file_lock.py) under one 500 ms acquisition budget. It polls a busy process lock at intervals of up to 10 ms. Locks release on exit, including failure. The writer checks for a trailing newline, writes one bounded JSON record, checks the byte count and requests `fsync`. It attempts to undo a short append while still holding the lock. An incomplete tail blocks later appends until an operator investigates.

Each security writer instance limits its degraded diagnostic to once per 60 seconds even during persistent failures. The acquisition deadline cannot forcibly interrupt directory or file checks, open, write, flush, sync, truncate, close or a stalled filesystem. A failed sync may leave a complete record on disk. Process death can leave a partial line. JSONL and SQLite have separate commit boundaries. Neither exactly-once delivery nor tamper resistance is guaranteed.

For authentication, validation, access and rate denials, the first event per fixed event/action/reason category starts a 60-second monotonic window. The next occurrence after expiry carries `suppressed` for the preceding window if repetitions occurred. Counts span callers and never identify a suppressed caller. Quiet categories have no timer-driven flush and restart loses pending counts. No bucket uses a credential, target ID or URL. Successful transitions, intent and disclosure events always require individual handling.

## Operations and recovery

- Restrict file and backup permissions to trusted operators. Monitor free space, append failures and log growth. Establish a retention period appropriate to the installation. Rotation and expiry are manual. Stop all API writers, verify complete lines and preserve a protected archive before rotation. Never rotate or replace a live coordination file.
- On lock failures or disk exhaustion, keep protected ingress closed. Determine whether a writer remains active, restore capacity and permissions, preserve the original stream and investigate any incomplete tail on a copy. Do not synthesize missing records. Verify a controlled append in a disposable installation, then verify the repaired installation under operator supervision before resuming.
- Reconcile request IDs, authorized object references, persisted job state and existing lifecycle events. Track uncertain commits and gaps separately. A missing outcome cannot prove that a mutation failed. Read receipt and suppressed per-caller details cannot be reconstructed from these logs.

### Restricted emergency cancellation

Only a trusted local operator with authorized access to the analyst installation may use this procedure. Close HTTP ingress, independently verify the requester's authority and target job, and record the emergency decision in a separate protected operator record. Confirm the selected profile and root. Use the existing [local cancellation function](../src/job_repository.py) from a trusted Python session.

```python
from src import job_repository as jobs

job_id = input("Verified job UUID: ")
state = jobs.request_cancellation(job_id)
print(state["status"], "cancel_requested_at" in state)
```

Queued work can be cancelled immediately. A running job retains its lease and stops cooperatively. Check `jobs.get_job(job_id)` until terminal and record the outcome. A terminal conflict requires checking the committed state. If storage itself is unavailable, do not assume cancellation succeeded. Escalate to the local operator responsible for [worker recovery](investigation-jobs.md). Never edit the database, force-release locks or create an anonymous HTTP bypass. Reconcile the operator record after recovery.
