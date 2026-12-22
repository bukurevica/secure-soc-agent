# Automated testing and live evaluation

[AbI Secure SOC](../README.md) · [Setup](setup.md) · [Synthetic sign-in example](attack-scenario.md)

The automated suite checks software behavior. Live evaluation asks the configured model to investigate labeled scenarios. A passing suite does not measure model accuracy.

## Automated suite

Install the [Python dependencies and build the event database](setup.md#prepare-the-event-database) first. Run from the repository root in a fresh shell without deployment settings. Use a disposable checkout and a local temporary directory supporting hard links and directory symlinks or Windows junctions.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
git diff --check
git status --short
```

The tool and event repository tests read the local synthetic `security_events.db`. Persistence tests redirect writes to temporary databases and log files. Model and transport failures use mocks. The suite requires no running Ollama service or GPU. Use the actual discovery result for the current test count.

[Contract tests](../tests/test_job_api_schemas.py) and the [isolated request pipeline](../tests/test_job_api_security.py) exercise synthetic operations without registering product routes. [Attempt limits](../tests/test_api_rate_limit.py), [durable admission](../tests/test_job_admission.py) and [audit tests](../tests/test_api_security_audit.py) cover contention, time windows and failure ordering.

For an additional live [transport check](../tests/verify_api_transport.py), use a clean shell with the OpenSSL command available. This optional check runs a temporary Uvicorn instance on an ephemeral loopback port, verifies a disposable certificate in a private client context and measures parser behavior. It changes no system trust settings. Run without Python optimization so assertions remain enabled.

```powershell
.\.venv\Scripts\python.exe -B -m tests.verify_api_transport
```

### Isolated submission and access

The [submission suite](../tests/test_job_submission_api.py) checks transactions, races, logging and disconnect recovery. The [visibility suite](../tests/test_job_visibility.py) uses temporary analyst storage, the real queue, scripted LangChain responses, approved tools, atomic worker completion and distinct report durations. It also pauses read transactions in WAL mode while the worker commits. The [plan check](../tests/verify_owned_queries.py) traces the SQL of repository calls and runs `EXPLAIN QUERY PLAN` against a disposable mixed dataset.

```powershell
.\.venv\Scripts\python.exe -B -m unittest tests.test_job_submission_api tests.test_job_visibility -v
.\.venv\Scripts\python.exe -B -m tests.verify_owned_queries
```

The [cancellation tests](../tests/test_job_cancellation_api.py) coordinate competing transactions, concurrent repeats, a disconnected client, audit failures, a deadline and abrupt worker exit. The [result tests](../tests/test_job_result_api.py) compare both report paths, trace ownership predicates, corrupt disposable snapshots and change a row from a second WAL connection during a read. The [lifecycle tests](../tests/test_job_lifecycle_api.py) run a scripted worker across four principals, including credential rotation and cancellation inside a model call. Separate checkpoint cases cover tools, evidence, correlation policy and persistence.

```powershell
.\.venv\Scripts\python.exe -B -m unittest tests.test_job_cancellation_api tests.test_job_result_api tests.test_job_lifecycle_api -v
```

The normal application is checked separately for unchanged route inventories and import isolation. The optional transport probe above exercises the parser and a synthetic handler. It does not activate the protected router.

Run individual groups with a discovery pattern.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_api.py -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_job*.py" -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_investigation_worker.py -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_alert_api.py -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_alert_lifecycle_api.py -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_dashboard_api.py -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_alert_repository.py -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*detection*.py" -v
```

| Area | Test modules and coverage |
| --- | --- |
| Event access | [Repository](../tests/test_event_repository.py) and [approved tools](../tests/test_agent_tools.py) cover read-only storage, filter requirements, bounds and label exclusion. |
| Evidence and decisions | [Timeline](../tests/test_evidence_processor.py), [correlation](../tests/test_correlation_policy.py) and [policy telemetry](../tests/test_policy_telemetry.py) cover deduplication, tied timestamps, insufficient windows and override behavior. |
| Controlled failures | [Investigation errors](../tests/test_investigation_errors.py) exercise model initialization, timeouts, recursion, malformed reports and database failures. |
| Audit | [Audit logger](../tests/test_audit_logger.py) and [tool telemetry](../tests/test_tool_telemetry.py) check metadata restrictions, request matching and missing responses. |
| Detections | [Engine](../tests/test_detection_engine.py), [single events](../tests/test_detection_rules.py) and [time windows](../tests/test_stateful_detection.py) exercise triggers, suppression and ordering. |
| Alert persistence | [Log processor](../tests/test_alert_processor.py) and [alert repository](../tests/test_alert_repository.py) check malformed input, replay, transitions, notes, queries and statistics. |
| Alert HTTP access | [Alert API tests](../tests/test_alert_api.py) exercise all eight rule IDs, combined filters, literal search, schema allowlists, invalid rows, SQL limits and read-only enforcement. A second SQLite connection commits a note during a history request to check snapshot consistency. |
| Conditional lifecycle writes | [Lifecycle tests](../tests/test_alert_lifecycle_api.py) generate temporary credentials and exercise disabled writes, strict request limits, every transition, inert Unicode notes, stale retries, concurrent writers, response validation and SQLite rollback using temporary locks and triggers. |
| Investigation history | [Snapshots](../tests/test_investigation_repository.py) and [FastAPI](../tests/test_api.py) cover duplicate IDs, safe fields, SQLite round trips, liveness, pagination and errors. |
| Investigation jobs | [Queue tests](../tests/test_job_repository.py) cover capacity, concurrent idempotency, transitions and privacy. [Worker tests](../tests/test_investigation_worker.py) cover mocked execution, policy, audit failures and rollback. [Recovery tests](../tests/test_job_recovery.py) cover lock contention, stale results, snapshot reconciliation and competing threads and processes. |
| Dashboard metrics | [Dashboard tests](../tests/test_dashboard_api.py) cover independent storage failures, empty and zero observations, rounded rates, final verdicts, repeated evidence, reopening, invalid data and concurrent writes. SQLite tracing and authorization callbacks check statement counts and the columns read. |
| Scoring | [Evaluator tests](../tests/test_evaluate_investigation.py) exercise citation matching, technical failure isolation and aggregate metrics. |

The HTTP tests use FastAPI `TestClient` and temporary databases. One literal percent-escape test uses HTTPX `ASGITransport` to represent a once-decoded path. A fresh interpreter checks that importing the app and requesting health opens no database and that reading alerts loads neither the model nor the alert processor.

Deterministic tests vary the clock between submissions to check insertion-order execution across increasing, equal and backward timestamps, cancellations and restarts. They check chronological listing separately.

A worker subprocess pauses during mocked inference while a competing worker tries to claim. After an abrupt child exit, the next pass checks recovery and preserves queued work. The [job fixtures](../tests/fixtures/investigation_jobs.py) use temporary storage. No live model is involved.

End-to-end tests process mixed synthetic JSONL batches, verify invalid-record and replay counts, check stateful thresholds and retrieve the persisted alerts and history. A separate fixture checks that an incompatible legacy key remains untouched. Time tests cover inclusive microsecond bounds, equivalent offsets, whole and fractional seconds, all sort modes and filtered pages.

## Execution control regression tests

Run the complete suite above or use the following focused checks.

```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_execution_control tests.test_investigation_middleware tests.test_investigation_deadlines tests.test_execution_integrity
.\.venv\Scripts\python.exe -m unittest tests.test_job_cancellation tests.test_job_schema_migration tests.test_job_recovery
```

- [Controls](../tests/test_execution_control.py) and [middleware](../tests/test_investigation_middleware.py) check atomic reservation, spent calls, duplicate identifiers, parallel execution and eight calls over four rounds followed by a report. Scripted model messages exercise the installed LangChain and LangGraph runtime.
- [Deadlines](../tests/test_investigation_deadlines.py) use a fake monotonic clock to cross execution boundaries and force rollback after insertion or completion update.
- [Cancellation](../tests/test_job_cancellation.py) covers pending requests, transaction ordering, blocked workers, abrupt exit and contradictory snapshots.
- [Integrity tests](../tests/test_execution_integrity.py) exercise concurrent JSONL writers, failure injection, control latching, parallel tools and detection compatibility.
- [Identity tests](../tests/test_api_auth.py) exercise the authorization dependency directly, simulate transport and check import isolation. [Deployment tests](../tests/test_deployment.py) use marked directories and real filesystem aliases. Existing HTTP contracts use [explicit demo fixtures](../tests/fixtures/deployment.py).
- [Ownership tests](../tests/test_job_ownership.py) cover the [frozen v2 schema](../tests/fixtures/investigation_jobs_schema_v2.sql), exclusive upgrade, pending cancellation, integrity, rollback, repeat initialization, worker recovery and query plans. Owned jobs are seeded only in temporary databases. No HTTP submission or live TLS certificate is needed.
- [Migration checks](../tests/test_job_schema_migration.py) initialize temporary databases from the [legacy investigation job schema](../tests/fixtures/legacy_investigation_jobs_schema.sql), verify values, indexes and FIFO order, then test repeat initialization, rejection and rollback. Never point these fixtures at operational storage.

## Live evaluation

With [local Ollama configured](setup.md#local-inference) and the event database built, run the evaluator separately.

```powershell
.\.venv\Scripts\python.exe -m src.evaluate_investigation
```

The [harness](../src/evaluate_investigation.py) processes [case definitions](../data/evaluation_cases.json) sequentially. Only the case request is passed to `run_investigation`. The first case resolves its expected verdict and required IDs from [ground truth](../data/ground_truth.json). The other cases declare them inline.

| Case | Evidence question | Expected verdict | Required citations |
| --- | --- | --- | --- |
| CASE-001 | Does the WS-104 sequence warrant escalation? | `ESCALATE_TO_TIER_2` | All IDs in `malicious_event_ids` |
| CASE-002 | How should the approved administrative activity be classified? | `CLOSE_AS_BENIGN` | `EVT-000043` |
| CASE-003 | Does the evidence establish a successful login for the same user and host within the next 30 minutes? | `INSUFFICIENT_EVIDENCE` | `EVT-000146` |

These are expected answers. Actual results depend on the run. The evaluator calls `extract_final_report` with policy enforcement but without an investigation ID. It bypasses `execute_investigation`, including normal CLI audit emission, timeline construction and persistence. It does not evaluate the HTTP API.

## Scoring a report

The evaluator extracts project IDs from successful JSON tool responses and recognizes case-insensitive, word-bounded `EVT-` citations followed by six digits. It normalizes nonbreaking hyphens in report text. Repeated IDs count once per case.

- A required ID is covered only when it is both retrieved and cited.
- A recognized citation absent from retrieved IDs is unsupported, even when all required IDs are covered.
- A completed case passes only if the final verdict matches, no required ID is missing and no citation is unsupported.

A caught `InvestigationError` produces an `INVESTIGATION_FAILED` result with the error code and message. Subsequent cases continue. Unexpected exceptions can interrupt evaluation.

| Summary field | Calculation |
| --- | --- |
| `completion_rate_percent` | Completed cases divided by all attempted cases, times 100 |
| `verdict_accuracy_percent` | Correct verdicts divided by completed cases, times 100 |
| `evidence_coverage_percent` | Sum of covered IDs divided by sum of expected IDs across completed cases, times 100 |
| `passed_cases` and `failed_cases` | Completed cases meeting all criteria and those missing at least one, respectively |
| `technical_failures` and `technical_failure_ids` | Count and case IDs of controlled failures |
| `missing_evidence_count` and `unsupported_citations` | Totals of uncovered required IDs and unretrieved citations across completed cases |

Percentages are rounded to two decimal places and become null for a zero denominator. Review the printed per-case JSON and aggregate summary together. The harness prints results without setting a failing exit status for missed criteria.

The evaluator checks ID presence. A report can cite a retrieved record for the wrong action and still satisfy that check. Verify the cited source code, outcome, host and timestamp against the [evidence fields](event-schema.md). The small fixed fixture provides no estimate of performance on unseen operational data.
