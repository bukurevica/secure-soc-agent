# Implementation record

This record covers the development of the Secure SOC Investigation Agent through the 15 December 2026 milestone, including controlled local investigations, evidence correlation, automated multi-scenario evaluation, deterministic policy enforcement, and structured investigation failure handling.

## What works today

A Tier 1 analyst can submit a natural-language question about synthetic security events. The agent retrieves records through approved tools, correlates activity by host and time, and prints an investigation report with a verdict, a timeline, cited event IDs, evidence gaps, and a recommended next action. The analyst decides what action to take. [Setup and demo command](../README.md#run-an-investigation).

## What we built

| Milestone | Result | Reference |
| --- | --- | --- |
| Project setup and scope | Created the repository and defined the analyst workflow, allowed actions, and initial architecture. | `23639a0`, `48b027f` · [Project scope](project_scope.md) |
| Synthetic dataset | Generated 151 records with UTC timestamps and unique event IDs using a fixed random seed. The separate answer key labels 140 events as benign background and 11 as part of the attack scenario. | `82de020` · [Generator](../src/generate_events.py), [event schema](event_schema.md) |
| SQLite import | Built a repeatable import that checks the expected field names, inserts records, creates indexes, and checks the row count. The generated database is excluded from Git. | `1806eff` · [Database builder](../src/build_database.py) |
| Read-only retrieval | Added exact event lookup and filtered search. The repository opens SQLite in read-only mode, enables `query_only`, and binds query values as parameters. Search requires at least one filter. | `c9f6641` · [Event repository](../src/event_repository.py) |
| Approved tools | Wrapped event lookup and search as typed LangChain tools. Added an untrusted-data notice to tool results. | `24ad03d` · [Agent tools](../src/agent_tools.py) |
| Local investigation | Connected `gpt-oss:20b` through Ollama, added same-host correlation, capped ordinary search results in code, and added a tool-call trace and CLI report. | `84a891c` · [Agent](../src/investigation_agent.py), [model settings](../src/local_model.py) |

## How an investigation runs

The CLI trims the request and accepts up to 1,000 characters. LangChain runs the local model with the three tools below and a LangGraph step limit of 10. [Agent entry point](../src/investigation_agent.py).

| Tool | What it can retrieve |
| --- | --- |
| `get_security_event` | One record by its exact project event ID. |
| `search_security_events` | Records matching approved filters. Python caps each call at 10 results and reports the applied limit in `result_limit`. |
| `get_host_activity_around_event` | Chronological records from the anchor event's host. Defaults to 5 minutes before through 30 minutes after and up to 25 records. The repository allows up to 60 minutes in each direction and accepts result limits from 1 through 50. |

The generator strips internal label fields from the event export. The database builder loads that export into SQLite, and the agent's tools read only from that database. The answer key holds the expected verdict and labeled event IDs for evaluation. [Event export](../data/security_events.json) · [Answer key](../data/ground_truth.json).

The prompt and tool results mark log fields as untrusted evidence. The prompt asks the model to correlate around a successful logon after repeated failures, cite event IDs, and use a specific report format. The application registers only the approved tools, and Python enforces query limits. Mandatory correlation requirements are enforced through deterministic Python logic based on retrieved evidence. Citation accuracy and report formatting still depend partly on model behaviour. The CLI prints requested tool names and arguments before extracting the final report. [System prompt and report extraction](../src/investigation_agent.py).

## What changed during the demo

- The first run found failed logons and a successful logon on `WS-104` and returned `CLOSE_AS_BENIGN` before retrieving host activity after the logon. We added the anchor-based correlation tool and instructed the model to use it for this pattern.
- The trace showed both calls in a run that ended with a missing-report error. The successful correlated run used a 16,384-token context, a 4,096-token generation limit, and low reasoning effort. [Model settings](../src/local_model.py).
- The model asked for 50 rows in an ordinary search. We added the 10-result cap to the Python tool and tested a 50-row request against it. The trace shows the requested value, and the tool response shows the applied limit. The tool's description still advertises the repository's 50-row ceiling. [Search tool](../src/agent_tools.py).

## Initial verification — 3 December 2026

| Check | Observed result |
| --- | --- |
| Committed event data | Regeneration reproduced both committed JSON files. The event export has 151 unique IDs and a consistent field set. All 11 labeled IDs exist in the export, whose records exclude `_malicious` and `_scenario_step`. |
| SQLite build | 151 rows inserted from the committed event data. |
| Direct retrieval | The source-IP and host search matched 6 records. Correlation around `EVT-000050` returned 11 same-host records, including process, PowerShell, DNS, network, and service activity. |
| Automated tests | 15 passed with the database rebuilt from a fresh checkout. The 8 repository tests and 7 tool tests cover read-only access, query filtering, result limits, approved tool exposure, label exclusion, and correlation bounds. |
| Local model demo | The trace showed a scoped search followed by correlation around `EVT-000050`. The report returned `ESCALATE_TO_TIER_2` with `HIGH` confidence and cited supporting events. |

After installing the dependencies in the README, rebuild the database and run the tests from the repository root.

```powershell
python src/build_database.py
python -m unittest discover -s tests -v
```

The demo used the successful logon (`EVT-000050`) as the timeline anchor. On the same host it found process and PowerShell activity (`EVT-000051`, `EVT-000054`), DNS and outbound traffic (`EVT-000056`, `EVT-000058`), and service installation (`EVT-000062`). That sequence supports escalation. Claims about a shared logon session or lateral movement would require additional evidence. [Synthetic scenario](attack_scenario.md).

## Evaluation milestone

### Initial evaluation harness — 4 December 2026

Implemented an automated evaluation harness to assess investigation quality against predefined ground truth.

The initial evaluation covered the compromised account scenario on WS-104.

Verified results:

- Correct escalation verdict.
- 11/11 expected events retrieved and cited.
- Zero unretrieved event citations.
- 18 automated tests passing.

### Multi-scenario evaluation — 14 December 2026

Extended the evaluation harness to support multiple independent investigation scenarios and all three supported verdicts.

#### Implementation changes

- Created `data/evaluation_cases.json` to define investigation cases.
- Added `load_evaluation_cases()` to load evaluation scenarios.
- Added `resolve_ground_truth()` to resolve expected verdicts and evidence.
- Added `evaluate_case()` to execute and score individual investigations.
- Added `summarize_results()` to calculate aggregate performance metrics.
- Updated `main()` to execute all evaluation cases sequentially.
- Added progress indicators and per-case verdict reporting.
- Added a regression test for unsupported event citations.

#### Evaluation isolation

Only the investigation request from each evaluation case is passed
to the agent.

Expected verdicts and ground-truth labels remain outside the model's investigation context. Event IDs may appear in analyst requests as investigation anchors.

The evaluator compares the final investigation report against ground truth and independently extracts retrieved event IDs from successful tool responses.

#### Evaluation scenarios

| Case | Scenario | Expected verdict | Result |
|---|---|---|---|
| CASE-001 | Compromised account | ESCALATE_TO_TIER_2 | PASS |
| CASE-002 | Approved administrative activity | CLOSE_AS_BENIGN | PASS |
| CASE-003 | Incomplete authentication evidence | INSUFFICIENT_EVIDENCE | PASS |

#### Pass criteria

An investigation passes when all three conditions are satisfied:

1. The reported verdict matches the expected verdict.
2. All required event IDs were retrieved and cited.
3. Every recognized event citation corresponds to retrieved evidence.

#### Verified execution results

Model: `gpt-oss:20b` through Ollama.

Dataset: 151 synthetic security events.

Two consecutive full evaluation runs produced the following results.

| Metric | Result |
|---|---:|
| Total investigation cases | 3 |
| Passed cases | 3 |
| Failed cases | 0 |
| Correct verdicts | 3 |
| Verdict accuracy | 100% |
| Required evidence coverage | 13/13 |
| Missing expected evidence | 0 |
| Unsupported citations | 0 |

#### Negative testing

A simulated investigation report was constructed with the correct verdict, complete required evidence, and an additional fabricated event ID (`EVT-999999`).

The evaluator correctly rejected the investigation despite achieving 100% verdict accuracy and 100% required evidence coverage.

This behaviour is covered by the automated regression test
`test_unsupported_citation_fails_case`.

#### Automated test results

```powershell
python -m unittest discover -s tests -v
```

| Test category | Passed |
|---|---:|
| Event repository | 8 |
| Agent tools | 7 |
| Investigation evaluation | 4 |
| Total | 19 |

#### Current limitations

- Evaluation currently covers three predefined scenarios.
- Citation validation checks event retrieval and citation presence.
- Semantic accuracy of individual investigation claims requires additional validation.
- Investigation performance on unseen datasets remains unverified.

## Code-enforced mandatory correlation — 14 December 2026

Implemented a deterministic correlation policy to prevent premature
benign closure when required investigation evidence is incomplete.

### Implementation changes

- Created `src/correlation_policy.py`.
- Centralized verdict extraction and validation.
- Implemented mandatory correlation anchor detection.
- Implemented successful correlation verification.
- Added evidence deduplication across tool responses.
- Integrated verdict enforcement into `extract_final_report()`.
- Added database-level result truncation detection.
- Exposed truncation status through the correlation tool.
- Implemented fail-closed validation of truncation metadata.

### Enforcement logic

Python independently evaluates retrieved authentication events
to identify mandatory correlation anchors.

Two or more distinct failed authentication events followed by
a successful authentication within 15 minutes trigger mandatory
correlation when the host, username, and source IP match.

The policy requires a minimum correlation window of 5 minutes
before and 30 minutes after the successful authentication.

Incomplete mandatory correlation prevents benign closure.
Existing escalation decisions are preserved.

### Truncation detection

The repository retrieves one additional record beyond the
requested result limit to determine whether matching records
were excluded.

| Requested limit | Returned events | Truncated |
|---|---|---|
| 5 | 5 | Yes |
| 11 | 11 | No |
| 25 | 11 | No |
| 50 | 11 | No |

Truncated results and missing truncation metadata are rejected
when validating mandatory correlation completion.

### Regression testing

| Test scenario | Result |
|---|---|
| Missing correlation blocks benign closure | PASS |
| Insufficient correlation window blocks closure | PASS |
| Valid correlation permits benign verdict | PASS |
| Missing correlation preserves escalation | PASS |
| Truncated correlation blocks benign closure | PASS |

### Verified results

| Metric | Result |
|---|---:|
| Automated tests | 24/24 |
| Live evaluation cases | 3/3 |
| Verdict accuracy | 100% |
| Evidence coverage | 13/13 |
| Unsupported citations | 0 |

The full evaluation was repeated with GPT-OSS 20B after
enabling correlation enforcement and truncation detection.

All three existing evaluation scenarios retained their
expected verdicts and evidence coverage.

### Remaining limitations

- Correlation detection depends on retrieved evidence.
- Missing source telemetry cannot be independently established.
- Semantic accuracy of investigation claims requires further validation.
- Evaluation coverage remains limited to three predefined scenarios.

## Investigation failure handling — 15 December 2026

Implemented structured failure handling across model initialization,
agent execution, evidence retrieval, report validation, and automated
evaluation.

### Implementation changes

- Created `src/investigation_errors.py`.
- Introduced the `InvestigationError` exception class.
- Standardized technical failure responses.
- Preserved original exception causes for debugging.
- Added HTTP connection and inactivity timeouts.
- Implemented controlled recursion limit handling.
- Added database failure handling across all three investigation tools.
- Implemented evaluation failure isolation.
- Separated execution reliability from verdict accuracy.
- Added 13 automated regression tests.

### Controlled failure responses

Recognized technical failures produce a structured response containing
a status, error code, and descriptive message.

| Error code | Failure condition |
|---|---|
| MISSING_REPORT | Missing or empty investigation report |
| INVALID_VERDICT | Invalid or conflicting verdicts |
| MODEL_UNAVAILABLE | Connection failure during initialization |
| MODEL_NOT_FOUND | Configured model is missing |
| MODEL_CONNECTION_LOST | Connection failure during investigation |
| MODEL_TIMEOUT | Model request timeout |
| RECURSION_LIMIT | Agent execution step exhaustion |
| TOOL_FAILURE | Database access or query failure |

The investigation CLI writes controlled failures to stderr and
returns exit code 1.

Technical failures terminate the affected investigation without
producing a security verdict.

### Execution limits

| Control | Value |
|---|---:|
| Maximum agent execution steps | 10 |
| Connection timeout | 10 seconds |
| Read inactivity timeout | 120 seconds |
| Write timeout | 30 seconds |
| Connection pool timeout | 10 seconds |

Configured HTTP timeout values were verified through inspection
of mocked HTTP requests.

### Evaluation failure isolation

The evaluator now distinguishes between completed investigations
and technical execution failures.

A controlled failure in one investigation is recorded individually.
Remaining evaluation cases continue executing.

Verdict accuracy and evidence coverage are calculated across
completed investigations. Completion rate is calculated across
all attempted investigations.

### Failure injection verification

A simulated model timeout was introduced into CASE-002 while
CASE-001 and CASE-003 executed using the local GPT-OSS 20B model.

| Metric | Result |
|---|---:|
| Total cases | 3 |
| Completed cases | 2 |
| Technical failures | 1 |
| Completion rate | 66.67% |
| Verdict accuracy | 100% |
| Required evidence coverage | 100% |

CASE-003 completed successfully after the CASE-002 failure,
confirming evaluation continuity.

Database failures were also simulated across all three investigation
tools. A live agent investigation propagated the controlled tool
failure without issuing an investigation verdict.

### Automated regression tests

| Test category | Passed |
|---|---:|
| Event repository | 8 |
| Agent tools | 7 |
| Investigation evaluation | 7 |
| Correlation policy | 5 |
| Investigation errors | 10 |
| Total | 37 |

### Final live evaluation

The complete evaluation suite was executed without simulated
failures using GPT-OSS 20B through Ollama.

| Metric | Result |
|---|---:|
| Total cases | 3 |
| Completed cases | 3 |
| Technical failures | 0 |
| Completion rate | 100% |
| Passed cases | 3 |
| Verdict accuracy | 100% |
| Required evidence coverage | 13/13 |
| Missing expected evidence | 0 |
| Unsupported citations | 0 |

### Remaining limitations

- HTTP timeouts apply to individual request operations.
- A total investigation duration limit remains unimplemented.
- Some failure scenarios were verified through simulated exceptions.
- Unexpected exceptions may require additional handling.
- Evaluation coverage remains limited to three predefined scenarios.
- Persistent structured audit logging remains unimplemented.

## Next milestone

- Structured investigation audit logging.
- Investigation identifiers and execution timestamps.
- Tool execution records and durations.
- Original and policy-enforced verdict tracking.
- Technical failure logging.
- Expanded evaluation scenarios.
- Evidence-based claim validation.
- Automated continuous integration testing.