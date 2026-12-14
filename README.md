# Secure SOC Investigation Agent

A controlled local AI agent that investigates synthetic security events using read-only tools and produces evidence-backed SOC reports.

The project demonstrates how an AI agent can assist a Tier 1 analyst without receiving direct database access, hidden labels, shell access, or unrestricted tools.

## Current capabilities

- Generates a reproducible dataset of 151 synthetic security events.
- Stores evaluation labels separately from agent-facing evidence.
- Loads events into a local SQLite database.
- Enforces read-only and parameterized database access.
- Exposes only approved LangChain investigation tools.
- Correlates activity around an anchor event by host and time.
- Uses a local `gpt-oss:20b` model through Ollama.
- Produces a tool-call audit and structured investigation report.
- Cites supporting event IDs.
- Enforces a maximum of ten results for ordinary agent searches.
- Supports automated evaluation across multiple investigation scenarios.
- Evaluates verdict accuracy and evidence coverage.
- Detects citations to events that were never retrieved.
- Generates aggregate evaluation metrics.
- Enforces mandatory correlation through deterministic Python logic.
- Detects truncated correlation results.
- Blocks premature benign closure when mandatory correlation is incomplete.
- Preserves escalation decisions when correlation is incomplete.
- Implements structured investigation failure handling.
- Enforces configurable HTTP connection and inactivity timeouts.
- Handles model availability and investigation tool failures.
- Handles agent execution step exhaustion.
- Isolates technical failures during automated evaluations.
- Measures investigation completion rates independently of verdict accuracy.
- Includes 37 automated tests covering repository access, tools, evaluation, correlation policies, and failure handling.

## Architecture

![Secure SOC Investigation Agent architecture](docs/assets/initial-architecture.png)

## Investigation flow

1. A Tier 1 analyst submits an investigation request.
2. The request is validated before reaching the agent.
3. The agent selects from approved read-only tools.
4. Tool inputs are validated and converted into parameterized queries.
5. Security events are treated as untrusted evidence.
6. Related host activity is correlated around relevant anchor events.
7. The agent produces an evidence-backed verdict and recommended action.
8. Tool calls are displayed as an audit trail.

## Verdicts

The agent must return exactly one of:

- `ESCALATE_TO_TIER_2`
- `CLOSE_AS_BENIGN`
- `INSUFFICIENT_EVIDENCE`

## Safety controls

- Synthetic data only.
- No company logs, credentials, or internal infrastructure data.
- No raw SQL access for the agent.
- SQLite connections are opened in read-only mode.
- Queries are parameterized.
- Search filters and result limits are enforced in code.
- No filesystem, shell, network, or write tools are exposed.
- Event fields are treated as untrusted data.
- Ground-truth labels are not exposed through agent tools.
- Tool calls and arguments are recorded for review.

## Project structure

```text
data/
  security_events.json
  ground_truth.json
  evaluation_cases.json

docs/
  assets/initial-architecture.png
  attack_scenario.md
  event_schema.md
  project_scope.md
  implementation.md

src/
  agent_tools.py
  build_database.py
  event_repository.py
  generate_events.py
  investigation_agent.py
  local_model.py
  evaluate_investigation.py
  correlation_policy.py
  investigation_errors.py

tests/
  test_agent_tools.py
  test_event_repository.py
  test_evaluate_investigation.py
  test_correlation_policy.py
  test_investigation_errors.py
```

The generated SQLite database is excluded from Git and can be rebuilt locally.

## Mandatory correlation enforcement

The investigation agent uses a deterministic Python policy to
validate mandatory correlation requirements before returning
the final investigation report.

The policy identifies repeated authentication failures followed
by a successful login within retrieved evidence.

| Policy parameter | Requirement |
|---|---|
| Minimum failed logons | 2 distinct events |
| Authentication window | 15 minutes |
| Matching entities | Host, username, source IP |
| Minimum pre-event correlation | 5 minutes |
| Minimum post-event correlation | 30 minutes |
| Truncated correlation results | Rejected |
| Missing truncation status | Rejected |

The policy validates successful tool execution, correlation
windows, anchor presence, and result truncation status.

| Model verdict | Incomplete mandatory correlation | Final verdict |
|---|---|---|
| CLOSE_AS_BENIGN | Yes | INSUFFICIENT_EVIDENCE |
| CLOSE_AS_BENIGN | No | CLOSE_AS_BENIGN |
| ESCALATE_TO_TIER_2 | Yes | ESCALATE_TO_TIER_2 |
| INSUFFICIENT_EVIDENCE | Yes | INSUFFICIENT_EVIDENCE |

When the policy blocks benign closure, the application generates
a replacement report identifying the missing correlation anchors
and recommending further investigation.

Enforcement depends on the evidence retrieved during the
investigation. Result truncation detection verifies whether
the configured row limit excluded matching records. Telemetry
availability and semantic evidence quality require additional
validation.

## Investigation failure handling

The agent distinguishes between insufficient investigation evidence
and technical execution failures.

Recognized technical failures produce structured error responses
and prevent the affected investigation from returning a verdict.

| Error code | Description |
|---|---|
| MISSING_REPORT | No usable investigation report was produced |
| INVALID_VERDICT | Invalid or conflicting investigation verdicts |
| MODEL_UNAVAILABLE | Local model service is unavailable |
| MODEL_NOT_FOUND | Configured model is not installed |
| MODEL_CONNECTION_LOST | Connection failure during investigation |
| MODEL_TIMEOUT | Model request timeout |
| RECURSION_LIMIT | Maximum agent execution steps exceeded |
| TOOL_FAILURE | Security event database access failure |

### Execution limits

| Control | Configured value |
|---|---:|
| Maximum agent execution steps | 10 |
| Connection timeout | 10 seconds |
| Read inactivity timeout | 120 seconds |
| Write timeout | 30 seconds |
| Connection pool timeout | 10 seconds |

HTTP timeouts apply to individual request operations.
A total investigation duration limit remains a future improvement.

### Evaluation failure isolation

The evaluation framework records controlled technical failures
individually and continues processing subsequent cases.

Completion rate measures execution reliability, while verdict
accuracy and evidence coverage are calculated across completed
investigations.

The failure isolation mechanism was verified by introducing a
simulated timeout into the second of three evaluation cases.
The third investigation completed successfully.

| Failure isolation metric | Result |
|---|---:|
| Total cases | 3 |
| Completed cases | 2 |
| Simulated technical failures | 1 |
| Completion rate | 66.67% |
| Verdict accuracy | 100% |
| Evidence coverage | 100% |

## Setup

Create and activate a virtual environment, then install the dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Generate the synthetic dataset and build the database:

```powershell
python .\src\generate_events.py
python .\src\build_database.py
```

Install Ollama separately and download the local model:

```powershell
ollama pull gpt-oss:20b
```

## Run an investigation

```powershell
python -m src.investigation_agent "Investigate activity from source IP 203.0.113.45 involving host WS-104. Determine whether it requires Tier 2 escalation and cite the supporting event IDs."
```

The output includes:

- The tools called by the agent.
- The arguments supplied to each tool.
- A verdict and confidence rating.
- A correlated timeline.
- Supporting event IDs.
- Evidence gaps.
- Recommended analyst actions.

## Run the evaluation

With Ollama running and the synthetic SQLite database built, execute:

```powershell
python -m src.evaluate_investigation
```

The evaluation harness runs three independent investigation scenarios.

| Case | Scenario | Expected verdict |
|---|---|---|
| CASE-001 | Compromised account investigation | ESCALATE_TO_TIER_2 |
| CASE-002 | Approved administrative activity | CLOSE_AS_BENIGN |
| CASE-003 | Incomplete authentication evidence | INSUFFICIENT_EVIDENCE |

Each investigation is evaluated against predefined ground truth.
Only the investigation request is supplied to the model.

An investigation passes when:

- The reported verdict matches the expected verdict.
- All required evidence was retrieved and cited.
- Every recognized event citation corresponds to a retrieved event.

### Verified evaluation results

| Metric | Result |
|---|---:|
| Total cases | 3 |
| Completed cases | 3 |
| Technical failures | 0 |
| Completion rate | 100% |
| Passed cases | 3 |
| Failed cases | 0 |
| Verdict accuracy | 100% |
| Evidence coverage | 100% |
| Missing expected events | 0 |
| Unsupported citations | 0 |

These results were obtained using GPT-OSS 20B through Ollama
on a controlled synthetic dataset of 151 security events.

The evaluation measures performance on these three predefined
scenarios. Broader reliability and generalization require additional
testing.

## Run the tests

```powershell
python -m unittest discover -s tests -v
```

Current result: 37 tests passing.

## Status

The local investigation and automated evaluation workflows are
operational.

- 151 synthetic security events.
- 3 investigation scenarios covering all supported verdicts.
- 37 automated tests passing.
- 100% verdict accuracy across the three evaluated scenarios.
- 100% required evidence coverage.
- Zero unretrieved event citations.

This project is a controlled research and portfolio prototype
using synthetic security data. Production incident response use
is outside its current scope.