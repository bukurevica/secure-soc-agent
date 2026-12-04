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
- Includes 18 automated repository and tool tests.

## Architecture

![Secure SOC Investigation Agent architecture](\docs\assests\initial-architecture.png)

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

docs/
  assets/initial-architecture.png
  attack_scenario.md
  event_schema.md
  project_scope.md

src/
  agent_tools.py
  build_database.py
  event_repository.py
  generate_events.py
  investigation_agent.py
  local_model.py

tests/
  test_agent_tools.py
  test_event_repository.py
```

The generated SQLite database is excluded from Git and can be rebuilt locally.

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

With Ollama running and the synthetic SQLite database built, run this from the repository root.

```powershell
python -m src.evaluate_investigation
```

The evaluator runs the WS-104 investigation, then reads `data/ground_truth.json` to score the report. The JSON output shows whether the verdict matched, how many expected events were both retrieved and cited, and any citations that the tools did not return.

The verified local run matched `ESCALATE_TO_TIER_2`, covered all 11 expected events, and had zero unretrieved citations.

## Run the tests

```powershell
python -m unittest discover -s tests -v
```

Current result: 18 tests passing.

## Status

The local evidence-backed investigation workflow is operational.

This remains a controlled portfolio prototype using synthetic data and is not intended for production incident response.