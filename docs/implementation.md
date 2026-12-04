# Implementation record

This record covers the local prototype through the 3 December 2026 milestone. [Baseline commit `84a891c`](https://github.com/bukurevica/secure-soc-agent/commit/84a891c6a4540e0c84614a469dee67bf74cfc88c).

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

The prompt and tool results mark log fields as untrusted evidence. The prompt asks the model to correlate around a successful logon after repeated failures, cite event IDs, and use a specific report format. The application registers only the approved tools, and Python enforces query limits. Correlation decisions, citation accuracy, and report format currently depend on the model following the prompt. The CLI prints requested tool names and arguments before extracting the final report. [System prompt and report extraction](../src/investigation_agent.py).

## What changed during the demo

- The first run found failed logons and a successful logon on `WS-104` and returned `CLOSE_AS_BENIGN` before retrieving host activity after the logon. We added the anchor-based correlation tool and instructed the model to use it for this pattern.
- The trace showed both calls in a run that ended with a missing-report error. The successful correlated run used a 16,384-token context, a 4,096-token generation limit, and low reasoning effort. [Model settings](../src/local_model.py).
- The model asked for 50 rows in an ordinary search. We added the 10-result cap to the Python tool and tested a 50-row request against it. The trace shows the requested value, and the tool response shows the applied limit. The tool's description still advertises the repository's 50-row ceiling. [Search tool](../src/agent_tools.py).

## Verification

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

The WS-104 evaluator runs the agent, then reads the answer key and prints a JSON score. It checks the verdict, counts expected events that were both retrieved and cited, and flags citations absent from the tool results.

The verified live run matched `ESCALATE_TO_TIER_2`, covered 11 of 11 expected events, and had zero unretrieved citations. Three evaluator tests cover Unicode hyphens in event IDs, citations without a matching tool result, and incorrect verdicts. All 18 tests passed.

## Next milestone

Add labeled benign and insufficient-evidence cases to test how the agent handles all three verdicts.
