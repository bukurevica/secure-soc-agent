# AbI Secure SOC

AbI Secure SOC helps Tier 1 security operations center (SOC) analysts investigate synthetic events locally. An analyst can ask a question, inspect the events behind the answer and review how the agent used its tools.

A local Ollama model proposes a verdict. Python builds a timeline from retrieved records and checks mandatory correlation before saving the report. If the model proposes benign closure while a required host check is missing, the application returns `INSUFFICIENT_EVIDENCE` and names the missing anchors.

## What you can do

- **Investigate** through a Python CLI with three bounded, read-only event tools.
- **Queue investigations** through [Python job management](docs/investigation-jobs.md) with restart recovery, running-job cancellation and [execution limits](docs/execution-controls.md).
- **Review evidence** alongside the final report through a local FastAPI history service, even when Ollama is offline.
- **Monitor the agent** with eight rules over audit events. [Search alerts](docs/api.md#alert-list) and inspect lifecycle history through the local API.
- **Review an alert** with [opt-in status changes and analyst notes](docs/alert-lifecycle.md). A revision check prevents stale submissions.
- **View [dashboard metrics](docs/dashboard.md)** for current alert status, saved verdicts, investigation duration, evidence and tool use.
- **Evaluate reports** against labeled scenarios for escalation, benign closure and insufficient evidence.

For example, an analyst can review a suspicious sign-in and separately check whether the agent requested more records than its search limit allowed.

## Quick start

Use Python 3.11 or newer in the 3.x series. From a fresh checkout in Windows PowerShell, build the event database from the bundled JSON and run the automated suite. These steps require no model.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m src.build_database
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

The builder **replaces the local `security_events` table**. See [setup and model configuration](docs/setup.md) before rebuilding an existing database.

With Ollama installed and running locally, try the [synthetic sign-in scenario](docs/attack-scenario.md).

```powershell
ollama pull gpt-oss:20b
.\.venv\Scripts\python.exe -m src.investigation_agent "Investigate sign-ins from 203.0.113.45 on WS-104. Review follow-on host activity and cite event IDs."
```

Compare the report with the printed timeline. A successful investigation saves a snapshot. Run [audit processing](docs/detections.md) separately to check agent behavior.

**HTTP access** defaults to health only. To browse cases through the [local API](docs/api.md), configure an [isolated synthetic demo](docs/deployment-profiles.md#synthetic-demo) before building and running the example. The analyst profile validates individual identities at startup and currently serves only health over loopback HTTPS.

## Documentation

| Topic | Guide |
| --- | --- |
| Design and scope | [Architecture, source map and storage](docs/architecture.md) · [Trust boundaries, limitations and roadmap](docs/project-scope.md) |
| Investigations | [Tools, workflow and correlation policy](docs/investigation.md) · [Event and timeline fields](docs/event-schema.md) |
| Monitoring | [Audit telemetry and rules AI-001 to AI-008](docs/detections.md) · [Alert review, filtering and metrics](docs/alerts.md) |
| Protected API foundations | [Contracts and resource controls](docs/protected-api.md) and [security audit](docs/api-security-audit.md). Eight operations, including cancellation and result retrieval, run only in isolated tests. The supported server exposes no job routes. |
| Verification | [Tests and live evaluation](docs/testing.md) · [Worked evidence example](docs/attack-scenario.md) |

This is a local research prototype using synthetic data. Keep it on loopback. Demo reads are unauthenticated. HTTP writes are disabled by default and require a local bearer secret when enabled. Analysts retain responsibility for decisions and any response actions.
