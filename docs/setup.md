# Local setup

[AbI Secure SOC](../README.md) · [Architecture](architecture.md) · [Test guide](testing.md)

Run the examples from the repository root in Windows PowerShell. Commands use the virtual environment directly, so activation is optional.

Run tests in a clean shell without deployment settings. HTTP examples beyond liveness require an isolated [legacy_demo installation](deployment-profiles.md#synthetic-demo). Set its profile and storage root before running the builder, CLI, worker or processor for the demo. The analyst profile exposes only [HTTPS health](deployment-profiles.md#analyst-setup).

| Task | Local prerequisites |
| --- | --- |
| Run the full automated suite or the [evidence example](attack-scenario.md) | Python dependencies and the built synthetic event database |
| Run a CLI investigation or live evaluation | The same setup plus local Ollama and `gpt-oss:20b` |
| Submit or run [investigation jobs](investigation-jobs.md) | Prepare storage offline before submission or worker startup. The worker verifies the schema. For an existing queue, [prepare the schema upgrade](investigation-jobs.md#upgrading-the-legacy-job-schema) first. Processing queued work requires the same event database and model as the CLI. |
| Check [API health](api.md) | Python dependencies only |
| Read [dashboard metrics](dashboard.md) | Only the corresponding initialized database is required for each route. Start the [loopback server](api.md#start-on-loopback) without Ollama. |
| Read saved cases | An initialized investigation database. No running model is required. |
| [Process agent alerts](detections.md) | An existing investigation audit log. The processor initializes alert storage. |
| [Search alerts and read lifecycle history](api.md#alert-list) | An initialized `data/alerts.db`. No running model, audit processor or investigation database is required. |
| [Change status or submit a note](alert-lifecycle.md) | Existing alert storage and an explicitly enabled local write session. Follow the [PowerShell example](alert-lifecycle.md#powershell-example) for temporary secret generation. |

## Python environment

Use Python 3.11 or newer in the 3.x series. The pinned FastAPI, Uvicorn and LangChain packages require at least 3.11. The local verification environment used 64-bit Python 3.14.3. Compatibility across all Python releases has not been tested.

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

[requirements.txt](../requirements.txt) pins LangChain, LangGraph and the Ollama integration for agent execution, plus FastAPI, Uvicorn and Pydantic for HTTP and validation. The model client uses `httpx` for timeout configuration and exception handling. TestClient uses `httpx2`. Both packages are pinned directly. SQLite uses the Python standard library. The manifest does not lock the full transitive dependency tree.

## Prepare the event database

A checkout already includes [synthetic events](../data/security_events.json), the [answer key](../data/ground_truth.json) and [evaluation cases](../data/evaluation_cases.json). For a fresh setup, run the builder once.

```powershell
.\.venv\Scripts\python.exe -m src.build_database
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

The [builder](../src/build_database.py) **drops and recreates the `security_events` table** in `data/security_events.db`. Use it only for replaceable synthetic fixtures. It does not initialize investigation or alert history.

Optional regeneration with `.\.venv\Scripts\python.exe -m src.generate_events` overwrites both the event export and the answer key. It uses a fixed seed. Review those files and the separate evaluation cases before rebuilding. Changes to event order can change the IDs used by tests and evaluation.

## Local inference

Install the Ollama application separately for live investigations. Use the local application service, or start it with `ollama serve` in another terminal if it is stopped. Keep the service on loopback. The client uses the Ollama host configuration, which defaults to `127.0.0.1:11434`. Check for an `OLLAMA_HOST` override before sending any requests. The project does not force a particular host in the model constructor.

```powershell
ollama list
ollama pull gpt-oss:20b
ollama show gpt-oss:20b
```

Skip the pull if the configured model is already installed. Downloading the model requires registry access. Allow enough disk space and memory for the model and context. The repository defines no measured RAM, VRAM, GPU or latency requirement.

[Model configuration](../src/local_model.py) passes these values to `ChatOllama`.

| Setting | Value |
| --- | --- |
| Model | `gpt-oss:20b` with validation at initialization |
| Temperature and reasoning | `0` and `low` |
| Context and generation limit | `num_ctx=16384` and `num_predict=4096` |
| HTTP timeouts in seconds | Connect 10, read 120, write 30, connection pool 10 |

These timeouts apply to HTTP operations. The separate [600-second investigation deadline](execution-controls.md) prevents authorization of late results. Blocking calls may continue beyond the cutoff. Temperature zero does not establish repeatable verdicts.

## First investigation

```powershell
.\.venv\Scripts\python.exe -m src.investigation_agent "Investigate event EVT-000043 and surrounding host activity. Cite the evidence for your verdict."
```

On success, the CLI prints the investigation ID, requested tool names and arguments, a timeline, the final report and duration. Compare event IDs with the [underlying records](event-schema.md). Treat terminal output as sensitive and untrusted. Do not copy it into operational logs.

The CLI appends audit events during execution and saves a completed investigation after validation. To inspect the results, use the [Python repository](architecture.md#investigation-snapshots) or the [history API](api.md) for a case created in demo storage. Run the [alert processor](detections.md#process-the-audit-log) separately.

## Common setup problems

| Symptom | Check |
| --- | --- |
| Tool or event repository tests cannot find the database | Build the synthetic event table from the bundled JSON. |
| `MODEL_UNAVAILABLE` or `MODEL_NOT_FOUND` | Verify that the local service is running, the client points to it and `ollama list` includes the exact tag. |
| `MODEL_TIMEOUT` | Check local resources and model responsiveness. The failure is technical and carries no verdict. |
| Health responds but investigations return HTTP 503 | Check for an existing readable investigation database and schema. A successful CLI run or explicit job setup initializes them. A damaged snapshot can also cause 503. |
| Alerts return HTTP 503 | Check that [audit processing](detections.md#process-the-audit-log) has initialized readable tables. [Incompatible legacy IDs](alerts.md#legacy-records) and malformed creation times can also fail searches. GET requests never create or repair storage. |
| The alert processor reports a missing log | Run the investigation CLI or submit a synthetic job first. The evaluator does not generate the CLI audit trail. |
| One dashboard returns 503 | Check that endpoint's database, table and [metric inputs](dashboard.md#storage-and-limits). An initialized empty table returns 200. The other dashboard uses independent storage. |
| A lifecycle write fails | 403 indicates disabled or unsafe configuration. For 401 check bearer authorization without printing it. For 428 or 412 reread detail and review history. See [errors and retries](alert-lifecycle.md#errors-and-retries). |
