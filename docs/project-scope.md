# AbI Secure SOC scope and trust boundaries

[Overview](../README.md) · [Architecture](architecture.md) · [Testing and evaluation](testing.md)

AbI Secure SOC explores how a Tier 1 analyst can verify a model's investigation against retrieved synthetic evidence and review controls applied to the agent. The analyst decides what to do next. The project has no production log connectors, containment tools or account-management actions.

## Implemented capabilities

| Analyst task | Available interface |
| --- | --- |
| Ask a question about the bundled events and inspect the proposed analysis alongside a deterministic timeline | [Investigation CLI](investigation.md) |
| Submit, inspect and cancel queued or running jobs under [execution controls](execution-controls.md) | [Python jobs and local worker](investigation-jobs.md) |
| Retrieve persisted reports, verdicts and evidence without running inference | [Local history API](api.md) and [Python repository](architecture.md#investigation-snapshots) |
| Detect policy overrides, retrieval issues, tool failures and invalid results | [Batch audit processor](detections.md) |
| Search alerts and inspect individual alerts and lifecycle history | [Local alert API](api.md#alert-list) and [alert repository](alerts.md) |
| Read current alert and saved investigation statistics | [Dashboard metrics API](dashboard.md) and Python repositories |
| Add notes and change alert status | [Python repository](alerts.md#status-transitions) or [opt-in local HTTP writes](alert-lifecycle.md) |
| Compare reports to predefined expected answers | [Evaluation harness](testing.md#live-evaluation) |

An investigation verdict describes the endpoint evidence. An agent alert describes an observed control or behavior. Closing an alert changes its lifecycle history and leaves saved verdicts alone.

## Trust boundaries

| Boundary | Current control | Remaining responsibility |
| --- | --- | --- |
| Analyst to agent | The CLI and queue trim input and limit its length. The prompt describes permitted behavior. | Use synthetic requests. Prompt instructions alone cannot establish safe model behavior. |
| Queue to worker | A process lock, conditional updates and a unique running slot coordinate local workers. Terminal updates clear the request. | Keep the queue on trusted local storage. Protect active plaintext requests, retained hashes, SQLite sidecars and backups. Direct CLI execution uses a separate path. |
| Agent to evidence | Only three registered read-only tools accept bounded lookups. The event repository selects fixed fields and binds query values. | Treat retrieved strings as untrusted. There is no general SQL, shell, arbitrary file or network tool in this registry. |
| Application to model | The configured Ollama client receives the request and tool results. Answer keys are outside the event export and approved tools. | Verify the local host configuration. File separation does not provide operating-system isolation. |
| Model to analyst | Python validates retained events and the verdict, enforces mandatory correlation and builds a separate timeline. | Check citations, conclusions and evidence gaps. Treat generated output as text and ignore embedded instructions. |
| Application to disk | Structured audit metadata is allowlisted. History stores selected fields, while the report remains free text. | Protect databases, logs, notes and terminal output. The repository provides no application-level encryption, tamper detection or general archival policy. |
| Analyst HTTP | The [profile and registry](deployment-profiles.md) require isolated storage, individual verifiers and loopback HTTPS. Only health is registered. | Protect local accounts, storage roots, TLS keys and the verifier file. Restart after registry changes. |
| Demo HTTP reads | Read-only queries, typed responses, bounded pages, handled errors and `Cache-Control: no-store` limit the interface. | Keep the service on loopback. Local clients can read reports and analyst notes without credentials. Display these as untrusted text and avoid storing secrets. |
| Demo HTTP alert writes | Disabled by default. A shared bearer secret, strict JSON and a matching alert revision are required. Updates and history append together. | Protect the process environment. The shared key grants both operations without identifying the analyst. File access and direct Python calls bypass HTTP authorization. |
| Audit log to alerts | The loader checks record structure. Rules validate their trigger fields. Stable IDs suppress duplicate inserts. | Protect the source log. Replaying an edited log cannot establish its authenticity or recover missing events. |

## Known limitations

- **Evidence coverage.** Required anchors depend on retrieved events. A narrow search can miss the pattern. Ordinary search omits the truncation flag. The model can produce unsupported explanations even if a report passes structural checks.
- **Validation differences.** The event builder checks the field set, while timeline validation applies stricter rules. Event search uses timestamp text. The supplied export uses consistent UTC timestamps.
- **Observability.** Tool telemetry is written at execution time. An abrupt exit may leave a request without its outcome. The audit trail preserves the original proposed verdict on override. An analyst reviewing AI-001 cannot recover the original model narrative from the saved case.
- **Reliability.** The cooperative deadline cannot forcibly terminate a blocked call. Separate database and log writes can diverge on failure. The batch processor reads the whole log into memory.
- **Deployment.** No authenticated multi-user workflow or frontend is implemented. The queue assumes local filesystem locks. A hung process can hold its slot indefinitely. Representative throughput and real telemetry remain unverified.

## Planned work

These items describe future development. They are outside the current interfaces.

1. Measure [alert query costs](alerts.md#query-costs) and [dashboard scans](dashboard.md#storage-and-limits) under representative concurrent workloads before adding indexes or changing pagination.
2. Add sanitized internal diagnostics for API failures and improve detection and recovery of [corrupted stored records](api.md#invalid-stored-timestamps). Preserve strict validation and generic client errors. Keep case content, SQL and paths out of diagnostics.
3. Evaluate supervised process isolation and server-side termination semantics if strict resource cutoffs become necessary. Measure overhead and verify worker ownership before adopting that design.
4. Keep the [eight isolated operations](protected-api.md#isolated-http-operations) out of normal deployments until the [transport release requirement](protected-api.md#transport-limitations) is resolved and activation is independently approved. Verify raw transport limits and measure snapshot validation with representative reports and concurrent readers before release.
5. After backend readiness and explicit approval, build the **AbI Secure SOC** dashboard and evidence workbench with React, TypeScript and Vite. The selected Angular logo is the italic AbI mark with a blue I. The planned interface uses navy panels, blue accents, a collapsible sidebar and citations linked to event details.
6. Add claim-level evidence validation to check whether cited events support each factual claim. Expand evaluation scenarios and test failure recovery. Measure performance before choosing new infrastructure.
7. Replace the shared demo alert bearer dependency with authenticated user identities and role-based access control (RBAC). Bind lifecycle actions to analysts and review read access, transport protection, data handling and isolation before any network deployment.

The current implementation is a local synthetic-data prototype. It offers no production readiness or scaling guarantee.
