# Local deployment profiles

[AbI Secure SOC](../README.md) · [Setup](setup.md) · [Demo API](api.md) · [Queue upgrade](investigation-jobs.md#upgrading-the-legacy-job-schema)

The [application factory](../src/api.py) selects a profile from trusted process settings once. Requests cannot change it. Start with a fresh shell. Stop older servers and remove their access to protected files before cutover.

| `ABI_API_PROFILE` | Startup requirements | Registered operations |
| --- | --- | --- |
| Unset | Leave storage and registry settings unset | Only `GET /api/v1/health` |
| `analyst` | Marked analyst root, validated registry and direct loopback TLS via the launcher | Only health. No job, history, metric or alert routes |
| `legacy_demo` | Separate marked demo root, synthetic data only, no registry | Eight public GET operations including health and two opt-in alert writes |

An empty or unknown profile, missing required storage or incompatible registry settings fail startup. There is no fallback to anonymous history. Health reports process liveness. After startup it makes no storage or inference calls. A working health check says nothing about database readiness, user access or the worker.

## Storage boundary

1. Use separate local OS accounts for the analyst installation and the demo. Give each account access only to its own private directory, locks, logs, databases and backups. Protect parent directories against renaming or replacement. Restrict registry and private key access to the API operator and service identity. Never give the demo account access to protected files.
2. Create an empty, private local directory outside the checkout per installation. On Windows set and inspect NTFS ACLs, including inherited permissions, before use. The application does not verify Windows ACLs. On POSIX use the service owner, directory mode `0700`, private file mode `0600` and umask `077`. Selected directories and external input files must be owner-only. Use a separate safe location for verifier and TLS files.
3. [Provision](../src/deployment.py) each new root once. An exclusive marker records the profile and a random installation UUID in the root, `data` and `logs`. Never relabel, share or nest installations. Do not reuse a demo root for an analyst deployment. Use absolute, canonical paths without symlinks, junctions, reparse points or hard-linked files.
4. Use identical profile and root settings in the launcher, worker and all local data commands for that installation. The builder still reads the bundled synthetic JSON. Without deployment settings, standalone CLI and test commands retain checkout-relative storage. The unconfigured web service cannot read those files.

The application pins a request to its startup installation. Storage checks cover the marker set, the API lock and regular files in both data directories, including SQLite sidecars, worker coordination files and log locks. A future API security log belongs under the same private `logs` directory. Legacy history and investigation metrics also check the expected unversioned or v2 schema inside the read transaction. A v3 database or a spoofed version with unexpected objects fails closed.

These controls address configuration errors and ordinary file aliases. They cannot prevent a privileged operator from copying files, replacing markers, manipulating mounts or racing filesystem checks. Avoid network shares, bind mounts and untrusted writers. Protect direct Python and SQLite access independently. An old process with permission to read private files bypasses HTTP controls.

## Synthetic demo

In a clean PowerShell session choose an existing empty directory with the permissions above. Provision once, then initialize only the disposable data needed for the demo.

```powershell
$env:ABI_API_PROFILE = "legacy_demo"
$env:ABI_STORAGE_ROOT = Read-Host "Absolute private demo directory"
.\.venv\Scripts\python.exe -m src.deployment legacy_demo $env:ABI_STORAGE_ROOT
.\.venv\Scripts\python.exe -m src.build_database
.\.venv\Scripts\python.exe -m src.job_repository --prepare-queue
.\.venv\Scripts\python.exe -m src.api_server
```

Check each command before continuing. The builder replaces the synthetic event table. Queue preparation also creates empty history on fresh storage. To populate history use the [CLI](setup.md) in the same deployment. To populate alert storage process a [synthetic audit log](detections.md#process-the-audit-log). For subsequent launches set the same profile and root and start only the launcher. Never send analyst credentials to the demo. Its [shared alert gate](alert-lifecycle.md) is independent of individual identities.

## Analyst setup

Use a different account and directory. Leave `ABI_ALERT_WRITES` and `ABI_ALERT_WRITE_TOKEN` absent, even when disabled. The launcher requires a trusted certificate valid for the loopback IP and its separate private key. Verify trust and hostname on the client. Do not disable certificate checks.

```powershell
$env:ABI_API_PROFILE = "analyst"
$env:ABI_STORAGE_ROOT = Read-Host "Absolute private analyst directory"
.\.venv\Scripts\python.exe -m src.deployment analyst $env:ABI_STORAGE_ROOT
$env:ABI_PRINCIPALS_FILE = Read-Host "Absolute private verifier registry path"
$env:ABI_TLS_CERT = Read-Host "Absolute loopback certificate path"
$env:ABI_TLS_KEY = Read-Host "Absolute private key path"
.\.venv\Scripts\python.exe -m src.api_server
```

Provision only on the first run. Prepare [v3 job storage offline](investigation-jobs.md#upgrading-the-legacy-job-schema) before starting a worker. Starting the API does not perform that upgrade.

Use only the [supported launcher](../src/api_server.py). It binds `127.0.0.1:8000` with one worker, no reload, no proxy header trust and no access log. An installation lock excludes a second cooperating launcher. Custom ASGI launches bypass launcher checks. Analyst middleware requires HTTPS, a literal loopback Host, loopback server and peer addresses and no forwarding headers. Test `https://127.0.0.1:8000/api/v1/health` without a credential. Keep proxies, request traces and browser credential storage disabled.

## Individual credentials

The [example registry](examples/principals.example.json) contains disabled, deliberately invalid placeholders. Keep the real UTF-8 JSON outside source control and all installation roots. The [validator](../src/api_auth.py) permits at most 64 KiB, 1–64 unique canonical lowercase UUID4 principals and one or two unique verifier entries per principal. Exact keys and JSON booleans are required. Duplicate keys, permissions, identities or verifiers invalidate the registry, including disabled entries.

- Use a permanent UUID per person. Never reuse it. An empty permission list grants nothing. Any nonempty set must include `jobs:read`. The only additional grants are `jobs:submit`, `jobs:cancel` and `results:read`. None activates an endpoint.
- Provision each bearer independently from 32 OS-generated random bytes encoded as 64 lowercase hexadecimal characters. Entropy is an operator responsibility. Deliver privately once. Store only the lowercase SHA-256 hex digest of the ASCII bytes `abi-job-credential-v1`, one zero byte and the ASCII token, in that order. Never store the token in JSON, URLs, logs or command lines.
- The dependency accepts exactly one Authorization header with a case-insensitive Bearer scheme, ASCII spaces and one exact token. It compares a valid candidate against every verifier with `compare_digest`. Exactly one enabled credential on an enabled principal yields an immutable identity. Invalid credentials give a generic 401 with a Bearer challenge. Transport violations and denied permissions give a generic 403. These checks are exercised directly until protected routes are approved.
- To rotate, add a second verifier to the same principal and restart, verify access in a controlled dependency test, then remove the old verifier and restart again. For compromise, stop the API immediately, revoke the credential or disable the principal, restart and confirm rejection. The registry is read once. Disabling access does not cancel queued work.

## Future security audit requirements

Phase 5C.4 must bound audit lock acquisition, return a controlled timeout and refuse a protected action when its required pre-action audit cannot be recorded. Provide sanitized degraded-audit diagnostics without tokens, prompts, case data, paths or exception text. Preserve committed database outcomes if later audit writes fail.

Define an emergency cancellation procedure restricted to a trusted local operator with access to the correct installation. Verify the target job locally, use the existing cooperative cancellation mechanism and independently record and confirm the outcome. Never bypass ownership by editing SQL or opening anonymous HTTP access. After restoring audit availability, reconcile durable transitions with recorded events and operator records, document gaps and verify readiness before reopening ingress. The API security audit subsystem and recovery tooling remain planned work.
