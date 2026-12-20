# Worked example — the WS-104 sign-ins

[AbI Secure SOC](../README.md) · [Event schema](event_schema.md) · [Evaluation cases](testing.md#live-evaluation)

This example uses the bundled **synthetic dataset**. It shows how to reproduce the evidence for the first evaluation case without running a model or opening saved investigation history.

## Reproduce the lookup

After [building the event database](setup.md#prepare-the-event-database), run the following in PowerShell from the repository root. The two calls use the same tools registered with the agent.

```powershell
@'
from src.agent_tools import search_security_events, get_host_activity_around_event

search = search_security_events.invoke({"host": "WS-104", "src_ip": "203.0.113.45"})
window = get_host_activity_around_event.invoke({"event_id": "EVT-000050"})
assert search["ok"] and window["ok"]
ids = {e["event_id"] for e in search["events"] + window["events"]}
print(search["count"], window["count"], window["truncated"], len(ids))
'@ | .\.venv\Scripts\python.exe -
```

Expected output with the bundled export is `6 11 False 14`. The search finds six sign-in records. The default host window spans 10:06 through 10:41 UTC and returns eleven records. Three IDs overlap. The timeline therefore contains fourteen distinct events, including background activity.

## Read the evidence

All times below are UTC on 24 November 2026. The table highlights the scenario events from the [fixture](../data/security_events.json). The [answer key](../data/ground_truth.json) groups them for evaluation.

| Time | Project event IDs | Source code | Observation |
| --- | --- | --- | --- |
| 10:00–10:08 | `EVT-000042`, `EVT-000044`, `EVT-000046`, `EVT-000048`, `EVT-000049` | `4625` | Five failed logons share a host, account and source IP. |
| 10:11 | `EVT-000050` | `4624` | Successful logon for the same combination. This is the required anchor. |
| 10:14 | `EVT-000051` | `1` | The parent of the new PowerShell process is `WINWORD.EXE`. |
| 10:15 | `EVT-000054` | `4104` | The script-block record describes an encoded command. The synthetic payload is redacted. |
| 10:17 | `EVT-000056` | `22` | The DNS record names PowerShell and the query for `cdn-sync.example`. |
| 10:18 | `EVT-000058` | `3` | PowerShell connects to `198.51.100.23` over HTTPS. |
| 10:23 | `EVT-000062` | `4697` | The host records installation of the SyncAgent service. |

The initial search supplies the first three failures, which fall outside the host window. The two later failures are inside it. Those two and the successful sign-in already meet the [mandatory correlation threshold](investigation.md#mandatory-correlation).

At 10:15, `EVT-000052` is a separate failed logon from another address. Its source code is `4625`. Citing that ID for script execution would be incorrect even though the timestamp matches `EVT-000054`. The host window also includes background events `EVT-000060` and `EVT-000061`.

## Analyst interpretation

The expected verdict is `ESCALATE_TO_TIER_2`. The combination of sign-ins, process ancestry and follow-on activity warrants review. The records alone do not prove who initiated the activity, that all records share a logon session or that the DNS query resolved to the observed destination.

This expected verdict belongs to the evaluation fixture. A live run can retrieve different evidence or reach a different conclusion. A policy alert such as AI-001 would require a separate matching [agent audit event](detections.md#rule-reference).
