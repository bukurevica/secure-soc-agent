# Initial Attack Scenario

## Scenario summary

A workstation account is targeted through repeated remote logon attempts. One attempt succeeds, followed by suspicious PowerShell execution, DNS activity, an outbound connection, and persistence through a newly installed service.

The investigation agent should correlate the events and recommend escalation to Tier 2.

## Entities

- Host: `WS-104`
- User: `a.hassan`
- Attacker source IP: `203.0.113.45`
- Suspicious destination IP: `198.51.100.23`
- Suspicious domain: `cdn-sync.example`

The IP ranges and domain are reserved for documentation and synthetic testing.

## Malicious sequence

1. Multiple failed logons target `a.hassan` on `WS-104`.
2. A successful logon occurs from the same source IP.
3. `winword.exe` launches `powershell.exe`.
4. PowerShell executes an encoded command.
5. The host queries `cdn-sync.example`.
6. The host connects to `198.51.100.23` over HTTPS.
7. A new Windows service is installed.

## Benign comparison activity

The dataset must also contain:

- Normal successful employee logons
- Occasional mistyped-password failures
- Approved administrator PowerShell activity
- Normal software-update DNS queries
- Normal HTTPS connections
- Legitimate service installations

## Expected investigation result

The complete sequence should be classified as suspicious and escalated to Tier 2.

Individual events must not automatically prove malicious activity. The conclusion should depend on correlating the full sequence.

## Safety

This scenario is entirely synthetic and contains no real organizational information.