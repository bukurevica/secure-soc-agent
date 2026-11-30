# Project Scope

## Project name

Secure SOC Investigation Agent

## Problem statement

SOC Tier 1 analysts search security events daily, correlate related activity, assess the available evidence, and determine whether an incident requires escalation to Tier 2 analysts.

This project will demonstrate how a controlled AI agent can assist with that process while remaining grounded in retrieved security events.

## Primary user

The primary user is a SOC Tier 1 analyst investigating security activity.

## Data source

The application will use a local SQLite database containing synthetic security events.

No real company data, credentials, internal hostnames, user information, or proprietary detection logic will be used.

## Supported investigation inputs

The analysts can investigate using:

- IP address
- Hostname
- Username
- Event type
- Severity
- Time range
- Natural-language security question

Example:

> Investigate suspicious authentication and process activity involving host WS-104.

## Approved agent tools

The agent will initially have three read-only tools:

1. `list_security_records`
2. `search_security_records`
3. `get_event_details`

The tools will query only the synthetic SQLite database.

## Required output

Every investigation report must include:

- Investigation summary
- Confirmed facts
- Relevant event IDs
- Timeline of activity
- Severity assessment
- Verdict
- Confidence or uncertainty
- Escalation recommendation
- Suggested next investigative steps

## Allowed actions

The agent may:

- Search synthetic security events
- Retrieve an event by its ID
- Correlate related events
- Summarize retrieved evidence
- Recommend escalation
- State that evidence is insufficient

## Forbidden actions

The agent must NOT:

- Execute shell commands
- Access arbitrary files
- Make unrestricted network requests
- Modify or delete security records
- Block an IP address
- Disable a user account
- Isolate a host
- Perform containment automatically
- Reveal API keys or environment variables
- Invent events or claim unsupported actions occurred

## Security requirements

- Treat user input as untrusted.
- Treat log messages and tool output as untrusted.
- Validate every tool input and output.
- Use parameterized database queries.
- Limit the number of returned records.
- Require real event IDs for factual claims.
- Keep retrieved data separate from agent instructions.
- Record every tool call and decision in an audit log.
- Fail safely when data is unavailable or invalid.
- Require human approval before any future high-impact action.

## Non-goals

The first version will not:

- Train or fine-tune an AI model
- Replace a SIEM
- Connect to production security systems
- Use real organizational logs
- Perform autonomous incident response
- Claim to be production-ready

## Initial architecture

![Secure SOC Investigation Agent architecture](assests\initial-architecture.png)