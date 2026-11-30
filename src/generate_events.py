from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"

EVENTS_FILE = DATA_DIR / "security_events.json"
GROUND_TRUTH_FILE = DATA_DIR / "ground_truth.json"

# Fixed seed means every run generates the same dataset.
RNG = random.Random(42)

# Starting point for our synthetic investigation timeline.
START_TIME = datetime(2026, 11, 24, 8, 0, tzinfo=timezone.utc)

events: list[dict[str, Any]] = []


def timestamp_at(minutes: int, seconds: int = 0) -> str:
    """Return a UTC ISO 8601 timestamp after the specified offset."""
    value = START_TIME + timedelta(minutes=minutes, seconds=seconds)
    return value.isoformat().replace("+00:00", "Z")


def add_event(
    *,
    minutes: int,
    source: str,
    source_event_id: str,
    event_type: str,
    severity: str,
    host: str,
    message: str,
    user: str | None = None,
    src_ip: str | None = None,
    dest_ip: str | None = None,
    process_name: str | None = None,
    parent_process_name: str | None = None,
    command_line: str | None = None,
    action: str | None = None,
    outcome: str = "unknown",
    malicious: bool = False,
    scenario_step: str | None = None,
) -> None:
    """Add one synthetic security event using the approved schema."""
    events.append(
        {
            "timestamp": timestamp_at(minutes),
            "source": source,
            "source_event_id": source_event_id,
            "event_type": event_type,
            "severity": severity,
            "host": host,
            "user": user,
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "process_name": process_name,
            "parent_process_name": parent_process_name,
            "command_line": command_line,
            "action": action,
            "outcome": outcome,
            "message": message,
            "_malicious": malicious,
            "_scenario_step": scenario_step,
        }
    )
def generate_benign_events(count: int = 140) -> None:
    """Generate normal activity and harmless security noise."""

    endpoints = [
        ("WS-101", "m.ali", "10.20.10.21"),
        ("WS-102", "s.khan", "10.20.10.22"),
        ("WS-103", "j.smith", "10.20.10.23"),
        ("WS-104", "a.hassan", "10.20.10.24"),
        ("WS-105", "l.ahmed", "10.20.10.25"),
    ]

    internal_login_sources = [
        "10.20.30.11",
        "10.20.30.12",
        "10.20.30.13",
    ]

    processes = [
        (
            "chrome.exe",
            "explorer.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ),
        (
            "outlook.exe",
            "explorer.exe",
            r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
        ),
        (
            "svchost.exe",
            "services.exe",
            r"C:\Windows\System32\svchost.exe -k netsvcs",
        ),
        (
            "wuauclt.exe",
            "svchost.exe",
            r"C:\Windows\System32\wuauclt.exe /RunUpdate",
        ),
    ]

    benign_domains = [
        "updates.corp.example",
        "portal.corp.example",
        "files.corp.example",
        "time.corp.example",
    ]

    benign_destinations = [
        "192.0.2.10",
        "192.0.2.20",
        "198.51.100.10",
    ]

    activity_types = [
        "successful_logon",
        "failed_logon",
        "process_creation",
        "dns_query",
        "network_connection",
        "approved_powershell",
        "approved_service",
    ]

    activity_weights = [28, 15, 25, 14, 10, 6, 2]

    for _ in range(count):
        minutes = RNG.randint(0, 479)
        host, user, host_ip = RNG.choice(endpoints)

        activity = RNG.choices(
            activity_types,
            weights=activity_weights,
            k=1,
        )[0]

        if activity == "successful_logon":
            source_ip = RNG.choice(internal_login_sources)

            add_event(
                minutes=minutes,
                source="windows_security",
                source_event_id="4624",
                event_type="authentication",
                severity="informational",
                host=host,
                user=user,
                src_ip=source_ip,
                dest_ip=host_ip,
                action="logon",
                outcome="success",
                message=(
                    f"Successful network logon for {user} "
                    f"from approved internal address {source_ip}."
                ),
            )

        elif activity == "failed_logon":
            source_ip = RNG.choice(internal_login_sources)

            add_event(
                minutes=minutes,
                source="windows_security",
                source_event_id="4625",
                event_type="authentication",
                severity="low",
                host=host,
                user=user,
                src_ip=source_ip,
                dest_ip=host_ip,
                action="logon",
                outcome="failure",
                message=(
                    f"Failed logon for {user} from internal address "
                    f"{source_ip}; incorrect password."
                ),
            )

        elif activity == "process_creation":
            process_name, parent_name, command_line = RNG.choice(processes)

            add_event(
                minutes=minutes,
                source="sysmon",
                source_event_id="1",
                event_type="process_creation",
                severity="informational",
                host=host,
                user=user,
                process_name=process_name,
                parent_process_name=parent_name,
                command_line=command_line,
                action="create_process",
                outcome="success",
                message=(
                    f"Process {process_name} was created by "
                    f"{parent_name} on {host}."
                ),
            )

        elif activity == "dns_query":
            domain = RNG.choice(benign_domains)

            add_event(
                minutes=minutes,
                source="dns",
                source_event_id="3008",
                event_type="dns_query",
                severity="informational",
                host=host,
                user=user,
                src_ip=host_ip,
                dest_ip="10.20.1.53",
                process_name="chrome.exe",
                action="query",
                outcome="success",
                message=f"DNS query for approved domain {domain}.",
            )

        elif activity == "network_connection":
            destination = RNG.choice(benign_destinations)

            add_event(
                minutes=minutes,
                source="sysmon",
                source_event_id="3",
                event_type="network_connection",
                severity="informational",
                host=host,
                user=user,
                src_ip=host_ip,
                dest_ip=destination,
                process_name="chrome.exe",
                action="connect_https",
                outcome="success",
                message=(
                    f"Chrome established an HTTPS connection "
                    f"to {destination}:443."
                ),
            )

        elif activity == "approved_powershell":
            add_event(
                minutes=minutes,
                source="powershell",
                source_event_id="4104",
                event_type="powershell_execution",
                severity="low",
                host=host,
                user="it.admin",
                process_name="powershell.exe",
                parent_process_name="explorer.exe",
                command_line='powershell.exe -Command "Get-Service"',
                action="execute_script",
                outcome="success",
                message="Approved administrator executed Get-Service.",
            )

        elif activity == "approved_service":
            add_event(
                minutes=minutes,
                source="windows_security",
                source_event_id="4697",
                event_type="service_installation",
                severity="low",
                host=host,
                user="it.admin",
                process_name="AcmeUpdater.exe",
                parent_process_name="services.exe",
                command_line=(
                    r"C:\Program Files\Acme\Updater\AcmeUpdater.exe"
                ),
                action="install_service",
                outcome="success",
                message="Approved endpoint updater service was installed.",
            )
def generate_attack_sequence() -> None:
    """Generate the correlated malicious activity."""

    target_host = "WS-104"
    target_user = "a.hassan"
    target_ip = "10.20.10.24"
    attacker_ip = "203.0.113.45"
    suspicious_ip = "198.51.100.23"
    suspicious_domain = "cdn-sync.example"

    # Five failed remote logons.
    for attempt in range(5):
        add_event(
            minutes=120 + (attempt * 2),
            source="windows_security",
            source_event_id="4625",
            event_type="authentication",
            severity="medium",
            host=target_host,
            user=target_user,
            src_ip=attacker_ip,
            dest_ip=target_ip,
            action="logon",
            outcome="failure",
            message=(
                f"Failed network logon attempt for {target_user} "
                f"from {attacker_ip}."
            ),
            malicious=True,
            scenario_step="repeated_failed_logons",
        )

    # Successful login from the same source.
    add_event(
        minutes=131,
        source="windows_security",
        source_event_id="4624",
        event_type="authentication",
        severity="medium",
        host=target_host,
        user=target_user,
        src_ip=attacker_ip,
        dest_ip=target_ip,
        action="logon",
        outcome="success",
        message=(
            f"Successful network logon for {target_user} "
            f"from {attacker_ip}."
        ),
        malicious=True,
        scenario_step="successful_logon",
    )

    # Word launches PowerShell.
    add_event(
        minutes=134,
        source="sysmon",
        source_event_id="1",
        event_type="process_creation",
        severity="high",
        host=target_host,
        user=target_user,
        process_name="powershell.exe",
        parent_process_name="WINWORD.EXE",
        command_line=(
            "powershell.exe -NoProfile "
            "-EncodedCommand <SYNTHETIC_REDACTED_PAYLOAD>"
        ),
        action="create_process",
        outcome="success",
        message="WINWORD.EXE created a PowerShell process.",
        malicious=True,
        scenario_step="suspicious_process_chain",
    )

    # Encoded PowerShell execution.
    add_event(
        minutes=135,
        source="powershell",
        source_event_id="4104",
        event_type="powershell_execution",
        severity="high",
        host=target_host,
        user=target_user,
        process_name="powershell.exe",
        parent_process_name="WINWORD.EXE",
        command_line=(
            "powershell.exe -NoProfile "
            "-EncodedCommand <SYNTHETIC_REDACTED_PAYLOAD>"
        ),
        action="execute_script",
        outcome="success",
        message="PowerShell script block contained an encoded command.",
        malicious=True,
        scenario_step="encoded_powershell",
    )

    # Suspicious DNS lookup.
    add_event(
        minutes=137,
        source="sysmon",
        source_event_id="22",
        event_type="dns_query",
        severity="medium",
        host=target_host,
        user=target_user,
        src_ip=target_ip,
        dest_ip="10.20.1.53",
        process_name="powershell.exe",
        action="query",
        outcome="success",
        message=f"DNS query for {suspicious_domain}.",
        malicious=True,
        scenario_step="suspicious_dns_query",
    )

    # Outbound connection.
    add_event(
        minutes=138,
        source="sysmon",
        source_event_id="3",
        event_type="network_connection",
        severity="high",
        host=target_host,
        user=target_user,
        src_ip=target_ip,
        dest_ip=suspicious_ip,
        process_name="powershell.exe",
        action="connect_https",
        outcome="success",
        message=(
            f"PowerShell established an outbound HTTPS connection "
            f"to {suspicious_ip}:443."
        ),
        malicious=True,
        scenario_step="outbound_connection",
    )

    # Persistence through a new service.
    add_event(
        minutes=143,
        source="windows_security",
        source_event_id="4697",
        event_type="service_installation",
        severity="critical",
        host=target_host,
        user=target_user,
        process_name="syncagent.exe",
        parent_process_name="services.exe",
        command_line=r"C:\ProgramData\SyncAgent\syncagent.exe",
        action="install_service",
        outcome="success",
        message="A new Windows service named SyncAgent was installed.",
        malicious=True,
        scenario_step="service_persistence",
    )
def write_dataset() -> None:
    """Assign event IDs and write the dataset and ground truth files."""

    events.sort(key=lambda event: event["timestamp"])

    public_events: list[dict[str, Any]] = []
    malicious_event_ids: list[str] = []
    scenario_steps: dict[str, list[str]] = {}

    for index, original_event in enumerate(events, start=1):
        event = original_event.copy()
        event_id = f"EVT-{index:06d}"

        is_malicious = event.pop("_malicious")
        scenario_step = event.pop("_scenario_step")

        public_event = {
            "event_id": event_id,
            **event,
        }
        public_events.append(public_event)

        if is_malicious:
            malicious_event_ids.append(event_id)

            if scenario_step is not None:
                scenario_steps.setdefault(scenario_step, []).append(event_id)

    ground_truth = {
        "dataset_name": "Secure SOC Agent synthetic dataset",
        "total_events": len(public_events),
        "benign_event_count": (
            len(public_events) - len(malicious_event_ids)
        ),
        "malicious_event_count": len(malicious_event_ids),
        "expected_verdict": "escalate_to_tier_2",
        "attack_summary": (
            "Compromised credentials followed by suspicious PowerShell, "
            "external communication, and service-based persistence."
        ),
        "key_entities": {
            "host": "WS-104",
            "user": "a.hassan",
            "attacker_ip": "203.0.113.45",
            "suspicious_ip": "198.51.100.23",
            "suspicious_domain": "cdn-sync.example",
        },
        "malicious_event_ids": malicious_event_ids,
        "scenario_steps": scenario_steps,
        "agent_access": False,
    }

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    EVENTS_FILE.write_text(
        json.dumps(public_events, indent=2) + "\n",
        encoding="utf-8",
    )

    GROUND_TRUTH_FILE.write_text(
        json.dumps(ground_truth, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Generated {len(public_events)} security events.")
    print(f"Events written to: {EVENTS_FILE}")
    print(f"Ground truth written to: {GROUND_TRUTH_FILE}")


def main() -> None:
    generate_benign_events()
    generate_attack_sequence()
    write_dataset()


if __name__ == "__main__":
    main()