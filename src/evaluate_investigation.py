import json
import re
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH_FILE = PROJECT_ROOT / "data" / "ground_truth.json"


def load_ground_truth() -> dict[str, Any]:
    """Load the expected verdict and event IDs for evaluation."""
    return json.loads(GROUND_TRUTH_FILE.read_text(encoding="utf-8"))

VALID_VERDICTS = {
    "ESCALATE_TO_TIER_2",
    "CLOSE_AS_BENIGN",
    "INSUFFICIENT_EVIDENCE",
}


def extract_verdict(report: str) -> str | None:
    lines = [
        line.replace("**", "").strip()
        for line in report.splitlines()
        if line.strip()
    ]
    verdicts: list[str] = []

    for index, line in enumerate(lines):
        heading, _, value = line.lstrip("# ").partition(":")
        if heading.strip().upper() != "VERDICT":
            continue

        if not value.strip() and index + 1 < len(lines):
            value = lines[index + 1]

        verdicts.append(value.strip(" `\t").upper())

    if len(verdicts) == 1 and verdicts[0] in VALID_VERDICTS:
        return verdicts[0]

    return None

def evaluate_report(
    report: str,
    *,
    expected_verdict: str,
    expected_event_ids: list[str],
    retrieved_event_ids: set[str],
) -> dict[str, Any]:
    expected = expected_verdict.strip().upper()
    reported = extract_verdict(report)

    expected_ids = {event_id.upper() for event_id in expected_event_ids}
    retrieved_ids = {event_id.upper() for event_id in retrieved_event_ids}
    cited_ids = extract_cited_event_ids(report)
    covered_ids = expected_ids & retrieved_ids & cited_ids

    return {
        "expected_verdict": expected,
        "reported_verdict": reported,
        "verdict_matches": reported == expected,
        "evidence_coverage": {
            "covered": len(covered_ids),
            "expected": len(expected_ids),
        },
        "covered_event_ids": sorted(covered_ids),
        "missing_expected_event_ids": sorted(expected_ids - covered_ids),
        "unretrieved_citation_ids": sorted(cited_ids - retrieved_ids),
    }

EVENT_ID_PATTERN = re.compile(r"\bEVT-[0-9]{6}\b", re.IGNORECASE)


def extract_cited_event_ids(report: str) -> set[str]:
    normalized_report = report.replace("\u2011", "-")
    return {
        event_id.upper()
        for event_id in EVENT_ID_PATTERN.findall(normalized_report)
    }

def extract_retrieved_event_ids(messages: list[Any]) -> set[str]:
    retrieved_ids: set[str] = set()

    for message in messages:
        if getattr(message, "type", None) != "tool":
            continue
        if getattr(message, "status", None) == "error":
            continue
        if not isinstance(message.content, str):
            continue

        try:
            result = json.loads(message.content)
        except json.JSONDecodeError:
            continue

        if not isinstance(result, dict) or result.get("ok") is not True:
            continue

        events = result.get("events", [result.get("event")])
        if not isinstance(events, list):
            continue

        for event in events:
            if isinstance(event, dict):
                event_id = event.get("event_id")
                if isinstance(event_id, str) and EVENT_ID_PATTERN.fullmatch(event_id):
                    retrieved_ids.add(event_id.upper())

    return retrieved_ids

def main() -> None:
    from src.investigation_agent import extract_final_report, run_investigation

    request = (
        "Investigate activity from source IP 203.0.113.45 involving host WS-104. "
        "Determine whether it requires Tier 2 escalation and cite the "
        "supporting event IDs."
    )

    result = run_investigation(request)
    report = extract_final_report(result)
    retrieved_ids = extract_retrieved_event_ids(result["messages"])

    truth = load_ground_truth()
    evaluation = evaluate_report(
        report,
        expected_verdict=truth["expected_verdict"],
        expected_event_ids=truth["malicious_event_ids"],
        retrieved_event_ids=retrieved_ids,
    )


    print(json.dumps(evaluation, indent=2))


if __name__ == "__main__":
    main()