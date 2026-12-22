import json
import re
from pathlib import Path
from typing import Any
from src.correlation_policy import extract_verdict
from src.investigation_errors import InvestigationError

PROJECT_ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH_FILE = PROJECT_ROOT / "data" / "ground_truth.json"
EVALUATION_CASES_FILE = PROJECT_ROOT / "data" / "evaluation_cases.json"


def load_ground_truth() -> dict[str, Any]:
    """Load the expected verdict and event IDs for evaluation."""
    return json.loads(GROUND_TRUTH_FILE.read_text(encoding="utf-8"))

def load_evaluation_cases() -> list[dict[str, Any]]:
    """Load investigation scenarios for evaluation."""
    data = json.loads(
        EVALUATION_CASES_FILE.read_text(encoding="utf-8")
    )

    return data["cases"]

def resolve_ground_truth(
    case: dict[str, Any],
) -> tuple[str, list[str]]:
    """Resolve the expected verdict and evidence for a case."""

    if case.get("ground_truth_source") == "ground_truth.json":
        truth = load_ground_truth()

        return (
            truth["expected_verdict"].upper(),
            truth["malicious_event_ids"],
        )

    return (
        case["expected_verdict"].upper(),
        case["expected_event_ids"],
    )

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

def evaluate_case(case: dict[str, Any]) -> dict[str, Any]:
    """Run and evaluate a single investigation case."""

    from src.execution_control import ExecutionControl, current_execution
    from src.investigation_agent import (
        extract_final_report,
        run_investigation,
    )

    try:
        control = ExecutionControl()
        token = current_execution.set((control, None))
        try:
            result = run_investigation(case["request"])
            control.check()
            report = extract_final_report(result)
            control.check()
        finally:
            current_execution.reset(token)

        retrieved_ids = extract_retrieved_event_ids(
            result["messages"]
        )

    except InvestigationError as error:
        return {
            "case_id": case["case_id"],
            "name": case["name"],
            **error.to_dict(),
        }

    expected_verdict, expected_event_ids = resolve_ground_truth(case)

    evaluation = evaluate_report(
        report,
        expected_verdict=expected_verdict,
        expected_event_ids=expected_event_ids,
        retrieved_event_ids=retrieved_ids,
    )

    return {
        "case_id": case["case_id"],
        "name": case["name"],
        "status": "COMPLETED",
        **evaluation,
    }

def summarize_results(
    results: list[dict[str, Any]],
) -> dict[str, Any]:
    """Calculate investigation quality and reliability metrics."""

    total_cases = len(results)

    completed = [
        result for result in results
        if result.get("status", "COMPLETED") == "COMPLETED"
    ]

    technical_failures = [
        result for result in results
        if result.get("status") == "INVESTIGATION_FAILED"
    ]

    completed_count = len(completed)

    correct_verdicts = sum(
        result["verdict_matches"]
        for result in completed
    )

    total_expected = sum(
        result["evidence_coverage"]["expected"]
        for result in completed
    )

    total_covered = sum(
        result["evidence_coverage"]["covered"]
        for result in completed
    )

    unsupported_citations = sum(
        len(result["unretrieved_citation_ids"])
        for result in completed
    )

    passed_cases = sum(
        result["verdict_matches"]
        and not result["missing_expected_event_ids"]
        and not result["unretrieved_citation_ids"]
        for result in completed
    )

    return {
        "total_cases": total_cases,
        "completed_cases": completed_count,
        "technical_failures": len(technical_failures),
        "technical_failure_ids": [
            result["case_id"]
            for result in technical_failures
        ],
        "completion_rate_percent": round(
            completed_count / total_cases * 100, 2
        ) if total_cases else None,
        "passed_cases": passed_cases,
        "failed_cases": completed_count - passed_cases,
        "correct_verdicts": correct_verdicts,
        "verdict_accuracy_percent": round(
            correct_verdicts / completed_count * 100, 2
        ) if completed_count else None,
        "evidence_coverage_percent": round(
            total_covered / total_expected * 100, 2
        ) if total_expected else None,
        "missing_evidence_count": total_expected - total_covered,
        "unsupported_citations": unsupported_citations,
    }

def main() -> None:
    """Run all investigation evaluation cases."""

    cases = load_evaluation_cases()
    results = []

    for index, case in enumerate(cases, start=1):
        print(
            f"\n[{index}/{len(cases)}] Running "
            f"{case['case_id']} - {case['name']}",
            flush=True,
        )

        evaluation = evaluate_case(case)
        results.append(evaluation)

        if evaluation["status"] == "INVESTIGATION_FAILED":
            print(
                f"Technical failure: {evaluation['error_code']}",
                flush=True,
            )

            print(
                f"Reason: {evaluation['message']}",
                flush=True,
            )

            continue

        print(
            f"Verdict: {evaluation['reported_verdict']}",
            flush=True,
        )

        print(
            f"Verdict matches: {evaluation['verdict_matches']}",
            flush=True,
        )

    print("\n=== Evaluation Results ===")
    print(json.dumps(results, indent=2))

    summary = summarize_results(results)

    print("\n=== Evaluation Summary ===")
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()