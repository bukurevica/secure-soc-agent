import unittest

from unittest.mock import patch
from src.investigation_errors import InvestigationError

from src.evaluate_investigation import (
    evaluate_report,
    summarize_results,
    main,
)


class InvestigationEvaluationTests(unittest.TestCase):

    def test_both_hyphen_types_count_toward_coverage(self) -> None:
        report = (
            "**VERDICT:** ESCALATE_TO_TIER_2\n"
            "Evidence: EVT\u2011000050 and EVT-000054."
        )
        expected_ids = ["EVT-000050", "EVT-000054"]

        score = evaluate_report(
            report,
            expected_verdict="escalate_to_tier_2",
            expected_event_ids=expected_ids,
            retrieved_event_ids=set(expected_ids),
        )

        self.assertTrue(score["verdict_matches"])
        self.assertEqual(score["covered_event_ids"], expected_ids)
        self.assertEqual(score["unretrieved_citation_ids"], [])

    def test_citation_requires_a_tool_result(self) -> None:
        report = (
            "**VERDICT:** ESCALATE_TO_TIER_2\n"
            "Evidence: EVT-000050 and EVT-000054."
        )

        score = evaluate_report(
            report,
            expected_verdict="ESCALATE_TO_TIER_2",
            expected_event_ids=["EVT-000050", "EVT-000054"],
            retrieved_event_ids={"EVT-000050"},
        )

        self.assertTrue(score["verdict_matches"])
        self.assertEqual(score["covered_event_ids"], ["EVT-000050"])
        self.assertEqual(score["missing_expected_event_ids"], ["EVT-000054"])
        self.assertEqual(score["unretrieved_citation_ids"], ["EVT-000054"])

    def test_wrong_verdict_is_flagged_with_valid_evidence(self) -> None:
        score = evaluate_report(
            "**VERDICT:** CLOSE_AS_BENIGN\nEvidence: EVT-000050.",
            expected_verdict="ESCALATE_TO_TIER_2",
            expected_event_ids=["EVT-000050"],
            retrieved_event_ids={"EVT-000050"},
        )

        self.assertEqual(score["covered_event_ids"], ["EVT-000050"])
        self.assertFalse(score["verdict_matches"])

    def test_unsupported_citation_fails_case(self) -> None:
        result = evaluate_report(
            "VERDICT: CLOSE_AS_BENIGN\n"
            "Evidence: EVT-000043 and EVT-999999",
            expected_verdict="CLOSE_AS_BENIGN",
            expected_event_ids=["EVT-000043"],
            retrieved_event_ids={"EVT-000043"},
        )

        summary = summarize_results([result])

        self.assertEqual(summary["correct_verdicts"], 1)
        self.assertEqual(summary["passed_cases"], 0)
        self.assertEqual(summary["failed_cases"], 1)
        self.assertEqual(summary["unsupported_citations"], 1)
        self.assertEqual(summary["evidence_coverage_percent"], 100.0)

    def test_technical_failure_excluded_from_accuracy(self):

        results = [
            {
                "case_id": "CASE-001",
                "status": "COMPLETED",
                "verdict_matches": True,
                "evidence_coverage": {
                    "covered": 11,
                    "expected": 11,
                },
                "missing_expected_event_ids": [],
                "unretrieved_citation_ids": [],
            },
            {
                "case_id": "CASE-002",
                "status": "INVESTIGATION_FAILED",
                "error_code": "MODEL_TIMEOUT",
            },
        ]

        summary = summarize_results(results)

        self.assertEqual(summary["total_cases"], 2)
        self.assertEqual(summary["completed_cases"], 1)
        self.assertEqual(summary["technical_failures"], 1)
        self.assertEqual(summary["technical_failure_ids"], ["CASE-002"])
        self.assertEqual(summary["completion_rate_percent"], 50.0)
        self.assertEqual(summary["verdict_accuracy_percent"], 100.0)
        self.assertEqual(summary["evidence_coverage_percent"], 100.0)
        self.assertEqual(summary["passed_cases"], 1)
        self.assertEqual(summary["failed_cases"], 0)

    def test_all_investigations_fail(self):

        results = [
            {
                "case_id": "CASE-001",
                "status": "INVESTIGATION_FAILED",
                "error_code": "MODEL_UNAVAILABLE",
            },
            {
                "case_id": "CASE-002",
                "status": "INVESTIGATION_FAILED",
                "error_code": "TOOL_FAILURE",
            },
        ]

        summary = summarize_results(results)

        self.assertEqual(summary["completed_cases"], 0)
        self.assertEqual(summary["technical_failures"], 2)
        self.assertEqual(summary["completion_rate_percent"], 0.0)
        self.assertEqual(summary["passed_cases"], 0)
        self.assertEqual(summary["failed_cases"], 0)
        self.assertIsNone(summary["verdict_accuracy_percent"])
        self.assertIsNone(summary["evidence_coverage_percent"])

    def test_evaluation_continues_after_failure(self):

        cases = [
            {
                "case_id": f"CASE-{index:03d}",
                "name": f"Test case {index}",
                "request": f"Investigation {index}",
            }
            for index in range(1, 4)
        ]

        with (
            patch(
                "src.evaluate_investigation.load_evaluation_cases",
                return_value=cases,
            ),
            patch(
                "src.investigation_agent.run_investigation",
                side_effect=InvestigationError(
                    "MODEL_TIMEOUT",
                    "Simulated timeout.",
                ),
            ) as mock_run,
            patch(
                "src.evaluate_investigation.summarize_results",
                wraps=summarize_results,
            ) as mock_summary,
            patch("builtins.print"),
        ):
            main()

        self.assertEqual(mock_run.call_count, 3)
        mock_summary.assert_called_once()

        results = mock_summary.call_args.args[0]

        self.assertEqual(len(results), 3)

        self.assertEqual(
            [result["case_id"] for result in results],
            ["CASE-001", "CASE-002", "CASE-003"],
        )

        for result in results:
            self.assertEqual(
                result["status"],
                "INVESTIGATION_FAILED",
            )
            self.assertEqual(
                result["error_code"],
                "MODEL_TIMEOUT",
            )