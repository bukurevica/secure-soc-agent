import unittest

from src.evaluate_investigation import (
    evaluate_report,
    summarize_results,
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