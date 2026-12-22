import json
from unittest.mock import patch

from langchain_core.messages import AIMessage

from src import investigation_agent as agent, audit_logger, tool_telemetry
from src import investigation_repository as history
from src.evaluate_investigation import evaluate_case
from src.investigation_errors import InvestigationError
from tests.fixtures.investigation_jobs import InvestigationJobTestCase, scripted_model


def calls(*keys):
    return [dict(name="get_security_event", id=str(key),
                 args={"event_id": "EVT-000001"}) for key in keys]


def rejected_model(*, malformed):
    batch = calls("approved")
    invalid = []
    for i in range(2):
        if malformed:
            invalid.append(dict(name="get_security_event", id=f"PRIVATE-{i}",
                                args="PRIVATE-invalid-json", error="PRIVATE-error"))
        else:
            batch.append(dict(name=f"PRIVATE-tool-{i}", id=f"PRIVATE-{i}",
                              args={"value": "PRIVATE-argument"}))
    model = scripted_model()
    model.responses.insert(0, AIMessage(content="PRIVATE-model", tool_calls=batch,
                                        invalid_tool_calls=invalid))
    return model


class GraphTests(InvestigationJobTestCase):
    def setUp(self):
        super().setUp()
        self.lookup = self.enterContext(patch("src.agent_tools.get_event_by_id", return_value=None))

    def execute(self, *rounds):
        with patch.object(agent, "create_local_model", return_value=scripted_model(*rounds)):
            return agent.execute_investigation("synthetic")

    def denied(self, code, *rounds):
        with self.assertRaises(InvestigationError) as error:
            self.execute(*rounds)
        self.assertEqual(error.exception.code, code)
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_eight_calls_four_rounds_and_report(self):
        result = self.execute(*(calls(i, i+1) for i in range(0, 8, 2)))
        self.assertEqual(self.lookup.call_count, 8)
        self.assertEqual(result["verdict"], "CLOSE_AS_BENIGN")
        self.assertEqual(history.get_investigation_by_id(result["investigation_id"])["tool_call_count"], 8)

    def test_oversize_parallel_batch_rejected_before_dispatch(self):
        self.denied("TOOL_BUDGET_EXCEEDED", calls(*range(9)))
        self.lookup.assert_not_called()

    def test_batch_cannot_partially_consume_remaining_slot(self):
        self.denied("TOOL_BUDGET_EXCEEDED", calls(*range(7)), calls(7, 8))
        self.assertEqual(self.lookup.call_count, 7)

    def test_fifth_round_blocked(self):
        self.denied("TOOL_BUDGET_EXCEEDED", *(calls(i) for i in range(5)))
        self.assertEqual(self.lookup.call_count, 4)

    def test_duplicate_and_reused_ids(self):
        self.denied("TOOL_DISPATCH_REJECTED", calls(1, 1))
        self.lookup.assert_not_called()
        self.denied("TOOL_DISPATCH_REJECTED", calls(1), calls(1))
        self.lookup.assert_called_once()

    def test_unknown_tool(self):
        self.denied("TOOL_DISPATCH_REJECTED", [dict(name="other", id="x", args={})])
        self.lookup.assert_not_called()

    def assert_rejected_batch(self, model):
        with patch.object(agent, "create_local_model", return_value=model):
            with self.assertRaises(InvestigationError) as error:
                agent.execute_investigation("synthetic")
        self.assertEqual(error.exception.code, "TOOL_DISPATCH_REJECTED")
        self.lookup.assert_not_called()
        self.assertEqual(history.list_investigations()["total"], 0)
        raw = self.log.read_text()
        self.assertNotIn("PRIVATE", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        tools = [r for r in records if r["event_type"].startswith("tool_")]
        self.assertEqual([r["event_type"] for r in tools], ["tool_blocked"])
        self.assertEqual(tools[0]["status"], "denied")
        self.assertEqual(tools[0]["metadata"], {"error_code": "TOOL_DISPATCH_REJECTED"})
        self.assertEqual(tools[0]["investigation_id"], records[0]["investigation_id"])

    def test_unknown_tool_batch_audited_once(self):
        self.assert_rejected_batch(rejected_model(malformed=False))

    def test_invalid_tool_calls_batch_audited_once(self):
        self.assert_rejected_batch(rejected_model(malformed=True))

    def test_rejected_batches_in_evaluation_emit_no_telemetry(self):
        case = {"case_id": "test", "name": "dispatch", "request": "synthetic"}
        for malformed in (False, True):
            with self.subTest(malformed=malformed):
                model = rejected_model(malformed=malformed)
                with patch.object(agent, "create_local_model", return_value=model):
                    result = evaluate_case(case)
                self.assertEqual(result["status"], "INVESTIGATION_FAILED")
                self.assertEqual(result["error_code"], "TOOL_DISPATCH_REJECTED")
                self.lookup.assert_not_called()
                self.assertFalse(self.log.exists())

    def test_live_request_precedes_dispatch_and_duration_excludes_model(self):
        tick = 0

        def lookup(_):
            nonlocal tick
            records = self.log.read_text().splitlines()
            self.assertEqual(json.loads(records[-1])["event_type"], "tool_requested")
            tick += 17_000_000
            return None

        self.lookup.side_effect = lookup
        with patch("src.execution_control.monotonic_ns", side_effect=lambda: tick):
            self.execute(calls("private-id"))
        records = [json.loads(line) for line in self.log.read_text().splitlines()]
        tools = [r for r in records if r["event_type"].startswith("tool_")]
        self.assertEqual([r["event_type"] for r in tools], ["tool_requested", "tool_completed"])
        self.assertEqual(tools[1]["metadata"]["duration_ms"], 17)
        self.assertEqual(tools[1]["metadata"]["result_count"], 0)
        self.assertEqual(tools[0]["metadata"]["tool_call_id"], tools[1]["metadata"]["tool_call_id"])
        self.assertNotIn("private-id", self.log.read_text())

    def reject_append(self, event):
        def append(*args, **kwargs):
            if args[1] == event:
                raise OSError("PRIVATE")
            audit_logger.write_audit_event(*args, **kwargs)
        with patch.object(tool_telemetry, "write_audit_event", side_effect=append):
            self.denied("TOOL_AUDIT_FAILURE", calls("PRIVATE"))
        self.assertNotIn("PRIVATE", self.log.read_text())

    def test_audit_request_failure_prevents_dispatch(self):
        self.reject_append("tool_requested")
        self.lookup.assert_not_called()

    def test_outcome_failure_blocks_persistence(self):
        self.reject_append("tool_completed")
        self.lookup.assert_called_once()

    def test_missing_failure_audit_also_blocks_persistence(self):
        self.lookup.side_effect = ValueError("PRIVATE")
        self.reject_append("tool_failed")
        self.lookup.assert_called_once()

    def test_tool_exception_has_terminal_audit(self):
        self.lookup.side_effect = FileNotFoundError("PRIVATE")
        self.denied("TOOL_FAILURE", calls("PRIVATE"))
        self.assertEqual(self.log.read_text().count("tool_failed"), 1)
        self.assertNotIn("PRIVATE", self.log.read_text())

    def test_invalid_arguments_are_charged_and_audited(self):
        invalid = [dict(name="get_security_event", id=str(i), args={}) for i in range(8)]
        self.denied("TOOL_BUDGET_EXCEEDED", invalid, calls(9))
        self.lookup.assert_not_called()
        self.assertEqual(self.log.read_text().count("tool_failed"), 8)

    def test_malformed_response_fails_telemetry_and_preserves_privacy(self):
        from types import SimpleNamespace
        from src.execution_control import ExecutionControl
        from uuid import uuid4

        message = SimpleNamespace(type="tool", name="get_security_event",
                                  tool_call_id="x", content="PRIVATE")
        tool_telemetry.audit_invocation(ExecutionControl(), str(uuid4()), calls("x")[0],
                                        1, lambda: message)
        self.assertIn("tool_failed", self.log.read_text())
        self.assertNotIn("PRIVATE", self.log.read_text())
