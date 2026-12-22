import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from threading import Barrier, Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

from src import alert_processor, audit_logger, investigation_agent as agent
from src import investigation_repository as history, investigation_worker as worker
from src import job_repository as jobs
from src.execution_control import ExecutionControl, ExecutionStopped
from src.investigation_middleware import InvestigationMiddleware
from tests.fixtures.investigation_jobs import (
    InvestigationJobTestCase,
    agent_response,
    investigation_snapshot,
    scripted_model,
)


def lookup(key):
    return dict(name="get_security_event", args={"event_id": "EVT-000001"}, id=key)


class ExecutionIntegrityTests(InvestigationJobTestCase):
    def test_jsonl_across_processes_and_threads(self):
        code = """
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from src import audit_logger as audit
audit.AUDIT_LOG_PATH = Path(sys.argv[1])
audit.LOG_DIRECTORY = audit.AUDIT_LOG_PATH.parent
def append(i):
    audit.write_audit_event(sys.argv[2]+'-'+str(i),'investigation_started',status='started')
print('ready', flush=True)
sys.stdin.readline()
with ThreadPoolExecutor(max_workers=5) as executor:
    list(executor.map(append, range(50)))
"""
        with ExitStack() as stack, ThreadPoolExecutor(3) as pool:
            children = [stack.enter_context(subprocess.Popen(
                [sys.executable, "-c", code, str(self.log), str(i)],
                text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            )) for i in range(3)]
            try:
                ready = [pool.submit(child.stdout.readline) for child in children]
                for result in ready:
                    self.assertEqual(result.result(15), "ready\n")
                for child in children:
                    child.stdin.write("go\n")
                    child.stdin.flush()
                for child in children:
                    self.assertEqual(child.wait(30), 0)
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill()
                        child.wait(10)
        events, invalid = alert_processor.load_audit_events(self.log)
        self.assertEqual(invalid, 0)
        self.assertEqual(len(events), 150)
        self.assertEqual({e["investigation_id"] for e in events},
                         {f"{i}-{j}" for i in range(3) for j in range(50)})

    def test_parallel_final_slot_and_irreversible_block(self):
        control = ExecutionControl()
        control.reserve([lookup(str(i)) for i in range(7)])
        for i in range(7):
            control.consume(str(i), "get_security_event")
            control.finish(str(i))
        control.reserve([lookup("last")])
        before = Barrier(8)

        def contender(_):
            before.wait(10)
            try:
                return control.consume("last", "get_security_event")
            except ExecutionStopped:
                return None

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(contender, range(8))).count(8), 1)
        handler = Mock()
        with self.assertRaises(ExecutionStopped):
            InvestigationMiddleware(control, None).wrap_model_call(None, handler)
        handler.assert_not_called()
        with self.assertRaises(ExecutionStopped):
            control.authorize_result()

    def test_converted_exception_cannot_enable_commit(self):
        job = jobs.submit_job("example")

        def swallow(*args):
            control, investigation_id = agent.current_execution.get()
            middleware = InvestigationMiddleware(control, investigation_id)
            message = SimpleNamespace(tool_calls=[lookup(str(i)) for i in range(9)])
            try:
                middleware.wrap_model_call(None, lambda _: SimpleNamespace(result=[message]))
            except ExecutionStopped:
                return agent_response()

        with patch.object(agent, "run_investigation", side_effect=swallow):
            worker.run_once()
        self.assertEqual(jobs.get_job(job["job_id"])["error_code"], "TOOL_BUDGET_EXCEEDED")
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_terminal_violation_prevents_direct_claim_completion(self):
        job = jobs.submit_job("example")
        with jobs.worker_claim() as claim:
            with self.assertRaises(ExecutionStopped):
                claim.control.stop("TOOL_AUDIT_FAILURE")
            with self.assertRaises(ExecutionStopped):
                claim.complete(investigation_snapshot(job))
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_execution_time_detection_and_failed_attempt_accounting(self):
        failures = [dict(name="search_security_events", args={}, id=str(i)) for i in range(3)]
        oversized = dict(name="search_security_events", args={"host": "PRIVATE", "limit": 90}, id="x")
        fake = scripted_model(failures, [oversized], [lookup(str(i)) for i in range(4, 9)])
        with patch.object(agent, "create_local_model", return_value=fake), \
                patch("src.agent_tools.get_event_by_id") as lookup_event, \
                patch("src.agent_tools.search_events", side_effect=[ValueError("PRIVATE")]*3 + [[]]):
            with self.assertRaises(ExecutionStopped) as error:
                agent.execute_investigation("PRIVATE")
        self.assertEqual(error.exception.code, "TOOL_BUDGET_EXCEEDED")
        lookup_event.assert_not_called()
        records, invalid = alert_processor.load_audit_events(self.log)
        self.assertEqual(invalid, 0)
        self.assertEqual({a["rule_id"] for a in alert_processor.generate_alerts(records)},
                         {"AI-002", "AI-003"})
        self.assertEqual(sum(r["event_type"] == "tool_failed" for r in records), 3)
        self.assertEqual(sum(r["event_type"] == "tool_blocked" for r in records), 1)
        self.assertNotIn("PRIVATE", self.log.read_text())
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_expiry_in_tool_stops_next_round(self):
        now = 0

        def expire(_):
            nonlocal now
            now = 600_000_000_000

        fake = scripted_model([lookup("first")], [lookup("next")])
        with patch("src.execution_control.monotonic_ns", side_effect=lambda: now), \
                patch.object(agent, "create_local_model", return_value=fake), \
                patch("src.agent_tools.get_event_by_id", side_effect=expire) as handler:
            with self.assertRaises(ExecutionStopped) as error:
                agent.execute_investigation("synthetic")
        self.assertEqual(error.exception.code, "INVESTIGATION_DEADLINE_EXCEEDED")
        handler.assert_called_once()
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_parallel_tool_cancellation_retains_worker_slot_and_trail(self):
        job = jobs.submit_job("PRIVATE")
        entered, release = Barrier(3), Event()

        def block(_):
            entered.wait(10)
            if not release.wait(15):
                raise TimeoutError

        fake = scripted_model([lookup("first"), lookup("second")], [lookup("third")])
        with patch.object(agent, "create_local_model", return_value=fake), \
                patch("src.agent_tools.get_event_by_id", side_effect=block) as tool, \
                ThreadPoolExecutor(1) as pool:
            future = pool.submit(worker.run_once)
            try:
                entered.wait(10)
                jobs.request_cancellation(job["job_id"])
                self.assertFalse(worker.run_once())
                self.assertEqual(jobs.get_job(job["job_id"])["status"], "running")
            finally:
                release.set()
            self.assertTrue(future.result(timeout=10))
        self.assertEqual(tool.call_count, 2)
        self.assertEqual(jobs.get_job(job["job_id"])["status"], "cancelled")
        self.assertEqual(history.list_investigations()["total"], 0)
        records, invalid = alert_processor.load_audit_events(self.log)
        self.assertEqual(invalid, 0)
        requested = [r["metadata"]["tool_call_id"] for r in records if r["event_type"] == "tool_requested"]
        results = [r["metadata"]["tool_call_id"] for r in records if r["event_type"] == "tool_completed"]
        self.assertEqual(len(set(requested)), 2)
        self.assertCountEqual(results, requested)

    def test_cancellation_between_reserved_calls(self):
        job = jobs.submit_job("example")
        with jobs.worker_claim() as claim:
            control = claim.control
            middleware = InvestigationMiddleware(control, claim.investigation_id)
            control.reserve([lookup("a"), lookup("b")])
            first = SimpleNamespace(type="tool", name="get_security_event", tool_call_id="a",
                                    content='{"ok":true,"event":null}')
            middleware.wrap_tool_call(SimpleNamespace(tool_call=lookup("a")), lambda _: first)
            jobs.request_cancellation(job["job_id"])
            handler = Mock()
            with self.assertRaises(ExecutionStopped):
                middleware.wrap_tool_call(SimpleNamespace(tool_call=lookup("b")), handler)
            handler.assert_not_called()
            claim.fail("EXECUTION_FAILURE")
        self.assertEqual(jobs.get_job(job["job_id"])["status"], "cancelled")

    def test_cancel_during_evidence_or_policy(self):
        for name in ("build_evidence_timeline", "enforce_correlation_policy"):
            job = jobs.submit_job("synthetic")
            original = getattr(agent, name)

            def cancel(*args):
                jobs.request_cancellation(job["job_id"])
                return original(*args)

            with patch.object(agent, "run_investigation", return_value=agent_response()), \
                    patch.object(agent, name, side_effect=cancel):
                worker.run_once()
            self.assertEqual(jobs.get_job(job["job_id"])["status"], "cancelled")
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_zero_duration_and_no_duplicate_replay(self):
        fake = scripted_model([lookup("private")])
        with patch("src.execution_control.monotonic_ns", return_value=0), \
                patch.object(agent, "create_local_model", return_value=fake), \
                patch("src.agent_tools.get_event_by_id", return_value=None):
            agent.execute_investigation("synthetic")
        outcomes = [json.loads(line) for line in self.log.read_text().splitlines()
                    if "tool_completed" in line]
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(outcomes[0]["metadata"]["duration_ms"], 0)

    def test_evaluation_path_is_bounded_without_operational_audit(self):
        fake = scripted_model([lookup(str(i)) for i in range(9)])
        with patch.object(agent, "create_local_model", return_value=fake):
            with self.assertRaises(ExecutionStopped):
                agent.run_investigation("synthetic")
        self.assertFalse(self.log.exists())

    def test_queued_outcome_audit_failure_survives_conversion(self):
        job = jobs.submit_job("private")
        fake = scripted_model([lookup("one")], [lookup("two")])

        def write(*args, **kwargs):
            if args[1] == "tool_completed":
                raise OSError("PRIVATE")
            audit_logger.write_audit_event(*args, **kwargs)

        with patch.object(agent, "create_local_model", return_value=fake), \
                patch("src.agent_tools.get_event_by_id", return_value=None) as tool, \
                patch("src.tool_telemetry.write_audit_event", side_effect=write):
            self.assertTrue(worker.run_once())
        tool.assert_called_once()
        self.assertEqual(jobs.get_job(job["job_id"])["error_code"], "TOOL_AUDIT_FAILURE")
        self.assertEqual(history.list_investigations()["total"], 0)
        self.assertNotIn("PRIVATE", self.log.read_text())

    def test_cancellation_storage_failure_blocks_commit(self):
        job = jobs.submit_job("private")
        original = jobs._connection

        def fail_reads(*, write=False):
            if not write:
                raise jobs.JobError("JOB_STORAGE_FAILURE")
            return original(write=True)

        with patch.object(jobs, "_connection", side_effect=fail_reads), \
                patch.object(agent, "create_local_model") as model:
            worker.run_once()
            model.assert_not_called()
        self.assertEqual(jobs.get_job(job["job_id"])["error_code"], "INVESTIGATION_STORAGE_FAILURE")
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_policy_cannot_close_when_budget_prevents_correlation(self):
        events = [dict(event_id=f"EVT-{i:06}", timestamp=f"2026-01-01T00:0{i}:00Z",
                       event_type="authentication", host="WS", user="test", src_ip="192.0.2.1",
                       action="login", outcome=outcome, source="test", source_event_id="1",
                       severity="low") for i, outcome in enumerate(["failure", "failure", "success"])]
        fake = scripted_model(
            [dict(name="search_security_events", id=str(i), args={"host": "WS"}) for i in range(8)],
            [dict(name="get_host_activity_around_event", id="host", args={"event_id": "EVT-000002"})],
        )
        with patch.object(agent, "create_local_model", return_value=fake), \
                patch("src.agent_tools.search_events", return_value=events), \
                patch("src.agent_tools.get_events_around_page") as correlation:
            with self.assertRaises(ExecutionStopped) as stopped:
                agent.execute_investigation("example")
        self.assertEqual(stopped.exception.code, "TOOL_BUDGET_EXCEEDED")
        correlation.assert_not_called()
        self.assertEqual(history.list_investigations()["total"], 0)
