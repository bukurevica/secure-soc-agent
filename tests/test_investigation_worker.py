import io
import json
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

from src import alert_processor
from src import audit_logger as audit
from src import investigation_agent as agent
from src import investigation_repository as history
from src import investigation_worker as worker
from src import job_repository as jobs
from src.investigation_errors import InvestigationError
from src.investigation_agent import create_investigation_agent
from tests.fixtures.investigation_jobs import (
    InvestigationJobTestCase,
    agent_response,
    scripted_model,
)


class ExecutionTests(InvestigationJobTestCase):
    def setUp(self):
        super().setUp()
        self.model = self.enterContext(patch.object(agent, "create_investigation_agent"))
        self.invoke = self.model.return_value.invoke
        self.invoke.return_value = agent_response()

    def test_empty_worker_and_graceful_wait(self):
        stop = Mock()
        stop.is_set.side_effect = [False, True]
        worker.run_worker(stop, poll_interval=0.5)
        stop.wait.assert_called_once_with(0.5)
        self.model.assert_not_called()
        self.assertFalse(self.log.exists())
        for value in (0, -1, True, float("nan"), float("inf"), 3601):
            with self.assertRaises(ValueError):
                worker.run_worker(Event(), poll_interval=value, once=True)

    def test_fifo_with_ties_and_once(self):
        with patch.object(jobs, "_now", return_value="2026-01-01T00:00:00.000000+00:00"):
            first = jobs.submit_job(" first ")
            second = jobs.submit_job("second")
        worker.run_worker(Event(), once=True)
        self.invoke.assert_called_once_with(
            {"messages": [{"role": "user", "content": "first"}]}, config={"recursion_limit": 10}
        )
        self.assertEqual(jobs.completed_investigation_id(first["job_id"]), first["investigation_id"])
        self.assertEqual(jobs.get_job(second["job_id"]), second)
        self.assertTrue(worker.run_once())
        self.assertFalse(worker.run_once())
        self.assertEqual(jobs.list_jobs(status="completed")["total"], 2)

    def submit_at_hours(self, *hours):
        stamps = [f"2026-01-01T{hour:02}:00:00.000000+00:00" for hour in hours]
        with patch.object(jobs, "_now", side_effect=stamps):
            return [jobs.submit_job(f"job {index}") for index in range(len(hours))]

    def assert_execution_order(self, *indices):
        for _ in indices:
            self.assertTrue(worker.run_once())
        self.assertFalse(worker.run_once())
        requests = [call.args[0]["messages"][0]["content"] for call in self.invoke.call_args_list]
        self.assertEqual(requests, [f"job {index}" for index in indices])

    def test_fifo_after_clock_moves_back_keeps_listing_chronological(self):
        first, second, third = self.submit_at_hours(12, 10, 11)
        self.assertEqual(jobs.list_jobs()["jobs"], [first, third, second])
        self.assertEqual(jobs.list_jobs(status="queued", limit=1, offset=1)["jobs"], [third])
        self.assert_execution_order(0, 1, 2)

    def test_equal_timestamps_list_newest_insertion_first_and_execute_oldest_first(self):
        submitted = self.submit_at_hours(12, 12, 12)
        self.assertEqual(jobs.list_jobs(status="queued")["jobs"], submitted[::-1])
        self.assert_execution_order(0, 1, 2)

    def test_fifo_with_increasing_timestamps(self):
        self.submit_at_hours(10, 11, 12)
        self.assert_execution_order(0, 1, 2)

    def test_fifo_skips_cancelled_head_and_middle(self):
        submitted = self.submit_at_hours(12, 11, 10, 9, 8)
        for index in (0, 2):
            jobs.cancel_job(submitted[index]["job_id"])
        self.assert_execution_order(1, 3, 4)
        self.assertEqual(jobs.list_jobs(status="cancelled")["total"], 2)

    def test_stop_during_invocation_drains_only_current_job(self):
        stop = Event()

        def invoke(*args, **kwargs):
            stop.set()
            self.assertEqual(jobs.list_jobs(status="running")["total"], 1)
            jobs.submit_job("later")
            return agent_response("ESCALATE_TO_TIER_2")

        jobs.submit_job("first")
        self.invoke.side_effect = invoke
        worker.run_worker(stop)
        self.assertEqual(jobs.list_jobs(status="completed")["total"], 1)
        self.assertEqual(jobs.list_jobs(status="queued")["total"], 1)
        self.assertEqual(history.list_investigations()["investigations"][0]["verdict"],
                         "ESCALATE_TO_TIER_2")

    def test_policy_override_evidence_telemetry_and_detections(self):
        events = [
            dict(event_id=f"EVT-{number:06}", timestamp=f"2026-01-01T00:0{number}:00Z",
                 event_type="authentication", host="WS", user="test", src_ip="192.0.2.1",
                 action="login", outcome=outcome, source="test", source_event_id="1", severity="low")
            for number, outcome in enumerate(["failure", "failure", "success"])
        ]
        def real_graph(*args, **kwargs):
            self.invoke.side_effect = create_investigation_agent(*args, **kwargs).invoke
            return self.model.return_value

        self.model.side_effect = real_graph
        fake = scripted_model([dict(name="search_security_events", id="model-private",
                                    args={"host": "WS", "limit": 3})])
        self.enterContext(patch.object(agent, "create_local_model", return_value=fake))
        search = self.enterContext(patch(
            "src.agent_tools.search_events",
            return_value=[dict(e, extra="private") for e in events[::-1]],
        ))
        job = jobs.submit_job("private", idempotency_key="private-key")
        self.assertTrue(worker.run_once())
        saved = history.get_investigation_by_id(job["investigation_id"])
        self.assertEqual(saved["verdict"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual([e["event_id"] for e in saved["timeline"]], [e["event_id"] for e in events])
        self.assertEqual(saved["tools"], [{"tool_name": "search_security_events"}])
        self.assertNotIn("private", str(saved))
        self.assertNotIn("private", self.log.read_text())
        records, invalid = alert_processor.load_audit_events(self.log)
        self.assertEqual(invalid, 0)
        self.assertEqual({r["investigation_id"] for r in records}, {job["investigation_id"]})
        self.assertEqual([r["event_type"] for r in records], [
            "job_submitted", "job_claimed", "investigation_started", "request_validated",
            "tool_requested", "tool_completed", "correlation_checked", "policy_enforced",
            "job_completed", "investigation_completed",
        ])
        self.assertEqual(records[7]["metadata"]["original_verdict"], "CLOSE_AS_BENIGN")
        self.assertEqual(records[7]["metadata"]["verdict"], "INSUFFICIENT_EVIDENCE")
        self.assertIn("AI-001", {a["rule_id"] for a in alert_processor.generate_alerts(records)})
        self.assertEqual(jobs.submit_job("private", idempotency_key="private-key")["status"],
                         "completed")
        self.assertFalse(worker.run_once())
        self.invoke.assert_called_once()
        search.assert_called_once()
        self.model.assert_called_once()

    def test_controlled_failures(self):
        for code in ("MODEL_TIMEOUT", "TOOL_FAILURE", "RECURSION_LIMIT", "MODEL_NOT_FOUND"):
            with self.subTest(code=code):
                self.invoke.side_effect = InvestigationError(code, "PRIVATE")
                job = jobs.submit_job("PRIVATE")
                self.assertTrue(worker.run_once())
                self.assertEqual(jobs.get_job(job["job_id"])["error_code"], code)
        self.assertEqual(history.list_investigations()["total"], 0)
        self.assertEqual(self.log.read_text().count("investigation_failed"), 4)
        self.assertNotIn("PRIVATE", self.log.read_text())

    def test_invalid_verdict_evidence_and_unexpected_policy_error(self):
        self.invoke.return_value = agent_response("UNRECOGNIZED")
        jobs.submit_job("test")
        worker.run_once()
        self.invoke.return_value = agent_response()
        self.invoke.return_value["messages"].insert(0, SimpleNamespace(
            type="tool", content=json.dumps({"ok": True, "events": [{"event_id": "bad"}]})
        ))
        jobs.submit_job("test")
        worker.run_once()
        self.invoke.return_value = agent_response()
        with patch.object(agent, "enforce_correlation_policy", side_effect=RuntimeError("PRIVATE")):
            jobs.submit_job("test")
            worker.run_once()
        self.assertEqual({j["error_code"] for j in jobs.list_jobs()["jobs"]},
                         {"INVALID_VERDICT", "INVALID_EVIDENCE", "EXECUTION_FAILURE"})
        self.assertNotIn("PRIVATE", self.log.read_text())
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_direct_cli_pipeline_remains_independent(self):
        jobs.submit_job("queued")
        with jobs.worker_claim():
            result = agent.execute_investigation("direct")
            self.assertEqual(history.get_investigation_by_id(result["investigation_id"])["verdict"],
                             "CLOSE_AS_BENIGN")
            self.assertEqual(jobs.list_jobs(status="running")["total"], 1)

    def test_job_log_failure_does_not_repeat_submission_or_execution(self):
        with patch.object(audit, "write_job_event", side_effect=OSError("PRIVATE")), \
                patch("sys.stderr", new_callable=io.StringIO) as diagnostic:
            job = jobs.submit_job("private")
            self.assertTrue(worker.run_once())
        self.assertNotIn("PRIVATE", diagnostic.getvalue())
        self.assertEqual(jobs.get_job(job["job_id"])["status"], "completed")
        self.assertFalse(worker.run_once())
        self.invoke.assert_called_once()

    def test_audit_failure_before_inference(self):
        job = jobs.submit_job("private")
        with patch.object(agent, "write_audit_event", side_effect=OSError("PRIVATE")):
            worker.run_once()
        self.model.assert_not_called()
        self.assertEqual(jobs.get_job(job["job_id"])["error_code"], "EXECUTION_FAILURE")
        self.assertNotIn("PRIVATE", self.log.read_text())

    def test_audit_failure_after_commit_does_not_downgrade_or_repeat(self):
        def append(*args, **kwargs):
            if args[1] == "investigation_completed":
                raise OSError("PRIVATE")
            audit.write_audit_event(*args, **kwargs)

        job = jobs.submit_job("private")
        with patch.object(agent, "write_audit_event", side_effect=append), \
                patch("sys.stderr", new_callable=io.StringIO) as diagnostic:
            worker.run_once()
        self.assertNotIn("PRIVATE", diagnostic.getvalue())
        self.assertEqual(jobs.get_job(job["job_id"])["status"], "completed")
        self.assertFalse(worker.run_once())
        self.invoke.assert_called_once()

    def test_rollback_on_insert_or_completion_failure(self):
        for target in ("INSERT ON investigations", "UPDATE ON investigation_jobs "
                       "WHEN NEW.status='completed'"):
            with self.subTest(target=target):
                self.sql(f"""CREATE TRIGGER abort_save BEFORE {target}
                             BEGIN SELECT RAISE(ABORT, 'PRIVATE'); END""")
                job = jobs.submit_job("private")
                worker.run_once()
                self.assertEqual(jobs.get_job(job["job_id"])["error_code"],
                                 "INVESTIGATION_STORAGE_FAILURE")
                self.assertIsNone(history.get_investigation_by_id(job["investigation_id"]))
                self.assertNotIn("PRIVATE", self.log.read_text())
                self.sql("DROP TRIGGER abort_save")
        self.assertFalse(worker.run_once())
        self.assertEqual(self.invoke.call_count, 2)
