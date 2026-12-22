from unittest.mock import patch

from src import investigation_agent as agent, investigation_worker as worker
from src import investigation_repository as history, job_repository as jobs
from src.execution_control import ExecutionStopped
from tests.fixtures.investigation_jobs import InvestigationJobTestCase, agent_response


class DeadlineTests(InvestigationJobTestCase):
    def setUp(self):
        super().setUp()
        self.now = 0
        self.enterContext(patch("src.execution_control.monotonic_ns", side_effect=lambda: self.now))
        self.model = self.enterContext(patch.object(agent, "create_investigation_agent"))
        self.model.return_value.invoke.return_value = agent_response()

    def expire_after(self, module, name):
        original = getattr(module, name)

        def expire(*args, **kwargs):
            result = original(*args, **kwargs)
            self.now = 600_000_000_000
            return result

        return patch.object(module, name, new=expire)

    def check_timeout(self):
        job = jobs.submit_job("synthetic")
        worker.run_once()
        self.assertEqual(jobs.get_job(job["job_id"])["error_code"],
                         "INVESTIGATION_DEADLINE_EXCEEDED")
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_expiry_after_insert_rolls_back(self):
        with self.expire_after(history, "insert_snapshot"):
            self.check_timeout()

    def test_expiry_after_completion_update_rolls_back(self):
        original = jobs._transition

        def expire(*args, **kwargs):
            result = original(*args, **kwargs)
            if result["status"] == "completed":
                self.now = 600_000_000_000
            return result

        with patch.object(jobs, "_transition", side_effect=expire):
            self.check_timeout()

    def test_expiry_inside_direct_save_rolls_back(self):
        with self.expire_after(history, "insert_snapshot"), self.assertRaises(ExecutionStopped):
            agent.execute_investigation("synthetic")
        self.assertEqual(history.list_investigations()["total"], 0)

    def test_before_model_initialization(self):
        with self.expire_after(jobs, "_claim"):
            self.check_timeout()
        self.model.assert_not_called()

    def test_during_model_initialization(self):
        with self.expire_after(agent, "create_investigation_agent"):
            self.check_timeout()
        self.model.return_value.invoke.assert_not_called()

    def test_during_inference(self):
        with self.expire_after(self.model.return_value, "invoke"):
            self.check_timeout()

    def test_during_evidence(self):
        with self.expire_after(agent, "build_evidence_timeline"):
            self.check_timeout()

    def test_during_policy(self):
        with self.expire_after(agent, "enforce_correlation_policy"):
            self.check_timeout()

    def test_queue_wait_excluded(self):
        job = jobs.submit_job("synthetic")
        self.now = 999_000_000_000
        worker.run_once()
        self.assertEqual(jobs.get_job(job["job_id"])["status"], "completed")

    def test_expiry_after_writer_acquisition(self):
        with self.expire_after(jobs._Claim, "_owned"):
            self.check_timeout()

    def test_last_tick_before_cutoff_can_commit(self):
        def invoke(*args, **kwargs):
            self.now = 600_000_000_000 - 1
            return agent_response()

        self.model.return_value.invoke.side_effect = invoke
        job = jobs.submit_job("synthetic")
        worker.run_once()
        self.assertEqual(jobs.get_job(job["job_id"])["status"], "completed")
        self.assertEqual(history.list_investigations()["total"], 1)
