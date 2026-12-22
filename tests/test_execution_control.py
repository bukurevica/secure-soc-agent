import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from src.execution_control import ExecutionControl, ExecutionStopped


def batch(*keys):
    return [{"id": key, "name": "get_security_event"} for key in keys]


class ControlTests(unittest.TestCase):
    def test_deadline_boundary_and_latch(self):
        now = 0
        control = ExecutionControl(clock=lambda: now)
        now = 600_000_000_000 - 1
        control.check()
        now += 1
        with self.assertRaises(ExecutionStopped) as error:
            control.check()
        self.assertEqual(error.exception.code, "INVESTIGATION_DEADLINE_EXCEEDED")
        now = 0
        with self.assertRaises(ExecutionStopped):
            control.before_model()

    def test_parallel_replay_cannot_consume_twice(self):
        control = ExecutionControl()
        control.reserve(batch("one"))
        barrier = Barrier(8)

        def attempt(_):
            barrier.wait(10)
            try:
                return control.consume("one", "get_security_event")
            except ExecutionStopped:
                return None

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(attempt, range(8))).count(1), 1)
        with self.assertRaises(ExecutionStopped):
            control.finish("one")

    def test_overflow_latches_and_isolated_runs(self):
        control = ExecutionControl()
        with self.assertRaises(ExecutionStopped):
            control.reserve(batch(*map(str, range(9))))
        for action in (control.check, control.before_model, lambda: control.reserve([]),
                       lambda: control.consume("0", "get_security_event")):
            with self.assertRaises(ExecutionStopped) as error:
                action()
            self.assertEqual(error.exception.code, "TOOL_BUDGET_EXCEEDED")
        ExecutionControl().seal(0)

    def test_unfinished_or_unreserved_calls_cannot_seal(self):
        control = ExecutionControl()
        control.reserve(batch("one"))
        with self.assertRaises(ExecutionStopped):
            control.seal(1)
        with self.assertRaises(ExecutionStopped):
            ExecutionControl().seal(1)

    def test_an_unseen_or_renamed_tool_is_rejected(self):
        for key, name in (("one", "other"), ("two", "get_security_event")):
            control = ExecutionControl()
            control.reserve(batch("one"))
            with self.assertRaises(ExecutionStopped):
                control.consume(key, name)
            with self.assertRaises(ExecutionStopped):
                control.authorize_result()

    def test_wall_clock_changes_cannot_extend_execution(self):
        from unittest.mock import patch

        tick = 0
        control = ExecutionControl(clock=lambda: tick)
        with patch("time.time", return_value=10**12):
            control.check()
        tick = 601_000_000_000
        with patch("time.time", return_value=-1), self.assertRaises(ExecutionStopped):
            control.check()
