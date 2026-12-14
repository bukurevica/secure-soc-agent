import unittest
import httpx
import sqlite3
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from langgraph.errors import GraphRecursionError

from src.investigation_agent import extract_final_report, run_investigation
from src.investigation_errors import InvestigationError
from src.local_model import create_local_model
from src.agent_tools import (
    get_security_event,
    search_security_events,
    get_host_activity_around_event,
)

class InvestigationErrorTests(unittest.TestCase):

    def test_missing_report_raises_controlled_error(self):
        result = {"messages": []}

        with self.assertRaises(InvestigationError) as context:
            extract_final_report(result)

        self.assertEqual(context.exception.code, "MISSING_REPORT")

    def test_invalid_verdict_raises_controlled_error(self):
        result = {
            "messages": [
                SimpleNamespace(
                    type="ai",
                    tool_calls=[],
                    content="VERDICT: UNKNOWN",
                )
            ]
        }

        with self.assertRaises(InvestigationError) as context:
            extract_final_report(result)

        self.assertEqual(context.exception.code, "INVALID_VERDICT")

    def test_conflicting_verdicts_raise_controlled_error(self):
        result = {
            "messages": [
                SimpleNamespace(
                    type="ai",
                    tool_calls=[],
                    content=(
                        "VERDICT: CLOSE_AS_BENIGN\n"
                        "VERDICT: ESCALATE_TO_TIER_2"
                    ),
                )
            ]
        }

        with self.assertRaises(InvestigationError) as context:
            extract_final_report(result)

        self.assertEqual(context.exception.code, "INVALID_VERDICT")

    def test_unavailable_model_raises_controlled_error(self):

        with patch(
            "httpx.HTTPTransport.handle_request",
            side_effect=httpx.ConnectError(
                "Simulated connection failure"
            ),
        ):
            with self.assertRaises(InvestigationError) as context:
                create_local_model()

        self.assertEqual(
            context.exception.code,
            "MODEL_UNAVAILABLE",
        )

        self.assertEqual(
            context.exception.to_dict()["status"],
            "INVESTIGATION_FAILED",
        )

        self.assertIsInstance(
            context.exception.__cause__,
            ConnectionError,
        )

    def test_missing_model_raises_controlled_error(self):

        with patch(
            "httpx.HTTPTransport.handle_request",
            return_value=httpx.Response(
                status_code=200,
                json={"models": []},
            ),
        ):
            with self.assertRaises(InvestigationError) as context:
                create_local_model()

        self.assertEqual(
            context.exception.code,
            "MODEL_NOT_FOUND",
        )

        self.assertEqual(
            context.exception.to_dict()["status"],
            "INVESTIGATION_FAILED",
        )

    def test_connection_loss_during_investigation(self):

        mock_agent = MagicMock()

        mock_agent.invoke.side_effect = ConnectionError(
            "Simulated connection loss during inference"
        )

        with patch(
            "src.investigation_agent.create_investigation_agent",
            return_value=mock_agent,
        ):
            with self.assertRaises(InvestigationError) as context:
                run_investigation("Investigate activity on WS-104")

        self.assertEqual(
            context.exception.code,
            "MODEL_CONNECTION_LOST",
        )

        self.assertEqual(
            context.exception.to_dict()["status"],
            "INVESTIGATION_FAILED",
        )

        self.assertIsInstance(
            context.exception.__cause__,
            ConnectionError,
        )

    def test_model_initialization_timeout(self):

        with patch(
            "httpx.HTTPTransport.handle_request",
            side_effect=httpx.ReadTimeout(
                "Simulated initialization timeout"
            ),
        ) as mock_request:

            with self.assertRaises(InvestigationError) as context:
                create_local_model()

        self.assertEqual(
            context.exception.code,
            "MODEL_TIMEOUT",
        )

        self.assertIsInstance(
            context.exception.__cause__,
            httpx.TimeoutException,
        )

        request = mock_request.call_args.args[-1]

        self.assertEqual(
            request.extensions["timeout"],
            {
                "connect": 10.0,
                "read": 120.0,
                "write": 30.0,
                "pool": 10.0,
            },
        )

    def test_model_inference_timeout(self):

        mock_agent = MagicMock()

        mock_agent.invoke.side_effect = httpx.ReadTimeout(
            "Simulated inference timeout"
        )

        with patch(
            "src.investigation_agent.create_investigation_agent",
            return_value=mock_agent,
        ):
            with self.assertRaises(InvestigationError) as context:
                run_investigation("Investigate activity on WS-104")

        self.assertEqual(
            context.exception.code,
            "MODEL_TIMEOUT",
        )

        self.assertIsInstance(
            context.exception.__cause__,
            httpx.TimeoutException,
        )

    def test_recursion_limit_raises_controlled_error(self):

        mock_agent = MagicMock()

        mock_agent.invoke.side_effect = GraphRecursionError(
            "Simulated recursion limit reached"
        )

        with patch(
            "src.investigation_agent.create_investigation_agent",
            return_value=mock_agent,
        ):
            with self.assertRaises(InvestigationError) as context:
                run_investigation("Investigate activity on WS-104")

        self.assertEqual(
            context.exception.code,
            "RECURSION_LIMIT",
        )

        self.assertEqual(
            context.exception.to_dict()["status"],
            "INVESTIGATION_FAILED",
        )

        self.assertIsInstance(
            context.exception.__cause__,
            GraphRecursionError,
        )

    def test_database_failures_raise_controlled_errors(self):

        tools = [
            (
                get_security_event,
                "src.agent_tools.get_event_by_id",
                {"event_id": "EVT-000050"},
            ),
            (
                search_security_events,
                "src.agent_tools.search_events",
                {"host": "WS-104"},
            ),
            (
                get_host_activity_around_event,
                "src.agent_tools.get_events_around_page",
                {"event_id": "EVT-000050"},
            ),
        ]

        errors = [
            sqlite3.OperationalError,
            FileNotFoundError,
        ]

        for tool, target, arguments in tools:
            for error_type in errors:

                with self.subTest(
                    tool=tool.name,
                    error=error_type.__name__,
                ):
                    with patch(
                        target,
                        side_effect=error_type(
                            "Simulated database failure"
                        ),
                    ):
                        with self.assertRaises(
                            InvestigationError
                        ) as context:
                            tool.invoke(arguments)

                    self.assertEqual(
                        context.exception.code,
                        "TOOL_FAILURE",
                    )

                    self.assertIsInstance(
                        context.exception.__cause__,
                        error_type,
                    )