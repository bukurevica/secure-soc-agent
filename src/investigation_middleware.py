"""Synchronous dispatch controls for the application's per-run LangChain agent."""

from langchain.agents.middleware import AgentMiddleware

from src.audit_logger import ALLOWED_TOOL_NAMES, write_audit_event
from src.execution_control import ExecutionStopped
from src.tool_telemetry import audit_invocation


class InvestigationMiddleware(AgentMiddleware):
    def __init__(self, control, investigation_id):
        self.control = control
        self.investigation_id = investigation_id

    def wrap_model_call(self, request, handler):
        self.control.before_model()
        result = handler(request)
        self.control.check()
        try:
            calls = []
            for message in result.result:
                if getattr(message, "invalid_tool_calls", None):
                    self.control.stop("TOOL_DISPATCH_REJECTED")
                calls.extend(getattr(message, "tool_calls", ()))
            if any(call.get("name") not in ALLOWED_TOOL_NAMES for call in calls):
                self.control.stop("TOOL_DISPATCH_REJECTED")
            self.control.reserve(calls)
        except ExecutionStopped as error:
            if self.investigation_id and error.code in {
                "TOOL_BUDGET_EXCEEDED", "TOOL_DISPATCH_REJECTED"
            }:
                write_audit_event(self.investigation_id, "tool_blocked", status="denied",
                                  metadata={"error_code": error.code})
            raise
        return result

    def wrap_tool_call(self, request, handler):
        call = request.tool_call
        key = call.get("id")
        number = self.control.consume(key, call.get("name"))
        try:
            if self.investigation_id is None:
                # Evaluation has no operational audit trail.
                self.control.check()
                return handler(request)
            return audit_invocation(self.control, self.investigation_id, call, number,
                                    lambda: handler(request))
        finally:
            self.control.finish(key)
