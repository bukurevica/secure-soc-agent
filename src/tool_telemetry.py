from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

from src.execution_control import ExecutionStopped

from src.audit_logger import (
    ALLOWED_TOOL_NAMES,
    write_audit_event,
)

def parse_tool_response(
    message: Any,
) -> dict[str, Any] | None:
    """Safely parse a structured tool response."""

    if getattr(message, "type", None) != "tool":
        return None

    if getattr(message, "status", None) == "error":
        return None

    content = getattr(message, "content", None)

    if not isinstance(content, str):
        return None

    try:
        result = json.loads(content)

    except json.JSONDecodeError:
        return None

    if not isinstance(result, dict):
        return None

    if type(result.get("ok")) is not bool:
        return None

    return result

def get_result_count(
    result: dict[str, Any],
) -> int | None:
    """Determine the number of returned security events."""

    if result.get("ok") is not True:
        return None

    if "events" in result:
        events = result["events"]

        if not isinstance(events, list):
            return None

        return len(events)

    if "event" in result:
        event = result["event"]

        if event is None:
            return 0

        if isinstance(event, dict):
            return 1

    return None

def log_tool_activity(
    investigation_id: str,
    messages: list[Any],
) -> None:
    """Legacy message replay helper. Never replay a live instrumented run."""

    pending_calls: dict[str, dict[str, Any]] = {}
    seen_ids: set[str] = set()

    for message in messages:

        if getattr(message, "type", None) == "ai":

            tool_calls = getattr(message, "tool_calls", None) or []

            for call in tool_calls:

                if not isinstance(call, dict):
                    continue

                tool_name = call.get("name")
                call_id = call.get("id")
                arguments = call.get("args", {})

                if (
                    not isinstance(tool_name, str)
                    or tool_name not in ALLOWED_TOOL_NAMES
                ):
                    continue

                if not isinstance(call_id, str) or not call_id:
                    continue

                if call_id in seen_ids:
                    continue

                seen_ids.add(call_id)

                local_call_id = str(uuid4())

                metadata = {
                    "tool_name": tool_name,
                    "tool_call_id": local_call_id,
                }

                if isinstance(arguments, dict):
                    requested_limit = arguments.get("limit")

                    if (
                        type(requested_limit) is int
                        and requested_limit >= 0
                    ):
                        metadata["requested_limit"] = requested_limit

                pending_calls[call_id] = metadata

                write_audit_event(
                    investigation_id,
                    "tool_requested",
                    status="started",
                    metadata=metadata,
                )

        elif getattr(message, "type", None) == "tool":

            call_id = getattr(message, "tool_call_id", None)

            if not isinstance(call_id, str):
                continue

            if call_id not in pending_calls:
                continue

            metadata = pending_calls.pop(call_id).copy()

            result = parse_tool_response(message)

            if (
                result is None
                or result.get("ok") is not True
                or getattr(message, "name", None)
                != metadata["tool_name"]
            ):
                write_audit_event(
                    investigation_id,
                    "tool_failed",
                    status="failure",
                    metadata=metadata,
                )
                continue

            result_count = get_result_count(result)

            if result_count is None:
                write_audit_event(
                    investigation_id,
                    "tool_failed",
                    status="failure",
                    metadata=metadata,
                )
                continue

            metadata["result_count"] = result_count

            effective_limit = result.get("result_limit")

            if type(effective_limit) is int and effective_limit >= 0:
                metadata["effective_limit"] = effective_limit

            truncated = result.get("truncated")

            if type(truncated) is bool:
                metadata["truncated"] = truncated

            write_audit_event(
                investigation_id,
                "tool_completed",
                status="success",
                metadata=metadata,
            )

    for metadata in pending_calls.values():
        write_audit_event(
            investigation_id,
            "tool_failed",
            status="failure",
            metadata=metadata,
        )

def audit_invocation(control, investigation_id, call, number, invoke):
    """Measure the actual handler, keeping arguments and results out of JSONL."""
    fields = {"tool_name": call["name"], "tool_call_id": str(uuid4()),
              "tool_call_number": number}
    limit = call.get("args", {}).get("limit")
    if type(limit) is int and limit >= 0:
        fields["requested_limit"] = limit

    def record(event, status):
        try:
            write_audit_event(investigation_id, event, status=status, metadata=fields.copy())
        except Exception:
            control.stop("TOOL_AUDIT_FAILURE")

    record("tool_requested", "started")
    try:
        control.check()
    except ExecutionStopped:
        record("tool_blocked", "denied")
        raise
    start = control.clock()
    response = None
    try:
        response = invoke()
        return response
    finally:
        fields["duration_ms"] = (control.clock() - start) // 1_000_000
        try:
            result = parse_tool_response(response)
            count = get_result_count(result) if result else None
            if (count is None or response.name != call["name"]
                    or response.tool_call_id != call["id"]):
                record("tool_failed", "failure")
            else:
                fields["result_count"] = count
                effective = result.get("result_limit")
                if type(effective) is int and effective >= 0:
                    fields["effective_limit"] = effective
                if type(result.get("truncated")) is bool:
                    fields["truncated"] = result["truncated"]
                record("tool_completed", "success")
        except Exception:
            control.stop("TOOL_AUDIT_FAILURE")
