"""Security boundary for isolated protected handlers. This module registers no routes."""

import sqlite3
import time

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from src.api_errors import Error, Rejection, error_response, request_id
from src.api_schemas import InvestigationPage
from src.dashboard_api_schemas import InvestigationStatistics
from src.api_security_audit import AuditUnavailable
from src.investigation_errors import InvestigationError
from src.job_api_requests import identify, parse_authorized
from src.job_api_schemas import CancellationResponse, JobPage, JobResult, JobSummary
from src.job_repository import JobError


_INTENTS = {"submit": "job_submission_requested", "cancel": "job_cancel_requested"}
# The trusted synchronous handler returns one of these dispositions and a validated projection.
_SUCCESS = {
    ("submit", "created"): ("job_submission_accepted", JobSummary, 202),
    ("submit", "replay"): ("job_submission_replayed", JobSummary, 200),
    ("cancel", "immediate"): ("job_cancel_resolved", CancellationResponse, 200),
    ("cancel", "pending"): ("job_cancel_resolved", CancellationResponse, 202),
    ("cancel", "repeated"): ("job_cancel_resolved", CancellationResponse, 200),
    ("cancel", "still_pending"): ("job_cancel_resolved", CancellationResponse, 202),
    ("list", "disclosure"): ("api_read", JobPage, 200),
    ("status", "disclosure"): ("api_read", JobSummary, 200),
    ("history", "disclosure"): ("api_read", InvestigationPage, 200),
    ("detail", "disclosure"): ("investigation_result_access", JobResult, 200),
    ("metrics", "disclosure"): ("api_read", InvestigationStatistics, 200),
    ("result", "disclosure"): ("investigation_result_access", JobResult, 200),
}
_FAILURES = {
    "INVESTIGATION_NOT_FOUND": (Error.MISSING_RESULT, "api_access_denied", "invisible"),
    "JOB_NOT_FOUND": (Error.MISSING, "api_access_denied", "invisible"),
    "INVALID_TRANSITION": (Error.TERMINAL, "job_transition_denied", "terminal"),
    "RESULT_NOT_READY": (Error.PENDING, "job_transition_denied", "pending"),
    "RESULT_UNAVAILABLE": (Error.UNAVAILABLE, "job_transition_denied", "unavailable"),
    "IDEMPOTENCY_CONFLICT": (Error.CONFLICT, "job_submission_conflict", "conflict"),
    "QUEUE_FULL": (Error.LIMITED, "job_capacity_denied", "queue"),
    "PRINCIPAL_FULL": (Error.LIMITED, "job_capacity_denied", "principal"),
    "CREATION_LIMIT": (Error.LIMITED, "api_rate_limited", "creation"),
}
_STORAGE_FAILURE = (Error.SERVICE, "api_operation_failed", "storage")


def _respond(command, handler, audit):
    """Run off the event loop. The handler must close its transaction before returning."""
    action = command.action
    if action in _INTENTS:
        audit(_INTENTS[action], "intent")
    reason, model = handler(command)
    event, expected, status = _SUCCESS[action, reason]
    if type(model) is not expected:
        raise JobError("JOB_STORAGE_FAILURE")
    # Revalidate after serialization to catch mutations of nested collections.
    model = expected.model_validate(model.model_dump())
    reference = None
    headers = {"Cache-Control": "no-store", "X-Request-ID": command.request_id}
    if action == "submit":
        if reason == "created" and model.status != "queued":
            raise JobError("JOB_STORAGE_FAILURE")
        reference = model.job_id
        headers["Location"] = f"/api/v1/jobs/{reference}"
    elif action in ("list", "history"):
        query = command.query
        if ((model.limit, model.offset) != (query.limit, query.offset)
                or action == "list" and query.status and any(job.status != query.status for job in model.jobs)):
            raise JobError("JOB_STORAGE_FAILURE")
    elif action == "detail":
        if model.investigation_id != command.investigation_id:
            raise JobError("JOB_STORAGE_FAILURE")
        reference = model.investigation_id
    elif action != "metrics":
        reference = command.job_id
        if action != "result" and model.job_id != reference:
            raise JobError("JOB_STORAGE_FAILURE")
        if action == "cancel" and (status == 202) != (model.status == "running"):
            raise JobError("JOB_STORAGE_FAILURE")
    response = JSONResponse(model.model_dump(), status_code=status, headers=headers)
    # Only an actual commit remains authoritative on a failed outcome append.
    committed = reason in ("created", "immediate", "pending")
    audit(event, reason, object_id=reference, required=not committed)
    return response


async def protected_operation(request: Request, action: str, handler) -> JSONResponse:
    """Authenticate before reading. Charge even malformed, denied and replayed attempts."""
    start = time.monotonic()
    correlation = request_id(request)
    limits = request.app.state.attempts
    stream = request.app.state.security_audit
    principal = None

    def audit(event, reason, *, object_id=None, required=True):
        try:
            stream.record(event, action, correlation, reason, principal=principal, object_id=object_id,
                          duration_ms=int((time.monotonic() - start) * 1000))
        except Exception:
            stream.degraded()
            if required:
                raise AuditUnavailable from None

    try:
        try:
            principal = identify(request)
        except Rejection as denied:
            if denied.error is Error.AUTH:
                limits.failed_authentication()
            raise
        limits.charge(principal, action)
        command = await parse_authorized(request, action, principal)
        return await run_in_threadpool(_respond, command, handler, audit)
    except Rejection as rejected:
        failure = rejected
        if failure.error is Error.AUTH:
            event, reason = "api_authentication_failed", "credentials"
        elif failure.error is Error.DENIED:
            event, reason = "api_access_denied", "permission"
        elif failure.error is Error.LIMITED:
            event, reason = "api_rate_limited", "attempt" if principal else "anonymous"
        else:
            event, reason = "api_request_invalid", failure.error.name.lower()
    except JobError as error:
        code, event, reason = _FAILURES.get(error.code, _STORAGE_FAILURE)
        failure = Rejection(code)
    except AuditUnavailable:
        return error_response(request, Rejection(Error.SERVICE))
    except (ValueError, KeyError, TypeError, sqlite3.Error, InvestigationError, OSError):
        failure = Rejection(Error.SERVICE)
        event, reason = "api_operation_failed", "storage"
    except Exception:
        failure = Rejection(Error.INTERNAL)
        event, reason = "api_operation_failed", "internal"
    await run_in_threadpool(audit, event, reason, required=False)
    return error_response(request, failure)
