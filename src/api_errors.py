"""Closed public errors for the protected interface only."""

from enum import Enum
from uuid import uuid4

from fastapi.responses import JSONResponse
from pydantic import BaseModel, field_validator


class Error(Enum):
    MALFORMED = 400, "Malformed request."
    AUTH = 401, "Authorization required."
    DENIED = 403, "Operation not permitted."
    MISSING = 404, "Job not found."
    MISSING_RESULT = 404, "Investigation not found."
    TIMEOUT = 408, "Request timed out."
    CONFLICT = 409, "Idempotency key already used for another request."
    TERMINAL = 409, "Job cannot be cancelled."
    PENDING = 409, "Result not ready."
    UNAVAILABLE = 409, "Job has no result."
    LARGE = 413, "Request too large."
    MEDIA = 415, "UTF-8 JSON required."
    INVALID = 422, "Invalid request parameters."
    LIMITED = 429, "Request limit reached."
    INTERNAL = 500, "Internal service error."
    SERVICE = 503, "Investigation service unavailable."

    @property
    def status(self):
        return self.value[0]


class ErrorBody(BaseModel, strict=True, extra="forbid", frozen=True):
    detail: str

    @field_validator("detail")
    @classmethod
    def fixed_message(cls, value):
        if value not in {error.value[1] for error in Error}:
            raise ValueError("Unsupported error.")
        return value


class Rejection(Exception):
    def __init__(self, error: Error, *, retry_after: int = 10):
        super().__init__(error.name)
        self.error = error
        self.retry_after = retry_after


def request_id(request) -> str:
    if not hasattr(request.state, "correlation_id"):
        request.state.correlation_id = str(uuid4())
    return request.state.correlation_id


def error_response(request, failure: Rejection) -> JSONResponse:
    error = failure.error
    headers = {"Cache-Control": "no-store", "X-Request-ID": request_id(request)}
    if error is Error.AUTH:
        headers["WWW-Authenticate"] = "Bearer"
    if error is Error.LIMITED:
        headers["Retry-After"] = str(max(1, min(60, failure.retry_after)))
    if error is Error.TIMEOUT:
        headers["Connection"] = "close"
    body = ErrorBody(detail=error.value[1])
    return JSONResponse(body.model_dump(), status_code=error.status, headers=headers)
