"""Protected wire models. Project validated repository records before serialization."""

from datetime import datetime, timedelta
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, Field, field_validator, model_validator

from src.api_schemas import InvestigationDetail, InvestigationId, ToolCall
from src.audit_logger import JOB_FAILURES
from src.investigation_request import validate_request
from src.investigation_repository import TIMELINE_FIELDS, validate_investigation_id


JobStatus = Literal["queued", "running", "completed", "failed", "cancelled"]
Failure = Literal["deadline_exceeded", "tool_budget_exceeded", "model_timeout",
                  "recursion_limit", "interrupted", "storage_failure", "execution_failed"]
Duration = Annotated[int, Field(ge=0, le=2**63 - 1)]
_FAILURES = {
    "INVESTIGATION_DEADLINE_EXCEEDED": "deadline_exceeded",
    "TOOL_BUDGET_EXCEEDED": "tool_budget_exceeded",
    "MODEL_TIMEOUT": "model_timeout",
    "RECURSION_LIMIT": "recursion_limit",
    "WORKER_INTERRUPTED": "interrupted",
    "INVESTIGATION_STORAGE_FAILURE": "storage_failure",
}


def _utc(value: str) -> str:
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() != timedelta(0) or parsed.isoformat(timespec="microseconds") != value:
        raise ValueError("Invalid UTC timestamp.")
    return value


Timestamp = Annotated[str, AfterValidator(_utc)]


class Contract(BaseModel, strict=True, extra="forbid", frozen=True, hide_input_in_errors=True):
    pass


class JobSubmission(Contract):
    request: str = Field(repr=False)

    @field_validator("request")
    @classmethod
    def normalize(cls, value):
        return validate_request(value)


class JobSummary(Contract):
    job_id: InvestigationId
    status: JobStatus
    created_at: Timestamp
    updated_at: Timestamp
    started_at: Timestamp | None
    completed_at: Timestamp | None
    cancel_requested_at: Timestamp | None
    duration_ms: Duration | None
    error_code: Failure | None

    @model_validator(mode="after")
    def check_state(self) -> Self:
        started = self.started_at is not None
        ended = self.status in ("completed", "failed", "cancelled")
        marker = self.cancel_requested_at
        if (
            started != (self.status in ("running", "completed", "failed")
                        or (self.status == "cancelled" and marker is not None))
            or ended != (self.completed_at is not None)
            or (started and ended) != (self.duration_ms is not None)
            or (self.status == "failed") != (self.error_code is not None)
            or not self.created_at <= (self.started_at or self.updated_at) <= self.updated_at
            or self.updated_at != (self.completed_at or marker or self.started_at or self.created_at)
            or (marker and (self.status not in ("running", "cancelled")
                            or not started or not self.started_at <= marker <= self.updated_at))
        ):
            raise ValueError("Inconsistent job state.")
        return self

    @classmethod
    def from_record(cls, record) -> Self:
        """Accept repository summaries (which omit a null cancellation marker) or SQL rows."""
        fields = {name: record[name] for name in JobSummary.model_fields
                  if name != "cancel_requested_at"}
        fields["cancel_requested_at"] = (record["cancel_requested_at"]
                                         if "cancel_requested_at" in record.keys() else None)
        validate_investigation_id(record["investigation_id"])
        code = fields["error_code"]
        if code is not None:
            if type(code) is not str or code not in JOB_FAILURES:
                raise ValueError("Unknown failure.")
            fields["error_code"] = _FAILURES.get(code, "execution_failed")
        job = cls.model_validate(fields)
        attempts = record["attempt_count"]
        if type(attempts) is not int or attempts != int(job.started_at is not None):
            raise ValueError("Inconsistent attempts.")
        return job


class CancellationResponse(JobSummary):
    @model_validator(mode="after")
    def check_cancellation(self) -> Self:
        if self.status != "cancelled" and not (self.status == "running" and self.cancel_requested_at):
            raise ValueError("Cancellation not acknowledged.")
        return self


class JobQuery(Contract):
    limit: int = Field(default=25, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=10_000)
    status: JobStatus | None = None


class JobPage(Contract):
    jobs: list[JobSummary] = Field(max_length=100)
    total: int = Field(ge=0)
    count: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0, le=10_000)
    has_more: bool

    @model_validator(mode="after")
    def check_page(self) -> Self:
        if (
            self.count != len(self.jobs)
            or self.count != min(self.limit, max(0, self.total - self.offset))
            or self.has_more != (self.offset + self.count < self.total)
            or len({job.job_id for job in self.jobs}) != self.count
            or any(a.created_at < b.created_at for a, b in zip(self.jobs, self.jobs[1:]))
        ):
            raise ValueError("Inconsistent page.")
        return self


class ResultTool(ToolCall, extra="forbid"):
    pass


class JobResult(InvestigationDetail, extra="forbid", frozen=True, hide_input_in_errors=True):
    duration_ms: Duration
    tools: list[ResultTool]

    @field_validator("timeline", mode="before")
    @classmethod
    def check_fields(cls, value):
        if type(value) is not list or any(
            type(event) is not dict or set(event) != set(TIMELINE_FIELDS) for event in value
        ):
            raise ValueError("Invalid stored timeline.")
        return value

    @classmethod
    def from_snapshot(cls, record, snapshot) -> Self:
        """The caller must already have selected an owned row in the same read transaction."""
        job = JobSummary.from_record(record)
        if job.status != "completed" or snapshot is None:
            raise ValueError("Missing completed job.")
        result = cls.model_validate(snapshot)
        if result.investigation_id != record["investigation_id"]:
            raise ValueError("Mismatched snapshot.")
        return result
