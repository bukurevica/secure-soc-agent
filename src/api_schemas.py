"""Request and response contracts for the local investigation API."""

from datetime import datetime
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    Field,
    NonNegativeInt,
    field_validator,
    model_validator,
)

from src import investigation_repository as repository
from src.correlation_policy import extract_verdict


def _canonical_id(value: str) -> str:
    repository.validate_investigation_id(value)
    return value


InvestigationId = Annotated[str, AfterValidator(_canonical_id)]
PageSize = Annotated[int, Field(ge=1, le=repository.MAX_INVESTIGATION_PAGE_SIZE)]
Offset = Annotated[int, Field(ge=0, le=repository.MAX_INVESTIGATION_OFFSET)]


class Pagination(BaseModel, extra="forbid"):
    limit: PageSize = 25
    offset: Offset = 0

    @field_validator("limit", "offset", mode="before")
    @classmethod
    def require_integer_syntax(cls, value: object) -> object:
        if isinstance(value, str) and not (value.isascii() and value.isdecimal()):
            raise ValueError("Expected decimal digits.")
        return value


class Health(BaseModel):
    status: Literal["ok"] = "ok"


class InvestigationSummary(BaseModel, strict=True):
    investigation_id: InvestigationId
    timestamp: str
    verdict: Literal[
        "ESCALATE_TO_TIER_2",
        "CLOSE_AS_BENIGN",
        "INSUFFICIENT_EVIDENCE",
    ]
    duration_ms: NonNegativeInt
    event_count: NonNegativeInt
    tool_call_count: NonNegativeInt

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, value: str) -> str:
        if datetime.fromisoformat(value).tzinfo is None:
            raise ValueError("Missing timestamp offset.")
        return value


class PageMetadata(BaseModel, strict=True):
    total: NonNegativeInt
    count: NonNegativeInt
    limit: PageSize
    offset: Offset
    has_more: bool


class InvestigationPage(PageMetadata):
    investigations: list[InvestigationSummary]


class TimelineEvent(BaseModel, strict=True):
    event_id: str
    timestamp: str
    event_type: str
    source: str
    source_event_id: str
    severity: str
    host: str
    user: str | None
    src_ip: str | None
    dest_ip: str | None
    process_name: str | None
    parent_process_name: str | None
    action: str
    outcome: str


class ToolCall(BaseModel, strict=True):
    tool_name: Literal[
        "get_security_event",
        "search_security_events",
        "get_host_activity_around_event",
    ]


class InvestigationDetail(InvestigationSummary):
    report: str = Field(max_length=repository.MAX_REPORT_LENGTH)
    timeline: Annotated[
        list[TimelineEvent], BeforeValidator(repository.prepare_timeline)
    ]
    tools: list[ToolCall]

    @model_validator(mode="after")
    def check_snapshot(self) -> Self:
        if (
            self.event_count != len(self.timeline)
            or self.tool_call_count != len(self.tools)
            or extract_verdict(self.report) != self.verdict
        ):
            raise ValueError("Inconsistent investigation snapshot.")
        return self
