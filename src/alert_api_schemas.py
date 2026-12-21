"""Public alert query and response contracts."""

from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    Field,
    PositiveInt,
    field_validator,
    model_validator,
)

from src import alert_repository as repository
from src.api_schemas import PageMetadata, Pagination
from src.detection_engine import DETECTION_RULES, make_alert_id


def _rule_id(value: str) -> str:
    if value not in DETECTION_RULES:
        raise ValueError("Unknown rule.")
    return value


def _alert_id(value: str) -> str:
    # The suffix comes from the triggering audit record, including rejections.
    prefix, number, suffix = value.split("-", 2)
    return make_alert_id(f"{prefix}-{number}", suffix)


def _stored_timestamp(value: str) -> str:
    repository.normalize_alert_timestamp(value)
    return value


def _nonblank(value: str) -> str:
    if not value.strip():
        raise ValueError("Expected nonblank text.")
    return value


AlertId = Annotated[str, AfterValidator(_alert_id)]
RuleId = Annotated[str, AfterValidator(_rule_id)]
Timestamp = Annotated[str, AfterValidator(_stored_timestamp)]
Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "acknowledged", "investigating", "closed"]
NonBlank = Annotated[str, AfterValidator(_nonblank)]


class StatusChange(BaseModel, strict=True, extra="forbid"):
    status: Status
    analyst_note: str | None = None

    @field_validator("analyst_note")
    @classmethod
    def normalize(cls, value: str | None) -> str | None:
        return repository.validate_analyst_note(value)


class NoteSubmission(BaseModel, strict=True, extra="forbid"):
    analyst_note: str

    @field_validator("analyst_note")
    @classmethod
    def normalize(cls, value: str) -> str:
        note = repository.validate_analyst_note(value)
        if note is None:
            raise ValueError("A note is required.")
        return note


class AlertFilters(Pagination):
    severity: Severity | None = None
    status: Status | None = None
    rule_id: RuleId | None = None
    investigation_id: Annotated[
        str, AfterValidator(repository.normalize_investigation_filter)
    ] | None = None
    keyword: NonBlank | None = Field(default=None, max_length=repository.MAX_KEYWORD_LENGTH)
    start_time: str | None = None
    end_time: str | None = None
    sort_by: Literal["newest", "oldest", "severity"] = "newest"

    @field_validator("start_time", "end_time")
    @classmethod
    def normalize_time(cls, value: str | None) -> str | None:
        return None if value is None else repository.normalize_alert_timestamp(value)

    @model_validator(mode="after")
    def check_range(self) -> Self:
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ValueError("Reversed time range.")
        return self


class AlertSummary(BaseModel, strict=True):
    alert_id: AlertId
    rule_id: RuleId
    investigation_id: str
    timestamp: Timestamp
    source_timestamp: Timestamp
    name: NonBlank
    severity: Severity
    category: NonBlank
    status: Status
    updated_at: Timestamp

    @model_validator(mode="after")
    def check_identity(self) -> Self:
        if self.alert_id != make_alert_id(self.rule_id, self.investigation_id):
            raise ValueError("Inconsistent alert identifier.")
        return self


class AlertDetail(AlertSummary):
    description: NonBlank
    recommended_action: NonBlank
    event_count: PositiveInt | None
    window_seconds: PositiveInt | None


class AlertPage(PageMetadata):
    alerts: list[AlertSummary]

    @classmethod
    def from_storage(cls, page: dict) -> Self:
        # Validate even the fields omitted from the public summary.
        rows = [AlertDetail.model_validate(row) for row in page["alerts"]]
        return cls.model_validate({**page, "alerts": rows})


class HistoryEntry(BaseModel, strict=True):
    alert_id: AlertId
    timestamp: Timestamp
    action: Literal["created", "status_changed", "note_added"]
    previous_status: Status | None
    new_status: Status
    analyst_note: NonBlank | None = Field(max_length=repository.MAX_ANALYST_NOTE_LENGTH)

    @model_validator(mode="after")
    def check_action(self) -> Self:
        repository.validate_history_action(
            self.action, self.previous_status, self.new_status, self.analyst_note
        )
        return self


class HistoryPage(PageMetadata):
    history: list[HistoryEntry]
