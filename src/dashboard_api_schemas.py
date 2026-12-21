"""Strict contracts for whole-database dashboard snapshots."""

from typing import Annotated, Self

from pydantic import BaseModel, Field, model_validator

from src.alert_repository import ALLOWED_ALERT_STATUSES, ALLOWED_SEVERITIES
from src.detection_engine import DETECTION_RULES


Count = Annotated[int, Field(ge=0, le=2**63 - 1)]
Average = Annotated[float, Field(ge=0, allow_inf_nan=False)]
Percentage = Annotated[float, Field(ge=0, le=100, allow_inf_nan=False)]


def _percentage(count: int, total: int) -> float:
    return round(count / total * 100, 2) if total else 0.0


class AlertStatistics(BaseModel, strict=True, extra="forbid"):
    total_alerts: Count
    unresolved_alerts: Count
    priority_alerts: Count
    affected_investigations: Count
    investigations_with_unresolved_alerts: Count
    closure_rate_percent: Percentage
    severity_distribution: dict[str, Count]
    status_distribution: dict[str, Count]
    rule_frequency: dict[str, Count]

    @model_validator(mode="after")
    def check_totals(self) -> Self:
        total = self.total_alerts
        for counts, categories in (
            (self.severity_distribution, ALLOWED_SEVERITIES),
            (self.status_distribution, ALLOWED_ALERT_STATUSES),
            (self.rule_frequency, DETECTION_RULES.keys()),
        ):
            if counts.keys() != categories or sum(counts.values()) != total:
                raise ValueError("Inconsistent alert distribution.")

        closed = self.status_distribution["closed"]
        unresolved = self.unresolved_alerts
        affected = self.affected_investigations
        active = self.investigations_with_unresolved_alerts
        high_or_critical = (
            self.severity_distribution["high"] + self.severity_distribution["critical"]
        )
        # At most one high or critical alert can be excluded per closed alert.
        if (
            unresolved != total - closed
            or self.priority_alerts < high_or_critical - closed
            or self.priority_alerts > min(unresolved, high_or_critical)
            or affected > total or bool(affected) != bool(total)
            or active > min(affected, unresolved) or bool(active) != bool(unresolved)
            or affected - active > closed
            or self.closure_rate_percent != _percentage(closed, total)
        ):
            raise ValueError("Inconsistent alert statistics.")
        return self


class InvestigationStatistics(BaseModel, strict=True, extra="forbid"):
    total_investigations: Count
    escalated_investigations: Count
    benign_investigations: Count
    insufficient_evidence_investigations: Count
    escalation_rate_percent: Percentage
    benign_rate_percent: Percentage
    insufficient_evidence_rate_percent: Percentage
    verdict_distribution: dict[str, Count]
    average_duration_ms: Average | None
    minimum_duration_ms: Count | None
    maximum_duration_ms: Count | None
    total_evidence_events: Count
    average_evidence_events: Average | None
    total_tool_calls: Count
    average_tool_calls: Average | None

    @model_validator(mode="after")
    def check_totals(self) -> Self:
        total = self.total_investigations
        counts = {
            "ESCALATE_TO_TIER_2": self.escalated_investigations,
            "CLOSE_AS_BENIGN": self.benign_investigations,
            "INSUFFICIENT_EVIDENCE": self.insufficient_evidence_investigations,
        }
        if self.verdict_distribution != counts or sum(counts.values()) != total:
            raise ValueError("Inconsistent verdict counts.")

        # Independently rounded rates can legitimately sum to 99.99 or 100.01.
        if (
            self.escalation_rate_percent != _percentage(self.escalated_investigations, total)
            or self.benign_rate_percent != _percentage(self.benign_investigations, total)
            or self.insufficient_evidence_rate_percent
            != _percentage(self.insufficient_evidence_investigations, total)
        ):
            raise ValueError("Inconsistent verdict percentages.")

        for count, average in (
            (self.total_evidence_events, self.average_evidence_events),
            (self.total_tool_calls, self.average_tool_calls),
        ):
            if total == 0:
                if count or average is not None:
                    raise ValueError("Unexpected observations.")
            elif average != round(count / total, 2):
                raise ValueError("Inconsistent average.")

        low = self.minimum_duration_ms
        mean = self.average_duration_ms
        high = self.maximum_duration_ms
        if not total:
            if (low, mean, high) != (None, None, None):
                raise ValueError("Unexpected duration.")
        elif (
            low is None or mean is None or high is None
            or low > high or not float(low) <= mean <= float(high)
            or (total == 1 and low != high)
            or mean != round(mean, 2)
        ):
            raise ValueError("Inconsistent durations.")
        return self
