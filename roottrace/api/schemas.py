from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ExecutionConfig(APIModel):
    max_tool_calls: int = Field(default=5, ge=1, le=5)
    max_attempts_per_query: int = Field(default=2, ge=1, le=3)
    max_duration_seconds: int = Field(default=120, ge=1, le=600)


class InvestigationCreate(APIModel):
    application_id: str
    service: str = Field(min_length=1, max_length=120, pattern=r"^[A-Za-z0-9_.-]+$")
    service_namespace: str | None = Field(default=None, max_length=200)
    incident_start: datetime
    incident_end: datetime
    provider_mode: Literal["fixture", "real"] = "real"
    hypothesis_set: Literal["default", "v1"] = "default"
    execution: ExecutionConfig = Field(default_factory=ExecutionConfig)

    @model_validator(mode="after")
    def validate_window(self):
        try:
            UUID(self.application_id)
        except ValueError as exc:
            raise ValueError("application_id must be a valid application UUID") from exc
        if self.incident_start.tzinfo is None or self.incident_end.tzinfo is None:
            raise ValueError("incident timestamps must include a timezone")
        if self.incident_start >= self.incident_end:
            raise ValueError("incident_start must be before incident_end")
        return self


class InvestigationAccepted(APIModel):
    investigation_id: str
    execution_status: str
    created_at: datetime


class SnapshotCreate(APIModel):
    application_id: str | None = None


class DiagnosisCreate(APIModel):
    snapshot_id: str
    incident_category: Literal["latency", "error_rate"]


class ComparisonParticipant(APIModel):
    investigation: dict[str, Any]
    comparable: bool
    reason: str | None
    completeness: dict[str, Any]


class InvestigationComparisonResponse(APIModel):
    participants: list[ComparisonParticipant]
    completed_investigation_ids: list[str]
    overview: list[dict[str, Any]]
    version_warnings: list[str]
    evidence_warnings: list[str]
    hypotheses: list[dict[str, Any]]
    evidence_groups: list[dict[str, Any]]
    measurements: list[dict[str, Any]]
    dependencies: list[dict[str, Any]]
    dependency_caveat: str
    comparison_caveat: str


class ErrorResponse(APIModel):
    error: dict[str, Any]


def utc_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


__all__ = ["ExecutionConfig", "InvestigationAccepted", "InvestigationComparisonResponse", "InvestigationCreate", "utc_iso"]
