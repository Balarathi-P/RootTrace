from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from roottrace.telemetry import EVIDENCE_SCHEMA_VERSION, TelemetryEnvelope


class ToolName(str, Enum):
    QUERY_TRACES = "query_traces"
    QUERY_METRICS = "query_metrics"
    QUERY_LOGS = "query_logs"
    GET_DEPENDENCIES = "get_dependencies"


class EvidenceRequirement(str, Enum):
    TRACE_EVIDENCE = "trace_evidence"
    LATENCY_EVIDENCE = "latency_evidence"
    FAILURE_CONTEXT = "failure_context"
    DEPENDENCY_CONTEXT = "dependency_context"


DEFAULT_REQUIREMENTS: tuple[EvidenceRequirement, ...] = (
    EvidenceRequirement.TRACE_EVIDENCE,
    EvidenceRequirement.LATENCY_EVIDENCE,
    EvidenceRequirement.FAILURE_CONTEXT,
    EvidenceRequirement.DEPENDENCY_CONTEXT,
)


class EvidenceOutcome(str, Enum):
    OBSERVED = "observed"
    EMPTY = "empty"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class RequirementState(str, Enum):
    SATISFIED = "satisfied"
    NEGATIVE = "negative"
    UNRESOLVED = "unresolved"


class StopReason(str, Enum):
    EVIDENCE_SUFFICIENT = "evidence_sufficient"
    INVESTIGATION_COMPLETE = "investigation_complete"
    QUERY_BUDGET_EXHAUSTED = "query_budget_exhausted"
    TIME_BUDGET_EXHAUSTED = "time_budget_exhausted"
    NO_PERMITTED_QUERY = "no_permitted_query"
    PLANNER_ERROR = "planner_error"


class ExecutionStatus(str, Enum):
    RUNNING = "running"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    FAILED = "failed"


class PlanSource(str, Enum):
    LLM = "llm"
    DETERMINISTIC = "deterministic"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Evidence(_Frozen):
    schema_version: int = EVIDENCE_SCHEMA_VERSION
    evidence_id: str = Field(min_length=1)
    tool: ToolName
    arguments: dict[str, Any]
    investigation_id: str | None = None
    application_id: str | None = None
    provider: str | None = None
    adapter_id: str | None = None
    adapter_version: str | None = None
    normalization_version: str | None = None
    query_interval: dict[str, str | None] = Field(default_factory=dict)
    outcome: EvidenceOutcome
    records: tuple[TelemetryEnvelope, ...] = ()
    requirements: tuple[EvidenceRequirement, ...] = ()
    message: str | None = None

    @property
    def is_missing(self) -> bool:
        return self.outcome in (EvidenceOutcome.UNAVAILABLE, EvidenceOutcome.ERROR)

    @property
    def is_negative(self) -> bool:
        return self.outcome is EvidenceOutcome.EMPTY


class RequirementStatus(_Frozen):
    requirement: EvidenceRequirement
    state: RequirementState
    observations: tuple[EvidenceOutcome, ...] = ()
    note: str | None = None


class ToolCallRecord(_Frozen):
    tool: ToolName
    arguments: dict[str, Any]
    executed: bool
    accepted: bool
    evidence_id: str | None = None
    policy_error: str | None = None
    outcome: EvidenceOutcome | None = None
    record_count: int = 0
    message: str | None = None


class StopDecision(_Frozen):
    stop: bool
    reason: StopReason | None = None
    explanation: str = ""


class InvestigationPlan(_Frozen):
    action: ToolName | None
    arguments: dict[str, Any] = Field(default_factory=dict)
    reason: str
    expected_evidence: EvidenceRequirement | None = None
    remaining_requirements: tuple[EvidenceRequirement, ...] = ()
    stop: bool
    stop_reason: StopReason | None = None
    source: PlanSource
    fallback_reason: str | None = None


class InvestigationLimits(_Frozen):
    max_tool_calls: int = Field(default=5, ge=1, le=5)
    max_attempts_per_query: int = Field(default=2, ge=1, le=3)
    max_duration_seconds: int = Field(default=120, ge=1)
    max_llm_attempts: int = Field(default=2, ge=1)


class IncidentContext(_Frozen):
    incident_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    affected_service: str = Field(min_length=1)
    allowed_services: tuple[str, ...]
    application_id: str | None = None
    service_namespace: str | None = None
    window_start: datetime
    window_end: datetime
    required_evidence: tuple[EvidenceRequirement, ...] = DEFAULT_REQUIREMENTS

    @model_validator(mode="after")
    def _validate(self) -> IncidentContext:
        if self.window_start.tzinfo is None or self.window_end.tzinfo is None:
            raise ValueError("incident window must be timezone-aware")
        if self.window_start >= self.window_end:
            raise ValueError("incident window start must be before its end")
        if self.affected_service not in self.allowed_services:
            raise ValueError("affected service must be part of the allowed service list")
        return self


class InvestigationState(BaseModel):
    incident: IncidentContext
    limits: InvestigationLimits = Field(default_factory=InvestigationLimits)
    started_at: datetime
    evidence: list[Evidence] = Field(default_factory=list)
    requirement_status: list[RequirementStatus] = Field(default_factory=list)
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    plans: list[InvestigationPlan] = Field(default_factory=list)
    plan: InvestigationPlan | None = None
    stop: StopDecision | None = None
    attempts: dict[str, int] = Field(default_factory=dict)
    execution_status: ExecutionStatus = ExecutionStatus.RUNNING
