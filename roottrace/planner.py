from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from roottrace.assessment import has_error_traces, latency_anomaly, summarize_requirements
from roottrace.models import (
    Evidence,
    EvidenceOutcome,
    EvidenceRequirement,
    InvestigationPlan,
    InvestigationState,
    PlanSource,
    RequirementState,
    StopReason,
    ToolName,
)
from roottrace.policy import PolicyViolation, ToolPolicy, query_signature
from roottrace.tools import REQUIREMENT_TOOLS, TOOL_ARGUMENT_MODELS, TOOL_GUIDE, TOOL_REQUIREMENTS

REASON_TEMPLATES: dict[EvidenceRequirement, str] = {
    EvidenceRequirement.TRACE_EVIDENCE: (
        "no trace evidence has been collected for the affected service yet"
    ),
    EvidenceRequirement.LATENCY_EVIDENCE: (
        "latency telemetry is still missing for the affected service"
    ),
    EvidenceRequirement.FAILURE_CONTEXT: (
        "failure context from logs is still missing for the affected service"
    ),
    EvidenceRequirement.DEPENDENCY_CONTEXT: (
        "the service dependency map is still missing, so downstream candidates are unknown"
    ),
}

CHOICE_ORDER: tuple[EvidenceRequirement, ...] = (
    EvidenceRequirement.LATENCY_EVIDENCE,
    EvidenceRequirement.FAILURE_CONTEXT,
    EvidenceRequirement.DEPENDENCY_CONTEXT,
)


class LLMPlanError(RuntimeError):
    pass


class LLMClient(Protocol):
    def complete(self, prompt: str) -> str: ...


class LLMPlanPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stop: bool = False
    tool: ToolName | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(min_length=1, max_length=500)
    expected_evidence: EvidenceRequirement | None = None


def _stop_plan(
    remaining: list[EvidenceRequirement], reason: StopReason, explanation: str
) -> InvestigationPlan:
    return InvestigationPlan(
        action=None,
        arguments={},
        reason=explanation,
        expected_evidence=None,
        remaining_requirements=tuple(remaining),
        stop=True,
        stop_reason=reason,
        source=PlanSource.DETERMINISTIC,
    )


def default_arguments(
    state: InvestigationState, requirement: EvidenceRequirement
) -> dict[str, Any]:
    incident = state.incident
    tool = REQUIREMENT_TOOLS[requirement]
    model = TOOL_ARGUMENT_MODELS[tool]
    window = {
        "service": incident.affected_service,
        "service_namespace": incident.service_namespace,
        "start": incident.window_start,
        "end": incident.window_end,
    }
    if tool is ToolName.QUERY_METRICS:
        raw = {**window, "metric": "latency_p95_ms"}
    elif tool is ToolName.QUERY_LOGS:
        raw = {**window, "severity": "error"}
    elif tool is ToolName.GET_DEPENDENCIES:
        raw = window
    else:
        raw = window
    return model.model_validate(raw).model_dump(mode="json")


def _already_unavailable(
    state: InvestigationState, tool: ToolName, arguments: dict[str, Any]
) -> bool:
    """A deterministic absence is not retried; a transient error still is."""

    signature = query_signature(tool, arguments)
    return any(
        item.outcome is EvidenceOutcome.UNAVAILABLE
        and query_signature(item.tool, item.arguments) == signature
        for item in state.evidence
    )


def _blocked(state: InvestigationState, requirement: EvidenceRequirement) -> bool:
    tool = REQUIREMENT_TOOLS[requirement]
    arguments = default_arguments(state, requirement)
    signature = query_signature(tool, arguments)
    if state.attempts.get(signature, 0) >= state.limits.max_attempts_per_query:
        return True
    return _already_unavailable(state, tool, arguments)


def _choose(
    state: InvestigationState, available: list[EvidenceRequirement]
) -> EvidenceRequirement:
    remaining = set(available)
    if EvidenceRequirement.TRACE_EVIDENCE in remaining:
        return EvidenceRequirement.TRACE_EVIDENCE
    if (
        EvidenceRequirement.LATENCY_EVIDENCE in remaining
        and latency_anomaly(state.evidence)
    ):
        return EvidenceRequirement.LATENCY_EVIDENCE
    if (
        EvidenceRequirement.FAILURE_CONTEXT in remaining
        and has_error_traces(state.evidence)
    ):
        return EvidenceRequirement.FAILURE_CONTEXT
    for requirement in CHOICE_ORDER:
        if requirement in remaining:
            return requirement
    return available[0]


def _reason(state: InvestigationState, requirement: EvidenceRequirement) -> str:
    if requirement is EvidenceRequirement.LATENCY_EVIDENCE and latency_anomaly(
        state.evidence
    ):
        return (
            "observed trace durations exceed 1000 ms, so latency metrics are needed "
            "to quantify the anomaly"
        )
    if requirement is EvidenceRequirement.FAILURE_CONTEXT and has_error_traces(
        state.evidence
    ):
        return (
            "observed traces contain failed requests, so error logs are needed for "
            "failure context"
        )
    return REASON_TEMPLATES[requirement]


def deterministic_plan(
    state: InvestigationState,
    available: list[EvidenceRequirement],
    fallback_reason: str | None = None,
) -> InvestigationPlan:
    requirement = _choose(state, available)
    tool = REQUIREMENT_TOOLS[requirement]
    return InvestigationPlan(
        action=tool,
        arguments=default_arguments(state, requirement),
        reason=_reason(state, requirement),
        expected_evidence=requirement,
        remaining_requirements=tuple(available),
        stop=False,
        stop_reason=None,
        source=PlanSource.DETERMINISTIC,
        fallback_reason=fallback_reason,
    )


def _strip_fence(text: str) -> str:
    stripped = text.strip()
    if not stripped.startswith("```"):
        return stripped
    body = stripped.splitlines()[1:]
    if body and body[-1].strip().startswith("```"):
        body = body[:-1]
    return "\n".join(body).strip()


def _evidence_summary(item: Evidence) -> dict[str, Any]:
    if item.tool is ToolName.QUERY_TRACES:
        durations = [
            record.record.duration_ms
            for record in item.records
            if getattr(record.record, "evidence_type", None) == "span"
            and isinstance(record.record.duration_ms, (int, float))
        ]
        return {
            "span_count": len(item.records),
            "error_count": sum(
                1 for record in item.records
                if getattr(record.record, "status", None) == "error"
            ),
            "max_duration_ms": max(durations) if durations else None,
        }
    if item.tool is ToolName.QUERY_METRICS:
        return {
            "metrics": {
                record.record.metric: record.record.value
                for record in item.records
                if getattr(record.record, "evidence_type", None) == "metric"
            }
        }
    if item.tool is ToolName.GET_DEPENDENCIES:
        return {"dependencies": [record.record.destination_service for record in item.records]}
    if item.tool is ToolName.QUERY_LOGS:
        return {"log_count": len(item.records)}
    return {"record_count": len(item.records)}


def _build_prompt(
    state: InvestigationState, remaining: list[EvidenceRequirement]
) -> str:
    evidence = [
        {
            "tool": item.tool.value,
            "outcome": item.outcome.value,
            "record_count": len(item.records),
            "message": item.message,
            "summary": _evidence_summary(item),
        }
        for item in state.evidence
    ]
    payload = {
        "incident": {
            "id": state.incident.incident_id,
            "title": state.incident.title,
            "affected_service": state.incident.affected_service,
            "window_start": state.incident.window_start.isoformat(),
            "window_end": state.incident.window_end.isoformat(),
        },
        "unresolved_requirements": [item.value for item in remaining],
        "evidence": evidence,
        "remaining_tool_calls": state.limits.max_tool_calls
        - sum(1 for record in state.tool_calls if record.executed),
        "tools": TOOL_GUIDE,
    }
    return (
        "You plan one step of a bounded incident investigation. Telemetry outcomes are "
        "reported as observed, empty (negative evidence), unavailable or error (unknown); "
        "missing telemetry must never be treated as zero. Do not invent tools or free-form "
        "queries. Choose the single "
        "next tool call that addresses an unresolved requirement, or stop.\n"
        'Answer with JSON only: {"stop": bool, "tool": <tool or null>, '
        '"arguments": {...}, "reason": str, "expected_evidence": <requirement or null>}.\n'
        + json.dumps(payload, indent=2)
    )


def _plan_from_llm(
    state: InvestigationState,
    policy: ToolPolicy,
    llm: LLMClient,
    remaining: list[EvidenceRequirement],
) -> InvestigationPlan:
    prompt = _build_prompt(state, remaining)
    errors: list[str] = []
    for _ in range(state.limits.max_llm_attempts):
        try:
            completion = llm.complete(prompt)
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            continue
        try:
            payload = LLMPlanPayload.model_validate_json(_strip_fence(completion))
            if payload.stop:
                raise LLMPlanError(
                    "the LLM proposed stopping while evidence requirements are unresolved"
                )
            if payload.tool is None:
                raise LLMPlanError("a tool is required when the plan does not stop")
            requirement = TOOL_REQUIREMENTS[payload.tool]
            if payload.expected_evidence is not None and (
                payload.expected_evidence is not requirement
            ):
                raise LLMPlanError(
                    f"{payload.tool.value} does not address "
                    f"{payload.expected_evidence.value}"
                )
            if requirement not in remaining:
                raise LLMPlanError(
                    f"{payload.tool.value} does not address an unresolved requirement"
                )
            arguments = policy.validate(payload.tool, payload.arguments, state.attempts)
        except (ValidationError, PolicyViolation, LLMPlanError) as exc:
            errors.append(str(exc))
            continue
        return InvestigationPlan(
            action=payload.tool,
            arguments=arguments.model_dump(mode="json"),
            reason=payload.reason,
            expected_evidence=requirement,
            remaining_requirements=tuple(remaining),
            stop=False,
            stop_reason=None,
            source=PlanSource.LLM,
            fallback_reason=None,
        )
    raise LLMPlanError("; ".join(errors) or "the LLM produced no usable plan")


def next_plan(
    state: InvestigationState,
    policy: ToolPolicy,
    llm: LLMClient | None = None,
    now: datetime | None = None,
) -> InvestigationPlan:
    now = now or datetime.now(timezone.utc)
    requirements = list(state.incident.required_evidence)
    statuses = summarize_requirements(state.evidence, requirements)
    remaining = [
        status.requirement
        for status in statuses
        if status.state is RequirementState.UNRESOLVED
    ]
    if not remaining:
        return _stop_plan(
            remaining,
            StopReason.INVESTIGATION_COMPLETE,
            "all configured evidence requirements reached a terminal state",
        )

    rejected = sum(1 for record in state.tool_calls if not record.accepted)
    if rejected >= 2:
        return _stop_plan(
            remaining,
            StopReason.NO_PERMITTED_QUERY,
            "repeated policy rejections left no permitted query",
        )

    available = [item for item in remaining if not _blocked(state, item)]
    available = [item for item in available if policy.supports(REQUIREMENT_TOOLS[item])]
    if not available:
        return _stop_plan(
            remaining,
            StopReason.NO_PERMITTED_QUERY,
            "remaining requirements cannot be queried because their telemetry is unavailable",
        )

    executed = sum(1 for record in state.tool_calls if record.executed)
    if executed >= state.limits.max_tool_calls:
        return _stop_plan(
            remaining,
            StopReason.QUERY_BUDGET_EXHAUSTED,
            f"query budget exhausted after {executed} of {state.limits.max_tool_calls} tool calls",
        )

    elapsed = (now - state.started_at).total_seconds()
    if elapsed >= state.limits.max_duration_seconds:
        return _stop_plan(
            remaining,
            StopReason.TIME_BUDGET_EXHAUSTED,
            f"investigation time budget of {state.limits.max_duration_seconds}s exhausted",
        )

    fallback_reason: str | None = None
    if llm is not None:
        try:
            return _plan_from_llm(state, policy, llm, available)
        except LLMPlanError as exc:
            fallback_reason = str(exc)

    return deterministic_plan(state, available, fallback_reason)


__all__ = [
    "LLMClient",
    "LLMPlanError",
    "LLMPlanPayload",
    "default_arguments",
    "deterministic_plan",
    "next_plan",
]
