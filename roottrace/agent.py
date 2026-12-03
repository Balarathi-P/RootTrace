from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from langgraph.graph import END, START, StateGraph

from roottrace.assessment import summarize_requirements
from roottrace.models import (
    Evidence,
    EvidenceOutcome,
    IncidentContext,
    InvestigationLimits,
    InvestigationPlan,
    InvestigationState,
    ExecutionStatus,
    PlanSource,
    StopReason,
    StopDecision,
    ToolCallRecord,
    ToolName,
)
from roottrace.planner import LLMClient, next_plan
from roottrace.policy import PolicyViolation, ToolPolicy, query_signature
from roottrace.tools import (
    TOOL_REQUIREMENTS,
    FixtureTelemetrySource,
    ToolArgs,
    ToolObservation,
)
from roottrace.providers._protocol import TelemetryProvider


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _coerce(state: InvestigationState | dict[str, Any]) -> InvestigationState:
    if isinstance(state, InvestigationState):
        return state
    return InvestigationState.model_validate(state)


class InvestigationAgent:
    """Bounded investigation loop.

    The agent chooses and executes bounded telemetry queries.
    """

    def __init__(
        self,
        incident: IncidentContext,
        source: TelemetryProvider | FixtureTelemetrySource,
        limits: InvestigationLimits | None = None,
        llm: LLMClient | None = None,
        clock: Callable[[], datetime] | None = None,
        event_sink: Callable[[str, dict[str, Any]], None] | None = None,
        supported_tools: frozenset[ToolName] | None = None,
    ) -> None:
        self._incident = incident
        self._source = source
        self._limits = limits or InvestigationLimits()
        self._llm = llm
        self._clock = clock or _utcnow
        self._event_sink = event_sink
        self._policy = ToolPolicy(incident, self._limits, supported_tools)
        self._graph = self._build_graph()

    def initial_state(self) -> InvestigationState:
        return InvestigationState(
            incident=self._incident,
            limits=self._limits,
            started_at=self._clock(),
        )

    def run(self) -> InvestigationState:
        result = self._graph.invoke(self.initial_state())
        state = _coerce(result)
        stop_reason = state.stop.reason if state.stop else None
        final_state = state.model_copy(
            update={
                "execution_status": (
                    ExecutionStatus.FAILED
                    if stop_reason is StopReason.PLANNER_ERROR
                    else ExecutionStatus.BLOCKED
                    if stop_reason is StopReason.NO_PERMITTED_QUERY
                    else ExecutionStatus.COMPLETED
                ),
            }
        )
        if final_state.stop is not None:
            self._emit("investigation_stopped", {
                "stop_reason": final_state.stop.reason.value if final_state.stop.reason else None,
                "explanation": final_state.stop.explanation,
            })
        return final_state

    def _emit(self, event_type: str, payload: dict[str, Any]) -> None:
        if self._event_sink is not None:
            self._event_sink(event_type, payload)

    def _build_graph(self):
        graph = StateGraph(InvestigationState)
        graph.add_node("inspect", self._inspect)
        graph.add_node("plan", self._decide)
        graph.add_node("execute", self._execute)
        graph.add_edge(START, "inspect")
        graph.add_edge("inspect", "plan")
        graph.add_conditional_edges("plan", self._route, {"execute": "execute", "stop": END})
        graph.add_edge("execute", "inspect")
        return graph.compile()

    def _inspect(self, state: InvestigationState | dict[str, Any]) -> dict[str, Any]:
        current = _coerce(state)
        return {
            "requirement_status": summarize_requirements(
                current.evidence, list(current.incident.required_evidence)
            )
        }

    def _decide(self, state: InvestigationState | dict[str, Any]) -> dict[str, Any]:
        current = _coerce(state)
        try:
            plan = next_plan(
                current, self._policy, self._llm, self._clock()
            )
        except Exception as exc:
            plan = InvestigationPlan(
                action=None,
                reason=f"planner failed: {type(exc).__name__}: {exc}",
                remaining_requirements=tuple(
                    status.requirement
                    for status in summarize_requirements(
                        current.evidence, list(current.incident.required_evidence)
                    )
                    if status.state.value == "unresolved"
                ),
                stop=True,
                stop_reason=StopReason.PLANNER_ERROR,
                source=PlanSource.DETERMINISTIC,
            )
        stop = None
        if plan.stop:
            stop = StopDecision(
                stop=True, reason=plan.stop_reason, explanation=plan.reason
            )
        self._emit("planner_decision", {"decision": plan.model_dump(mode="json")})
        return {"plan": plan, "plans": [*current.plans, plan], "stop": stop}

    def _observe(
        self, tool: ToolName, arguments: ToolArgs, evidence: list[Evidence]
    ) -> ToolObservation:
        return self._source.query(tool, arguments)

    def _execute(self, state: InvestigationState | dict[str, Any]) -> dict[str, Any]:
        current = _coerce(state)
        plan: InvestigationPlan | None = current.plan
        if plan is None or plan.action is None:
            raise RuntimeError("execution requested without an action plan")
        self._emit("tool_invocation_requested", {
            "tool": plan.action.value,
            "arguments": plan.arguments,
        })
        try:
            arguments = self._policy.validate(plan.action, plan.arguments, current.attempts)
        except PolicyViolation as exc:
            self._emit("policy_decision", {"tool": plan.action.value, "accepted": False, "reason": str(exc)})
            record = ToolCallRecord(
                tool=plan.action,
                arguments=plan.arguments,
                executed=False,
                accepted=False,
                policy_error=str(exc),
            )
            return {"tool_calls": [*current.tool_calls, record]}

        self._emit("policy_decision", {"tool": plan.action.value, "accepted": True})

        try:
            observation = self._observe(plan.action, arguments, current.evidence)
        except Exception as exc:
            observation = ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message=f"{type(exc).__name__}: {exc}",
            )

        self._emit("telemetry_query_completed", {
            "tool": plan.action.value,
            "outcome": observation.outcome.value,
            "record_count": len(observation.records),
            "message": observation.message,
        })

        signature = query_signature(plan.action, plan.arguments)
        attempts = {
            **current.attempts,
            signature: current.attempts.get(signature, 0) + 1,
        }
        evidence_id = f"ev-{len(current.evidence) + 1:03d}"
        query_interval = {key: plan.arguments.get(key) for key in ("start", "end")}
        records = tuple(record.model_copy(update={
            "investigation_id": self._incident.incident_id,
            "application_id": self._incident.application_id,
            "provenance": {**record.provenance, "investigation_id": self._incident.incident_id,
                "application_id": self._incident.application_id,
                "requested_query_interval": query_interval,
                "query_interval": record.provenance.get("query_interval", query_interval)},
        }) for record in observation.records)
        evidence = Evidence(
            evidence_id=evidence_id,
            tool=plan.action,
            arguments=plan.arguments,
            investigation_id=self._incident.incident_id,
            application_id=self._incident.application_id,
            provider=observation.provider,
            adapter_id=observation.adapter_id,
            adapter_version=observation.adapter_version,
            normalization_version=observation.normalization_version,
            query_interval=query_interval,
            outcome=observation.outcome,
            records=records,
            requirements=(TOOL_REQUIREMENTS[plan.action],),
            message=observation.message,
        )
        self._emit("evidence_normalized", {"evidence": evidence.model_dump(mode="json")})
        record = ToolCallRecord(
            tool=plan.action,
            arguments=plan.arguments,
            executed=True,
            accepted=True,
            evidence_id=evidence_id,
            outcome=observation.outcome,
            record_count=len(observation.records),
            message=observation.message,
        )
        return {
            "evidence": [*current.evidence, evidence],
            "tool_calls": [*current.tool_calls, record],
            "attempts": attempts,
        }

    @staticmethod
    def _route(state: InvestigationState | dict[str, Any]) -> str:
        current = _coerce(state)
        if current.plan is not None and current.plan.stop:
            return "stop"
        return "execute"


__all__ = ["InvestigationAgent"]
