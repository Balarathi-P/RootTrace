from __future__ import annotations

from datetime import timedelta

import pytest

from roottrace.agent import InvestigationAgent
from roottrace.assessment import latency_anomaly, summarize_requirements, unresolved_requirements
from roottrace.models import (
    EvidenceOutcome,
    EvidenceRequirement,
    InvestigationLimits,
    PlanSource,
    RequirementState,
    StopReason,
    ToolName,
)
from roottrace.planner import next_plan
from roottrace.policy import PolicyViolation, ToolPolicy, query_signature
from roottrace.tools import load_case
from tests.support import NOW, executed_calls, run_case


def test_plans_traces_when_no_trace_evidence() -> None:
    incident, source = load_case("checkout-latency")
    agent = InvestigationAgent(incident, source, clock=lambda: NOW)
    state = agent.initial_state()
    policy = ToolPolicy(incident, state.limits)

    plan = next_plan(state, policy, now=NOW)

    assert plan.stop is False
    assert plan.action is ToolName.QUERY_TRACES
    assert plan.expected_evidence is EvidenceRequirement.TRACE_EVIDENCE
    assert plan.source is PlanSource.DETERMINISTIC
    assert plan.arguments["service"] == "checkout"
    assert plan.reason


def test_plans_metrics_when_traces_show_latency_anomaly() -> None:
    state = run_case("checkout-latency", max_tool_calls=2)

    assert [plan.action for plan in state.plans[:2]] == [
        ToolName.QUERY_TRACES,
        ToolName.QUERY_METRICS,
    ]
    assert state.plans[1].expected_evidence is EvidenceRequirement.LATENCY_EVIDENCE
    assert latency_anomaly(state.evidence) is True


def test_plans_logs_when_failure_context_is_needed() -> None:
    state = run_case("checkout-errors", max_tool_calls=2)

    assert [plan.action for plan in state.plans[:2]] == [
        ToolName.QUERY_TRACES,
        ToolName.QUERY_LOGS,
    ]
    assert state.plans[1].expected_evidence is EvidenceRequirement.FAILURE_CONTEXT
    assert state.plans[1].arguments["severity"] == "error"


def test_stops_when_evidence_is_sufficient() -> None:
    state = run_case("checkout-latency")

    assert state.stop is not None
    assert state.stop.reason is StopReason.INVESTIGATION_COMPLETE
    assert state.stop.stop is True
    assert len(executed_calls(state)) == 4
    assert len(state.plans) == 5
    assert state.plans[-1].stop is True
    assert all(
        status.state is not RequirementState.UNRESOLVED for status in state.requirement_status
    )
    assert unresolved_requirements(
        state.evidence, list(state.incident.required_evidence)
    ) == []


def test_stops_when_query_budget_is_exhausted() -> None:
    state = run_case("checkout-latency", max_tool_calls=2)

    assert state.stop is not None
    assert state.stop.reason is StopReason.QUERY_BUDGET_EXHAUSTED
    assert len(executed_calls(state)) == 2
    assert unresolved_requirements(state.evidence, list(state.incident.required_evidence))


def test_rejects_invalid_tool_arguments() -> None:
    incident, _ = load_case("checkout-latency")
    policy = ToolPolicy(incident, InvestigationLimits())
    window = {
        "service": "checkout",
        "start": incident.window_start,
        "end": incident.window_end,
    }

    with pytest.raises(PolicyViolation):
        policy.validate(ToolName.QUERY_TRACES, {**window, "sql": "SELECT * FROM spans"}, {})
    with pytest.raises(PolicyViolation):
        policy.validate(ToolName.QUERY_METRICS, {**window, "promql": "rate(x[5m])"}, {})
    with pytest.raises(PolicyViolation):
        policy.validate(ToolName.QUERY_TRACES, {**window, "service": "payment"}, {})
    with pytest.raises(PolicyViolation):
        policy.validate(
            ToolName.QUERY_TRACES,
            {**window, "start": incident.window_start - timedelta(minutes=5)},
            {},
        )
    with pytest.raises(PolicyViolation):
        policy.validate("run_shell", {"command": "psql"}, {})


def test_retry_budget_limits_repeated_queries() -> None:
    incident, _ = load_case("checkout-latency")
    limits = InvestigationLimits(max_attempts_per_query=2)
    policy = ToolPolicy(incident, limits)
    arguments = {
        "service": "checkout",
        "start": incident.window_start,
        "end": incident.window_end,
    }

    parsed = policy.validate(ToolName.QUERY_TRACES, arguments, {})
    signature = query_signature(ToolName.QUERY_TRACES, parsed.model_dump(mode="json"))

    policy.validate(ToolName.QUERY_TRACES, arguments, {signature: 1})
    with pytest.raises(PolicyViolation):
        policy.validate(ToolName.QUERY_TRACES, arguments, {signature: 2})


def test_unavailable_telemetry_is_not_zero_or_negative() -> None:
    state = run_case("checkout-metrics-unavailable")

    metrics_evidence = [
        item for item in state.evidence if item.tool is ToolName.QUERY_METRICS
    ]
    assert metrics_evidence
    assert all(item.outcome is EvidenceOutcome.UNAVAILABLE for item in metrics_evidence)
    assert all(item.records == () for item in metrics_evidence)

    statuses = {
        status.requirement: status
        for status in summarize_requirements(
            state.evidence, list(state.incident.required_evidence)
        )
    }
    latency_status = statuses[EvidenceRequirement.LATENCY_EVIDENCE]
    assert latency_status.state is RequirementState.UNRESOLVED
    assert "unavailable" in (latency_status.note or "")
    assert latency_anomaly(state.evidence) is False
    assert all(
        getattr(record.record, "value", None) != 0
        for item in state.evidence
        for record in item.records
    )


class FailingLLM:
    def complete(self, prompt: str) -> str:
        raise RuntimeError("model endpoint unreachable")


def test_llm_failure_activates_deterministic_fallback() -> None:
    incident, source = load_case("checkout-latency")
    agent = InvestigationAgent(
        incident,
        source,
        InvestigationLimits(max_tool_calls=1),
        llm=FailingLLM(),
        clock=lambda: NOW,
    )

    state = agent.run()
    first = state.plans[0]

    assert first.source is PlanSource.DETERMINISTIC
    assert first.fallback_reason is not None
    assert "RuntimeError" in first.fallback_reason
    assert first.action is ToolName.QUERY_TRACES
    assert state.tool_calls[0].executed is True


