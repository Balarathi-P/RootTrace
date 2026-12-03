from roottrace.models import EvidenceOutcome, EvidenceRequirement, RequirementState, StopReason
from roottrace.assessment import summarize_requirements
from tests.support import run_case


def test_investigation_completes_after_configured_telemetry_queries():
    state = run_case("checkout-latency")
    assert state.stop is not None
    assert state.stop.reason is StopReason.INVESTIGATION_COMPLETE
    assert all(item.state is not RequirementState.UNRESOLVED for item in state.requirement_status)


def test_unavailable_signal_does_not_become_negative_evidence():
    state = run_case("checkout-metrics-unavailable")
    metrics = [item for item in state.evidence if item.tool.value == "query_metrics"]
    assert metrics and all(item.outcome is EvidenceOutcome.UNAVAILABLE for item in metrics)
    status = {item.requirement: item for item in summarize_requirements(state.evidence, list(state.incident.required_evidence))}
    assert status[EvidenceRequirement.LATENCY_EVIDENCE].state is RequirementState.UNRESOLVED


def test_query_budget_stop_preserves_remaining_requirements():
    state = run_case("checkout-latency", max_tool_calls=1)
    assert state.stop is not None
    assert state.stop.reason is StopReason.QUERY_BUDGET_EXHAUSTED
    assert any(item.state is RequirementState.UNRESOLVED for item in state.requirement_status)
