from __future__ import annotations

import json
from typing import Any

from roottrace.models import (
    EvidenceRequirement,
    PlanSource,
    StopReason,
    ToolName,
)
from roottrace.tools import REQUIREMENT_TOOLS
from tests.support import run_case

DETERMINISTIC_ORDER = [
    ToolName.QUERY_TRACES,
    ToolName.QUERY_LOGS,
    ToolName.QUERY_METRICS,
    ToolName.GET_DEPENDENCIES,
]


class PriorityLLM:
    """Deterministic stand-in for a planning model.

    It reads the planner prompt, then prioritises dependencies, traces, error
    logs and anomalous latency in that order, so its choices are explainable but
    deliberately different from the deterministic fallback.
    """

    def __init__(self, *, service: str | None = None, stop: bool = False) -> None:
        self.service = service
        self.stop = stop
        self.prompts: list[str] = []

    def complete(self, prompt: str) -> str:
        self.prompts.append(prompt)
        payload = json.loads(prompt[prompt.rindex("\n{"):])
        if self.stop:
            return json.dumps(
                {
                    "stop": True,
                    "tool": None,
                    "arguments": {},
                    "reason": "the incident is already explained",
                    "expected_evidence": None,
                }
            )
        requirement = self._select(payload)
        tool = REQUIREMENT_TOOLS[EvidenceRequirement(requirement)]
        return json.dumps(
            {
                "stop": False,
                "tool": tool.value,
                "arguments": self._arguments(tool, payload["incident"]),
                "reason": f"{tool.value} is the most informative next observation",
                "expected_evidence": requirement,
            }
        )

    @staticmethod
    def _select(payload: dict[str, Any]) -> str:
        unresolved = payload["unresolved_requirements"]
        if "dependency_context" in unresolved:
            return "dependency_context"
        if "trace_evidence" in unresolved:
            return "trace_evidence"
        summaries = [entry["summary"] for entry in payload["evidence"]]
        if "failure_context" in unresolved and any(
            summary.get("error_count", 0) for summary in summaries
        ):
            return "failure_context"
        if "latency_evidence" in unresolved and any(
            (summary.get("max_duration_ms") or 0) >= 1000 for summary in summaries
        ):
            return "latency_evidence"
        for name in (
            "latency_evidence",
            "failure_context",
            "dependency_context",
        ):
            if name in unresolved:
                return name
        raise AssertionError(f"no requirement to query in {unresolved}")

    def _arguments(self, tool: ToolName, incident: dict[str, Any]) -> dict[str, Any]:
        service = self.service or incident["affected_service"]
        if tool is ToolName.GET_DEPENDENCIES:
            return {
                "service": service,
                "start": incident["window_start"],
                "end": incident["window_end"],
            }
        arguments: dict[str, Any] = {
            "service": service,
            "start": incident["window_start"],
            "end": incident["window_end"],
        }
        if tool is ToolName.QUERY_METRICS:
            arguments["metric"] = "latency_p95_ms"
        if tool is ToolName.QUERY_LOGS:
            arguments["severity"] = "error"
        return arguments


def _actions(state) -> list[ToolName]:
    return [plan.action for plan in state.plans if plan.action is not None]


def test_adaptive_planner_selects_different_appropriate_queries() -> None:
    deterministic = run_case("checkout-errors")
    llm = PriorityLLM()
    adaptive = run_case("checkout-errors", llm=llm)

    assert _actions(deterministic) == DETERMINISTIC_ORDER
    assert _actions(adaptive) == [
        ToolName.GET_DEPENDENCIES,
        ToolName.QUERY_TRACES,
        ToolName.QUERY_LOGS,
        ToolName.QUERY_METRICS,
    ]
    assert _actions(adaptive) != _actions(deterministic)
    assert all(
        plan.source is PlanSource.LLM and plan.fallback_reason is None
        for plan in adaptive.plans
        if not plan.stop
    )
    assert all(record.executed and record.accepted for record in adaptive.tool_calls)
    assert llm.prompts


def test_adaptive_and_deterministic_runs_reach_terminal_evidence_state() -> None:
    deterministic = run_case("checkout-errors")
    adaptive = run_case("checkout-errors", llm=PriorityLLM())

    assert adaptive.stop is not None and deterministic.stop is not None
    assert adaptive.stop.reason is deterministic.stop.reason is StopReason.INVESTIGATION_COMPLETE
    assert len(adaptive.tool_calls) == len(deterministic.tool_calls)
    # Both paths resolve the same questions, so no adaptive improvement is claimed.


def test_adaptive_prompt_summarises_evidence_for_justification() -> None:
    llm = PriorityLLM()
    run_case("checkout-latency", llm=llm)

    prompt = llm.prompts[2]
    payload = json.loads(prompt[prompt.rindex("\n{"):])
    traces = next(
        entry for entry in payload["evidence"] if entry["tool"] == "query_traces"
    )

    assert traces["summary"]["span_count"] == 3
    assert traces["summary"]["error_count"] == 0
    assert traces["summary"]["max_duration_ms"] == 2380
    assert payload["evidence"][0]["summary"]["dependencies"]


def test_out_of_scope_llm_plan_falls_back_to_deterministic() -> None:
    state = run_case("checkout-latency", llm=PriorityLLM(service="payment"), max_tool_calls=1)
    first = state.plans[0]

    assert first.source is PlanSource.DETERMINISTIC
    assert first.action is ToolName.QUERY_TRACES
    assert first.fallback_reason is not None
    assert "outside the investigation scope" in first.fallback_reason
    assert state.tool_calls[0].executed is True


def test_llm_proposed_stop_falls_back_while_requirements_remain() -> None:
    state = run_case("checkout-latency", llm=PriorityLLM(stop=True), max_tool_calls=1)
    first = state.plans[0]

    assert first.source is PlanSource.DETERMINISTIC
    assert first.fallback_reason is not None
    assert "proposed stopping" in first.fallback_reason
    assert first.action is ToolName.QUERY_TRACES
