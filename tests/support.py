from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from roottrace.agent import InvestigationAgent
from roottrace.models import Evidence, InvestigationLimits, InvestigationState, ToolName
from roottrace.planner import default_arguments
from roottrace.policy import ToolPolicy
from roottrace.tools import (
    REQUIREMENT_TOOLS,
    TOOL_REQUIREMENTS,
    load_case,
)

NOW = datetime(2026, 11, 19, 9, 0, tzinfo=timezone.utc)
def run_case(
    incident_id: str,
    *,
    llm: Any = None,
    **limits: int,
) -> InvestigationState:
    incident, source = load_case(incident_id)
    agent = InvestigationAgent(
        incident,
        source,
        InvestigationLimits(**limits),
        llm=llm,
        clock=lambda: NOW,
    )
    return agent.run()


def collect(incident_id: str, *requirements) -> tuple[Any, tuple[Evidence, ...]]:
    """Query the fixture directly, without running the agent."""
    incident, source = load_case(incident_id)
    state = InvestigationAgent(incident, source, clock=lambda: NOW).initial_state()
    policy = ToolPolicy(incident, state.limits)
    evidence: list[Evidence] = []
    for requirement in requirements:
        tool = REQUIREMENT_TOOLS[requirement]
        arguments = default_arguments(state, requirement)
        parsed = policy.validate(tool, arguments, {})
        observation = source.query(tool, parsed)
        evidence.append(
            Evidence(
                evidence_id=f"ev-{len(evidence) + 1:03d}",
                tool=tool,
                arguments=arguments,
                outcome=observation.outcome,
                records=observation.records,
                requirements=(TOOL_REQUIREMENTS[tool],),
                message=observation.message,
            )
        )
    return incident, tuple(evidence)


def executed_calls(state: InvestigationState) -> list[ToolName]:
    return [record.tool for record in state.tool_calls if record.executed]


