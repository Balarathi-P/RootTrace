from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from pydantic import ValidationError

from roottrace.models import IncidentContext, InvestigationLimits, ToolName
from roottrace.tools import (
    TOOL_ARGUMENT_MODELS,
    ToolArgs,
    WindowQueryArgs,
)


class PolicyViolation(RuntimeError):
    pass


class InvalidToolArguments(PolicyViolation):
    pass


def query_signature(tool: ToolName, arguments: Mapping[str, Any]) -> str:
    canonical = {key: value for key, value in arguments.items() if value is not None}
    return f"{tool.value}|{json.dumps(canonical, sort_keys=True, default=str)}"


class ToolPolicy:
    """Closed-schema, scoped, budgeted validation for every tool call.

    Agent and planner can only reach telemetry through this gate; they cannot
    read hypotheses out of the policy or write evaluations into it.
    """

    def __init__(
        self,
        incident: IncidentContext,
        limits: InvestigationLimits,
        supported_tools: frozenset[ToolName] | None = None,
    ) -> None:
        self._incident = incident
        self._limits = limits
        self._supported_tools = supported_tools

    def supports(self, tool: ToolName) -> bool:
        return self._supported_tools is None or tool in self._supported_tools

    def validate(
        self,
        tool: ToolName | str,
        arguments: Mapping[str, Any],
        attempts: Mapping[str, int],
    ) -> ToolArgs:
        try:
            tool_name = tool if isinstance(tool, ToolName) else ToolName(tool)
        except ValueError as exc:
            raise PolicyViolation(f"{tool!r} is not a permitted tool") from exc
        if not self.supports(tool_name):
            raise PolicyViolation(f"{tool_name.value} is not supported by the selected application's discovered telemetry capabilities")

        model = TOOL_ARGUMENT_MODELS[tool_name]
        try:
            parsed = model.model_validate(dict(arguments))
        except ValidationError as exc:
            error = exc.errors()[0]
            location = ".".join(str(part) for part in error["loc"]) or "arguments"
            raise InvalidToolArguments(
                f"{tool_name.value}: invalid {location}: {error['msg']}"
            ) from exc

        service = getattr(parsed, "service", None)
        if service is not None and service not in self._incident.allowed_services:
            raise PolicyViolation(
                f"service {service!r} is outside the investigation scope"
            )
        if isinstance(parsed, WindowQueryArgs) and parsed.service_namespace != self._incident.service_namespace:
            raise PolicyViolation("service namespace is outside the investigation scope")
        if isinstance(parsed, WindowQueryArgs):
            self._validate_window(parsed)

        signature = query_signature(tool_name, parsed.model_dump(mode="json"))
        if attempts.get(signature, 0) >= self._limits.max_attempts_per_query:
            raise PolicyViolation(f"retry budget reached for query {signature}")

        return parsed

    def _validate_window(self, parsed: WindowQueryArgs) -> None:
        if parsed.start.tzinfo is None or parsed.end.tzinfo is None:
            raise PolicyViolation("query window must be timezone-aware")
        if parsed.start >= parsed.end:
            raise PolicyViolation("query window start must be before its end")
        if parsed.start < self._incident.window_start or parsed.end > self._incident.window_end:
            raise PolicyViolation(
                "query window must stay inside the incident window "
                f"{self._incident.window_start.isoformat()}..{self._incident.window_end.isoformat()}"
            )


__all__ = [
    "InvalidToolArguments",
    "PolicyViolation",
    "ToolPolicy",
    "query_signature",
]
