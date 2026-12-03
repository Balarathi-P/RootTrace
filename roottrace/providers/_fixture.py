"""Fixture-backed telemetry provider.

Wraps the existing ``FixtureTelemetrySource`` so it satisfies the
``TelemetryProvider`` protocol without changing the original class.
"""

from __future__ import annotations

from typing import Any

from roottrace.models import EvidenceOutcome, ToolName
from roottrace.tools import (
    FixtureTelemetrySource,
    ToolArgs,
    ToolObservation,
    load_case,
    load_fixture,
)

PROVIDER_ID = "fixture"
ADAPTER_ID = "roottrace.providers.fixture"
ADAPTER_VERSION = "1"


class FixtureProvider:
    """Read telemetry from an in-memory JSON fixture file.

    This provider wraps ``FixtureTelemetrySource`` and satisfies the
    ``TelemetryProvider`` protocol.  It is the default provider used when
    no real telemetry backends are configured.
    """

    def __init__(self, scenario: dict[str, Any]) -> None:
        self._source = FixtureTelemetrySource(scenario)

    # ------------------------------------------------------------------
    # TelemetryProvider protocol
    # ------------------------------------------------------------------

    def query(self, tool: ToolName, arguments: ToolArgs) -> ToolObservation:
        """Delegate to the underlying fixture source.

        The only accepted operations are telemetry queries represented by
        ``ToolName``.
        """
        try:
            observation = self._source.query(tool, arguments)
        except Exception as exc:
            observation = ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message=f"fixture query failed: {type(exc).__name__}: {exc}",
            )
        return observation.with_provenance(provider=PROVIDER_ID, adapter_id=ADAPTER_ID,
                                           adapter_version=ADAPTER_VERSION)

    # ------------------------------------------------------------------
    # Factory helpers
    # ------------------------------------------------------------------

    @classmethod
    def for_scenario(cls, fixture: dict[str, Any], scenario_name: str) -> "FixtureProvider":
        """Build a provider from a loaded fixture dict and a named scenario."""
        scenarios = fixture.get("scenarios", {})
        if scenario_name not in scenarios:
            raise KeyError(f"unknown scenario: {scenario_name!r}")
        return cls(scenarios[scenario_name])

    @classmethod
    def from_fixture_file(cls, incident_id: str) -> "FixtureProvider":
        """Load a fixture file and return a provider for the given incident.

        Uses the default fixture path.  Raises ``KeyError`` for unknown
        incident ids.
        """
        from roottrace.tools import FIXTURES_PATH
        data = load_fixture(FIXTURES_PATH)
        incidents = data.get("incidents", {})
        if incident_id not in incidents:
            raise KeyError(f"unknown fixture incident: {incident_id!r}")
        scenario_name = incidents[incident_id]["scenario"]
        return cls.for_scenario(data, scenario_name)


__all__ = ["FixtureProvider"]
