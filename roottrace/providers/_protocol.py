"""TelemetryProvider protocol definition.

Every concrete provider must expose a single ``query`` method with this
signature.  The agent never imports a concrete provider; it only depends on
this protocol so that fixture mode and real-telemetry mode are interchangeable.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from roottrace.models import ToolName
from roottrace.tools import ToolArgs, ToolObservation


@runtime_checkable
class TelemetryProvider(Protocol):
    """Read-only interface between the agent and telemetry backends.

    Implementations must handle every telemetry ``ToolName`` value.
    They must return a ``ToolObservation`` with an appropriate
    ``EvidenceOutcome`` and must never raise an unhandled exception.
    """

    def query(self, tool: ToolName, arguments: ToolArgs) -> ToolObservation:
        """Execute a single typed telemetry query.

        Parameters
        ----------
        tool:
            Which telemetry query to execute.
        arguments:
            Validated, policy-checked arguments for the tool.  The provider
            must not re-validate policy constraints; it may trust that the
            service and window are within the permitted scope.

        Returns
        -------
        ToolObservation
            Always returned, never raised.  The ``outcome`` must accurately
            reflect whether telemetry was retrieved (``OBSERVED``), the query
            succeeded but nothing matched (``EMPTY``), the backend is
            unconfigured or unreachable (``UNAVAILABLE``), or retrieval failed
            with an unexpected error (``ERROR``).
        """
        ...


__all__ = ["TelemetryProvider"]
