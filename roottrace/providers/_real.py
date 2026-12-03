"""Composite real-telemetry provider.

Routes telemetry queries to the appropriate adapter based on the tool being
called and which backends are configured.  Falls back to ``UNAVAILABLE`` for
any tool whose required backend is not configured.

The agent always calls ``RealTelemetryProvider.query``; it never calls
individual adapters directly.
"""

from __future__ import annotations

from roottrace.config import ProviderConfig
from roottrace.models import EvidenceOutcome, ToolName
from roottrace.providers._jaeger import JaegerTraceAdapter
from roottrace.providers._opensearch import OpenSearchLogAdapter
from roottrace.providers._prometheus import PrometheusMetricsAdapter
from roottrace.tools import ToolArgs, ToolObservation


class RealTelemetryProvider:
    """Composite provider backed by Jaeger, Prometheus, and OpenSearch.

    Any backend that is not configured returns ``UNAVAILABLE`` rather than
    raising an exception.  Fixture mode is not affected.
    """

    def __init__(self, config: ProviderConfig, enabled_signals: tuple[str, ...] | None = None) -> None:
        self._config = config
        self._enabled_signals = set(enabled_signals or ("traces", "metrics", "logs"))
        self._jaeger: JaegerTraceAdapter | None = (
            JaegerTraceAdapter(config) if config.jaeger_enabled else None
        )
        self._prometheus: PrometheusMetricsAdapter | None = (
            PrometheusMetricsAdapter(config) if config.prometheus_enabled else None
        )
        self._opensearch: OpenSearchLogAdapter | None = (
            OpenSearchLogAdapter(config) if config.opensearch_enabled else None
        )

    # ------------------------------------------------------------------
    # TelemetryProvider protocol
    # ------------------------------------------------------------------

    def query(self, tool: ToolName, arguments: ToolArgs) -> ToolObservation:

        if tool is ToolName.QUERY_TRACES:
            if "traces" not in self._enabled_signals:
                return ToolObservation(outcome=EvidenceOutcome.UNAVAILABLE, message="traces are disabled for this application", provider="jaeger")
            if self._jaeger is None:
                return ToolObservation(
                    outcome=EvidenceOutcome.UNAVAILABLE,
                    message="Jaeger is not configured (set ROOTTRACE_JAEGER_URL)",
                    provider="jaeger",
                )
            return self._jaeger.query(tool, arguments)

        if tool is ToolName.QUERY_METRICS:
            if "metrics" not in self._enabled_signals:
                return ToolObservation(outcome=EvidenceOutcome.UNAVAILABLE, message="metrics are disabled for this application", provider="prometheus")
            if self._prometheus is None:
                return ToolObservation(
                    outcome=EvidenceOutcome.UNAVAILABLE,
                    message="Prometheus is not configured (set ROOTTRACE_PROMETHEUS_URL)",
                    provider="prometheus",
                )
            return self._prometheus.query(tool, arguments)

        if tool is ToolName.QUERY_LOGS:
            if "logs" not in self._enabled_signals:
                return ToolObservation(outcome=EvidenceOutcome.UNAVAILABLE, message="logs are disabled for this application", provider="opensearch")
            if self._opensearch is None:
                return ToolObservation(
                    outcome=EvidenceOutcome.UNAVAILABLE,
                    message="OpenSearch is not configured (set ROOTTRACE_OPENSEARCH_URL)",
                    provider="opensearch",
                )
            return self._opensearch.query(tool, arguments)

        if tool is ToolName.GET_DEPENDENCIES:
            if "traces" not in self._enabled_signals:
                return ToolObservation(outcome=EvidenceOutcome.UNAVAILABLE, message="trace-derived dependencies are disabled for this application", provider="jaeger")
            if self._jaeger is None:
                return ToolObservation(
                    outcome=EvidenceOutcome.UNAVAILABLE,
                    message="Jaeger is not configured; cannot derive dependency map",
                    provider="jaeger",
                )
            return self._jaeger.query(tool, arguments)

        return ToolObservation(
            outcome=EvidenceOutcome.UNAVAILABLE,
            message=f"no real provider handles tool {tool.value!r}",
        )

    # ------------------------------------------------------------------
    # Factory
    # ------------------------------------------------------------------

    @classmethod
    def from_env(cls) -> "RealTelemetryProvider":
        """Build a provider from environment variables."""
        return cls(ProviderConfig.from_env())


__all__ = ["RealTelemetryProvider"]
