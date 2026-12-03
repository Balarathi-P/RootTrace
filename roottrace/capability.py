"""RootTrace provider capability detection.

Reports whether each configured telemetry backend is reachable.  Uses
actual HTTP health/probe requests; a configured URL alone is not sufficient
to claim availability.

Usage::

    from roottrace.capability import check_capabilities, CapabilityReport
    report = check_capabilities()
    print(report)
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from roottrace.config import ProviderConfig


class CapabilityStatus(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    NOT_CONFIGURED = "not_configured"


@dataclass(frozen=True)
class ProviderCapability:
    name: str
    status: CapabilityStatus
    detail: str

    def __str__(self) -> str:
        return f"{self.name}: {self.status.value} ({self.detail})"


@dataclass(frozen=True)
class CapabilityReport:
    jaeger: ProviderCapability
    prometheus: ProviderCapability
    opensearch: ProviderCapability

    def __str__(self) -> str:
        lines = [
            "RootTrace provider capabilities:",
            f"  {self.jaeger}",
            f"  {self.prometheus}",
            f"  {self.opensearch}",
        ]
        return "\n".join(lines)

    @property
    def all_available(self) -> bool:
        return all(
            p.status is CapabilityStatus.AVAILABLE
            for p in (self.jaeger, self.prometheus, self.opensearch)
        )

    @property
    def any_available(self) -> bool:
        return any(
            p.status is CapabilityStatus.AVAILABLE
            for p in (self.jaeger, self.prometheus, self.opensearch)
        )


def _probe_jaeger(config: ProviderConfig) -> ProviderCapability:
    if not config.jaeger_enabled:
        return ProviderCapability("Jaeger", CapabilityStatus.NOT_CONFIGURED, "not configured")
    from roottrace.providers._jaeger import JaegerTraceAdapter

    ok, detail = JaegerTraceAdapter(config).check()
    status = CapabilityStatus.AVAILABLE if ok else CapabilityStatus.UNAVAILABLE
    return ProviderCapability("Jaeger", status, detail)


def _probe_prometheus(config: ProviderConfig) -> ProviderCapability:
    if not config.prometheus_enabled:
        return ProviderCapability(
            "Prometheus", CapabilityStatus.NOT_CONFIGURED, "not configured"
        )
    from roottrace.providers._prometheus import PrometheusMetricsAdapter

    ok, detail = PrometheusMetricsAdapter(config).check()
    status = CapabilityStatus.AVAILABLE if ok else CapabilityStatus.UNAVAILABLE
    return ProviderCapability("Prometheus", status, detail)


def _probe_opensearch(config: ProviderConfig) -> ProviderCapability:
    if not config.opensearch_enabled:
        return ProviderCapability(
            "OpenSearch", CapabilityStatus.NOT_CONFIGURED, "not configured"
        )
    from roottrace.providers._opensearch import OpenSearchLogAdapter

    ok, detail = OpenSearchLogAdapter(config).check()
    status = CapabilityStatus.AVAILABLE if ok else CapabilityStatus.UNAVAILABLE
    return ProviderCapability("OpenSearch", status, detail)


def check_capabilities(config: ProviderConfig | None = None) -> CapabilityReport:
    """Probe all configured telemetry backends and return a capability report.

    Parameters
    ----------
    config:
        Provider configuration to use.  Defaults to ``ProviderConfig.from_env()``.

    Returns
    -------
    CapabilityReport
        Never raises; unconfigured backends report ``NOT_CONFIGURED`` and
        unreachable backends report ``UNAVAILABLE``.
    """
    if config is None:
        config = ProviderConfig.from_env()
    return CapabilityReport(
        jaeger=_probe_jaeger(config),
        prometheus=_probe_prometheus(config),
        opensearch=_probe_opensearch(config),
    )


__all__ = [
    "CapabilityReport",
    "CapabilityStatus",
    "ProviderCapability",
    "check_capabilities",
]
