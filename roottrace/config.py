"""RootTrace provider configuration.

All settings are read from environment variables.  No hard-coded endpoints,
no credentials committed to source control.

Environment variables
---------------------
ROOTTRACE_JAEGER_URL
    HTTP base URL of the Jaeger query API, e.g. ``http://localhost:16686``.
    Required to enable the Jaeger trace provider.

ROOTTRACE_PROMETHEUS_URL
    HTTP base URL of Prometheus, e.g. ``http://localhost:9090``.
    Required to enable the Prometheus metrics provider.

ROOTTRACE_OPENSEARCH_URL
    HTTP base URL of OpenSearch, e.g. ``http://localhost:9200``.
    Required to enable the OpenSearch log provider.

ROOTTRACE_CONNECT_TIMEOUT
    Seconds to wait for a TCP connection.  Default: 5.

ROOTTRACE_REQUEST_TIMEOUT
    Seconds to wait for a complete HTTP response.  Default: 30.

ROOTTRACE_LOG_INDEX_PATTERN
    OpenSearch index pattern for log queries.
    Default: ``otel-logs-*``.
    Must start with ``otel-logs`` to prevent arbitrary index access.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field


def _env(key: str, default: str | None = None) -> str | None:
    return os.environ.get(key, default)


def _env_float(key: str, default: float) -> float:
    raw = os.environ.get(key)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


# Allowed prefix for the log index pattern.  Prevents pointing at
# arbitrary indices if someone passes a rogue env value.
_LOG_INDEX_PREFIX = "otel-logs"


@dataclass(frozen=True)
class ProviderConfig:
    """Immutable configuration snapshot for all telemetry providers.

    Build with ``ProviderConfig.from_env()`` or construct manually in tests.
    """

    jaeger_url: str | None = None
    prometheus_url: str | None = None
    opensearch_url: str | None = None
    connect_timeout: float = 5.0
    request_timeout: float = 30.0
    log_index_pattern: str = "otel-logs-*"

    # -------------------------------------------------------------------
    # Factories
    # -------------------------------------------------------------------

    @classmethod
    def from_env(cls) -> "ProviderConfig":
        """Read configuration from environment variables."""
        log_index = _env("ROOTTRACE_LOG_INDEX_PATTERN", "otel-logs-*") or "otel-logs-*"
        if not re.fullmatch(r"otel-logs[A-Za-z0-9*_.-]*", log_index):
            raise ValueError(
                f"ROOTTRACE_LOG_INDEX_PATTERN must be a safe otel-logs index pattern; "
                f"got {log_index!r}"
            )
        return cls(
            jaeger_url=_env("ROOTTRACE_JAEGER_URL"),
            prometheus_url=_env("ROOTTRACE_PROMETHEUS_URL"),
            opensearch_url=_env("ROOTTRACE_OPENSEARCH_URL"),
            connect_timeout=_env_float("ROOTTRACE_CONNECT_TIMEOUT", 5.0),
            request_timeout=_env_float("ROOTTRACE_REQUEST_TIMEOUT", 30.0),
            log_index_pattern=log_index,
        )

    @classmethod
    def for_ref(cls, ref: str) -> "ProviderConfig":
        """Resolve a safe symbolic provider profile; never accept endpoint URLs from API input."""
        if ref == "default":
            return cls.from_env()
        if not ref or not ref.replace("_", "").replace("-", "").isalnum() or len(ref) > 40:
            raise ValueError("invalid provider configuration reference")
        prefix = "ROOTTRACE_PROVIDER_" + ref.upper().replace("-", "_")
        log_index = _env(f"{prefix}_LOG_INDEX_PATTERN", "otel-logs-*") or "otel-logs-*"
        if not re.fullmatch(r"otel-logs[A-Za-z0-9*_.-]*", log_index):
            raise ValueError("provider log index pattern must be a safe otel-logs pattern")
        return cls(
            jaeger_url=_env(f"{prefix}_JAEGER_URL"),
            prometheus_url=_env(f"{prefix}_PROMETHEUS_URL"),
            opensearch_url=_env(f"{prefix}_OPENSEARCH_URL"),
            connect_timeout=_env_float("ROOTTRACE_CONNECT_TIMEOUT", 5.0),
            request_timeout=_env_float("ROOTTRACE_REQUEST_TIMEOUT", 30.0),
            log_index_pattern=log_index,
        )

    # -------------------------------------------------------------------
    # Convenience
    # -------------------------------------------------------------------

    @property
    def jaeger_enabled(self) -> bool:
        return bool(self.jaeger_url)

    @property
    def prometheus_enabled(self) -> bool:
        return bool(self.prometheus_url)

    @property
    def opensearch_enabled(self) -> bool:
        return bool(self.opensearch_url)

    @property
    def any_real_provider(self) -> bool:
        return self.jaeger_enabled or self.prometheus_enabled or self.opensearch_enabled


__all__ = ["ProviderConfig"]
