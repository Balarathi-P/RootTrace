"""Prometheus HTTP API v1 metrics adapter.

Reads metrics from Prometheus using the standard HTTP API.  All PromQL is
pre-defined in this module; the LLM and user cannot submit arbitrary queries.

Metric mapping (from the OTel Demo span-metrics connector configuration):

    latency_p95_ms  ->  histogram_quantile(0.95,
                            sum(rate(
                                traces_span_metrics_duration_milliseconds_bucket{
                                    service_name="<service>"}[<window>]
                            )) by (le)
                        )

    error_rate      ->  sum(rate(traces_span_metrics_calls_total{
                                service_name="<service>",
                                status_code="STATUS_CODE_ERROR"}[<window>]))
                        /
                        sum(rate(traces_span_metrics_calls_total{
                                service_name="<service>"}[<window>]))

Both queries use ``/api/v1/query`` with the timestamp set to the end of the
incident window so the rate() window captures the full incident duration.

The service label in Prometheus is ``service_name`` (promoted from the OTel
resource attribute ``service.name`` via the ``promote_resource_attributes``
Prometheus config option).

Authentication: none in the OTel Demo environment.
"""

from __future__ import annotations

import logging
import math
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from datetime import datetime, timedelta
from typing import Any

from roottrace.config import ProviderConfig
from roottrace.models import EvidenceOutcome, ToolName
from roottrace.tools import QueryMetricsArgs, ToolArgs, ToolObservation
from roottrace.telemetry import MetricPayload, TelemetryEnvelope, datetime_to_utc, epoch_nanoseconds_to_utc

log = logging.getLogger(__name__)
PROVIDER_ID = "prometheus"
ADAPTER_ID = "roottrace.providers.prometheus"
ADAPTER_VERSION = "1"

# ---------------------------------------------------------------------------
# Trusted PromQL templates
# ---------------------------------------------------------------------------
# These are the ONLY queries that RootTrace will ever submit to Prometheus.
# The service name and time window are substituted as label selector values and
# a duration string; both are validated and escaped before interpolation.
# No user-supplied PromQL is accepted.

def _window(start: datetime, end: datetime) -> str:
    """Format a Prometheus range duration from two datetime boundaries.

    Preserves the incident window to microsecond precision.
    """
    total_ms = int((end - start).total_seconds() * 1000)
    if total_ms <= 0:
        total_ms = 1
    seconds, milliseconds = divmod(total_ms, 1000)
    parts = []
    if seconds:
        parts.append(f"{seconds}s")
    if milliseconds:
        parts.append(f"{milliseconds}ms")
    return "".join(parts)


def _safe_label_value(value: str) -> str:
    """Escape a label value for safe interpolation into a PromQL selector.

    Only ASCII alphanumerics, hyphens, underscores, and dots are allowed.
    Any other character is replaced with ``_``.  This is intentionally
    conservative: legitimate service names in the OTel Demo use only these
    characters.
    """
    return "".join(c if (c.isalnum() or c in "-_.") else "_" for c in value)


# Template functions that build complete PromQL expressions.
# The ``service`` and ``win`` arguments are pre-validated.

def _promql_latency_p95(service: str, win: str, namespace: str | None = None) -> str:
    labels = f'service_name="{service}"' + (f',service_namespace="{_safe_label_value(namespace)}"' if namespace else '')
    return (
        f"histogram_quantile(0.95, sum(rate("
        f"traces_span_metrics_duration_milliseconds_bucket"
        f"{{{labels}}}[{win}])) by (le))"
    )


def _promql_error_rate(service: str, win: str, namespace: str | None = None) -> str:
    labels = f'service_name="{service}"' + (f',service_namespace="{_safe_label_value(namespace)}"' if namespace else '')
    return (
        f"sum(rate(traces_span_metrics_calls_total"
        f"{{{labels},status_code=\"STATUS_CODE_ERROR\"}}[{win}]))"
        f" / sum(rate(traces_span_metrics_calls_total"
        f"{{{labels}}}[{win}]))"
    )


_QUERY_BUILDERS = {
    "latency_p95_ms": _promql_latency_p95,
    "error_rate": _promql_error_rate,
}

# ---------------------------------------------------------------------------
# Response normalization
# ---------------------------------------------------------------------------


def _parse_result_timestamp(value: Any) -> str | None:
    try:
        seconds = Decimal(str(value))
        if not seconds.is_finite():
            return None
        nanoseconds = int((seconds * Decimal(1_000_000_000)).to_integral_value(rounding=ROUND_HALF_EVEN))
        return epoch_nanoseconds_to_utc(nanoseconds)
    except (InvalidOperation, ValueError, TypeError, OverflowError):
        return None


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------


class PrometheusMetricsAdapter:
    """Read metrics from Prometheus using pre-defined PromQL templates.

    Only the two typed metrics that RootTrace investigation tools request
    (``latency_p95_ms``, ``error_rate``) are supported; no other PromQL
    can be submitted through this adapter.
    """

    def __init__(self, config: ProviderConfig) -> None:
        self._config = config
        self._base_url = (config.prometheus_url or "").rstrip("/")

    # ------------------------------------------------------------------
    # TelemetryProvider protocol surface
    # ------------------------------------------------------------------

    def query(self, tool: ToolName, arguments: ToolArgs) -> ToolObservation:
        if tool is ToolName.QUERY_METRICS:
            assert isinstance(arguments, QueryMetricsArgs)
            observation = self._query_metrics(arguments)
        else:
            observation = ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message=f"PrometheusMetricsAdapter does not handle {tool.value}",
            )
        return observation.with_provenance(provider=PROVIDER_ID, adapter_id=ADAPTER_ID,
                                           adapter_version=ADAPTER_VERSION)

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def _get(self, path: str, params: dict[str, Any]) -> tuple[int, Any]:
        """Execute a GET request; return (status_code, parsed_body).

        Returns (0, None) on connection/timeout failure.
        """
        import httpx

        url = f"{self._base_url}{path}"
        try:
            with httpx.Client(
                timeout=httpx.Timeout(
                    connect=self._config.connect_timeout,
                    read=self._config.request_timeout,
                    write=self._config.request_timeout,
                    pool=self._config.connect_timeout,
                )
            ) as client:
                response = client.get(url, params=params)
                try:
                    body = response.json()
                except Exception:
                    body = None
                return response.status_code, body
        except httpx.TimeoutException:
            log.warning("Prometheus request timed out: %s", url)
            return 0, None
        except Exception as exc:
            log.warning("Prometheus request failed: %s: %s", url, exc)
            return 0, None

    # ------------------------------------------------------------------
    # Query implementations
    # ------------------------------------------------------------------

    def _query_metrics(self, args: QueryMetricsArgs) -> ToolObservation:
        metric = args.metric
        if metric not in _QUERY_BUILDERS:
            # This path is unreachable via the typed ToolArgs schema, but we
            # guard it explicitly so the adapter never submits unknown queries.
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message=f"metric {metric!r} is not in the trusted query catalogue",
            )

        service = _safe_label_value(args.service)
        win = _window(args.start, args.end)
        promql = _QUERY_BUILDERS[metric](service, win, args.service_namespace)
        window_ms = max(
            1, int((args.end - args.start).total_seconds() * 1000)
        )
        effective_start = args.end - timedelta(milliseconds=window_ms)

        # Use the end of the incident window as the evaluation timestamp so
        # the rate() window covers the whole incident period.
        ts = args.end.timestamp()
        status, body = self._get("/api/v1/query", {"query": promql, "time": ts})

        if status == 0:
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message="Prometheus is unreachable or the request timed out",
            )
        if status != 200:
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message=f"Prometheus returned HTTP {status}",
            )
        if not isinstance(body, dict):
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message="Prometheus returned a malformed response (expected JSON object)",
            )
        if body.get("status") != "success":
            err = body.get("error", "unknown error")
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message=f"Prometheus query failed: {err}",
            )

        data = body.get("data") or {}
        result_type = data.get("resultType")
        if result_type != "vector":
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message=f"Prometheus returned result type {result_type!r}; typed instant queries require a vector",
            )

        raw_result = data.get("result")
        if not isinstance(raw_result, list):
            return ToolObservation(outcome=EvidenceOutcome.ERROR, message="Prometheus vector result is not a list")
        if not raw_result:
            # No series returned or NaN: the metric exists in the catalogue
            # but no data was recorded for this service in the window.
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=(
                    f"metric {metric!r} returned no data for service {args.service!r} "
                    f"in the incident window; PromQL={promql!r}; "
                    f"evaluation_time={args.end.isoformat()}; "
                    f"effective_start={effective_start.isoformat()} "
                    "(PromQL range duration resolution: 1 ms)"
                ),
            )

        if len(raw_result) != 1:
            return ToolObservation(outcome=EvidenceOutcome.ERROR,
                message=f"Prometheus typed query returned {len(raw_result)} series; exactly one aggregate series is supported")
        sample = raw_result[0]
        if not isinstance(sample, dict):
            return ToolObservation(outcome=EvidenceOutcome.ERROR, message="Prometheus vector series is malformed")
        labels = sample.get("metric")
        value_pair = sample.get("value")
        if not isinstance(labels, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in labels.items()):
            return ToolObservation(outcome=EvidenceOutcome.ERROR, message="Prometheus vector labels are malformed")
        if not isinstance(value_pair, list) or len(value_pair) != 2:
            return ToolObservation(outcome=EvidenceOutcome.ERROR, message="Prometheus vector sample must contain timestamp and value")
        evaluation_timestamp = _parse_result_timestamp(value_pair[0])
        if evaluation_timestamp is None:
            return ToolObservation(outcome=EvidenceOutcome.ERROR, message="Prometheus returned an invalid sample timestamp")
        try:
            value = float(value_pair[1])
        except (TypeError, ValueError):
            return ToolObservation(outcome=EvidenceOutcome.ERROR, message="Prometheus returned a non-numeric sample value")
        if math.isnan(value):
            return ToolObservation(outcome=EvidenceOutcome.EMPTY, message="Prometheus returned NaN for the requested aggregate")
        if math.isinf(value):
            return ToolObservation(outcome=EvidenceOutcome.ERROR, message="Prometheus returned an infinite sample value")

        source_metric_names = (("traces_span_metrics_duration_milliseconds_bucket",)
                               if metric == "latency_p95_ms" else ("traces_span_metrics_calls_total",))
        unit = "ms" if metric == "latency_p95_ms" else "ratio"
        record = TelemetryEnvelope(
            provider="prometheus", service_name=args.service, service_namespace=args.service_namespace,
            observed_at=evaluation_timestamp,
            provenance={"operation": "query_metrics", "endpoint": "/api/v1/query",
                "query_interval": {"start": datetime_to_utc(args.start), "end": datetime_to_utc(args.end)},
                "evaluation_timestamp": evaluation_timestamp, "promql": promql,
                "prometheus_window_start": datetime_to_utc(effective_start),
                "prometheus_window_resolution": "1ms"},
            record=MetricPayload(metric=metric, value=value, unit=unit, labels=labels,
                source_metric_names=source_metric_names, source_metric_unit=None,
                evaluation_timestamp=evaluation_timestamp, query_expression=promql,
                query_window_start=datetime_to_utc(args.start), query_window_end=datetime_to_utc(args.end),
                aggregation="histogram_quantile(0.95)" if metric == "latency_p95_ms" else "error_calls / total_calls"),
        )
        return ToolObservation(outcome=EvidenceOutcome.OBSERVED, records=(record,))

    # ------------------------------------------------------------------
    # Capability check
    # ------------------------------------------------------------------

    def check(self) -> tuple[bool, str]:
        """Return ``(reachable, message)`` via the Prometheus ready endpoint."""
        if not self._base_url:
            return False, "not configured"
        status, _ = self._get("/-/ready", {})
        if status == 0:
            return False, "unreachable (connection failed or timed out)"
        if status == 200:
            return True, "available"
        return False, f"HTTP {status}"


__all__ = ["PrometheusMetricsAdapter"]
