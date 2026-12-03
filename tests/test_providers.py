"""Tests for all real telemetry providers.

All HTTP interactions are mocked; no external services are required.
Tests cover:
 - Successful response normalization (Jaeger, Prometheus, OpenSearch)
 - Empty telemetry responses (EMPTY outcome)
 - Unavailable / connection failure (UNAVAILABLE outcome)
 - HTTP errors (ERROR outcome)
 - Timeouts (UNAVAILABLE outcome)
 - Malformed backend responses (ERROR outcome)
 - Missing metric series (EMPTY outcome, not ERROR)
 - Missing OpenSearch indices (UNAVAILABLE outcome)
 - Service and time-window enforcement
 - Rejection of tools not handled by each adapter
 - Preservation of evidence provenance fields
 - No conversion of unavailable telemetry into negative / zero evidence
 - Dependency derivation from observed trace relationships
 - Fixture provider compatibility
 - Capability detection (all three backends)
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from roottrace.capability import (
    CapabilityStatus,
    check_capabilities,
)
from roottrace.config import ProviderConfig
from roottrace.models import EvidenceOutcome, ToolName
from roottrace.providers import FixtureProvider, RealTelemetryProvider
from roottrace.providers._fixture import FixtureProvider
from roottrace.providers._jaeger import JaegerTraceAdapter
from roottrace.providers._opensearch import OpenSearchLogAdapter
from roottrace.providers._prometheus import PrometheusMetricsAdapter
from roottrace.tools import (
    GetDependenciesArgs,
    QueryLogsArgs,
    QueryMetricsArgs,
    QueryTracesArgs,
    load_fixture,
)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

UTC = timezone.utc

WINDOW_START = datetime(2026, 11, 18, 10, 0, 0, tzinfo=UTC)
WINDOW_END = datetime(2026, 11, 18, 10, 30, 0, tzinfo=UTC)

TRACE_ARGS = QueryTracesArgs(service="checkout", start=WINDOW_START, end=WINDOW_END)
METRICS_LATENCY_ARGS = QueryMetricsArgs(
    service="checkout", start=WINDOW_START, end=WINDOW_END, metric="latency_p95_ms"
)
METRICS_ERROR_ARGS = QueryMetricsArgs(
    service="checkout", start=WINDOW_START, end=WINDOW_END, metric="error_rate"
)
LOG_ARGS = QueryLogsArgs(service="checkout", start=WINDOW_START, end=WINDOW_END)
LOG_ERROR_ARGS = QueryLogsArgs(
    service="checkout", start=WINDOW_START, end=WINDOW_END, severity="error"
)
DEP_ARGS = GetDependenciesArgs(
    service="checkout", start=WINDOW_START, end=WINDOW_END
)


def _config(
    jaeger: str | None = "http://jaeger:16686",
    prometheus: str | None = "http://prometheus:9090",
    opensearch: str | None = "http://opensearch:9200",
) -> ProviderConfig:
    return ProviderConfig(
        jaeger_url=jaeger,
        prometheus_url=prometheus,
        opensearch_url=opensearch,
    )


def _mock_response(status: int, body: Any = None, raise_exc: Exception | None = None):
    """Return a mock httpx.Client context manager that yields a response."""
    import httpx

    mock_client = MagicMock()
    if raise_exc is not None:
        mock_client.get.side_effect = raise_exc
        mock_client.post.side_effect = raise_exc
    else:
        mock_resp = MagicMock()
        mock_resp.status_code = status
        if body is None:
            mock_resp.json.side_effect = ValueError("no body")
            mock_resp.text = ""
        else:
            mock_resp.json.return_value = body
            mock_resp.text = body if isinstance(body, str) else json.dumps(body)
        mock_client.get.return_value = mock_resp
        mock_client.post.return_value = mock_resp

    ctx = MagicMock()
    ctx.__enter__ = MagicMock(return_value=mock_client)
    ctx.__exit__ = MagicMock(return_value=False)
    return ctx


# ===========================================================================
# Fixture provider compatibility
# ===========================================================================


class TestFixtureProvider:
    def test_query_traces_observed(self) -> None:
        provider = FixtureProvider.from_fixture_file("checkout-latency")
        obs = provider.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert obs.records

    def test_query_metrics_observed(self) -> None:
        provider = FixtureProvider.from_fixture_file("checkout-latency")
        obs = provider.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert obs.records[0].record.metric == "latency_p95_ms"

    def test_query_logs_empty(self) -> None:
        # The latency scenario has warn logs but we query error; fixture returns empty.
        provider = FixtureProvider.from_fixture_file("checkout-latency")
        obs = provider.query(ToolName.QUERY_LOGS, LOG_ERROR_ARGS)
        assert obs.outcome is EvidenceOutcome.EMPTY

    def test_unavailable_tools_returned_as_unavailable(self) -> None:
        fixture = load_fixture()
        scenario = {
            **fixture["scenarios"]["latency"],
            "unavailable_tools": ["query_metrics"],
        }
        provider = FixtureProvider(scenario)
        obs = provider.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    def test_unknown_incident_raises(self) -> None:
        with pytest.raises(KeyError):
            FixtureProvider.from_fixture_file("does-not-exist")


# ===========================================================================
# Jaeger adapter
# ===========================================================================

# ---------------------------------------------------------------------------
# Jaeger v3 OTLP test fixtures
# (response shape: {"result": {"resourceSpans": [...]}})
# ---------------------------------------------------------------------------

_START_NS = str(int((WINDOW_START.timestamp() + 60) * 1_000_000_000))
_END_NS = str(int((WINDOW_START.timestamp() + 60 + 2.380) * 1_000_000_000))

# Minimal Jaeger v3 / OTLP trace response with one span for "checkout"
_JAEGER_TRACE_BODY = json.dumps({
    "result": {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "checkout"}},
                    ]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "abc123",
                                "spanId": "span001",
                                "name": "POST /cart/checkout",
                                "kind": 2,
                                "startTimeUnixNano": _START_NS,
                                "endTimeUnixNano": _END_NS,
                                "attributes": [],
                                "status": {},
                            }
                        ]
                    }
                ],
            }
        ]
    }
})

# Legacy dict form used by tests that call _mock_response(200, body)
# — the adapter now accepts response.text (not response.json()), so the
# mock must expose `.text` rather than `.json()`. We provide helpers below.
_JAEGER_TRACE = _JAEGER_TRACE_BODY          # used as text in updated mock

_JAEGER_TRACE_ERROR_BODY = json.dumps({
    "result": {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "checkout"}},
                    ]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "err001",
                                "spanId": "s1",
                                "name": "POST /cart/checkout",
                                "kind": 2,
                                "startTimeUnixNano": _START_NS,
                                "endTimeUnixNano": _END_NS,
                                "attributes": [],
                                "status": {"code": 2},   # ERROR
                            }
                        ]
                    }
                ],
            }
        ]
    }
})
_JAEGER_TRACE_ERROR = _JAEGER_TRACE_ERROR_BODY

# Trace with cross-service dependency: checkout calls payment
_JAEGER_TRACE_WITH_DEP_BODY = json.dumps({
    "result": {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "checkout"}},
                    ]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "dep001",
                                "spanId": "parent_span",
                                "name": "checkout.placeOrder",
                                "kind": 2,
                                "startTimeUnixNano": _START_NS,
                                "endTimeUnixNano": _END_NS,
                                "attributes": [],
                                "status": {},
                            }
                        ]
                    }
                ],
            },
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "payment"}},
                    ]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "dep001",
                                "spanId": "child_span",
                                "parentSpanId": "parent_span",
                                "name": "payment.charge",
                                "kind": 2,
                                "startTimeUnixNano": _START_NS,
                                "endTimeUnixNano": _END_NS,
                                "attributes": [],
                                "status": {},
                            }
                        ]
                    }
                ],
            },
        ]
    }
})
_JAEGER_TRACE_WITH_DEP = _JAEGER_TRACE_WITH_DEP_BODY


class TestJaegerAdapter:
    def _adapter(self, **kwargs) -> JaegerTraceAdapter:
        return JaegerTraceAdapter(_config(**kwargs))

    # --- successful normalization ---

    def test_traces_observed(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _JAEGER_TRACE)):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert obs.records
        rec = obs.records[0]
        assert obs.provider == rec.provider == "jaeger"
        assert obs.adapter_id == rec.adapter_id == "roottrace.providers.jaeger"
        assert obs.adapter_version == rec.adapter_version == "1"
        assert obs.normalization_version == rec.normalization_version == "1"
        assert rec.record.trace_id == "abc123"
        assert rec.record.span_id == "span001"
        assert rec.service_name == "checkout"
        assert rec.record.operation == "POST /cart/checkout"
        assert isinstance(rec.record.duration_ms, float)
        assert abs(rec.record.duration_ms - 2380.0) < 1.0
        assert rec.record.status is None  # source status is unspecified, so retain it as missing
        assert rec.record.start_time is not None

    def test_traces_exclude_and_report_spans_outside_window(self) -> None:
        adapter = self._adapter()
        body = json.loads(_JAEGER_TRACE)
        spans = body["result"]["resourceSpans"][0]["scopeSpans"][0]["spans"]
        spans.append({
            **spans[0],
            "spanId": "outside001",
            "startTimeUnixNano": str(int((WINDOW_END.timestamp() + 1) * 1e9)),
        })
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert [record.record.span_id for record in obs.records] == ["span001"]
        assert obs.message == "excluded 1 out-of-window spans returned in matching traces"

    def test_error_span_status_derived_from_tag(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _JAEGER_TRACE_ERROR)):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert obs.records[0].record.status == "error"

    def test_trace_normalization_preserves_parent_span_id(self) -> None:
        adapter = self._adapter()
        body = json.loads(_JAEGER_TRACE)
        body["result"]["resourceSpans"][0]["scopeSpans"][0]["spans"][0][
            "parentSpanId"
        ] = "parent_span"
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert any(record.record.parent_span_id == "parent_span" for record in obs.records)

    # --- empty results ---

    def test_empty_data_array_returns_empty(self) -> None:
        adapter = self._adapter()
        body = {"result": {"resourceSpans": []}}
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.EMPTY

    def test_404_returns_empty(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(404)):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.EMPTY

    # --- unavailable ---

    def test_connection_failure_returns_unavailable(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.ConnectError("refused")),
        ):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    def test_timeout_returns_unavailable(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.TimeoutException("timeout")),
        ):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    def test_not_configured_returns_unavailable_via_composite(self) -> None:
        provider = RealTelemetryProvider(_config(jaeger=None))
        obs = provider.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    # --- errors ---

    def test_http_500_returns_error(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(500)):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    def test_malformed_response_body_returns_error(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, "not-a-dict")):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    def test_malformed_data_field_returns_error(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, {"data": "wrong"})):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    # --- dependency derivation ---

    def test_dependency_observed_from_traces(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _JAEGER_TRACE_WITH_DEP)):
            obs = adapter.query(ToolName.GET_DEPENDENCIES, DEP_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        deps = {rec.record.destination_service for rec in obs.records}
        assert "payment" in deps
        # Confirm checkout is marked as the source (not the destination)
        for rec in obs.records:
            assert rec.service_name == "checkout"
            assert rec.record.evidence_type == "dependency"
            assert rec.record.trace_id == "dep001"
            assert rec.record.parent_span_id == "parent_span"
            assert rec.record.span_id == "child_span"
            assert rec.record.observed_at.startswith("2026-11-18T10:01:00")
            assert rec.provenance["query_interval"]["start"] == "2026-11-18T10:00:00Z"
            assert rec.provenance["query_interval"]["end"] == "2026-11-18T10:30:00Z"
            assert rec.provider == "jaeger"

    def test_dependency_query_jaeger_no_traces_404_is_empty(self) -> None:
        adapter = self._adapter()
        body = {"error": {"httpCode": 404, "message": "No traces found"}}
        with patch("httpx.Client", return_value=_mock_response(404, body)):
            obs = adapter.query(ToolName.GET_DEPENDENCIES, DEP_ARGS)
        assert obs.outcome is EvidenceOutcome.EMPTY
        assert "no outbound service dependencies" in (obs.message or "")

    def test_dependency_edges_outside_window_are_excluded_and_reported(self) -> None:
        adapter = self._adapter()
        body = json.loads(_JAEGER_TRACE_WITH_DEP)
        child_spans = body["result"]["resourceSpans"][1]["scopeSpans"][0]["spans"]
        child_spans.append({
            **child_spans[0],
            "spanId": "child_outside",
            "startTimeUnixNano": str(int((WINDOW_END.timestamp() + 1) * 1e9)),
        })
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            obs = adapter.query(ToolName.GET_DEPENDENCIES, DEP_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert [record.record.span_id for record in obs.records] == ["child_span"]
        assert obs.message == "excluded 1 out-of-window dependency edges"

    def test_malformed_dependency_response_is_error_not_empty(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, "not-json")):
            obs = adapter.query(ToolName.GET_DEPENDENCIES, DEP_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    def test_dependency_query_uses_exact_incident_window(self) -> None:
        adapter = self._adapter()
        captured: dict[str, Any] = {}

        class _Resp:
            status_code = 200
            text = _JAEGER_TRACE_WITH_DEP

        class _Client:
            def get(self, url, params=None):
                captured.update(params or {})
                return _Resp()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

        with patch("httpx.Client", return_value=_Client()):
            adapter.query(ToolName.GET_DEPENDENCIES, DEP_ARGS)
        assert captured["query.startTimeMin"] == "2026-11-18T10:00:00Z"
        assert captured["query.startTimeMax"] == "2026-11-18T10:30:00Z"

    def test_dependency_query_preserves_fractional_window_boundaries(self) -> None:
        adapter = self._adapter()
        captured: dict[str, Any] = {}
        args = GetDependenciesArgs(
            service="checkout",
            start=datetime(2026, 11, 18, 10, 0, 0, 123456, tzinfo=UTC),
            end=datetime(2026, 11, 18, 10, 30, 0, 654321, tzinfo=UTC),
        )

        class _Resp:
            status_code = 200
            text = _JAEGER_TRACE_WITH_DEP

        class _Client:
            def get(self, url, params=None):
                captured.update(params or {})
                return _Resp()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

        with patch("httpx.Client", return_value=_Client()):
            adapter.query(ToolName.GET_DEPENDENCIES, args)
        assert captured["query.startTimeMin"] == "2026-11-18T10:00:00.123456Z"
        assert captured["query.startTimeMax"] == "2026-11-18T10:30:00.654321Z"

    def test_no_cross_service_calls_returns_empty_deps(self) -> None:
        adapter = self._adapter()
        # Trace with only one service
        body = json.loads(_JAEGER_TRACE)
        body["result"]["resourceSpans"] = body["result"]["resourceSpans"][:1]
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            obs = adapter.query(ToolName.GET_DEPENDENCIES, DEP_ARGS)
        assert obs.outcome is EvidenceOutcome.EMPTY

    def test_dependency_unavailable_when_jaeger_down(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.ConnectError("refused")),
        ):
            obs = adapter.query(ToolName.GET_DEPENDENCIES, DEP_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    # --- unsupported tool ---

    def test_unsupported_tool_returns_unavailable(self) -> None:
        adapter = self._adapter()
        obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    # --- capability check ---

    def test_capability_available(self) -> None:
        adapter = self._adapter()
        body = {"data": ["checkout", "payment"]}
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            ok, msg = adapter.check()
        assert ok is True
        assert "available" in msg

    def test_capability_unavailable_on_connection_failure(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.ConnectError("refused")),
        ):
            ok, msg = adapter.check()
        assert ok is False
        assert "unreachable" in msg

    def test_capability_not_configured(self) -> None:
        adapter = JaegerTraceAdapter(_config(jaeger=None))
        ok, msg = adapter.check()
        assert ok is False
        assert "not configured" in msg


# ===========================================================================
# Prometheus adapter
# ===========================================================================

_PROM_LATENCY_BODY = {
    "status": "success",
    "data": {
        "resultType": "vector",
        "result": [{"metric": {"service_name": "checkout"}, "value": [1700000000, "2310.5"]}],
    },
}

_PROM_ERROR_RATE_BODY = {
    "status": "success",
    "data": {
        "resultType": "vector",
        "result": [{"metric": {"service_name": "checkout"}, "value": [1700000000, "0.05"]}],
    },
}

_PROM_EMPTY_BODY = {
    "status": "success",
    "data": {"resultType": "vector", "result": []},
}

_PROM_NAN_BODY = {
    "status": "success",
    "data": {
        "resultType": "vector",
        "result": [{"metric": {}, "value": [1700000000, "NaN"]}],
    },
}


class TestPrometheusAdapter:
    def _adapter(self, **kwargs) -> PrometheusMetricsAdapter:
        return PrometheusMetricsAdapter(_config(**kwargs))

    # --- successful normalization ---

    def test_latency_p95_observed(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _PROM_LATENCY_BODY)):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert obs.records
        rec = obs.records[0]
        assert obs.provider == rec.provider == "prometheus"
        assert obs.adapter_id == rec.adapter_id == "roottrace.providers.prometheus"
        assert obs.adapter_version == rec.adapter_version == "1"
        assert rec.record.metric == "latency_p95_ms"
        assert list(rec.record.source_metric_names) == ["traces_span_metrics_duration_milliseconds_bucket"]
        assert rec.record.source_metric_unit is None
        assert rec.record.unit == "ms"
        assert rec.normalization_version == "1"
        assert abs(rec.record.value - 2310.5) < 0.01
        assert rec.service_name == "checkout"
        assert "promql" in rec.provenance

    def test_latency_query_preserves_window_and_histogram_infinity_bucket(self) -> None:
        adapter = self._adapter()
        captured: dict[str, Any] = {}

        class _Resp:
            status_code = 200

            def json(self):
                return _PROM_LATENCY_BODY

        class _Client:
            def get(self, url, params=None):
                captured.update(params or {})
                return _Resp()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

        args = QueryMetricsArgs(
            service="checkout",
            start=datetime(2026, 11, 18, 10, 0, 0, 123456, tzinfo=UTC),
            end=datetime(2026, 11, 18, 10, 1, 24, 401028, tzinfo=UTC),
            metric="latency_p95_ms",
        )
        with patch("httpx.Client", return_value=_Client()):
            obs = adapter.query(ToolName.QUERY_METRICS, args)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert captured["time"] == args.end.timestamp()
        assert '[84s277ms]' in captured["query"]
        assert "sum(rate(traces_span_metrics_duration_milliseconds_bucket" in captured["query"]
        assert ")) by (le))" in captured["query"]
        assert "le!=" not in captured["query"]
        assert obs.records[0].record.query_window_start == "2026-11-18T10:00:00.123456000Z"
        assert obs.records[0].record.query_window_end == "2026-11-18T10:01:24.401028000Z"
        assert obs.records[0].provenance["prometheus_window_start"] == "2026-11-18T10:00:00.124028000Z"
        assert obs.records[0].provenance.get("prometheus_window_resolution") == "1ms"

    def test_missing_prometheus_metadata_is_not_fabricated(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _PROM_LATENCY_BODY)):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert obs.records[0].record.source_metric_help is None
        assert obs.records[0].record.source_metric_help is None
        assert obs.records[0].record.source_metric_unit is None

    def test_error_rate_observed(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _PROM_ERROR_RATE_BODY)):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_ERROR_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert abs(obs.records[0].record.value - 0.05) < 0.0001

    # --- empty / missing series ---

    def test_empty_result_returns_empty(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _PROM_EMPTY_BODY)):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.EMPTY
        assert "PromQL=" in (obs.message or "")
        assert "evaluation_time=" in (obs.message or "")
        assert "effective_start=" in (obs.message or "")

    def test_nan_value_treated_as_empty_not_zero(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _PROM_NAN_BODY)):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        # NaN means no data — must not be OBSERVED with value 0.
        assert obs.outcome is EvidenceOutcome.EMPTY
        assert not obs.records  # no records with fabricated zero

    # --- unavailable ---

    def test_connection_failure_returns_unavailable(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.ConnectError("refused")),
        ):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    def test_timeout_returns_unavailable(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.TimeoutException("timeout")),
        ):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    def test_not_configured_returns_unavailable_via_composite(self) -> None:
        provider = RealTelemetryProvider(_config(prometheus=None))
        obs = provider.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    # --- errors ---

    def test_http_500_returns_error(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(500)):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    def test_malformed_response_returns_error(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, "oops")):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    def test_prometheus_error_status_returns_error(self) -> None:
        adapter = self._adapter()
        body = {"status": "error", "error": "query syntax error"}
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    # --- no arbitrary promql ---

    def test_unsupported_tool_returns_unavailable(self) -> None:
        adapter = self._adapter()
        obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    # --- capability check ---

    def test_capability_available(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200)):
            ok, msg = adapter.check()
        assert ok is True

    def test_capability_unavailable(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.ConnectError("refused")),
        ):
            ok, msg = adapter.check()
        assert ok is False


# ===========================================================================
# OpenSearch adapter
# ===========================================================================

_OS_HIT = {
    "_id": "os-doc-999",
    "_source": {
        "observedTimestamp": "2026-11-18T10:04:12Z",
        "severity.text": "ERROR",
        "body": "pool exhausted connecting to database",
        "resource.service.name": "checkout",
        "traceId": "trace999",
        "spanId": "span999",
    }
}

_OS_RESPONSE_WITH_HITS = {
    "hits": {
        "total": {"value": 1},
        "hits": [_OS_HIT],
    }
}

_OS_RESPONSE_EMPTY = {
    "hits": {
        "total": {"value": 0},
        "hits": [],
    }
}


class TestOpenSearchAdapter:
    def _adapter(self, **kwargs) -> OpenSearchLogAdapter:
        return OpenSearchLogAdapter(_config(**kwargs))

    # --- successful normalization ---

    def test_logs_observed(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _OS_RESPONSE_WITH_HITS)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert obs.records
        rec = obs.records[0]
        assert obs.provider == rec.provider == "opensearch"
        assert obs.adapter_id == rec.adapter_id == "roottrace.providers.opensearch"
        assert obs.adapter_version == rec.adapter_version == "1"
        assert rec.record.severity == "error"
        assert rec.record.message == "pool exhausted connecting to database"
        assert rec.service_name == "checkout"
        assert rec.record.trace_id == "trace999"
        assert rec.record.span_id == "span999"
        assert rec.record.document_id == "os-doc-999"
        assert rec.record.timestamp is not None

    def test_log_query_uses_timezone_aware_half_open_window(self) -> None:
        adapter = self._adapter()
        captured: dict[str, Any] = {}

        class _Client:
            def post(self, url, json=None):
                captured["path"] = url
                captured["body"] = json
                return type("Resp", (), {
                    "status_code": 200,
                    "json": lambda self: _OS_RESPONSE_EMPTY,
                })()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

        with patch("httpx.Client", return_value=_Client()):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.EMPTY
        ranges = captured["body"]["query"]["bool"]["must"][0]["bool"]["should"]
        assert ranges[0]["range"]["observedTimestamp"] == {
            "gte": WINDOW_START.isoformat(), "lt": WINDOW_END.isoformat()
        }
        assert ranges[1]["range"]["@timestamp"] == {
            "gte": WINDOW_START.isoformat(), "lt": WINDOW_END.isoformat()
        }

    def test_logs_observed_with_nested_document_schema(self) -> None:
        """Verify normalization works when OpenSearch returns nested dicts."""
        adapter = self._adapter()
        nested_hit = {
            "_source": {
                "observedTimestamp": "2026-11-18T10:04:12Z",
                "severity": {"text": "ERROR", "number": 17},
                "body": "pool exhausted connecting to database",
                "resource": {"service.name": "checkout"},
                "traceId": "trace888",
                "spanId": "span888",
            }
        }
        body = {"hits": {"total": {"value": 1}, "hits": [nested_hit]}}
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        rec = obs.records[0]
        assert rec.record.severity == "error"
        assert rec.record.message == "pool exhausted connecting to database"
        assert rec.service_name == "checkout"
        assert rec.record.trace_id == "trace888"
        assert rec.record.span_id == "span888"

    def test_severity_normalization(self) -> None:
        """INFO and WARN are normalized to canonical lowercase values."""
        adapter = self._adapter()
        hit_warn = {
            "_source": {
                "observedTimestamp": "2026-11-18T10:00:00Z",
                "severity.text": "WARN",
                "body": "retrying",
                "resource.service.name": "checkout",
            }
        }
        body = {"hits": {"hits": [hit_warn]}}
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        assert obs.records[0].record.severity == "warn"

    # --- empty results ---

    def test_empty_hits_returns_empty(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _OS_RESPONSE_EMPTY)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.EMPTY

    def test_empty_is_not_negative_evidence_comment(self) -> None:
        """EMPTY outcome must be preserved; evaluator decides meaning."""
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, _OS_RESPONSE_EMPTY)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.EMPTY
        # Must not be OBSERVED with 0 records (that would contradict via log_terms rule)
        assert obs.outcome is not EvidenceOutcome.OBSERVED

    # --- missing index ---

    def test_missing_index_returns_unavailable(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(404)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    # --- auth errors ---

    def test_auth_error_returns_unavailable(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(401)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    def test_forbidden_returns_unavailable(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(403)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    # --- unavailable ---

    def test_connection_failure_returns_unavailable(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.ConnectError("refused")),
        ):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    def test_timeout_returns_unavailable(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.TimeoutException("timeout")),
        ):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    def test_not_configured_returns_unavailable_via_composite(self) -> None:
        provider = RealTelemetryProvider(_config(opensearch=None))
        obs = provider.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    # --- errors ---

    def test_http_500_returns_error(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(500)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    def test_malformed_response_returns_error(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, "not-json-object")):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    def test_malformed_hits_returns_error(self) -> None:
        adapter = self._adapter()
        with patch("httpx.Client", return_value=_mock_response(200, {"hits": "wrong"})):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.ERROR

    # --- no arbitrary DSL ---

    def test_unsupported_tool_returns_unavailable(self) -> None:
        adapter = self._adapter()
        obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE

    # --- capability check ---

    def test_capability_available_green(self) -> None:
        adapter = self._adapter()
        body = {"status": "green", "cluster_name": "demo-cluster"}
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            ok, msg = adapter.check()
        assert ok is True
        assert "green" in msg

    def test_capability_available_yellow(self) -> None:
        adapter = self._adapter()
        body = {"status": "yellow", "cluster_name": "demo-cluster"}
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            ok, msg = adapter.check()
        assert ok is True

    def test_capability_unavailable_red(self) -> None:
        adapter = self._adapter()
        body = {"status": "red"}
        with patch("httpx.Client", return_value=_mock_response(200, body)):
            ok, msg = adapter.check()
        assert ok is False

    def test_capability_unavailable_connection(self) -> None:
        import httpx

        adapter = self._adapter()
        with patch(
            "httpx.Client",
            return_value=_mock_response(0, raise_exc=httpx.ConnectError("refused")),
        ):
            ok, msg = adapter.check()
        assert ok is False


# ===========================================================================
# Composite RealTelemetryProvider
# ===========================================================================


class TestRealTelemetryProvider:
    def test_all_unconfigured_returns_unavailable(self) -> None:
        provider = RealTelemetryProvider(_config(jaeger=None, prometheus=None, opensearch=None))
        for tool, args in [
            (ToolName.QUERY_TRACES, TRACE_ARGS),
            (ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS),
            (ToolName.QUERY_LOGS, LOG_ARGS),
            (ToolName.GET_DEPENDENCIES, DEP_ARGS),
        ]:
            obs = provider.query(tool, args)
            assert obs.outcome is EvidenceOutcome.UNAVAILABLE, f"{tool} should be UNAVAILABLE"

    def test_unavailable_is_not_zero_or_observed(self) -> None:
        """UNAVAILABLE evidence must not contain records with fabricated zero values."""
        provider = RealTelemetryProvider(_config(prometheus=None))
        obs = provider.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.UNAVAILABLE
        assert obs.records == ()


# ===========================================================================
# Capability detection
# ===========================================================================


class TestCapabilityDetection:
    def test_all_not_configured(self) -> None:
        cfg = _config(jaeger=None, prometheus=None, opensearch=None)
        report = check_capabilities(cfg)
        assert report.jaeger.status is CapabilityStatus.NOT_CONFIGURED
        assert report.prometheus.status is CapabilityStatus.NOT_CONFIGURED
        assert report.opensearch.status is CapabilityStatus.NOT_CONFIGURED
        assert not report.any_available
        assert not report.all_available

    def test_all_available(self) -> None:
        cfg = _config()
        with (
            patch.object(JaegerTraceAdapter, "check", return_value=(True, "available")),
            patch.object(PrometheusMetricsAdapter, "check", return_value=(True, "available")),
            patch.object(
                OpenSearchLogAdapter,
                "check",
                return_value=(True, "available (cluster status: green)"),
            ),
        ):
            report = check_capabilities(cfg)
        assert report.jaeger.status is CapabilityStatus.AVAILABLE
        assert report.prometheus.status is CapabilityStatus.AVAILABLE
        assert report.opensearch.status is CapabilityStatus.AVAILABLE
        assert report.all_available

    def test_jaeger_unavailable_others_configured(self) -> None:
        cfg = _config()
        with (
            patch.object(
                JaegerTraceAdapter,
                "check",
                return_value=(False, "unreachable (connection failed or timed out)"),
            ),
            patch.object(PrometheusMetricsAdapter, "check", return_value=(True, "available")),
            patch.object(
                OpenSearchLogAdapter,
                "check",
                return_value=(True, "available (cluster status: green)"),
            ),
        ):
            report = check_capabilities(cfg)
        assert report.jaeger.status is CapabilityStatus.UNAVAILABLE
        assert report.prometheus.status is CapabilityStatus.AVAILABLE
        assert report.opensearch.status is CapabilityStatus.AVAILABLE
        assert report.any_available
        assert not report.all_available

    def test_report_str_contains_all_backends(self) -> None:
        cfg = _config(jaeger=None, prometheus=None, opensearch=None)
        report = check_capabilities(cfg)
        text = str(report)
        assert "Jaeger" in text
        assert "Prometheus" in text
        assert "OpenSearch" in text


# ===========================================================================
# Config validation
# ===========================================================================


class TestProviderConfig:
    def test_from_env_defaults(self, monkeypatch) -> None:
        monkeypatch.delenv("ROOTTRACE_JAEGER_URL", raising=False)
        monkeypatch.delenv("ROOTTRACE_PROMETHEUS_URL", raising=False)
        monkeypatch.delenv("ROOTTRACE_OPENSEARCH_URL", raising=False)
        monkeypatch.delenv("ROOTTRACE_LOG_INDEX_PATTERN", raising=False)
        from roottrace.config import ProviderConfig

        cfg = ProviderConfig.from_env()
        assert cfg.jaeger_url is None
        assert cfg.prometheus_url is None
        assert cfg.opensearch_url is None
        assert cfg.log_index_pattern == "otel-logs-*"
        assert cfg.connect_timeout == 5.0
        assert cfg.request_timeout == 30.0

    def test_from_env_reads_variables(self, monkeypatch) -> None:
        monkeypatch.setenv("ROOTTRACE_JAEGER_URL", "http://j:16686")
        monkeypatch.setenv("ROOTTRACE_PROMETHEUS_URL", "http://p:9090")
        monkeypatch.setenv("ROOTTRACE_OPENSEARCH_URL", "http://o:9200")
        from roottrace.config import ProviderConfig

        cfg = ProviderConfig.from_env()
        assert cfg.jaeger_url == "http://j:16686"
        assert cfg.prometheus_url == "http://p:9090"
        assert cfg.opensearch_url == "http://o:9200"

    def test_invalid_log_index_pattern_raises(self, monkeypatch) -> None:
        monkeypatch.setenv("ROOTTRACE_LOG_INDEX_PATTERN", "my-custom-index-*")
        from roottrace.config import ProviderConfig

        with pytest.raises(ValueError, match="otel-logs"):
            ProviderConfig.from_env()

    def test_enabled_flags(self) -> None:
        from roottrace.config import ProviderConfig

        full = ProviderConfig(
            jaeger_url="http://j", prometheus_url="http://p", opensearch_url="http://o"
        )
        assert full.jaeger_enabled
        assert full.prometheus_enabled
        assert full.opensearch_enabled
        assert full.any_real_provider

        empty = ProviderConfig()
        assert not empty.jaeger_enabled
        assert not empty.any_real_provider


# ===========================================================================
# Provenance preservation
# ===========================================================================


class TestProvenancePreservation:
    """Evidence records from real providers must include provenance fields."""

    def test_jaeger_records_contain_trace_and_span_ids(self) -> None:
        adapter = JaegerTraceAdapter(_config())
        with patch("httpx.Client", return_value=_mock_response(200, _JAEGER_TRACE)):
            obs = adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        for rec in obs.records:
            assert rec.record.trace_id is not None
            assert rec.record.span_id is not None
            assert rec.service_name is not None
            assert rec.record.operation is not None
            assert rec.record.start_time is not None
            assert rec.record.duration_ms is not None
            assert rec.record.status is None or rec.record.status in ("ok", "error")

    def test_prometheus_records_contain_service_and_metric(self) -> None:
        adapter = PrometheusMetricsAdapter(_config())
        with patch("httpx.Client", return_value=_mock_response(200, _PROM_LATENCY_BODY)):
            obs = adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        for rec in obs.records:
            assert rec.service_name == "checkout"
            assert rec.record.metric
            assert rec.record.value is not None
            assert rec.record.query_window_start
            assert rec.record.query_window_end
            assert "promql" in rec.provenance

    def test_opensearch_records_contain_timestamp_and_severity(self) -> None:
        adapter = OpenSearchLogAdapter(_config())
        with patch("httpx.Client", return_value=_mock_response(200, _OS_RESPONSE_WITH_HITS)):
            obs = adapter.query(ToolName.QUERY_LOGS, LOG_ARGS)
        assert obs.outcome is EvidenceOutcome.OBSERVED
        for rec in obs.records:
            assert rec.record.timestamp is not None
            assert rec.record.severity is not None
            assert rec.record.message is not None
            assert rec.service_name is not None


# ===========================================================================
# Incident scope enforcement (service and time window)
# ===========================================================================


class TestIncidentScopeEnforcement:
    """Providers must scope queries to the incident service and time window.

    Policy enforcement is done by ToolPolicy before the provider is called,
    but we also verify the providers build correctly scoped requests.
    """

    def test_jaeger_query_includes_service_param(self) -> None:
        adapter = JaegerTraceAdapter(_config())
        captured_params: dict = {}

        import httpx

        class _Resp:
            status_code = 200
            text = '{"result":{"resourceSpans":[]}}'

            def json(self):
                return {"result": {"resourceSpans": []}}

        class _Client:
            def get(self, url, params=None):
                captured_params.update(params or {})
                return _Resp()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

        with patch("httpx.Client", return_value=_Client()):
            adapter.query(ToolName.QUERY_TRACES, TRACE_ARGS)

        assert captured_params.get("query.serviceName") == "checkout"
        assert "query.startTimeMin" in captured_params
        assert "query.startTimeMax" in captured_params

    def test_prometheus_uses_service_in_promql(self) -> None:
        adapter = PrometheusMetricsAdapter(_config())
        captured_params: dict = {}

        class _Resp:
            status_code = 200

            def json(self):
                return _PROM_LATENCY_BODY

        class _Client:
            def get(self, url, params=None):
                captured_params.update(params or {})
                return _Resp()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

        with patch("httpx.Client", return_value=_Client()):
            adapter.query(ToolName.QUERY_METRICS, METRICS_LATENCY_ARGS)

        query = captured_params.get("query", "")
        assert "checkout" in query
        # No arbitrary label injection possible
        assert "service_name" in query

    def test_opensearch_query_body_scopes_to_service(self) -> None:
        from roottrace.providers._opensearch import _build_query

        body = _build_query(LOG_ARGS, "otel-logs-*")
        query_str = json.dumps(body)
        assert "checkout" in query_str
        # Time fields must be present
        assert "observedTimestamp" in query_str or "range" in query_str


class TestCanonicalEvidenceContract:
    def test_typed_signal_round_trip_and_rejects_unknown_fields(self):
        from pydantic import ValidationError
        from roottrace.telemetry import (LogPayload, MetricPayload, SpanPayload, TelemetryEnvelope)
        records = [
            TelemetryEnvelope(provider="jaeger", service_name="checkout", record=SpanPayload(trace_id="t", span_id="s", start_time="2026-11-18T10:00:00.123456789Z", span_kind=3)),
            TelemetryEnvelope(provider="prometheus", service_name="checkout", record=MetricPayload(metric="latency_p95_ms", value=12.5, unit="ms", labels={"service_name": "checkout"})),
            TelemetryEnvelope(provider="opensearch", service_name="checkout", record=LogPayload(document_id="d", timestamp=None, severity=None)),
        ]
        for record in records:
            restored = TelemetryEnvelope.model_validate(record.model_dump(mode="json"))
            assert restored == record
            assert restored.schema_version == 1
        with pytest.raises(ValidationError):
            SpanPayload(trace_id="t", unsupported_field="x")

    def test_exact_timestamp_precision_and_explicit_missing_log_timestamp(self):
        from roottrace.telemetry import LogPayload, normalize_timestamp
        stamp, issue = normalize_timestamp("2026-11-18T15:30:00.123456789+05:30")
        assert stamp == "2026-11-18T10:00:00.123456789Z"
        assert issue is None
        _, issue = normalize_timestamp("2026-11-18T10:00:00")
        assert issue == "timestamp_invalid_or_missing_timezone"
        payload = LogPayload(document_id="doc", timestamp=None, source_timestamp="bad", timestamp_source="@timestamp")
        assert payload.timestamp is None
        assert "timestamp_invalid" not in payload.model_fields_set
