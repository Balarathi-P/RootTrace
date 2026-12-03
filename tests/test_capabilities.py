from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from roottrace.api.app import create_app
from roottrace.config import ProviderConfig
from roottrace.persistence.models import ApplicationRow, CapabilitySnapshotRow, ConfiguredServiceRow, InvestigationRow
from roottrace.providers._jaeger import JaegerTraceAdapter
from roottrace.providers._opensearch import OpenSearchLogAdapter
from roottrace.providers._prometheus import PrometheusMetricsAdapter
from roottrace.models import InvestigationLimits, IncidentContext, ToolName
from roottrace.policy import PolicyViolation, ToolPolicy
from roottrace.telemetry import normalize_metric

START = "2026-11-18T10:00:00Z"
END = "2026-11-18T10:10:00Z"


def test_metric_normalization_is_explicit_and_preserves_original():
    mapped = normalize_metric("http.server.duration", 1.25, "s")
    assert mapped["normalized_name"] == "http_server_duration_ms"
    assert mapped["normalized_value"] == 1250
    assert mapped["original_value"] == 1.25 and mapped["original_unit"] == "s"
    assert mapped["normalization_version"] == "1"
    assert normalize_metric("other.duration", 3, "s")["normalization_state"] == "unmapped"
    assert normalize_metric("http.server.duration", 3, None)["normalization_state"] == "missing_unit"
    assert normalize_metric("http.server.duration", 3, "bytes")["normalization_state"] == "unsupported_mapping"


def test_discovery_keeps_missing_metadata_empty_and_unavailable_distinct(tmp_path, monkeypatch):
    monkeypatch.setenv("ROOTTRACE_JAEGER_URL", "http://jaeger.test")
    monkeypatch.setenv("ROOTTRACE_PROMETHEUS_URL", "http://prom.test")
    monkeypatch.setenv("ROOTTRACE_OPENSEARCH_URL", "http://os.test")
    app = create_app(database_path=tmp_path / "caps.db", start_worker=False)
    with TestClient(app) as client:
        registered = client.post("/api/v1/applications", json={"name": "App", "service_namespace": "ns"}).json()
        app_id = registered["application_id"]
        assert client.post(f"/api/v1/applications/{app_id}/services", json={"service_name": "checkout", "service_namespace": "ns"}).status_code == 200
        monkeypatch.setattr(JaegerTraceAdapter, "_get", lambda _s, path, _p: (200, '{"services":[]}') if path.endswith("services") else (404, ""))
        calls = []
        def prom_get(_s, path, params):
            calls.append((path, params))
            if path == "/api/v1/metadata": return 200, {"status": "success", "data": {"traces_span_metrics_duration_milliseconds_bucket": [{"type": "histogram", "unit": "", "help": ""}]}}
            if path.endswith("/values"): return 200, {"status": "success", "data": ["checkout", "other"]}
            return 200, {"status": "success", "data": {"resultType": "vector", "result": []}}
        monkeypatch.setattr(PrometheusMetricsAdapter, "_get", prom_get)
        def os_get(_s, path):
            if path.startswith("/_cat/indices"): return 200, [{"index": "otel-logs-2026.11.18"}]
            return 200, {"otel-logs-2026.11.18": {"mappings": {"properties": {
                "observedTimestamp": {"type": "date"}, "body": {"type": "text"},
                "severity": {"properties": {"text": {"type": "keyword"}}},
                "resource": {"properties": {"service": {"properties": {"name": {"type": "keyword"}}}}}}}}}
        monkeypatch.setattr(OpenSearchLogAdapter, "_get", os_get)
        response = client.post(f"/api/v1/applications/{app_id}/capabilities/discover", json={"start": START, "end": END})
        assert response.status_code == 200, response.text
        snapshot = response.json()
        assert snapshot["capabilities"]["signals"]["traces"]["state"] == "EMPTY"
        assert snapshot["capabilities"]["signals"]["metrics"]["measurements"][0]["description"] is None
        assert any("HELP metadata missing" in item for item in snapshot["limitations"])
        assert snapshot["capabilities"]["signals"]["logs"]["state"] == "AVAILABLE"
        assert snapshot["capabilities"]["signals"]["logs"]["timestamp_fields"] == ["observedTimestamp"]
        assert snapshot["capabilities"]["signals"]["logs"]["supported_operations"] == ["query_logs"]
        assert len(client.get(f"/api/v1/applications/{app_id}/capabilities/snapshots").json()["items"]) == 1
        assert calls[0][1] == {"limit": 500}


def test_discovery_partial_provider_failure_preserves_other_signals(tmp_path, monkeypatch):
    monkeypatch.setenv("ROOTTRACE_JAEGER_URL", "http://jaeger.test")
    monkeypatch.setenv("ROOTTRACE_PROMETHEUS_URL", "http://prom.test")
    app = create_app(database_path=tmp_path / "partial.db", start_worker=False)
    with TestClient(app) as client:
        registered = client.post("/api/v1/applications", json={"name": "Partial"}).json()
        monkeypatch.setattr(JaegerTraceAdapter, "_get", lambda *_args: (0, ""))
        monkeypatch.setattr(PrometheusMetricsAdapter, "_get", lambda _s, path, _p: (200, {"status": "success", "data": {}}))
        result = client.post(f"/api/v1/applications/{registered['application_id']}/capabilities/discover", json={}).json()
        assert result["completeness"] == "partial"
        assert result["capabilities"]["signals"]["traces"]["state"] == "UNAVAILABLE"
        assert result["capabilities"]["signals"]["logs"]["state"] == "NOT_CONFIGURED"
        assert result["capabilities"]["signals"]["metrics"]["state"] == "CONFIGURED"


def test_capability_policy_rejects_unsupported_tool(tmp_path):
    incident = IncidentContext(incident_id="i", title="i", affected_service="checkout", allowed_services=("checkout",),
        window_start=datetime(2026, 11, 18, 10, tzinfo=timezone.utc), window_end=datetime(2026, 11, 18, 11, tzinfo=timezone.utc))
    policy = ToolPolicy(incident, InvestigationLimits(), supported_tools=frozenset({ToolName.QUERY_TRACES}))
    assert policy.supports(ToolName.QUERY_TRACES)
    assert not policy.supports(ToolName.QUERY_LOGS)
    try:
        policy.validate(ToolName.QUERY_LOGS, {"service": "checkout", "start": START, "end": END, "severity": "error"}, {})
    except PolicyViolation as exc:
        assert "discovered telemetry capabilities" in str(exc)
    else:
        raise AssertionError("unsupported signal operation passed policy")


def test_real_investigation_pins_application_capability_snapshot_without_cross_app_leakage(tmp_path):
    app = create_app(database_path=tmp_path / "snapshot-ref.db", start_worker=False)
    with TestClient(app) as client:
        first = client.post("/api/v1/applications", json={"name": "A", "service_namespace": "ns"}).json()
        second = client.post("/api/v1/applications", json={"name": "B", "service_namespace": "ns"}).json()
        for item in (first, second):
            assert client.post(f"/api/v1/applications/{item['application_id']}/services",
                json={"service_name": "checkout", "service_namespace": "ns"}).status_code == 200
        snapshot_id = "11111111-1111-4111-8111-111111111111"
        now = datetime.now(timezone.utc)
        snapshot = CapabilitySnapshotRow(id=snapshot_id, application_id=first["application_id"], discovered_at=now,
            discovery_version="1", normalization_version="1", observation_start=now, observation_end=now,
            completeness="partial", providers=[], errors=[], limitations=[], capabilities={
                "services": [{"service_name": "checkout", "service_namespace": "ns"}],
                "signals": {
                    "traces": {"service_observations": [{"service_name": "checkout", "service_namespace": "ns", "outcome": "empty"}], "supported_operations": ["query_traces", "get_dependencies"]},
                    "metrics": {"service_observations": [{"service_name": "checkout", "service_namespace": "ns", "outcome": "empty", "operation": "latency_p95_ms"}], "supported_operations": ["latency_p95_ms"]},
                    "logs": {"supported_operations": ["query_logs"]},
                }})
        with client.app.state.session_factory.begin() as session:
            session.add(snapshot)
        payload = {"service": "checkout", "service_namespace": "ns", "incident_start": START, "incident_end": END,
            "provider_mode": "real", "hypothesis_set": "default", "execution": {"max_tool_calls": 5,
            "max_attempts_per_query": 2, "max_duration_seconds": 30}}
        first_result = client.post("/api/v1/investigations", json={**payload, "application_id": first["application_id"]})
        second_result = client.post("/api/v1/investigations", json={**payload, "application_id": second["application_id"]})
        assert first_result.status_code == second_result.status_code == 202
        first_row = client.app.state.session_factory().get(InvestigationRow, first_result.json()["investigation_id"])
        second_row = client.app.state.session_factory().get(InvestigationRow, second_result.json()["investigation_id"])
        assert first_row.capability_snapshot_id == snapshot_id
        assert first_row.provider_snapshot["supported_tools"] == ["get_dependencies", "query_logs", "query_metrics", "query_traces"]
        assert first_row.provider_mode == "real" and "fixture" not in first_row.provider_snapshot
        assert second_row.capability_snapshot_id is None and "supported_tools" not in second_row.provider_snapshot

