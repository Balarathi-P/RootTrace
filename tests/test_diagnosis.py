from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
import uuid

import pytest
from sqlalchemy import select, text

from roottrace.diagnosis.analysis import analyze_evidence
from roottrace.diagnosis.engine import _generate_candidates, _rank, _verify_candidates
from roottrace.persistence.models import DiagnosisRunRow, EvidenceRow, InvestigationRow
from tests.test_api_persistence import APP_ID, _client, _request

START = "2026-11-18T10:00:00.000000000Z"
END = "2026-11-18T10:05:00.000000000Z"


def metric_row(service: str, value: float, metric: str = "latency_p95_ms", *, start=START, end=END, status="observed", unit=None, labels=None):
    unit = unit or ("ms" if metric == "latency_p95_ms" else "ratio")
    envelope = {"schema_version": 1, "normalization_version": "1", "record_id": None,
        "provider": None, "adapter_id": None, "adapter_version": None,
        "service_name": service, "service_namespace": None, "observed_at": end,
        "original_identifiers": {}, "resource_attributes": {},
        "provenance": {"query_interval": {"start": start, "end": end}},
        "record": {"payload_schema_version": 1, "evidence_type": "metric", "metric": metric,
            "value": value, "unit": unit, "labels": labels or {"service_name": service},
            "source_metric_names": ["demo_histogram_bucket" if metric == "latency_p95_ms" else "demo_calls_total"],
            "source_metric_unit": None, "source_metric_type": None, "source_metric_help": None,
            "evaluation_timestamp": end, "query_expression": "configured test query",
            "query_window_start": start, "query_window_end": end, "aggregation": "test"}}
    return SimpleNamespace(id=f"investigation:metric-{service}-{metric}-{value}-{start}", evidence_type="query_metrics",
        source_backend=None, adapter_id=None, adapter_version=None, normalization_version=None,
        schema_version=1, state=status, query_start=None, query_end=None,
        observed_at=datetime(2026, 11, 18, 10, 5, tzinfo=timezone.utc), backend_identifiers=[], provenance={},
        normalized_payload={"evidence_id": "metric", "tool": "query_metrics", "arguments": {"service": service, "metric": metric, "start": start, "end": end}, "outcome": status, "records": [envelope]})


def span_row(service: str, span_id: str, duration_ms: float, *, trace_id="trace-1", parent=None, status="ok", start_second=60):
    base = datetime(2026, 11, 18, 10, 0, tzinfo=timezone.utc).timestamp()
    start_ns = int((base + start_second) * 1_000_000_000)
    duration_ns = int(duration_ms * 1_000_000)
    end_ns = start_ns + duration_ns
    def iso(ns):
        sec, nano = divmod(ns, 1_000_000_000)
        return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{nano:09d}Z"
    envelope = {"schema_version": 1, "normalization_version": "1", "record_id": f"{trace_id}:{span_id}",
        "provider": None, "adapter_id": None, "adapter_version": None, "service_name": service,
        "service_namespace": None, "observed_at": iso(start_ns), "original_identifiers": {"trace_id": trace_id, "span_id": span_id},
        "resource_attributes": {}, "provenance": {"query_interval": {"start": START, "end": END}},
        "record": {"payload_schema_version": 1, "evidence_type": "span", "trace_id": trace_id,
            "span_id": span_id, "parent_span_id": parent, "operation": f"{service}.request",
            "start_time": iso(start_ns), "end_time": iso(end_ns), "start_time_unix_nano": start_ns,
            "end_time_unix_nano": end_ns, "duration_ns": duration_ns, "duration_ms": duration_ms,
            "status": status, "span_kind": 2, "span_kind_name": "server", "attributes": {}}}
    return SimpleNamespace(id=f"investigation:trace-{span_id}", evidence_type="query_traces", source_backend="jaeger",
        adapter_id=None, adapter_version=None, normalization_version="1", schema_version=1, state="observed",
        query_start=None, query_end=None, observed_at=datetime.now(timezone.utc), backend_identifiers=[trace_id, span_id],
        provenance={}, normalized_payload={"evidence_id": "traces", "tool": "query_traces", "arguments": {"service": service, "start": START, "end": END}, "outcome": "observed", "records": [envelope]})


def dependency_row(source="checkout", destination="payment", trace_id="trace-1", parent="checkout-span", child="payment-span"):
    envelope = {"schema_version": 1, "normalization_version": "1", "record_id": f"{trace_id}:{child}",
        "provider": "jaeger", "service_name": source, "observed_at": END,
        "original_identifiers": {"trace_id": trace_id, "parent_span_id": parent, "span_id": child},
        "provenance": {"query_interval": {"start": START, "end": END}},
        "record": {"payload_schema_version": 1, "evidence_type": "dependency", "source_service": source,
            "destination_service": destination, "trace_id": trace_id, "parent_span_id": parent,
            "span_id": child, "observed_at": END}}
    return SimpleNamespace(id="investigation:dependencies", evidence_type="get_dependencies", source_backend="jaeger",
        adapter_id=None, adapter_version=None, normalization_version="1", schema_version=1, state="observed",
        query_start=None, query_end=None, observed_at=datetime.now(timezone.utc), backend_identifiers=[trace_id, child],
        provenance={}, normalized_payload={"evidence_id": "dependencies", "tool": "get_dependencies", "arguments": {"service": source, "start": START, "end": END}, "outcome": "observed", "records": [envelope]})


def log_row(service: str, trace_id="trace-1", span_id="service-span", severity="error"):
    envelope = {"schema_version": 1, "normalization_version": "1", "record_id": "doc-1", "provider": "opensearch",
        "service_name": service, "observed_at": "2026-11-18T10:01:01.000000000Z",
        "original_identifiers": {"document_id": "doc-1", "trace_id": trace_id, "span_id": span_id},
        "provenance": {"query_interval": {"start": START, "end": END}},
        "record": {"payload_schema_version": 1, "evidence_type": "log", "document_id": "doc-1",
            "timestamp": "2026-11-18T10:01:01.000000000Z", "severity": severity,
            "source_severity": severity.upper() if severity else None, "message": "controlled test error",
            "trace_id": trace_id, "span_id": span_id, "log_attributes": {"code": "DB_TIMEOUT"}}}
    return SimpleNamespace(id="investigation:log-1", evidence_type="query_logs", source_backend="opensearch",
        adapter_id=None, adapter_version=None, normalization_version="1", schema_version=1, state="observed",
        query_start=None, query_end=None, observed_at=datetime.now(timezone.utc), backend_identifiers=["doc-1", trace_id, span_id],
        provenance={}, normalized_payload={"evidence_id": "logs", "tool": "query_logs", "arguments": {"service": service, "start": START, "end": END}, "outcome": "observed", "records": [envelope]})


def evaluate(rows, category):
    manifest = {"investigation_interval": {"start": START, "end": END}}
    analysis = analyze_evidence(rows, manifest, category)
    candidates = _verify_candidates(_generate_candidates(analysis, category), analysis)
    ranked, status, sufficiency, limitations = _rank(candidates, analysis["evidence_completeness"]["data_sufficiency"], analysis)
    return analysis, ranked, status, sufficiency, limitations


def test_scenario_a_service_latency_is_supported_by_metric_and_slow_span():
    _, ranked, status, sufficiency, _ = evaluate([metric_row("checkout", 2300), span_row("checkout", "checkout-span", 2100)], "latency")
    assert status == "CONCLUSIVE"
    assert sufficiency["status"] == "SUFFICIENT"
    assert ranked[0]["suspected_service"] == "checkout"
    assert {item["status"] for item in ranked[0]["evidence_ledger"]} == {"SUPPORTED"}
    assert len(ranked[0]["ranking_basis"]["independent_signal_families"]) == 2


def test_scenario_b_dependency_candidate_ranks_above_unrelated_service():
    rows = [metric_row("payment", 2400), metric_row("catalog", 100),
        span_row("checkout", "checkout-span", 3000, parent=None),
        span_row("payment", "payment-span", 2500, parent="checkout-span"),
        span_row("catalog", "catalog-span", 120, trace_id="other-trace"),
        dependency_row()]
    _, ranked, _, _, _ = evaluate(rows, "latency")
    dependency = next(item for item in ranked if item["pattern"] == "dependency_slowdown")
    unrelated = next(item for item in ranked if item["suspected_service"] == "catalog")
    assert ranked.index(dependency) < ranked.index(unrelated)
    assert dependency["suspected_dependency"]["destination_service"] == "payment"


def test_scenario_c_service_error_rate_uses_metric_trace_and_correlated_log():
    rows = [metric_row("checkout", 0.18, "error_rate"),
        span_row("checkout", "checkout-span", 120, status="error"),
        log_row("checkout", span_id="checkout-span")]
    _, ranked, status, sufficiency, _ = evaluate(rows, "error_rate")
    candidate = ranked[0]
    assert candidate["suspected_service"] == "checkout"
    assert status == "CONCLUSIVE"
    assert sufficiency["status"] == "SUFFICIENT"
    assert {entry["status"] for entry in candidate["evidence_ledger"]} == {"SUPPORTED"}
    assert candidate["ranking_basis"]["independent_signal_families"] == ["logs", "metrics", "traces"]


def test_scenario_d_dependency_error_propagation_is_not_conclusive_causality():
    rows = [metric_row("payment", 0.20, "error_rate"),
        span_row("checkout", "checkout-span", 700, status="ok"),
        span_row("payment", "payment-span", 200, parent="checkout-span", status="error"),
        dependency_row()]
    _, ranked, status, _, _ = evaluate(rows, "error_rate")
    propagation = next(item for item in ranked if item["pattern"] == "error_propagation")
    assert any(entry["status"] == "BORDERLINE" for entry in propagation["evidence_ledger"])
    assert status in ("CONCLUSIVE", "AMBIGUOUS")
    assert "does not establish causality" in ranked[0]["ranking_reasons"][-1] or "does not establish causality" in " ".join(ranked[0]["ranking_reasons"])


def test_scenario_e_missing_or_unavailable_signals_abstain():
    rows = [metric_row("checkout", 0, status="unavailable"),
        SimpleNamespace(id="investigation:trace-unavailable", evidence_type="query_traces", state="unavailable",
            normalized_payload={"arguments": {}, "records": []}, source_backend="jaeger", schema_version=1,
            adapter_id=None, adapter_version=None, normalization_version=None, query_start=None, query_end=None,
            observed_at=datetime.now(timezone.utc), backend_identifiers=[], provenance={})]
    _, ranked, status, sufficiency, limitations = evaluate(rows, "latency")
    assert status == "UNEXPLAINED"
    assert sufficiency["status"] == "INSUFFICIENT"
    assert limitations
    assert not ranked


def test_scenario_f_equally_supported_services_are_ambiguous():
    rows = [metric_row("checkout", 2200), metric_row("payment", 2200),
        span_row("checkout", "checkout-span", 2200, trace_id="trace-a"),
        span_row("payment", "payment-span", 2200, trace_id="trace-b")]
    _, ranked, status, _, _ = evaluate(rows, "latency")
    assert status == "AMBIGUOUS"
    assert len(ranked) == 2
    assert ranked[0]["ranking_basis"]["supported_predictions"] == ranked[1]["ranking_basis"]["supported_predictions"]


def test_scenario_g_reliable_normal_metric_contradicts_metric_prediction():
    _, ranked, status, _, _ = evaluate([metric_row("checkout", 100), span_row("checkout", "checkout-span", 100)], "latency")
    candidate = ranked[0]
    assert any(entry["status"] == "CONTRADICTED" for entry in candidate["evidence_ledger"])
    assert status == "UNEXPLAINED"


def _completed_investigation(client):
    iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
    with client.app.state.engine.begin() as connection:
        connection.execute(text("UPDATE investigations SET status='completed' WHERE id=:id"), {"id": iid})
    return iid


def _insert_live_rows(client, iid, rows):
    from sqlalchemy.orm import Session
    with Session(client.app.state.engine) as session, session.begin():
        for row in rows:
            session.add(EvidenceRow(id=row.id.replace("investigation", iid), investigation_id=iid,
                evidence_type=row.evidence_type, source_backend=row.source_backend, adapter_id=row.adapter_id,
                adapter_version=row.adapter_version, normalization_version=row.normalization_version,
                query_start=row.query_start, query_end=row.query_end, observed_at=row.observed_at,
                state=row.state, normalized_payload=row.normalized_payload, backend_identifiers=row.backend_identifiers,
                provenance=row.provenance, schema_version=row.schema_version))


def test_scenario_h_snapshot_tampering_is_detected_and_diagnosis_refused(tmp_path):
    _app, client = _client(tmp_path)
    with client:
        iid = _completed_investigation(client)
        _insert_live_rows(client, iid, [metric_row("checkout", 2400), span_row("checkout", "checkout-span", 2200)])
        snapshot = client.post(f"/api/v1/investigations/{iid}/snapshots", json={"application_id": APP_ID}).json()
        assert client.post(f"/api/v1/snapshots/{snapshot['snapshot_id']}/verify").json()["status"] == "VALID"
        with client.app.state.engine.begin() as connection:
            connection.execute(text("DROP TRIGGER evidence_records_no_update"))
            connection.execute(text("UPDATE evidence_records SET normalized_payload='{}' WHERE investigation_id=:id AND evidence_type='query_metrics'"), {"id": iid})
        verified = client.post(f"/api/v1/snapshots/{snapshot['snapshot_id']}/verify").json()
        assert verified["status"] == "INVALID"
        refused = client.post(f"/api/v1/investigations/{iid}/diagnoses", json={"snapshot_id": snapshot["snapshot_id"], "incident_category": "latency"})
        assert refused.status_code == 409
        assert refused.json()["error"]["code"] == "snapshot_integrity_failed"
        assert client.get(f"/api/v1/investigations/{iid}").json()["diagnosis"]["status"] == "failed"
        missing_snapshot = client.post(f"/api/v1/investigations/{iid}/snapshots", json={}).json()
        with client.app.state.engine.begin() as connection:
            connection.execute(text("DROP TRIGGER evidence_records_no_delete"))
            connection.execute(text("DELETE FROM evidence_records WHERE investigation_id=:id AND evidence_type='query_traces'"), {"id": iid})
        missing = client.post(f"/api/v1/snapshots/{missing_snapshot['snapshot_id']}/verify").json()
        assert missing["status"] == "MISSING_EVIDENCE"
        refused_missing = client.post(f"/api/v1/investigations/{iid}/diagnoses", json={"snapshot_id": missing_snapshot["snapshot_id"], "incident_category": "latency"})
        assert refused_missing.status_code == 409


def test_scenario_i_historical_evidence_without_provenance_is_preserved_in_manifest(tmp_path):
    _app, client = _client(tmp_path)
    with client:
        iid = _completed_investigation(client)
        _insert_live_rows(client, iid, [metric_row("checkout", 2200), span_row("checkout", "checkout-span", 2100)])
        response = client.post(f"/api/v1/investigations/{iid}/snapshots", json={})
        assert response.status_code == 201
        ref = response.json()["manifest"]["evidence_references"][0]
        assert ref["provider"] is None
        assert ref["adapter_id"] is None
        assert ref["adapter_version"] is None


def test_scenario_j_repeating_diagnosis_against_same_snapshot_is_reproducible(tmp_path):
    _app, client = _client(tmp_path)
    with client:
        iid = _completed_investigation(client)
        _insert_live_rows(client, iid, [metric_row("checkout", 2400), span_row("checkout", "checkout-span", 2200)])
        snapshot = client.post(f"/api/v1/investigations/{iid}/snapshots", json={}).json()
        payload = {"snapshot_id": snapshot["snapshot_id"], "incident_category": "latency"}
        from sqlalchemy.exc import IntegrityError
        with pytest.raises(IntegrityError):
            with client.app.state.engine.begin() as connection:
                connection.execute(text("UPDATE evidence_snapshots SET content_hash='tampered' WHERE id=:id"), {"id": snapshot["snapshot_id"]})
        with pytest.raises(IntegrityError):
            with client.app.state.engine.begin() as connection:
                connection.execute(text("DELETE FROM evidence_snapshots WHERE id=:id"), {"id": snapshot["snapshot_id"]})
        first = client.post(f"/api/v1/investigations/{iid}/diagnoses", json=payload).json()
        second = client.post(f"/api/v1/investigations/{iid}/diagnoses", json=payload).json()
        assert first["diagnosis_id"] != second["diagnosis_id"]
        assert first["result"] == second["result"]
        assert first["snapshot_hash"] == second["snapshot_hash"]
        with pytest.raises(IntegrityError):
            with client.app.state.engine.begin() as connection:
                connection.execute(text("UPDATE diagnosis_runs SET diagnosis_status='UNEXPLAINED' WHERE id=:id"), {"id": first["diagnosis_id"]})
        with pytest.raises(IntegrityError):
            with client.app.state.engine.begin() as connection:
                connection.execute(text("DELETE FROM diagnosis_runs WHERE id=:id"), {"id": first["diagnosis_id"]})
        assert client.get(f"/api/v1/diagnoses/{first['diagnosis_id']}/status").json()["status"] == "completed"
        assert client.get(f"/api/v1/diagnoses/{first['diagnosis_id']}/ledger").json()["candidates"]
        assert client.get(f"/api/v1/investigations/{iid}").json()["diagnosis"]["diagnosis_id"] == second["diagnosis_id"]
