from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from alembic import command
from alembic.config import Config

from roottrace.api.app import create_app
from roottrace.api.schemas import InvestigationCreate
from roottrace.config import ProviderConfig
from roottrace.models import EvidenceOutcome, ToolName
from roottrace.persistence.models import EvidenceRow, HypothesisAssessmentRow, InvestigationEventRow, InvestigationRow, PlannerDecisionRow
from roottrace.providers import RealTelemetryProvider
from roottrace.persistence.database import make_engine
from roottrace.services.execution_service import ExecutionService
from roottrace.tools import ToolObservation
from roottrace.telemetry import SpanPayload, TelemetryEnvelope

APP_ID = "11111111-1111-4111-8111-111111111111"
START = "2026-11-18T10:00:00Z"
END = "2026-11-18T10:30:00Z"


def _request(**overrides):
    data = {"application_id": APP_ID, "service": "checkout", "incident_start": START, "incident_end": END, "provider_mode": "fixture"}
    data.update(overrides)
    return data


def _client(tmp_path, *, worker=False, provider_factory=None):
    app = create_app(database_path=tmp_path / "roottrace.db", start_worker=worker, provider_factory=provider_factory)
    from roottrace.services.execution_service import migrate_database
    from roottrace.persistence.models import ApplicationRow, ConfiguredServiceRow
    from datetime import datetime, timezone
    migrate_database(app.state.engine)
    now = datetime.now(timezone.utc)
    with app.state.session_factory.begin() as session:
        if session.get(ApplicationRow, APP_ID) is None:
            session.add(ApplicationRow(id=APP_ID, name="Test application", description=None, environment="test", service_namespace=None,
                provider_config_ref="default", enabled_signals=["traces","metrics","logs"], active=True, created_at=now, updated_at=now))
            for name in ("checkout", "payment", "product-catalog"):
                session.add(ConfiguredServiceRow(id=str(uuid.uuid4()), application_id=APP_ID, service_name=name, service_namespace=None, description=None, owner=None))
    return app, TestClient(app)


def test_health_and_docs_with_database(tmp_path):
    _app, client = _client(tmp_path)
    with client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "database": "ok", "version": "0.3.0"}
        assert client.get("/api/v1/openapi.json").status_code == 200
        with client.app.state.engine.connect() as connection:
                assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0007_diagnosis_snapshots"


def test_upgrade_from_existing_initial_schema_state(tmp_path):
    from pathlib import Path
    engine = make_engine(database_path=tmp_path / "upgrade.db")
    migration_dir = Path(__file__).parents[1] / "roottrace" / "migrations"
    config = Config()
    config.set_main_option("script_location", str(migration_dir))
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0001_initial")
    with engine.connect() as connection:
        columns = {row["name"] for row in connection.execute(text("PRAGMA table_info(investigations)")).mappings()}
        assert "execution_owner" not in columns
    from roottrace.services.execution_service import migrate_database
    migrate_database(engine)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0007_diagnosis_snapshots"
        columns = {row["name"] for row in connection.execute(text("PRAGMA table_info(investigations)")).mappings()}
        assert "evaluator_version" in columns
        assert "application_id" in columns
        columns = {row["name"] for row in connection.execute(text("PRAGMA table_info(investigations)")).mappings()}
        assert {"execution_owner", "heartbeat_at"} <= columns
    engine.dispose()


def test_create_validate_list_retrieve_and_filter(tmp_path):
    _app, client = _client(tmp_path)
    with client:
        created = client.post("/api/v1/investigations", json=_request())
        assert created.status_code == 202
        data = created.json()
        assert data["execution_status"] == "pending"
        iid = data["investigation_id"]
        detail = client.get(f"/api/v1/investigations/{iid}")
        assert detail.status_code == 200
        assert detail.json()["incident_start"] == START
        assert detail.json()["provider_configuration"] == {"mode": "fixture", "configured_backends": [], "enabled_signals": ["traces", "metrics", "logs"]}
        assert detail.json()["evaluator_version"] is None
        assert detail.json()["assessment_status"] == "not_evaluated"
        listing = client.get("/api/v1/investigations", params={"service": "checkout", "status": "pending", "limit": 1})
        assert listing.status_code == 200
        assert len(listing.json()["items"]) == 1
        assert client.get("/api/v1/investigations", params={"service": "payment"}).json()["items"] == []
        invalid = client.post("/api/v1/investigations", json=_request(incident_start=END))
        assert invalid.status_code == 422
        assert invalid.json()["error"]["code"] == "validation_error"
        naive = client.post("/api/v1/investigations", json=_request(incident_start="2026-11-18T10:00:00"))
        assert naive.status_code == 422


def test_persisted_history_get_surface_is_read_only(tmp_path):
    provider_calls = []
    def provider_factory(mode):
        provider_calls.append(mode)
        return ExecutionService._provider(mode)
    _app, client = _client(tmp_path, provider_factory=provider_factory)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        assert client.app.state.execution_service.run_one() == iid
        provider_calls_after_execution = len(provider_calls)
        assert provider_calls_after_execution > 0
        def snapshot():
            with client.app.state.session_factory() as session:
                row = session.get(InvestigationRow, iid)
                return {
                    "investigation": (row.status, row.stop_reason, row.assessment_status, row.result_snapshot),
                    "events": tuple((x.id, x.sequence, x.timestamp, x.payload) for x in session.scalars(select(InvestigationEventRow).where(InvestigationEventRow.investigation_id == iid).order_by(InvestigationEventRow.sequence))),
                    "evidence": tuple((x.id, x.state, x.normalized_payload) for x in session.scalars(select(EvidenceRow).where(EvidenceRow.investigation_id == iid).order_by(EvidenceRow.id))),
                    "decisions": tuple((x.id, x.decision, x.execution_result) for x in session.scalars(select(PlannerDecisionRow).where(PlannerDecisionRow.investigation_id == iid).order_by(PlannerDecisionRow.id))),
                }
        before = snapshot()
        for suffix in ("", "/events", "/evidence", "/hypotheses", "/decisions"):
            response = client.get(f"/api/v1/investigations/{iid}{suffix}")
            assert response.status_code == 200
        assert snapshot() == before
        assert len(provider_calls) == provider_calls_after_execution


def test_legacy_hypothesis_history_remains_readable(tmp_path):
    _app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        with client.app.state.session_factory.begin() as session:
            session.add(HypothesisAssessmentRow(
                id=str(uuid.uuid4()), investigation_id=iid, hypothesis_id="legacy-payment-failure",
                hypothesis_set_version="legacy-1", status="supported", score=1.0,
                supported_predictions=[{"prediction_id": "p1"}], contradicted_predictions=[],
                missing_predictions=[], unavailable_predictions=[], evidence_references=["ev-1"],
                payload={"historical": True},
            ))
        response = client.get(f"/api/v1/investigations/{iid}/hypotheses")
        assert response.status_code == 200
        assert response.json()["items"] == [{
            "hypothesis_id": "legacy-payment-failure", "hypothesis_set_version": "legacy-1",
            "status": "supported", "score": 1.0, "supported_predictions": [{"prediction_id": "p1"}],
            "contradicted_predictions": [], "missing_predictions": [], "unavailable_predictions": [],
            "evidence_references": ["ev-1"], "assessment": {"historical": True},
        }]


def test_comparison_api_is_bounded_read_only_and_reuses_persisted_records(tmp_path):
    provider_calls = []
    def provider_factory(mode):
        provider_calls.append(mode)
        return ExecutionService._provider(mode)
    _app, client = _client(tmp_path, provider_factory=provider_factory)
    with client:
        ids = []
        for service_name in ("checkout", "payment"):
            created = client.post("/api/v1/investigations", json=_request(service=service_name))
            assert created.status_code == 202
            iid = created.json()["investigation_id"]
            ids.append(iid)
            assert client.app.state.execution_service.run_one() == iid
        calls_after_run = len(provider_calls)
        def snapshot():
            return {
                iid: {
                    "detail": client.get(f"/api/v1/investigations/{iid}").json(),
                    "events": client.get(f"/api/v1/investigations/{iid}/events").json(),
                    "evidence": client.get(f"/api/v1/investigations/{iid}/evidence").json(),
                    "hypotheses": client.get(f"/api/v1/investigations/{iid}/hypotheses").json(),
                }
                for iid in ids
            }
        before = snapshot()
        params = [("ids", iid) for iid in ids]
        response = client.get("/api/v1/investigations/compare", params=params)
        assert response.status_code == 200
        data = response.json()
        assert data["completed_investigation_ids"] == ids
        assert len(data["participants"]) == 2
        assert data["participants"][0]["investigation"]["investigation_id"] == ids[0]
        assert len(data["overview"]) == 2
        assert len(client.get(f"/api/v1/investigations/{ids[0]}/events").json()["items"]) == 25
        assert len(provider_calls) == calls_after_run
        assert snapshot() == before
        assert client.get("/api/v1/investigations/compare", params=[("ids", ids[0]), ("ids", ids[0])]).status_code == 422
        assert client.get("/api/v1/investigations/compare", params=[("ids", str(uuid.uuid4())), ("ids", ids[0])]).status_code == 404
        too_many = [("ids", str(uuid.uuid4())) for _ in range(6)]
        assert client.get("/api/v1/investigations/compare", params=too_many).status_code == 422
        unsupported = params + [("mode", "force")]
        assert client.get("/api/v1/investigations/compare", params=unsupported).status_code == 422


def test_unknown_ids_and_error_shape(tmp_path):
    _app, client = _client(tmp_path)
    with client:
        response = client.get(f"/api/v1/investigations/{uuid.uuid4()}")
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "investigation_not_found"
        too_large = client.post("/api/v1/investigations", content=b" " * (65 * 1024), headers={"content-type": "application/json"})
        assert too_large.status_code == 413
        assert too_large.json()["error"]["code"] == "request_too_large"


def test_fixture_execution_persists_final_result_evidence_decisions_and_order(tmp_path):
    _app, client = _client(tmp_path)
    with client:
        created = client.post("/api/v1/investigations", json=_request(execution={"max_tool_calls": 5}))
        iid = created.json()["investigation_id"]
        assert client.app.state.execution_service.run_one() == iid
        detail = client.get(f"/api/v1/investigations/{iid}").json()
        assert detail["execution_status"] == "completed"
        assert detail["result"]["execution_status"] == "completed"
        assert detail["stop_reason"] == detail["result"]["stop"]["reason"]
        assert detail["assessment_status"] == "not_evaluated"
        assert detail["evidence_sufficient"] is False
        assert detail["planner_query_count"] == len([x for x in detail["result"]["tool_calls"] if x["executed"]])
        events = client.get(f"/api/v1/investigations/{iid}/events", params={"limit": 3}).json()
        assert [e["sequence"] for e in events["items"]] == [1, 2, 3]
        next_page = client.get(f"/api/v1/investigations/{iid}/events", params={"after_sequence": 3, "limit": 3}).json()
        assert [e["sequence"] for e in next_page["items"]] == [4, 5, 6]
        assert next_page["items"][0]["sequence"] == events["next_after_sequence"] + 1
        evidence = client.get(f"/api/v1/investigations/{iid}/evidence").json()["items"]
        assert evidence and {e["state"] for e in evidence} <= {"observed", "empty", "unavailable", "error"}
        assert all(e["payload"]["evidence_id"] for e in evidence)
        assert all(e["query_interval"]["start"] is None or e["query_interval"]["start"].endswith("Z") for e in evidence)
        assert client.get(f"/api/v1/investigations/{iid}/evidence", params={"backend": "fixture"}).json()["items"]
        hypotheses = client.get(f"/api/v1/investigations/{iid}/hypotheses").json()["items"]
        assert hypotheses == []
        decisions = client.get(f"/api/v1/investigations/{iid}/decisions").json()["items"]
        assert decisions and any(d["policy_result"] for d in decisions)
        assert any(d["execution_result"] for d in decisions)
        # Runtime records contain queried telemetry only, never fixture ground truth.
        serialized = json.dumps(detail["result"])
        assert "ground_truth" not in serialized
        assert "expected_verdict" not in serialized


def test_persisted_result_snapshot_exactly_matches_engine_final_state(monkeypatch, tmp_path):
    import roottrace.services.execution_service as execution_module
    original_agent = execution_module.InvestigationAgent
    captured = {}

    class CapturingAgent:
        def __init__(self, *args, **kwargs):
            self.agent = original_agent(*args, **kwargs)

        def run(self):
            state = self.agent.run()
            captured["result"] = state.model_dump(mode="json")
            return state

    monkeypatch.setattr(execution_module, "InvestigationAgent", CapturingAgent)
    app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request(execution={"max_tool_calls": 3})).json()["investigation_id"]
        app.state.execution_service.run_one()
        stored = client.get(f"/api/v1/investigations/{iid}").json()["result"]
        assert stored == captured["result"]


def test_evidence_identifiers_are_extracted_and_states_remain_distinct(tmp_path):
    from roottrace.services.execution_service import _backend_identities
    assert _backend_identities(({"trace_id": "t-1", "span_id": "s-1", "document": {"_id": "d-1"}},)) == ["t-1", "s-1", "d-1"]

    _app, client = _client(tmp_path)
    with client:
        r = client.post("/api/v1/investigations", json=_request(provider_mode="real", execution={"max_tool_calls": 1}))
        iid = r.json()["investigation_id"]
        service = client.app.state.execution_service
        service.provider_factory = lambda _mode: RaisingProvider()
        service.run_one()
        rows = client.get(f"/api/v1/investigations/{iid}/evidence").json()["items"]
        assert rows[0]["state"] == "error"
        assert client.get(f"/api/v1/investigations/{iid}/evidence", params={"state": "empty"}).json()["items"] == []


def test_empty_and_unavailable_provider_results_are_persisted_as_distinct_states(tmp_path):
    outcomes = [EvidenceOutcome.EMPTY, EvidenceOutcome.UNAVAILABLE]
    _app, client = _client(tmp_path, provider_factory=lambda _mode: OutcomeProvider(outcomes.pop(0)))
    with client:
        states = []
        for _ in range(2):
            iid = client.post("/api/v1/investigations", json=_request(provider_mode="real", execution={"max_tool_calls": 1})).json()["investigation_id"]
            client.app.state.execution_service.run_one()
            evidence = client.get(f"/api/v1/investigations/{iid}/evidence", params={"evidence_type": "query_traces"}).json()["items"][0]
            states.append(evidence["state"])
            assert evidence["payload"]["records"] == []
        assert states == ["empty", "unavailable"]


class RaisingProvider:
    def query(self, _tool, _arguments):
        raise RuntimeError("backend unavailable")


class OutcomeProvider:
    def __init__(self, outcome):
        self.outcome = outcome

    def query(self, _tool, _arguments):
        return ToolObservation(outcome=self.outcome, message=f"provider returned {self.outcome.value}")


class IdentifiedProvider:
    def query(self, tool, _arguments):
        if tool is ToolName.QUERY_TRACES:
            observation = ToolObservation(outcome=EvidenceOutcome.OBSERVED, records=(TelemetryEnvelope(provider="jaeger", service_name="checkout", original_identifiers={"trace_id": "live-trace-1", "span_id": "live-span-1"}, record=SpanPayload(trace_id="live-trace-1", span_id="live-span-1", start_time=START, duration_ms=12, status="ok")),))
            return observation.with_provenance(provider="jaeger", adapter_id="roottrace.providers.jaeger", adapter_version="1")
        return ToolObservation(outcome=EvidenceOutcome.EMPTY, message="no records")


def test_real_provider_investigation_does_not_read_or_persist_fixture_truth(tmp_path):
    _app, client = _client(tmp_path, provider_factory=lambda _mode: IdentifiedProvider())
    with client:
        r = client.post("/api/v1/investigations", json=_request(provider_mode="real", execution={"max_tool_calls": 1}))
        iid = r.json()["investigation_id"]
        client.app.state.execution_service.run_one()
        response = client.get(f"/api/v1/investigations/{iid}/evidence", params={"evidence_type": "query_traces"})
        evidence = response.json()["items"]
        assert evidence[0]["backend_identifiers"] == ["live-trace-1", "live-span-1"]
        assert evidence[0]["source_backend"] == "jaeger"
        assert evidence[0]["schema_version"] == 1
        assert evidence[0]["evidence_schema_version"] == 1
        assert evidence[0]["adapter_id"] == "roottrace.providers.jaeger"
        assert evidence[0]["adapter_version"] == "1"
        assert evidence[0]["normalization_version"] == "1"
        assert evidence[0]["provenance"]["application_id"] == APP_ID
        assert evidence[0]["provenance"]["investigation_id"] == iid
        assert evidence[0]["provenance"]["query_interval"] == {"start": "2026-11-18T10:00:00.000000000Z", "end": "2026-11-18T10:30:00.000000000Z"}
        normalized = evidence[0]["payload"]
        assert normalized["schema_version"] == 1
        assert normalized["records"][0]["provider"] == "jaeger"
        assert normalized["records"][0]["adapter_id"] == "roottrace.providers.jaeger"
        assert normalized["records"][0]["adapter_version"] == "1"
        assert normalized["records"][0]["investigation_id"] == iid
        assert normalized["records"][0]["application_id"] == APP_ID
        assert normalized["records"][0]["record"]["trace_id"] == "live-trace-1"
        assert normalized["records"][0]["record"]["span_id"] == "live-span-1"
        detail = client.get(f"/api/v1/investigations/{iid}").json()
        assert "ground_truth" not in json.dumps(detail["result"])


def test_real_provider_mode_preserves_unconfigured_backends_as_unavailable(tmp_path):
    _app, client = _client(tmp_path, provider_factory=lambda _mode: RealTelemetryProvider(ProviderConfig()))
    with client:
        iid = client.post("/api/v1/investigations", json=_request(provider_mode="real", execution={"max_tool_calls": 1})).json()["investigation_id"]
        client.app.state.execution_service.run_one()
        rows = client.get(f"/api/v1/investigations/{iid}/evidence", params={"evidence_type": "query_traces"}).json()["items"]
        assert rows[0]["state"] == "unavailable"
        assert rows[0]["payload"]["records"] == []
        assert rows[0]["source_backend"] == "jaeger"


def test_restart_marks_running_failed_and_never_requeues(tmp_path):
    db = tmp_path / "roottrace.db"
    app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        assert app.state.execution_service.claim_pending() == iid
        with app.state.session_factory.begin() as session:
            row = session.get(InvestigationRow, iid)
            row.heartbeat_at = datetime(2020, 1, 1, tzinfo=timezone.utc)
    app2, client2 = _client(tmp_path)
    with client2:
        detail = client2.get(f"/api/v1/investigations/{iid}").json()
        assert detail["execution_status"] == "failed"
        assert detail["recovery_state"] == "interrupted"
        assert "not rerun" in detail["error"]
        assert app2.state.execution_service.claim_pending() is None
        events = client2.get(f"/api/v1/investigations/{iid}/events").json()["items"]
        assert events[-1]["event_type"] == "execution_interrupted"


def test_startup_does_not_mark_another_process_fresh_running_job_interrupted(tmp_path):
    app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        assert app.state.execution_service.claim_pending() == iid
    _app2, client2 = _client(tmp_path)
    with client2:
        detail = client2.get(f"/api/v1/investigations/{iid}").json()
        assert detail["execution_status"] == "running"
        assert detail["recovery_state"] is None


def test_concurrent_workers_only_claim_one_investigation(tmp_path):
    app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        results: list[str | None] = []
        threads = [threading.Thread(target=lambda: results.append(app.state.execution_service.claim_pending())) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert results.count(iid) == 1
        assert results.count(None) == 7


def test_worker_executes_persisted_pending_request(tmp_path):
    _app, client = _client(tmp_path, worker=True)
    with client:
        created = client.post("/api/v1/investigations", json=_request(execution={"max_tool_calls": 1}))
        iid = created.json()["investigation_id"]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status = client.get(f"/api/v1/investigations/{iid}").json()["execution_status"]
            if status in {"completed", "failed"}:
                break
            time.sleep(0.025)
        assert status == "completed"


def test_event_rows_are_append_only_and_create_is_transactional(tmp_path, monkeypatch):
    app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        with app.state.session_factory.begin() as session:
            event = session.scalar(select(InvestigationEventRow).where(InvestigationEventRow.investigation_id == iid))
            with pytest.raises(IntegrityError):
                session.execute(update(InvestigationEventRow).where(InvestigationEventRow.id == event.id).values(event_type="rewritten"))
                session.flush()
        service = app.state.execution_service
        original = service._append_event_session
        monkeypatch.setattr(service, "_append_event_session", lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("rollback")))
        with pytest.raises(RuntimeError):
            service.create(InvestigationCreate.model_validate(_request()))
        monkeypatch.setattr(service, "_append_event_session", original)
        with app.state.session_factory() as session:
            assert session.scalar(select(func.count()).select_from(InvestigationRow)) == 1


def test_secrets_are_removed_from_event_and_provider_snapshot(tmp_path, monkeypatch):
    monkeypatch.setenv("ROOTTRACE_JAEGER_URL", "http://user:password@localhost:16686?token=secret")
    _app, client = _client(tmp_path)
    with client:
        response = client.post("/api/v1/investigations", json=_request(provider_mode="real"))
        iid = response.json()["investigation_id"]
        detail = client.get(f"/api/v1/investigations/{iid}").json()
        serialized = json.dumps(detail)
        assert "password" not in serialized and "secret" not in serialized and "localhost" not in serialized


def test_planner_failure_is_persisted_without_evaluator_output(monkeypatch, tmp_path):
    import roottrace.agent
    monkeypatch.setattr(roottrace.agent, "next_plan", lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("planner failed")))
    app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        app.state.execution_service.run_one()
        detail = client.get(f"/api/v1/investigations/{iid}").json()
        assert detail["execution_status"] == "failed"
        assert detail["stop_reason"] == "planner_error"
        assert detail["result"]["execution_status"] == "failed"
        assert detail["assessment_status"] == "not_evaluated"
        assert client.get(f"/api/v1/investigations/{iid}/events").json()["items"][-1]["event_type"] == "investigation_completed"


def test_persisted_event_payload_redacts_inline_credentials():
    from roottrace.services.execution_service import _json_safe
    safe = _json_safe({"message": "connect https://alice:p@ss@backend/path?token=abc123 Authorization: Bearer xyz", "password": "omit"})
    assert "p@ss" not in safe["message"] and "abc123" not in safe["message"] and "xyz" not in safe["message"]
    assert "password" not in safe



def test_historical_flat_evidence_payload_remains_retrievable(tmp_path):
    _app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        historical = {"evidence_id": "old-ev", "tool": "query_traces", "arguments": {},
                      "outcome": "observed", "records": [{"trace_id": "old-trace", "span_id": "old-span"}]}
        with client.app.state.session_factory.begin() as session:
            session.add(EvidenceRow(id=f"{iid}:old-ev", investigation_id=iid, evidence_type="query_traces",
                source_backend="jaeger", query_start=None, query_end=None, observed_at=datetime.now(timezone.utc),
                state="observed", normalized_payload=historical, backend_identifiers=["old-trace", "old-span"],
                provenance={"historical": True}, schema_version=1))
        response = client.get(f"/api/v1/investigations/{iid}/evidence")
        assert response.status_code == 200
        row = response.json()["items"][0]
        assert row["payload"] == historical
        assert row["backend_identifiers"] == ["old-trace", "old-span"]


def test_evidence_rows_are_database_append_only_and_allow_multiple_insertions(tmp_path):
    from sqlalchemy.exc import IntegrityError
    _app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        now = datetime.now(timezone.utc)
        with client.app.state.session_factory.begin() as session:
            session.add_all([
                EvidenceRow(id=f"{iid}:one", investigation_id=iid, evidence_type="query_traces", source_backend="jaeger",
                    adapter_id="roottrace.providers.jaeger", adapter_version="1", normalization_version="1",
                    query_start=None, query_end=None, observed_at=now, state="observed",
                    normalized_payload={"schema_version": 1, "records": []}, backend_identifiers=[],
                    provenance={"provider": "jaeger"}, schema_version=1),
                EvidenceRow(id=f"{iid}:two", investigation_id=iid, evidence_type="query_traces", source_backend="jaeger",
                    adapter_id="roottrace.providers.jaeger", adapter_version="1", normalization_version="1",
                    query_start=None, query_end=None, observed_at=now, state="empty",
                    normalized_payload={"schema_version": 1, "records": []}, backend_identifiers=[],
                    provenance={"provider": "jaeger"}, schema_version=1),
            ])
        with pytest.raises(IntegrityError):
            with client.app.state.engine.begin() as connection:
                connection.execute(text("UPDATE evidence_records SET state='empty' WHERE id=:id"), {"id": f"{iid}:one"})
        with pytest.raises(IntegrityError):
            with client.app.state.engine.begin() as connection:
                connection.execute(text("DELETE FROM evidence_records WHERE id=:id"), {"id": f"{iid}:one"})
        response = client.get(f"/api/v1/investigations/{iid}/evidence")
        assert {row["evidence_id"] for row in response.json()["items"]} == {"one", "two"}
        assert next(row for row in response.json()["items"] if row["evidence_id"] == "one")["state"] == "observed"


@pytest.mark.parametrize("provider,adapter_id,tool,payload", [
    ("jaeger", "roottrace.providers.jaeger", ToolName.QUERY_TRACES,
     {"evidence_type": "span", "trace_id": "t", "span_id": "s"}),
    ("prometheus", "roottrace.providers.prometheus", ToolName.QUERY_METRICS,
     {"evidence_type": "metric", "metric": "latency_p95_ms", "value": 4.0, "unit": "ms"}),
    ("opensearch", "roottrace.providers.opensearch", ToolName.QUERY_LOGS,
     {"evidence_type": "log", "document_id": "d", "timestamp": "2026-11-18T10:01:00Z"}),
])
def test_provider_identity_and_adapter_versions_persist_without_tool_inference(tmp_path, provider, adapter_id, tool, payload):
    from roottrace.models import Evidence
    from roottrace.telemetry import DependencyPayload, LogPayload, MetricPayload, SpanPayload
    payload_types = {"span": SpanPayload, "metric": MetricPayload, "log": LogPayload}
    typed_payload = payload_types[payload["evidence_type"]](**{k: v for k, v in payload.items() if k != "evidence_type"})
    raw = TelemetryEnvelope(provider=provider, service_name="checkout", record=typed_payload)
    observation = ToolObservation(outcome=EvidenceOutcome.OBSERVED, records=(raw,)).with_provenance(
        provider=provider, adapter_id=adapter_id, adapter_version="1")
    query_interval = {"start": "2026-11-18T10:00:00Z", "end": "2026-11-18T10:30:00Z"}
    arguments = {"service": "checkout", **query_interval}
    _app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        evidence = Evidence(evidence_id=f"{provider}-ev", tool=tool, arguments=arguments,
            investigation_id=iid, application_id=APP_ID, provider=observation.provider,
            adapter_id=observation.adapter_id, adapter_version=observation.adapter_version,
            normalization_version=observation.normalization_version, query_interval=query_interval,
            outcome=observation.outcome, records=observation.records).model_dump(mode="json")
        with client.app.state.session_factory.begin() as session:
            ExecutionService._save_evidence(session, iid, evidence)
        row = client.get(f"/api/v1/investigations/{iid}/evidence", params={"backend": provider}).json()["items"][0]
        assert row["source_backend"] == provider
        assert row["adapter_id"] == adapter_id
        assert row["adapter_version"] == "1"
        assert row["normalization_version"] == "1"
        assert row["schema_version"] == evidence["schema_version"]
        assert row["payload"]["provider"] == provider
        assert row["query_interval"] == {"start": "2026-11-18T10:00:00Z", "end": "2026-11-18T10:30:00Z"}


def test_stage2_migration_preserves_historical_evidence_and_history(tmp_path):
    from pathlib import Path
    _app, client = _client(tmp_path)
    with client:
        iid = client.post("/api/v1/investigations", json=_request()).json()["investigation_id"]
        engine = client.app.state.engine
        migration_dir = Path(__file__).parents[1] / "roottrace" / "migrations"
        config = Config()
        config.set_main_option("script_location", str(migration_dir))
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.downgrade(config, "0005_capability_snapshots")
        now = datetime.now(timezone.utc).isoformat()
        legacy = {"evidence_id": "legacy", "tool": "query_traces", "arguments": {},
                  "outcome": "observed", "records": [{"trace_id": "old-t", "span_id": "old-s"}]}
        with engine.begin() as connection:
            connection.execute(text("""INSERT INTO evidence_records
                (id, investigation_id, evidence_type, source_backend, query_start, query_end, observed_at, state,
                 normalized_payload, backend_identifiers, provenance, schema_version)
                VALUES (:id, :iid, 'query_traces', NULL, NULL, NULL, :observed, 'observed', :payload, :ids, :prov, 1)"""),
                {"id": f"{iid}:legacy", "iid": iid, "observed": now, "payload": json.dumps(legacy),
                 "ids": json.dumps(["old-t", "old-s"]), "prov": json.dumps({})})
        with client.app.state.session_factory.begin() as session:
            session.add(HypothesisAssessmentRow(id=str(uuid.uuid4()), investigation_id=iid, hypothesis_id="legacy-h",
                hypothesis_set_version="legacy-v1", status="supported", score=0.7, supported_predictions=[],
                contradicted_predictions=[], missing_predictions=[], unavailable_predictions=[],
                evidence_references=["legacy"], payload={"historical": True}))
        from roottrace.services.execution_service import migrate_database
        migrate_database(engine)
        with engine.connect() as connection:
            stored = connection.execute(text("SELECT id, normalized_payload, adapter_id, normalization_version FROM evidence_records WHERE id=:id"), {"id": f"{iid}:legacy"}).mappings().one()
            assert stored["normalized_payload"] == json.dumps(legacy)
            assert stored["adapter_id"] is None and stored["normalization_version"] is None
            assert connection.execute(text("SELECT count(*) FROM investigation_events WHERE investigation_id=:iid"), {"iid": iid}).scalar_one() == 1
            assert connection.execute(text("SELECT count(*) FROM hypothesis_assessments WHERE investigation_id=:iid"), {"iid": iid}).scalar_one() == 1
        response = client.get(f"/api/v1/investigations/{iid}/evidence")
        old = response.json()["items"][0]
        assert old["payload"] == legacy
        assert old["adapter_id"] is None and old["adapter_version"] is None
        with client.app.state.session_factory.begin() as session:
            session.add(EvidenceRow(id=f"{iid}:new-after-migration", investigation_id=iid, evidence_type="query_traces",
                source_backend="jaeger", adapter_id="roottrace.providers.jaeger", adapter_version="1",
                normalization_version="1", query_start=None, query_end=None, observed_at=datetime.now(timezone.utc),
                state="observed", normalized_payload={"schema_version": 1, "records": []}, backend_identifiers=[],
                provenance={"provider": "jaeger"}, schema_version=1))
        with client.app.state.engine.begin() as connection:
            with pytest.raises(IntegrityError):
                connection.execute(text("UPDATE evidence_records SET state='empty' WHERE id=:id"), {"id": f"{iid}:new-after-migration"})
