from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from alembic import command
from alembic.config import Config
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from roottrace.agent import InvestigationAgent
from roottrace.config import ProviderConfig
from roottrace.models import IncidentContext, InvestigationLimits, ToolName
from roottrace.telemetry import EVIDENCE_SCHEMA_VERSION, NORMALIZATION_VERSION, datetime_to_utc
from roottrace.persistence.models import (
    ApplicationRow, CapabilitySnapshotRow, ConfiguredServiceRow, Base, EvidenceRow, InvestigationEventRow,
    InvestigationRow, PlannerDecisionRow,
)
from roottrace.providers import FixtureProvider, RealTelemetryProvider
from roottrace.tools import load_fixture

UTC = timezone.utc
EVENT_SCHEMA_VERSION = 1
INVESTIGATION_RESULT_SCHEMA_VERSION = 1
# Kept as a compatibility alias for internal callers that used the old name.
SCHEMA_VERSION = EVENT_SCHEMA_VERSION
_SECRET_PATTERNS = (
    (re.compile(r"(https?://)[^/@\s]+:[^/@\s]+@", re.IGNORECASE), r"\1[redacted]@"),
    (re.compile(r"(?i)(password|token|secret|api[_-]?key)=([^&\s]+)"), r"\1=[redacted]"),
    (re.compile(r"(?i)(bearer\s+)\S+"), r"\1[redacted]"),
)


def _sanitize_text(value: str) -> str:
    for pattern, replacement in _SECRET_PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def now_utc() -> datetime:
    return datetime.now(UTC)


def _json_safe(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items() if not any(s in str(k).lower() for s in ("password", "secret", "token", "authorization", "api_key", "credential"))}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, str):
        return _sanitize_text(value)
    return value


def _as_datetime(value: Any) -> datetime | None:
    if value is None or isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            return None
    return None


def _backend_identities(records: list[dict[str, Any]] | tuple[dict[str, Any], ...]) -> list[str]:
    found: list[str] = []
    keys = {"trace_id", "span_id", "_id", "document_id"}
    def visit(value: Any):
        if isinstance(value, dict):
            for key, child in value.items():
                if key.lower() in keys and isinstance(child, (str, int)) and str(child) not in found:
                    found.append(str(child))
                visit(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                visit(child)
    visit(records)
    return found


def migrate_database(engine) -> None:
    package_root = Path(__file__).resolve().parents[1]
    cfg = Config()
    cfg.set_main_option("script_location", str(package_root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", str(engine.url).replace("%", "%%"))
    with engine.begin() as connection:
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "head")


class ExecutionService:
    def __init__(self, sessions: sessionmaker, provider_factory: Callable[[str], Any] | None = None):
        self.sessions = sessions
        self._custom_provider_factory = provider_factory is not None
        self.provider_factory = provider_factory or self._provider
        self.owner_id = str(uuid.uuid4())

    @staticmethod
    def _provider(mode: str):
        if mode == "real":
            return RealTelemetryProvider(ProviderConfig.from_env())
        fixture = load_fixture()
        return FixtureProvider.for_scenario(fixture, "latency")

    def record_event(self, investigation_id: str, event_type: str, payload: dict[str, Any]) -> None:
        safe_payload = _json_safe(payload)
        with self.sessions.begin() as session:
            max_seq = session.scalar(select(func.max(InvestigationEventRow.sequence)).where(InvestigationEventRow.investigation_id == investigation_id)) or 0
            session.add(InvestigationEventRow(
                id=str(uuid.uuid4()), investigation_id=investigation_id,
                sequence=max_seq + 1, event_type=event_type, timestamp=now_utc(),
                payload=safe_payload, schema_version=EVENT_SCHEMA_VERSION,
            ))
            session.execute(update(InvestigationRow).where(InvestigationRow.id == investigation_id, InvestigationRow.status == "running", InvestigationRow.execution_owner == self.owner_id).values(heartbeat_at=now_utc()))
            if event_type == "planner_decision":
                decision = safe_payload["decision"]
                selected = decision.get("action")
                arguments = decision.get("arguments") or {}
                previous = session.scalars(select(PlannerDecisionRow).where(PlannerDecisionRow.investigation_id == investigation_id, PlannerDecisionRow.selected_tool == selected)).all() if selected else []
                retries = sum(1 for item in previous if item.tool_arguments == arguments)
                session.add(PlannerDecisionRow(
                    id=str(uuid.uuid4()), investigation_id=investigation_id,
                    decision_timestamp=now_utc(), decision=decision,
                    selected_tool=selected, tool_arguments=arguments,
                    policy_result=None, execution_result=None, retry_count=retries,
                ))
            elif event_type == "policy_decision":
                row = session.scalar(select(PlannerDecisionRow).where(PlannerDecisionRow.investigation_id == investigation_id).order_by(PlannerDecisionRow.decision_timestamp.desc()))
                if row is not None:
                    row.policy_result = safe_payload
            elif event_type == "telemetry_query_completed":
                row = session.scalar(select(PlannerDecisionRow).where(PlannerDecisionRow.investigation_id == investigation_id).order_by(PlannerDecisionRow.decision_timestamp.desc()))
                if row is not None:
                    row.execution_result = safe_payload
            elif event_type == "evidence_normalized":
                self._save_evidence(session, investigation_id, safe_payload["evidence"])

    @staticmethod
    def _save_evidence(session: Session, investigation_id: str, evidence: dict[str, Any]) -> None:
        arguments = evidence.get("arguments") or {}
        records = evidence.get("records") or []
        investigation = session.get(InvestigationRow, investigation_id)
        record_providers = {record.get("provider") for record in records if record.get("provider")}
        record_adapters = {record.get("adapter_id") for record in records if record.get("adapter_id")}
        record_adapter_versions = {record.get("adapter_version") for record in records if record.get("adapter_version")}
        record_normalization_versions = {record.get("normalization_version") for record in records if record.get("normalization_version")}
        for name, values in (("provider", record_providers), ("adapter_id", record_adapters),
                             ("adapter_version", record_adapter_versions),
                             ("normalization_version", record_normalization_versions)):
            if len(values) > 1:
                raise ValueError(f"evidence records disagree on {name}")
        provider = evidence.get("provider") or next(iter(record_providers), None)
        adapter_id = evidence.get("adapter_id") or next(iter(record_adapters), None)
        adapter_version = evidence.get("adapter_version") or next(iter(record_adapter_versions), None)
        normalization_version = evidence.get("normalization_version") or next(iter(record_normalization_versions), None)
        if provider and record_providers and record_providers != {provider}:
            raise ValueError("evidence provider does not match normalized records")
        if adapter_id and record_adapters and record_adapters != {adapter_id}:
            raise ValueError("evidence adapter does not match normalized records")
        if adapter_version and record_adapter_versions and record_adapter_versions != {adapter_version}:
            raise ValueError("evidence adapter version does not match normalized records")
        if normalization_version and record_normalization_versions and record_normalization_versions != {normalization_version}:
            raise ValueError("evidence normalization version does not match normalized records")

        raw_start, raw_end = arguments.get("start"), arguments.get("end")
        query_start, query_end = _as_datetime(raw_start), _as_datetime(raw_end)
        query_interval = {"start": datetime_to_utc(query_start) if query_start and query_start.tzinfo else None,
                          "end": datetime_to_utc(query_end) if query_end and query_end.tzinfo else None}
        evidence_interval = evidence.get("query_interval") or {}
        for key in ("start", "end"):
            supplied = evidence_interval.get(key)
            if supplied is not None:
                supplied_dt = _as_datetime(supplied)
                supplied_canonical = datetime_to_utc(supplied_dt) if supplied_dt and supplied_dt.tzinfo else None
                if supplied_canonical != query_interval[key]:
                    raise ValueError(f"evidence query interval {key} disagrees with query arguments")
        for record in records:
            provenance_interval = (record.get("provenance") or {}).get("query_interval") or {}
            for key in ("start", "end"):
                supplied = provenance_interval.get(key)
                if supplied is not None:
                    supplied_dt = _as_datetime(supplied)
                    supplied_canonical = datetime_to_utc(supplied_dt) if supplied_dt and supplied_dt.tzinfo else None
                    if supplied_canonical != query_interval[key]:
                        raise ValueError(f"record query interval {key} disagrees with collection interval")

        application_id = evidence.get("application_id") or (investigation.application_id if investigation else None)
        if evidence.get("investigation_id") not in (None, investigation_id):
            raise ValueError("evidence investigation scope does not match its persistence scope")
        if investigation and evidence.get("application_id") not in (None, investigation.application_id):
            raise ValueError("evidence application scope does not match its investigation")
        for record in records:
            if record.get("investigation_id") not in (None, investigation_id):
                raise ValueError("normalized record investigation scope does not match collection scope")
            if record.get("application_id") not in (None, application_id):
                raise ValueError("normalized record application scope does not match collection scope")
        provenance = {
            "tool": evidence.get("tool"),
            "arguments": arguments,
            "query_interval": query_interval,
            "investigation_id": evidence.get("investigation_id") or investigation_id,
            "application_id": application_id,
            "requirements": evidence.get("requirements", []),
        }
        session.add(EvidenceRow(
            id=f"{investigation_id}:{evidence['evidence_id']}", investigation_id=investigation_id,
            evidence_type=evidence.get("tool", "unknown"), source_backend=provider,
            adapter_id=adapter_id, adapter_version=adapter_version, normalization_version=normalization_version,
            query_start=query_start, query_end=query_end, observed_at=now_utc(),
            state=evidence.get("outcome", "error"), normalized_payload=evidence,
            backend_identifiers=_backend_identities(records),
            provenance=provenance,
            schema_version=evidence.get("schema_version", EVIDENCE_SCHEMA_VERSION),
        ))

    def recover_interrupted(self) -> int:
        stale_before = now_utc().timestamp() - 10
        cutoff = datetime.fromtimestamp(stale_before, UTC)
        with self.sessions.begin() as session:
            rows = session.scalars(select(InvestigationRow).where(InvestigationRow.status == "running", or_(InvestigationRow.heartbeat_at.is_(None), InvestigationRow.heartbeat_at < cutoff))).all()
            for row in rows:
                row.status = "failed"
                row.recovery_state = "interrupted"
                row.execution_owner = None
                row.heartbeat_at = None
                row.completed_at = now_utc()
                row.error_details = "Execution was RUNNING when the application restarted; it was not rerun."
                self._append_event_session(session, row.id, "execution_interrupted", {"recovery": "not_retried"})
            return len(rows)

    @staticmethod
    def _append_event_session(session: Session, investigation_id: str, event_type: str, payload: dict[str, Any]):
        max_seq = session.scalar(select(func.max(InvestigationEventRow.sequence)).where(InvestigationEventRow.investigation_id == investigation_id)) or 0
        session.add(InvestigationEventRow(id=str(uuid.uuid4()), investigation_id=investigation_id, sequence=max_seq + 1, event_type=event_type, timestamp=now_utc(), payload=payload, schema_version=EVENT_SCHEMA_VERSION))

    def create(self, request) -> InvestigationRow:
        timestamp = now_utc()
        investigation_id = str(uuid.uuid4())
        start = request.incident_start.astimezone(UTC)
        end = request.incident_end.astimezone(UTC)
        limits = InvestigationLimits(**request.execution.model_dump())
        # Safe provider snapshot only: no endpoints, credentials, or URL values.
        provider_snapshot = {"mode": request.provider_mode, "configured_backends": []}
        with self.sessions.begin() as session:
            app = session.get(ApplicationRow, request.application_id)
            if app is None or not app.active:
                raise ValueError("application is missing or inactive")
            configured = session.scalars(select(ConfiguredServiceRow).where(ConfiguredServiceRow.application_id == app.id)).all()
            namespace = request.service_namespace if request.service_namespace is not None else app.service_namespace
            selected = [item for item in configured if item.service_name == request.service and item.service_namespace == namespace]
            if not selected:
                raise ValueError("service is not configured for the selected application and namespace")
            # The application provider profile is authoritative. Legacy global config remains available
            # only for historical investigations; new real investigations snapshot the selected profile.
            provider_ref = app.provider_config_ref
            provider_snapshot["enabled_signals"] = list(app.enabled_signals)
            capability = session.scalar(select(CapabilitySnapshotRow).where(
                CapabilitySnapshotRow.application_id == app.id).order_by(CapabilitySnapshotRow.discovered_at.desc()).limit(1))
            if capability is not None:
                provider_snapshot["capability_snapshot_id"] = capability.id
                provider_snapshot["capability_discovery_version"] = capability.discovery_version
                provider_snapshot["normalization_version"] = capability.normalization_version
                signal_data = capability.capabilities.get("signals", {})
                allowed = set()
                target_observations = lambda signal: signal_data.get(signal, {}).get("service_observations", [])
                for item in target_observations("traces"):
                    if item.get("service_name") == request.service and item.get("service_namespace") == namespace and item.get("outcome") in ("available", "empty"):
                        allowed.update(("query_traces", "get_dependencies"))
                        break
                for item in target_observations("metrics"):
                    if item.get("service_name") == request.service and item.get("service_namespace") == namespace and item.get("outcome") in ("observed", "empty"):
                        allowed.add("query_metrics")
                        break
                if "query_logs" in signal_data.get("logs", {}).get("supported_operations", []) and any(
                    item.get("service_name") == request.service and item.get("service_namespace") == namespace
                    for item in capability.capabilities.get("services", [])):
                    allowed.add("query_logs")
                provider_snapshot["supported_tools"] = sorted(allowed)
            if request.provider_mode == "real":
                config = ProviderConfig.for_ref(provider_ref)
                provider_snapshot["configured_backends"] = [name for name, enabled in (("jaeger", config.jaeger_enabled), ("prometheus", config.prometheus_enabled), ("opensearch", config.opensearch_enabled)) if enabled]
                provider_snapshot["provider_config_ref"] = provider_ref
                provider_snapshot["log_index_pattern"] = config.log_index_pattern
            row = InvestigationRow(
                id=investigation_id, incident_id=investigation_id, title=f"{request.service} incident investigation",
                service=request.service, application_id=app.id, service_namespace=namespace,
                provider_config_ref=provider_ref,
                capability_snapshot_id=provider_snapshot.get("capability_snapshot_id"),
                capability_discovery_version=provider_snapshot.get("capability_discovery_version"),
                normalization_version=provider_snapshot.get("normalization_version"),
                window_start=start, window_end=end, created_at=timestamp,
                status="pending", assessment_status="not_evaluated", evidence_sufficient=False,
                planner_query_count=0, provider_mode=request.provider_mode, provider_snapshot=provider_snapshot,
                hypothesis_set=request.hypothesis_set, hypothesis_version="not_evaluated", evaluator_version=None, result_schema_version=INVESTIGATION_RESULT_SCHEMA_VERSION,
                limits_snapshot=limits.model_dump(mode="json"), recovery_state="queued",
            )
            session.add(row)
            self._append_event_session(session, investigation_id, "investigation_created", {"application_id":app.id,"service": request.service, "incident_start": start.isoformat(), "incident_end": end.isoformat(), "provider_mode": request.provider_mode,"provider_config_ref":provider_ref})
        return row

    def claim_pending(self) -> str | None:
        with self.sessions.begin() as session:
            if session.bind is not None and session.bind.dialect.name == "sqlite":
                session.execute(text("BEGIN IMMEDIATE"))
            row = session.scalar(select(InvestigationRow).where(InvestigationRow.status == "pending").order_by(InvestigationRow.created_at, InvestigationRow.id).limit(1))
            if row is None:
                return None
            claimed_at = now_utc()
            result = session.execute(update(InvestigationRow).where(InvestigationRow.id == row.id, InvestigationRow.status == "pending").values(status="running", started_at=claimed_at, recovery_state=None, execution_owner=self.owner_id, heartbeat_at=claimed_at))
            if result.rowcount != 1:
                return None
            self._append_event_session(session, row.id, "execution_started", {})
            return row.id

    def execute(self, investigation_id: str) -> None:
        with self.sessions() as session:
            row = session.get(InvestigationRow, investigation_id)
            if row is None or row.status != "running" or row.execution_owner != self.owner_id:
                return
            data = {
                "id": row.id, "service": row.service, "window_start": row.window_start,
                "window_end": row.window_end, "provider_mode": row.provider_mode,
                "application_id":row.application_id,"service_namespace":row.service_namespace,"provider_config_ref":row.provider_config_ref,
                "provider_snapshot":dict(row.provider_snapshot),
                "capability_snapshot_id": row.capability_snapshot_id,
                "limits": dict(row.limits_snapshot),
            }
        start_time = time.monotonic()
        heartbeat_stop = threading.Event()

        def heartbeat_loop():
            while not heartbeat_stop.wait(2):
                try:
                    with self.sessions.begin() as session:
                        session.execute(update(InvestigationRow).where(InvestigationRow.id == investigation_id, InvestigationRow.status == "running", InvestigationRow.execution_owner == self.owner_id).values(heartbeat_at=now_utc()))
                except OperationalError:
                    continue

        heartbeat = threading.Thread(target=heartbeat_loop, name=f"roottrace-heartbeat-{investigation_id[:8]}", daemon=True)
        heartbeat.start()
        try:
            incident = IncidentContext(incident_id=data["id"], title=f"{data['service']} incident investigation", affected_service=data["service"], allowed_services=(data["service"],), application_id=data["application_id"], service_namespace=data["service_namespace"], window_start=data["window_start"].replace(tzinfo=UTC) if data["window_start"].tzinfo is None else data["window_start"], window_end=data["window_end"].replace(tzinfo=UTC) if data["window_end"].tzinfo is None else data["window_end"])
            limits = InvestigationLimits(**data["limits"])
            if not self._custom_provider_factory and self.provider_factory == self._provider and data["provider_mode"] == "real":
                provider = RealTelemetryProvider(ProviderConfig.for_ref(data["provider_config_ref"] or "default"), tuple(data["provider_snapshot"].get("enabled_signals", ("traces","metrics","logs"))))
            else:
                provider = self.provider_factory(data["provider_mode"])
            supported = None
            if data["provider_mode"] == "real" and data["capability_snapshot_id"]:
                supported = frozenset(ToolName(value) for value in data["provider_snapshot"].get("supported_tools", []))
            state = InvestigationAgent(incident, provider, limits,
                event_sink=lambda event, payload: self.record_event(investigation_id, event, payload),
                supported_tools=supported).run()
            result = _json_safe(state)
            elapsed = (time.monotonic() - start_time) * 1000
            with self.sessions.begin() as session:
                row = session.get(InvestigationRow, investigation_id)
                if row is None:
                    return
                row.status = "completed" if state.execution_status.value != "failed" else "failed"
                row.stop_reason = state.stop.reason.value if state.stop and state.stop.reason else None
                row.assessment_status = "not_evaluated"
                row.evidence_sufficient = False
                row.planner_query_count = sum(1 for call in state.tool_calls if call.executed)
                row.execution_duration_ms = elapsed
                row.completed_at = now_utc()
                row.recovery_state = "complete"
                row.execution_owner = None
                row.heartbeat_at = None
                row.result_snapshot = result
                row.error_details = None
                self._append_event_session(session, investigation_id, "investigation_completed", {"execution_status": state.execution_status.value, "stop_reason": row.stop_reason, "execution_duration_ms": elapsed})
        except Exception as exc:
            detail = _sanitize_text(str(exc))
            safe_detail = f"{type(exc).__name__}: {detail[:500]}"
            with self.sessions.begin() as session:
                row = session.get(InvestigationRow, investigation_id)
                if row is not None:
                    row.status = "failed"
                    row.completed_at = now_utc()
                    row.recovery_state = "failed"
                    row.execution_owner = None
                    row.heartbeat_at = None
                    row.error_details = safe_detail
                    row.execution_duration_ms = (time.monotonic() - start_time) * 1000
                    self._append_event_session(session, investigation_id, "execution_failed", {"error": safe_detail})
        finally:
            heartbeat_stop.set()
            heartbeat.join(timeout=2)

    def run_one(self) -> str | None:
        investigation_id = self.claim_pending()
        if investigation_id:
            self.execute(investigation_id)
        return investigation_id


class DurableWorker:
    def __init__(self, service: ExecutionService, poll_seconds: float = 0.5):
        self.service = service
        self.poll_seconds = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="roottrace-worker", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=60)

    def _run(self):
        while not self._stop.is_set():
            try:
                self.service.recover_interrupted()
                if self.service.run_one() is None:
                    self._stop.wait(self.poll_seconds)
            except OperationalError:
                self._stop.wait(self.poll_seconds)
