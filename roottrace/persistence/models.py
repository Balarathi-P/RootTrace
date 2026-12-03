from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class InvestigationRow(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(200), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    service: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    # SQLite's append-only event guards forbid investigations table rebuilds;
    # ownership is validated in the service layer and the nullable ID preserves legacy rows.
    application_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    service_namespace: Mapped[str | None] = mapped_column(String(200))
    provider_config_ref: Mapped[str | None] = mapped_column(String(80))
    capability_snapshot_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    capability_discovery_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    normalization_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    stop_reason: Mapped[str | None] = mapped_column(String(40))
    assessment_status: Mapped[str] = mapped_column(String(30), nullable=False, default="not_evaluated")
    evidence_sufficient: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    planner_query_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    execution_duration_ms: Mapped[float | None] = mapped_column(Float)
    provider_mode: Mapped[str] = mapped_column(String(20), nullable=False)
    provider_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    hypothesis_set: Mapped[str] = mapped_column(String(100), nullable=False)
    hypothesis_version: Mapped[str] = mapped_column(String(50), nullable=False)
    evaluator_version: Mapped[str | None] = mapped_column(String(50))
    result_schema_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    limits_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    recovery_state: Mapped[str | None] = mapped_column(String(30))
    execution_owner: Mapped[str | None] = mapped_column(String(36), index=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    error_details: Mapped[str | None] = mapped_column(Text)
    result_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON)

    events: Mapped[list["InvestigationEventRow"]] = relationship(back_populates="investigation")


class ApplicationRow(Base):
    __tablename__ = "applications"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    environment: Mapped[str | None] = mapped_column(String(40))
    service_namespace: Mapped[str | None] = mapped_column(String(200))
    provider_config_ref: Mapped[str] = mapped_column(String(80), nullable=False, default="default")
    enabled_signals: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ConfiguredServiceRow(Base):
    __tablename__ = "configured_application_services"
    __table_args__ = (UniqueConstraint("application_id", "service_name", "service_namespace", name="uq_app_service_identity"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    service_name: Mapped[str] = mapped_column(String(200), nullable=False)
    service_namespace: Mapped[str | None] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    owner: Mapped[str | None] = mapped_column(String(200))


class TopologySnapshotRow(Base):
    __tablename__ = "topology_snapshots"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    query_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    query_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source_provider: Mapped[str] = mapped_column(String(80), nullable=False)
    completeness: Mapped[str] = mapped_column(String(30), nullable=False)
    services: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    dependencies: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    errors: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class CapabilitySnapshotRow(Base):
    __tablename__ = "capability_snapshots"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    discovery_version: Mapped[str] = mapped_column(String(40), nullable=False)
    normalization_version: Mapped[str] = mapped_column(String(40), nullable=False)
    observation_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    observation_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completeness: Mapped[str] = mapped_column(String(30), nullable=False)
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    providers: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    errors: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    limitations: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)


class InvestigationEventRow(Base):
    __tablename__ = "investigation_events"
    __table_args__ = (
        UniqueConstraint("investigation_id", "sequence", name="uq_event_sequence"),
        Index("ix_event_investigation_sequence", "investigation_id", "sequence"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(60), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    investigation: Mapped[InvestigationRow] = relationship(back_populates="events")


class EvidenceRow(Base):
    __tablename__ = "evidence_records"
    __table_args__ = (Index("ix_evidence_investigation_type", "investigation_id", "evidence_type"),)

    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    # source_backend is the indexed provider identity for new rows.  It remains
    # nullable for legacy rows whose provider could not be recovered.
    source_backend: Mapped[str | None] = mapped_column(String(80), index=True)
    adapter_id: Mapped[str | None] = mapped_column(String(120), index=True)
    adapter_version: Mapped[str | None] = mapped_column(String(40))
    normalization_version: Mapped[str | None] = mapped_column(String(40), index=True)
    query_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    query_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    state: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    normalized_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    backend_identifiers: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class EvidenceSnapshotRow(Base):
    __tablename__ = "evidence_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    application_id: Mapped[str | None] = mapped_column(String(36), index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    format_version: Mapped[str] = mapped_column(String(40), nullable=False)
    manifest: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)


class DiagnosisRunRow(Base):
    __tablename__ = "diagnosis_runs"
    __table_args__ = (Index("ix_diagnosis_investigation_created", "investigation_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("evidence_snapshots.id", ondelete="RESTRICT"), nullable=False, index=True)
    snapshot_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    incident_category: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    analysis_version: Mapped[str] = mapped_column(String(40), nullable=False)
    algorithm_version: Mapped[str] = mapped_column(String(40), nullable=False)
    diagnosis_status: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    data_sufficiency: Mapped[str] = mapped_column(String(30), nullable=False)
    result: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(60))


class HypothesisAssessmentRow(Base):
    __tablename__ = "hypothesis_assessments"
    __table_args__ = (UniqueConstraint("investigation_id", "hypothesis_set_version", "hypothesis_id", name="uq_assessment_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    hypothesis_id: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    hypothesis_set_version: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    supported_predictions: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    contradicted_predictions: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    missing_predictions: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    unavailable_predictions: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    evidence_references: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)


class PlannerDecisionRow(Base):
    __tablename__ = "planner_decisions"
    __table_args__ = (Index("ix_decision_investigation_time", "investigation_id", "decision_timestamp"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    decision_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decision: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    selected_tool: Mapped[str | None] = mapped_column(String(50))
    tool_arguments: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    policy_result: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    execution_result: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

