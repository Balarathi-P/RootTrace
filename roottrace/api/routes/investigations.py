from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from roottrace.api.dependencies import get_execution_service, get_session
from roottrace.api.schemas import InvestigationAccepted, InvestigationCreate, utc_iso
from roottrace.api.schemas import InvestigationComparisonResponse
from roottrace.comparison import compare_persisted_investigations
from roottrace.persistence.models import (
    DiagnosisRunRow, EvidenceRow, HypothesisAssessmentRow, InvestigationEventRow, InvestigationRow, PlannerDecisionRow,
)
from roottrace.services.execution_service import ExecutionService

router = APIRouter(prefix="/investigations", tags=["investigations"])


@router.get("/compare", response_model=InvestigationComparisonResponse)
def compare_investigations(
    request: Request,
    ids: Annotated[list[UUID], Query(min_length=2, max_length=5)],
    session: Annotated[Session, Depends(get_session)],
):
    unsupported = sorted(set(request.query_params.keys()) - {"ids"})
    if unsupported:
        raise HTTPException(status_code=422, detail={"code": "unsupported_comparison_parameter", "message": "Unsupported comparison parameter(s): " + ", ".join(unsupported)})
    if len(set(ids)) != len(ids):
        raise HTTPException(status_code=422, detail={"code": "duplicate_investigation", "message": "Select each investigation only once."})
    ids = [str(iid) for iid in ids]
    rows = {row.id: row for row in session.scalars(select(InvestigationRow).where(InvestigationRow.id.in_(ids))).all()}
    missing = [iid for iid in ids if iid not in rows]
    if missing:
        raise HTTPException(status_code=404, detail={"code": "investigation_not_found", "message": "One or more selected investigations were not found."})
    evidence_rows = session.scalars(select(EvidenceRow).where(EvidenceRow.investigation_id.in_(ids)).order_by(EvidenceRow.observed_at, EvidenceRow.id)).all()
    hypothesis_rows = session.scalars(select(HypothesisAssessmentRow).where(HypothesisAssessmentRow.investigation_id.in_(ids)).order_by(HypothesisAssessmentRow.hypothesis_id)).all()
    event_rows = session.scalars(select(InvestigationEventRow).where(InvestigationEventRow.investigation_id.in_(ids)).order_by(InvestigationEventRow.sequence)).all()
    evidence_by_id: dict[str, list[dict]] = {iid: [] for iid in ids}
    hypotheses_by_id: dict[str, list[dict]] = {iid: [] for iid in ids}
    events_by_id: dict[str, list[dict]] = {iid: [] for iid in ids}
    for row in evidence_rows:
        evidence_by_id[row.investigation_id].append({"evidence_id": row.id.split(":", 1)[-1], "evidence_type": row.evidence_type, "source_backend": row.source_backend,
            "adapter_id": row.adapter_id, "adapter_version": row.adapter_version, "normalization_version": row.normalization_version,
            "query_interval": {"start": utc_iso(row.query_start), "end": utc_iso(row.query_end)}, "observed_at": utc_iso(row.observed_at), "state": row.state,
            "payload": row.normalized_payload, "backend_identifiers": row.backend_identifiers, "provenance": row.provenance,
            "schema_version": row.schema_version, "evidence_schema_version": row.schema_version})
    for row in hypothesis_rows:
        hypotheses_by_id[row.investigation_id].append({"hypothesis_id": row.hypothesis_id, "hypothesis_set_version": row.hypothesis_set_version, "status": row.status,
            "score": row.score, "supported_predictions": row.supported_predictions, "contradicted_predictions": row.contradicted_predictions,
            "missing_predictions": row.missing_predictions, "unavailable_predictions": row.unavailable_predictions,
            "evidence_references": row.evidence_references, "assessment": row.payload})
    for row in event_rows:
        events_by_id[row.investigation_id].append({"event_id": row.id, "investigation_id": row.investigation_id, "sequence": row.sequence,
            "event_type": row.event_type, "timestamp": utc_iso(row.timestamp), "payload": row.payload, "schema_version": row.schema_version})
    participants = [{"investigation": _summary(rows[iid]), "evidence": evidence_by_id[iid], "hypotheses": hypotheses_by_id[iid], "events": events_by_id[iid]} for iid in ids]
    return compare_persisted_investigations(participants)


def _not_found():
    raise HTTPException(status_code=404, detail={"code": "investigation_not_found", "message": "Investigation was not found."})


def _summary(row: InvestigationRow, diagnosis: DiagnosisRunRow | None = None):
    return {
        "investigation_id": row.id, "incident_id": row.incident_id, "service": row.service,
        "application_id": row.application_id, "service_namespace": row.service_namespace,
        "incident_start": utc_iso(row.window_start), "incident_end": utc_iso(row.window_end),
        "created_at": utc_iso(row.created_at), "started_at": utc_iso(row.started_at),
        "completed_at": utc_iso(row.completed_at), "execution_status": row.status,
        "stop_reason": row.stop_reason, "assessment_status": row.assessment_status,
        "evidence_sufficient": row.evidence_sufficient, "planner_query_count": row.planner_query_count,
        "execution_duration_ms": row.execution_duration_ms, "provider_mode": row.provider_mode,
        "provider_configuration": row.provider_snapshot, "hypothesis_set": row.hypothesis_set,
        "provider_config_ref": row.provider_config_ref,
        "hypothesis_version": row.hypothesis_version, "evaluator_version": row.evaluator_version, "result_schema_version": row.result_schema_version,
        "recovery_state": row.recovery_state, "error": row.error_details,
        "diagnosis": ({"diagnosis_id": diagnosis.id, "status": diagnosis.status,
            "diagnosis_status": diagnosis.diagnosis_status, "data_sufficiency": diagnosis.data_sufficiency,
            "snapshot_id": diagnosis.snapshot_id} if diagnosis else None),
        "result": row.result_snapshot,
    }


@router.post("", response_model=InvestigationAccepted, status_code=202)
def create_investigation(
    payload: InvestigationCreate,
    service: Annotated[ExecutionService, Depends(get_execution_service)],
):
    try:
        row = service.create(payload)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "invalid_configuration", "message": str(exc)}) from exc
    return {"investigation_id": row.id, "execution_status": row.status, "created_at": row.created_at}


@router.get("")
def list_investigations(
    session: Annotated[Session, Depends(get_session)],
    application_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    status: str | None = Query(default=None, pattern="^(pending|running|completed|failed)$"),
    service: str | None = Query(default=None, max_length=120),
    created_from: datetime | None = None,
    created_to: datetime | None = None,
):
    query = select(InvestigationRow)
    if status:
        query = query.where(InvestigationRow.status == status)
    if service:
        query = query.where(InvestigationRow.service == service)
    if application_id:
        query = query.where(InvestigationRow.application_id == application_id)
    if created_from:
        if created_from.tzinfo is None:
            raise HTTPException(status_code=422, detail={"code": "invalid_time_filter", "message": "created_from must include a timezone"})
        query = query.where(InvestigationRow.created_at >= created_from.astimezone(timezone.utc))
    if created_to:
        if created_to.tzinfo is None:
            raise HTTPException(status_code=422, detail={"code": "invalid_time_filter", "message": "created_to must include a timezone"})
        query = query.where(InvestigationRow.created_at <= created_to.astimezone(timezone.utc))
    rows = session.scalars(query.order_by(InvestigationRow.created_at.desc(), InvestigationRow.id.desc()).offset(offset).limit(limit)).all()
    diagnosis_by_investigation = {}
    if rows:
        diagnosis_rows = session.scalars(select(DiagnosisRunRow).where(DiagnosisRunRow.investigation_id.in_([row.id for row in rows])).order_by(DiagnosisRunRow.created_at.desc(), DiagnosisRunRow.id.desc())).all()
        for diagnosis in diagnosis_rows:
            diagnosis_by_investigation.setdefault(diagnosis.investigation_id, diagnosis)
    return {"items": [_summary(row, diagnosis_by_investigation.get(row.id)) for row in rows], "limit": limit, "offset": offset}


@router.get("/{investigation_id}")
def get_investigation(investigation_id: str, session: Annotated[Session, Depends(get_session)]):
    row = session.get(InvestigationRow, investigation_id)
    if row is None:
        _not_found()
    diagnosis = session.scalar(select(DiagnosisRunRow).where(DiagnosisRunRow.investigation_id == investigation_id).order_by(DiagnosisRunRow.created_at.desc(), DiagnosisRunRow.id.desc()).limit(1))
    return _summary(row, diagnosis)


@router.get("/{investigation_id}/evidence")
def get_evidence(
    investigation_id: str,
    session: Annotated[Session, Depends(get_session)],
    evidence_type: str | None = None,
    backend: str | None = None,
    state: str | None = Query(default=None, pattern="^(observed|empty|unavailable|error)$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=1_000_000),
):
    if session.get(InvestigationRow, investigation_id) is None:
        _not_found()
    query = select(EvidenceRow).where(EvidenceRow.investigation_id == investigation_id)
    if evidence_type:
        query = query.where(EvidenceRow.evidence_type == evidence_type)
    if backend:
        query = query.where(EvidenceRow.source_backend == backend)
    if state:
        query = query.where(EvidenceRow.state == state)
    rows = session.scalars(query.order_by(EvidenceRow.observed_at, EvidenceRow.id).offset(offset).limit(limit)).all()
    return {"items": [{"evidence_id": row.id.split(":", 1)[-1], "evidence_type": row.evidence_type, "source_backend": row.source_backend,
        "adapter_id": row.adapter_id, "adapter_version": row.adapter_version,
        "normalization_version": row.normalization_version,
        "query_interval": {"start": utc_iso(row.query_start), "end": utc_iso(row.query_end)},
        "observed_at": utc_iso(row.observed_at), "state": row.state, "payload": row.normalized_payload,
        "backend_identifiers": row.backend_identifiers, "provenance": row.provenance,
        "schema_version": row.schema_version, "evidence_schema_version": row.schema_version} for row in rows], "limit": limit, "offset": offset}


@router.get("/{investigation_id}/hypotheses")
def get_hypotheses(investigation_id: str, session: Annotated[Session, Depends(get_session)]):
    if session.get(InvestigationRow, investigation_id) is None:
        _not_found()
    rows = session.scalars(select(HypothesisAssessmentRow).where(HypothesisAssessmentRow.investigation_id == investigation_id).order_by(HypothesisAssessmentRow.hypothesis_id)).all()
    return {"items": [{"hypothesis_id": row.hypothesis_id, "hypothesis_set_version": row.hypothesis_set_version, "status": row.status, "score": row.score, "supported_predictions": row.supported_predictions, "contradicted_predictions": row.contradicted_predictions, "missing_predictions": row.missing_predictions, "unavailable_predictions": row.unavailable_predictions, "evidence_references": row.evidence_references, "assessment": row.payload} for row in rows]}


@router.get("/{investigation_id}/events")
def get_events(
    investigation_id: str,
    session: Annotated[Session, Depends(get_session)],
    limit: int = Query(default=100, ge=1, le=500),
    after_sequence: int = Query(default=0, ge=0),
):
    if session.get(InvestigationRow, investigation_id) is None:
        _not_found()
    rows = session.scalars(select(InvestigationEventRow).where(InvestigationEventRow.investigation_id == investigation_id, InvestigationEventRow.sequence > after_sequence).order_by(InvestigationEventRow.sequence).limit(limit)).all()
    return {"items": [{"event_id": row.id, "investigation_id": row.investigation_id, "sequence": row.sequence, "event_type": row.event_type, "timestamp": utc_iso(row.timestamp), "payload": row.payload, "schema_version": row.schema_version} for row in rows], "next_after_sequence": rows[-1].sequence if rows else after_sequence, "limit": limit}


@router.get("/{investigation_id}/decisions")
def get_decisions(investigation_id: str, session: Annotated[Session, Depends(get_session)]):
    if session.get(InvestigationRow, investigation_id) is None:
        _not_found()
    rows = session.scalars(select(PlannerDecisionRow).where(PlannerDecisionRow.investigation_id == investigation_id).order_by(PlannerDecisionRow.decision_timestamp, PlannerDecisionRow.id)).all()
    return {"items": [{"decision": row.decision, "selected_tool": row.selected_tool, "tool_arguments": row.tool_arguments, "policy_result": row.policy_result, "execution_result": row.execution_result, "retry_count": row.retry_count, "timestamp": utc_iso(row.decision_timestamp)} for row in rows]}
