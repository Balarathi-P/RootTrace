from __future__ import annotations

from datetime import datetime, timezone
import logging
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from roottrace.api.dependencies import get_session
from roottrace.api.schemas import DiagnosisCreate, SnapshotCreate
from roottrace.diagnosis.engine import ALGORITHM_VERSION, diagnose
from roottrace.diagnosis.analysis import ANALYSIS_VERSION
from roottrace.diagnosis.snapshot import SnapshotError, create_snapshot, serialize_snapshot, verify_snapshot
from roottrace.persistence.models import DiagnosisRunRow, EvidenceSnapshotRow, InvestigationRow
from roottrace.services.execution_service import ExecutionService

router = APIRouter(tags=["diagnosis"])
UTC = timezone.utc
log = logging.getLogger(__name__)


def _snapshot_or_404(session: Session, snapshot_id: str) -> EvidenceSnapshotRow:
    row = session.get(EvidenceSnapshotRow, snapshot_id)
    if row is None:
        raise HTTPException(status_code=404, detail={"code": "snapshot_not_found", "message": "Evidence snapshot was not found."})
    return row


@router.post("/investigations/{investigation_id}/snapshots", status_code=201)
def post_snapshot(investigation_id: str, payload: SnapshotCreate, session: Annotated[Session, Depends(get_session)]):
    investigation = session.get(InvestigationRow, investigation_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail={"code": "investigation_not_found", "message": "Investigation was not found."})
    if payload.application_id and payload.application_id != investigation.application_id:
        raise HTTPException(status_code=404, detail={"code": "application_scope_mismatch", "message": "Investigation does not belong to the requested application."})
    try:
        row = create_snapshot(session, investigation_id)
        ExecutionService._append_event_session(session, investigation_id, "evidence_snapshot_created",
            {"snapshot_id": row.id, "content_hash": row.content_hash,
             "evidence_count": len(row.manifest.get("evidence_references", []))})
        session.commit()
    except SnapshotError as exc:
        session.rollback()
        if investigation.status == "completed":
            ExecutionService._append_event_session(session, investigation_id, "evidence_snapshot_failed", {"error_code": exc.code})
            session.commit()
        status = 404 if exc.code == "investigation_not_found" else (409 if exc.code == "investigation_not_completed" else 422)
        raise HTTPException(status_code=status, detail={"code": exc.code, "message": str(exc)}) from exc
    return {**serialize_snapshot(row), "integrity": "VALID"}


@router.get("/snapshots/{snapshot_id}")
def get_snapshot(snapshot_id: str, session: Annotated[Session, Depends(get_session)]):
    row = _snapshot_or_404(session, snapshot_id)
    integrity = verify_snapshot(session, row)
    return {**serialize_snapshot(row), "integrity": integrity["status"], "integrity_reason": integrity["reason"]}


@router.post("/snapshots/{snapshot_id}/verify")
def verify_snapshot_endpoint(snapshot_id: str, session: Annotated[Session, Depends(get_session)]):
    row = _snapshot_or_404(session, snapshot_id)
    result = verify_snapshot(session, row)
    result.pop("evidence_rows", None)
    return {"snapshot_id": snapshot_id, **result}


def _run_json(row: DiagnosisRunRow) -> dict:
    return {"diagnosis_id": row.id, "investigation_id": row.investigation_id,
        "snapshot_id": row.snapshot_id, "snapshot_hash": row.snapshot_hash,
        "created_at": row.created_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "status": row.status, "incident_category": row.incident_category,
        "analysis_version": row.analysis_version, "algorithm_version": row.algorithm_version,
        "diagnosis_status": row.diagnosis_status, "data_sufficiency": row.data_sufficiency,
        "error_code": row.error_code, "result": row.result}


def _persist_failed_run(session: Session, investigation_id: str, snapshot: EvidenceSnapshotRow,
                        incident_category: str, code: str, explanation: str, integrity_status: str = "UNVERIFIABLE",
                        details: dict | None = None) -> DiagnosisRunRow:
    row = DiagnosisRunRow(id=str(uuid4()), investigation_id=investigation_id, snapshot_id=snapshot.id,
        snapshot_hash=snapshot.content_hash, created_at=datetime.now(UTC), status="failed",
        incident_category=incident_category, analysis_version=ANALYSIS_VERSION,
        algorithm_version=ALGORITHM_VERSION, diagnosis_status="UNEXPLAINED",
        data_sufficiency=integrity_status, error_code=code,
        result={"explanation": explanation, "integrity_status": integrity_status, **(details or {})})
    session.add(row)
    ExecutionService._append_event_session(session, investigation_id, "diagnosis_failed",
        {"diagnosis_id": row.id, "snapshot_id": snapshot.id, "error_code": code,
         "integrity_status": integrity_status})
    session.commit()
    return row


@router.post("/investigations/{investigation_id}/diagnoses", status_code=201)
def post_diagnosis(investigation_id: str, payload: DiagnosisCreate, session: Annotated[Session, Depends(get_session)]):
    investigation = session.get(InvestigationRow, investigation_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail={"code": "investigation_not_found", "message": "Investigation was not found."})
    if investigation.status != "completed":
        raise HTTPException(status_code=409, detail={"code": "investigation_not_completed", "message": "Diagnosis requires a completed investigation."})
    if investigation.window_start is None or investigation.window_end is None or investigation.window_start >= investigation.window_end:
        raise HTTPException(status_code=422, detail={"code": "invalid_investigation_interval", "message": "Investigation interval is invalid."})
    snapshot = _snapshot_or_404(session, payload.snapshot_id)
    if snapshot.investigation_id != investigation_id or snapshot.application_id != investigation.application_id:
        raise HTTPException(status_code=409, detail={"code": "snapshot_scope_mismatch", "message": "Snapshot does not belong to this investigation and application."})
    if snapshot.window_start != investigation.window_start or snapshot.window_end != investigation.window_end:
        raise HTTPException(status_code=409, detail={"code": "snapshot_interval_mismatch", "message": "Snapshot interval differs from the investigation interval."})
    integrity = verify_snapshot(session, snapshot)
    if integrity["status"] != "VALID":
        failed = _persist_failed_run(session, investigation_id, snapshot, payload.incident_category,
            "snapshot_integrity_failed", "Diagnosis was refused because the frozen evidence snapshot failed integrity verification.",
            integrity["status"], {"missing_evidence_ids": integrity.get("missing_evidence_ids", [])})
        raise HTTPException(status_code=409, detail={"code": "snapshot_integrity_failed", "message": f"Diagnosis refused because snapshot integrity is {integrity['status']}.", "fields": {"integrity": integrity["status"], "diagnosis_id": failed.id}})
    try:
        result = diagnose(session, snapshot, payload.incident_category)
    except ValueError as exc:
        failed = _persist_failed_run(session, investigation_id, snapshot, payload.incident_category,
            "diagnosis_input_invalid", "Diagnosis could not be computed from the snapshot.")
        raise HTTPException(status_code=422, detail={"code": "diagnosis_input_invalid", "message": "Diagnosis could not be computed from the snapshot.", "fields": {"diagnosis_id": failed.id}}) from exc
    except Exception as exc:
        log.exception("Diagnosis computation failed for investigation %s", investigation_id)
        failed = _persist_failed_run(session, investigation_id, snapshot, payload.incident_category,
            "diagnosis_failed", "Diagnosis failed during deterministic analysis.")
        raise HTTPException(status_code=500, detail={"code": "diagnosis_failed", "message": "Diagnosis failed during deterministic analysis.", "fields": {"diagnosis_id": failed.id}}) from exc
    row = DiagnosisRunRow(id=str(uuid4()), investigation_id=investigation_id,
        snapshot_id=snapshot.id, snapshot_hash=snapshot.content_hash, created_at=datetime.now(UTC),
        status="completed", incident_category=payload.incident_category,
        analysis_version=result["analysis_version"], algorithm_version=result["algorithm_version"],
        diagnosis_status=result["diagnosis_status"], data_sufficiency=result["data_sufficiency"]["status"],
        result=result, error_code=None)
    session.add(row)
    ExecutionService._append_event_session(session, investigation_id, "diagnosis_completed",
        {"diagnosis_id": row.id, "snapshot_id": snapshot.id, "snapshot_hash": snapshot.content_hash,
         "incident_category": payload.incident_category, "diagnosis_status": result["diagnosis_status"],
         "data_sufficiency": result["data_sufficiency"]["status"]})
    session.commit()
    return _run_json(row)


@router.get("/diagnoses/{diagnosis_id}")
def get_diagnosis(diagnosis_id: str, session: Annotated[Session, Depends(get_session)]):
    row = session.get(DiagnosisRunRow, diagnosis_id)
    if row is None:
        raise HTTPException(status_code=404, detail={"code": "diagnosis_not_found", "message": "Diagnosis run was not found."})
    return _run_json(row)


@router.get("/diagnoses/{diagnosis_id}/status")
def get_diagnosis_status(diagnosis_id: str, session: Annotated[Session, Depends(get_session)]):
    row = session.get(DiagnosisRunRow, diagnosis_id)
    if row is None:
        raise HTTPException(status_code=404, detail={"code": "diagnosis_not_found", "message": "Diagnosis run was not found."})
    return {"diagnosis_id": row.id, "investigation_id": row.investigation_id,
        "snapshot_id": row.snapshot_id, "status": row.status,
        "diagnosis_status": row.diagnosis_status, "data_sufficiency": row.data_sufficiency,
        "error_code": row.error_code}


@router.get("/diagnoses/{diagnosis_id}/ledger")
def get_diagnosis_ledger(diagnosis_id: str, session: Annotated[Session, Depends(get_session)]):
    row = session.get(DiagnosisRunRow, diagnosis_id)
    if row is None:
        raise HTTPException(status_code=404, detail={"code": "diagnosis_not_found", "message": "Diagnosis run was not found."})
    return {"diagnosis_id": row.id, "snapshot_id": row.snapshot_id,
        "candidates": row.result.get("ranked_candidates", [])}
