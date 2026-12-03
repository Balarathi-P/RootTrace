from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from decimal import Decimal
from enum import Enum
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from roottrace.persistence.models import EvidenceRow, EvidenceSnapshotRow, InvestigationRow

SNAPSHOT_FORMAT_VERSION = "1"
UTC = timezone.utc


def _time(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _canonical_value(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return _canonical_value(value.model_dump(mode="json"))
    if isinstance(value, Enum):
        return _canonical_value(value.value)
    if isinstance(value, datetime):
        return _time(value)
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("non-finite Decimal cannot be canonicalized")
        return str(value)
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite float cannot be canonicalized")
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("canonical JSON object keys must be strings")
        return {key: _canonical_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"unsupported canonical value: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """RootTrace canonical JSON v1: UTC datetimes, finite numbers, sorted keys."""
    return json.dumps(_canonical_value(value), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _row_content(row: EvidenceRow) -> dict[str, Any]:
    return {
        "evidence_id": row.id,
        "evidence_type": row.evidence_type,
        "provider": row.source_backend,
        "adapter_id": row.adapter_id,
        "adapter_version": row.adapter_version,
        "normalization_version": row.normalization_version,
        "evidence_schema_version": row.schema_version,
        "outcome": row.state,
        "query_interval": {"start": _time(row.query_start), "end": _time(row.query_end)},
        "observed_at": _time(row.observed_at),
        "backend_identifiers": row.backend_identifiers,
        "provenance": row.provenance,
        "payload": row.normalized_payload,
    }


def _manifest(investigation: InvestigationRow, evidence_rows: list[EvidenceRow]) -> dict[str, Any]:
    ordered = sorted(evidence_rows, key=lambda row: row.id)
    return {
        "format_version": SNAPSHOT_FORMAT_VERSION,
        "investigation_id": investigation.id,
        "application_id": investigation.application_id,
        "investigation_interval": {"start": _time(investigation.window_start), "end": _time(investigation.window_end)},
        "evidence_references": [
            {"evidence_id": row.id, "evidence_type": row.evidence_type,
             "evidence_schema_version": row.schema_version,
             "envelope_schema_versions": sorted({
                 item.get("schema_version") for item in (row.normalized_payload or {}).get("records", [])
                 if isinstance(item, dict) and isinstance(item.get("schema_version"), int)
             }),
             "payload_schema_versions": sorted({
                 item.get("record", {}).get("payload_schema_version")
                 for item in (row.normalized_payload or {}).get("records", [])
                 if isinstance(item, dict) and isinstance(item.get("record"), dict)
                 and isinstance(item["record"].get("payload_schema_version"), int)
             }),
             "provider": row.source_backend, "adapter_id": row.adapter_id,
             "adapter_version": row.adapter_version,
             "normalization_version": row.normalization_version,
             "outcome": row.state,
             "query_arguments": (row.normalized_payload or {}).get("arguments"),
             "query_interval": {"start": _time(row.query_start), "end": _time(row.query_end)}}
            for row in ordered
        ],
    }


def _content_hash(manifest: dict[str, Any], evidence_rows: list[EvidenceRow]) -> str:
    content = {"manifest": manifest, "evidence_content": [_row_content(row) for row in sorted(evidence_rows, key=lambda row: row.id)]}
    return hashlib.sha256(canonical_json(content).encode("utf-8")).hexdigest()


class SnapshotError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def create_snapshot(session: Session, investigation_id: str) -> EvidenceSnapshotRow:
    investigation = session.get(InvestigationRow, investigation_id)
    if investigation is None:
        raise SnapshotError("investigation_not_found", "Investigation was not found.")
    if investigation.status != "completed":
        raise SnapshotError("investigation_not_completed", "Only completed investigations can be snapshotted.")
    start, end = investigation.window_start, investigation.window_end
    if start is None or end is None or start >= end:
        raise SnapshotError("invalid_investigation_interval", "Investigation interval is invalid.")
    records = list(session.scalars(select(EvidenceRow).where(EvidenceRow.investigation_id == investigation_id).order_by(EvidenceRow.id)).all())
    manifest = _manifest(investigation, records)
    try:
        digest = _content_hash(manifest, records)
        canonical_json(manifest)
    except (TypeError, ValueError) as exc:
        raise SnapshotError("snapshot_unverifiable", "Evidence contains values that cannot be safely canonicalized.") from exc
    snapshot = EvidenceSnapshotRow(
        id=str(uuid4()), investigation_id=investigation.id, application_id=investigation.application_id,
        window_start=start, window_end=end, created_at=datetime.now(UTC),
        format_version=SNAPSHOT_FORMAT_VERSION, manifest=manifest, content_hash=digest,
    )
    session.add(snapshot)
    session.flush()
    return snapshot


def verify_snapshot(session: Session, snapshot: EvidenceSnapshotRow) -> dict[str, Any]:
    manifest = snapshot.manifest
    if snapshot.format_version != SNAPSHOT_FORMAT_VERSION or not isinstance(manifest, dict):
        return {"status": "UNVERIFIABLE", "reason": "Unsupported snapshot format or malformed manifest.", "evidence_rows": []}
    refs = manifest.get("evidence_references")
    if not isinstance(refs, list) or any(not isinstance(ref, dict) or not isinstance(ref.get("evidence_id"), str) for ref in refs):
        return {"status": "UNVERIFIABLE", "reason": "Snapshot evidence reference list is malformed.", "evidence_rows": []}
    ids = [ref["evidence_id"] for ref in refs]
    if len(ids) != len(set(ids)):
        return {"status": "UNVERIFIABLE", "reason": "Snapshot contains duplicate evidence references.", "evidence_rows": []}
    rows = list(session.scalars(select(EvidenceRow).where(EvidenceRow.id.in_(ids)).order_by(EvidenceRow.id)).all()) if ids else []
    by_id = {row.id: row for row in rows}
    missing = sorted(set(ids) - set(by_id))
    if missing:
        return {"status": "MISSING_EVIDENCE", "reason": "One or more referenced evidence records are missing.", "missing_evidence_ids": missing, "evidence_rows": rows}
    if any(row.investigation_id != snapshot.investigation_id for row in rows):
        return {"status": "INVALID", "reason": "Snapshot references evidence outside its investigation.", "evidence_rows": rows}
    if manifest.get("investigation_id") != snapshot.investigation_id or manifest.get("application_id") != snapshot.application_id:
        return {"status": "INVALID", "reason": "Snapshot ownership metadata does not match the persisted snapshot.", "evidence_rows": rows}
    interval = manifest.get("investigation_interval") or {}
    if interval.get("start") != _time(snapshot.window_start) or interval.get("end") != _time(snapshot.window_end):
        return {"status": "INVALID", "reason": "Snapshot interval metadata does not match the persisted snapshot.", "evidence_rows": rows}
    try:
        actual = _content_hash(manifest, rows)
    except (TypeError, ValueError):
        return {"status": "UNVERIFIABLE", "reason": "Snapshot evidence contains unsupported canonical values.", "evidence_rows": rows}
    if actual != snapshot.content_hash:
        return {"status": "INVALID", "reason": "Snapshot content hash does not match its evidence content.", "evidence_rows": rows, "computed_hash": actual}
    return {"status": "VALID", "reason": "Snapshot integrity verified.", "evidence_rows": rows, "computed_hash": actual}


def serialize_snapshot(row: EvidenceSnapshotRow) -> dict[str, Any]:
    return {"snapshot_id": row.id, "investigation_id": row.investigation_id,
        "application_id": row.application_id, "investigation_interval": {
            "start": _time(row.window_start), "end": _time(row.window_end)},
        "created_at": _time(row.created_at), "format_version": row.format_version,
        "content_hash": row.content_hash, "manifest": row.manifest}
