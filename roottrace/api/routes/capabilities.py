from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from roottrace.api.dependencies import get_session
from roottrace.capability_discovery import discover_application, serialize_snapshot
from roottrace.config import ProviderConfig
from roottrace.persistence.models import ApplicationRow, CapabilitySnapshotRow

router = APIRouter(prefix="/applications/{app_id}/capabilities", tags=["capabilities"])


class DiscoverCapabilitiesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: datetime | None = None
    end: datetime | None = None

    def validate_interval(self):
        if (self.start is None) != (self.end is None):
            raise ValueError("start and end must be supplied together")
        if self.start is not None and (self.start.tzinfo is None or self.end.tzinfo is None or self.start >= self.end):
            raise ValueError("interval must be timezone-aware with start before end")


def _app(session: Session, app_id: str) -> ApplicationRow:
    app = session.get(ApplicationRow, app_id)
    if app is None:
        raise HTTPException(404, detail={"code": "application_not_found", "message": "Application was not found."})
    return app


@router.post("/discover")
def discover(app_id: str, payload: DiscoverCapabilitiesRequest, session: Annotated[Session, Depends(get_session)]):
    try:
        payload.validate_interval()
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "invalid_interval", "message": str(exc)}) from exc
    app = _app(session, app_id)
    if not app.active:
        raise HTTPException(409, detail={"code": "application_inactive", "message": "Activate the application before capability discovery."})
    try:
        config = ProviderConfig.for_ref(app.provider_config_ref)
        row = discover_application(session, app, config, payload.start, payload.end)
        session.commit()
        session.refresh(row)
        return serialize_snapshot(row)
    except ValueError as exc:
        session.rollback()
        raise HTTPException(422, detail={"code": "invalid_provider_configuration", "message": str(exc)}) from exc


@router.get("")
def latest(app_id: str, session: Annotated[Session, Depends(get_session)]):
    _app(session, app_id)
    row = session.scalar(select(CapabilitySnapshotRow).where(CapabilitySnapshotRow.application_id == app_id)
        .order_by(CapabilitySnapshotRow.discovered_at.desc()).limit(1))
    if row is None:
        raise HTTPException(404, detail={"code": "capabilities_not_discovered", "message": "No capability snapshot has been discovered."})
    return serialize_snapshot(row)


@router.get("/snapshots")
def history(app_id: str, session: Annotated[Session, Depends(get_session)]):
    _app(session, app_id)
    rows = session.scalars(select(CapabilitySnapshotRow).where(CapabilitySnapshotRow.application_id == app_id)
        .order_by(CapabilitySnapshotRow.discovered_at.desc()).limit(100)).all()
    return {"items": [serialize_snapshot(row) for row in rows]}


@router.get("/snapshots/{snapshot_id}")
def get_snapshot(app_id: str, snapshot_id: str, session: Annotated[Session, Depends(get_session)]):
    _app(session, app_id)
    row = session.scalar(select(CapabilitySnapshotRow).where(CapabilitySnapshotRow.id == snapshot_id,
        CapabilitySnapshotRow.application_id == app_id))
    if row is None:
        raise HTTPException(404, detail={"code": "capability_snapshot_not_found", "message": "Capability snapshot was not found for this application."})
    return serialize_snapshot(row)

