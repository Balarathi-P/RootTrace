from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from roottrace.api.dependencies import get_session
from roottrace.api.schemas import utc_iso
from roottrace.config import ProviderConfig
from roottrace.persistence.models import ApplicationRow, ConfiguredServiceRow, TopologySnapshotRow
from roottrace.providers._jaeger import JaegerTraceAdapter, _attrs_to_dict, _extract_dependencies, _ns_to_iso, _parse_v3_response

router = APIRouter(prefix="/applications", tags=["applications"])
UTC = timezone.utc

class AppCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    environment: str | None = Field(default=None, max_length=40)
    service_namespace: str | None = Field(default=None, max_length=200)
    provider_config_ref: str = Field(default="default", min_length=1, max_length=40, pattern=r"^[A-Za-z0-9_-]+$")
    enabled_signals: list[str] = Field(default_factory=lambda: ["traces", "metrics", "logs"], max_length=3)

class AppResponse(BaseModel):
    application_id: str
    name: str
    description: str | None
    environment: str | None
    service_namespace: str | None
    provider_config_ref: str
    enabled_signals: list[str]
    active: bool
    created_at: str
    updated_at: str

class AppListResponse(BaseModel):
    items: list[AppResponse]

class ServiceResponse(BaseModel):
    service_id: str
    service_name: str
    service_namespace: str | None = None
    description: str | None = None
    owner: str | None = None

class ServiceListResponse(BaseModel):
    configured: list[ServiceResponse]

class TopologyResponse(BaseModel):
    snapshot_id: str
    application_id: str
    discovered_at: str
    query_interval: dict[str, str]
    source_provider: str
    completeness: str
    services: list[dict[str, Any]]
    dependencies: list[dict[str, Any]]
    errors: list[dict[str, Any]]
    provenance: dict[str, Any]

class TopologyListResponse(BaseModel):
    items: list[TopologyResponse]

class ServiceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service_name: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_.-]+$")
    service_namespace: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    owner: str | None = Field(default=None, max_length=200)

class DiscoverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: datetime
    end: datetime
    def valid(self):
        if self.start.tzinfo is None or self.end.tzinfo is None or self.start >= self.end:
            raise ValueError("discovery interval must be timezone-aware with start before end")

def _app(row: ApplicationRow) -> dict[str, Any]:
    return {"application_id": row.id, "name": row.name, "description": row.description, "environment": row.environment,
            "service_namespace": row.service_namespace, "provider_config_ref": row.provider_config_ref,
            "enabled_signals": row.enabled_signals, "active": row.active,
            "created_at": utc_iso(row.created_at), "updated_at": utc_iso(row.updated_at)}

def _get_app(session: Session, app_id: str) -> ApplicationRow:
    row = session.get(ApplicationRow, app_id)
    if row is None:
        raise HTTPException(404, detail={"code":"application_not_found", "message":"Application was not found."})
    return row

@router.post("", response_model=AppResponse)
def create_application(payload: AppCreate, session: Annotated[Session, Depends(get_session)]):
    if any(signal not in {"traces", "metrics", "logs"} for signal in payload.enabled_signals):
        raise HTTPException(422, detail={"code":"invalid_signal", "message":"Enabled signals must be traces, metrics, or logs."})
    try:
        config = ProviderConfig.for_ref(payload.provider_config_ref)
    except ValueError as exc:
        raise HTTPException(422, detail={"code":"invalid_provider_ref", "message":str(exc)}) from exc
    if payload.provider_config_ref != "default" and not config.any_real_provider:
        raise HTTPException(status_code=422, detail={"code":"provider_profile_unconfigured", "message":"The named provider profile has no configured telemetry backends."})
    now = datetime.now(UTC)
    row = ApplicationRow(id=str(uuid.uuid4()), name=payload.name, description=payload.description, environment=payload.environment,
        service_namespace=payload.service_namespace, provider_config_ref=payload.provider_config_ref,
        enabled_signals=payload.enabled_signals, active=True, created_at=now, updated_at=now)
    session.add(row); session.commit(); session.refresh(row)
    return _app(row)

@router.get("", response_model=AppListResponse)
def list_applications(session: Annotated[Session, Depends(get_session)]):
    return {"items": [_app(row) for row in session.scalars(select(ApplicationRow).order_by(ApplicationRow.created_at)).all()]}

@router.get("/{app_id}", response_model=AppResponse)
def get_application(app_id: str, session: Annotated[Session, Depends(get_session)]):
    return _app(_get_app(session, app_id))

@router.patch("/{app_id}/active", response_model=AppResponse)
def set_active(app_id: str, active: bool, session: Annotated[Session, Depends(get_session)]):
    row = _get_app(session, app_id); row.active = active; row.updated_at = datetime.now(UTC); session.commit()
    return _app(row)

@router.post("/{app_id}/services", response_model=ServiceResponse)
def add_service(app_id: str, payload: ServiceCreate, session: Annotated[Session, Depends(get_session)]):
    app = _get_app(session, app_id)
    rows = session.scalars(select(ConfiguredServiceRow).where(ConfiguredServiceRow.application_id == app_id)).all()
    if any(r.service_name == payload.service_name and r.service_namespace == payload.service_namespace for r in rows):
        raise HTTPException(409, detail={"code":"duplicate_service", "message":"This service identity is already configured."})
    row = ConfiguredServiceRow(id=str(uuid.uuid4()), application_id=app_id, **payload.model_dump())
    app.updated_at = datetime.now(UTC)
    session.add(row); session.commit()
    return {"service_id": row.id, **payload.model_dump()}

@router.get("/{app_id}/services", response_model=ServiceListResponse)
def get_services(app_id: str, session: Annotated[Session, Depends(get_session)]):
    _get_app(session, app_id)
    rows = session.scalars(select(ConfiguredServiceRow).where(ConfiguredServiceRow.application_id == app_id).order_by(ConfiguredServiceRow.service_name)).all()
    return {"configured": [{"service_id":r.id,"service_name":r.service_name,"service_namespace":r.service_namespace,"description":r.description,"owner":r.owner} for r in rows]}

@router.post("/{app_id}/discover", response_model=TopologyResponse)
def discover(app_id: str, payload: DiscoverRequest, session: Annotated[Session, Depends(get_session)]):
    payload.valid()
    app = _get_app(session, app_id)
    if not app.active:
        raise HTTPException(409, detail={"code":"application_inactive", "message":"Activate the application before discovering topology."})
    config = ProviderConfig.for_ref(app.provider_config_ref)
    if not config.jaeger_enabled:
        raise HTTPException(503, detail={"code":"provider_unavailable", "message":"Jaeger is not configured for this application."})
    adapter = JaegerTraceAdapter(config)
    status, text = adapter._get("/jaeger/ui/api/v3/services", {})
    services: dict[str, dict[str, Any]] = {}
    dependencies: dict[tuple[str,str], dict[str,Any]] = {}
    errors: list[dict[str,Any]] = []
    if status != 200:
        errors.append({"source":"jaeger","stage":"service_list","http_status":status})
    else:
        import json
        try: names = json.loads(text).get("services", [])
        except Exception: names = []; errors.append({"source":"jaeger","stage":"service_list","error":"malformed_response"})
        if len(names) > 200:
            names = names[:200]; errors.append({"source":"jaeger","stage":"service_list","error":"service_cap_reached","limit":200})
        for service in names:
            params = {"query.serviceName":service,"query.startTimeMin":payload.start.astimezone(UTC).isoformat().replace("+00:00","Z"),
                      "query.startTimeMax":payload.end.astimezone(UTC).isoformat().replace("+00:00","Z"),"query.numTraces":200}
            code, body = adapter._get("/jaeger/ui/api/v3/traces", params)
            if code == 404: continue
            if code != 200:
                errors.append({"source":"jaeger","stage":"traces","service_name":service,"http_status":code}); continue
            results = _parse_v3_response(body)
            if len(results) >= 200:
                errors.append({"source":"jaeger","stage":"traces","service_name":service,"error":"trace_cap_reached","limit":200})
            for result in results:
                for rs in result.get("resourceSpans", []):
                    attrs = _attrs_to_dict((rs.get("resource") or {}).get("attributes") or [])
                    name = attrs.get("service.name")
                    namespace = attrs.get("service.namespace")
                    if not name or (app.service_namespace and namespace != app.service_namespace): continue
                    entry = services.setdefault(f"{namespace or ''}|{name}", {"application_id":app_id,"service_name":name,"service_namespace":namespace,
                        "service_version":attrs.get("service.version"),"attributes":attrs,"span_count":0,"first_observed_at":None,"last_observed_at":None,
                        "source_provider":"jaeger","backend_service_name":service})
                    for ss in rs.get("scopeSpans",[]):
                        for span in ss.get("spans",[]):
                            observed = _ns_to_iso(span.get("startTimeUnixNano"))
                            if observed is None: continue
                            moment = datetime.fromisoformat(observed)
                            if not payload.start.astimezone(UTC) <= moment < payload.end.astimezone(UTC): continue
                            entry["span_count"] += 1
                            entry["first_observed_at"] = min(entry["first_observed_at"], observed) if entry["first_observed_at"] else observed
                            entry["last_observed_at"] = max(entry["last_observed_at"], observed) if entry["last_observed_at"] else observed
                deps, _ = _extract_dependencies(result, payload.start, payload.end, service)
                for dep in deps:
                    source = next((x for x in services.values() if x["service_name"] == dep["source"] and x["service_namespace"] == dep.get("source_namespace")), None)
                    dest = next((x for x in services.values() if x["service_name"] == dep["destination"] and x["service_namespace"] == dep.get("destination_namespace")), None)
                    if source is None or dest is None: continue
                    key=(source["service_namespace"] or "", source["service_name"],dest["service_namespace"] or "",dest["service_name"])
                    edge=dependencies.setdefault(key,{"application_id":app_id,"source":{"service_name":source["service_name"],"service_namespace":source["service_namespace"]},
                        "destination":{"service_name":dest["service_name"],"service_namespace":dest["service_namespace"]},"observations":[],"source_provider":"jaeger"})
                    edge["observations"].append({"trace_id":dep["trace_id"],"parent_span_id":dep["parent_span_id"],"span_id":dep["span_id"],"observed_at":dep["start_time"]})
    for item in services.values(): item["observation_interval"]={"start":utc_iso(payload.start),"end":utc_iso(payload.end)}
    edges=[]
    for edge in dependencies.values():
        edge["observation_count"]=len(edge["observations"]); edge["observation_interval"]={"start":utc_iso(payload.start),"end":utc_iso(payload.end)}; edges.append(edge)
    snapshot=TopologySnapshotRow(id=str(uuid.uuid4()),application_id=app_id,discovered_at=datetime.now(UTC),query_start=payload.start.astimezone(UTC),query_end=payload.end.astimezone(UTC),
        source_provider="jaeger",completeness="complete" if not errors else "partial",services=list(services.values()),dependencies=edges,errors=errors,
        provenance={"endpoint":"/jaeger/ui/api/v3/services and /jaeger/ui/api/v3/traces","service_names":names if status==200 else [],"query_interval":{"start":utc_iso(payload.start),"end":utc_iso(payload.end)}})
    session.add(snapshot); session.commit()
    return _snapshot(snapshot)

def _snapshot(row: TopologySnapshotRow):
    return {"snapshot_id":row.id,"application_id":row.application_id,"discovered_at":utc_iso(row.discovered_at),"query_interval":{"start":utc_iso(row.query_start),"end":utc_iso(row.query_end)},
        "source_provider":row.source_provider,"completeness":row.completeness,"services":row.services,"dependencies":row.dependencies,"errors":row.errors,"provenance":row.provenance}

@router.get("/{app_id}/topology/snapshots", response_model=TopologyListResponse)
def snapshots(app_id: str, session: Annotated[Session, Depends(get_session)]):
    _get_app(session, app_id)
    rows=session.scalars(select(TopologySnapshotRow).where(TopologySnapshotRow.application_id==app_id).order_by(TopologySnapshotRow.discovered_at.desc())).all()
    return {"items":[_snapshot(row) for row in rows]}

@router.get("/{app_id}/topology", response_model=TopologyResponse)
def latest_topology(app_id: str, session: Annotated[Session, Depends(get_session)]):
    _get_app(session, app_id)
    row=session.scalar(select(TopologySnapshotRow).where(TopologySnapshotRow.application_id==app_id).order_by(TopologySnapshotRow.discovered_at.desc()).limit(1))
    if row is None: raise HTTPException(404, detail={"code":"topology_not_found","message":"No topology snapshot has been discovered."})
    return _snapshot(row)
