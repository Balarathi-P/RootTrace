"""Bounded provider-backed capability discovery for registered applications."""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from roottrace.config import ProviderConfig
from roottrace.persistence.models import ApplicationRow, CapabilitySnapshotRow, ConfiguredServiceRow, TopologySnapshotRow
from roottrace.providers._jaeger import JaegerTraceAdapter, _attrs_to_dict, _parse_v3_response
from roottrace.providers._opensearch import OpenSearchLogAdapter
from roottrace.providers._prometheus import PrometheusMetricsAdapter
from roottrace.models import EvidenceOutcome, ToolName
from roottrace.tools import QueryMetricsArgs
from roottrace.telemetry import NORMALIZATION_VERSION

UTC = timezone.utc
DISCOVERY_VERSION = "1"
MAX_SERVICES = 100
MAX_TRACE_SAMPLES_PER_SERVICE = 20
MAX_METRIC_METADATA = 500
MAX_MAPPED_INDEXES = 10
MAX_FIELD_DEPTH = 5


def _state(configured: bool, reachable: bool | None, found: bool | None = None) -> str:
    if not configured:
        return "NOT_CONFIGURED"
    if reachable is False:
        return "UNAVAILABLE"
    if reachable is None:
        return "CONFIGURED"
    if found is False:
        return "EMPTY"
    return "AVAILABLE"


def _mapping_fields(value: Any, prefix: str = "", depth: int = 0) -> list[dict[str, str]]:
    if depth > MAX_FIELD_DEPTH or not isinstance(value, dict):
        return []
    found: list[dict[str, str]] = []
    for key, item in list(value.items())[:300]:
        if key == "properties" and isinstance(item, dict):
            found.extend(_mapping_fields(item, prefix, depth + 1))
            continue
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(item, dict) and "type" in item:
            found.append({"name": path, "type": str(item["type"])})
            for sub, definition in (item.get("fields") or {}).items():
                if isinstance(definition, dict):
                    found.append({"name": f"{path}.{sub}", "type": str(definition.get("type", "unknown"))})
        elif isinstance(item, dict):
            found.extend(_mapping_fields(item, path, depth + 1))
        if len(found) >= 500:
            return found[:500]
    return found


def discover_application(session: Session, app: ApplicationRow, config: ProviderConfig,
                         start: datetime | None, end: datetime | None) -> CapabilitySnapshotRow:
    """Probe configured backends independently and persist one immutable snapshot."""
    discovered_at = datetime.now(UTC)
    errors: list[dict[str, Any]] = []
    limitations: list[str] = []
    providers: list[dict[str, Any]] = []
    configured_services = session.scalars(select(ConfiguredServiceRow).where(
        ConfiguredServiceRow.application_id == app.id)).all()
    latest_topology = session.scalar(select(TopologySnapshotRow).where(
        TopologySnapshotRow.application_id == app.id).order_by(TopologySnapshotRow.discovered_at.desc()).limit(1))
    known_services: dict[tuple[str | None, str], dict[str, Any]] = {
        (item.service_namespace, item.service_name): {"service_name": item.service_name,
            "service_namespace": item.service_namespace, "signals": {}}
        for item in configured_services
    }
    if latest_topology:
        for item in latest_topology.services:
            name, namespace = item.get("service_name"), item.get("service_namespace")
            if name:
                known_services.setdefault((namespace, name), {"service_name": name,
                    "service_namespace": namespace, "signals": {}})
    signals: dict[str, dict[str, Any]] = {
        signal: {"state": "NOT_CONFIGURED", "provider": None, "services": [], "measurements": [],
                 "fields": [], "supported_operations": []}
        for signal in ("traces", "metrics", "logs")
    }
    if start and end:
        if start.tzinfo is None or end.tzinfo is None or start >= end:
            raise ValueError("observation interval must be timezone-aware with start before end")

    # Jaeger: bounded service list and bounded traces per service, only in the requested interval.
    if config.jaeger_enabled:
        adapter = JaegerTraceAdapter(config)
        status, body = adapter._get("/jaeger/ui/api/v3/services", {})
        provider = {"name": "jaeger", "state": "AVAILABLE" if status == 200 else ("UNAVAILABLE" if status == 0 else "ERROR"),
                    "http_status": status or None}
        providers.append(provider)
        if status == 200:
            try:
                backend_service_names = json.loads(body).get("services", [])
                if not isinstance(backend_service_names, list):
                    raise ValueError("services is not a list")
                backend_service_names = backend_service_names[:MAX_SERVICES]
                if len(backend_service_names) >= MAX_SERVICES:
                    limitations.append(f"Jaeger service list capped at {MAX_SERVICES} entries")
                trace_count = 0
                attrs_seen: set[str] = set()
                observed_service_names: set[tuple[str | None, str]] = set()
                trace_observations: list[dict[str, Any]] = []
                if start and end:
                    scoped_trace_services = [item for item in known_services.values()
                        if (not app.service_namespace or item.get("service_namespace") == app.service_namespace)
                        ][:MAX_SERVICES]
                    for service in scoped_trace_services:
                        backend_service = service["service_name"]
                        code, raw = adapter._get("/jaeger/ui/api/v3/traces", {
                            "query.serviceName": backend_service,
                            "query.startTimeMin": start.astimezone(UTC).isoformat().replace("+00:00", "Z"),
                            "query.startTimeMax": end.astimezone(UTC).isoformat().replace("+00:00", "Z"),
                            "query.numTraces": MAX_TRACE_SAMPLES_PER_SERVICE,
                        })
                        if code == 404:
                            service["signals"]["traces"] = "EMPTY"
                            trace_observations.append({"service_name": backend_service, "service_namespace": service.get("service_namespace"),
                                "outcome": "empty", "trace_count": 0, "source": "jaeger_http_v3", "query_interval": {"start": start.isoformat(), "end": end.isoformat()}})
                            continue
                        if code != 200:
                            errors.append({"provider": "jaeger", "stage": "trace_sample", "http_status": code})
                            service["signals"]["traces"] = "ERROR"
                            trace_observations.append({"service_name": backend_service, "service_namespace": service.get("service_namespace"),
                                "outcome": "error", "trace_count": 0, "source": "jaeger_http_v3", "query_interval": {"start": start.isoformat(), "end": end.isoformat()}})
                            continue
                        result_sets = _parse_v3_response(raw)
                        matching_count = 0
                        for result in result_sets:
                            result_matches = False
                            for resource_spans in result.get("resourceSpans", []):
                                resource = resource_spans.get("resource") or {}
                                resource_attrs = _attrs_to_dict(resource.get("attributes") or [])
                                name, namespace = resource_attrs.get("service.name"), resource_attrs.get("service.namespace")
                                if not name or (app.service_namespace and namespace != app.service_namespace):
                                    continue
                                observed_service_names.add((namespace, name))
                                result_matches = name == backend_service and namespace == service.get("service_namespace")
                                attrs_seen.update(resource_attrs.keys())
                                for scope in resource_spans.get("scopeSpans", []):
                                    for span in scope.get("spans", []):
                                        attrs_seen.update(_attrs_to_dict(span.get("attributes") or []).keys())
                            if result_matches:
                                matching_count += 1
                        trace_count += matching_count
                        trace_state = "AVAILABLE" if matching_count else "EMPTY"
                        service["signals"]["traces"] = trace_state
                        trace_observations.append({"service_name": backend_service, "service_namespace": service.get("service_namespace"),
                            "outcome": trace_state.lower(), "trace_count": matching_count, "source": "jaeger_http_v3",
                            "query_interval": {"start": start.isoformat(), "end": end.isoformat()}})
                # Preserve verified topology attribution when the interval was not supplied.
                for namespace, name in observed_service_names:
                    known_services.setdefault((namespace, name), {"service_name": name,
                        "service_namespace": namespace, "signals": {}})["signals"]["traces"] = "AVAILABLE"
                trace_outcomes = [item["outcome"] for item in trace_observations]
                trace_state = ("CONFIGURED" if not start else "PARTIALLY_AVAILABLE" if "available" in trace_outcomes and any(x != "available" for x in trace_outcomes)
                    else "AVAILABLE" if "available" in trace_outcomes else "EMPTY" if trace_outcomes and all(x == "empty" for x in trace_outcomes)
                    else "ERROR" if "error" in trace_outcomes else "CONFIGURED")
                signals["traces"].update(state=trace_state,
                    provider="jaeger", supported_operations=["query_traces", "get_dependencies"] if start and trace_observations else [],
                    services=[{"service_name": name, "service_namespace": namespace}
                              for namespace, name in sorted(observed_service_names, key=lambda item: (item[0] or "", item[1]))],
                    service_observations=trace_observations,
                    attributes=sorted(attrs_seen), observation_interval={"start": start.isoformat(), "end": end.isoformat()} if start else None,
                    sampled_trace_count=trace_count)
                if start and not trace_count:
                    limitations.append("No traces matched the requested Jaeger discovery interval")
            except Exception:
                provider["state"] = "ERROR"
                errors.append({"provider": "jaeger", "stage": "discovery", "error": "malformed_or_unexpected_response"})
                signals["traces"].update(state="ERROR", provider="jaeger")
        else:
            errors.append({"provider": "jaeger", "stage": "service_list", "http_status": status or None})
            signals["traces"].update(state=provider["state"], provider="jaeger")

    # Prometheus: bounded metadata plus fixed, typed queries for known app services.
    if config.prometheus_enabled:
        adapter = PrometheusMetricsAdapter(config)
        status, body = adapter._get("/api/v1/metadata", {"limit": MAX_METRIC_METADATA})
        provider = {"name": "prometheus", "state": "AVAILABLE" if status == 200 else ("UNAVAILABLE" if status == 0 else "ERROR"),
                    "http_status": status or None}
        providers.append(provider)
        if status == 200 and isinstance(body, dict) and body.get("status") == "success":
            metric_info: dict[str, Any] = body.get("data") or {}
            if len(metric_info) >= MAX_METRIC_METADATA:
                limitations.append(f"Prometheus metadata capped at {MAX_METRIC_METADATA} metric names")
            known_metric_names = ("traces_span_metrics_duration_milliseconds_bucket", "traces_span_metrics_calls_total")
            measurements = []
            for name in known_metric_names:
                raw = metric_info.get(name)
                if raw:
                    item = raw[0] if isinstance(raw, list) and raw else raw
                    measurements.append({"original_name": name, "description": (item.get("help") or None) if isinstance(item, dict) else None,
                        "unit": (item.get("unit") or None) if isinstance(item, dict) else None,
                        "type": item.get("type") if isinstance(item, dict) else None,
                        "normalization_state": "unmapped", "supported_operations": ["latency_p95_ms", "error_rate"] if name.endswith("calls_total") else ["latency_p95_ms"]})
            scoped_services = [item for item in known_services.values()
                if not app.service_namespace or item.get("service_namespace") == app.service_namespace][:MAX_SERVICES]
            if len(scoped_services) >= MAX_SERVICES:
                limitations.append(f"Prometheus service query scope capped at {MAX_SERVICES} registered or topology-observed services")
            observations: list[dict[str, Any]] = []
            query_outcomes: list[str] = []
            if start and end:
                for service in scoped_services:
                    for operation in ("latency_p95_ms", "error_rate"):
                        result = adapter.query(ToolName.QUERY_METRICS, QueryMetricsArgs(
                            service=service["service_name"], service_namespace=service.get("service_namespace"),
                            start=start, end=end, metric=operation))
                        query_outcomes.append(result.outcome.value)
                        observation = {"service_name": service["service_name"],
                            "service_namespace": service.get("service_namespace"), "operation": operation,
                            "outcome": result.outcome.value, "query_interval": {"start": start.isoformat(), "end": end.isoformat()},
                            "source": "prometheus_typed_query"}
                        if result.records:
                            observation["records"] = [record.model_dump(mode="json") for record in result.records]
                        if result.message:
                            observation["message"] = result.message
                        observations.append(observation)
                        if result.outcome is EvidenceOutcome.OBSERVED:
                            service["signals"]["metrics"] = "AVAILABLE"
                        elif result.outcome is EvidenceOutcome.EMPTY:
                            service["signals"]["metrics"] = "EMPTY"
                        else:
                            service["signals"]["metrics"] = result.outcome.value.upper()
            observed_count = query_outcomes.count(EvidenceOutcome.OBSERVED.value)
            empty_count = query_outcomes.count(EvidenceOutcome.EMPTY.value)
            failures = len(query_outcomes) - observed_count - empty_count
            metric_state = ("CONFIGURED" if not start or not scoped_services else
                "AVAILABLE" if observed_count and not empty_count and not failures else
                "PARTIALLY_AVAILABLE" if observed_count else
                "EMPTY" if empty_count and not failures else "ERROR" if failures else "CONFIGURED")
            supported = sorted({item["operation"] for item in observations if item["outcome"] in
                (EvidenceOutcome.OBSERVED.value, EvidenceOutcome.EMPTY.value)})
            if observed_count:
                for operation in supported:
                    name = ("traces_span_metrics_duration_milliseconds_bucket" if operation == "latency_p95_ms"
                            else "traces_span_metrics_calls_total")
                    if not any(item["original_name"] == name for item in measurements):
                        measurements.append({"original_name": name, "description": None, "unit": None, "type": None,
                            "metadata_source": "RootTrace trusted query template; Prometheus HELP metadata missing" if name not in metric_info else "Prometheus metadata",
                            "normalization_state": "unmapped", "supported_operations": [operation]})
            signals["metrics"].update(state=metric_state, provider="prometheus", measurements=measurements,
                supported_operations=supported, service_label="service_name",
                service_namespace_label="service_namespace" if app.service_namespace else None,
                service_observations=observations)
            if not start:
                limitations.append("No observation interval was supplied; Prometheus series usability was not queried")
            elif not scoped_services:
                limitations.append("No registered or topology-observed service identity exists for scoped Prometheus queries")
            if not metric_info:
                limitations.append("Prometheus exposed no metric metadata entries")
            for name, items in metric_info.items():
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict) and not item.get("help"):
                            limitations.append(f"Prometheus HELP metadata missing for {name}")
                            break
        else:
            errors.append({"provider": "prometheus", "stage": "metadata", "http_status": status or None})
            signals["metrics"].update(state=provider["state"], provider="prometheus")

    # OpenSearch: inspect only the configured otel-logs pattern and its mappings.
    if config.opensearch_enabled:
        adapter = OpenSearchLogAdapter(config)
        pattern = config.log_index_pattern
        status, indexes = adapter._get(f"/_cat/indices/{pattern}?format=json&h=index,health,status,docs.count")
        provider = {"name": "opensearch", "state": "AVAILABLE" if status == 200 else ("UNAVAILABLE" if status == 0 else "ERROR"),
                    "http_status": status or None}
        providers.append(provider)
        if status == 200 and isinstance(indexes, list):
            concrete_indexes = [row.get("index") for row in indexes[:MAX_MAPPED_INDEXES]
                if isinstance(row, dict) and isinstance(row.get("index"), str)
                and re.fullmatch(r"otel-logs[A-Za-z0-9_.-]*", row["index"])]
            if len(indexes) > MAX_MAPPED_INDEXES:
                limitations.append(f"OpenSearch mappings inspected for at most {MAX_MAPPED_INDEXES} concrete indexes")
            mapping_status, mappings = adapter._get(f"/{','.join(concrete_indexes)}/_mapping") if concrete_indexes else (200, {})
            if mapping_status == 200 and isinstance(mappings, dict):
                fields: list[dict[str, str]] = []
                for index_data in list(mappings.values())[:100]:
                    properties = (index_data.get("mappings") or {}).get("properties") or {}
                    fields.extend(_mapping_fields(properties))
                names = {field["name"] for field in fields}
                expected = {"observedTimestamp", "@timestamp", "severity.text", "severity.text.keyword", "severityText", "severity",
                            "body", "message", "resource.service.name", "resource.service.name.keyword", "service.name", "service.name.keyword", "traceId", "spanId"}
                usable = sorted(names & expected)
                timestamp_fields = [field for field in ("observedTimestamp", "@timestamp") if field in names]
                service_fields = [field for field in ("resource.service.name", "resource.service.name.keyword", "service.name", "service.name.keyword") if field in names]
                severity_fields = [field for field in ("severity.text", "severity.text.keyword", "severityText", "severity") if field in names]
                query_supported = bool(timestamp_fields and service_fields and severity_fields)
                state = "AVAILABLE" if indexes and query_supported else "EMPTY" if not indexes else "PARTIALLY_AVAILABLE"
                signals["logs"].update(state=state, provider="opensearch", indexes=[row.get("index") for row in indexes[:100] if isinstance(row, dict)],
                    fields=fields[:500], relevant_fields=usable,
                    supported_operations=["query_logs"] if query_supported else [],
                    query_compatible=query_supported,
                    timestamp_fields=timestamp_fields,
                    service_fields=service_fields,
                    severity_fields=severity_fields,
                    trace_correlation_fields=[field for field in ("traceId", "spanId") if field in names])
                if len(indexes) > 100:
                    limitations.append("OpenSearch index list capped at 100 entries")
                if not query_supported:
                    limitations.append("OpenSearch mappings do not contain all timestamp, service, and severity fields required by the bounded RootTrace log query")
            else:
                provider["state"] = "ERROR" if mapping_status else "UNAVAILABLE"
                signals["logs"].update(state=provider["state"], provider="opensearch")
                errors.append({"provider": "opensearch", "stage": "mapping", "http_status": mapping_status or None})
        else:
            provider["state"] = "ERROR" if status else "UNAVAILABLE"
            signals["logs"].update(state=provider["state"], provider="opensearch")
            errors.append({"provider": "opensearch", "stage": "index_list", "http_status": status or None})

    # Respect application signal selection, while retaining the provider facts and stating disabled scope.
    for signal in ("traces", "metrics", "logs"):
        if signal not in app.enabled_signals and signals[signal]["state"] not in ("NOT_CONFIGURED", "UNAVAILABLE", "ERROR"):
            signals[signal]["application_state"] = signals[signal]["state"]
            signals[signal]["state"] = "NOT_CONFIGURED"
            signals[signal]["limitations"] = ["Signal is disabled for this application"]
    for entry in known_services.values():
        for signal in ("traces", "metrics", "logs"):
            current = signals[signal]["state"]
            default_service_state = ("NOT_CONFIGURED" if signal not in app.enabled_signals or current == "NOT_CONFIGURED"
                else "UNAVAILABLE" if current == "UNAVAILABLE" else "ERROR" if current == "ERROR"
                else "EMPTY" if current == "EMPTY" else "CONFIGURED")
            entry["signals"].setdefault(signal, default_service_state)
    completeness = "complete" if not errors and all(p["state"] != "ERROR" for p in providers) else "partial" if any(p["state"] == "AVAILABLE" for p in providers) else "failed"
    snapshot = CapabilitySnapshotRow(id=str(uuid.uuid4()), application_id=app.id, discovered_at=discovered_at,
        discovery_version=DISCOVERY_VERSION, normalization_version=NORMALIZATION_VERSION,
        observation_start=start.astimezone(UTC) if start else None, observation_end=end.astimezone(UTC) if end else None,
        completeness=completeness, capabilities={"application_id": app.id, "environment": app.environment,
            "service_namespace": app.service_namespace, "signals": signals,
            "services": list(known_services.values()), "capability_states": ["NOT_CONFIGURED", "CONFIGURED", "AVAILABLE", "PARTIALLY_AVAILABLE", "EMPTY", "UNAVAILABLE", "ERROR"]},
        providers=providers, errors=errors, limitations=sorted(set(limitations)))
    session.add(snapshot)
    session.flush()
    return snapshot


def serialize_snapshot(row: CapabilitySnapshotRow) -> dict[str, Any]:
    def iso(value):
        return value.astimezone(UTC).isoformat().replace("+00:00", "Z") if value else None
    return {"snapshot_id": row.id, "application_id": row.application_id, "discovered_at": iso(row.discovered_at),
        "discovery_version": row.discovery_version, "normalization_version": row.normalization_version,
        "observation_interval": {"start": iso(row.observation_start), "end": iso(row.observation_end)} if row.observation_start else None,
        "completeness": row.completeness, "providers": row.providers, "capabilities": row.capabilities,
        "errors": row.errors, "limitations": row.limitations}


__all__ = ["DISCOVERY_VERSION", "discover_application", "serialize_snapshot"]
