from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from roottrace.models import EvidenceOutcome, EvidenceRequirement, IncidentContext, ToolName
from roottrace.telemetry import (
    DependencyPayload, LogPayload, MetricPayload, NORMALIZATION_VERSION, SpanPayload, TelemetryEnvelope,
    datetime_to_epoch_nanoseconds, datetime_to_utc, normalize_timestamp,
)
from roottrace.telemetry import (
    DependencyPayload, LogPayload, MetricPayload, SpanPayload, TelemetryEnvelope,
    datetime_to_utc, normalize_timestamp,
)

FIXTURES_PATH = Path(__file__).parent / "fixtures" / "telemetry.json"


class ToolArgs(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class WindowQueryArgs(ToolArgs):
    service: str = Field(min_length=1, max_length=120)
    service_namespace: str | None = Field(default=None, max_length=200)
    start: datetime
    end: datetime


class QueryTracesArgs(WindowQueryArgs):
    pass


class QueryMetricsArgs(WindowQueryArgs):
    metric: Literal["latency_p95_ms", "error_rate"]


class QueryLogsArgs(WindowQueryArgs):
    severity: Literal["error", "warn", "info"] | None = None


class GetDependenciesArgs(WindowQueryArgs):
    pass


TOOL_ARGUMENT_MODELS: dict[ToolName, type[ToolArgs]] = {
    ToolName.QUERY_TRACES: QueryTracesArgs,
    ToolName.QUERY_METRICS: QueryMetricsArgs,
    ToolName.QUERY_LOGS: QueryLogsArgs,
    ToolName.GET_DEPENDENCIES: GetDependenciesArgs,
}

REQUIREMENT_TOOLS: dict[EvidenceRequirement, ToolName] = {
    EvidenceRequirement.TRACE_EVIDENCE: ToolName.QUERY_TRACES,
    EvidenceRequirement.LATENCY_EVIDENCE: ToolName.QUERY_METRICS,
    EvidenceRequirement.FAILURE_CONTEXT: ToolName.QUERY_LOGS,
    EvidenceRequirement.DEPENDENCY_CONTEXT: ToolName.GET_DEPENDENCIES,
}

TOOL_REQUIREMENTS: dict[ToolName, EvidenceRequirement] = {
    tool: requirement for requirement, tool in REQUIREMENT_TOOLS.items()
}

TOOL_GUIDE: dict[str, str] = {
    "query_traces": "query_traces{service, start, end}",
    "query_metrics": "query_metrics{service, metric: latency_p95_ms|error_rate, start, end}",
    "query_logs": "query_logs{service, start, end, severity: error|warn|info}",
    "get_dependencies": "get_dependencies{service, start, end}",
}


class ToolObservation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    outcome: EvidenceOutcome
    records: tuple[TelemetryEnvelope, ...] = ()
    message: str | None = None
    provider: str | None = None
    adapter_id: str | None = None
    adapter_version: str | None = None
    normalization_version: str | None = None

    def with_provenance(self, *, provider: str, adapter_id: str, adapter_version: str) -> "ToolObservation":
        """Stamp collection and record provenance at the provider execution boundary."""
        records = tuple(record.model_copy(update={
            "provider": provider,
            "adapter_id": adapter_id,
            "adapter_version": adapter_version,
            "normalization_version": NORMALIZATION_VERSION,
            "provenance": {**record.provenance, "provider": provider, "adapter_id": adapter_id,
                           "adapter_version": adapter_version},
        }) for record in self.records)
        return self.model_copy(update={"records": records, "provider": provider,
            "adapter_id": adapter_id, "adapter_version": adapter_version,
            "normalization_version": NORMALIZATION_VERSION})


def _timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    return None


def _in_window(value: Any, arguments: WindowQueryArgs) -> bool:
    moment = _timestamp(value)
    if moment is None:
        return True
    return arguments.start <= moment <= arguments.end


class FixtureTelemetrySource:
    """Telemetry-only fixture source.

    The fixture contains observed telemetry and nothing else: it has no
    hypotheses, evaluations or ground truth, so the agent cannot read a verdict
    out of it.
    """

    def __init__(self, scenario: dict[str, Any]) -> None:
        self._scenario = scenario

    def query(self, tool: ToolName, arguments: ToolArgs) -> ToolObservation:
        if tool.value in set(self._scenario.get("unavailable_tools", ())):
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message=f"{tool.value} is unavailable for this investigation",
            )
        handlers = {
            ToolName.QUERY_TRACES: self._query_traces,
            ToolName.QUERY_METRICS: self._query_metrics,
            ToolName.QUERY_LOGS: self._query_logs,
            ToolName.GET_DEPENDENCIES: self._query_dependencies,
        }
        return handlers[tool](arguments)

    def _query_traces(self, arguments: QueryTracesArgs) -> ToolObservation:
        raw_records = tuple(
            record
            for record in self._scenario.get("traces", {}).get(arguments.service, ())
            if _in_window(record.get("start_time"), arguments)
        )
        if not raw_records:
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=f"no traces recorded for {arguments.service} in the incident window",
            )
        records = []
        for raw in raw_records:
            start, issue = normalize_timestamp(raw.get("start_time"))
            start_dt = _timestamp(raw.get("start_time"))
            duration = raw.get("duration_ms")
            duration_ns = int(round(duration * 1_000_000)) if isinstance(duration, (int, float)) else None
            end_dt = start_dt + timedelta(microseconds=duration_ns / 1000) if start_dt and duration_ns is not None else None
            end = datetime_to_utc(end_dt) if end_dt else None
            trace_id, span_id = raw.get("trace_id"), raw.get("span_id")
            identifiers = {key: value for key, value in (("trace_id", trace_id), ("span_id", span_id), ("parent_span_id", raw.get("parent_span_id"))) if isinstance(value, str) and value}
            records.append(TelemetryEnvelope(
                record_id=f"{trace_id}:{span_id}" if trace_id and span_id else None,
                provider="fixture", service_name=raw.get("service") or arguments.service,
                service_namespace=raw.get("service_namespace"), observed_at=start,
                interval_start=start, interval_end=end, original_identifiers=identifiers,
                provenance={"operation": "query_traces", "query_interval": {"start": datetime_to_utc(arguments.start), "end": datetime_to_utc(arguments.end)}},
                normalization_issues=(issue,) if issue else (),
                record=SpanPayload(trace_id=trace_id, span_id=span_id,
                    parent_span_id=raw.get("parent_span_id"), operation=raw.get("operation"),
                    start_time=start, end_time=end,
                    start_time_unix_nano=datetime_to_epoch_nanoseconds(start_dt) if start_dt else None,
                    end_time_unix_nano=datetime_to_epoch_nanoseconds(end_dt) if end_dt else None,
                    duration_ns=duration_ns, duration_ms=float(duration) if duration is not None else None,
                    status=raw.get("status"), attributes=raw.get("attributes") or {}),
            ))
        return ToolObservation(outcome=EvidenceOutcome.OBSERVED, records=tuple(records))

    def _query_metrics(self, arguments: QueryMetricsArgs) -> ToolObservation:
        metrics = self._scenario.get("metrics", {}).get(arguments.service)
        if not isinstance(metrics, dict):
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message=f"no metrics are collected for {arguments.service}",
            )
        value = metrics.get(arguments.metric)
        if value is None:
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message=f"metric {arguments.metric} is not reported for {arguments.service}",
            )
        unit = "ms" if arguments.metric == "latency_p95_ms" else "ratio"
        record = TelemetryEnvelope(
            provider="fixture", service_name=arguments.service,
            service_namespace=arguments.service_namespace,
            observed_at=datetime_to_utc(arguments.end),
            provenance={"operation": "query_metrics", "query_interval": {"start": datetime_to_utc(arguments.start), "end": datetime_to_utc(arguments.end)}},
            record=MetricPayload(metric=arguments.metric, value=float(value), unit=unit,
                evaluation_timestamp=datetime_to_utc(arguments.end),
                query_window_start=datetime_to_utc(arguments.start), query_window_end=datetime_to_utc(arguments.end)),
        )
        return ToolObservation(outcome=EvidenceOutcome.OBSERVED, records=(record,))

    def _query_logs(self, arguments: QueryLogsArgs) -> ToolObservation:
        raw_records = tuple(
            record
            for record in self._scenario.get("logs", {}).get(arguments.service, ())
            if (arguments.severity is None or record.get("severity") == arguments.severity)
            and _in_window(record.get("timestamp"), arguments)
        )
        if not raw_records:
            labels = f"{arguments.severity} " if arguments.severity else ""
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=(
                    f"no {labels}logs recorded for {arguments.service} in the incident window"
                ),
            )
        records = []
        for raw in raw_records:
            timestamp, issue = normalize_timestamp(raw.get("timestamp"))
            severity = raw.get("severity")
            ids = {key: value for key, value in (("trace_id", raw.get("trace_id")), ("span_id", raw.get("span_id"))) if isinstance(value, str) and value}
            records.append(TelemetryEnvelope(
                record_id=raw.get("document_id"), provider="fixture",
                service_name=raw.get("service") or arguments.service,
                observed_at=timestamp, original_identifiers=ids,
                provenance={"operation": "query_logs", "query_interval": {"start": datetime_to_utc(arguments.start), "end": datetime_to_utc(arguments.end)}},
                normalization_issues=(issue,) if issue else (),
                record=LogPayload(document_id=raw.get("document_id"), timestamp=timestamp,
                    source_timestamp=raw.get("timestamp"), timestamp_source="timestamp" if raw.get("timestamp") else None,
                    severity=severity, source_severity=severity, message=raw.get("message"),
                    trace_id=raw.get("trace_id"), span_id=raw.get("span_id"),
                    source_fields=raw.get("attributes") or {}),
            ))
        return ToolObservation(outcome=EvidenceOutcome.OBSERVED, records=tuple(records))

    def _query_dependencies(self, arguments: GetDependenciesArgs) -> ToolObservation:
        dependencies = self._scenario.get("dependencies", {}).get(arguments.service)
        if not dependencies:
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=f"no dependencies registered for {arguments.service}",
            )
        records = tuple(TelemetryEnvelope(
            provider="fixture", service_name=arguments.service,
            provenance={"operation": "get_dependencies", "query_interval": {"start": datetime_to_utc(arguments.start), "end": datetime_to_utc(arguments.end)}},
            record=DependencyPayload(source_service=arguments.service, destination_service=dependency,
                observed_at=None),
        ) for dependency in dependencies)
        return ToolObservation(outcome=EvidenceOutcome.OBSERVED, records=records)


def load_fixture(path: Path | None = None) -> dict[str, Any]:
    return json.loads((path or FIXTURES_PATH).read_text(encoding="utf-8"))


def load_case(
    incident_id: str, path: Path | None = None
) -> tuple[IncidentContext, FixtureTelemetrySource]:
    data = load_fixture(path)
    if incident_id not in data["incidents"]:
        raise KeyError(f"unknown fixture incident: {incident_id}")
    raw = data["incidents"][incident_id]
    scenario = data["scenarios"][raw["scenario"]]
    incident = IncidentContext(
        incident_id=incident_id,
        title=raw["title"],
        affected_service=raw["affected_service"],
        allowed_services=tuple(raw.get("allowed_services", [raw["affected_service"]])),
        window_start=datetime.fromisoformat(raw["window_start"].replace("Z", "+00:00")),
        window_end=datetime.fromisoformat(raw["window_end"].replace("Z", "+00:00")),
    )
    return incident, FixtureTelemetrySource(scenario)


__all__ = [
    "FIXTURES_PATH",
    "FixtureTelemetrySource",
    "GetDependenciesArgs",
    "QueryLogsArgs",
    "QueryMetricsArgs",
    "QueryTracesArgs",
    "REQUIREMENT_TOOLS",
    "TOOL_ARGUMENT_MODELS",
    "TOOL_GUIDE",
    "TOOL_REQUIREMENTS",
    "ToolArgs",
    "ToolObservation",
    "WindowQueryArgs",
    "load_case",
    "load_fixture",
]
