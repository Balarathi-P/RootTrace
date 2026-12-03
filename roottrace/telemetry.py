"""Provider-neutral, versioned telemetry evidence records.

The envelope is shared across providers while the discriminated ``record``
payload keeps signal-specific fields typed and explicit.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_EVEN
from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, ConfigDict, Field

EVIDENCE_SCHEMA_VERSION = 1  # Evidence collection wrapper, models.Evidence
TELEMETRY_ENVELOPE_SCHEMA_VERSION = 1
SPAN_PAYLOAD_SCHEMA_VERSION = 1
METRIC_PAYLOAD_SCHEMA_VERSION = 1
LOG_PAYLOAD_SCHEMA_VERSION = 1
DEPENDENCY_PAYLOAD_SCHEMA_VERSION = 1
NORMALIZATION_VERSION = "1"
# Adapter modules use independent opaque ADAPTER_VERSION constants. These are
# implementation revisions, not package releases. Increment an adapter's
# value for adapter-specific implementation changes; increment normalization
# and payload schema versions independently when their contracts change.
UTC = timezone.utc


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SpanPayload(_StrictModel):
    payload_schema_version: int = SPAN_PAYLOAD_SCHEMA_VERSION
    evidence_type: Literal["span"] = "span"
    trace_id: str | None = None
    span_id: str | None = None
    parent_span_id: str | None = None
    operation: str | None = None
    start_time: str | None = None
    end_time: str | None = None
    start_time_unix_nano: int | None = None
    end_time_unix_nano: int | None = None
    duration_ns: int | None = None
    duration_ms: float | None = None
    status: Literal["ok", "error"] | None = None
    provider_status_code: int | None = None
    provider_status_message: str | None = None
    span_kind: int | None = None
    span_kind_name: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)


class MetricPayload(_StrictModel):
    payload_schema_version: int = METRIC_PAYLOAD_SCHEMA_VERSION
    evidence_type: Literal["metric"] = "metric"
    metric: str
    value: float
    unit: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    source_metric_names: tuple[str, ...] = ()
    source_metric_unit: str | None = None
    source_metric_type: str | None = None
    source_metric_help: str | None = None
    evaluation_timestamp: str | None = None
    query_expression: str | None = None
    query_window_start: str | None = None
    query_window_end: str | None = None
    aggregation: str | None = None


class LogPayload(_StrictModel):
    payload_schema_version: int = LOG_PAYLOAD_SCHEMA_VERSION
    evidence_type: Literal["log"] = "log"
    document_id: str | None = None
    timestamp: str | None = None
    source_timestamp: Any | None = None
    timestamp_source: str | None = None
    severity: str | None = None
    source_severity: str | None = None
    severity_number: int | None = None
    message: str | None = None
    trace_id: str | None = None
    span_id: str | None = None
    log_attributes: dict[str, Any] = Field(default_factory=dict)
    source_fields: dict[str, Any] = Field(default_factory=dict)


class DependencyPayload(_StrictModel):
    """A trace-derived service edge; distinct from a raw span record."""

    payload_schema_version: int = DEPENDENCY_PAYLOAD_SCHEMA_VERSION
    evidence_type: Literal["dependency"] = "dependency"
    source_service: str
    destination_service: str
    source_namespace: str | None = None
    destination_namespace: str | None = None
    trace_id: str | None = None
    parent_span_id: str | None = None
    span_id: str | None = None
    observed_at: str | None = None


TelemetryPayload = Annotated[
    Union[SpanPayload, MetricPayload, LogPayload, DependencyPayload],
    Field(discriminator="evidence_type"),
]


class TelemetryEnvelope(_StrictModel):
    """Common identity, time, source, and provenance around a typed record."""

    schema_version: int = TELEMETRY_ENVELOPE_SCHEMA_VERSION
    normalization_version: str = NORMALIZATION_VERSION
    record_id: str | None = None
    provider: str | None = None
    adapter_id: str | None = None
    adapter_version: str | None = None
    investigation_id: str | None = None
    application_id: str | None = None
    service_name: str | None = None
    service_namespace: str | None = None
    service_version: str | None = None
    observed_at: str | None = None
    interval_start: str | None = None
    interval_end: str | None = None
    original_identifiers: dict[str, str] = Field(default_factory=dict)
    resource_attributes: dict[str, Any] = Field(default_factory=dict)
    provenance: dict[str, Any] = Field(default_factory=dict)
    normalization_issues: tuple[str, ...] = ()
    record: TelemetryPayload


def epoch_nanoseconds_to_utc(value: int) -> str:
    """Format epoch nanoseconds in UTC without losing sub-microsecond digits."""
    seconds, nanoseconds = divmod(int(value), 1_000_000_000)
    base = datetime.fromtimestamp(seconds, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{nanoseconds:09d}Z"


_RFC3339 = re.compile(r"^(?P<base>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(?P<fraction>\d+))?(?P<zone>Z|[+-]\d\d:\d\d)$")


def normalize_timestamp(value: Any) -> tuple[str | None, str | None]:
    """Return (canonical UTC timestamp, issue); never assume a timezone."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return None, "timestamp_missing_timezone"
        utc = value.astimezone(UTC)
        base = utc.strftime("%Y-%m-%dT%H:%M:%S")
        return f"{base}.{utc.microsecond:06d}000Z", None
    if not isinstance(value, str) or not value:
        return None, "timestamp_missing"
    match = _RFC3339.fullmatch(value)
    if match is None:
        return None, "timestamp_invalid_or_missing_timezone"
    fraction = (match.group("fraction") or "").ljust(9, "0")[:9]
    parse_fraction = fraction[:6]
    zone = "+00:00" if match.group("zone") == "Z" else match.group("zone")
    try:
        parsed = datetime.fromisoformat(f"{match.group('base')}.{parse_fraction}{zone}")
    except ValueError:
        return None, "timestamp_invalid"
    utc = parsed.astimezone(UTC)
    base = utc.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{fraction}Z", None


def datetime_to_utc(value: datetime) -> str:
    """Serialize an aware datetime as UTC with its available microsecond precision."""
    if value.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    utc = value.astimezone(UTC)
    base = utc.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{utc.microsecond:06d}000Z"


def datetime_to_epoch_nanoseconds(value: datetime) -> int:
    if value.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    delta = value.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


# Conversion is opt-in and keyed by exact source name + exact source unit.
_UNIT_MAP: dict[tuple[str, str], tuple[str, float, str]] = {
    ("http.server.duration", "s"): ("http_server_duration_ms", 1000.0, "ms"),
    ("http.server.duration", "ms"): ("http_server_duration_ms", 1.0, "ms"),
}


def normalize_metric(name: str, value: float, unit: str | None) -> dict[str, Any]:
    """Normalize only validated mappings; unknown or ambiguous units stay raw."""
    result: dict[str, Any] = {
        "original_name": name,
        "original_value": value,
        "original_unit": unit,
        "normalization_version": NORMALIZATION_VERSION,
        "normalized_name": None,
        "normalized_value": None,
        "normalized_unit": None,
        "normalization_state": "unmapped",
    }
    mapping = _UNIT_MAP.get((name, unit)) if unit is not None else None
    if mapping:
        normalized_name, factor, normalized_unit = mapping
        result.update(normalized_name=normalized_name, normalized_value=value * factor,
                      normalized_unit=normalized_unit, normalization_state="mapped")
    elif unit is None:
        result["normalization_state"] = "missing_unit"
    elif not any(source_name == name for source_name, _source_unit in _UNIT_MAP):
        result["normalization_state"] = "unmapped"
    else:
        result["normalization_state"] = "unsupported_mapping"
    return result


__all__ = [
    "DEPENDENCY_PAYLOAD_SCHEMA_VERSION", "EVIDENCE_SCHEMA_VERSION", "LOG_PAYLOAD_SCHEMA_VERSION",
    "METRIC_PAYLOAD_SCHEMA_VERSION", "NORMALIZATION_VERSION", "SPAN_PAYLOAD_SCHEMA_VERSION",
    "TELEMETRY_ENVELOPE_SCHEMA_VERSION", "DependencyPayload",
    "LogPayload", "MetricPayload", "SpanPayload", "TelemetryEnvelope",
    "datetime_to_epoch_nanoseconds", "datetime_to_utc", "epoch_nanoseconds_to_utc", "normalize_metric",
    "normalize_timestamp",
]
