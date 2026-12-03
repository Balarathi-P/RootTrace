"""Jaeger HTTP v3 API trace adapter.

Reads distributed traces from Jaeger using the stable HTTP v3 REST query API.
The OpenTelemetry Demo uses Jaeger 2.21.0 with the ``jaeger_query`` extension
configured with ``base_path: /jaeger/ui``.

HTTP query endpoints used (all stable in Jaeger v2):
- ``GET /jaeger/ui/api/v3/services``       - list services (health check)
- ``GET /jaeger/ui/api/v3/traces``         - search traces by service and time window
- ``GET /jaeger/ui/api/v3/operations``     - list operations for a service (unused)

Request parameters for trace search:
- ``query.serviceName``    - service name (string)
- ``query.startTimeMin``   - RFC 3339 UTC datetime string, e.g. ``2026-11-20T14:00:00Z``
- ``query.startTimeMax``   - RFC 3339 UTC datetime string
- ``query.numTraces``      - maximum number of traces to return (integer)

Response shape (OTLP JSON):
    {"result": {"resourceSpans": [
        {
          "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "checkout"}}, ...]},
          "scopeSpans": [
            {
              "spans": [
                {
                  "traceId": "<hex>",
                  "spanId": "<hex>",
                  "parentSpanId": "<hex>",
                  "name": "<operation>",
                  "kind": <int>,
                  "startTimeUnixNano": "<int64 as string>",
                  "endTimeUnixNano": "<int64 as string>",
                  "attributes": [{"key": "...", "value": {"stringValue": "..."}}],
                  "status": {"code": 2}   // 2 = ERROR, absent or 0 = OK
                }
              ]
            }
          ]
        }
    ]}}

Note: when ``query.numTraces > 1`` the endpoint returns multiple concatenated
JSON objects (server-streaming), one ``{"result": ...}`` per trace. This adapter
treats each such object as one trace and collects all of them.

Authentication: none required in the demo.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from roottrace.config import ProviderConfig
from roottrace.models import EvidenceOutcome, ToolName
from roottrace.tools import (
    GetDependenciesArgs,
    QueryTracesArgs,
    ToolArgs,
    ToolObservation,
)
from roottrace.telemetry import (
    DependencyPayload, SpanPayload, TelemetryEnvelope,
    datetime_to_epoch_nanoseconds, epoch_nanoseconds_to_utc,
)

log = logging.getLogger(__name__)
PROVIDER_ID = "jaeger"
ADAPTER_ID = "roottrace.providers.jaeger"
ADAPTER_VERSION = "1"

# ---------------------------------------------------------------------------
# OTLP attribute helpers
# ---------------------------------------------------------------------------

def _attr_value(av: dict[str, Any]) -> Any:
    """Extract the scalar value from an OTLP AnyValue dict.

    Handles stringValue, intValue, doubleValue, boolValue.
    Returns None for unrecognised shapes.
    """
    if not isinstance(av, dict):
        return None
    for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if key in av:
            return av[key]
    if "arrayValue" in av and isinstance(av["arrayValue"], dict):
        return [_attr_value(item.get("value") or {}) for item in av["arrayValue"].get("values", [])]
    if "kvlistValue" in av and isinstance(av["kvlistValue"], dict):
        return _attrs_to_dict(av["kvlistValue"].get("values", []))
    if "bytesValue" in av:
        return av["bytesValue"]
    return None


def _attrs_to_dict(attrs: list[dict[str, Any]]) -> dict[str, Any]:
    """Convert a list of OTLP ``{key, value}`` attribute objects to a plain dict."""
    result: dict[str, Any] = {}
    if not isinstance(attrs, list):
        return result
    for item in attrs:
        if isinstance(item, dict) and "key" in item:
            result[item["key"]] = _attr_value(item.get("value") or {})
    return result


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------

def _ns_to_ms(nanoseconds_str: Any) -> float | None:
    """Convert a nanosecond epoch timestamp (as string or int) to milliseconds."""
    try:
        return int(nanoseconds_str) / 1_000_000.0
    except (TypeError, ValueError):
        return None


def _ns_to_iso(nanoseconds_str: Any) -> str | None:
    """Convert a nanosecond epoch timestamp (as string or int) to ISO-8601 UTC."""
    try:
        ns = int(nanoseconds_str)
        return epoch_nanoseconds_to_utc(ns)
    except (TypeError, ValueError):
        return None


def _format_rfc3339(value: datetime) -> str:
    """Format a timezone-aware datetime without dropping fractional seconds."""
    return value.isoformat().replace("+00:00", "Z")


def _span_status(span: dict[str, Any]) -> str | None:
    """Derive a status string from an OTLP span object.

    Returns ``"error"`` if ``status.code == 2`` (OTLP STATUS_CODE_ERROR) or if
    any attribute has key ``"error"`` with a truthy value.
    Returns ``None`` when the source has no explicit status.
    """
    status = span.get("status")
    if isinstance(status, dict) and status.get("code") == 2:
        return "error"
    if isinstance(status, dict) and status.get("code") == 1:
        return "ok"
    attrs = _attrs_to_dict(span.get("attributes") or [])
    if attrs.get("otel.status_code") == "ERROR":
        return "error"
    if attrs.get("error"):
        return "error"
    if attrs.get("otel.status_code") == "OK":
        return "ok"
    return None


def _service_name_from_resource(resource: dict[str, Any]) -> str:
    """Extract ``service.name`` from an OTLP Resource attributes list."""
    attrs = _attrs_to_dict(resource.get("attributes") or [])
    return str(attrs.get("service.name") or "")


def _extract_trace_id(result_obj: dict[str, Any]) -> str:
    """Pull the traceId from the first span in a result object, or ''."""
    for rs in (result_obj.get("resourceSpans") or []):
        for ss in (rs.get("scopeSpans") or []):
            for span in (ss.get("spans") or []):
                tid = span.get("traceId", "")
                if tid:
                    return tid
    return ""


def _normalize_resource_spans(
    result_obj: dict[str, Any],
    requested_service: str,
    requested_namespace: str | None = None,
    window_start_ns: int | None = None,
    window_end_ns: int | None = None,
) -> tuple[list[TelemetryEnvelope], int]:
    """Normalize OTLP ``resourceSpans`` into typed span envelopes.

    Only spans whose resource ``service.name`` equals ``requested_service``
    are included.  Cross-service child spans are dropped to keep evidence
    scoped.
    """
    spans: list[TelemetryEnvelope] = []
    out_of_window = 0
    resource_spans = result_obj.get("resourceSpans") or []
    if not isinstance(resource_spans, list):
        return spans, out_of_window

    for rs in resource_spans:
        if not isinstance(rs, dict):
            continue
        service = _service_name_from_resource(rs.get("resource") or {})
        resource_attrs = _attrs_to_dict((rs.get("resource") or {}).get("attributes") or [])
        if service != requested_service:
            continue
        if requested_namespace is not None and resource_attrs.get("service.namespace") != requested_namespace:
            continue
        for ss in (rs.get("scopeSpans") or []):
            if not isinstance(ss, dict):
                continue
            for span in (ss.get("spans") or []):
                if not isinstance(span, dict):
                    continue
                trace_id, span_id = span.get("traceId"), span.get("spanId")
                if not isinstance(trace_id, str) or not trace_id or not isinstance(span_id, str) or not span_id:
                    raise ValueError("Jaeger span is missing traceId or spanId")
                try:
                    start_ns = int(span["startTimeUnixNano"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError("Jaeger span has an invalid start nanosecond timestamp") from exc
                if window_start_ns is not None and window_end_ns is not None and not window_start_ns <= start_ns < window_end_ns:
                    out_of_window += 1
                    continue
                try:
                    end_ns = int(span["endTimeUnixNano"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError("Jaeger span has an invalid end nanosecond timestamp") from exc
                duration_ns = end_ns - start_ns
                if duration_ns < 0:
                    raise ValueError("Jaeger span end timestamp precedes its start timestamp")
                attrs = _attrs_to_dict(span.get("attributes") or [])
                try:
                    kind = int(span["kind"]) if span.get("kind") is not None else None
                except (TypeError, ValueError):
                    kind = None
                kind_names = {0: "unspecified", 1: "internal", 2: "server", 3: "client", 4: "producer", 5: "consumer"}
                parent_span_id = span.get("parentSpanId") or None
                start_iso, end_iso = epoch_nanoseconds_to_utc(start_ns), epoch_nanoseconds_to_utc(end_ns)
                identifiers = {"trace_id": trace_id, "span_id": span_id}
                if parent_span_id:
                    identifiers["parent_span_id"] = parent_span_id
                spans.append(TelemetryEnvelope(
                    record_id=f"{trace_id}:{span_id}", provider="jaeger",
                    service_name=service, service_namespace=resource_attrs.get("service.namespace"),
                    service_version=resource_attrs.get("service.version"), observed_at=start_iso,
                    interval_start=start_iso, interval_end=end_iso,
                    original_identifiers=identifiers, resource_attributes=resource_attrs,
                    provenance={"operation": "query_traces", "endpoint": "/jaeger/ui/api/v3/traces",
                        "requested_service_namespace": requested_namespace},
                    record=SpanPayload(trace_id=trace_id, span_id=span_id,
                        parent_span_id=parent_span_id, operation=span.get("name") or None,
                        start_time=start_iso, end_time=end_iso,
                        start_time_unix_nano=start_ns, end_time_unix_nano=end_ns,
                        duration_ns=duration_ns, duration_ms=duration_ns / 1_000_000.0,
                        status=_span_status(span),
                        provider_status_code=(span.get("status") or {}).get("code") if isinstance(span.get("status") or {}, dict) else None,
                        provider_status_message=(span.get("status") or {}).get("message") if isinstance(span.get("status") or {}, dict) else None,
                        span_kind=kind, span_kind_name=kind_names.get(kind), attributes=attrs),
                ))
    return spans, out_of_window


def _extract_dependencies(
    result_obj: dict[str, Any],
    start: datetime,
    end: datetime,
    source_service: str,
    source_namespace: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Extract cross-service edges whose child spans start in the query window."""
    # Build spanId → service_name map across all resourceSpans.
    span_to_service: dict[str, str] = {}
    span_to_namespace: dict[str, str | None] = {}
    trace_id = _extract_trace_id(result_obj)

    for rs in (result_obj.get("resourceSpans") or []):
        if not isinstance(rs, dict):
            continue
        service = _service_name_from_resource(rs.get("resource") or {})
        namespace = _attrs_to_dict((rs.get("resource") or {}).get("attributes") or []).get("service.namespace")
        for ss in (rs.get("scopeSpans") or []):
            if not isinstance(ss, dict):
                continue
            for span in (ss.get("spans") or []):
                if isinstance(span, dict):
                    span_to_service[span.get("spanId", "")] = service
                    span_to_namespace[span.get("spanId", "")] = namespace

    deps: list[dict[str, Any]] = []
    out_of_window = 0
    seen: set[tuple[str, str, str, str, str, str, str]] = set()

    for rs in (result_obj.get("resourceSpans") or []):
        if not isinstance(rs, dict):
            continue
        child_service = _service_name_from_resource(rs.get("resource") or {})
        child_namespace = _attrs_to_dict((rs.get("resource") or {}).get("attributes") or []).get("service.namespace")
        for ss in (rs.get("scopeSpans") or []):
            if not isinstance(ss, dict):
                continue
            for span in (ss.get("spans") or []):
                if not isinstance(span, dict):
                    continue
                try:
                    start_ns = int(span["startTimeUnixNano"])
                except (KeyError, TypeError, ValueError):
                    continue
                start_time = epoch_nanoseconds_to_utc(start_ns)
                parent_span_id = span.get("parentSpanId") or ""
                if not parent_span_id:
                    continue
                parent_service = span_to_service.get(parent_span_id, "")
                parent_namespace = span_to_namespace.get(parent_span_id)
                if (
                    not parent_service
                    or parent_service != source_service
                    or parent_service == child_service
                    or (source_namespace is not None and span_to_namespace.get(parent_span_id) != source_namespace)
                ):
                    continue
                if not datetime_to_epoch_nanoseconds(start) <= start_ns < datetime_to_epoch_nanoseconds(end):
                    out_of_window += 1
                    continue
                span_trace_id = span.get("traceId") or trace_id
                child_span_id = span.get("spanId", "")
                key = (
                    parent_service,
                    parent_namespace or "",
                    child_service,
                    child_namespace or "",
                    span_trace_id,
                    parent_span_id,
                    child_span_id,
                )
                if key not in seen:
                    seen.add(key)
                    deps.append({
                        "source": parent_service,
                        "source_namespace": parent_namespace,
                        "destination": child_service,
                        "destination_namespace": child_namespace,
                        "trace_id": span_trace_id,
                        "parent_span_id": parent_span_id,
                        "span_id": child_span_id,
                        "start_time": start_time,
                    })
    return deps, out_of_window


# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------

def _parse_v3_response(text: str) -> list[dict[str, Any]]:
    """Parse a Jaeger v3 HTTP response body into a list of result objects.

    The endpoint returns one JSON object per trace (server-streaming style),
    each of the form ``{"result": {"resourceSpans": [...]}}``.  When a single
    trace is requested the response is one object; for multiple traces the
    response is multiple JSON objects concatenated without delimiters.

    Returns a list of ``resourceSpans``-level dicts (i.e. the ``result`` values).
    """
    import json as _json

    results: list[dict[str, Any]] = []
    decoder = _json.JSONDecoder()
    pos = 0
    text = text.strip()
    while pos < len(text):
        # Skip whitespace between objects.
        while pos < len(text) and text[pos] in " \t\r\n":
            pos += 1
        if pos >= len(text):
            break
        try:
            obj, end = decoder.raw_decode(text, pos)
        except _json.JSONDecodeError:
            break
        pos = end
        if isinstance(obj, dict):
            result = obj.get("result")
            if isinstance(result, dict):
                results.append(result)
    return results


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------


class JaegerTraceAdapter:
    """Read traces and derive service dependencies from Jaeger v3 HTTP API.

    Uses the stable Jaeger v3 REST API (``/api/v3/traces``).  All queries are
    read-only.  HTTP errors, timeouts, and malformed responses are caught and
    returned as ``EvidenceOutcome.ERROR`` or ``EvidenceOutcome.UNAVAILABLE``.
    """

    def __init__(self, config: ProviderConfig) -> None:
        self._config = config
        self._base_url = (config.jaeger_url or "").rstrip("/")

    # ------------------------------------------------------------------
    # TelemetryProvider protocol surface
    # ------------------------------------------------------------------

    def query(self, tool: ToolName, arguments: ToolArgs) -> ToolObservation:
        if tool is ToolName.QUERY_TRACES:
            assert isinstance(arguments, QueryTracesArgs)
            observation = self._query_traces(arguments)
        elif tool is ToolName.GET_DEPENDENCIES:
            assert isinstance(arguments, GetDependenciesArgs)
            observation = self._query_dependencies(arguments)
        else:
            observation = ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message=f"JaegerTraceAdapter does not handle {tool.value}",
            )
        return observation.with_provenance(provider=PROVIDER_ID, adapter_id=ADAPTER_ID,
                                           adapter_version=ADAPTER_VERSION)

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def _get(self, path: str, params: dict[str, Any]) -> tuple[int, str]:
        """Execute a GET request; return ``(status_code, response_text)``.

        Returns ``(0, "")`` on connection/timeout failure.  The raw text is
        returned (not parsed JSON) because the v3 streaming response can
        contain multiple concatenated JSON objects.
        """
        import httpx

        url = f"{self._base_url}{path}"
        try:
            with httpx.Client(
                timeout=httpx.Timeout(
                    connect=self._config.connect_timeout,
                    read=self._config.request_timeout,
                    write=self._config.request_timeout,
                    pool=self._config.connect_timeout,
                )
            ) as client:
                response = client.get(url, params=params)
                return response.status_code, response.text
        except httpx.TimeoutException:
            log.warning("Jaeger request timed out: %s", url)
            return 0, ""
        except Exception as exc:
            log.warning("Jaeger request failed: %s: %s", url, exc)
            return 0, ""

    # ------------------------------------------------------------------
    # Query implementations
    # ------------------------------------------------------------------

    def _query_traces(self, args: QueryTracesArgs) -> ToolObservation:
        params: dict[str, Any] = {
            "query.serviceName": args.service,
            "query.startTimeMin": _format_rfc3339(args.start),
            "query.startTimeMax": _format_rfc3339(args.end),
            "query.numTraces": 200,
        }
        status, text = self._get("/jaeger/ui/api/v3/traces", params)
        if status == 0:
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message="Jaeger is unreachable or the request timed out",
            )
        if status == 404:
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=f"no traces found for service {args.service!r} in the incident window",
            )
        if status != 200:
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message=f"Jaeger returned HTTP {status} for trace query",
            )
        if not text:
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message="Jaeger returned an empty response body",
            )

        result_objects = _parse_v3_response(text)
        if not result_objects and text.strip():
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message="Jaeger returned a malformed response (expected OTLP JSON)",
            )

        spans: list[dict[str, Any]] = []
        out_of_window = 0
        for result_obj in result_objects:
            # Jaeger returns the full trace for any matching span. Keep only
            # spans whose own start timestamp falls inside this investigation
            # window so later spans in that trace do not leak into evidence.
            try:
                normalized, excluded = _normalize_resource_spans(result_obj, args.service, args.service_namespace,
                    datetime_to_epoch_nanoseconds(args.start), datetime_to_epoch_nanoseconds(args.end))
            except (ValueError, TypeError) as exc:
                return ToolObservation(outcome=EvidenceOutcome.ERROR, message=f"Jaeger span normalization failed: {exc}")
            out_of_window += excluded
            for span in normalized:
                span = span.model_copy(update={"provenance": {**span.provenance,
                    "query_interval": {"start": _format_rfc3339(args.start), "end": _format_rfc3339(args.end)}}})
                spans.append(span)

        if not spans:
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=f"no traces recorded for {args.service!r} in the incident window",
            )
        message = (
            f"excluded {out_of_window} out-of-window spans returned in matching traces"
            if out_of_window
            else None
        )
        return ToolObservation(
            outcome=EvidenceOutcome.OBSERVED, records=tuple(spans), message=message
        )

    def _query_dependencies(self, args: GetDependenciesArgs) -> ToolObservation:
        """Derive service dependencies from traces in the incident interval."""
        params: dict[str, Any] = {
            "query.serviceName": args.service,
            "query.startTimeMin": _format_rfc3339(args.start),
            "query.startTimeMax": _format_rfc3339(args.end),
            "query.numTraces": 100,
        }
        status, text = self._get("/jaeger/ui/api/v3/traces", params)
        if status == 0:
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message="Jaeger is unreachable; cannot derive dependency map",
            )
        # Jaeger v2's stable v3 HTTP FindTraces endpoint uses HTTP 404 with
        # `{"error":{"httpCode":404,"message":"No traces found"}}` when
        # the query is valid but no traces match. Treat that as an empty
        # observation, just as the trace query does; other HTTP errors remain
        # errors.
        if status == 404 and "No traces found" in text:
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=(
                    f"no outbound service dependencies observed for {args.service!r} "
                    f"in {args.start.isoformat()}..{args.end.isoformat()}"
                ),
            )
        if status != 200:
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message=f"Jaeger returned HTTP {status} for dependency query",
            )
        if not text:
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message="Jaeger returned an empty response body for dependency query",
            )

        result_objects = _parse_v3_response(text)
        if not result_objects:
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message="Jaeger returned a malformed dependency response (expected OTLP JSON)",
            )
        seen: dict[str, TelemetryEnvelope] = {}
        out_of_window = 0
        for result_obj in result_objects:
            dependencies, excluded = _extract_dependencies(
                result_obj, args.start, args.end, args.service, args.service_namespace
            )
            out_of_window += excluded
            for dep in dependencies:
                key = "\x00".join((
                    dep["source"], dep["destination"], dep["trace_id"],
                    dep["parent_span_id"], dep["span_id"],
                ))
                if key not in seen:
                    seen[key] = TelemetryEnvelope(
                        record_id=f"{dep['trace_id']}:{dep['span_id']}", provider="jaeger",
                        service_name=dep["source"], service_namespace=dep.get("source_namespace"),
                        observed_at=dep["start_time"],
                        original_identifiers={"trace_id": dep["trace_id"], "parent_span_id": dep["parent_span_id"], "span_id": dep["span_id"]},
                        provenance={"operation": "get_dependencies", "endpoint": "/jaeger/ui/api/v3/traces",
                            "query_interval": {"start": _format_rfc3339(args.start), "end": _format_rfc3339(args.end)},
                            "derivation": "cross_service_parent_child_spans"},
                        record=DependencyPayload(source_service=dep["source"], destination_service=dep["destination"],
                            source_namespace=dep.get("source_namespace"), destination_namespace=dep.get("destination_namespace"),
                            trace_id=dep["trace_id"], parent_span_id=dep["parent_span_id"], span_id=dep["span_id"], observed_at=dep["start_time"]),
                    )

        records = tuple(
            rec for rec in seen.values() if rec.record.source_service == args.service
        )
        if not records:
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=(
                    f"no outbound service dependencies observed for {args.service!r} "
                    f"in {args.start.isoformat()}..{args.end.isoformat()}; "
                    f"excluded {out_of_window} out-of-window dependency edges"
                ),
            )
        return ToolObservation(
            outcome=EvidenceOutcome.OBSERVED,
            records=records,
            message=(
                f"excluded {out_of_window} out-of-window dependency edges"
                if out_of_window
                else None
            ),
        )

    # ------------------------------------------------------------------
    # Capability check
    # ------------------------------------------------------------------

    def check(self) -> tuple[bool, str]:
        """Return ``(reachable, message)`` by probing the v3 services endpoint."""
        if not self._base_url:
            return False, "not configured"
        status, text = self._get("/jaeger/ui/api/v3/services", {})
        if status == 0:
            return False, "unreachable (connection failed or timed out)"
        if status == 200:
            return True, "available"
        return False, f"HTTP {status}"


__all__ = ["JaegerTraceAdapter"]
