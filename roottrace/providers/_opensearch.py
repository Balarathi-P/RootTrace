"""OpenSearch log adapter.

Reads structured logs from OpenSearch using pre-defined query templates.
Arbitrary DSL from the LLM or user is never accepted.

Index/document structure (from OTel Demo otelcol-config-observability.yml and
the Grafana OpenSearch datasource provisioning):

    Index pattern:  otel-logs-*   (time-partitioned by yyyy-MM-dd)
    Time field:     observedTimestamp
    Severity field: severity.text.keyword   (values: INFO, WARN, ERROR, etc.)
    Message field:  body
    Service field:  resource.service.name
    Trace field:    traceId        (OTel trace correlation)
    Span field:     spanId

Authentication: none (DISABLE_SECURITY_PLUGIN=true in the demo).
Port: 9200.

The adapter uses the OpenSearch REST ``_search`` API with a typed
``bool`` query template.  Wildcard pattern access is restricted to indices
that start with ``otel-logs`` (enforced in ``ProviderConfig``).
"""

from __future__ import annotations

import logging
from typing import Any

from roottrace.config import ProviderConfig
from roottrace.models import EvidenceOutcome, ToolName
from roottrace.tools import QueryLogsArgs, ToolArgs, ToolObservation
from roottrace.telemetry import LogPayload, TelemetryEnvelope, datetime_to_utc, normalize_timestamp

log = logging.getLogger(__name__)
PROVIDER_ID = "opensearch"
ADAPTER_ID = "roottrace.providers.opensearch"
ADAPTER_VERSION = "1"

# ---------------------------------------------------------------------------
# Field name constants (must match actual OpenSearch document structure)
# ---------------------------------------------------------------------------

_FIELD_TIME = "observedTimestamp"
_FIELD_SEVERITY = "severity.text"
_FIELD_SEVERITY_KW = "severity.text.keyword"
_FIELD_MESSAGE = "body"
_FIELD_SERVICE = "resource.service.name"
_FIELD_TRACE_ID = "traceId"
_FIELD_SPAN_ID = "spanId"

# Severity level aliases: map RootTrace canonical names to OTel-emitted values.
_SEVERITY_MAP = {
    "error": ["ERROR", "FATAL"],
    "warn": ["WARN", "WARNING"],
    "info": ["INFO", "INFORMATION"],
}

_MAX_HITS = 200


def _extract_field(data: dict[str, Any], path: str) -> Any:
    """Extract a field from data by dotted path, direct key, or nested dictionary.

    Supports flat keys ('resource.service.name'), nested dicts with dotted keys
    ({'resource': {'service.name': 'checkout'}}), and fully nested dicts
    ({'resource': {'service': {'name': 'checkout'}}}).
    """
    if path in data:
        return data[path]

    # Try 2-level split (e.g. 'resource' -> 'service.name')
    parts = path.split(".", 1)
    if len(parts) == 2 and isinstance(data.get(parts[0]), dict):
        sub = data[parts[0]]
        if parts[1] in sub:
            return sub[parts[1]]

    # Try full recursive split
    curr: Any = data
    for part in path.split("."):
        if isinstance(curr, dict) and part in curr:
            curr = curr[part]
        else:
            return None
    return curr


# ---------------------------------------------------------------------------
# Query building
# ---------------------------------------------------------------------------

def _build_query(args: QueryLogsArgs, index_pattern: str) -> dict[str, Any]:
    """Build the OpenSearch request body for a log query.

    The resulting query:
    - Restricts to the incident time window via a ``range`` clause.
    - Restricts to the incident service via flexible term/match clauses.
    - Optionally restricts by severity.
    - Sorts by time ascending.
    - Returns at most ``_MAX_HITS`` hits.

    No free-form DSL is accepted from the caller.
    """
    must: list[dict[str, Any]] = [
        {
            "bool": {
                "should": [
                    {
                        "range": {
                            "observedTimestamp": {
                                "gte": args.start.isoformat(),
                                "lt": args.end.isoformat(),
                            }
                        }
                    },
                    {
                        "range": {
                            "@timestamp": {
                                "gte": args.start.isoformat(),
                                "lt": args.end.isoformat(),
                            }
                        }
                    },
                ],
                "minimum_should_match": 1,
            }
        },
        {
            "bool": {
                "should": [
                    {"term": {"resource.service.name.keyword": args.service}},
                    {"term": {"resource.service.name": args.service}},
                    {"term": {"service.name.keyword": args.service}},
                    {"term": {"service.name": args.service}},
                    {"match_phrase": {"resource.service.name": args.service}},
                ],
                "minimum_should_match": 1,
            }
        },
    ]

    if args.service_namespace is not None:
        must.append({"bool": {"should": [
            {"term": {"resource.service.namespace.keyword": args.service_namespace}},
            {"term": {"resource.service.namespace": args.service_namespace}},
            {"term": {"service.namespace.keyword": args.service_namespace}},
            {"term": {"service.namespace": args.service_namespace}},
        ], "minimum_should_match": 1}})

    if args.severity is not None:
        allowed_values = _SEVERITY_MAP.get(args.severity, [args.severity.upper()])
        sev_terms: list[dict[str, Any]] = []
        for val in allowed_values:
            sev_terms.extend([
                {"term": {"severity.text.keyword": val}},
                {"term": {"severity.text": val}},
                {"term": {"severityText.keyword": val}},
                {"term": {"severityText": val}},
                {"term": {"severity.keyword": val}},
                {"term": {"severity": val}},
            ])
        must.append({"bool": {"should": sev_terms, "minimum_should_match": 1}})

    return {
        "query": {"bool": {"must": must}},
        "sort": [
            {"observedTimestamp": {"order": "asc", "unmapped_type": "date"}},
            {"@timestamp": {"order": "asc", "unmapped_type": "date"}},
        ],
        "size": _MAX_HITS,
    }


# ---------------------------------------------------------------------------
# Record normalization
# ---------------------------------------------------------------------------

def _normalize_hit(hit: dict[str, Any], args: QueryLogsArgs | None = None,
                   index_pattern: str | None = None) -> TelemetryEnvelope:
    """Map a hit to a typed log envelope without hiding missing source fields."""
    source = hit.get("_source")
    if not isinstance(source, dict):
        raise ValueError("OpenSearch hit is missing an object _source")

    timestamp_source = next((field for field in ("observedTimestamp", "@timestamp", "Timestamp")
                             if _extract_field(source, field) is not None), None)
    raw_timestamp = _extract_field(source, timestamp_source) if timestamp_source else None
    timestamp, timestamp_issue = normalize_timestamp(raw_timestamp)

    severity_raw = next((_extract_field(source, field) for field in
        ("severity.text", "severityText", "severity") if _extract_field(source, field) is not None), None)
    if isinstance(severity_raw, dict):
        severity_raw = severity_raw.get("text")
    source_severity = str(severity_raw) if severity_raw is not None else None
    severity = source_severity.upper() if source_severity else None
    if severity in ("ERROR", "FATAL"):
        severity_canonical = "error"
    elif severity in ("WARN", "WARNING"):
        severity_canonical = "warn"
    elif severity in ("INFO", "INFORMATION"):
        severity_canonical = "info"
    elif severity is None:
        severity_canonical = None
    else:
        severity_canonical = "unknown"

    message = _extract_field(source, "body")
    if message is None:
        message = _extract_field(source, "message")
    if isinstance(message, dict):
        message = json.dumps(message, sort_keys=True)
    elif message is not None and not isinstance(message, str):
        message = str(message)

    service_fields = ("resource.service.name", "service.name", "service")
    service = next((_extract_field(source, field) for field in service_fields
                    if _extract_field(source, field) is not None), None)
    if service is not None and not isinstance(service, str):
        service = None
    namespace = _extract_field(source, "resource.service.namespace") or _extract_field(source, "service.namespace")
    version = _extract_field(source, "resource.service.version") or _extract_field(source, "service.version")
    trace_id = _extract_field(source, "traceId") or _extract_field(source, "trace_id")
    span_id = _extract_field(source, "spanId") or _extract_field(source, "span_id")
    document_id = hit.get("_id")
    identifiers = {key: str(value) for key, value in
        (("document_id", document_id), ("trace_id", trace_id), ("span_id", span_id)) if value is not None}

    resource = _extract_field(source, "resource")
    resource_attributes: dict[str, Any] = {}
    if isinstance(resource, dict):
        for name in ("service.name", "service.namespace", "service.version", "service.instance.id",
                     "deployment.environment.name", "host.name", "k8s.namespace.name", "cloud.region", "cloud.provider"):
            value = _extract_field(resource, name)
            if value is not None:
                resource_attributes[name] = value
    for name, value in (("service.name", service), ("service.namespace", namespace), ("service.version", version)):
        if value is not None:
            resource_attributes.setdefault(name, value)

    log_attributes = _extract_field(source, "attributes") or _extract_field(source, "log.attributes") or {}
    if not isinstance(log_attributes, dict):
        log_attributes = {"source_value": log_attributes}
    source_fields = {field: _extract_field(source, field) for field in
        ("@timestamp", "Timestamp", "severity.text", "severityText", "severityNumber")
        if _extract_field(source, field) is not None}
    for field in service_fields:
        value = _extract_field(source, field)
        if value is not None:
            source_fields[field] = value

    issues = [timestamp_issue] if timestamp_issue else []
    if severity_raw is None:
        issues.append("severity_missing")
    elif severity_canonical == "unknown":
        issues.append("severity_unrecognized")
    if message is None:
        issues.append("message_missing")
    severity_number_raw = _extract_field(source, "severityNumber")
    try:
        severity_number = int(severity_number_raw) if severity_number_raw is not None else None
    except (TypeError, ValueError):
        severity_number = None
        issues.append("severity_number_invalid")
    if namespace is not None and not isinstance(namespace, str):
        namespace = None
        issues.append("service_namespace_invalid")
    if version is not None and not isinstance(version, str):
        version = None
        issues.append("service_version_invalid")

    query_interval = ({"start": datetime_to_utc(args.start), "end": datetime_to_utc(args.end)}
                      if args is not None else {})
    return TelemetryEnvelope(
        record_id=str(document_id) if document_id is not None else None,
        provider="opensearch", service_name=service, service_namespace=namespace,
        service_version=version, observed_at=timestamp, original_identifiers=identifiers,
        resource_attributes=resource_attributes,
        provenance={"operation": "query_logs", "endpoint": "_search", "index_pattern": index_pattern,
            "query_interval": query_interval, "severity_filter": args.severity if args else None},
        normalization_issues=tuple(issues),
        record=LogPayload(document_id=str(document_id) if document_id is not None else None,
            timestamp=timestamp, source_timestamp=raw_timestamp, timestamp_source=timestamp_source,
            severity=severity_canonical, source_severity=source_severity,
            severity_number=severity_number,
            message=message, trace_id=str(trace_id) if trace_id is not None else None,
            span_id=str(span_id) if span_id is not None else None,
            log_attributes=log_attributes, source_fields=source_fields),
    )


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------


class OpenSearchLogAdapter:
    """Read structured logs from OpenSearch.

    Uses pre-defined query templates.  No arbitrary OpenSearch DSL is
    accepted from the LLM or user.
    """

    def __init__(self, config: ProviderConfig) -> None:
        self._config = config
        self._base_url = (config.opensearch_url or "").rstrip("/")
        self._index_pattern = config.log_index_pattern

    # ------------------------------------------------------------------
    # TelemetryProvider protocol surface
    # ------------------------------------------------------------------

    def query(self, tool: ToolName, arguments: ToolArgs) -> ToolObservation:
        if tool is ToolName.QUERY_LOGS:
            assert isinstance(arguments, QueryLogsArgs)
            observation = self._query_logs(arguments)
        else:
            observation = ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message=f"OpenSearchLogAdapter does not handle {tool.value}",
            )
        return observation.with_provenance(provider=PROVIDER_ID, adapter_id=ADAPTER_ID,
                                           adapter_version=ADAPTER_VERSION)

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def _post(self, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        """Execute a POST request; return (status_code, parsed_body).

        Returns (0, None) on connection/timeout failure.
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
                response = client.post(url, json=body)
                try:
                    resp_body = response.json()
                except Exception:
                    resp_body = None
                return response.status_code, resp_body
        except httpx.TimeoutException:
            log.warning("OpenSearch request timed out: %s", url)
            return 0, None
        except Exception as exc:
            log.warning("OpenSearch request failed: %s: %s", url, exc)
            return 0, None

    def _get(self, path: str) -> tuple[int, Any]:
        """Execute a GET request; return (status_code, parsed_body)."""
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
                response = client.get(url)
                try:
                    body = response.json()
                except Exception:
                    body = None
                return response.status_code, body
        except httpx.TimeoutException:
            log.warning("OpenSearch GET request timed out: %s", url)
            return 0, None
        except Exception as exc:
            log.warning("OpenSearch GET request failed: %s: %s", url, exc)
            return 0, None

    # ------------------------------------------------------------------
    # Query implementations
    # ------------------------------------------------------------------

    def _query_logs(self, args: QueryLogsArgs) -> ToolObservation:
        query_body = _build_query(args, self._index_pattern)
        path = f"/{self._index_pattern}/_search"
        status, body = self._post(path, query_body)

        if status == 0:
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message="OpenSearch is unreachable or the request timed out",
            )
        if status == 404:
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message=(
                    f"OpenSearch index {self._index_pattern!r} does not exist; "
                    "logs may not have been ingested yet"
                ),
            )
        if status == 401 or status == 403:
            return ToolObservation(
                outcome=EvidenceOutcome.UNAVAILABLE,
                message=f"OpenSearch authentication/authorization failed (HTTP {status})",
            )
        if status != 200:
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message=f"OpenSearch returned HTTP {status} for log query",
            )
        if not isinstance(body, dict):
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message="OpenSearch returned a malformed response (expected JSON object)",
            )

        hits_wrapper = body.get("hits") or {}
        if not isinstance(hits_wrapper, dict):
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message="OpenSearch response has unexpected 'hits' format",
            )

        raw_hits: list[Any] = hits_wrapper.get("hits") or []
        if not isinstance(raw_hits, list):
            return ToolObservation(
                outcome=EvidenceOutcome.ERROR,
                message="OpenSearch 'hits.hits' is not a list",
            )

        # An empty hit list means the query succeeded but no records matched.
        # This is EMPTY evidence, NOT proof that no failure occurred.
        if not raw_hits:
            label = f"{args.severity} " if args.severity else ""
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=(
                    f"no {label}logs found for service {args.service!r} "
                    "in the incident window"
                ),
            )

        if any(not isinstance(hit, dict) for hit in raw_hits):
            return ToolObservation(outcome=EvidenceOutcome.ERROR, message="OpenSearch hits contain a non-object record")
        try:
            records = tuple(_normalize_hit(hit, args, self._index_pattern) for hit in raw_hits)
        except (TypeError, ValueError) as exc:
            return ToolObservation(outcome=EvidenceOutcome.ERROR, message=f"OpenSearch hit normalization failed: {exc}")
        if not records:
            return ToolObservation(
                outcome=EvidenceOutcome.EMPTY,
                message=f"no parseable log records for {args.service!r} in the incident window",
            )
        return ToolObservation(outcome=EvidenceOutcome.OBSERVED, records=records)

    # ------------------------------------------------------------------
    # Capability check
    # ------------------------------------------------------------------

    def check(self) -> tuple[bool, str]:
        """Return ``(reachable, message)`` via the cluster health endpoint."""
        if not self._base_url:
            return False, "not configured"
        status, body = self._get("/_cluster/health")
        if status == 0:
            return False, "unreachable (connection failed or timed out)"
        if status == 200 and isinstance(body, dict):
            cluster_status = body.get("status", "")
            if cluster_status in ("green", "yellow"):
                return True, f"available (cluster status: {cluster_status})"
            return False, f"cluster status: {cluster_status}"
        return False, f"HTTP {status}"


__all__ = ["OpenSearchLogAdapter"]
