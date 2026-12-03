from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timezone
from statistics import median
from typing import Any

ANALYSIS_VERSION = "1"
UTC = timezone.utc

# Explicit RootTrace metric catalogue. Thresholds are configuration values and
# are included in every result; installations can supply a new mapping in a later API revision.
DEFAULT_METRIC_RULES: dict[str, dict[str, Any]] = {
    "latency_p95_ms": {"category": "latency", "units": ("ms",), "absolute_threshold": 1000.0},
    "error_rate": {"category": "error_rate", "units": ("ratio", "1"), "absolute_threshold": 0.05},
}


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(UTC)
    except ValueError:
        return None


def _ns(record: dict[str, Any], key_ns: str, key_time: str) -> int | None:
    value = record.get(key_ns)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    stamp = _parse_time(record.get(key_time))
    if stamp is None:
        return None
    return int(stamp.timestamp() * 1_000_000_000)


def _reference(evidence_row: Any, record: dict[str, Any], index: int) -> str:
    identity = record.get("record_id") or (record.get("original_identifiers") or {}).get("span_id") or (record.get("record") or {}).get("document_id") or index
    return f"{evidence_row.id}#{identity}"


def _median_threshold(baseline: list[float]) -> tuple[float | None, float | None, str]:
    if len(baseline) < 3:
        return None, None, "fewer_than_3_baseline_samples"
    center = float(median(baseline))
    mad = float(median([abs(value - center) for value in baseline]))
    threshold = center + max(3.5 * 1.4826 * mad, abs(center) * 0.1, 1e-12)
    return center, threshold, "median_mad_3_5_with_10pct_floor"


def _metric_analysis(rows: list[Any], incident_start: datetime, incident_end: datetime,
                     rules: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    missing: list[dict[str, Any]] = []
    for row in rows:
        payload = row.normalized_payload or {}
        args = payload.get("arguments") or {}
        query_metric = args.get("metric")
        if row.evidence_type != "query_metrics":
            continue
        if row.state != "observed":
            candidate_rule = rules.get(query_metric)
            metric_category = candidate_rule.get("category") if candidate_rule else None
            missing.append({"metric": query_metric, "category": metric_category,
                "status": "COLLECTION_ERROR" if row.state == "error" else "INSUFFICIENT_DATA",
                "collection_outcome": row.state, "evidence_references": [row.id],
                "sample_count": 0, "time_coverage": None,
                "explanation": payload.get("message") or f"Metric collection outcome was {row.state}."})
            continue
        for index, envelope in enumerate(payload.get("records") or []):
            if not isinstance(envelope, dict):
                continue
            record = envelope.get("record") or {}
            metric = record.get("metric")
            rule = rules.get(metric)
            labels = record.get("labels") or {}
            service = envelope.get("service_name") or labels.get("service_name") or labels.get("service")
            unit = record.get("unit")
            ref = _reference(row, envelope, index)
            if not rule:
                missing.append({"metric": metric, "category": None, "status": "UNSUPPORTED",
                    "collection_outcome": row.state, "evidence_references": [row.id], "record_references": [ref],
                    "sample_count": 1, "time_coverage": None,
                    "explanation": "Metric identity is not present in the explicit diagnosis mapping."})
                continue
            if unit not in rule["units"]:
                missing.append({"metric": metric, "category": rule["category"], "status": "UNSUPPORTED",
                    "collection_outcome": row.state, "evidence_references": [row.id], "record_references": [ref],
                    "sample_count": 1, "time_coverage": None,
                    "explanation": f"Unit {unit!r} is not compatible with the configured metric mapping."})
                continue
            raw_value = record.get("value")
            if not isinstance(raw_value, (int, float)) or isinstance(raw_value, bool) or not math.isfinite(float(raw_value)):
                missing.append({"metric": metric, "category": rule["category"], "status": "INSUFFICIENT_DATA",
                    "collection_outcome": row.state, "evidence_references": [row.id], "record_references": [ref],
                    "sample_count": 0, "time_coverage": None, "explanation": "Metric value is missing or non-finite."})
                continue
            eval_at = _parse_time(record.get("evaluation_timestamp") or envelope.get("observed_at"))
            start = _parse_time(record.get("query_window_start") or args.get("start"))
            end = _parse_time(record.get("query_window_end") or args.get("end"))
            compatible_labels = {key: value for key, value in labels.items() if key not in ("instance", "pod", "container")}
            group_key = (metric, unit, service, envelope.get("service_namespace"), tuple(sorted(compatible_labels.items())))
            groups[group_key].append({"value": float(raw_value), "evaluation": eval_at, "start": start, "end": end,
                "ref": ref, "evidence_id": row.id, "rule": rule, "labels": labels,
                "source_metric_names": record.get("source_metric_names") or [],
                "query_expression": record.get("query_expression"), "aggregation": record.get("aggregation")})

    results = list(missing)
    for key, points in sorted(groups.items(), key=lambda item: repr(item[0])):
        metric, unit, service, namespace, _labels = key
        points.sort(key=lambda point: (point["evaluation"] or datetime.min.replace(tzinfo=UTC), point["ref"]))
        baseline = [point["value"] for point in points if point["end"] and point["end"] <= incident_start]
        current = [point for point in points if point["evaluation"] is None or point["evaluation"] >= incident_start]
        values = [point["value"] for point in current]
        rule = points[0]["rule"]
        if not current:
            status, observed, method = "INSUFFICIENT_DATA", None, "no_current_sample_in_incident_interval"
            center, threshold = _median_threshold(baseline)[:2]
        else:
            observed = float(median(values))
            center, threshold, method = _median_threshold(baseline)
            if threshold is None:
                threshold = float(rule["absolute_threshold"])
                center = None
                method = "configured_absolute_threshold"
            # Latency threshold is exceeded strictly; ratio degradation includes the configured boundary.
            if metric == "latency_p95_ms":
                status = "ANOMALOUS" if observed > threshold else "NORMAL"
            else:
                status = "ANOMALOUS" if observed >= threshold else "NORMAL"
        timestamps = [point["evaluation"] for point in points if point["evaluation"]]
        results.append({"metric": metric, "category": rule["category"], "service": service,
            "service_namespace": namespace, "unit": unit, "labels": points[0]["labels"],
            "source_metric_names": sorted({name for point in points for name in point["source_metric_names"]}),
            "status": status, "method": method, "method_parameters": {"baseline_minimum": 3,
                "mad_multiplier": 3.5, "baseline_relative_floor": 0.1,
                "configured_absolute_threshold": rule["absolute_threshold"]},
            "baseline": {"sample_count": len(baseline), "median": center, "threshold": threshold},
            "observed_value": observed, "threshold": threshold,
            "current_sample_count": len(values), "total_sample_count": len(points),
            "time_coverage": {"start": min(timestamps).isoformat().replace("+00:00", "Z") if timestamps else None,
                              "end": max(timestamps).isoformat().replace("+00:00", "Z") if timestamps else None},
            "evaluation_timestamps": [item.isoformat().replace("+00:00", "Z") for item in timestamps],
            "requested_intervals": [{"start": point["start"].isoformat().replace("+00:00", "Z") if point["start"] else None,
                                      "end": point["end"].isoformat().replace("+00:00", "Z") if point["end"] else None} for point in points],
            "query_expressions": sorted({point["query_expression"] for point in points if point["query_expression"]}),
            "evidence_references": sorted({point["evidence_id"] for point in points}),
            "record_references": [point["ref"] for point in points]})
    return results


def _trace_analysis(rows: list[Any]) -> dict[str, Any]:
    spans: dict[str, dict[str, Any]] = {}
    dependencies: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    trace_spans: dict[str, list[str]] = defaultdict(list)
    slow_components: dict[tuple[str | None, str | None], set[str]] = defaultdict(set)
    error_components: dict[tuple[str | None, str | None], set[str]] = defaultdict(set)
    for row in rows:
        if row.evidence_type not in ("query_traces", "get_dependencies") or row.state != "observed":
            continue
        for index, envelope in enumerate((row.normalized_payload or {}).get("records") or []):
            if not isinstance(envelope, dict):
                continue
            record = envelope.get("record") or {}
            ref = _reference(row, envelope, index)
            if record.get("evidence_type") == "dependency":
                dependencies.append({"source_service": record.get("source_service"),
                    "destination_service": record.get("destination_service"), "trace_id": record.get("trace_id"),
                    "parent_span_id": record.get("parent_span_id"), "span_id": record.get("span_id"),
                    "evidence_id": row.id, "record_reference": ref,
                    "observed_at": record.get("observed_at"), "structural_only": True})
                continue
            if record.get("evidence_type") != "span":
                continue
            trace_id, span_id = record.get("trace_id"), record.get("span_id")
            if not trace_id or not span_id:
                issues.append({"evidence_id": row.id, "record_reference": ref, "issue": "missing_trace_or_span_id"})
                continue
            key = f"{trace_id}/{span_id}"
            if key in spans:
                issues.append({"evidence_id": row.id, "record_reference": ref, "issue": "duplicate_span", "span_reference": spans[key]["record_reference"]})
                continue
            start_ns = record.get("start_time_unix_nano")
            end_ns = record.get("end_time_unix_nano")
            if not isinstance(start_ns, int):
                start_ns = _ns(record, "start_time_unix_nano", "start_time")
            if not isinstance(end_ns, int):
                end_ns = _ns(record, "end_time_unix_nano", "end_time")
            duration = record.get("duration_ns")
            if not isinstance(duration, int) and start_ns is not None and end_ns is not None:
                duration = end_ns - start_ns
            valid_time = start_ns is not None and end_ns is not None and end_ns >= start_ns and isinstance(duration, int) and duration >= 0
            if not valid_time:
                issues.append({"evidence_id": row.id, "record_reference": ref, "issue": "invalid_or_incomplete_span_timestamps"})
            item = {"trace_id": trace_id, "span_id": span_id, "parent_span_id": record.get("parent_span_id"),
                "service": envelope.get("service_name"), "namespace": envelope.get("service_namespace"),
                "operation": record.get("operation"), "kind": record.get("span_kind_name"),
                "start_time": record.get("start_time"), "end_time": record.get("end_time"),
                "start_ns": start_ns, "end_ns": end_ns, "duration_ns": duration if valid_time else None,
                "duration_ms": duration / 1e6 if valid_time else None, "status": record.get("status"),
                "record_reference": ref, "evidence_id": row.id, "attributes": record.get("attributes") or {},
                "timestamp_precision_ns": 1 if isinstance(record.get("start_time_unix_nano"), int) else 1000,
                "children": []}
            spans[key] = item
            trace_spans[trace_id].append(key)
            if valid_time and duration >= 1_000_000_000:
                slow_components[(item["service"], item["operation"])].add(trace_id)
            if item["status"] == "error":
                error_components[(item["service"], item["operation"])].add(trace_id)
    traces: list[dict[str, Any]] = []
    for trace_id, keys in sorted(trace_spans.items()):
        roots = []
        for key in keys:
            span = spans[key]
            parent = span["parent_span_id"]
            parent_key = f"{trace_id}/{parent}" if parent else None
            if parent_key and parent_key in spans:
                spans[parent_key]["children"].append(key)
            else:
                roots.append(key)
                if parent:
                    issues.append({"trace_id": trace_id, "span_reference": span["record_reference"], "issue": "missing_parent_span", "parent_span_id": parent})
        for key in keys:
            span = spans[key]
            covered_ns = 0
            if span["duration_ns"] is not None:
                intervals = []
                for child_key in span["children"]:
                    child = spans[child_key]
                    if child["start_ns"] is not None and child["end_ns"] is not None:
                        left = max(span["start_ns"], child["start_ns"])
                        right = min(span["end_ns"], child["end_ns"])
                        if left < right:
                            intervals.append((left, right))
                intervals.sort()
                union_end = None
                for left, right in intervals:
                    if union_end is None or left > union_end:
                        covered_ns += right - left
                        union_end = right
                    elif right > union_end:
                        covered_ns += right - union_end
                        union_end = right
                span["child_interval_union_ns"] = covered_ns
                span["unattributed_ns"] = max(0, span["duration_ns"] - covered_ns)
            else:
                span["child_interval_union_ns"] = None
                span["unattributed_ns"] = None
        def walk(key: str, path: list[dict[str, Any]], visited: set[str]):
            if key in visited:
                issues.append({"trace_id": trace_id, "span_reference": spans[key]["record_reference"], "issue": "span_cycle"})
                return
            item = spans[key]
            next_path = path + [{"service": item["service"], "operation": item["operation"], "span_reference": item["record_reference"]}]
            if not item["children"]:
                paths.append(next_path)
            else:
                for child_key in sorted(item["children"], key=lambda candidate: (spans[candidate]["start_ns"] or 0, candidate)):
                    walk(child_key, next_path, visited | {key})
        paths: list[list[dict[str, Any]]] = []
        for root in roots:
            walk(root, [], set())
        if not roots:
            issues.append({"trace_id": trace_id, "issue": "no_root_span"})
        for key in keys:
            spans[key].pop("start_ns", None)
            spans[key].pop("end_ns", None)
        traces.append({"trace_id": trace_id, "span_references": [spans[key]["record_reference"] for key in keys],
            "roots": [spans[key]["record_reference"] for key in roots], "paths": paths,
            "dependency_observations": [item for item in dependencies if item.get("trace_id") == trace_id],
            "complete": not any(issue.get("trace_id") == trace_id and issue["issue"] in ("missing_parent_span", "invalid_or_incomplete_span_timestamps", "no_root_span") for issue in issues)})
    components = []
    all_component_keys = set(slow_components) | set(error_components)
    for service, operation in sorted(all_component_keys, key=repr):
        components.append({"service": service, "operation": operation,
            "slow_trace_count": len(slow_components.get((service, operation), set())),
            "error_trace_count": len(error_components.get((service, operation), set())),
            "trace_ids": sorted(slow_components.get((service, operation), set()) | error_components.get((service, operation), set())),
            "record_references": sorted(item["record_reference"] for item in spans.values() if item["service"] == service and item["operation"] == operation),
            "attribution": "span service and operation; correlation is not causation"})
    return {"traces": traces, "spans": list(spans.values()), "dependencies": dependencies,
        "suspicious_components": components, "issues": issues,
        "slow_component_keys": [{"service": service, "operation": operation, "trace_ids": sorted(ids)} for (service, operation), ids in slow_components.items()],
        "error_component_keys": [{"service": service, "operation": operation, "trace_ids": sorted(ids)} for (service, operation), ids in error_components.items()]}


def _log_analysis(rows: list[Any], trace_data: dict[str, Any], incident_start: datetime, incident_end: datetime) -> dict[str, Any]:
    spans = trace_data["spans"]
    correlated = []
    uncorrelated = []
    for row in rows:
        if row.evidence_type != "query_logs":
            continue
        if row.state != "observed":
            continue
        for index, envelope in enumerate((row.normalized_payload or {}).get("records") or []):
            if not isinstance(envelope, dict):
                continue
            record = envelope.get("record") or {}
            timestamp = _parse_time(record.get("timestamp"))
            trace_id, span_id = record.get("trace_id"), record.get("span_id")
            service = envelope.get("service_name")
            matches = [span for span in spans if (trace_id and span["trace_id"] == trace_id)
                or (span_id and span["span_id"] == span_id)]
            method = "trace_or_span_id" if matches else None
            if not matches and timestamp and service:
                matches = [span for span in spans if span["service"] == service
                    and _parse_time(span.get("start_time")) and _parse_time(span.get("end_time"))
                    and _parse_time(span.get("start_time")) <= timestamp <= _parse_time(span.get("end_time"))]
                if matches:
                    method = "service_and_span_interval"
            ref = _reference(row, envelope, index)
            item = {"evidence_id": row.id, "record_reference": ref, "document_id": record.get("document_id"),
                "timestamp": record.get("timestamp"), "timestamp_missing": timestamp is None,
                "severity": record.get("severity"), "severity_missing": record.get("severity") is None,
                "message": record.get("message"), "service": service, "trace_id": trace_id, "span_id": span_id,
                "correlation_method": method, "correlated_span_references": sorted(span["record_reference"] for span in matches),
                "attributes": record.get("log_attributes") or {},
                "within_investigation_interval": bool(timestamp and incident_start <= timestamp <= incident_end)}
            (correlated if matches else uncorrelated).append(item)
    return {"correlated": correlated, "uncorrelated": uncorrelated,
        "missing_timestamp_count": sum(item["timestamp_missing"] for item in correlated + uncorrelated),
        "missing_severity_count": sum(item["severity_missing"] for item in correlated + uncorrelated)}


def analyze_evidence(rows: list[Any], manifest: dict[str, Any], incident_category: str,
                     metric_rules: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    interval = manifest["investigation_interval"]
    start, end = _parse_time(interval.get("start")), _parse_time(interval.get("end"))
    if start is None or end is None or start >= end:
        raise ValueError("snapshot investigation interval is invalid")
    rules = metric_rules or DEFAULT_METRIC_RULES
    metric_results = _metric_analysis(rows, start, end, rules)
    trace_results = _trace_analysis(rows)
    log_results = _log_analysis(rows, trace_results, start, end)
    outcome_states: dict[str, list[dict[str, str]]] = {"metrics": [], "traces": [], "dependencies": [], "logs": []}
    signal_map = {"query_metrics": "metrics", "query_traces": "traces", "get_dependencies": "dependencies", "query_logs": "logs"}
    for row in rows:
        signal = signal_map.get(row.evidence_type)
        if signal:
            outcome_states[signal].append({"evidence_id": row.id, "outcome": row.state})
    observed_services = {item.get("service") for item in trace_results["spans"] if item.get("service")}
    observed_services.update(item.get("service") for item in metric_results if item.get("service"))
    observed_services.update(item.get("service") for item in log_results["correlated"] + log_results["uncorrelated"] if item.get("service"))
    record_refs = {row.id: len((row.normalized_payload or {}).get("records") or []) for row in rows}
    signal_available = {name: any(item["outcome"] == "observed" for item in outcomes) for name, outcomes in outcome_states.items()}
    missing_data = []
    for name, outcomes in outcome_states.items():
        if not outcomes or not signal_available[name]:
            missing_data.append({"signal": name, "state": "not_queried" if not outcomes else outcomes[-1]["outcome"], "evidence_ids": [item["evidence_id"] for item in outcomes]})
    metric_statuses = {item["status"] for item in metric_results}
    has_relevant_metric = any(item.get("category") == incident_category for item in metric_results)
    sufficiency = "SUFFICIENT" if has_relevant_metric and signal_available["traces"] else "INSUFFICIENT"
    return {"analysis_version": ANALYSIS_VERSION, "incident_category": incident_category,
        "affected_services": sorted(observed_services), "metric_anomalies": metric_results,
        "trace_paths": trace_results["traces"], "spans": trace_results["spans"],
        "suspicious_components": trace_results["suspicious_components"],
        "slow_component_keys": trace_results["slow_component_keys"],
        "error_component_keys": trace_results["error_component_keys"],
        "dependency_observations": trace_results["dependencies"], "logs": log_results,
        "collection_outcomes": outcome_states, "missing_data": missing_data,
        "evidence_completeness": {"signal_available": signal_available,
            "queried_signal_count": sum(bool(items) for items in outcome_states.values()),
            "total_signal_families": len(outcome_states), "record_counts": record_refs,
            "metric_statuses": sorted(metric_statuses), "data_sufficiency": sufficiency},
        "investigation_interval": interval}
