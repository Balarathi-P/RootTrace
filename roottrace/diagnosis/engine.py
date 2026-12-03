from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any

from roottrace.diagnosis.analysis import ANALYSIS_VERSION, analyze_evidence
from roottrace.diagnosis.snapshot import verify_snapshot
from roottrace.persistence.models import EvidenceSnapshotRow

ALGORITHM_VERSION = "1"


def _candidate_id(category: str, pattern: str, service: str | None, dependency: str | None = None) -> str:
    value = "|".join((category, pattern, service or "", dependency or ""))
    return "candidate-" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _generate_candidates(analysis: dict[str, Any], incident_category: str) -> list[dict[str, Any]]:
    metrics = [item for item in analysis["metric_anomalies"] if item.get("category") == incident_category]
    trace = analysis
    components = trace["suspicious_components"]
    dependencies = trace["dependency_observations"]
    candidates: dict[str, dict[str, Any]] = {}

    def add(pattern: str, service: str | None, dependency: str | None, predictions: list[dict[str, Any]], refs: set[str], fault_category: str):
        if not predictions:
            return
        candidate_id = _candidate_id(incident_category, pattern, service, dependency)
        if candidate_id in candidates:
            candidates[candidate_id]["available_evidence_references"] = sorted(set(candidates[candidate_id]["available_evidence_references"]) | refs)
            return
        requirements = sorted({prediction["required_evidence"] for prediction in predictions})
        candidates[candidate_id] = {"candidate_id": candidate_id, "fault_category": fault_category,
            "pattern": pattern, "suspected_service": service, "suspected_component": None,
            "suspected_dependency": {"source_service": service, "destination_service": dependency} if dependency else None,
            "incident_category": incident_category, "predictions": predictions,
            "required_evidence": requirements, "available_evidence_references": sorted(refs),
            "missing_evidence_requirements": []}

    if incident_category == "latency":
        target_services = {item.get("service") for item in metrics if item["status"] in ("ANOMALOUS", "NORMAL") and item.get("service")}
        target_services |= {item["service"] for item in components if item["slow_trace_count"] > 0 and item.get("service")}
        for service in sorted(target_services):
            own_metrics = [item for item in metrics if item.get("service") == service]
            own_components = [item for item in components if item.get("service") == service]
            refs = {ref for item in own_metrics for ref in item["evidence_references"]}
            refs |= {ref.split("#", 1)[0] for item in own_components for ref in item["record_references"]}
            predictions = []
            if own_metrics:
                predictions.append({"prediction_id": "latency_metric_anomalous", "statement": f"{service} has latency above its configured threshold or baseline.", "required_evidence": "latency_metric"})
            if own_components or any(item["signal_available"]["traces"] for item in [analysis["evidence_completeness"]]):
                predictions.append({"prediction_id": "slow_spans_in_service", "statement": f"Slow spans occur in {service} operations.", "required_evidence": "trace_spans"})
            add("service_slowdown", service, None, predictions, refs, "service_component_slowdown")
        for edge in dependencies:
            dest = edge.get("destination_service")
            if not dest or dest not in target_services:
                continue
            own_metrics = [item for item in metrics if item.get("service") == dest]
            own_components = [item for item in components if item.get("service") == dest and item["slow_trace_count"] > 0]
            refs = {edge["evidence_id"]} | {ref.split("#", 1)[0] for item in own_components for ref in item["record_references"]}
            refs |= {item for metric in own_metrics for item in metric["evidence_references"]}
            if own_metrics or own_components:
                add("dependency_slowdown", edge.get("source_service"), dest,
                    [{"prediction_id": "dependency_degradation", "statement": f"Observed requests to dependency {dest} show latency degradation.", "required_evidence": "dependency_metric_or_span"}], refs, "dependency_slowdown")
        # Co-occurring error evidence can test, but cannot establish, an error-related latency pattern.
        for service in sorted(target_services):
            error_traces = {trace_id for item in trace["error_component_keys"] if item.get("service") == service for trace_id in item["trace_ids"]}
            if error_traces:
                refs = {ref.split("#", 1)[0] for item in components if item.get("service") == service for ref in item["record_references"]}
                add("error_related_latency", service, None,
                    [{"prediction_id": "latency_and_error_cooccur", "statement": f"Latency degradation and errors co-occur in {service} traces; this is association only.", "required_evidence": "latency_and_error_signals"}], refs, "error_related_latency")
    else:
        error_services = {item.get("service") for item in metrics if item["status"] in ("ANOMALOUS", "NORMAL") and item.get("service")}
        error_services |= {item["service"] for item in components if item["error_trace_count"] > 0 and item.get("service")}
        error_services |= {item.get("service") for item in analysis["logs"]["correlated"] + analysis["logs"]["uncorrelated"] if item.get("severity") == "error" and item.get("service")}
        for service in sorted(error_services):
            own_metrics = [item for item in metrics if item.get("service") == service]
            own_components = [item for item in components if item.get("service") == service and item["error_trace_count"] > 0]
            own_logs = [item for item in analysis["logs"]["correlated"] + analysis["logs"]["uncorrelated"] if item.get("service") == service and item.get("severity") == "error"]
            refs = {item for metric in own_metrics for item in metric["evidence_references"]}
            refs |= {ref.split("#", 1)[0] for component in own_components for ref in component["record_references"]}
            refs |= {item["evidence_id"] for item in own_logs}
            predictions = []
            if own_metrics:
                predictions.append({"prediction_id": "error_rate_anomalous", "statement": f"{service} has an elevated error rate.", "required_evidence": "error_rate_metric"})
            if own_components:
                predictions.append({"prediction_id": "error_spans_in_service", "statement": f"Error spans occur in {service}.", "required_evidence": "trace_spans"})
            if own_logs:
                predictions.append({"prediction_id": "correlated_error_logs", "statement": f"Error logs are associated with {service}.", "required_evidence": "correlated_logs"})
            elif analysis["evidence_completeness"]["signal_available"]["logs"]:
                predictions.append({"prediction_id": "correlated_error_logs", "statement": f"Error logs are associated with {service}.", "required_evidence": "correlated_logs"})
            add("service_error_increase", service, None, predictions, refs, "service_component_error_increase")
        for edge in dependencies:
            dest, source = edge.get("destination_service"), edge.get("source_service")
            if not dest or dest not in error_services:
                continue
            refs = {edge["evidence_id"]}
            refs |= {ref for item in metrics if item.get("service") == dest and item.get("category") == "error_rate" for ref in item["evidence_references"]}
            refs |= {ref.split("#", 1)[0] for item in components if item.get("service") == dest and item["error_trace_count"] > 0 for ref in item["record_references"]}
            add("dependency_error", source, dest,
                [{"prediction_id": "dependency_error_observed", "statement": f"Error evidence exists for dependency {dest} on an observed request path.", "required_evidence": "dependency_error_trace_or_metric"}], refs, "dependency_error_increase")
            add("error_propagation", source, dest,
                [{"prediction_id": "error_and_upstream_path_cooccur", "statement": f"Errors at {dest} co-occur with an observed upstream path from {source}; ordering does not establish causation.", "required_evidence": "trace_path_and_error"}], refs, "error_propagation")
    return sorted(candidates.values(), key=lambda item: item["candidate_id"])


def _verify_candidates(candidates: list[dict[str, Any]], analysis: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    metrics = analysis["metric_anomalies"]
    spans = analysis["spans"]
    errors = analysis["error_component_keys"]
    slow = analysis["slow_component_keys"]
    signal = analysis["evidence_completeness"]["signal_available"]
    logs = analysis["logs"]["correlated"] + analysis["logs"]["uncorrelated"]
    for candidate in candidates:
        ledger = []
        service = candidate["suspected_dependency"]["destination_service"] if candidate["suspected_dependency"] else candidate["suspected_service"]
        for prediction in candidate["predictions"]:
            pid = prediction["prediction_id"]
            relevant_metrics = [item for item in metrics if item.get("service") == service and item.get("category") == candidate["incident_category"]]
            if pid in ("latency_metric_anomalous", "error_rate_anomalous"):
                evidence_families = ["metrics"]
                anomalous = [item for item in relevant_metrics if item["status"] == "ANOMALOUS"]
                normal = [item for item in relevant_metrics if item["status"] == "NORMAL"]
                refs = sorted({ref for item in anomalous + normal for ref in item.get("evidence_references", [])})
                if anomalous:
                    status, explanation = "SUPPORTED", "The mapped metric exceeded its recorded baseline or configured threshold."
                elif normal:
                    status, explanation = "CONTRADICTED", "The mapped metric was observed below its recorded threshold."
                else:
                    status, explanation = "UNKNOWN", "No compatible metric result is available; collection gaps are not normal evidence."
            elif pid in ("slow_spans_in_service", "dependency_degradation"):
                evidence_families = ["traces"]
                if pid == "dependency_degradation":
                    metric_anomalous = [item for item in relevant_metrics if item["status"] == "ANOMALOUS"]
                    if metric_anomalous:
                        status, explanation = "SUPPORTED", "The dependency metric exceeded its recorded baseline or configured threshold on the observed edge."
                        refs = sorted({ref for item in metric_anomalous for ref in item["evidence_references"]})
                        evidence_families = ["metrics", "traces"]
                        ledger.append({"prediction": prediction, "status": status, "evidence_references": refs,
                            "explanation": explanation, "missing_evidence": [], "verification_method": "deterministic_rules",
                            "verification_version": ALGORITHM_VERSION, "evidence_families": evidence_families})
                        continue
                selected = [item for item in slow if item.get("service") == service]
                valid_service_spans = [item for item in spans if item.get("service") == service and item.get("duration_ns") is not None]
                if selected:
                    status, explanation = "SUPPORTED", "Slow spans were observed for this service in the frozen trace evidence."
                    refs = sorted({span["evidence_id"] for span in spans if span["service"] == service and span.get("duration_ns", 0) >= 1_000_000_000})
                elif valid_service_spans:
                    status, explanation = "CONTRADICTED", "Complete observed spans for this service did not exceed the configured slow-span threshold."
                    refs = sorted({span["evidence_id"] for span in valid_service_spans})
                else:
                    status, explanation, refs = "UNKNOWN", "No sufficiently complete spans are available for this service.", []
            elif pid == "error_spans_in_service":
                evidence_families = ["traces"]
                selected = [item for item in errors if item.get("service") == service]
                valid = [item for item in spans if item.get("service") == service and item.get("status") is not None]
                if selected:
                    status, explanation = "SUPPORTED", "Error spans were observed for this service."
                    refs = sorted({span["evidence_id"] for span in spans if span.get("service") == service and span.get("status") == "error"})
                elif valid:
                    status, explanation, refs = "CONTRADICTED", "Observed spans with explicit statuses contain no error span for this service."
                    refs = sorted({span["evidence_id"] for span in valid})
                else:
                    status, explanation, refs = "UNKNOWN", "Span status is missing or trace evidence is unavailable.", []
            elif pid == "correlated_error_logs":
                evidence_families = ["logs"]
                selected = [item for item in logs if item.get("service") == service and item.get("severity") == "error"]
                if selected:
                    status, explanation = "SUPPORTED", "Error-severity logs with service or trace/span correlation were observed."
                    refs = sorted({item["evidence_id"] for item in selected})
                elif signal["logs"] and logs:
                    status, explanation = "CONTRADICTED", "Observed log records contain no correlated error-severity event for this service."
                    refs = sorted({item["evidence_id"] for item in logs if item.get("service") == service})
                else:
                    status, explanation, refs = "UNKNOWN", "Logs were empty, unavailable, or lacked usable correlation fields.", []
            elif pid == "dependency_error_observed":
                evidence_families = ["traces"]
                refs = sorted({edge["evidence_id"] for edge in analysis["dependency_observations"] if edge.get("destination_service") == service})
                error_refs = sorted({span["evidence_id"] for span in spans if span.get("service") == service and span.get("status") == "error"})
                metric_refs = sorted({ref for item in relevant_metrics if item["status"] == "ANOMALOUS" for ref in item["evidence_references"]})
                if error_refs or metric_refs:
                    status, explanation = "SUPPORTED", "Dependency error evidence co-occurs with a structurally observed dependency edge; this does not prove causation."
                    refs = sorted(set(refs + error_refs + metric_refs))
                    if metric_refs:
                        evidence_families.append("metrics")
                elif any(span.get("service") == service and span.get("status") in ("ok", "error") for span in spans):
                    status, explanation = "CONTRADICTED", "Explicit dependency spans showed no error and no error-rate anomaly was found."
                else:
                    status, explanation = "UNKNOWN", "Dependency edge alone is topology evidence, not evidence of degradation."
            elif pid in ("error_and_upstream_path_cooccur", "latency_and_error_cooccur"):
                evidence_families = ["traces"]
                if pid == "latency_and_error_cooccur":
                    error_refs = {span["evidence_id"] for span in spans if span.get("service") == service and span.get("status") == "error"}
                    metric_refs = {ref for item in relevant_metrics if item["status"] == "ANOMALOUS" for ref in item["evidence_references"]}
                    refs = sorted(error_refs | metric_refs)
                    if metric_refs:
                        evidence_families.append("metrics")
                    explanation = "Latency and error observations co-occur; correlation does not prove that errors caused latency."
                else:
                    refs = sorted({edge["evidence_id"] for edge in analysis["dependency_observations"]
                                   if edge.get("destination_service") == candidate.get("suspected_dependency", {}).get("destination_service")})
                    explanation = "Error and request-path evidence co-occur, but ordering does not establish propagation or causality."
                status = "BORDERLINE"
            else:
                evidence_families = []
                status, explanation, refs = "UNKNOWN", "Prediction type is not implemented by this verification version.", []
            ledger.append({"prediction": prediction, "status": status, "evidence_references": refs,
                "explanation": explanation, "missing_evidence": [] if status != "UNKNOWN" else [prediction["required_evidence"]],
                "verification_method": "deterministic_rules", "verification_version": ALGORITHM_VERSION,
                "evidence_families": evidence_families})
        candidate["evidence_ledger"] = ledger
        candidate["missing_evidence_requirements"] = sorted({missing for item in ledger for missing in item["missing_evidence"]})
        candidate["available_evidence_references"] = sorted(set(candidate["available_evidence_references"]) | {ref for item in ledger for ref in item["evidence_references"]})
    return candidates


def _rank(candidates: list[dict[str, Any]], sufficiency: str, analysis: dict[str, Any]) -> tuple[list[dict[str, Any]], str, dict[str, Any], list[str]]:
    analysis_spans = analysis.get("spans", [])
    for candidate in candidates:
        ledger = candidate["evidence_ledger"]
        statuses = [item["status"] for item in ledger]
        supported = [item for item in ledger if item["status"] == "SUPPORTED"]
        contradicted = [item for item in ledger if item["status"] == "CONTRADICTED"]
        unknown = [item for item in ledger if item["status"] == "UNKNOWN"]
        independent_families = sorted({family for item in supported for family in item.get("evidence_families", [])})
        primary_supported = sum(1 for item in supported if item["prediction"].get("required_evidence") in ("latency_metric", "error_rate_metric", "dependency_metric_or_span", "dependency_error_trace_or_metric"))
        attribution = "HIGH" if any(item.get("service") == candidate.get("suspected_service") for item in analysis_spans) else "LOW"
        temporal = "LOW"
        if candidate.get("suspected_dependency"):
            # Dependency edge supplies a structural caller/callee pair. Confidence remains medium
            # even with precise timestamps because trace order alone is not causation.
            temporal = "MEDIUM" if any(item.get("timestamp_precision_ns") == 1 for item in analysis_spans
                if item.get("service") in (candidate["suspected_service"], candidate["suspected_dependency"]["destination_service"])) else "LOW"
            attribution = "MEDIUM" if candidate.get("suspected_dependency") else attribution
        else:
            temporal = "MEDIUM" if any(item.get("timestamp_precision_ns") == 1 and item.get("service") == candidate.get("suspected_service") for item in analysis_spans) else "LOW"
        candidate["ranking_basis"] = {"primary_supported_predictions": primary_supported,
            "supported_predictions": len(supported), "contradicted_predictions": len(contradicted),
            "unknown_predictions": len(unknown), "independent_signal_families": independent_families,
            "data_sufficiency": sufficiency,
            "temporal_confidence": temporal,
            "attribution_quality": attribution,
            "ordering_rule": "lexicographic: primary support, total support, distinct source families, precise temporal evidence, direct attribution, fewer contradictions, fewer unknowns"}
        candidate["ranking_reasons"] = [
            f"{primary_supported} primary and {len(supported)} total predictions supported",
            f"{len(independent_families)} distinct evidence signal families support the candidate",
            f"{len(contradicted)} contradictions and {len(unknown)} unknown predictions",
            "trace structure is observational and does not establish causality",
        ]
    temporal_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    attribution_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    candidates.sort(key=lambda item: (-item["ranking_basis"]["primary_supported_predictions"],
        -item["ranking_basis"]["supported_predictions"],
        -len(item["ranking_basis"]["independent_signal_families"]),
        -temporal_rank[item["ranking_basis"]["temporal_confidence"]],
        -attribution_rank[item["ranking_basis"]["attribution_quality"]],
        item["ranking_basis"]["contradicted_predictions"], item["ranking_basis"]["unknown_predictions"], item["candidate_id"]))
    limitations = []
    if sufficiency != "SUFFICIENT":
        limitations.append("Relevant metric and trace coverage is incomplete; diagnosis abstains.")
    if any(candidate["ranking_basis"]["temporal_confidence"] == "LOW" for candidate in candidates):
        limitations.append("Cross-service timing and parentage are observational; they do not prove causality.")
    if not candidates:
        return candidates, "UNEXPLAINED", {"status": "INSUFFICIENT" if sufficiency != "SUFFICIENT" else "NO_SUPPORTED_CANDIDATE"}, limitations
    top = candidates[0]
    top_basis = top["ranking_basis"]
    supported = top_basis["supported_predictions"]
    signal_count = len(top_basis["independent_signal_families"])
    plausible = [candidate for candidate in candidates if candidate["ranking_basis"]["supported_predictions"] > 0
        and candidate["ranking_basis"]["contradicted_predictions"] == 0]
    same_rank = len(plausible) > 1 and all(
        (candidate["ranking_basis"]["primary_supported_predictions"], candidate["ranking_basis"]["supported_predictions"],
         len(candidate["ranking_basis"]["independent_signal_families"])) ==
        (plausible[0]["ranking_basis"]["primary_supported_predictions"], plausible[0]["ranking_basis"]["supported_predictions"],
         len(plausible[0]["ranking_basis"]["independent_signal_families"])) for candidate in plausible[1:])
    if sufficiency != "SUFFICIENT":
        status = "UNEXPLAINED"
    elif not supported:
        status = "UNEXPLAINED"
    elif same_rank:
        status = "AMBIGUOUS"
    elif supported >= 2 and signal_count >= 2 and not top_basis["contradicted_predictions"]:
        status = "CONCLUSIVE"
    else:
        status = "AMBIGUOUS"
    data_status = {"status": sufficiency, "relevant_candidate_count": len(candidates),
        "sufficient_for_conclusion": sufficiency == "SUFFICIENT" and status == "CONCLUSIVE"}
    return candidates, status, data_status, limitations


def diagnose(session, snapshot: EvidenceSnapshotRow, incident_category: str,
             metric_rules: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    if incident_category not in ("latency", "error_rate"):
        raise ValueError("incident_category must be latency or error_rate")
    integrity = verify_snapshot(session, snapshot)
    if integrity["status"] != "VALID":
        raise ValueError(f"snapshot integrity is {integrity['status']}; diagnosis refused")
    analysis = analyze_evidence(integrity["evidence_rows"], snapshot.manifest, incident_category, metric_rules)
    candidates = _generate_candidates(analysis, incident_category)
    candidates = _verify_candidates(candidates, analysis)
    ranked, status, data_status, limitations = _rank(candidates, analysis["evidence_completeness"]["data_sufficiency"], analysis)
    return {"analysis_version": ANALYSIS_VERSION, "algorithm_version": ALGORITHM_VERSION,
        "snapshot_id": snapshot.id, "snapshot_hash": snapshot.content_hash,
        "incident_category": incident_category, "diagnosis_status": status,
        "data_sufficiency": data_status, "analysis": analysis,
        "ranked_candidates": ranked,
        "strongest_supported_candidate": ranked[0] if ranked else None,
        "limitations": limitations,
        "explanation": "Candidates are ranked from deterministic evidence ledgers. This localizes evidence, not causality."}
