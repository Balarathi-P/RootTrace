"""Deterministic, read-only comparisons over persisted RootTrace records."""
from __future__ import annotations

from collections import defaultdict
from typing import Any


def _items(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _references(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, str):
        if value.startswith("ev-"):
            found.add(value)
    elif isinstance(value, list):
        for item in value:
            found.update(_references(item))
    elif isinstance(value, dict):
        for key, item in value.items():
            if key == "evidence_id" and isinstance(item, str):
                found.add(item)
            else:
                found.update(_references(item))
    return found


def _completeness(participant: dict[str, Any]) -> dict[str, Any]:
    events = sorted(participant["events"], key=lambda x: x["sequence"])
    evidence = participant["evidence"]
    ids = {e["evidence_id"] for e in evidence}
    issues: list[str] = []
    sequences = {e["sequence"] for e in events}
    max_sequence = max(sequences, default=0)
    gaps = [n for n in range(1, max_sequence + 1) if n not in sequences]
    if gaps:
        issues.append("Missing event sequences: " + ", ".join(map(str, gaps)))
    if not any(e["event_type"] == "investigation_created" for e in events):
        issues.append("Creation event is missing.")
    if participant["investigation"]["execution_status"] in ("completed", "failed") and not any(
        e["event_type"] in ("investigation_completed", "execution_failed") for e in events
    ):
        issues.append("Terminal investigation has no completion or failure event.")
    refs = set()
    for hypothesis in participant["hypotheses"]:
        refs.update(_references(hypothesis.get("evidence_references")))
    for event in events:
        refs.update(_references(event.get("payload")))
    dangling = sorted(refs - ids)
    if dangling:
        issues.append("Dangling evidence references: " + ", ".join(dangling))
    inv = participant["investigation"]
    missing_versions = [key for key in ("hypothesis_version", "evaluator_version", "result_schema_version") if not inv.get(key)]
    if missing_versions:
        issues.append("Missing historical version metadata: " + ", ".join(missing_versions))
    if inv["execution_status"] not in ("completed", "failed"):
        issues.append("Execution is not terminal; event history may be incomplete.")
    duplicate_ids = len({e["event_id"] for e in events}) != len(events)
    inconsistent = duplicate_ids or len(sequences) != len(events)
    if inconsistent:
        issues.append("Duplicate event identifier or sequence detected.")
    return {
        "level": "inconsistent" if inconsistent else "partial" if issues else "complete",
        "event_count": len(events), "sequence_gaps": gaps,
        "dangling_evidence_references": dangling,
        "evidence_states": [{"evidence_id": e["evidence_id"], "state": e["state"]} for e in evidence],
        "issues": issues,
    }


def _overview(investigation: dict[str, Any]) -> dict[str, Any]:
    return {key: investigation.get(key) for key in (
        "investigation_id", "service", "incident_start", "incident_end", "execution_status",
        "assessment_status", "stop_reason", "provider_mode", "hypothesis_set", "hypothesis_version",
        "evaluator_version", "result_schema_version",
    )}


def compare_persisted_investigations(participants: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare preloaded persisted rows; never calls execution or telemetry code."""
    eligible = [p for p in participants if p["investigation"]["execution_status"] == "completed"]
    overviews = [_overview(p["investigation"]) for p in participants]
    version_fields = ("hypothesis_set", "hypothesis_version", "evaluator_version", "result_schema_version")
    warnings: list[str] = []
    for field in version_fields:
        values = {p["investigation"].get(field) for p in eligible}
        if len(values) > 1:
            warnings.append(f"{field} differs across completed investigations.")
        if field == "evaluator_version" and any(not p["investigation"].get(field) for p in eligible):
            warnings.append("One or more completed investigations has no recorded evaluator version.")
    assessment_versions = {h.get("hypothesis_set_version") for p in eligible for h in p["hypotheses"]}
    if len(assessment_versions) > 1:
        warnings.append("Hypothesis assessment versions differ across persisted hypothesis records.")
    hypothesis_ids = sorted({h["hypothesis_id"] for p in eligible for h in p["hypotheses"]})
    hypotheses = []
    for hypothesis_id in hypothesis_ids:
        by_investigation = []
        descriptions: set[str] = set()
        for p in eligible:
            record = next((h for h in p["hypotheses"] if h["hypothesis_id"] == hypothesis_id), None)
            if record is None:
                by_investigation.append({"investigation_id": p["investigation"]["investigation_id"], "present": False, "reason": "No hypothesis assessment record was persisted; this is not a rejection."})
                continue
            payload = record.get("assessment") or {}
            if isinstance(payload, dict) and isinstance(payload.get("statement"), str):
                descriptions.add(payload["statement"])
            predictions = {}
            for group, state in (("supported_predictions", "supported"), ("contradicted_predictions", "contradicted"), ("missing_predictions", "missing"), ("unavailable_predictions", "unavailable")):
                for pred in _items(record.get(group)):
                    pred_id = pred.get("prediction_id")
                    if pred_id:
                        predictions[pred_id] = {**pred, "state": pred.get("state", state)}
            by_investigation.append({"investigation_id": p["investigation"]["investigation_id"], "present": True,
                "hypothesis_set_version": record.get("hypothesis_set_version"), "outcome": record.get("status"),
                "score": record.get("score"), "description": payload.get("statement") if isinstance(payload, dict) else None,
                "predictions": predictions, "evidence_references": record.get("evidence_references") or []})
        hypotheses.append({"hypothesis_id": hypothesis_id, "definition_warning": "Hypothesis description differs across records." if len(descriptions) > 1 else None, "investigations": by_investigation})

    evidence_groups: dict[tuple[str, str | None], list[dict[str, Any]]] = defaultdict(list)
    metrics: dict[tuple[str, str | None, str], list[dict[str, Any]]] = defaultdict(list)
    dependencies: dict[tuple[str, str], dict[str, Any]] = {}
    dependency_sources: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for p in eligible:
        iid = p["investigation"]["investigation_id"]
        for e in p["evidence"]:
            evidence_groups[(e["evidence_type"], e.get("source_backend"))].append({
                "investigation_id": iid, "evidence_id": e["evidence_id"], "state": e["state"],
                "source_backend": e.get("source_backend"), "evidence_type": e["evidence_type"],
                "adapter_id": e.get("adapter_id"), "adapter_version": e.get("adapter_version"),
                "normalization_version": e.get("normalization_version"),
                "query_interval": e.get("query_interval"), "observed_at": e.get("observed_at"),
                "record_count": len(e["payload"].get("records", [])) if isinstance(e.get("payload"), dict) and isinstance(e["payload"].get("records"), list) else None,
                "provenance": e.get("provenance"), "backend_identifiers": e.get("backend_identifiers"),
            })
            records = e.get("payload", {}).get("records", []) if isinstance(e.get("payload"), dict) else []
            for envelope in _items(records):
                r = envelope.get("record", envelope) if isinstance(envelope, dict) else {}
                envelope_service = envelope.get("service_name", r.get("service")) if isinstance(envelope, dict) else None
                metric = r.get("metric") if r.get("evidence_type") == "metric" or (isinstance(envelope, dict) and "record" not in envelope and "metric" in r) else None
                if isinstance(metric, str):
                    metrics[(e["evidence_type"], e.get("source_backend"), metric)].append({
                        "investigation_id": iid, "evidence_id": e["evidence_id"], "metric": metric,
                        "value": r.get("value"), "unit": r.get("unit"),
                        "service": envelope_service, "state": e["state"],
                    })
                if e["evidence_type"] == "get_dependencies" and e["state"].lower() == "observed":
                    source = r.get("source_service") if r.get("evidence_type") == "dependency" else r.get("source")
                    destination = r.get("destination_service") if r.get("evidence_type") == "dependency" else r.get("depends_on")
                    if isinstance(source, str) and isinstance(destination, str):
                        key = (source, destination)
                        entry = dependencies.setdefault(key, {"caller": source, "callee": destination, "observed_in": []})
                        observation = {"investigation_id": iid, "evidence_id": e["evidence_id"],
                            "trace_id": r.get("trace_id"), "span_id": r.get("span_id")}
                        if observation not in entry["observed_in"]:
                            entry["observed_in"].append(observation)
                        dependency_sources[iid].append({"caller": source, "callee": destination, "evidence_id": e["evidence_id"]})
    compatible_metrics = []
    eligible_ids = {p["investigation"]["investigation_id"] for p in eligible}
    for (evidence_type, backend, metric), values in metrics.items():
        units = {v.get("unit") for v in values}
        missing_values = [v["investigation_id"] for v in values if not isinstance(v.get("value"), (int, float)) or isinstance(v.get("value"), bool)]
        present_ids = {v["investigation_id"] for v in values}
        missing_investigations = sorted(eligible_ids - present_ids)
        same_unit = len(units) == 1 and None not in units
        limitations = []
        if missing_investigations:
            limitations.append("Measurement evidence is missing for one or more investigations; absent values are not zero.")
        if missing_values:
            limitations.append("Measurement values are missing or non-numeric; no numeric comparison is available.")
        if not same_unit:
            limitations.append("Units are missing or differ; measurements are not directly comparable.")
        compatible_metrics.append({"evidence_type": evidence_type, "source_backend": backend, "metric": metric,
            "unit": next(iter(units)) if same_unit else None,
            "comparable": same_unit and not missing_values and not missing_investigations,
            "missing_investigations": missing_investigations,
            "limitation": " ".join(limitations) or None,
            "observations": values})
    dependency_rows = []
    for relation in sorted(dependencies):
        row = dependencies[relation]
        observed_ids = {x["investigation_id"] for x in row["observed_in"]}
        row["other_investigations"] = []
        for p in eligible:
            iid = p["investigation"]["investigation_id"]
            if iid in observed_ids:
                continue
            dep_evidence = [e for e in p["evidence"] if e["evidence_type"] == "get_dependencies"]
            if any(e["state"].lower() == "observed" for e in dep_evidence):
                state, note = "not_observed", "This relationship was not observed in this investigation's interval; that does not establish that the dependency does not exist."
            elif dep_evidence:
                state, note = dep_evidence[0]["state"], "Dependency query state is preserved; absence cannot be concluded."
            else:
                state, note = "missing", "No dependency evidence was persisted for this investigation."
            row["other_investigations"].append({"investigation_id": iid, "state": state, "explanation": note})
        dependency_rows.append(row)
    evidence_signatures = [{(e["evidence_type"], e.get("source_backend")) for e in p["evidence"]} for p in eligible]
    evidence_warnings = []
    if evidence_signatures and any(x != evidence_signatures[0] for x in evidence_signatures[1:]):
        evidence_warnings.append("Evidence type/source coverage differs across investigations; compare only records with matching type and source.")
    if not eligible:
        evidence_warnings.append("No completed investigations are eligible for evidence comparison.")
    return {
        "participants": [{"investigation": _overview(p["investigation"]),
            "comparable": p["investigation"]["execution_status"] == "completed",
            "reason": None if p["investigation"]["execution_status"] == "completed" else f"Execution status is {p['investigation']['execution_status']}; compare only completed investigations.",
            "completeness": _completeness(p)} for p in participants],
        "completed_investigation_ids": [p["investigation"]["investigation_id"] for p in eligible],
        "overview": overviews,
        "version_warnings": warnings,
        "evidence_warnings": evidence_warnings,
        "hypotheses": hypotheses,
        "evidence_groups": [{"evidence_type": k[0], "source_backend": k[1], "records": v} for k, v in sorted(evidence_groups.items(), key=lambda x: (x[0][0], x[0][1] or ""))],
        "measurements": compatible_metrics,
        "dependencies": dependency_rows,
        "dependency_caveat": "Observed caller-to-callee relationships describe trace evidence in each interval. Similarity does not establish service health, dependency absence, or causation.",
        "comparison_caveat": "Comparison describes persisted records only. Similar symptoms or hypothesis outcomes do not establish a shared root cause.",
    }
