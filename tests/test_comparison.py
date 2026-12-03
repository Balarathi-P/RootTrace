from __future__ import annotations

import inspect

from roottrace.comparison import compare_persisted_investigations


def participant(iid="i-1", *, status="completed", hypotheses=None, evidence=None, events=None, **overrides):
    inv = {"investigation_id": iid, "service": "checkout", "incident_start": "2026-01-01T00:00:00Z",
           "incident_end": "2026-01-01T00:01:00Z", "execution_status": status, "assessment_status": "mixed",
           "stop_reason": "evidence_sufficient", "provider_mode": "real", "hypothesis_set": "default",
           "hypothesis_version": "1.0.0", "evaluator_version": "1.0.0", "result_schema_version": 1}
    inv.update(overrides)
    return {"investigation": inv, "hypotheses": hypotheses or [], "evidence": evidence or [], "events": events or [
        {"event_id": f"{iid}-e1", "sequence": 1, "event_type": "investigation_created", "payload": {}} ,
        {"event_id": f"{iid}-e2", "sequence": 2, "event_type": "investigation_completed", "payload": {}}]}


def evidence(eid="ev-a", *, state="observed", source="jaeger", etype="get_dependencies", records=None, provenance=None):
    return {"evidence_id": eid, "evidence_type": etype, "source_backend": source, "state": state,
            "query_interval": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-01T00:01:00Z"},
            "observed_at": "2026-01-01T00:02:00Z", "payload": {"records": records or []},
            "backend_identifiers": ["backend-id"], "provenance": provenance or {"query": "original"}}


def hypothesis(hid="h-a", *, outcome="supported", version="1.0.0", predictions=None):
    return {"hypothesis_id": hid, "hypothesis_set_version": version, "status": outcome, "score": 0.5,
            "supported_predictions": predictions or [], "contradicted_predictions": [], "missing_predictions": [],
            "unavailable_predictions": [], "evidence_references": ["ev-a"], "assessment": {"statement": "same hypothesis"}}


def test_identical_investigations_compare_without_similarity_score():
    result = compare_persisted_investigations([participant(), participant("i-2")])
    assert result["version_warnings"] == []
    assert len(result["overview"]) == 2
    assert "similarity" not in result
    assert "shared root cause" in result["comparison_caveat"]


def test_different_outcomes_versions_and_missing_hypothesis_remain_explicit():
    first = participant(hypotheses=[hypothesis(predictions=[{"prediction_id": "p-a", "description": "latency", "state": "supported", "evidence_ids": ["ev-a"]}])])
    second = participant("i-2", hypotheses=[hypothesis(outcome="rejected", version="2.0.0")])
    third = participant("i-3", hypotheses=[])
    result = compare_persisted_investigations([first, second, third])
    row = result["hypotheses"][0]
    assert [x["outcome"] for x in row["investigations"][:2]] == ["supported", "rejected"]
    assert row["investigations"][2]["present"] is False
    assert "not a rejection" in row["investigations"][2]["reason"]
    assert any("assessment versions differ" in w for w in result["version_warnings"])


def test_evidence_states_sources_provenance_and_missing_counts_are_preserved():
    states = ["observed", "empty", "unavailable", "error"]
    ps = [participant(f"i-{n}", evidence=[evidence(f"ev-{n}", state=state, source="jaeger" if n < 3 else "other", provenance={"request": n})]) for n, state in enumerate(states)]
    result = compare_persisted_investigations(ps)
    assert {r["state"] for g in result["evidence_groups"] for r in g["records"]} == set(states)
    assert {g["source_backend"] for g in result["evidence_groups"]} == {"jaeger", "other"}
    assert result["evidence_warnings"]
    assert result["evidence_groups"][0]["records"][0]["provenance"]
    assert result["evidence_groups"][0]["records"][0]["record_count"] == 0


def test_measurements_with_different_or_missing_units_are_not_compared():
    a = evidence("ev-a", etype="query_metrics", records=[{"metric": "latency", "value": 3, "unit": "ms"}])
    b = evidence("ev-b", etype="query_metrics", records=[{"metric": "latency", "value": 1, "unit": "s"}])
    c = evidence("ev-c", etype="query_metrics", records=[{"metric": "latency", "unit": "ms"}])
    result = compare_persisted_investigations([participant(evidence=[a]), participant("i-2", evidence=[b]), participant("i-3", evidence=[c])])
    metric = result["measurements"][0]
    assert metric["comparable"] is False
    assert metric["limitation"]
    assert next(x for x in metric["observations"] if x["investigation_id"] == "i-3")["value"] is None


def test_measurement_missing_from_an_investigation_is_not_treated_as_zero_or_comparable():
    a = evidence("ev-a", etype="query_metrics", records=[{"metric": "latency", "value": 3}])
    result = compare_persisted_investigations([participant(evidence=[a]), participant("i-2")])
    metric = result["measurements"][0]
    assert metric["comparable"] is False
    assert metric["missing_investigations"] == ["i-2"]
    assert "not zero" in metric["limitation"]
    assert "Units are missing or differ" in metric["limitation"]


def test_dependency_absence_is_reported_as_not_observed_for_interval():
    rel = {"source": "checkout", "depends_on": "payment", "trace_id": "trace-a", "span_id": "span-a"}
    a = participant(evidence=[evidence(records=[rel])])
    b = participant("i-2", evidence=[evidence("ev-b", state="empty")])
    result = compare_persisted_investigations([a, b])
    row = result["dependencies"][0]
    assert row["caller"] == "checkout" and row["callee"] == "payment"
    assert row["observed_in"][0]["evidence_id"] == "ev-a"
    assert row["other_investigations"][0]["state"] == "empty"
    assert "absence cannot be concluded" in row["other_investigations"][0]["explanation"]


def test_completeness_detects_sequence_gaps_dangling_refs_and_old_versions():
    p = participant(events=[{"event_id": "e1", "sequence": 1, "event_type": "investigation_created", "payload": {}},
                            {"event_id": "e3", "sequence": 3, "event_type": "investigation_completed", "payload": {"evidence_id": "ev-gone"}}],
                    hypotheses=[{**hypothesis(), "evidence_references": ["ev-missing"]}], evaluator_version=None)
    result = compare_persisted_investigations([p, participant("i-2")])
    completeness = result["participants"][0]["completeness"]
    assert completeness["sequence_gaps"] == [2]
    assert completeness["dangling_evidence_references"] == ["ev-gone", "ev-missing"]
    assert completeness["level"] == "partial"
    assert any("evaluator_version" in x for x in completeness["issues"])


def test_running_and_failed_investigations_are_not_compared_as_completed():
    result = compare_persisted_investigations([participant(status="running"), participant("i-2", status="failed")])
    assert result["completed_investigation_ids"] == []
    assert all(not p["comparable"] and p["reason"] for p in result["participants"])
    assert result["hypotheses"] == [] and result["evidence_groups"] == []


def test_comparison_layer_and_api_handler_have_no_execution_dependencies():
    from roottrace.api.routes.investigations import compare_investigations

    forbidden = ("RealTelemetryProvider", "TelemetryProvider", "InvestigationAgent", "next_plan", "LLMClient")
    layer = inspect.getsource(__import__("roottrace.comparison", fromlist=["compare_persisted_investigations"]))
    handler = inspect.getsource(compare_investigations)
    assert not any(name in layer for name in forbidden)
    assert not any(name in handler for name in forbidden)
