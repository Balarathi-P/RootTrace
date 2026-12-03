from __future__ import annotations

from collections.abc import Sequence

from roottrace.models import (
    Evidence,
    EvidenceOutcome,
    EvidenceRequirement,
    RequirementState,
    RequirementStatus,
    ToolName,
)

LATENCY_ANOMALY_THRESHOLD_MS = 1000.0


def _observed(evidence: Sequence[Evidence], tool: ToolName | None = None) -> list[Evidence]:
    return [
        item
        for item in evidence
        if item.outcome is EvidenceOutcome.OBSERVED and (tool is None or item.tool is tool)
    ]


def latency_anomaly(evidence: Sequence[Evidence]) -> bool:
    for item in _observed(evidence):
        for envelope in item.records:
            record = envelope.record
            if getattr(record, "evidence_type", None) == "span":
                value = record.duration_ms
            elif getattr(record, "evidence_type", None) == "metric" and record.metric == "latency_p95_ms":
                value = record.value
            else:
                continue
            if isinstance(value, (int, float)) and value >= LATENCY_ANOMALY_THRESHOLD_MS:
                return True
    return False


def has_error_traces(evidence: Sequence[Evidence]) -> bool:
    return any(
        getattr(envelope.record, "status", None) == "error"
        for item in _observed(evidence, ToolName.QUERY_TRACES)
        for envelope in item.records
    )


def summarize_requirements(
    evidence: Sequence[Evidence], requirements: Sequence[EvidenceRequirement]
) -> list[RequirementStatus]:
    statuses: list[RequirementStatus] = []
    for requirement in requirements:
        relevant = [item for item in evidence if requirement in item.requirements]
        observations = tuple(item.outcome for item in relevant)
        observed = [item for item in relevant if item.outcome is EvidenceOutcome.OBSERVED]
        negative = [item for item in relevant if item.outcome is EvidenceOutcome.EMPTY]
        missing = [item for item in relevant if item.is_missing]
        if observed:
            count = sum(len(item.records) for item in observed)
            state = RequirementState.SATISFIED
            note = f"{count} record(s) observed"
        elif negative:
            state = RequirementState.NEGATIVE
            note = "; ".join(item.message or "no records returned" for item in negative)
        elif missing:
            state = RequirementState.UNRESOLVED
            note = "telemetry unavailable: " + "; ".join(
                item.message or item.outcome.value for item in missing
            )
        else:
            state = RequirementState.UNRESOLVED
            note = "no telemetry query executed yet"
        statuses.append(
            RequirementStatus(
                requirement=requirement,
                state=state,
                observations=observations,
                note=note,
            )
        )
    return statuses


def unresolved_requirements(
    evidence: Sequence[Evidence], requirements: Sequence[EvidenceRequirement]
) -> list[EvidenceRequirement]:
    return [
        status.requirement
        for status in summarize_requirements(evidence, requirements)
        if status.state is RequirementState.UNRESOLVED
    ]


def is_evidence_sufficient(
    evidence: Sequence[Evidence], requirements: Sequence[EvidenceRequirement]
) -> bool:
    return not unresolved_requirements(evidence, requirements)


__all__ = [
    "LATENCY_ANOMALY_THRESHOLD_MS",
    "has_error_traces",
    "is_evidence_sufficient",
    "latency_anomaly",
    "summarize_requirements",
    "unresolved_requirements",
]
