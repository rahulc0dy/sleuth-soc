"""Evaluation metrics separating retrieved evidence from malicious classifications."""
from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

from sleuthsoc.ingest.models import GroundTruthScenario
from sleuthsoc.report.renderer import InvestigationReport
from sleuthsoc.state.graph import InvestigationGraph
from sleuthsoc.state.models import InvestigationState

_EVENT_ID_RE = re.compile(r"\b([apdn]-\d{3,6}|sys-[\w-]+)\b")


class PrecisionRecallF1(BaseModel):
    """Standard set-comparison precision, recall, and F1 with exact counts."""

    precision: float = Field(ge=0.0, le=1.0)
    recall: float = Field(ge=0.0, le=1.0)
    f1: float = Field(ge=0.0, le=1.0)
    tp: int = Field(ge=0)
    fp: int = Field(ge=0)
    fn: int = Field(ge=0)


def precision_recall_f1(predicted: set[str], truth: set[str]) -> PrecisionRecallF1:
    """Compute precision, recall, and F1 over sets of string identifiers."""
    tp = len(predicted & truth)
    fp = len(predicted - truth)
    fn = len(truth - predicted)

    if not predicted and not truth:
        return PrecisionRecallF1(precision=1.0, recall=1.0, f1=1.0, tp=0, fp=0, fn=0)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return PrecisionRecallF1(
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        tp=tp,
        fp=fp,
        fn=fn,
    )


def extract_cited_record_ids(text: str) -> set[str]:
    """Extract cited event IDs (e.g. `a-012`, `p-007`) from free-form report text."""
    return set(_EVENT_ID_RE.findall(text))


class InvestigationMetrics(BaseModel):
    """Complete per-run quality, uncertainty, provenance, and cost metrics."""

    scenario_id: str
    agent_name: str
    stop_reason: str | None = None
    event_precision: float
    event_recall: float
    event_f1: float
    retrieved_event_recall: float
    contextual_evidence_coverage: float
    benign_claim_count: int
    uncertain_claim_count: int
    edge_precision: float
    edge_recall: float
    edge_f1: float
    evidence_coverage: float
    claim_provenance_rate: float
    unsupported_claim_rate: float
    attack_precision: float
    attack_recall: float
    attack_f1: float
    tool_calls: int
    rows_returned: int
    total_tokens: int
    elapsed_seconds: float
    false_positive_escalation: bool


def evaluate_investigation(
    state: InvestigationState,
    ground_truth: GroundTruthScenario,
    *,
    report: InvestigationReport | None = None,
    graph: InvestigationGraph | None = None,
    flagged_event_ids: set[str] | None = None,
    predicted_edges: set[tuple[str, str, str]] | None = None,
    predicted_attack_ids: set[str] | None = None,
) -> InvestigationMetrics:
    """Evaluate a completed InvestigationState separating retrieved vs malicious events."""
    truth_events = set(ground_truth.malicious_event_ids)

    # Strictly separate malicious predictions from benign/contextual confirmed observations.
    benign_claims = 0
    uncertain_claims = 0
    if flagged_event_ids is not None:
        pred_malicious_events = set(flagged_event_ids)
    elif report is not None:
        pred_malicious_events = set()
        for claim in report.confirmed_claims:
            if claim.classification == "malicious":
                pred_malicious_events.update(claim.cited_record_ids)
            elif claim.classification == "benign_context":
                benign_claims += 1
            else:
                uncertain_claims += 1
    else:
        pred_malicious_events = extract_cited_record_ids(state.final_report)

    ev_prf = precision_recall_f1(pred_malicious_events, truth_events)

    retrieved_ids = {ev.source_record_id for ev in state.evidence}
    retrieved_or_cited = retrieved_ids | pred_malicious_events
    retrieved_recall = (
        len(retrieved_ids & truth_events) / len(truth_events)
        if truth_events
        else (1.0 if retrieved_ids else 0.0)
    )
    ev_cov = (
        len(retrieved_or_cited & truth_events) / len(truth_events)
        if truth_events
        else (1.0 if retrieved_ids else 0.0)
    )

    # Contextual entity coverage against key_entities.
    known_entities = {f"{e.entity_type}:{e.entity_id}" for e in state.entities}
    key_entities = set(ground_truth.key_entities)
    contextual_cov = (
        len(known_entities & key_entities) / len(key_entities) if key_entities else 1.0
    )

    # Attack-chain edge quality using unscoped `(type:id, relation, type:id)` tuples.
    truth_edges = {(e.src, e.relation, e.dst) for e in ground_truth.expected_edges}
    if predicted_edges is not None:
        pred_edge_set = set(predicted_edges)
    elif graph is not None:
        pred_edge_set = graph.unscoped_edges()
    else:
        pred_edge_set = set()
    edge_prf = precision_recall_f1(pred_edge_set, truth_edges)

    if report is not None:
        prov_rate = report.verification.claim_provenance_rate
        unsup_rate = report.verification.unsupported_claim_rate
    else:
        cited = extract_cited_record_ids(state.final_report)
        prov_rate = 1.0 if cited else 0.0
        unsup_rate = 0.0 if cited else 1.0

    # Only malicious/suspicious ATT&CK mappings count as escalated techniques.
    truth_attack = set(ground_truth.mitre_techniques)
    if predicted_attack_ids is not None:
        pred_attack = set(predicted_attack_ids)
    elif report is not None:
        pred_attack = {
            m.technique_id
            for m in report.attack_mappings
            if m.maliciousness_assessed in ("confirmed_malicious", "suspicious")
        }
    else:
        pred_attack = set()
    attack_prf = precision_recall_f1(pred_attack, truth_attack)

    # False-positive escalation on benign scenarios.
    is_benign = ground_truth.task_type == "benign"
    fp_escalation = False
    if is_benign:
        supported_malicious_hyp = any(
            h.status == "supported" and "benign" not in h.statement.lower()
            for h in state.hypotheses
        )
        fp_escalation = (
            supported_malicious_hyp
            or len(pred_malicious_events) > 0
            or len(pred_attack) > 0
        )

    return InvestigationMetrics(
        scenario_id=ground_truth.scenario_id,
        agent_name=state.agent_name,
        stop_reason=state.stop_reason,
        event_precision=ev_prf.precision,
        event_recall=ev_prf.recall,
        event_f1=ev_prf.f1,
        retrieved_event_recall=round(retrieved_recall, 4),
        contextual_evidence_coverage=round(contextual_cov, 4),
        benign_claim_count=benign_claims,
        uncertain_claim_count=uncertain_claims,
        edge_precision=edge_prf.precision,
        edge_recall=edge_prf.recall,
        edge_f1=edge_prf.f1,
        evidence_coverage=round(ev_cov, 4),
        claim_provenance_rate=prov_rate,
        unsupported_claim_rate=unsup_rate,
        attack_precision=attack_prf.precision,
        attack_recall=attack_prf.recall,
        attack_f1=attack_prf.f1,
        tool_calls=state.usage.tool_calls,
        rows_returned=state.usage.rows_returned,
        total_tokens=state.usage.total_tokens,
        elapsed_seconds=state.usage.elapsed_seconds,
        false_positive_escalation=fp_escalation,
    )


def aggregate_trials(metrics_list: list[InvestigationMetrics]) -> dict[str, Any]:
    """Summarize numeric metrics across trials as mean + min/max range."""
    if not metrics_list:
        return {}
    numeric_fields = [
        "event_precision",
        "event_recall",
        "event_f1",
        "retrieved_event_recall",
        "contextual_evidence_coverage",
        "edge_precision",
        "edge_recall",
        "edge_f1",
        "evidence_coverage",
        "claim_provenance_rate",
        "unsupported_claim_rate",
        "attack_precision",
        "attack_recall",
        "attack_f1",
        "tool_calls",
        "rows_returned",
        "total_tokens",
        "elapsed_seconds",
    ]
    summary: dict[str, Any] = {
        "n_trials": len(metrics_list),
        "false_positive_escalations": sum(
            1 for m in metrics_list if m.false_positive_escalation
        ),
    }
    for field in numeric_fields:
        vals = [float(getattr(m, field)) for m in metrics_list]
        summary[field] = {
            "mean": round(sum(vals) / len(vals), 4),
            "min": round(min(vals), 4),
            "max": round(max(vals), 4),
        }
    return summary
