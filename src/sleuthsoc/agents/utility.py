"""Deterministic utility-based query selector for the Evidence-Grounded Agent."""
from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field

from sleuthsoc.state.graph import InvestigationGraph
from sleuthsoc.state.models import InvestigationState

# Relative query cost by tool breadth (broad cross-table scans cost more than targeted lookups).
_TOOL_COSTS: dict[str, float] = {
    "inspect_schema": 0.10,
    "search_auth_events": 0.25,
    "search_process_events": 0.30,
    "search_network_events": 0.30,
    "search_dns_events": 0.25,
    "get_process_tree": 0.35,
    "find_related_entities": 0.45,
    "get_events_in_window": 0.55,
}


class UtilityWeights(BaseModel):
    """Weights for the transparent query-utility score (tuned on dev scenarios only)."""

    w1_gap_relevance: float = Field(default=0.35, ge=0.0)
    w2_new_entity: float = Field(default=0.25, ge=0.0)
    w3_hypothesis_disc: float = Field(default=0.25, ge=0.0)
    w4_query_cost: float = Field(default=0.10, ge=0.0)
    w5_redundancy: float = Field(default=0.40, ge=0.0)


class CandidateAction(BaseModel):
    """A candidate read-only tool query proposed for utility ranking."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    targets_question: str | None = None
    target_entities: list[str] = Field(default_factory=list)
    hypothesis_ids: list[str] = Field(default_factory=list)
    rationale: str = ""


class ScoredAction(BaseModel):
    """CandidateAction annotated with its deterministic utility breakdown."""

    action: CandidateAction
    score: float
    breakdown: dict[str, float]


def score_candidate_action(
    action: CandidateAction,
    state: InvestigationState,
    graph: InvestigationGraph | None = None,
    weights: UtilityWeights | None = None,
) -> ScoredAction:
    """Compute utility(action) from observable state, graph, and tool history.

    Formula (SleuthSOC Section 6.2):
        utility = w1 * gap_relevance
                + w2 * new_entity_coverage
                + w3 * hypothesis_discrimination
                - w4 * query_cost
                - w5 * redundancy_penalty
    """
    w = weights or UtilityWeights()

    gap_relevance = _compute_gap_relevance(action, state)
    new_entity_cov = _compute_new_entity_coverage(action, state, graph)
    hyp_disc = _compute_hypothesis_discrimination(action, state)
    query_cost = _TOOL_COSTS.get(action.tool_name, 0.40)
    redundancy = _compute_redundancy_penalty(action, state)

    score = round(
        w.w1_gap_relevance * gap_relevance
        + w.w2_new_entity * new_entity_cov
        + w.w3_hypothesis_disc * hyp_disc
        - w.w4_query_cost * query_cost
        - w.w5_redundancy * redundancy,
        4,
    )
    return ScoredAction(
        action=action,
        score=score,
        breakdown={
            "gap_relevance": round(gap_relevance, 4),
            "new_entity_coverage": round(new_entity_cov, 4),
            "hypothesis_discrimination": round(hyp_disc, 4),
            "query_cost": round(query_cost, 4),
            "redundancy": round(redundancy, 4),
        },
    )


def rank_candidate_actions(
    candidates: list[CandidateAction],
    state: InvestigationState,
    graph: InvestigationGraph | None = None,
    weights: UtilityWeights | None = None,
) -> list[ScoredAction]:
    """Score and sort candidate actions from highest to lowest utility."""
    scored = [score_candidate_action(c, state, graph, weights) for c in candidates]
    scored.sort(key=lambda s: s.score, reverse=True)
    return scored


def _compute_gap_relevance(action: CandidateAction, state: InvestigationState) -> float:
    if not state.unresolved_questions:
        return 0.5 if action.targets_question else 0.2
    if not action.targets_question:
        return 0.0
    q_target = action.targets_question.lower()
    target_tokens = {tok for tok in q_target.split() if len(tok) > 2}
    best = 0.0
    for q in state.unresolved_questions:
        q_low = q.lower()
        if q_target in q_low or q_low in q_target:
            return 1.0
        q_tokens = {tok for tok in q_low.split() if len(tok) > 2}
        if target_tokens and q_tokens:
            overlap = len(target_tokens & q_tokens) / len(target_tokens | q_tokens)
            best = max(best, overlap)
    return min(1.0, best)


def _compute_new_entity_coverage(
    action: CandidateAction,
    state: InvestigationState,
    graph: InvestigationGraph | None,
) -> float:
    queried_values = _previously_queried_values(state)
    known_entities = {f"{e.entity_type}:{e.entity_id}" for e in state.entities}
    if graph is not None:
        known_entities |= set(graph.nodes.keys())

    targets = list(action.target_entities)
    if not targets:
        # Infer target values directly from query filter arguments.
        for key in ("user_id", "host_id", "process_guid", "src_ip", "dst_ip", "domain", "entity_value"):
            if action.arguments.get(key):
                targets.append(str(action.arguments[key]))
    if not targets:
        return 0.2 if action.tool_name == "inspect_schema" and not state.tool_history else 0.0

    unqueried = 0
    for ent in targets:
        raw_val = ent.split(":", 1)[-1]
        if raw_val not in queried_values or ent not in known_entities:
            unqueried += 1
    return unqueried / len(targets)


def _compute_hypothesis_discrimination(
    action: CandidateAction, state: InvestigationState
) -> float:
    active_hyps = {
        h.hypothesis_id
        for h in state.hypotheses
        if h.status in ("active", "weakened")
    }
    if not active_hyps:
        return 0.3
    targeted = set(action.hypothesis_ids) & active_hyps
    if len(targeted) >= 2:
        return 1.0
    if len(targeted) == 1:
        return 0.6
    return 0.2


def _compute_redundancy_penalty(
    action: CandidateAction, state: InvestigationState
) -> float:
    sig = _action_signature(action.tool_name, action.arguments)
    for prev in state.tool_history:
        if _action_signature(prev.tool_name, prev.arguments) == sig:
            return 1.0
    # Partial penalty for hitting the exact same tool on the exact same primary filter.
    for prev in state.tool_history:
        if prev.tool_name == action.tool_name and _same_primary_filter(
            prev.arguments, action.arguments
        ):
            return 0.5
    return 0.0


def _action_signature(tool_name: str, arguments: dict[str, Any]) -> str:
    return f"{tool_name}:{json.dumps(arguments, sort_keys=True)}"


def _same_primary_filter(a: dict[str, Any], b: dict[str, Any]) -> bool:
    for key in ("user_id", "host_id", "process_guid", "domain", "dst_ip", "entity_value"):
        if a.get(key) and a.get(key) == b.get(key):
            return True
    return False


def _previously_queried_values(state: InvestigationState) -> set[str]:
    vals: set[str] = set()
    for rec in state.tool_history:
        for key in ("user_id", "host_id", "process_guid", "src_ip", "dst_ip", "domain", "entity_value"):
            if rec.arguments.get(key):
                vals.add(str(rec.arguments[key]))
    return vals
