"""Deterministic resolution check over the hypothesis ledger.

The model decides *when* to conclude, but code decides whether the ledger
actually justifies a conclusion. This module answers three questions after
every step:

* Is exactly one hypothesis supported by independent evidence while every rival
  is refuted, weakened, or untested?  -> ``resolved``
* Are two or more hypotheses supported at once?                       -> ``conflict``
  (the right outcome is to escalate to a human, not to pick one)
* Otherwise the investigation is still open.

"Independent evidence" means at least ``min_records`` distinct source records
drawn from at least ``min_tables`` distinct sources, so a single noisy source
cannot settle a case on its own. Organisation context (asset inventory,
allowlists, past cases) can count as one of those sources, but at least one
supporting record must be telemetry: context says what is expected, only
telemetry shows what happened.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from sleuthsoc.state.models import Hypothesis, InvestigationState

_CONTEXT_TABLE_PREFIX = "context_"

ResolutionStatus = Literal["open", "resolved", "conflict"]

_RIVAL_CLOSED_STATUSES = {"refuted", "weakened", "inconclusive"}


class ResolutionAssessment(BaseModel):
    """Outcome of the deterministic resolution check."""

    status: ResolutionStatus
    leading_hypothesis_id: str | None = None
    supported_hypothesis_ids: list[str] = Field(default_factory=list)
    supporting_record_count: int = 0
    supporting_table_count: int = 0
    reason: str = ""

    @property
    def resolved(self) -> bool:
        return self.status == "resolved"

    @property
    def conflict(self) -> bool:
        return self.status == "conflict"


def _supporting_sources(hyp: Hypothesis, state: InvestigationState) -> tuple[set[str], set[str]]:
    """Return (distinct supporting record IDs, distinct source tables) for a hypothesis."""
    table_by_record = {ev.source_record_id: ev.source_table for ev in state.evidence}
    records: set[str] = set()
    tables: set[str] = set()
    for rid in hyp.evidence_for:
        if rid in table_by_record:
            records.add(rid)
            tables.add(table_by_record[rid])
    return records, tables


def assess_resolution(
    state: InvestigationState,
    *,
    min_records: int = 2,
    min_tables: int = 2,
) -> ResolutionAssessment:
    """Assess whether the current ledger supports concluding the investigation."""
    if not state.hypotheses:
        return ResolutionAssessment(status="open", reason="No hypotheses registered yet.")

    supported = [h for h in state.hypotheses if h.status == "supported"]
    supported_ids = [h.hypothesis_id for h in supported]

    if len(supported) >= 2:
        return ResolutionAssessment(
            status="conflict",
            supported_hypothesis_ids=supported_ids,
            reason=(
                f"Hypotheses {', '.join(supported_ids)} are all supported by evidence. "
                "Competing explanations remain; a human should decide."
            ),
        )

    if not supported:
        return ResolutionAssessment(
            status="open", reason="No hypothesis is supported by evidence yet."
        )

    leader = supported[0]
    records, tables = _supporting_sources(leader, state)
    if leader.contradict_score > 0:
        return ResolutionAssessment(
            status="open",
            leading_hypothesis_id=leader.hypothesis_id,
            supported_hypothesis_ids=supported_ids,
            supporting_record_count=len(records),
            supporting_table_count=len(tables),
            reason=f"{leader.hypothesis_id} also has contradicting evidence.",
        )
    if tables and not any(not t.startswith(_CONTEXT_TABLE_PREFIX) for t in tables):
        return ResolutionAssessment(
            status="open",
            leading_hypothesis_id=leader.hypothesis_id,
            supported_hypothesis_ids=supported_ids,
            supporting_record_count=len(records),
            supporting_table_count=len(tables),
            reason=(
                f"{leader.hypothesis_id} is supported only by organisation context; "
                "confirm it with at least one telemetry record."
            ),
        )
    if len(records) < min_records or len(tables) < min_tables:
        return ResolutionAssessment(
            status="open",
            leading_hypothesis_id=leader.hypothesis_id,
            supported_hypothesis_ids=supported_ids,
            supporting_record_count=len(records),
            supporting_table_count=len(tables),
            reason=(
                f"{leader.hypothesis_id} has {len(records)} supporting record(s) from "
                f"{len(tables)} table(s); need at least {min_records} from {min_tables}."
            ),
        )

    open_rivals = [
        h.hypothesis_id
        for h in state.hypotheses
        if h.hypothesis_id != leader.hypothesis_id
        and h.status not in _RIVAL_CLOSED_STATUSES
        and h.support_score > 0
    ]
    if open_rivals:
        return ResolutionAssessment(
            status="open",
            leading_hypothesis_id=leader.hypothesis_id,
            supported_hypothesis_ids=supported_ids,
            supporting_record_count=len(records),
            supporting_table_count=len(tables),
            reason=f"Rival hypotheses {', '.join(open_rivals)} still have supporting evidence.",
        )

    return ResolutionAssessment(
        status="resolved",
        leading_hypothesis_id=leader.hypothesis_id,
        supported_hypothesis_ids=supported_ids,
        supporting_record_count=len(records),
        supporting_table_count=len(tables),
        reason=(
            f"{leader.hypothesis_id} is supported by {len(records)} records from "
            f"{len(tables)} tables and no rival has supporting evidence."
        ),
    )
