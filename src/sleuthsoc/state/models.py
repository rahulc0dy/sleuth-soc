"""Typed investigation state, evidence records, hypotheses, and shared budgets."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from sleuthsoc.config import Config

StopReason = Literal["resolved", "budget_exhausted", "insufficient_evidence", "error"]
HypothesisStatus = Literal["active", "supported", "weakened", "refuted", "inconclusive"]


class Budget(BaseModel):
    """Hard resource limits enforced identically across all compared agents."""

    max_tool_calls: int = Field(default=15, ge=1)
    max_rows: int = Field(default=2000, ge=1)
    max_tokens: int = Field(default=100000, ge=1)
    max_seconds: float = Field(default=300.0, gt=0.0)

    @classmethod
    def from_config(cls, config: Config) -> Budget:
        """Build a Budget from the shared repository Config."""
        return cls(
            max_tool_calls=config.max_tool_calls,
            max_rows=config.max_total_rows,
            max_tokens=config.max_tokens,
            max_seconds=config.max_seconds,
        )


class BudgetUsage(BaseModel):
    """Observed resource consumption updated after every agent step."""

    tool_calls: int = Field(default=0, ge=0)
    rows_returned: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    elapsed_seconds: float = Field(default=0.0, ge=0.0)


class EntityRef(BaseModel):
    """Normalised entity observed during an investigation."""

    entity_type: Literal["user", "host", "process", "ip", "domain", "other"]
    entity_id: str = Field(min_length=1)
    label: str | None = None


class EvidenceRecord(BaseModel):
    """Source-linked factual observation stored in the evidence ledger."""

    evidence_id: str = Field(min_length=1)
    source_record_id: str = Field(min_length=1)
    source_table: str = Field(min_length=1)
    timestamp_utc: datetime
    entities: list[str] = Field(default_factory=list)
    observed_fact: str = Field(min_length=1)
    supports: list[str] = Field(default_factory=list)
    contradicts: list[str] = Field(default_factory=list)
    query_id: str = Field(min_length=1)


class Hypothesis(BaseModel):
    """Competing explanation tracked alongside supporting/contradicting evidence."""

    hypothesis_id: str = Field(min_length=1)
    statement: str = Field(min_length=1)
    status: HypothesisStatus = "active"
    confidence_note: str = ""
    evidence_for: list[str] = Field(default_factory=list)
    evidence_against: list[str] = Field(default_factory=list)


class PlanStep(BaseModel):
    """One explicit step in a Plan-and-Execute or adaptive investigation plan."""

    step_number: int = Field(ge=1)
    description: str = Field(min_length=1)
    status: Literal["pending", "completed", "failed", "repaired"] = "pending"
    repairs_used: int = Field(default=0, ge=0)
    notes: str = ""


class ToolCallRecord(BaseModel):
    """Audit summary of a tool call stored inside InvestigationState."""

    step: int = Field(ge=0)
    query_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    ok: bool
    row_count: int = Field(default=0, ge=0)
    truncated: bool = False
    error: str | None = None
    duration_ms: float = Field(default=0.0, ge=0.0)


class InvestigationState(BaseModel):
    """Serialisable, versioned snapshot of an ongoing or completed investigation."""

    schema_version: str = "1.0.0"
    investigation_id: str = Field(min_length=1)
    agent_name: str = Field(min_length=1)
    scenario_id: str | None = None
    seed_alert: str = Field(min_length=1)
    time_window: tuple[str, str] | None = None
    budget: Budget = Field(default_factory=Budget)
    usage: BudgetUsage = Field(default_factory=BudgetUsage)
    entities: list[EntityRef] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    unresolved_questions: list[str] = Field(default_factory=list)
    tool_history: list[ToolCallRecord] = Field(default_factory=list)
    current_plan: list[PlanStep] = Field(default_factory=list)
    reasoning_summaries: list[str] = Field(default_factory=list)
    final_report: str = ""
    stop_reason: StopReason | None = None

    def budget_exhausted_reason(self) -> str | None:
        """Return a human-readable reason if any budget cap is reached, else None."""
        if self.usage.tool_calls >= self.budget.max_tool_calls:
            return f"tool_calls ({self.usage.tool_calls}/{self.budget.max_tool_calls})"
        if self.usage.rows_returned >= self.budget.max_rows:
            return f"rows_returned ({self.usage.rows_returned}/{self.budget.max_rows})"
        if self.usage.total_tokens >= self.budget.max_tokens:
            return f"total_tokens ({self.usage.total_tokens}/{self.budget.max_tokens})"
        if self.usage.elapsed_seconds >= self.budget.max_seconds:
            return f"elapsed_seconds ({self.usage.elapsed_seconds:.1f}/{self.budget.max_seconds:.1f})"
        return None

    def add_entity(self, entity: EntityRef) -> bool:
        """Add an entity if not already recorded; return True if newly added."""
        if any(
            e.entity_type == entity.entity_type and e.entity_id == entity.entity_id
            for e in self.entities
        ):
            return False
        self.entities.append(entity)
        return True

    def add_evidence(self, record: EvidenceRecord) -> bool:
        """Add an evidence record deduplicated by (source_table, source_record_id)."""
        if any(
            ev.source_table == record.source_table
            and ev.source_record_id == record.source_record_id
            for ev in self.evidence
        ):
            return False
        self.evidence.append(record)
        return True
