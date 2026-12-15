"""Typed investigation state, evidence records, hypotheses, and central budget enforcement."""
from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from sleuthsoc.config import Config

StopReason = Literal[
    "resolved", "escalate", "budget_exhausted", "insufficient_evidence", "error"
]
HypothesisStatus = Literal["active", "supported", "weakened", "refuted", "inconclusive"]
# What a hypothesis claims about the alert. "other" covers explanations that are neither an
# attack nor authorised activity (misconfiguration, a broken rule, a test).
HypothesisKind = Literal["benign", "malicious", "other"]
HYPOTHESIS_KINDS: tuple[str, ...] = ("benign", "malicious", "other")


class Budget(BaseModel):
    """Hard resource limits enforced identically across all compared agents."""

    max_tool_calls: int = Field(default=15, ge=1)
    max_rows: int = Field(default=2000, ge=1)
    max_tokens: int = Field(default=100000, ge=1)
    max_seconds: float = Field(default=300.0, gt=0.0)
    max_cost_usd: float | None = Field(default=None, gt=0.0)

    @classmethod
    def from_config(cls, config: Config) -> Budget:
        """Build a Budget from the shared repository Config."""
        return cls(
            max_tool_calls=config.max_tool_calls,
            max_rows=config.max_total_rows,
            max_tokens=config.max_tokens,
            max_seconds=config.max_seconds,
            max_cost_usd=config.max_cost_usd,
        )


class BudgetUsage(BaseModel):
    """Observed resource consumption updated after every agent step."""

    tool_calls: int = Field(default=0, ge=0)
    rows_returned: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    elapsed_seconds: float = Field(default=0.0, ge=0.0)


class BudgetEnforcer:
    """Central enforcer preventing budget overruns on calls, rows, tokens, and time."""

    def __init__(self, budget: Budget, usage: BudgetUsage, t_start: float | None = None) -> None:
        self.budget = budget
        self.usage = usage
        self.t_start = time.monotonic() if t_start is None else t_start

    def refresh_elapsed(self) -> float:
        """Update and return elapsed wall-clock seconds."""
        elapsed = round(time.monotonic() - self.t_start, 3)
        self.usage.elapsed_seconds = elapsed
        return elapsed

    def remaining_calls(self) -> int:
        return max(0, self.budget.max_tool_calls - self.usage.tool_calls)

    def remaining_rows(self) -> int:
        return max(0, self.budget.max_rows - self.usage.rows_returned)

    def remaining_tokens(self) -> int:
        return max(0, self.budget.max_tokens - self.usage.total_tokens)

    def remaining_seconds(self) -> float:
        elapsed = self.refresh_elapsed()
        return max(0.0, self.budget.max_seconds - elapsed)

    def exhaustion_reason(self) -> str | None:
        """Return a descriptive string if any budget limit is exhausted, else None."""
        self.refresh_elapsed()
        if self.usage.tool_calls >= self.budget.max_tool_calls:
            return f"tool_calls ({self.usage.tool_calls}/{self.budget.max_tool_calls})"
        if self.usage.rows_returned >= self.budget.max_rows:
            return f"rows_returned ({self.usage.rows_returned}/{self.budget.max_rows})"
        if self.usage.total_tokens >= self.budget.max_tokens:
            return f"total_tokens ({self.usage.total_tokens}/{self.budget.max_tokens})"
        if self.usage.elapsed_seconds >= self.budget.max_seconds:
            return f"elapsed_seconds ({self.usage.elapsed_seconds:.1f}/{self.budget.max_seconds:.1f})"
        return None

    def can_run_llm_call(self) -> tuple[bool, str | None]:
        """Check whether token and time limits allow another LLM request."""
        self.refresh_elapsed()
        if self.usage.total_tokens >= self.budget.max_tokens:
            return False, f"total_tokens ({self.usage.total_tokens}/{self.budget.max_tokens})"
        if self.usage.elapsed_seconds >= self.budget.max_seconds:
            return False, f"elapsed_seconds ({self.usage.elapsed_seconds:.1f}/{self.budget.max_seconds:.1f})"
        return True, None

    def clamp_query_limit(self, requested_limit: int | None = None) -> int:
        """Cap a single query's row limit to remaining row budget (minimum 1 if budget > 0)."""
        rem = self.remaining_rows()
        if rem <= 0:
            return 0
        if requested_limit is None:
            return rem
        return min(max(1, requested_limit), rem)

    def effective_llm_timeout(self, default_timeout_s: float = 60.0) -> float:
        """Cap an HTTP LLM request timeout to the remaining investigation deadline."""
        rem = self.remaining_seconds()
        if rem <= 0:
            return 0.0
        return min(default_timeout_s, rem)


class EntityRef(BaseModel):
    """Normalised entity scoped by environment_id."""

    entity_type: Literal["user", "host", "process", "ip", "domain", "other"]
    entity_id: str = Field(min_length=1)
    environment_id: str = "default"
    label: str | None = None


class EvidenceRecord(BaseModel):
    """Source-linked factual observation stored in the evidence ledger."""

    evidence_id: str = Field(min_length=1)
    source_record_id: str = Field(min_length=1)
    source_table: str = Field(min_length=1)
    environment_id: str = "default"
    timestamp_utc: datetime
    entities: list[str] = Field(default_factory=list)
    observed_fact: str = Field(min_length=1)
    raw_fields: dict[str, Any] = Field(default_factory=dict)
    reliability: float = Field(default=1.0, ge=0.0, le=1.0)
    supports: list[str] = Field(default_factory=list)
    contradicts: list[str] = Field(default_factory=list)
    query_id: str = Field(min_length=1)


class EvidenceAssessment(BaseModel):
    """Weighted assessment linking one unique source record to one hypothesis."""

    source_record_id: str
    stance: Literal["supports", "contradicts"]
    reliability: float = Field(default=1.0, ge=0.0, le=1.0)
    relevance: float = Field(default=1.0, ge=0.0, le=1.0)
    note: str = ""

    @property
    def weight(self) -> float:
        return round(self.reliability * self.relevance, 4)


class Hypothesis(BaseModel):
    """Competing explanation scored by deduplicated evidence reliability and relevance."""

    hypothesis_id: str = Field(min_length=1)
    statement: str = Field(min_length=1)
    # Set by the model; None for hypotheses from older runs or models that omit it.
    kind: HypothesisKind | None = None
    status: HypothesisStatus = "active"
    support_score: float = Field(default=0.0, ge=0.0)
    contradict_score: float = Field(default=0.0, ge=0.0)
    net_score: float = 0.0
    rationale: str = ""
    evidence_for: list[str] = Field(default_factory=list)
    evidence_against: list[str] = Field(default_factory=list)
    evidence_assessments: dict[str, EvidenceAssessment] = Field(default_factory=dict)

    @property
    def effective_kind(self) -> HypothesisKind:
        """The declared kind, or for hypotheses without one the old keyword rule.

        The fallback keeps runs that predate ``kind`` working: a statement containing
        "benign" is benign and anything else counts as malicious.
        """
        if self.kind is not None:
            return self.kind
        return "benign" if "benign" in self.statement.lower() else "malicious"

    @property
    def is_benign(self) -> bool:
        return self.effective_kind == "benign"

    @property
    def is_malicious(self) -> bool:
        return self.effective_kind == "malicious"


class PlanStep(BaseModel):
    """One explicit step in a Plan-and-Execute investigation plan."""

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

    schema_version: str = "1.3.0"
    investigation_id: str = Field(min_length=1)
    run_id: str | None = None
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
    deferred_updates: list[dict[str, Any]] = Field(default_factory=list)
    rejected_updates: list[dict[str, Any]] = Field(default_factory=list)
    tool_history: list[ToolCallRecord] = Field(default_factory=list)
    current_plan: list[PlanStep] = Field(default_factory=list)
    reasoning_summaries: list[str] = Field(default_factory=list)
    final_report: str = ""
    stop_reason: StopReason | None = None
    # Free-text explanation of how the stop reason was reached (e.g. code override).
    stop_detail: str | None = None
    # Latest deterministic resolution check: "open" | "resolved" | "conflict".
    resolution_status: str | None = None
    # What the model proposed when it concluded; code checks it (see report.verdict).
    model_disposition: str | None = None
    model_confidence: str | None = None
    conclusion_summary: str | None = None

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
        """Add an entity if not already recorded in its environment; return True if new."""
        if any(
            e.environment_id == entity.environment_id
            and e.entity_type == entity.entity_type
            and e.entity_id == entity.entity_id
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
