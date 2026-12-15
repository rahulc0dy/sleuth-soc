"""Shared agent runner infrastructure: central budget enforcement, tool dispatch, and checkpoints."""
from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sleuthsoc.agents.prompts import PROMPT_VERSION
from sleuthsoc.llm.cost import summarize_cost
from sleuthsoc.llm.models import LLMClient, LLMResponse, Message, ToolCall, ToolSpec
from sleuthsoc.state.checkpoints import RunLogger, generate_run_id
from sleuthsoc.state.models import (
    Budget,
    BudgetEnforcer,
    InvestigationState,
    ToolCallRecord,
)
from sleuthsoc.tools.registry import ToolRegistry
from sleuthsoc.tools.schemas import ToolResult

logger = logging.getLogger("sleuthsoc.agents")


class AgentEvent(BaseModel):
    """One progress event emitted while an investigation runs.

    Events let a UI or API stream progress live. They are informational only:
    the checkpoint files under ``runs/`` stay the source of truth.
    """

    seq: int = Field(ge=0)
    run_id: str | None = None
    type: str
    timestamp_utc: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    data: dict[str, Any] = Field(default_factory=dict)


EventSink = Callable[[AgentEvent], None]


class PrefetchCall(BaseModel):
    """A read-only lookup that code runs before the model's first turn."""

    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class InvestigationRequest(BaseModel):
    """Input objective supplied to any SleuthSOC agent."""

    investigation_id: str = Field(min_length=1)
    seed_alert: str = Field(min_length=1)
    time_window: tuple[str, str] | None = None
    scenario_id: str | None = None
    # Structured alert (rule, entities, trigger records) when the request came from a detection.
    alert: dict[str, Any] | None = None
    # Context lookups code runs for every agent alike before step 0. They are
    # logged and audited, and do not count against the model's tool budget.
    prefetch: list[PrefetchCall] = Field(default_factory=list)


class BaseAgent(ABC):
    """Common foundation ensuring identical budgets, tool clamping, and run logging."""

    agent_name: str = "base"

    def __init__(
        self,
        *,
        llm: LLMClient,
        registry: ToolRegistry,
        budget: Budget | None = None,
        prompt_version: str = PROMPT_VERSION,
        runs_dir: str | Path | None = None,
        event_sink: EventSink | None = None,
    ) -> None:
        self.llm = llm
        self.registry = registry
        self.budget = budget or Budget()
        self.prompt_version = prompt_version
        self.runs_dir = Path(runs_dir) if runs_dir is not None else None
        self.event_sink = event_sink
        self._event_seq = 0
        self._current_run_id: str | None = None
        self._prefetched: list[ToolResult] = []
        self._calls_at_start = 0
        # USD per 1M tokens per model, used to enforce budget.max_cost_usd.
        self.pricing: dict[str, Any] = {}

    def _emit(self, event_type: str, **data: Any) -> None:
        """Send a progress event to the sink; a failing sink never breaks an investigation."""
        if self.event_sink is None:
            return
        event = AgentEvent(
            seq=self._event_seq, run_id=self._current_run_id, type=event_type, data=data
        )
        self._event_seq += 1
        try:
            self.event_sink(event)
        except Exception:  # observers must never affect the investigation
            logger.exception("Event sink raised while handling %s", event_type)

    @abstractmethod
    def run(self, request: InvestigationRequest) -> InvestigationState:
        """Execute an investigation and return its final InvestigationState."""

    def _init_state(
        self, request: InvestigationRequest
    ) -> tuple[InvestigationState, BudgetEnforcer, RunLogger | None]:
        """Initialize InvestigationState, BudgetEnforcer, and unique-ID RunLogger."""
        t_start = time.monotonic()
        run_id = generate_run_id(request.scenario_id or request.investigation_id, self.agent_name)
        state = InvestigationState(
            investigation_id=request.investigation_id,
            run_id=run_id,
            agent_name=self.agent_name,
            scenario_id=request.scenario_id,
            seed_alert=request.seed_alert,
            time_window=request.time_window,
            budget=self.budget,
        )
        enforcer = BudgetEnforcer(self.budget, state.usage, t_start=t_start)
        self._current_run_id = run_id
        self._event_seq = 0

        # Stamp audit logger with run attribution metadata.
        self.registry.audit_logger.investigation_id = request.investigation_id
        self.registry.audit_logger.run_id = run_id
        self.registry.audit_logger.model_name = self.llm.model_name

        run_logger = RunLogger(self.runs_dir, run_id) if self.runs_dir is not None else None
        if run_logger is not None:
            run_logger.save_metadata(
                {
                    "investigation_id": request.investigation_id,
                    "agent_name": self.agent_name,
                    "scenario_id": request.scenario_id,
                    "model_name": self.llm.model_name,
                    "fallback_models": list(getattr(self.llm, "fallback_models", []) or []),
                    "temperature": self.llm.temperature,
                    "prompt_version": self.prompt_version,
                    "budget": self.budget.model_dump(mode="json"),
                }
            )
        self._emit(
            "run_started",
            investigation_id=request.investigation_id,
            agent_name=self.agent_name,
            scenario_id=request.scenario_id,
            seed_alert=request.seed_alert,
            time_window=list(request.time_window) if request.time_window else None,
            model_name=self.llm.model_name,
            budget=self.budget.model_dump(mode="json"),
        )
        self._calls_at_start = len(self.llm.call_logs)
        self._prefetched = self._run_prefetch(request, state)
        return state, enforcer, run_logger

    def _run_prefetch(self, request: InvestigationRequest, state: InvestigationState) -> list[ToolResult]:
        """Run code-chosen context lookups. Failures are recorded, never fatal."""
        results: list[ToolResult] = []
        available = set(self.registry.tool_names())
        for call in request.prefetch:
            if call.tool_name not in available:
                continue
            result = self.registry.execute(call.tool_name, call.arguments)
            state.tool_history.append(
                ToolCallRecord(
                    step=0,
                    query_id=result.query_id,
                    tool_name=result.tool_name,
                    arguments={**call.arguments, "_prefetch": True},
                    ok=result.ok,
                    row_count=result.row_count,
                    truncated=result.truncated,
                    error=result.error,
                    duration_ms=result.duration_ms,
                )
            )
            self._emit(
                "prefetch",
                query_id=result.query_id,
                tool_name=result.tool_name,
                arguments=call.arguments,
                ok=result.ok,
                row_count=result.row_count,
                source_record_ids=[str(r.get("source_record_id")) for r in result.rows][:50],
            )
            results.append(result)
        return results

    def _seed_prompt(self, request: InvestigationRequest) -> str:
        """Seed objective plus any context gathered by code before the first turn."""
        return format_seed_prompt(request, self._prefetched)

    def _call_llm_within_budget(
        self,
        *,
        state: InvestigationState,
        enforcer: BudgetEnforcer,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] | None,
    ) -> LLMResponse | None:
        """Execute an LLM call only if tokens and time remain, enforcing remaining deadline."""
        ok, reason = enforcer.can_run_llm_call()
        if not ok:
            logger.info("Budget prevented LLM call (%s): %s", state.run_id, reason)
            state.stop_reason = "budget_exhausted"
            return None

        # The whole call, fallbacks included, must end before the investigation deadline;
        # the client separately caps each model attempt at its own per-call timeout.
        timeout_s = enforcer.remaining_seconds()
        if timeout_s <= 0:
            state.stop_reason = "budget_exhausted"
            return None

        if self.budget.max_cost_usd is not None:
            spent = summarize_cost(self.llm.call_logs[self._calls_at_start:], self.pricing).cost_usd
            if spent is not None and spent >= self.budget.max_cost_usd:
                state.stop_reason = "budget_exhausted"
                state.stop_detail = f"Cost cap reached (${spent:.4f} of ${self.budget.max_cost_usd:.4f})."
                return None

        try:
            resp = self.llm.complete(
                messages,
                tools=tools,
                prompt_version=self.prompt_version,
                timeout_s=timeout_s,
            )
        except TimeoutError as exc:
            enforcer.refresh_elapsed()
            state.stop_reason = "budget_exhausted"
            state.stop_detail = f"Model call stopped at the investigation deadline: {exc}"[:600]
            return None

        state.usage.total_tokens += resp.usage.total_tokens
        enforcer.refresh_elapsed()
        self._emit(
            "llm_call",
            model_name=resp.model_name,
            total_tokens=resp.usage.total_tokens,
            finish_reason=resp.finish_reason,
        )
        return resp

    def _execute_tool_calls(
        self,
        *,
        state: InvestigationState,
        enforcer: BudgetEnforcer,
        step: int,
        tool_calls: list[ToolCall],
        messages: list[Message],
    ) -> list[ToolCallRecord]:
        """Run requested tool calls within clamped row/call/time budget."""
        records: list[ToolCallRecord] = []
        for tc in tool_calls:
            if enforcer.exhaustion_reason() is not None:
                break

            row_cap = enforcer.clamp_query_limit(tc.arguments.get("limit"))
            if row_cap <= 0:
                break

            state.usage.tool_calls += 1
            if tc.parse_error:
                err_msg = f"Tool argument JSON error for '{tc.name}': {tc.parse_error}"
                rec = ToolCallRecord(
                    step=step,
                    query_id="invalid-json",
                    tool_name=tc.name,
                    arguments={},
                    ok=False,
                    error=err_msg,
                )
                state.tool_history.append(rec)
                records.append(rec)
                messages.append(
                    Message(role="tool", tool_call_id=tc.id, name=tc.name, content=err_msg)
                )
                continue

            result = self.registry.execute(tc.name, tc.arguments, max_rows_override=row_cap)
            state.usage.rows_returned += result.row_count
            enforcer.refresh_elapsed()

            rec = ToolCallRecord(
                step=step,
                query_id=result.query_id,
                tool_name=result.tool_name,
                arguments=tc.arguments,
                ok=result.ok,
                row_count=result.row_count,
                truncated=result.truncated,
                error=result.error,
                duration_ms=result.duration_ms,
            )
            state.tool_history.append(rec)
            records.append(rec)
            self._emit_tool_call(rec, result.rows)
            messages.append(
                Message(
                    role="tool",
                    tool_call_id=tc.id,
                    name=tc.name,
                    content=result.to_llm_text(),
                )
            )
        return records

    def _emit_tool_call(self, rec: ToolCallRecord, rows: Sequence[dict[str, Any]]) -> None:
        self._emit(
            "tool_call",
            step=rec.step,
            query_id=rec.query_id,
            tool_name=rec.tool_name,
            arguments=rec.arguments,
            ok=rec.ok,
            row_count=rec.row_count,
            truncated=rec.truncated,
            error=rec.error,
            source_record_ids=[
                str(r.get("source_record_id")) for r in rows if r.get("source_record_id")
            ][:50],
        )

    def _save_step(
        self, run_logger: RunLogger | None, step: int, state: InvestigationState
    ) -> None:
        if run_logger is not None:
            run_logger.save_step(step, state)

    def _finalize(
        self,
        run_logger: RunLogger | None,
        state: InvestigationState,
        enforcer: BudgetEnforcer,
        *,
        report_json_text: str | None = None,
    ) -> InvestigationState:
        enforcer.refresh_elapsed()
        self._emit(
            "run_finished",
            stop_reason=state.stop_reason,
            stop_detail=state.stop_detail,
            usage=state.usage.model_dump(mode="json"),
        )
        if run_logger is not None:
            run_logger.save_final(
                state,
                llm_logs=self.llm.call_logs,
                report_json_text=report_json_text,
            )
        return state


def format_seed_prompt(
    request: InvestigationRequest, prefetched: Sequence[ToolResult] = ()
) -> str:
    """Format the initial investigation alert, time window and pre-gathered context."""
    parts = [f"Investigation Objective:\n{request.seed_alert}"]
    if request.time_window is not None:
        parts.append(
            f"Suggested initial UTC time window: {request.time_window[0]} to {request.time_window[1]}"
        )
    useful = [r for r in prefetched if r.ok and r.rows]
    empty = [r.tool_name for r in prefetched if r.ok and not r.rows]
    if useful or empty:
        lines = [
            "Context gathered automatically before step 0 (organisation context, not telemetry). "
            "Cite these rows by source_record_id like any other evidence. Context says what is "
            "expected; telemetry shows what happened."
        ]
        lines.extend(r.to_llm_text() for r in useful)
        if empty:
            lines.append(f"Lookups with no match: {', '.join(sorted(set(empty)))}.")
        parts.append("\n".join(lines))
    return "\n\n".join(parts)
