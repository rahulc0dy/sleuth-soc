"""Shared agent runner infrastructure: budget enforcement, tool dispatch, and checkpoints."""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from pathlib import Path

from pydantic import BaseModel, Field

from sleuthsoc.agents.prompts import PROMPT_VERSION
from sleuthsoc.llm.models import LLMClient, LLMResponse, Message, ToolCall
from sleuthsoc.state.checkpoints import RunLogger
from sleuthsoc.state.models import Budget, InvestigationState, ToolCallRecord
from sleuthsoc.tools.registry import ToolRegistry


class InvestigationRequest(BaseModel):
    """Input objective supplied to any SleuthSOC agent."""

    investigation_id: str = Field(min_length=1)
    seed_alert: str = Field(min_length=1)
    time_window: tuple[str, str] | None = None
    scenario_id: str | None = None


class BaseAgent(ABC):
    """Common foundation ensuring identical budgets, tool execution, and logging."""

    agent_name: str = "base"

    def __init__(
        self,
        *,
        llm: LLMClient,
        registry: ToolRegistry,
        budget: Budget | None = None,
        prompt_version: str = PROMPT_VERSION,
        runs_dir: str | Path | None = None,
    ) -> None:
        self.llm = llm
        self.registry = registry
        self.budget = budget or Budget()
        self.prompt_version = prompt_version
        self.runs_dir = Path(runs_dir) if runs_dir is not None else None

    @abstractmethod
    def run(self, request: InvestigationRequest) -> InvestigationState:
        """Execute an investigation and return its final InvestigationState."""

    def _init_state(
        self, request: InvestigationRequest
    ) -> tuple[InvestigationState, RunLogger | None]:
        """Initialize InvestigationState and optional step checkpoint logger."""
        state = InvestigationState(
            investigation_id=request.investigation_id,
            agent_name=self.agent_name,
            scenario_id=request.scenario_id,
            seed_alert=request.seed_alert,
            time_window=request.time_window,
            budget=self.budget,
        )
        logger = (
            RunLogger(self.runs_dir, request.investigation_id)
            if self.runs_dir is not None
            else None
        )
        if logger is not None:
            logger.save_metadata(
                {
                    "investigation_id": request.investigation_id,
                    "agent_name": self.agent_name,
                    "scenario_id": request.scenario_id,
                    "model_name": self.llm.model_name,
                    "temperature": self.llm.temperature,
                    "prompt_version": self.prompt_version,
                    "budget": self.budget.model_dump(mode="json"),
                }
            )
        return state, logger

    def _record_llm_usage(
        self, state: InvestigationState, t_start: float, resp: LLMResponse
    ) -> None:
        """Update token and elapsed-time budget counters after an LLM call."""
        state.usage.total_tokens += resp.usage.total_tokens
        state.usage.elapsed_seconds = round(time.monotonic() - t_start, 3)

    def _execute_tool_calls(
        self,
        *,
        state: InvestigationState,
        step: int,
        tool_calls: list[ToolCall],
        messages: list[Message],
        t_start: float,
    ) -> list[ToolCallRecord]:
        """Run requested tool calls within budget, appending tool messages for each."""
        records: list[ToolCallRecord] = []
        for tc in tool_calls:
            if state.budget_exhausted_reason() is not None:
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
                    Message(
                        role="tool",
                        tool_call_id=tc.id,
                        name=tc.name,
                        content=err_msg,
                    )
                )
                continue

            result = self.registry.execute(tc.name, tc.arguments)
            state.usage.rows_returned += result.row_count
            state.usage.elapsed_seconds = round(time.monotonic() - t_start, 3)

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
            messages.append(
                Message(
                    role="tool",
                    tool_call_id=tc.id,
                    name=tc.name,
                    content=result.to_llm_text(),
                )
            )
        return records

    def _save_step(
        self, logger: RunLogger | None, step: int, state: InvestigationState
    ) -> None:
        if logger is not None:
            logger.save_step(step, state)

    def _finalize(
        self, logger: RunLogger | None, state: InvestigationState, t_start: float
    ) -> InvestigationState:
        state.usage.elapsed_seconds = round(time.monotonic() - t_start, 3)
        if logger is not None:
            logger.save_final(state, llm_logs=self.llm.call_logs)
        return state


def format_seed_prompt(request: InvestigationRequest) -> str:
    """Format the initial investigation alert and optional time window cleanly."""
    parts = [f"Investigation Objective:\n{request.seed_alert}"]
    if request.time_window is not None:
        parts.append(
            f"Suggested initial UTC time window: {request.time_window[0]} to {request.time_window[1]}"
        )
    return "\n\n".join(parts)
