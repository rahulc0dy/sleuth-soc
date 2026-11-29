"""Baseline B: Plan-and-Execute agent with single initial plan and limited repair."""
from __future__ import annotations

import json
import re
import time

from sleuthsoc.agents.base import BaseAgent, InvestigationRequest, format_seed_prompt
from sleuthsoc.agents.prompts import (
    PLANNER_INSTRUCTIONS,
    SECURITY_POLICY_PROMPT,
    STEP_EXECUTOR_INSTRUCTIONS,
    SYNTHESIS_INSTRUCTIONS,
)
from sleuthsoc.llm.models import Message
from sleuthsoc.state.models import InvestigationState, PlanStep

MAX_REPAIRS_PER_STEP = 1


class PlanExecuteAgent(BaseAgent):
    """Generates one initial investigation plan, executes steps, and repairs once on failure."""

    agent_name = "plan_execute"

    def run(self, request: InvestigationRequest) -> InvestigationState:
        """Plan, execute each step within the shared budget, and synthesize a report."""
        t_start = time.monotonic()
        state, logger = self._init_state(request)
        seed_text = format_seed_prompt(request)
        tool_specs = self.registry.specs()

        # Phase 1: single initial planning call (no tools exposed during planning).
        plan_messages = [
            Message(
                role="system",
                content=f"{SECURITY_POLICY_PROMPT}\n\n{PLANNER_INSTRUCTIONS}",
            ),
            Message(role="user", content=seed_text),
        ]
        plan_resp = self.llm.complete(
            plan_messages,
            tools=None,
            prompt_version=self.prompt_version,
        )
        self._record_llm_usage(state, t_start, plan_resp)
        state.current_plan = _parse_plan_steps(plan_resp.content)
        state.reasoning_summaries.append(f"Plan: {[s.description for s in state.current_plan]}")
        self._save_step(logger, 0, state)

        # Shared conversation transcript for step execution and final synthesis.
        exec_messages: list[Message] = [
            Message(
                role="system",
                content=f"{SECURITY_POLICY_PROMPT}\n\n{STEP_EXECUTOR_INSTRUCTIONS}",
            ),
            Message(role="user", content=seed_text),
        ]

        # Phase 2: execute each planned step sequentially within the shared Budget.
        checkpoint_idx = 1
        for plan_step in state.current_plan:
            if state.budget_exhausted_reason() is not None:
                state.stop_reason = "budget_exhausted"
                return self._finalize(logger, state, t_start)

            exec_messages.append(
                Message(
                    role="user",
                    content=f"Execute Step {plan_step.step_number}: {plan_step.description}",
                )
            )
            step_ok = self._run_single_step(
                state=state,
                plan_step=plan_step,
                checkpoint_idx=checkpoint_idx,
                exec_messages=exec_messages,
                tool_specs=tool_specs,
                t_start=t_start,
            )
            self._save_step(logger, checkpoint_idx, state)
            checkpoint_idx += 1

            if state.budget_exhausted_reason() is not None:
                state.stop_reason = "budget_exhausted"
                return self._finalize(logger, state, t_start)
            if not step_ok:
                plan_step.status = "failed"

        # Phase 3: final report synthesis from gathered observations.
        if state.budget_exhausted_reason() is not None:
            state.stop_reason = "budget_exhausted"
            return self._finalize(logger, state, t_start)

        exec_messages.append(Message(role="user", content=SYNTHESIS_INSTRUCTIONS))
        synth_resp = self.llm.complete(
            exec_messages,
            tools=None,
            prompt_version=self.prompt_version,
        )
        self._record_llm_usage(state, t_start, synth_resp)
        state.final_report = synth_resp.content
        state.stop_reason = (
            "insufficient_evidence"
            if "insufficient_evidence" in synth_resp.content.lower()
            else "resolved"
        )
        self._save_step(logger, checkpoint_idx, state)
        return self._finalize(logger, state, t_start)

    def _run_single_step(
        self,
        *,
        state: InvestigationState,
        plan_step: PlanStep,
        checkpoint_idx: int,
        exec_messages: list[Message],
        tool_specs: list,
        t_start: float,
    ) -> bool:
        """Execute one plan step, allowing at most MAX_REPAIRS_PER_STEP on tool errors."""
        while True:
            if state.budget_exhausted_reason() is not None:
                return False

            resp = self.llm.complete(
                exec_messages,
                tools=tool_specs,
                prompt_version=self.prompt_version,
            )
            self._record_llm_usage(state, t_start, resp)
            exec_messages.append(
                Message(
                    role="assistant",
                    content=resp.content,
                    tool_calls=resp.tool_calls,
                )
            )
            if resp.content:
                state.reasoning_summaries.append(f"Step {plan_step.step_number}: {resp.content}")

            if not resp.tool_calls:
                plan_step.notes = resp.content
                if plan_step.repairs_used > 0 and plan_step.status != "failed":
                    plan_step.status = "repaired"
                else:
                    plan_step.status = "completed"
                return True

            records = self._execute_tool_calls(
                state=state,
                step=checkpoint_idx,
                tool_calls=resp.tool_calls,
                messages=exec_messages,
                t_start=t_start,
            )
            had_failure = any(not r.ok for r in records)
            if had_failure:
                if plan_step.repairs_used >= MAX_REPAIRS_PER_STEP:
                    plan_step.notes = f"Failed after {plan_step.repairs_used} repair attempt(s)."
                    plan_step.status = "failed"
                    return False
                plan_step.repairs_used += 1
                exec_messages.append(
                    Message(
                        role="user",
                        content=(
                            "The previous tool call failed. You have 1 repair attempt: "
                            "fix the arguments or try an alternative query for this step."
                        ),
                    )
                )


def _parse_plan_steps(raw: str) -> list[PlanStep]:
    """Parse JSON or numbered-list plan text into PlanStep objects."""
    cleaned = raw.strip()
    # Try JSON payload first (either bare JSON or inside a fenced code block).
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    json_candidate = fence_match.group(1) if fence_match else cleaned
    try:
        parsed = json.loads(json_candidate)
        if isinstance(parsed, dict) and isinstance(parsed.get("steps"), list):
            steps = [str(s).strip() for s in parsed["steps"] if str(s).strip()]
            if steps:
                return [PlanStep(step_number=i + 1, description=s) for i, s in enumerate(steps)]
    except json.JSONDecodeError:
        pass

    # Fallback: extract numbered or bulleted lines.
    lines: list[str] = []
    for line in cleaned.splitlines():
        stripped = re.sub(r"^\s*(?:\d+[.)]|[-*])\s*", "", line).strip()
        if stripped:
            lines.append(stripped)
    if not lines:
        lines = ["Inspect available telemetry schema and investigate the seed alert."]
    return [PlanStep(step_number=i + 1, description=s) for i, s in enumerate(lines)]
