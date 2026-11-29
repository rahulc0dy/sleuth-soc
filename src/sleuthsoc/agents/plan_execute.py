"""Baseline B: Plan-and-Execute agent with single initial plan and limited repair."""
from __future__ import annotations

import json
import re

from sleuthsoc.agents.base import BaseAgent, InvestigationRequest, format_seed_prompt
from sleuthsoc.agents.prompts import (
    PLANNER_INSTRUCTIONS,
    SECURITY_POLICY_PROMPT,
    STEP_EXECUTOR_INSTRUCTIONS,
    SYNTHESIS_INSTRUCTIONS,
)
from sleuthsoc.llm.models import Message
from sleuthsoc.state.models import BudgetEnforcer, InvestigationState, PlanStep

MAX_REPAIRS_PER_STEP = 1


class PlanExecuteAgent(BaseAgent):
    """Generates one initial investigation plan, executes steps, and repairs once on failure."""

    agent_name = "plan_execute"

    def run(self, request: InvestigationRequest) -> InvestigationState:
        """Plan, execute each step within the shared budget, and synthesize a report."""
        state, enforcer, run_logger = self._init_state(request)
        seed_text = format_seed_prompt(request)
        tool_specs = self.registry.specs()

        plan_messages = [
            Message(
                role="system",
                content=f"{SECURITY_POLICY_PROMPT}\n\n{PLANNER_INSTRUCTIONS}",
            ),
            Message(role="user", content=seed_text),
        ]
        plan_resp = self._call_llm_within_budget(
            state=state, enforcer=enforcer, messages=plan_messages, tools=None
        )
        if plan_resp is None:
            return self._finalize(run_logger, state, enforcer)

        state.current_plan = _parse_plan_steps(plan_resp.content)
        state.reasoning_summaries.append(f"Plan: {[s.description for s in state.current_plan]}")
        self._save_step(run_logger, 0, state)

        exec_messages: list[Message] = [
            Message(
                role="system",
                content=f"{SECURITY_POLICY_PROMPT}\n\n{STEP_EXECUTOR_INSTRUCTIONS}",
            ),
            Message(role="user", content=seed_text),
        ]

        checkpoint_idx = 1
        for plan_step in state.current_plan:
            if enforcer.exhaustion_reason() is not None:
                state.stop_reason = "budget_exhausted"
                return self._finalize(run_logger, state, enforcer)

            exec_messages.append(
                Message(
                    role="user",
                    content=f"Execute Step {plan_step.step_number}: {plan_step.description}",
                )
            )
            step_ok = self._run_single_step(
                state=state,
                enforcer=enforcer,
                plan_step=plan_step,
                checkpoint_idx=checkpoint_idx,
                exec_messages=exec_messages,
                tool_specs=tool_specs,
            )
            self._save_step(run_logger, checkpoint_idx, state)
            checkpoint_idx += 1

            if enforcer.exhaustion_reason() is not None:
                state.stop_reason = "budget_exhausted"
                return self._finalize(run_logger, state, enforcer)
            if not step_ok:
                plan_step.status = "failed"

        if enforcer.exhaustion_reason() is not None:
            state.stop_reason = "budget_exhausted"
            return self._finalize(run_logger, state, enforcer)

        exec_messages.append(Message(role="user", content=SYNTHESIS_INSTRUCTIONS))
        synth_resp = self._call_llm_within_budget(
            state=state, enforcer=enforcer, messages=exec_messages, tools=None
        )
        if synth_resp is None:
            return self._finalize(run_logger, state, enforcer)

        state.final_report = synth_resp.content
        state.stop_reason = (
            "insufficient_evidence"
            if "insufficient_evidence" in synth_resp.content.lower()
            else "resolved"
        )
        self._save_step(run_logger, checkpoint_idx, state)
        return self._finalize(run_logger, state, enforcer)

    def _run_single_step(
        self,
        *,
        state: InvestigationState,
        enforcer: BudgetEnforcer,
        plan_step: PlanStep,
        checkpoint_idx: int,
        exec_messages: list[Message],
        tool_specs: list,
    ) -> bool:
        """Execute one plan step, allowing at most MAX_REPAIRS_PER_STEP on tool errors."""
        while True:
            if enforcer.exhaustion_reason() is not None:
                return False

            resp = self._call_llm_within_budget(
                state=state, enforcer=enforcer, messages=exec_messages, tools=tool_specs
            )
            if resp is None:
                return False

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
                enforcer=enforcer,
                step=checkpoint_idx,
                tool_calls=resp.tool_calls,
                messages=exec_messages,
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

    lines: list[str] = []
    for line in cleaned.splitlines():
        stripped = re.sub(r"^\s*(?:\d+[.)]|[-*])\s*", "", line).strip()
        if stripped:
            lines.append(stripped)
    if not lines:
        lines = ["Inspect available telemetry schema and investigate the seed alert."]
    return [PlanStep(step_number=i + 1, description=s) for i, s in enumerate(lines)]
