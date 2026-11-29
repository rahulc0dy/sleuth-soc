"""Baseline A: ReAct (Reason + Act) investigation loop."""
from __future__ import annotations

from sleuthsoc.agents.base import BaseAgent, InvestigationRequest, format_seed_prompt
from sleuthsoc.agents.prompts import REACT_INSTRUCTIONS, SECURITY_POLICY_PROMPT
from sleuthsoc.llm.models import Message
from sleuthsoc.state.models import InvestigationState


class ReActAgent(BaseAgent):
    """Iterative ReAct baseline interleaving reasoning summaries and tool calls."""

    agent_name = "react"

    def run(self, request: InvestigationRequest) -> InvestigationState:
        """Run the bounded ReAct loop until resolution or budget exhaustion."""
        state, enforcer, run_logger = self._init_state(request)
        messages: list[Message] = [
            Message(
                role="system",
                content=f"{SECURITY_POLICY_PROMPT}\n\n{REACT_INSTRUCTIONS}",
            ),
            Message(role="user", content=format_seed_prompt(request)),
        ]
        tool_specs = self.registry.specs()

        step = 0
        while True:
            if enforcer.exhaustion_reason() is not None:
                state.stop_reason = "budget_exhausted"
                self._save_step(run_logger, step, state)
                return self._finalize(run_logger, state, enforcer)

            resp = self._call_llm_within_budget(
                state=state, enforcer=enforcer, messages=messages, tools=tool_specs
            )
            if resp is None:
                self._save_step(run_logger, step, state)
                return self._finalize(run_logger, state, enforcer)

            if resp.content:
                state.reasoning_summaries.append(resp.content)

            messages.append(
                Message(
                    role="assistant",
                    content=resp.content,
                    tool_calls=resp.tool_calls,
                )
            )

            if not resp.tool_calls:
                state.final_report = resp.content
                state.stop_reason = (
                    "insufficient_evidence"
                    if "insufficient_evidence" in resp.content.lower()
                    else "resolved"
                )
                self._save_step(run_logger, step, state)
                return self._finalize(run_logger, state, enforcer)

            self._execute_tool_calls(
                state=state,
                enforcer=enforcer,
                step=step,
                tool_calls=resp.tool_calls,
                messages=messages,
            )
            self._save_step(run_logger, step, state)
            step += 1

            if enforcer.exhaustion_reason() is not None:
                state.stop_reason = "budget_exhausted"
                return self._finalize(run_logger, state, enforcer)
