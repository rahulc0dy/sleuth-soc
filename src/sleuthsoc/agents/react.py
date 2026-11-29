"""Baseline A: ReAct (Reason + Act) investigation loop."""
from __future__ import annotations

import time

from sleuthsoc.agents.base import BaseAgent, InvestigationRequest, format_seed_prompt
from sleuthsoc.agents.prompts import REACT_INSTRUCTIONS, SECURITY_POLICY_PROMPT
from sleuthsoc.llm.models import Message
from sleuthsoc.state.models import InvestigationState


class ReActAgent(BaseAgent):
    """Iterative ReAct baseline interleaving reasoning summaries and tool calls."""

    agent_name = "react"

    def run(self, request: InvestigationRequest) -> InvestigationState:
        """Run the bounded ReAct loop until resolution or budget exhaustion."""
        t_start = time.monotonic()
        state, logger = self._init_state(request)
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
            if state.budget_exhausted_reason() is not None:
                state.stop_reason = "budget_exhausted"
                self._save_step(logger, step, state)
                return self._finalize(logger, state, t_start)

            resp = self.llm.complete(
                messages,
                tools=tool_specs,
                prompt_version=self.prompt_version,
            )
            self._record_llm_usage(state, t_start, resp)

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
                self._save_step(logger, step, state)
                return self._finalize(logger, state, t_start)

            self._execute_tool_calls(
                state=state,
                step=step,
                tool_calls=resp.tool_calls,
                messages=messages,
                t_start=t_start,
            )
            self._save_step(logger, step, state)
            step += 1

            if state.budget_exhausted_reason() is not None:
                state.stop_reason = "budget_exhausted"
                return self._finalize(logger, state, t_start)
