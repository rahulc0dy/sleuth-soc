"""Deterministic FakeLLM for unit-testing agent loops, budgets, and error paths.

Important: FakeLLM tests prove that loop mechanics, tool validation, budget
enforcement, and state serialization work. They do NOT measure real-model
investigative quality.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from sleuthsoc.llm.models import (
    LLMCallLog,
    LLMClient,
    LLMResponse,
    Message,
    TokenUsage,
    ToolSpec,
)

ResponseFactory = LLMResponse | Callable[[list[Message]], LLMResponse]


@dataclass(frozen=True)
class RecordedRequest:
    """Snapshot of one request passed to FakeLLM.complete."""

    messages: list[Message]
    tools: list[ToolSpec]
    temperature: float
    prompt_version: str


class FakeLLM(LLMClient):
    """Scripted mock LLM returning predetermined responses in order."""

    def __init__(
        self,
        responses: Sequence[ResponseFactory],
        *,
        model_name: str = "fake-llm",
        temperature: float = 0.0,
    ) -> None:
        self._script: list[ResponseFactory] = list(responses)
        self._cursor = 0
        self.model_name = model_name
        self.temperature = temperature
        self._logs: list[LLMCallLog] = []
        self.recorded_requests: list[RecordedRequest] = []

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] | None = None,
        *,
        temperature: float | None = None,
        prompt_version: str = "v1.0.0",
        timeout_s: float | None = None,
    ) -> LLMResponse:
        """Return the next scripted response, recording the request and call log."""
        if self._cursor >= len(self._script):
            raise RuntimeError(
                f"FakeLLM exhausted its {len(self._script)} scripted responses "
                f"at call #{self._cursor + 1}."
            )

        msg_list = list(messages)
        tool_list = list(tools or [])
        eff_temp = self.temperature if temperature is None else temperature
        self.recorded_requests.append(
            RecordedRequest(
                messages=msg_list,
                tools=tool_list,
                temperature=eff_temp,
                prompt_version=prompt_version,
            )
        )

        item = self._script[self._cursor]
        self._cursor += 1
        raw_resp = item(msg_list) if callable(item) else item

        # Ensure defaults and sensible token accounting when omitted in tests.
        usage = raw_resp.usage
        if usage.total_tokens == 0 and (usage.prompt_tokens > 0 or usage.completion_tokens > 0):
            usage = TokenUsage(
                prompt_tokens=usage.prompt_tokens,
                completion_tokens=usage.completion_tokens,
                total_tokens=usage.prompt_tokens + usage.completion_tokens,
            )
        resp = raw_resp.model_copy(
            update={
                "model_name": raw_resp.model_name or self.model_name,
                "usage": usage,
            }
        )
        self._logs.append(
            LLMCallLog(
                call_id=f"llm-{len(self._logs) + 1:04d}",
                model_name=resp.model_name,
                temperature=eff_temp,
                prompt_version=prompt_version,
                latency_ms=0.0,
                usage=resp.usage,
                finish_reason=resp.finish_reason,
                tool_call_names=[tc.name for tc in resp.tool_calls],
            )
        )
        return resp

    @property
    def call_logs(self) -> list[LLMCallLog]:
        return list(self._logs)
