"""Typed message, tool-calling, and logging models for the LLM layer."""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field


class ToolCall(BaseModel):
    """A single tool invocation requested by the language model."""

    id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    parse_error: str | None = None


class ToolSpec(BaseModel):
    """JSON-schema specification of a read-only tool exposed to the model."""

    name: str
    description: str
    parameters: dict[str, Any]

    def to_openai_tool(self) -> dict[str, Any]:
        """Serialize to OpenAI chat-completions function tool format."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class Message(BaseModel):
    """A single conversation message exchanged with an LLM."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None

    def to_openai_message(self) -> dict[str, Any]:
        """Serialize to OpenAI chat-completions message format."""
        payload: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.role == "assistant" and self.tool_calls:
            import json

            payload["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {
                        "name": tc.name,
                        "arguments": json.dumps(tc.arguments),
                    },
                }
                for tc in self.tool_calls
            ]
        if self.role == "tool":
            if self.tool_call_id:
                payload["tool_call_id"] = self.tool_call_id
            if self.name:
                payload["name"] = self.name
        return payload


class TokenUsage(BaseModel):
    """Token consumption reported for a single model call."""

    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)


class LLMCallLog(BaseModel):
    """Audit record for one LLM API or FakeLLM invocation."""

    call_id: str
    timestamp_utc: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    model_name: str
    requested_model: str | None = None
    fallback_used: bool = False
    # Why each earlier model in the chain was skipped or failed for this call, e.g.
    # "google/gemma:free: HTTP 429 (rate-limited upstream)". Empty when the first model answered.
    fallback_reasons: list[str] = Field(default_factory=list)
    temperature: float
    prompt_version: str
    latency_ms: float = Field(ge=0.0)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    finish_reason: str = "stop"
    tool_call_names: list[str] = Field(default_factory=list)


class LLMResponse(BaseModel):
    """Normalised response returned by any LLMClient implementation."""

    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    model_name: str = ""
    finish_reason: str = "stop"


class LLMClient(ABC):
    """Abstract interface shared by real LLM providers and FakeLLM."""

    model_name: str
    temperature: float

    @abstractmethod
    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] | None = None,
        *,
        temperature: float | None = None,
        prompt_version: str = "v1.0.0",
        timeout_s: float | None = None,
    ) -> LLMResponse:
        """Send messages and optional tool schemas to the model and return a response."""

    @property
    @abstractmethod
    def call_logs(self) -> list[LLMCallLog]:
        """Return immutable/ordered call metadata logged by this client."""
