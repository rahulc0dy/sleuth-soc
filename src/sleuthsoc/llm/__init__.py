"""LLM client interface, provider implementation, and deterministic FakeLLM."""
from sleuthsoc.llm.client import OpenAICompatibleClient, create_llm_client
from sleuthsoc.llm.fake import FakeLLM, RecordedRequest
from sleuthsoc.llm.models import (
    LLMCallLog,
    LLMClient,
    LLMResponse,
    Message,
    TokenUsage,
    ToolCall,
    ToolSpec,
)

__all__ = [
    "FakeLLM",
    "LLMCallLog",
    "LLMClient",
    "LLMResponse",
    "Message",
    "OpenAICompatibleClient",
    "RecordedRequest",
    "TokenUsage",
    "ToolCall",
    "ToolSpec",
    "create_llm_client",
]
