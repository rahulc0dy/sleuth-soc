"""Pinned-model and fallback behaviour of the OpenAI-compatible client."""
from __future__ import annotations

import pytest

from sleuthsoc.config import Config
from sleuthsoc.llm.client import (
    AllModelsFailedError,
    LLMHTTPError,
    LLMNetworkError,
    OpenAICompatibleClient,
    create_llm_client,
)
from sleuthsoc.llm.models import Message


def _ok(model: str) -> dict:
    return {
        "model": model,
        "choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
    }


def _client(transport, fallbacks=("backup/model:free",)) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        model_name="primary/model:free",
        api_key="k",
        base_url="https://openrouter.ai/api/v1",
        transport=transport,
        fallback_models=list(fallbacks),
    )


def test_primary_model_used_when_it_answers():
    seen = []

    def transport(url, headers, payload, timeout_s):
        seen.append(payload["model"])
        return _ok(payload["model"])

    client = _client(transport)
    client.complete([Message(role="user", content="x")])
    assert seen == ["primary/model:free"]
    log = client.call_logs[0]
    assert log.requested_model == "primary/model:free"
    assert log.fallback_used is False


def test_falls_back_on_rate_limit_and_records_it():
    seen = []

    def transport(url, headers, payload, timeout_s):
        seen.append(payload["model"])
        if payload["model"] == "primary/model:free":
            raise LLMHTTPError(429, "rate limited")
        return _ok(payload["model"])

    client = _client(transport)
    resp = client.complete([Message(role="user", content="x")])
    assert seen == ["primary/model:free", "backup/model:free"]
    assert resp.model_name == "backup/model:free"
    assert client.call_logs[0].fallback_used is True
    assert client.call_logs[0].requested_model == "backup/model:free"


def test_does_not_fall_back_on_client_error():
    def transport(url, headers, payload, timeout_s):
        raise LLMHTTPError(400, "bad request")

    client = _client(transport)
    with pytest.raises(AllModelsFailedError, match="HTTP 400"):
        client.complete([Message(role="user", content="x")])


def test_all_models_failing_raises_with_every_failure_listed():
    def transport(url, headers, payload, timeout_s):
        raise LLMHTTPError(503, "down")

    client = _client(transport)
    with pytest.raises(AllModelsFailedError) as excinfo:
        client.complete([Message(role="user", content="x")])
    assert "primary/model:free: HTTP 503" in str(excinfo.value)
    assert "backup/model:free: HTTP 503" in str(excinfo.value)


def test_network_errors_are_not_retried_across_models():
    calls = []

    def transport(url, headers, payload, timeout_s):
        calls.append(payload["model"])
        raise LLMNetworkError("no route")

    client = _client(transport)
    with pytest.raises(LLMNetworkError):
        client.complete([Message(role="user", content="x")])
    assert calls == ["primary/model:free"]


def test_router_alias_rejected_in_config():
    with pytest.raises(ValueError, match="router alias"):
        Config(model_name="openrouter/free")


def test_openrouter_headers_and_fallbacks_flow_from_config():
    captured = {}

    def transport(url, headers, payload, timeout_s):
        captured["headers"] = headers
        return _ok(payload["model"])

    cfg = Config(
        model_name="google/gemma-4-31b-it:free",
        fallback_models=["nvidia/nemotron-3-ultra-550b-a55b:free"],
        base_url="https://openrouter.ai/api/v1",
        app_url="https://example.invalid/repo",
    )
    client = create_llm_client(cfg, api_key="k", transport=transport)
    assert client.fallback_models == ["nvidia/nemotron-3-ultra-550b-a55b:free"]
    client.complete([Message(role="user", content="x")])
    assert captured["headers"]["X-Title"] == "SleuthSOC"
    assert captured["headers"]["HTTP-Referer"] == "https://example.invalid/repo"


def test_no_provider_headers_for_non_openrouter_endpoints():
    cfg = Config(model_name="llama3", base_url="http://localhost:11434/v1")
    assert cfg.provider_headers() == {}
