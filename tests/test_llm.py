import io
import urllib.error

import pytest

from sleuthsoc.config import Config
from sleuthsoc.llm import (
    FakeLLM,
    LLMResponse,
    Message,
    TokenUsage,
    ToolCall,
    ToolSpec,
    create_llm_client,
)
from sleuthsoc.llm.client import _default_transport


def test_fakellm_records_requests_and_call_logs():
    llm = FakeLLM(
        [
            LLMResponse(
                content="Checking auth",
                tool_calls=[ToolCall(id="1", name="inspect_schema", arguments={})],
                usage=TokenUsage(prompt_tokens=10, completion_tokens=5),
            ),
            LLMResponse(content="Done.", usage=TokenUsage(prompt_tokens=12, completion_tokens=4)),
        ],
        model_name="test-fake",
        temperature=0.0,
    )
    specs = [ToolSpec(name="inspect_schema", description="desc", parameters={"type": "object"})]
    r1 = llm.complete([Message(role="user", content="hi")], tools=specs, prompt_version="v1")
    r2 = llm.complete([Message(role="user", content="next")], prompt_version="v1")

    assert r1.tool_calls[0].name == "inspect_schema"
    assert r2.content == "Done."
    assert len(llm.recorded_requests) == 2
    assert len(llm.call_logs) == 2
    assert llm.call_logs[0].usage.total_tokens == 15
    assert llm.call_logs[0].tool_call_names == ["inspect_schema"]


def test_fakellm_raises_when_script_exhausted():
    llm = FakeLLM([LLMResponse(content="only one")])
    llm.complete([Message(role="user", content="1")])
    with pytest.raises(RuntimeError, match="exhausted"):
        llm.complete([Message(role="user", content="2")])


def test_openai_compatible_client_parses_tool_calls_and_malformed_json():
    captured = {}

    def fake_transport(url, headers, payload, timeout_s):
        captured["url"] = url
        captured["payload"] = payload
        return {
            "model": "gpt-test",
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": "search_auth_events", "arguments": '{"user_id": "U17"}'},
                            },
                            {
                                "id": "call_2",
                                "type": "function",
                                "function": {"name": "search_auth_events", "arguments": "{bad json"},
                            },
                        ],
                    },
                }
            ],
            "usage": {"prompt_tokens": 25, "completion_tokens": 10, "total_tokens": 35},
        }

    cfg = Config(model_name="gpt-test", temperature=0.0, base_url="http://localhost:11434/v1/")
    client = create_llm_client(cfg, api_key="test-key", transport=fake_transport)
    resp = client.complete(
        [Message(role="user", content="investigate")],
        tools=[ToolSpec(name="search_auth_events", description="auth", parameters={"type": "object"})],
        prompt_version="v1.0.0",
    )

    assert captured["url"] == "http://localhost:11434/v1/chat/completions"
    assert resp.usage.total_tokens == 35
    assert resp.tool_calls[0].arguments == {"user_id": "U17"}
    assert resp.tool_calls[0].parse_error is None
    assert resp.tool_calls[1].parse_error is not None
    assert len(client.call_logs) == 1


def test_default_transport_retries_on_429_then_succeeds(monkeypatch):
    attempts = {"count": 0}
    sleeps = []

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):
            return b'{"ok": true}'[:n] if n >= 0 else b'{"ok": true}'

    def fake_urlopen(req, timeout=60.0):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise urllib.error.HTTPError(
                req.full_url,
                429,
                "Too Many Requests",
                hdrs={"Retry-After": "1"},
                fp=io.BytesIO(b'{"error": "rate limit"}'),
            )
        return _FakeResp()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    out = _default_transport(
        "https://example.test/v1/chat/completions",
        {"Content-Type": "application/json"},
        {"model": "m"},
        10.0,
        max_retries=2,
        sleep_fn=sleeps.append,
    )
    assert out == {"ok": True}
    assert attempts["count"] == 2
    assert sleeps == [1.0]
