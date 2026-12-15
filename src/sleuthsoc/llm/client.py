"""Single provider wrapper for SleuthSOC.

This is the only module that knows how to talk to a real model endpoint.
Every call logs model name, temperature, prompt version, latency, and tokens.
"""
from __future__ import annotations

import functools
import json
import logging
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any

from sleuthsoc.config import Config, get_api_key
from sleuthsoc.llm.models import (
    LLMCallLog,
    LLMClient,
    LLMResponse,
    Message,
    TokenUsage,
    ToolCall,
    ToolSpec,
)

logger = logging.getLogger(__name__)

TransportFn = Callable[[str, dict[str, str], dict[str, Any], float], dict[str, Any]]
_RETRYABLE_STATUS_CODES = {429, 502, 503, 504}
# Status codes after which trying the next configured model is reasonable: rate limits,
# provider outages, and "model not found / no longer free" responses.
_FALLBACK_STATUS_CODES = {404, 408, 429, 500, 502, 503, 504}
MAX_RESPONSE_BYTES = 2_000_000
# After a model fails with a fallback status (e.g. 429), try it last for this long.
DEFAULT_MODEL_COOLDOWN_S = 300.0
_ERROR_EXCERPT_CHARS = 200


class LLMHTTPError(RuntimeError):
    """HTTP error from the model endpoint, carrying the status code."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


class LLMNetworkError(RuntimeError):
    """Network-level failure (DNS, connection refused, TLS) reaching the endpoint."""


class AllModelsFailedError(RuntimeError):
    """Every configured model (primary and fallbacks) failed for one request."""


class LLMDeadlineExceeded(TimeoutError):
    """One model attempt ran past its hard deadline (total wall-clock time, not inactivity)."""


def _call_with_deadline(fn: Callable[[], dict[str, Any]], deadline_s: float) -> dict[str, Any]:
    """Run ``fn`` in a daemon thread and give up after ``deadline_s`` seconds of wall time.

    ``urlopen``'s timeout is a socket inactivity timeout: a provider that keeps the
    connection alive while the model works can hold a call open far longer. This bounds
    the total time. The abandoned request cannot be cancelled; its daemon thread ends on
    its own (bounded by the socket timeout and retries) and its result is discarded.
    """
    box: dict[str, Any] = {}
    done = threading.Event()

    def runner() -> None:
        try:
            box["result"] = fn()
        except BaseException as exc:  # re-raised in the caller's thread
            box["error"] = exc
        finally:
            done.set()

    threading.Thread(target=runner, name="sleuthsoc-llm-call", daemon=True).start()
    if not done.wait(timeout=max(deadline_s, 0.0)):
        raise LLMDeadlineExceeded(f"LLM call exceeded its {deadline_s:.1f}s deadline")
    if "error" in box:
        raise box["error"]
    return box["result"]


def _excerpt(text: str) -> str:
    flat = " ".join(str(text).split())
    return flat if len(flat) <= _ERROR_EXCERPT_CHARS else flat[: _ERROR_EXCERPT_CHARS - 3] + "..."


def _retry_delay_seconds(exc: urllib.error.HTTPError, attempt: int, base_backoff_s: float) -> float:
    """Compute bounded backoff seconds, respecting numeric Retry-After if present."""
    retry_after = exc.headers.get("Retry-After") if exc.headers else None
    if retry_after is not None:
        try:
            return min(max(float(retry_after), 0.1), 30.0)
        except ValueError:
            pass
    return min(base_backoff_s * (2**attempt), 30.0)


def _default_transport(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_s: float,
    *,
    max_retries: int = 3,
    base_backoff_s: float = 2.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Send an HTTP POST JSON request with response size cap and bounded retries."""
    body = json.dumps(payload).encode("utf-8")
    req_headers = {"User-Agent": "SleuthSOC/0.0.1", **headers}

    for attempt in range(max_retries + 1):
        req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw_bytes) > MAX_RESPONSE_BYTES:
                    raise RuntimeError(
                        f"LLM response exceeded {MAX_RESPONSE_BYTES} byte limit from {url}"
                    )
                return json.loads(raw_bytes.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read(4096).decode("utf-8", errors="replace")
            if exc.code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                sleep_fn(_retry_delay_seconds(exc, attempt, base_backoff_s))
                continue
            raise LLMHTTPError(exc.code, f"LLM HTTP {exc.code} from {url}: {err_body}") from exc
        except urllib.error.URLError as exc:
            raise LLMNetworkError(f"LLM network error calling {url}: {exc.reason}") from exc
    raise RuntimeError(f"LLM request failed after {max_retries} retries: {url}")


class OpenAICompatibleClient(LLMClient):
    """Client for OpenAI-compatible `/chat/completions` endpoints (OpenAI, Ollama, vLLM)."""

    def __init__(
        self,
        *,
        model_name: str,
        api_key: str,
        base_url: str = "https://api.openai.com/v1",
        temperature: float = 0.0,
        seed: int | None = 42,
        timeout_s: float = 60.0,
        transport: TransportFn | None = None,
        fallback_models: Sequence[str] | None = None,
        extra_headers: dict[str, str] | None = None,
        model_cooldown_s: float = DEFAULT_MODEL_COOLDOWN_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not model_name or model_name == "REPLACE_ME_IN_PHASE_1":
            raise ValueError(
                "Configure a real model_name in config.json before using OpenAICompatibleClient."
            )
        self.model_name = model_name
        self.fallback_models = [m for m in (fallback_models or []) if m and m != model_name]
        self._extra_headers = dict(extra_headers or {})
        self._api_key = api_key
        self._endpoint = f"{base_url.rstrip('/')}/chat/completions"
        self.temperature = temperature
        self.seed = seed
        self.timeout_s = timeout_s
        self._transport = transport or _default_transport
        self._logs: list[LLMCallLog] = []
        self.model_cooldown_s = model_cooldown_s
        self._clock = clock
        self._cooling_until: dict[str, float] = {}

    def _candidate_order(self) -> tuple[list[str], list[str]]:
        """Configured models, with ones still cooling down after a failure moved to the end.

        Returns the order and a note for each model moved back.
        """
        now = self._clock()
        ready: list[str] = []
        cooling: list[str] = []
        notes: list[str] = []
        for model in [self.model_name, *self.fallback_models]:
            until = self._cooling_until.get(model, 0.0)
            if until > now:
                cooling.append(model)
                notes.append(f"{model}: cooling down for {until - now:.0f}s after a recent failure")
            else:
                ready.append(model)
        return ready + cooling, notes

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] | None = None,
        *,
        temperature: float | None = None,
        prompt_version: str = "v1.0.0",
        timeout_s: float | None = None,
    ) -> LLMResponse:
        """Invoke `/chat/completions` and parse text, tool calls, and token usage."""
        eff_temp = self.temperature if temperature is None else temperature
        if timeout_s is not None and timeout_s <= 0:
            raise TimeoutError("Investigation deadline reached before LLM call.")
        base_payload: dict[str, Any] = {
            "messages": [m.to_openai_message() for m in messages],
            "temperature": eff_temp,
        }
        if self.seed is not None and "generativelanguage.googleapis.com" not in self._endpoint:
            base_payload["seed"] = self.seed
        if tools:
            base_payload["tools"] = [t.to_openai_tool() for t in tools]
            base_payload["tool_choice"] = "auto"

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
            **self._extra_headers,
        }

        # Hard wall-clock limits: each model attempt gets at most self.timeout_s, and the
        # whole call (all retries and fallbacks) must finish within the caller's timeout_s.
        call_deadline = self._clock() + timeout_s if timeout_s is not None else float("inf")
        candidates, cooling_notes = self._candidate_order()
        failures: list[str] = []
        for idx, model in enumerate(candidates):
            attempt_limit = min(self.timeout_s, call_deadline - self._clock())
            if attempt_limit <= 0:
                failures.append(f"{model}: not tried, call deadline reached")
                raise TimeoutError(
                    f"LLM call deadline reached after: {'; '.join(failures)}"
                )
            payload = {"model": model, **base_payload}
            t0 = time.perf_counter()
            transport = self._transport
            try:
                raw = _call_with_deadline(
                    functools.partial(transport, self._endpoint, headers, payload, attempt_limit),
                    attempt_limit,
                )
            except LLMDeadlineExceeded:
                failures.append(f"{model}: no answer within {attempt_limit:.1f}s")
                self._note_failure(model, failures[-1], cool_down=True)
                if idx < len(candidates) - 1:
                    continue
                if self._clock() >= call_deadline:
                    # The caller's (investigation's) deadline ran out: a budget stop.
                    raise TimeoutError(f"LLM call deadline reached: {'; '.join(failures)}") from None
                # Time was left, but no model answered within its per-attempt limit.
                raise AllModelsFailedError(f"No model answered: {'; '.join(failures)}") from None
            except LLMHTTPError as exc:
                failures.append(f"{model}: HTTP {exc.status_code} ({_excerpt(str(exc))})")
                fallback_ok = exc.status_code in _FALLBACK_STATUS_CODES
                self._note_failure(model, failures[-1], cool_down=fallback_ok)
                if fallback_ok and idx < len(candidates) - 1:
                    continue
                if len(candidates) > 1:
                    raise AllModelsFailedError(
                        f"All configured models failed: {'; '.join(failures)}. Last error: {exc}"
                    ) from exc
                raise
            except LLMNetworkError as exc:
                # A network failure affects every model on the same endpoint; do not loop.
                logger.warning("LLM network error calling %s: %s", model, exc)
                raise
            latency_ms = (time.perf_counter() - t0) * 1000.0
            self._cooling_until.pop(model, None)

            resp = _parse_chat_completion(raw, default_model=model)
            self._logs.append(
                LLMCallLog(
                    call_id=f"llm-{len(self._logs) + 1:04d}",
                    model_name=resp.model_name,
                    requested_model=model,
                    fallback_used=model != self.model_name,
                    fallback_reasons=[*cooling_notes, *failures] if model != self.model_name else [],
                    temperature=eff_temp,
                    prompt_version=prompt_version,
                    latency_ms=round(latency_ms, 2),
                    usage=resp.usage,
                    finish_reason=resp.finish_reason,
                    tool_call_names=[tc.name for tc in resp.tool_calls],
                )
            )
            return resp
        raise AllModelsFailedError(f"No model produced a response: {'; '.join(failures)}")

    def _note_failure(self, model: str, reason: str, *, cool_down: bool) -> None:
        """Log every failed attempt as it happens, not only when all models fail."""
        logger.warning("LLM attempt failed, %s", reason)
        if cool_down and self.model_cooldown_s > 0:
            self._cooling_until[model] = self._clock() + self.model_cooldown_s

    @property
    def call_logs(self) -> list[LLMCallLog]:
        return list(self._logs)


def _parse_chat_completion(raw: dict[str, Any], *, default_model: str) -> LLMResponse:
    """Parse an OpenAI-compatible JSON payload into an LLMResponse."""
    choices = raw.get("choices") or []
    if not choices:
        raise ValueError(f"Malformed LLM response (missing choices): {raw}")
    choice = choices[0]
    msg = choice.get("message") or {}

    parsed_calls: list[ToolCall] = []
    for idx, tc in enumerate(msg.get("tool_calls") or []):
        fn = tc.get("function") or {}
        raw_args = fn.get("arguments", "{}")
        args, parse_err = _decode_tool_arguments(raw_args)
        parsed_calls.append(
            ToolCall(
                id=str(tc.get("id") or f"call_{idx + 1}"),
                name=str(fn.get("name") or ""),
                arguments=args,
                parse_error=parse_err,
            )
        )

    usage_raw = raw.get("usage") or {}
    prompt_t = int(usage_raw.get("prompt_tokens") or 0)
    comp_t = int(usage_raw.get("completion_tokens") or 0)
    total_t = int(usage_raw.get("total_tokens") or (prompt_t + comp_t))

    return LLMResponse(
        content=str(msg.get("content") or ""),
        tool_calls=parsed_calls,
        usage=TokenUsage(
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=total_t,
        ),
        model_name=str(raw.get("model") or default_model),
        finish_reason=str(choice.get("finish_reason") or "stop"),
    )


def _decode_tool_arguments(raw_args: Any) -> tuple[dict[str, Any], str | None]:
    """Decode model-supplied tool arguments without crashing on malformed JSON."""
    if isinstance(raw_args, dict):
        return raw_args, None
    if not isinstance(raw_args, str) or not raw_args.strip():
        return {}, None
    try:
        decoded = json.loads(raw_args)
    except json.JSONDecodeError as exc:
        return {}, f"Malformed JSON tool arguments: {exc}"
    if not isinstance(decoded, dict):
        return {}, f"Expected JSON object for tool arguments, got {type(decoded).__name__}"
    return decoded, None


def create_llm_client(
    config: Config,
    *,
    api_key: str | None = None,
    transport: TransportFn | None = None,
) -> OpenAICompatibleClient:
    """Construct the project's single configured LLM client from Config."""
    resolved_key = api_key if api_key is not None else get_api_key(config.api_key_env)
    return OpenAICompatibleClient(
        model_name=config.model_name,
        api_key=resolved_key,
        base_url=config.base_url,
        temperature=config.temperature,
        seed=config.seed,
        timeout_s=config.llm_timeout_s,
        transport=transport,
        fallback_models=config.fallback_models,
        extra_headers=config.provider_headers(),
    )
