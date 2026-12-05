"""Dollar cost of model calls from token counts and a configured price table.

Prices are USD per million tokens, set in ``config.json`` under ``pricing``::

    "pricing": {"google/gemma-4-31b-it:free": {"prompt": 0.0, "completion": 0.0}}

A model missing from the table is costed as ``None`` (unknown), never as
zero, so a results table cannot quietly claim a run was free.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping

from pydantic import BaseModel, Field

from sleuthsoc.llm.models import LLMCallLog


class ModelPrice(BaseModel):
    prompt: float = Field(ge=0.0, description="USD per 1M prompt tokens")
    completion: float = Field(ge=0.0, description="USD per 1M completion tokens")


class CostSummary(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    llm_calls: int = 0
    latency_ms: float = 0.0
    cost_usd: float | None = 0.0
    unpriced_models: list[str] = Field(default_factory=list)
    models_used: list[str] = Field(default_factory=list)


def _price_for(model: str, pricing: Mapping[str, ModelPrice]) -> ModelPrice | None:
    if model in pricing:
        return pricing[model]
    if model.endswith(":free") or model.startswith("fake"):
        return ModelPrice(prompt=0.0, completion=0.0)
    return None


def summarize_cost(logs: Iterable[LLMCallLog], pricing: Mapping[str, ModelPrice] | None = None) -> CostSummary:
    pricing = dict(pricing or {})
    out = CostSummary()
    total = 0.0
    unpriced: set[str] = set()
    models: list[str] = []
    for log in logs:
        out.llm_calls += 1
        out.prompt_tokens += log.usage.prompt_tokens
        out.completion_tokens += log.usage.completion_tokens
        out.total_tokens += log.usage.total_tokens
        out.latency_ms += log.latency_ms
        if log.model_name not in models:
            models.append(log.model_name)
        price = _price_for(log.model_name, pricing)
        if price is None:
            unpriced.add(log.model_name)
            continue
        total += (log.usage.prompt_tokens * price.prompt + log.usage.completion_tokens * price.completion) / 1e6
    out.models_used = models
    out.unpriced_models = sorted(unpriced)
    out.cost_usd = None if unpriced else round(total, 6)
    out.latency_ms = round(out.latency_ms, 1)
    return out
