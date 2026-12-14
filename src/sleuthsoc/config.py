"""One shared config for every agent. Secrets come from the environment, not files."""
import json
import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class PriceConfig(BaseModel):
    """USD per million tokens for one model."""

    prompt: float = Field(ge=0.0)
    completion: float = Field(ge=0.0)


class SiemConfig(BaseModel):
    """Read-only connection to a SIEM's search API (Wazuh indexer, OpenSearch or Elasticsearch)."""

    kind: Literal["wazuh", "elastic"] = "wazuh"
    url: str = "https://localhost:9200"
    username_env: str | None = "SIEM_USERNAME"
    password_env: str | None = "SIEM_PASSWORD"
    api_key_env: str | None = None
    # Path to a CA bundle for a self-signed indexer certificate. TLS is always verified.
    ca_cert: str | None = None
    alert_index: str | None = None
    event_index: str | None = None
    timeout_s: float = Field(default=15.0, gt=0.0)
    max_events_per_case: int = Field(default=20000, ge=1, le=200000)
    # Second snapshot round: events of up to this many new hosts/users/IPs seen in the
    # first round (0 disables it), capped at second_hop_max_events.
    second_hop_entities: int = Field(default=10, ge=0, le=100)
    second_hop_max_events: int = Field(default=5000, ge=1, le=200000)
    min_rule_level: int = Field(default=7, ge=0, le=16)


# Field names of sleuthsoc.agents.utility.UtilityWeights (kept in sync by a test).
UTILITY_WEIGHT_NAMES = frozenset(
    {"w1_gap_relevance", "w2_new_entity", "w3_hypothesis_disc", "w4_query_cost", "w5_redundancy"}
)


class TuningConfig(BaseModel):
    """Hand-set weights and thresholds, collected here so they can be tuned and ablated.

    The defaults are reasoned guesses, not fitted values. Tune them on dev campaigns
    only (``sleuthsoc-eval run --tuning FILE``) and freeze them before the test split;
    the eval manifest records the values used.
    """

    # Overrides for the query-utility weights; unknown names are rejected.
    utility_weights: dict[str, float] = Field(default_factory=dict)
    # Reliability the ledger gives organisation context (past cases, allowlist, threat intel).
    context_reliability: float = Field(default=0.7, ge=0.0, le=1.0)
    # How many times one side's evidence weight must exceed the other's to dominate:
    # used for a hypothesis's own status and for supported rivals in the resolution check.
    dominance_ratio: float = Field(default=2.0, gt=1.0)
    # A benign verdict with a larger share of failed claims is escalated.
    max_failed_claim_share: float = Field(default=0.5, ge=0.0, le=1.0)

    @field_validator("utility_weights")
    @classmethod
    def _known_weights(cls, v: dict[str, float]) -> dict[str, float]:
        unknown = sorted(set(v) - UTILITY_WEIGHT_NAMES)
        if unknown:
            raise ValueError(f"Unknown utility weights {unknown}; choose from {sorted(UTILITY_WEIGHT_NAMES)}.")
        if any(w < 0 for w in v.values()):
            raise ValueError("Utility weights must be >= 0.")
        return v


class Config(BaseModel):
    """Unified experiment and runtime configuration shared across all agents."""

    model_name: str
    # Tried in order when the primary model is rate-limited, unavailable, or removed.
    # Every call records which model actually answered (see llm_calls.jsonl).
    fallback_models: list[str] = Field(default_factory=list)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tool_calls: int = Field(default=15, ge=1)
    db_path: str = "data/telemetry.db"

    # LLM provider settings (OpenAI-compatible endpoint works with OpenAI, Ollama, vLLM, etc.)
    base_url: str = "https://api.openai.com/v1"
    api_key_env: str = "LLM_API_KEY"
    seed: int | None = 42
    prompt_version: str = "v1.0.0"

    # Shared investigation budgets and tool safety caps
    max_rows_per_query: int = Field(default=100, ge=1, le=500)
    max_total_rows: int = Field(default=2000, ge=1)
    max_tokens: int = Field(default=100000, ge=1)
    max_seconds: float = Field(default=300.0, gt=0.0)
    # Hard wall-clock limit for one model attempt; the next fallback is tried after it.
    # Free hosted models often need 1-2 minutes per call.
    llm_timeout_s: float = Field(default=60.0, gt=0.0)
    max_window_hours: int = Field(default=168, ge=1)
    query_timeout_s: float = Field(default=5.0, gt=0.0)
    runs_dir: str = "runs"

    # Organisation context (assets, identities, allowlist, runbooks, past cases, threat intel).
    context_dir: str | None = None
    # Context lookups code runs on the alert's entities before step 0 (all agents alike).
    prefetch_context: bool = True
    # Where reports for each triaged alert are written (Markdown + JSON).
    cases_dir: str = "cases"
    # USD per 1M tokens per model. Unknown models are costed as unknown, not zero.
    pricing: dict[str, PriceConfig] = Field(default_factory=dict)
    # Per-alert dollar cap; None means no cap. Checked before each model call when prices are known.
    max_cost_usd: float | None = Field(default=None, gt=0.0)
    # Second-opinion LLM check of claim meaning, run after the deterministic checks pass.
    # "high_impact" judges only malicious claims and the claims behind a benign verdict
    # (about one extra model call per such claim); "all" judges every claim.
    llm_judge: Literal["off", "high_impact", "all"] = "off"
    tuning: TuningConfig = Field(default_factory=TuningConfig)
    siem: SiemConfig | None = None

    # Optional attribution headers recommended by OpenRouter; ignored by other providers.
    app_name: str | None = "SleuthSOC"
    app_url: str | None = None

    @field_validator("model_name")
    @classmethod
    def _reject_router_aliases(cls, v: str) -> str:
        # Router aliases send each call to a different model, which makes runs
        # impossible to reproduce or compare. Pin concrete model IDs instead.
        if v.strip() in {"openrouter/free", "openrouter/auto"}:
            raise ValueError(
                f"model_name {v!r} is a router alias that changes model per call. "
                "Pin a concrete model ID (e.g. 'google/gemma-4-31b-it:free') and list "
                "alternatives in fallback_models."
            )
        return v.strip()

    def provider_headers(self) -> dict[str, str]:
        """Extra HTTP headers for the provider (OpenRouter attribution only)."""
        if "openrouter.ai" not in self.base_url:
            return {}
        headers: dict[str, str] = {}
        if self.app_name:
            headers["X-Title"] = self.app_name
        if self.app_url:
            headers["HTTP-Referer"] = self.app_url
        return headers

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned.startswith(("https://", "http://")):
            raise ValueError(f"base_url must start with http:// or https://, got {v!r}")
        return cleaned


def validate_live_config(config: Config) -> None:
    """Ensure config has a configured model_name and readable API key before live calls."""
    if not config.model_name or config.model_name == "REPLACE_ME_IN_PHASE_1":
        raise ValueError("Set a real model_name in config.json before running live investigations.")
    get_api_key(config.api_key_env)


def load_config(path: str | Path) -> Config:
    """Load and validate a JSON configuration file."""
    return Config(**json.loads(Path(path).read_text(encoding="utf-8")))


def get_api_key(env_var: str = "LLM_API_KEY") -> str:
    """Read an API key from the process environment, raising a clear error if unset."""
    key = os.environ.get(env_var)
    if not key:
        raise RuntimeError(f"Set {env_var} in your environment. Never commit keys to git.")
    return key
