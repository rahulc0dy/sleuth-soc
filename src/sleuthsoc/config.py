"""One shared config for every agent. Secrets come from the environment, not files."""
import json
import os
from pathlib import Path

from pydantic import BaseModel, Field, field_validator


class Config(BaseModel):
    """Unified experiment and runtime configuration shared across all agents."""

    model_name: str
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
    max_window_hours: int = Field(default=168, ge=1)
    query_timeout_s: float = Field(default=5.0, gt=0.0)
    runs_dir: str = "runs"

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
