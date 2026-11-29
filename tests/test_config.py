import json

import pytest
from pydantic import ValidationError

from sleuthsoc.config import get_api_key, load_config


def test_loads_repo_config():
    cfg = load_config("config.json")
    assert cfg.max_tool_calls == 15 and cfg.temperature == 0.0


def test_invalid_budget_rejected(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"model_name": "m", "max_tool_calls": 0}))
    with pytest.raises(ValidationError):
        load_config(p)


def test_api_key_from_environment(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "abc")
    assert get_api_key() == "abc"


def test_missing_api_key_is_a_clear_error(monkeypatch):
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="LLM_API_KEY"):
        get_api_key()
