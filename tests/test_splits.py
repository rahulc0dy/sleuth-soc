"""Campaign-grouped split configuration."""
from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from sleuthsoc.ingest.splits import SplitConfig, load_split_config


def test_v1_files_still_load(tmp_path):
    path = tmp_path / "splits.json"
    path.write_text(json.dumps({"curated": ["a"], "dev": ["b"], "test": ["c"]}))
    cfg = load_split_config(path)
    assert cfg.version == 1
    assert cfg.split_of("c") == "test"
    assert cfg.campaigns["b"].provenance == "unknown"


def test_scenario_in_two_campaigns_is_rejected():
    with pytest.raises(ValidationError, match="exactly one campaign"):
        SplitConfig(
            campaigns={
                "c1": {"split": "dev", "scenarios": ["s1"]},
                "c2": {"split": "test", "scenarios": ["s1"]},
            }
        )


def test_test_split_guard_and_provenance_filter():
    cfg = SplitConfig(
        campaigns={
            "lab-1": {"split": "test", "provenance": "lab", "scenarios": ["l1", "l2"]},
            "toy": {"split": "test", "provenance": "synthetic", "scenarios": ["t1"]},
            "pub": {"split": "dev", "provenance": "public", "scenarios": ["p1"]},
        }
    )
    with pytest.raises(PermissionError):
        cfg.assert_not_test("l2")
    cfg.assert_not_test("p1")
    assert cfg.scenarios("test", provenance={"lab", "public"}) == ["l1", "l2"]
    assert cfg.campaign_of("l2") == "lab-1"
