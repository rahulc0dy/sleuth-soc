"""Campaign-grouped dataset splits with provenance labels.

Two rules keep evaluation honest:

1. **Split by campaign, never by alert.** Alerts from one attack campaign (or
   one benign recording) are near-duplicates. If some land in dev and others
   in test, tuning on dev leaks into the test score.
2. **Label provenance.** Every campaign states where its data came from, so a
   results table can never mix synthetic toy data with real data unnoticed.

``data/splits.json`` (version 2)::

    {
      "version": 2,
      "frozen_at": "2026-12-05",
      "campaigns": {
        "toy-rdp-lateral": {"split": "curated", "provenance": "synthetic",
                            "scenarios": ["rdp_powershell_lateral"]}
      }
    }

Version 1 files (``{"curated": [...], "dev": [...], "test": [...]}``) still
load: each scenario becomes its own campaign with provenance ``unknown``.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, model_validator

Split = Literal["curated", "dev", "test"]
Provenance = Literal["synthetic", "public", "lab", "pilot", "unknown"]


class Campaign(BaseModel):
    split: Split
    provenance: Provenance = "unknown"
    scenarios: list[str] = Field(min_length=1)
    source: str = ""
    notes: str = ""


class SplitConfig(BaseModel):
    version: int = 2
    frozen_at: str | None = None
    campaigns: dict[str, Campaign] = Field(default_factory=dict)
    notes: str = ""

    @model_validator(mode="after")
    def _scenarios_belong_to_one_campaign(self) -> SplitConfig:
        owner: dict[str, str] = {}
        for cid, camp in self.campaigns.items():
            for sid in camp.scenarios:
                if sid in owner:
                    raise ValueError(
                        f"Scenario {sid!r} appears in campaigns {owner[sid]!r} and {cid!r}. "
                        "Each scenario must belong to exactly one campaign."
                    )
                owner[sid] = cid
        return self

    def campaign_of(self, scenario_id: str) -> str | None:
        for cid, camp in self.campaigns.items():
            if scenario_id in camp.scenarios:
                return cid
        return None

    def split_of(self, scenario_id: str) -> Split | None:
        cid = self.campaign_of(scenario_id)
        return self.campaigns[cid].split if cid else None

    def scenarios(
        self, split: Split, *, provenance: set[Provenance] | None = None
    ) -> list[str]:
        out: list[str] = []
        for camp in self.campaigns.values():
            if camp.split == split and (provenance is None or camp.provenance in provenance):
                out.extend(camp.scenarios)
        return out

    def assert_not_test(self, scenario_id: str) -> None:
        """Guard for tuning code: refuse to touch held-out scenarios."""
        if self.split_of(scenario_id) == "test":
            raise PermissionError(
                f"Scenario {scenario_id!r} is in the held-out test split. Tune on dev only."
            )


def _from_v1(data: dict) -> SplitConfig:
    campaigns: dict[str, Campaign] = {}
    for split in ("curated", "dev", "test"):
        for sid in data.get(split) or []:
            campaigns[sid] = Campaign(split=split, provenance="unknown", scenarios=[sid])
    return SplitConfig(
        version=1, frozen_at=data.get("frozen_at"), campaigns=campaigns, notes=data.get("notes", "")
    )


def load_split_config(path: str | Path = "data/splits.json") -> SplitConfig:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if int(data.get("version", 1)) >= 2:
        return SplitConfig(**data)
    return _from_v1(data)
