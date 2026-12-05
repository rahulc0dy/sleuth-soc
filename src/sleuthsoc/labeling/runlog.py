"""Emulation run log: the record of what attack activity ran, where, and when.

The lab's labels come from this log, not from the agent's author. Each line
of ``run_log.jsonl`` is one executed technique::

    {"run_id": "r-0007", "campaign_id": "lab-2027-01-a",
     "technique_id": "T1059.001", "test_name": "Mimikatz via PowerShell",
     "executor": "atomic-red-team", "hosts": ["WS01"],
     "start_utc": "2027-01-10T14:02:11Z", "end_utc": "2027-01-10T14:03:40Z",
     "marker": "SLEUTHSOC-RUN-r-0007",
     "attacker_ips": ["10.66.0.5"], "attacker_accounts": ["lab\\\\eve"]}

``marker`` is a unique string placed in the command line of the process that
launches the test (``lab/windows/Invoke-LabEmulation.ps1`` does this). Every
descendant of that process is attack activity, which lets labelling separate
attack processes from benign ones running at the same time on the same host.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field, field_validator


class EmulationRun(BaseModel):
    run_id: str = Field(min_length=1)
    campaign_id: str = Field(min_length=1)
    technique_id: str | None = None
    test_name: str = ""
    executor: str = "manual"
    hosts: list[str] = Field(min_length=1)
    start_utc: str
    end_utc: str
    marker: str | None = None
    process_guids: list[str] = Field(default_factory=list)
    attacker_ips: list[str] = Field(default_factory=list)
    attacker_accounts: list[str] = Field(default_factory=list)
    notes: str = ""

    @field_validator("start_utc", "end_utc")
    @classmethod
    def _utc(cls, v: str) -> str:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        if dt.tzinfo is None or dt.utcoffset() is None or dt.utcoffset().total_seconds() != 0:
            raise ValueError(f"Run log times must be UTC with a Z suffix, got {v!r}")
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    @field_validator("end_utc")
    @classmethod
    def _end_after_start(cls, v: str, info) -> str:  # type: ignore[no-untyped-def]
        start = info.data.get("start_utc")
        if start and v < start:
            raise ValueError("end_utc is before start_utc")
        return v


def load_run_log(path: str | Path) -> list[EmulationRun]:
    runs: list[EmulationRun] = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            runs.append(EmulationRun.model_validate_json(line))
        except Exception as exc:
            raise ValueError(f"{path}:{n}: invalid run log entry: {exc}") from exc
    ids = [r.run_id for r in runs]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{path}: duplicate run_id values")
    return runs
