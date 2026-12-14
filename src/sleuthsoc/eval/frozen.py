"""Freeze rules for the held-out test split.

The test split is run **once**, after code, prompts, weights and the model ID
are frozen. This module makes those rules mechanical:

* :func:`freeze_manifest` records the git commit, whether the tree is dirty,
  and SHA-256 hashes of the config, the prompt text and ``splits.json``.
* :func:`guard_test_run` refuses a test run from a dirty tree, and refuses a
  second test run unless a reason is given. Every test run, first or repeat,
  is appended to ``eval/TEST_RUNS.jsonl``. Commit that file: it is the public
  record of how many times the test split was looked at.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sleuthsoc.config import Config

TEST_LEDGER = Path("eval") / "TEST_RUNS.jsonl"


class FreezeError(RuntimeError):
    """A frozen-evaluation rule would be broken."""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _git(args: list[str], cwd: Path) -> str | None:
    try:
        return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def prompt_fingerprint() -> str:
    """Hash of every prompt string the agents send (policy, protocol, baselines)."""
    from sleuthsoc.agents import evidence_agent, prompts

    parts = [inspect.getsource(prompts), evidence_agent._CANONICAL_PROTOCOL_INSTRUCTIONS]
    return _sha256_text("\n".join(parts))


def freeze_manifest(config: Config, *, repo_root: str | Path = ".", splits_path: str | Path = "data/splits.json") -> dict[str, Any]:
    root = Path(repo_root)
    status = _git(["status", "--porcelain"], root)
    dirty_files = [line[3:] for line in (status or "").splitlines() if line.strip()]
    splits = Path(splits_path)
    from sleuthsoc import __version__ as version

    return {
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_sha": _git(["rev-parse", "HEAD"], root),
        "git_dirty": bool(dirty_files) if status is not None else None,
        "git_dirty_files": dirty_files[:50],
        "sleuthsoc_version": version,
        "python": platform.python_version(),
        "model_name": config.model_name,
        "fallback_models": list(config.fallback_models),
        "temperature": config.temperature,
        "seed": config.seed,
        "config_sha256": _sha256_text(config.model_dump_json()),
        "prompt_sha256": prompt_fingerprint(),
        "tuning": config.tuning.model_dump(mode="json"),
        "llm_judge": config.llm_judge,
        "splits_sha256": hashlib.sha256(splits.read_bytes()).hexdigest() if splits.exists() else None,
        "budget": {
            "max_tool_calls": config.max_tool_calls,
            "max_total_rows": config.max_total_rows,
            "max_tokens": config.max_tokens,
            "max_seconds": config.max_seconds,
            "max_cost_usd": config.max_cost_usd,
        },
    }


def guard_test_run(
    manifest: dict[str, Any],
    *,
    campaigns: list[str],
    ledger_path: str | Path = TEST_LEDGER,
    rerun_reason: str | None = None,
    allow_dirty: bool = False,
) -> dict[str, Any]:
    """Check the freeze rules and record the test run. Returns the ledger entry."""
    if manifest.get("git_dirty") and not allow_dirty:
        raise FreezeError(
            "The working tree has uncommitted changes. Commit (and tag) the frozen code first: "
            f"{manifest.get('git_dirty_files')}"
        )
    if manifest.get("git_sha") is None and not allow_dirty:
        raise FreezeError("Not a git checkout: cannot record which code produced the test result.")
    ledger = Path(ledger_path)
    previous = []
    if ledger.exists():
        previous = [json.loads(x) for x in ledger.read_text(encoding="utf-8").splitlines() if x.strip()]
    touched = [p for p in previous if set(p.get("campaigns", [])) & set(campaigns)]
    if touched and not rerun_reason:
        raise FreezeError(
            f"The test campaigns {sorted(set(campaigns))} were already run {len(touched)} time(s) "
            f"(first at {touched[0].get('created_utc')}). Running again needs --rerun-reason, which is recorded."
        )
    entry = {
        "created_utc": manifest["created_utc"],
        "git_sha": manifest.get("git_sha"),
        "model_name": manifest.get("model_name"),
        "prompt_sha256": manifest.get("prompt_sha256"),
        "config_sha256": manifest.get("config_sha256"),
        "campaigns": sorted(set(campaigns)),
        "run_number": len(touched) + 1,
        "rerun_reason": rerun_reason,
    }
    ledger.parent.mkdir(parents=True, exist_ok=True)
    with ledger.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return entry
