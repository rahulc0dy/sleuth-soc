"""Reproducible run IDs, checkpoint persistence, and resume helpers."""
from __future__ import annotations

import hashlib
import json
import secrets
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sleuthsoc.llm.models import LLMCallLog
from sleuthsoc.state.models import InvestigationState


def generate_run_id(prefix: str, agent_name: str) -> str:
    """Create a collision-free run ID: `<prefix>__<agent>__<YYYYMMDD_HHMMSS>__<6hex>`."""
    safe_prefix = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in prefix).strip("_")
    safe_prefix = safe_prefix or "investigation"
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    suffix = secrets.token_hex(3)
    return f"{safe_prefix}__{agent_name}__{ts}__{suffix}"


def _current_git_sha() -> str:
    """Return short Git commit SHA if inside a git worktree, else 'unknown'."""
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.0,
        )
        return out.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def compute_config_hash(payload: dict[str, Any]) -> str:
    """Return a short deterministic SHA-256 hash of run metadata/config."""
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:12]


class RunLogger:
    """Persist InvestigationState checkpoints (`step_N.json`) and artifacts per unique run."""

    def __init__(self, runs_dir: str | Path, run_id: str) -> None:
        self.run_id = run_id
        self.run_dir = Path(runs_dir) / run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)

    @property
    def audit_log_path(self) -> Path:
        """Path where tool audit JSONL entries for this run are appended."""
        return self.run_dir / "audit.jsonl"

    def save_metadata(self, metadata: dict[str, Any]) -> Path:
        """Write run-level reproducibility metadata (model, config hash, git SHA)."""
        payload = {
            "run_id": self.run_id,
            "saved_at_utc": datetime.now(timezone.utc).isoformat(),
            "git_sha": _current_git_sha(),
            "config_hash": compute_config_hash(metadata),
            **metadata,
        }
        path = self.run_dir / "meta.json"
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path

    def save_step(self, step: int, state: InvestigationState) -> Path:
        """Write a checkpoint snapshot for the given zero-based step number."""
        path = self.run_dir / f"step_{step:03d}.json"
        path.write_text(state.model_dump_json(indent=2), encoding="utf-8")
        return path

    def save_final(
        self,
        state: InvestigationState,
        llm_logs: list[LLMCallLog] | None = None,
        *,
        report_json_text: str | None = None,
    ) -> Path:
        """Write final state, Markdown report, optional JSON report, and LLM call logs."""
        final_path = self.run_dir / "final_state.json"
        final_path.write_text(state.model_dump_json(indent=2), encoding="utf-8")
        if state.final_report:
            (self.run_dir / "report.md").write_text(state.final_report, encoding="utf-8")
        if report_json_text is not None:
            (self.run_dir / "report.json").write_text(report_json_text, encoding="utf-8")
        if llm_logs is not None:
            logs_path = self.run_dir / "llm_calls.jsonl"
            lines = [entry.model_dump_json() for entry in llm_logs]
            logs_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return final_path


def load_checkpoint(path: str | Path) -> InvestigationState:
    """Load a single saved InvestigationState checkpoint from JSON."""
    return InvestigationState.model_validate_json(Path(path).read_text(encoding="utf-8"))


def load_run_steps(run_dir: str | Path) -> list[InvestigationState]:
    """Load all ordered `step_*.json` checkpoints from a run directory for replay."""
    step_files = sorted(Path(run_dir).glob("step_*.json"))
    return [load_checkpoint(p) for p in step_files]


def load_latest_checkpoint(run_dir: str | Path) -> InvestigationState:
    """Load the latest step checkpoint (or final_state.json) to resume/inspect a run."""
    rdir = Path(run_dir)
    final_path = rdir / "final_state.json"
    if final_path.exists():
        return load_checkpoint(final_path)
    steps = sorted(rdir.glob("step_*.json"))
    if not steps:
        raise FileNotFoundError(f"No checkpoints found in {rdir}")
    return load_checkpoint(steps[-1])
