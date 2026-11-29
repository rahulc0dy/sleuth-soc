"""Step-by-step checkpoint persistence and replay for investigation runs."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sleuthsoc.llm.models import LLMCallLog
from sleuthsoc.state.models import InvestigationState


class RunLogger:
    """Persist InvestigationState checkpoints (`step_N.json`) for replay and debugging."""

    def __init__(self, runs_dir: str | Path, investigation_id: str) -> None:
        self.run_dir = Path(runs_dir) / investigation_id
        self.run_dir.mkdir(parents=True, exist_ok=True)

    @property
    def audit_log_path(self) -> Path:
        """Path where tool audit JSONL entries for this run can be appended."""
        return self.run_dir / "audit.jsonl"

    def save_metadata(self, metadata: dict[str, Any]) -> Path:
        """Write run-level reproducibility metadata (model, config, prompt version)."""
        payload = {
            "saved_at_utc": datetime.now(timezone.utc).isoformat(),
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
    ) -> Path:
        """Write the final InvestigationState and optional LLM call log."""
        final_path = self.run_dir / "final_state.json"
        final_path.write_text(state.model_dump_json(indent=2), encoding="utf-8")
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
