"""Append-only audit logging with run/investigation attribution for every tool call."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class AuditEntry(BaseModel):
    """Structured record of one agent tool call."""

    query_id: str
    investigation_id: str | None = None
    run_id: str | None = None
    model_name: str | None = None
    timestamp_utc: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    validation_ok: bool
    error: str | None = None
    duration_ms: float = Field(default=0.0, ge=0.0)
    row_count: int = Field(default=0, ge=0)
    returned_ids: list[str] = Field(default_factory=list)
    truncated: bool = False


class AuditLogger:
    """In-memory and optional append-only JSONL audit log for tool calls."""

    def __init__(
        self,
        log_path: str | Path | None = None,
        *,
        investigation_id: str | None = None,
        run_id: str | None = None,
        model_name: str | None = None,
    ) -> None:
        self._entries: list[AuditEntry] = []
        self._log_path = Path(log_path) if log_path is not None else None
        self.investigation_id = investigation_id
        self.run_id = run_id
        self.model_name = model_name
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)

    def next_query_id(self) -> str:
        """Generate a sequential query identifier."""
        return f"query-{len(self._entries) + 1:04d}"

    def record(self, entry: AuditEntry) -> None:
        """Record an audit entry with run metadata and append to JSONL if configured."""
        enriched = entry.model_copy(
            update={
                "investigation_id": entry.investigation_id or self.investigation_id,
                "run_id": entry.run_id or self.run_id,
                "model_name": entry.model_name or self.model_name,
            }
        )
        self._entries.append(enriched)
        if self._log_path is not None:
            with self._log_path.open("a", encoding="utf-8") as f:
                f.write(enriched.model_dump_json() + "\n")

    @property
    def entries(self) -> list[AuditEntry]:
        """Return a copy of all logged audit entries."""
        return list(self._entries)
