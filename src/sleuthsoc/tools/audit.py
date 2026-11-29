"""Append-only audit logging for every tool validation and execution attempt."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class AuditEntry(BaseModel):
    """Structured record of one agent tool call."""

    query_id: str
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

    def __init__(self, log_path: str | Path | None = None) -> None:
        self._entries: list[AuditEntry] = []
        self._log_path = Path(log_path) if log_path is not None else None
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)

    def next_query_id(self) -> str:
        """Generate a sequential, deterministic query identifier."""
        return f"query-{len(self._entries) + 1:04d}"

    def record(self, entry: AuditEntry) -> None:
        """Record an audit entry in memory and append it to the JSONL file if configured."""
        self._entries.append(entry)
        if self._log_path is not None:
            with self._log_path.open("a", encoding="utf-8") as f:
                f.write(entry.model_dump_json() + "\n")

    @property
    def entries(self) -> list[AuditEntry]:
        """Return a copy of all logged audit entries."""
        return list(self._entries)
