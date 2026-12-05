"""Append-only, hash-chained audit logging with run attribution for every tool call.

Each entry stores the hash of the previous entry (``prev_hash``) and its own
hash (``entry_hash``) over a canonical JSON form. Editing, inserting or
deleting an entry breaks the chain, which :func:`verify_audit_chain` detects.
Deleting entries from the *end* leaves a valid shorter chain, so the final
hash (``AuditLogger.head``) is also copied into the verdict and the exported
case: keep that copy somewhere the run folder's owner cannot rewrite.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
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
    prev_hash: str | None = None
    entry_hash: str | None = None


GENESIS_HASH = "0" * 64


def _entry_digest(entry: AuditEntry, prev_hash: str) -> str:
    body = entry.model_dump(mode="json", exclude={"prev_hash", "entry_hash"})
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{prev_hash}|{canonical}".encode()).hexdigest()


def verify_audit_chain(entries: Iterable[AuditEntry | dict]) -> tuple[bool, str]:
    """Check every link of a hash chain. Returns ``(ok, head_hash_or_error)``."""
    prev = GENESIS_HASH
    for idx, raw in enumerate(entries, start=1):
        entry = raw if isinstance(raw, AuditEntry) else AuditEntry.model_validate(raw)
        if entry.prev_hash != prev:
            return False, f"entry {idx} ({entry.query_id}): prev_hash does not match the previous entry"
        if entry.entry_hash != _entry_digest(entry, prev):
            return False, f"entry {idx} ({entry.query_id}): contents were changed after logging"
        prev = entry.entry_hash
    return True, prev


def verify_audit_file(path: str | Path, expected_head: str | None = None) -> tuple[bool, str]:
    lines = [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x.strip()]
    ok, head = verify_audit_chain(lines)
    if ok and expected_head is not None and head != expected_head:
        return False, f"chain is intact but ends at {head}, not the recorded head {expected_head}"
    return ok, head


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
                "prev_hash": self.head,
                "entry_hash": None,
            }
        )
        enriched.entry_hash = _entry_digest(enriched, self.head)
        self._entries.append(enriched)
        if self._log_path is not None:
            with self._log_path.open("a", encoding="utf-8") as f:
                f.write(enriched.model_dump_json() + "\n")

    @property
    def head(self) -> str:
        """Hash of the newest entry (the genesis hash when empty)."""
        return self._entries[-1].entry_hash if self._entries else GENESIS_HASH  # type: ignore[return-value]

    @property
    def entries(self) -> list[AuditEntry]:
        """Return a copy of all logged audit entries."""
        return list(self._entries)
