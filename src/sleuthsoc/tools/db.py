"""Read-only database access: the foundation of the Phase 3 tool layer.

Defence in depth:
  1. open_readonly(): the SQLite connection itself cannot write (mode=ro).
  2. Parameterised SQL: values are passed separately from the query text.
  3. Row cap + truncation flag: a tool can never flood the agent with rows.
  4. Progress-handler timeout: runaway queries abort cleanly.
"""
from __future__ import annotations

import sqlite3
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

MAX_ROWS = 500


def open_readonly(db_path: str | Path) -> sqlite3.Connection:
    """Open an existing SQLite database in strict read-only URI mode."""
    path = Path(db_path).resolve()
    if not path.exists():
        # Without this check SQLite would give a confusing "unable to open" error.
        raise FileNotFoundError(f"Database not found: {path}")
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row  # rows behave like dicts: row["user_id"]
    return conn


def execute_readonly_query(
    conn: sqlite3.Connection,
    sql: str,
    params: Sequence[Any] = (),
    *,
    timeout_s: float = 5.0,
) -> list[dict[str, Any]]:
    """Execute a parameterised read-only SQL query with an execution deadline."""
    deadline = time.monotonic() + timeout_s

    def _check_timeout() -> int:
        return 1 if time.monotonic() > deadline else 0

    conn.set_progress_handler(_check_timeout, 1000)
    try:
        rows = conn.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows]
    except sqlite3.OperationalError as exc:
        if "interrupted" in str(exc).lower():
            raise TimeoutError(f"Query exceeded {timeout_s:.2f}s timeout") from exc
        raise
    finally:
        conn.set_progress_handler(None, 0)


def get_auth_events(
    conn: sqlite3.Connection,
    user_id: str,
    start_utc: str,
    end_utc: str,
    limit: int = 100,
) -> dict[str, Any]:
    """Return auth events for one user in [start_utc, end_utc], oldest first.

    ISO-8601 strings in a single format (YYYY-MM-DDTHH:MM:SSZ) sort in
    time order as plain text, so BETWEEN works on them.
    """
    if not 1 <= limit <= MAX_ROWS:
        raise ValueError(f"limit must be between 1 and {MAX_ROWS}, got {limit}")

    sql = """
        SELECT event_id, timestamp_utc, user_id, host_id, event_type, logon_type, src_ip
        FROM auth_events
        WHERE user_id = ?
          AND timestamp_utc BETWEEN ? AND ?
        ORDER BY timestamp_utc
        LIMIT ?
    """
    # Ask for one extra row: if it comes back, we know the result was cut off.
    rows = conn.execute(sql, (user_id, start_utc, end_utc, limit + 1)).fetchall()
    return {
        "rows": [dict(r) for r in rows[:limit]],
        "truncated": len(rows) > limit,
    }
