"""Pluggable read-only query backends behind the telemetry tools.

Every tool the agent can call is built on four operations:

* ``tables()``            - which canonical tables exist
* ``columns(table)``      - column names and types for one table
* ``search(...)``         - equality filters + a UTC time window + a row limit
* ``get_record(...)``     - one row by ``event_id``, including ``raw_payload``

A backend never accepts free-form SQL from the model. Filters arrive as
``(column, value)`` pairs that are checked against an allow-list before any
query is built, so adding a backend (SQLite today; DuckDB, OpenSearch or a
SIEM API later) cannot widen what the agent is able to do.
"""
from __future__ import annotations

import sqlite3
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from sleuthsoc.tools.db import execute_readonly_query, open_readonly

CANONICAL_TABLES: tuple[str, ...] = (
    "users",
    "auth_events",
    "process_events",
    "network_events",
    "dns_events",
)
EVENT_TABLES: tuple[str, ...] = (
    "auth_events",
    "process_events",
    "network_events",
    "dns_events",
)


class BackendError(RuntimeError):
    """Raised when a backend cannot satisfy an otherwise valid request."""


class QueryBackend(ABC):
    """Read-only access to canonical telemetry tables."""

    name: str = "abstract"

    @abstractmethod
    def tables(self) -> list[str]:
        """Return the canonical tables this backend can serve."""

    @abstractmethod
    def columns(self, table: str) -> list[dict[str, str]]:
        """Return ``[{"name": ..., "type": ...}]`` for one table."""

    @abstractmethod
    def search(
        self,
        table: str,
        *,
        columns: Sequence[str],
        filters: Sequence[tuple[str, Any]],
        start_utc: str,
        end_utc: str,
        limit: int,
    ) -> list[dict[str, Any]]:
        """Return up to ``limit`` rows ordered by (timestamp_utc, event_id).

        ``filters`` are equality matches. ``None`` values are ignored. Callers
        validate column names; backends re-check them defensively.
        """

    @abstractmethod
    def get_record(self, table: str, event_id: str) -> dict[str, Any] | None:
        """Return one full row (including ``raw_payload``) or ``None``."""

    def find_record(self, event_id: str) -> tuple[str, dict[str, Any]] | None:
        """Look up an event ID across every event table; returns ``(table, row)``."""
        for table in EVENT_TABLES:
            if table in self.tables():
                row = self.get_record(table, event_id)
                if row is not None:
                    return table, row
        return None

    def describe(self) -> str:
        return self.name


def _check_table(table: str, allowed: Iterable[str]) -> None:
    if table not in set(allowed):
        raise BackendError(f"Table {table!r} is not available from this backend.")


class SQLiteBackend(QueryBackend):
    """Canonical telemetry in a local SQLite file opened with ``mode=ro``."""

    name = "sqlite"

    def __init__(self, db_path: str | Path, *, query_timeout_s: float = 5.0) -> None:
        self.db_path = Path(db_path)
        self.query_timeout_s = query_timeout_s
        self._columns_cache: dict[str, list[dict[str, str]]] = {}

    def _connect(self) -> sqlite3.Connection:
        return open_readonly(self.db_path)

    def describe(self) -> str:
        return f"sqlite:{self.db_path}"

    def tables(self) -> list[str]:
        conn = self._connect()
        try:
            names = {
                r["name"]
                for r in execute_readonly_query(
                    conn,
                    "SELECT name FROM sqlite_master WHERE type = 'table'",
                    timeout_s=self.query_timeout_s,
                )
            }
        finally:
            conn.close()
        return [t for t in CANONICAL_TABLES if t in names]

    def columns(self, table: str) -> list[dict[str, str]]:
        _check_table(table, CANONICAL_TABLES)
        if table not in self._columns_cache:
            conn = self._connect()
            try:
                # PRAGMA cannot take bound parameters; `table` is allow-listed above.
                info = execute_readonly_query(
                    conn, f"PRAGMA table_info({table})", timeout_s=self.query_timeout_s
                )
            finally:
                conn.close()
            self._columns_cache[table] = [{"name": c["name"], "type": c["type"]} for c in info]
        return list(self._columns_cache[table])

    def search(
        self,
        table: str,
        *,
        columns: Sequence[str],
        filters: Sequence[tuple[str, Any]],
        start_utc: str,
        end_utc: str,
        limit: int,
    ) -> list[dict[str, Any]]:
        _check_table(table, EVENT_TABLES)
        known = {c["name"] for c in self.columns(table)}
        for col in columns:
            if col not in known:
                raise BackendError(f"Unknown column {col!r} for {table}")
        clauses = ["timestamp_utc BETWEEN ? AND ?"]
        params: list[Any] = [start_utc, end_utc]
        for col, val in filters:
            if val is None:
                continue
            if col not in known:
                raise BackendError(f"Disallowed filter column {col!r} for {table}")
            clauses.append(f"{col} = ?")
            params.append(val)
        sql = (
            f"SELECT {', '.join(columns)} FROM {table} "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY timestamp_utc, event_id LIMIT ?"
        )
        params.append(int(limit))
        conn = self._connect()
        try:
            return execute_readonly_query(conn, sql, params, timeout_s=self.query_timeout_s)
        finally:
            conn.close()

    def get_record(self, table: str, event_id: str) -> dict[str, Any] | None:
        _check_table(table, CANONICAL_TABLES)
        if table not in self.tables():
            return None
        key = "user_id" if table == "users" else "event_id"
        conn = self._connect()
        try:
            rows = execute_readonly_query(
                conn,
                f"SELECT * FROM {table} WHERE {key} = ? LIMIT 1",
                (event_id,),
                timeout_s=self.query_timeout_s,
            )
        finally:
            conn.close()
        return rows[0] if rows else None


class InMemoryBackend(QueryBackend):
    """Canonical rows held in Python lists.

    Useful for tests, for small JSON exports that do not need a database, and
    as a reference implementation of the backend contract.
    """

    name = "memory"

    def __init__(self, tables: Mapping[str, Sequence[Mapping[str, Any]]]) -> None:
        unknown = set(tables) - set(CANONICAL_TABLES)
        if unknown:
            raise BackendError(f"Unknown canonical tables: {sorted(unknown)}")
        self._rows: dict[str, list[dict[str, Any]]] = {
            name: [dict(r) for r in rows] for name, rows in tables.items()
        }

    def tables(self) -> list[str]:
        return [t for t in CANONICAL_TABLES if t in self._rows]

    def columns(self, table: str) -> list[dict[str, str]]:
        _check_table(table, self.tables())
        names: list[str] = []
        for row in self._rows[table]:
            for key in row:
                if key not in names:
                    names.append(key)
        return [{"name": n, "type": "TEXT"} for n in names]

    def search(
        self,
        table: str,
        *,
        columns: Sequence[str],
        filters: Sequence[tuple[str, Any]],
        start_utc: str,
        end_utc: str,
        limit: int,
    ) -> list[dict[str, Any]]:
        if table not in self._rows:
            return []
        known = {c["name"] for c in self.columns(table)}
        active = []
        for col, val in filters:
            if val is None:
                continue
            if col not in known:
                raise BackendError(f"Disallowed filter column {col!r} for {table}")
            active.append((col, val))
        matched = [
            r
            for r in self._rows[table]
            if start_utc <= str(r.get("timestamp_utc", "")) <= end_utc
            and all(_loose_equal(r.get(c), v) for c, v in active)
        ]
        matched.sort(key=lambda r: (str(r.get("timestamp_utc")), str(r.get("event_id"))))
        return [{c: r.get(c) for c in columns} for r in matched[: int(limit)]]

    def get_record(self, table: str, event_id: str) -> dict[str, Any] | None:
        if table not in self._rows:
            return None
        key = "user_id" if table == "users" else "event_id"
        for row in self._rows[table]:
            if str(row.get(key)) == str(event_id):
                return dict(row)
        return None


def _loose_equal(a: Any, b: Any) -> bool:
    """Compare like SQLite's type-affinity equality for ints stored as text."""
    if a == b:
        return True
    return a is not None and b is not None and str(a) == str(b)
