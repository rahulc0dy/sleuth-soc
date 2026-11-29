"""Safe read-only telemetry tools backed by SQLite URI mode=ro."""
from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sleuthsoc.tools.db import MAX_ROWS, execute_readonly_query, open_readonly
from sleuthsoc.tools.schemas import (
    ALLOWED_TABLES,
    FindRelatedEntitiesArgs,
    GetEventsInWindowArgs,
    GetProcessTreeArgs,
    InspectSchemaArgs,
    SearchAuthArgs,
    SearchDnsArgs,
    SearchNetworkArgs,
    SearchProcessArgs,
)

# Static allow-list of table schemas, columns, and indexed dimensions.
_TABLE_DEFINITIONS: dict[str, dict[str, Any]] = {
    "users": {
        "columns": ["user_id", "full_name", "department", "environment_id"],
        "indexed": ["user_id"],
        "description": "User directory mapping user_id to name and department.",
    },
    "auth_events": {
        "columns": [
            "event_id",
            "timestamp_utc",
            "user_id",
            "host_id",
            "event_type",
            "logon_type",
            "src_ip",
            "scenario_id",
            "environment_id",
        ],
        "indexed": ["user_id", "host_id", "timestamp_utc"],
        "description": "Authentication logon success/failure records.",
    },
    "process_events": {
        "columns": [
            "event_id",
            "timestamp_utc",
            "host_id",
            "user_id",
            "process_guid",
            "parent_process_guid",
            "process_name",
            "command_line",
            "scenario_id",
            "environment_id",
        ],
        "indexed": ["host_id", "user_id", "timestamp_utc", "process_guid", "parent_process_guid"],
        "description": "Endpoint process creation events with parent-child GUID links.",
    },
    "network_events": {
        "columns": [
            "event_id",
            "timestamp_utc",
            "host_id",
            "process_guid",
            "src_ip",
            "dst_ip",
            "dst_port",
            "protocol",
            "direction",
            "scenario_id",
            "environment_id",
        ],
        "indexed": ["host_id", "dst_ip", "timestamp_utc", "process_guid"],
        "description": "Network socket connection events.",
    },
    "dns_events": {
        "columns": [
            "event_id",
            "timestamp_utc",
            "host_id",
            "process_guid",
            "domain",
            "record_type",
            "resolved_ip",
            "scenario_id",
            "environment_id",
        ],
        "indexed": ["host_id", "domain", "timestamp_utc", "process_guid"],
        "description": "DNS resolution events.",
    },
}


class TelemetryToolbox:
    """Bounded, read-only query methods over the offline telemetry SQLite store."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        max_rows_per_query: int = 100,
        max_window_hours: int = 168,
        query_timeout_s: float = 5.0,
    ) -> None:
        self.db_path = Path(db_path)
        self.max_rows_per_query = min(max_rows_per_query, MAX_ROWS)
        self.max_window_hours = max_window_hours
        self.query_timeout_s = query_timeout_s

    def _connect(self) -> sqlite3.Connection:
        return open_readonly(self.db_path)

    def _effective_limit(self, requested: int, max_rows_override: int | None = None) -> int:
        cap = min(requested, self.max_rows_per_query, MAX_ROWS)
        if max_rows_override is not None:
            cap = min(cap, max(1, max_rows_override))
        return cap

    def _enforce_window_cap(self, window_hours: float) -> None:
        if window_hours > self.max_window_hours:
            raise ValueError(
                f"Requested window ({window_hours:.1f}h) exceeds max_window_hours "
                f"({self.max_window_hours}h). Narrow start_utc/end_utc."
            )

    def inspect_schema(
        self, args: InspectSchemaArgs, *, max_rows_override: int | None = None
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return schema metadata for one allow-listed table or all tables."""
        targets = [args.table_name] if args.table_name else list(ALLOWED_TABLES)
        conn = self._connect()
        try:
            existing = {
                r["name"]
                for r in execute_readonly_query(
                    conn,
                    "SELECT name FROM sqlite_master WHERE type = 'table'",
                    timeout_s=self.query_timeout_s,
                )
            }
            rows: list[dict[str, Any]] = []
            for table in targets:
                if table not in existing:
                    continue
                pragma_rows = execute_readonly_query(
                    conn,
                    f"PRAGMA table_info({table})",
                    timeout_s=self.query_timeout_s,
                )
                meta = _TABLE_DEFINITIONS[table]
                rows.append(
                    {
                        "source_record_id": f"schema:{table}",
                        "source_table": table,
                        "description": meta["description"],
                        "indexed_columns": meta["indexed"],
                        "columns": [
                            {"name": c["name"], "type": c["type"]}
                            for c in pragma_rows
                            if c["name"] != "raw_payload"
                        ],
                    }
                )
            if max_rows_override is not None and len(rows) > max_rows_override:
                return rows[:max_rows_override], True
            return rows, False
        finally:
            conn.close()

    def search_auth_events(
        self, args: SearchAuthArgs, *, max_rows_override: int | None = None
    ) -> tuple[list[dict[str, Any]], bool]:
        """Search authentication events by optional user, host, event_type, or src_ip."""
        return self._run_table_search(
            table="auth_events",
            columns=_TABLE_DEFINITIONS["auth_events"]["columns"],
            filters=[
                ("user_id", args.user_id),
                ("host_id", args.host_id),
                ("event_type", args.event_type),
                ("src_ip", args.src_ip),
            ],
            start_utc=args.start_utc,
            end_utc=args.end_utc,
            limit=args.limit,
            window_hours=args.window_hours(),
            max_rows_override=max_rows_override,
        )

    def search_process_events(
        self, args: SearchProcessArgs, *, max_rows_override: int | None = None
    ) -> tuple[list[dict[str, Any]], bool]:
        """Search process creation events by host, user, name, or process GUIDs."""
        return self._run_table_search(
            table="process_events",
            columns=_TABLE_DEFINITIONS["process_events"]["columns"],
            filters=[
                ("host_id", args.host_id),
                ("user_id", args.user_id),
                ("process_name", args.process_name),
                ("process_guid", args.process_guid),
                ("parent_process_guid", args.parent_process_guid),
            ],
            start_utc=args.start_utc,
            end_utc=args.end_utc,
            limit=args.limit,
            window_hours=args.window_hours(),
            max_rows_override=max_rows_override,
        )

    def search_network_events(
        self, args: SearchNetworkArgs, *, max_rows_override: int | None = None
    ) -> tuple[list[dict[str, Any]], bool]:
        """Search network connections by host, IP, port, direction, or process GUID."""
        return self._run_table_search(
            table="network_events",
            columns=_TABLE_DEFINITIONS["network_events"]["columns"],
            filters=[
                ("host_id", args.host_id),
                ("src_ip", args.src_ip),
                ("dst_ip", args.dst_ip),
                ("dst_port", args.dst_port),
                ("process_guid", args.process_guid),
                ("direction", args.direction),
            ],
            start_utc=args.start_utc,
            end_utc=args.end_utc,
            limit=args.limit,
            window_hours=args.window_hours(),
            max_rows_override=max_rows_override,
        )

    def search_dns_events(
        self, args: SearchDnsArgs, *, max_rows_override: int | None = None
    ) -> tuple[list[dict[str, Any]], bool]:
        """Search DNS resolution events by host, domain, resolved_ip, or process GUID."""
        return self._run_table_search(
            table="dns_events",
            columns=_TABLE_DEFINITIONS["dns_events"]["columns"],
            filters=[
                ("host_id", args.host_id),
                ("domain", args.domain),
                ("process_guid", args.process_guid),
                ("resolved_ip", args.resolved_ip),
            ],
            start_utc=args.start_utc,
            end_utc=args.end_utc,
            limit=args.limit,
            window_hours=args.window_hours(),
            max_rows_override=max_rows_override,
        )

    def get_events_in_window(
        self, args: GetEventsInWindowArgs, *, max_rows_override: int | None = None
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return a unified chronological timeline slice across all telemetry tables."""
        self._enforce_window_cap(args.window_hours())
        eff_limit = self._effective_limit(args.limit, max_rows_override)

        per_table_rows: list[dict[str, Any]] = []
        truncated = False
        table_specs: list[tuple[str, list[tuple[str, Any]]]] = [
            ("auth_events", [("user_id", args.user_id), ("host_id", args.host_id)]),
            (
                "process_events",
                [
                    ("user_id", args.user_id),
                    ("host_id", args.host_id),
                    ("process_guid", args.process_guid),
                ],
            ),
            (
                "network_events",
                [("host_id", args.host_id), ("process_guid", args.process_guid)],
            ),
            (
                "dns_events",
                [("host_id", args.host_id), ("process_guid", args.process_guid)],
            ),
        ]

        for table, filters in table_specs:
            if args.user_id is not None and table in ("network_events", "dns_events"):
                continue
            if args.process_guid is not None and table == "auth_events":
                continue

            rows, was_cut = self._run_table_search(
                table=table,
                columns=_TABLE_DEFINITIONS[table]["columns"],
                filters=filters,
                start_utc=args.start_utc,
                end_utc=args.end_utc,
                limit=eff_limit,
                window_hours=args.window_hours(),
                max_rows_override=max_rows_override,
            )
            per_table_rows.extend(rows)
            truncated = truncated or was_cut

        per_table_rows.sort(key=lambda r: (r["timestamp_utc"], r["source_table"], r["event_id"]))
        if len(per_table_rows) > eff_limit:
            truncated = True
            per_table_rows = per_table_rows[:eff_limit]
        return per_table_rows, truncated

    def get_process_tree(
        self, args: GetProcessTreeArgs, *, max_rows_override: int | None = None
    ) -> tuple[list[dict[str, Any]], bool]:
        """Traverse ancestor and descendant processes around a seed process_guid."""
        self._enforce_window_cap(args.window_hours())
        eff_limit = self._effective_limit(args.limit, max_rows_override)

        conn = self._connect()
        try:
            cols = ", ".join(_TABLE_DEFINITIONS["process_events"]["columns"])
            sql = (
                f"SELECT {cols} FROM process_events "
                "WHERE host_id = ? AND timestamp_utc BETWEEN ? AND ? "
                "ORDER BY timestamp_utc"
            )
            all_host_procs = execute_readonly_query(
                conn,
                sql,
                (args.host_id, args.start_utc, args.end_utc),
                timeout_s=self.query_timeout_s,
            )
        finally:
            conn.close()

        by_guid: dict[str, dict[str, Any]] = {}
        children_of: dict[str, list[dict[str, Any]]] = {}
        for row in all_host_procs:
            guid = row["process_guid"]
            by_guid[guid] = row
            parent = row.get("parent_process_guid")
            if parent:
                children_of.setdefault(parent, []).append(row)

        collected: dict[str, dict[str, Any]] = {}

        curr_guid: str | None = args.process_guid
        for _ in range(args.max_depth + 1):
            if not curr_guid or curr_guid not in by_guid or curr_guid in collected:
                break
            row = by_guid[curr_guid]
            collected[curr_guid] = row
            curr_guid = row.get("parent_process_guid")

        frontier: list[tuple[str, int]] = [(args.process_guid, 0)]
        visited_down: set[str] = {args.process_guid}
        while frontier:
            guid, depth = frontier.pop(0)
            if depth >= args.max_depth:
                continue
            for child in children_of.get(guid, []):
                c_guid = child["process_guid"]
                if c_guid not in visited_down:
                    visited_down.add(c_guid)
                    collected[c_guid] = child
                    frontier.append((c_guid, depth + 1))

        ordered = sorted(collected.values(), key=lambda r: (r["timestamp_utc"], r["event_id"]))
        for row in ordered:
            row["source_record_id"] = row["event_id"]
            row["source_table"] = "process_events"

        truncated = len(ordered) > eff_limit
        return ordered[:eff_limit], truncated

    def find_related_entities(
        self, args: FindRelatedEntitiesArgs, *, max_rows_override: int | None = None
    ) -> tuple[list[dict[str, Any]], bool]:
        """Discover entities linked to a seed user, host, process, IP, or domain."""
        self._enforce_window_cap(args.window_hours())
        eff_limit = self._effective_limit(args.limit, max_rows_override)

        val = args.entity_value
        etype = args.entity_type
        candidates: list[dict[str, Any]] = []

        if etype == "user":
            for tbl in ("auth_events", "process_events"):
                candidates.extend(
                    self._run_table_search(
                        table=tbl,
                        columns=_TABLE_DEFINITIONS[tbl]["columns"],
                        filters=[("user_id", val)],
                        start_utc=args.start_utc,
                        end_utc=args.end_utc,
                        limit=eff_limit,
                        window_hours=args.window_hours(),
                        max_rows_override=max_rows_override,
                    )[0]
                )
        elif etype == "host":
            for tbl in ("auth_events", "process_events", "network_events", "dns_events"):
                candidates.extend(
                    self._run_table_search(
                        table=tbl,
                        columns=_TABLE_DEFINITIONS[tbl]["columns"],
                        filters=[("host_id", val)],
                        start_utc=args.start_utc,
                        end_utc=args.end_utc,
                        limit=eff_limit,
                        window_hours=args.window_hours(),
                        max_rows_override=max_rows_override,
                    )[0]
                )
        elif etype == "process":
            for tbl in ("process_events", "network_events", "dns_events"):
                candidates.extend(
                    self._run_table_search(
                        table=tbl,
                        columns=_TABLE_DEFINITIONS[tbl]["columns"],
                        filters=[("process_guid", val)],
                        start_utc=args.start_utc,
                        end_utc=args.end_utc,
                        limit=eff_limit,
                        window_hours=args.window_hours(),
                        max_rows_override=max_rows_override,
                    )[0]
                )
        elif etype == "ip":
            candidates.extend(
                self._run_table_search(
                    table="auth_events",
                    columns=_TABLE_DEFINITIONS["auth_events"]["columns"],
                    filters=[("src_ip", val)],
                    start_utc=args.start_utc,
                    end_utc=args.end_utc,
                    limit=eff_limit,
                    window_hours=args.window_hours(),
                    max_rows_override=max_rows_override,
                )[0]
            )
            for col in ("src_ip", "dst_ip"):
                candidates.extend(
                    self._run_table_search(
                        table="network_events",
                        columns=_TABLE_DEFINITIONS["network_events"]["columns"],
                        filters=[(col, val)],
                        start_utc=args.start_utc,
                        end_utc=args.end_utc,
                        limit=eff_limit,
                        window_hours=args.window_hours(),
                        max_rows_override=max_rows_override,
                    )[0]
                )
            candidates.extend(
                self._run_table_search(
                    table="dns_events",
                    columns=_TABLE_DEFINITIONS["dns_events"]["columns"],
                    filters=[("resolved_ip", val)],
                    start_utc=args.start_utc,
                    end_utc=args.end_utc,
                    limit=eff_limit,
                    window_hours=args.window_hours(),
                    max_rows_override=max_rows_override,
                )[0]
            )
        elif etype == "domain":
            candidates.extend(
                self._run_table_search(
                    table="dns_events",
                    columns=_TABLE_DEFINITIONS["dns_events"]["columns"],
                    filters=[("domain", val)],
                    start_utc=args.start_utc,
                    end_utc=args.end_utc,
                    limit=eff_limit,
                    window_hours=args.window_hours(),
                    max_rows_override=max_rows_override,
                )[0]
            )

        deduped: dict[tuple[str, str], dict[str, Any]] = {}
        for row in candidates:
            key = (row["source_table"], row["source_record_id"])
            deduped[key] = row

        ordered = sorted(deduped.values(), key=lambda r: (r["timestamp_utc"], r["event_id"]))
        truncated = len(ordered) > eff_limit
        return ordered[:eff_limit], truncated

    def _run_table_search(
        self,
        *,
        table: str,
        columns: Sequence[str],
        filters: Sequence[tuple[str, Any]],
        start_utc: str,
        end_utc: str,
        limit: int,
        window_hours: float,
        max_rows_override: int | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Run a parameterised time-windowed SELECT on an allow-listed table."""
        self._enforce_window_cap(window_hours)
        eff_limit = self._effective_limit(limit, max_rows_override)

        clauses = ["timestamp_utc BETWEEN ? AND ?"]
        params: list[Any] = [start_utc, end_utc]
        allowed_cols = set(_TABLE_DEFINITIONS[table]["columns"])
        for col, val in filters:
            if val is not None:
                if col not in allowed_cols:
                    raise ValueError(f"Disallowed filter column '{col}' for {table}")
                clauses.append(f"{col} = ?")
                params.append(val)

        col_list = ", ".join(columns)
        where_sql = " AND ".join(clauses)
        sql = (
            f"SELECT {col_list} FROM {table} "
            f"WHERE {where_sql} "
            "ORDER BY timestamp_utc, event_id LIMIT ?"
        )
        params.append(eff_limit + 1)

        conn = self._connect()
        try:
            rows = execute_readonly_query(conn, sql, params, timeout_s=self.query_timeout_s)
        finally:
            conn.close()

        truncated = len(rows) > eff_limit
        trimmed = rows[:eff_limit]
        for row in trimmed:
            row["source_record_id"] = row["event_id"]
            row["source_table"] = table
        return trimmed, truncated
