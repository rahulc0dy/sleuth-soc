"""Atomic telemetry database build pipeline, validation, and JSONL ingestion."""
from __future__ import annotations

import csv
import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Any

from sleuthsoc.ingest.adapters.sysmon import SysmonAdapter
from sleuthsoc.ingest.loaders import find_raw_files, load_raw_file
from sleuthsoc.ingest.models import GroundTruthScenario
from sleuthsoc.ingest.schema import SCHEMA
from sleuthsoc.ingest.timeutil import to_utc

logger = logging.getLogger("sleuthsoc.ingest")

_CSV_TABLES: list[tuple[str, str, list[str]]] = [
    (
        "auth_events.csv",
        "auth_events",
        [
            "event_id",
            "timestamp_utc",
            "user_id",
            "host_id",
            "event_type",
            "logon_type",
            "src_ip",
        ],
    ),
    (
        "process_events.csv",
        "process_events",
        [
            "event_id",
            "timestamp_utc",
            "host_id",
            "user_id",
            "process_guid",
            "parent_process_guid",
            "process_name",
            "command_line",
            "scenario_id",
        ],
    ),
    (
        "network_events.csv",
        "network_events",
        [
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
        ],
    ),
    (
        "dns_events.csv",
        "dns_events",
        [
            "event_id",
            "timestamp_utc",
            "host_id",
            "process_guid",
            "domain",
            "record_type",
            "resolved_ip",
            "scenario_id",
        ],
    ),
]


def build_telemetry_db(
    db_path: str | Path = "data/telemetry.db",
    *,
    curated_dir: str | Path = "data/curated",
    jsonl_files: list[str | Path] | None = None,
    raw_dir: str | Path | None = None,
) -> Path:
    """Atomically rebuild `db_path` from curated directories and Sysmon/OTRF JSONL files.

    Builds into a temporary SQLite file first, validates schema, duplicate IDs, and
    UTC timestamps, and only replaces the target database on success.
    """
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    if tmp_path.exists():
        tmp_path.unlink()

    scenario_dirs: list[Path] = []
    curated_path = Path(curated_dir)
    if curated_path.exists():
        scenario_dirs.extend(sorted(p for p in curated_path.iterdir() if p.is_dir()))

    extra_jsonl: list[Path] = []
    if curated_path.exists():
        extra_jsonl.extend(sorted(curated_path.glob("*.jsonl")))
    if jsonl_files:
        extra_jsonl.extend(Path(p) for p in jsonl_files)
    raw_files = find_raw_files(raw_dir) if raw_dir is not None else []
    ingest_report: dict[str, Any] = {"curated_dirs": [], "strict_jsonl": [], "raw_files": []}

    try:
        conn = sqlite3.connect(tmp_path)
        try:
            conn.executescript(SCHEMA)
            _load_merged_users(conn, scenario_dirs)

            for sdir in scenario_dirs:
                scenario_name = sdir.name
                for filename, table, columns in _CSV_TABLES:
                    csv_file = sdir / filename
                    if csv_file.exists():
                        _load_csv_into_table(
                            conn,
                            csv_file,
                            table,
                            columns,
                            default_scenario_id=scenario_name,
                            environment_id=scenario_name,
                        )

                ingest_report["curated_dirs"].append(scenario_name)

            for jpath in extra_jsonl:
                if jpath.exists():
                    counts = ingest_sysmon_jsonl(
                        conn,
                        jpath,
                        scenario_id=jpath.stem,
                        environment_id=jpath.stem,
                    )
                    ingest_report["strict_jsonl"].append({"file": str(jpath), "rows": counts})

            for rpath in raw_files:
                existing = _all_event_ids(conn)
                result = load_raw_file(rpath, existing_ids=existing)
                _insert_buckets(conn, result.buckets)
                ingest_report["raw_files"].append(
                    {"file": str(rpath), "scenario_id": result.scenario_id, **result.stats}
                )
                logger.info(
                    "Ingested %s: %d rows (%d records failed, %d unsupported)",
                    rpath,
                    result.total_rows,
                    result.stats.get("records_failed", 0),
                    result.stats.get("records_skipped_unsupported", 0),
                )

            _validate_database(conn)
            conn.commit()
        finally:
            conn.close()

        os.replace(tmp_path, target)
        report_path = target.with_name(f"{target.name}.ingest.json")
        report_path.write_text(json.dumps(ingest_report, indent=2, default=str), encoding="utf-8")
        logger.info("Atomically built telemetry database at %s", target)
        return target
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def build_db_from_jsonl(
    jsonl_path: str | Path,
    db_path: str | Path,
    *,
    scenario_id: str | None = None,
    environment_id: str | None = None,
) -> Path:
    """Atomically build a standalone SQLite DB from one Sysmon/OTRF JSONL export."""
    src = Path(jsonl_path)
    if not src.exists():
        raise FileNotFoundError(f"JSONL telemetry file not found: {src}")
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    if tmp_path.exists():
        tmp_path.unlink()

    sid = scenario_id or src.stem
    env_id = environment_id or sid
    try:
        conn = sqlite3.connect(tmp_path)
        try:
            conn.executescript(SCHEMA)
            ingest_sysmon_jsonl(conn, src, scenario_id=sid, environment_id=env_id)
            _validate_database(conn)
            conn.commit()
        finally:
            conn.close()
        os.replace(tmp_path, target)
        return target
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def ingest_sysmon_jsonl(
    conn: sqlite3.Connection,
    jsonl_path: str | Path,
    *,
    scenario_id: str,
    environment_id: str,
) -> dict[str, int]:
    """Ingest a Sysmon/OTRF JSONL file into an open telemetry connection."""
    adapter = SysmonAdapter(scenario_id=scenario_id, environment_id=environment_id)
    buckets = adapter.parse_jsonl(jsonl_path)
    counts: dict[str, int] = {}
    for table, rows in buckets.items():
        if not rows:
            counts[table] = 0
            continue
        cols = list(rows[0].keys())
        placeholders = ", ".join("?" for _ in cols)
        tuples = [tuple(r[c] for c in cols) for r in rows]
        conn.executemany(
            f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({placeholders})",
            tuples,
        )
        counts[table] = len(rows)
    return counts


def _all_event_ids(conn: sqlite3.Connection) -> set[str]:
    ids: set[str] = set()
    for tbl in ("auth_events", "process_events", "network_events", "dns_events"):
        ids.update(r[0] for r in conn.execute(f"SELECT event_id FROM {tbl}"))
    return ids


def _insert_buckets(conn: sqlite3.Connection, buckets: dict[str, list[dict[str, Any]]]) -> None:
    for table, rows in buckets.items():
        if not rows:
            continue
        cols = list(rows[0].keys())
        placeholders = ", ".join("?" for _ in cols)
        conn.executemany(
            f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({placeholders})",
            [tuple(r.get(c) for c in cols) for r in rows],
        )


def _load_merged_users(conn: sqlite3.Connection, scenario_dirs: list[Path]) -> None:
    """Insert unique users across all scenario directories."""
    seen: dict[str, tuple[str, str, str, str]] = {}
    for sdir in scenario_dirs:
        users_csv = sdir / "users.csv"
        if not users_csv.exists():
            continue
        with users_csv.open(newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                seen[row["user_id"]] = (
                    row["user_id"],
                    row["full_name"],
                    row["department"],
                    row.get("environment_id", sdir.name),
                )
    if seen:
        conn.executemany(
            "INSERT INTO users (user_id, full_name, department, environment_id) VALUES (?, ?, ?, ?)",
            list(seen.values()),
        )


def _load_csv_into_table(
    conn: sqlite3.Connection,
    csv_path: Path,
    table: str,
    columns: list[str],
    *,
    default_scenario_id: str,
    environment_id: str,
) -> None:
    with csv_path.open(newline="", encoding="utf-8") as f:
        raw_rows = list(csv.DictReader(f))
    if not raw_rows:
        return

    final_cols = list(columns)
    add_scenario = "scenario_id" not in final_cols
    if add_scenario:
        final_cols.append("scenario_id")
    final_cols.extend(["environment_id", "raw_payload"])

    rows: list[tuple[Any, ...]] = []
    for row in raw_rows:
        values: list[Any] = [row[c] if row[c] != "" else None for c in columns]
        if add_scenario:
            values.append(row.get("scenario_id") or default_scenario_id)
        values.append(row.get("environment_id") or environment_id)
        values.append(json.dumps(row, sort_keys=True))
        rows.append(tuple(values))

    placeholders = ", ".join("?" for _ in final_cols)
    conn.executemany(
        f"INSERT INTO {table} ({', '.join(final_cols)}) VALUES ({placeholders})",
        rows,
    )


def _validate_database(conn: sqlite3.Connection) -> None:
    """Validate table presence, non-empty telemetry, and strict UTC timestamps."""
    tables = ("auth_events", "process_events", "network_events", "dns_events")
    total_rows = 0
    seen_ids: set[str] = set()
    for tbl in tables:
        rows = conn.execute(f"SELECT event_id, timestamp_utc FROM {tbl}").fetchall()
        total_rows += len(rows)
        if rows:
            to_utc([r[1] for r in rows])
        for event_id, _ in rows:
            if event_id in seen_ids:
                raise ValueError(f"Duplicate global event_id detected across telemetry: {event_id}")
            seen_ids.add(event_id)

    if total_rows == 0:
        raise ValueError("Refusing to commit an empty telemetry database (0 events ingested).")


def load_ground_truth(path: str | Path) -> GroundTruthScenario:
    """Load and validate a scenario's ground-truth JSON annotation."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return GroundTruthScenario(**data)


def load_splits(path: str | Path = "data/splits.json") -> dict[str, object]:
    """Load the scenario split configuration."""
    return json.loads(Path(path).read_text(encoding="utf-8"))
