"""Telemetry database build pipeline and ground-truth loader.

Use `build_telemetry_db()` (or `make data`) to rebuild `data/telemetry.db` from
`data/toy/` plus all curated scenario directories under `data/curated/`.
Real OTRF dataset normalisers should plug into this module without altering
files in `data/raw/`.
"""
from __future__ import annotations

import csv
import json
import sqlite3
from pathlib import Path

from sleuthsoc.ingest.models import GroundTruthScenario
from sleuthsoc.ingest.toy import SCHEMA, _load_csv

_TELEMETRY_TABLES: list[tuple[str, str, list[str]]] = [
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
    toy_dir: str | Path = "data/toy",
    curated_dir: str | Path = "data/curated",
) -> Path:
    """Rebuild the canonical telemetry SQLite database from all scenario directories."""
    db_path = Path(db_path)
    toy_dir = Path(toy_dir)
    curated_dir = Path(curated_dir)

    if db_path.exists():
        db_path.unlink()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    scenario_dirs = [toy_dir]
    if curated_dir.exists():
        scenario_dirs.extend(sorted(p for p in curated_dir.iterdir() if p.is_dir()))

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA)
        _load_merged_users(conn, scenario_dirs)
        for sdir in scenario_dirs:
            for filename, table, columns in _TELEMETRY_TABLES:
                csv_file = sdir / filename
                if csv_file.exists():
                    _load_csv(conn, csv_file, table, columns, include_raw_payload=True)
        conn.commit()
    finally:
        conn.close()
    return db_path


def _load_merged_users(conn: sqlite3.Connection, scenario_dirs: list[Path]) -> None:
    """Insert unique users across all scenario directories."""
    seen: dict[str, tuple[str, str, str]] = {}
    for sdir in scenario_dirs:
        users_csv = sdir / "users.csv"
        if not users_csv.exists():
            continue
        with users_csv.open(newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                seen[row["user_id"]] = (row["user_id"], row["full_name"], row["department"])
    if seen:
        conn.executemany(
            "INSERT INTO users (user_id, full_name, department) VALUES (?, ?, ?)",
            list(seen.values()),
        )


def load_ground_truth(path: str | Path) -> GroundTruthScenario:
    """Load and validate a scenario's ground-truth JSON annotation."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return GroundTruthScenario(**data)


def load_splits(path: str | Path = "data/splits.json") -> dict[str, object]:
    """Load the frozen scenario split configuration."""
    return json.loads(Path(path).read_text(encoding="utf-8"))
