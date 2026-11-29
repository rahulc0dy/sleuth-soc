"""Build the planted-incident toy SQLite database used for testing and baseline runs.

Why a toy database? You know every row by heart, so when a query or an agent
gets something wrong you can tell immediately. Real OTRF scenarios plug into the
same canonical table schema via ingest.pipeline.
"""
import csv
import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE users (
    user_id     TEXT PRIMARY KEY,
    full_name   TEXT NOT NULL,
    department  TEXT NOT NULL
);
CREATE TABLE auth_events (
    event_id       TEXT PRIMARY KEY,
    timestamp_utc  TEXT NOT NULL,      -- ISO-8601 UTC, e.g. 2026-11-21T03:00:05Z
    user_id        TEXT NOT NULL REFERENCES users(user_id),
    host_id        TEXT NOT NULL,
    event_type     TEXT NOT NULL,      -- logon_success | logon_failure
    logon_type     INTEGER NOT NULL,   -- Windows logon type: 2 interactive, 3 network, 10 remote
    src_ip         TEXT,
    scenario_id    TEXT NOT NULL DEFAULT 'toy_u17',
    raw_payload    TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE process_events (
    event_id             TEXT PRIMARY KEY,
    timestamp_utc        TEXT NOT NULL,
    host_id              TEXT NOT NULL,
    user_id              TEXT NOT NULL REFERENCES users(user_id),
    process_guid         TEXT NOT NULL,
    parent_process_guid  TEXT,
    process_name         TEXT NOT NULL,
    command_line         TEXT NOT NULL DEFAULT '',
    scenario_id          TEXT NOT NULL DEFAULT 'toy_u17',
    raw_payload          TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE network_events (
    event_id       TEXT PRIMARY KEY,
    timestamp_utc  TEXT NOT NULL,
    host_id        TEXT NOT NULL,
    process_guid   TEXT,
    src_ip         TEXT NOT NULL,
    dst_ip         TEXT NOT NULL,
    dst_port       INTEGER NOT NULL,
    protocol       TEXT NOT NULL,
    direction      TEXT NOT NULL,
    scenario_id    TEXT NOT NULL DEFAULT 'toy_u17',
    raw_payload    TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE dns_events (
    event_id       TEXT PRIMARY KEY,
    timestamp_utc  TEXT NOT NULL,
    host_id        TEXT NOT NULL,
    process_guid   TEXT,
    domain         TEXT NOT NULL,
    record_type    TEXT NOT NULL,
    resolved_ip    TEXT,
    scenario_id    TEXT NOT NULL DEFAULT 'toy_u17',
    raw_payload    TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_auth_user_time ON auth_events(user_id, timestamp_utc);
CREATE INDEX idx_auth_host_time ON auth_events(host_id, timestamp_utc);
CREATE INDEX idx_proc_host_time ON process_events(host_id, timestamp_utc);
CREATE INDEX idx_proc_user_time ON process_events(user_id, timestamp_utc);
CREATE INDEX idx_proc_guid ON process_events(process_guid);
CREATE INDEX idx_proc_parent_guid ON process_events(parent_process_guid);
CREATE INDEX idx_net_host_time ON network_events(host_id, timestamp_utc);
CREATE INDEX idx_net_dst_ip ON network_events(dst_ip, timestamp_utc);
CREATE INDEX idx_net_proc_guid ON network_events(process_guid);
CREATE INDEX idx_dns_host_time ON dns_events(host_id, timestamp_utc);
CREATE INDEX idx_dns_domain ON dns_events(domain, timestamp_utc);
CREATE INDEX idx_dns_proc_guid ON dns_events(process_guid);
"""

_OPTIONAL_TABLES: list[tuple[str, str, list[str]]] = [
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


def build_toy_db(db_path: str | Path, data_dir: str | Path) -> Path:
    """Create (or recreate) the telemetry SQLite database from CSV files in data_dir."""
    db_path, data_dir = Path(db_path), Path(data_dir)
    if db_path.exists():
        db_path.unlink()  # always rebuild from scratch: the CSVs are the source of truth
    db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA)
        _load_csv(
            conn,
            data_dir / "users.csv",
            "users",
            ["user_id", "full_name", "department"],
            include_raw_payload=False,
        )
        _load_csv(
            conn,
            data_dir / "auth_events.csv",
            "auth_events",
            ["event_id", "timestamp_utc", "user_id", "host_id", "event_type", "logon_type", "src_ip"],
            include_raw_payload=True,
        )
        for filename, table, columns in _OPTIONAL_TABLES:
            csv_file = data_dir / filename
            if csv_file.exists():
                _load_csv(conn, csv_file, table, columns, include_raw_payload=True)
        conn.commit()
    finally:
        conn.close()
    return db_path


def _load_csv(
    conn: sqlite3.Connection,
    csv_path: Path,
    table: str,
    columns: list[str],
    *,
    include_raw_payload: bool,
) -> None:
    """Load rows from a CSV file into a known table using parameterised SQL."""
    with csv_path.open(newline="", encoding="utf-8") as f:
        raw_rows = list(csv.DictReader(f))

    rows: list[tuple[str, ...]] = []
    for row in raw_rows:
        values = [row[c] for c in columns]
        if include_raw_payload:
            values.append(json.dumps(row, sort_keys=True))
        rows.append(tuple(values))

    if not rows:
        return
    final_cols = list(columns) + (["raw_payload"] if include_raw_payload else [])
    placeholders = ", ".join("?" for _ in final_cols)
    conn.executemany(
        f"INSERT INTO {table} ({', '.join(final_cols)}) VALUES ({placeholders})",
        rows,
    )  # table/column names come from OUR code, never from user input
