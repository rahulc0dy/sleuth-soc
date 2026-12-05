"""QueryBackend contract: SQLite and in-memory backends must answer tools identically."""
from __future__ import annotations

import sqlite3

import pytest

from sleuthsoc.tools import (
    BackendError,
    InMemoryBackend,
    SQLiteBackend,
    TelemetryToolbox,
    build_default_registry,
)
from sleuthsoc.tools.backend import EVENT_TABLES


def _memory_copy(db_path) -> InMemoryBackend:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            t: [dict(r) for r in conn.execute(f"SELECT * FROM {t}")]
            for t in ("users", *EVENT_TABLES)
        }
    finally:
        conn.close()
    return InMemoryBackend(tables)


QUERIES = [
    ("search_auth_events", {"user_id": "U17", "start_utc": "2026-11-21T02:55:00Z", "end_utc": "2026-11-21T03:30:00Z"}),
    ("search_process_events", {"host_id": "W23", "start_utc": "2026-11-21T02:55:00Z", "end_utc": "2026-11-21T03:30:00Z"}),
    ("search_network_events", {"host_id": "W23", "dst_port": 443, "start_utc": "2026-11-21T02:55:00Z", "end_utc": "2026-11-21T03:30:00Z"}),
    ("search_dns_events", {"host_id": "W23", "start_utc": "2026-11-21T02:55:00Z", "end_utc": "2026-11-21T03:30:00Z"}),
    ("get_events_in_window", {"host_id": "W23", "start_utc": "2026-11-21T02:55:00Z", "end_utc": "2026-11-21T03:30:00Z", "limit": 20}),
    ("find_related_entities", {"entity_type": "host", "entity_value": "W23", "start_utc": "2026-11-21T02:55:00Z", "end_utc": "2026-11-21T03:30:00Z"}),
]


@pytest.mark.parametrize("tool_name,args", QUERIES)
def test_sqlite_and_memory_backends_agree(telemetry_db, tool_name, args):
    sqlite_reg = build_default_registry(TelemetryToolbox(telemetry_db))
    memory_reg = build_default_registry(TelemetryToolbox(backend=_memory_copy(telemetry_db)))
    a = sqlite_reg.execute(tool_name, args)
    b = memory_reg.execute(tool_name, args)
    assert a.ok and b.ok, (a.error, b.error)
    assert a.row_count > 0
    assert [r["source_record_id"] for r in a.rows] == [r["source_record_id"] for r in b.rows]
    assert a.truncated == b.truncated


def test_process_tree_through_memory_backend(telemetry_db):
    reg = build_default_registry(TelemetryToolbox(backend=_memory_copy(telemetry_db)))
    procs = reg.execute(
        "search_process_events",
        {"host_id": "W23", "start_utc": "2026-11-21T02:55:00Z", "end_utc": "2026-11-21T03:30:00Z"},
    )
    seed = procs.rows[-1]
    tree = reg.execute(
        "get_process_tree",
        {
            "host_id": "W23",
            "process_guid": seed["process_guid"],
            "start_utc": "2026-11-21T00:00:00Z",
            "end_utc": "2026-11-21T06:00:00Z",
        },
    )
    assert tree.ok
    assert seed["source_record_id"] in [r["source_record_id"] for r in tree.rows]


def test_get_record_returns_raw_payload(telemetry_db):
    backend = SQLiteBackend(telemetry_db)
    row = backend.get_record("auth_events", "a-012")
    assert row is not None and row["event_id"] == "a-012"
    assert "raw_payload" in row
    assert backend.get_record("auth_events", "does-not-exist") is None
    table, found = backend.find_record("p-007")
    assert table == "process_events" and found["event_id"] == "p-007"


def test_backends_reject_unknown_tables_and_columns(telemetry_db):
    backend = SQLiteBackend(telemetry_db)
    with pytest.raises(BackendError):
        backend.search("sqlite_master", columns=["name"], filters=[], start_utc="a", end_utc="z", limit=1)
    with pytest.raises(BackendError):
        backend.search(
            "auth_events", columns=["event_id"], filters=[("1=1 OR user_id", "x")],
            start_utc="a", end_utc="z", limit=1,
        )
    with pytest.raises(BackendError):
        InMemoryBackend({"secrets": []})


def test_toolbox_requires_a_source():
    with pytest.raises(ValueError):
        TelemetryToolbox()
