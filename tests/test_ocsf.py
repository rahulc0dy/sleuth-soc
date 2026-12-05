"""OCSF-aligned export of canonical rows."""
from __future__ import annotations

import json
import sqlite3

import pytest

from sleuthsoc.ingest.ocsf import export_ocsf_jsonl, to_ocsf


def _rows(db, table):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(f"SELECT * FROM {table}")]
    finally:
        conn.close()


def test_auth_row_maps_to_authentication_class(telemetry_db):
    row = next(r for r in _rows(telemetry_db, "auth_events") if r["event_id"] == "a-012")
    ev = to_ocsf("auth_events", row)
    assert ev["class_uid"] == 3002 and ev["type_uid"] == 300201
    assert ev["metadata"]["uid"] == "a-012"
    assert ev["user"]["name"] == row["user_id"]
    assert ev["status_id"] in (1, 2)
    assert isinstance(ev["time"], int)


def test_process_network_dns_mappings(telemetry_db):
    proc = to_ocsf("process_events", _rows(telemetry_db, "process_events")[0])
    assert proc["class_uid"] == 1007 and "uid" in proc["process"]
    net = to_ocsf("network_events", _rows(telemetry_db, "network_events")[0])
    assert net["class_uid"] == 4001 and net["dst_endpoint"]["port"] > 0
    dns = to_ocsf("dns_events", _rows(telemetry_db, "dns_events")[0])
    assert dns["class_uid"] == 4003 and dns["query"]["hostname"]


def test_unknown_table_rejected():
    with pytest.raises(ValueError):
        to_ocsf("users", {"timestamp_utc": "2026-01-01T00:00:00Z"})


def test_export_is_time_sorted_jsonl(telemetry_db, tmp_path):
    tables = {t: _rows(telemetry_db, t) for t in ("auth_events", "process_events", "network_events", "dns_events")}
    out = tmp_path / "ocsf.jsonl"
    n = export_ocsf_jsonl(tables, out)
    events = [json.loads(line) for line in out.read_text().splitlines()]
    assert n == len(events) == sum(len(v) for v in tables.values())
    assert [e["time"] for e in events] == sorted(e["time"] for e in events)
