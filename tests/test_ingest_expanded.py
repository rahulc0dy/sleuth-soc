import sqlite3
from pathlib import Path

import pytest
from pydantic import ValidationError

from sleuthsoc.ingest.models import DnsEvent, NetworkEvent, ProcessEvent
from sleuthsoc.ingest.pipeline import load_ground_truth, load_splits

GT_DIR = Path(__file__).resolve().parents[1] / "data" / "ground_truth"
SPLITS_PATH = Path(__file__).resolve().parents[1] / "data" / "splits.json"


def test_process_network_dns_models_validate_and_reject_naive_timestamps():
    proc = ProcessEvent(
        event_id="p-007",
        timestamp_utc="2026-11-21T08:33:14+05:30",
        host_id="W23",
        user_id="U17",
        process_guid="pg-w23-202",
        parent_process_guid="pg-w23-201",
        process_name="powershell.exe",
        command_line="powershell.exe -enc SQBFAFgA",
    )
    assert proc.timestamp_utc.hour == 3

    net = NetworkEvent(
        event_id="n-007",
        timestamp_utc="2026-11-21T03:03:22Z",
        host_id="W23",
        process_guid="pg-w23-202",
        src_ip="10.0.0.23",
        dst_ip="198.51.100.42",
        dst_port=443,
    )
    assert net.dst_port == 443

    dns = DnsEvent(
        event_id="d-005",
        timestamp_utc="2026-11-21T03:03:20Z",
        host_id="W23",
        process_guid="pg-w23-202",
        domain="c2-update.example.invalid",
        resolved_ip="198.51.100.42",
    )
    assert str(dns.resolved_ip) == "198.51.100.42"

    with pytest.raises(ValidationError):
        ProcessEvent(
            event_id="p-bad",
            timestamp_utc="2026-11-21T03:03:14",  # missing timezone
            host_id="W23",
            user_id="U17",
            process_guid="pg-1",
            process_name="cmd.exe",
        )


def test_telemetry_db_contains_all_tables_and_planted_rows(telemetry_db):
    conn = sqlite3.connect(telemetry_db)
    try:
        counts = {
            tbl: conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            for tbl in ("users", "auth_events", "process_events", "network_events", "dns_events")
        }
    finally:
        conn.close()

    assert counts["users"] == 5
    assert counts["auth_events"] >= 16
    assert counts["process_events"] >= 14
    assert counts["network_events"] >= 12
    assert counts["dns_events"] >= 10


def test_ground_truth_ids_exist_in_built_database(telemetry_db):
    conn = sqlite3.connect(telemetry_db)
    try:
        all_ids = set()
        for tbl in ("auth_events", "process_events", "network_events", "dns_events"):
            rows = conn.execute(f"SELECT event_id FROM {tbl}").fetchall()
            all_ids.update(r[0] for r in rows)
    finally:
        conn.close()

    for name in ("toy_u17.json", "dev_benign_admin.json", "dev_dns_exfil.json"):
        gt = load_ground_truth(GT_DIR / name)
        assert set(gt.malicious_event_ids).issubset(all_ids)
        for edge in gt.expected_edges:
            assert set(edge.supporting_event_ids).issubset(all_ids)


def test_splits_file_has_frozen_sections():
    splits = load_splits(SPLITS_PATH)
    assert "toy_u17" in splits["toy"]
    assert "dev_benign_admin" in splits["dev"]
    assert "dev_dns_exfil" in splits["dev"]
    assert splits["test"] == []
