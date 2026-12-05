import sqlite3
from pathlib import Path

import pytest
from pydantic import ValidationError

from sleuthsoc.ingest import (
    OtrfAdapter,
    SysmonAdapter,
    build_db_from_jsonl,
    build_telemetry_db,
    load_ground_truth,
    load_split_config,
)
from sleuthsoc.ingest.models import DnsEvent, NetworkEvent, ProcessEvent

ROOT_DIR = Path(__file__).resolve().parents[1]
GT_DIR = ROOT_DIR / "data" / "ground_truth"
SPLITS_PATH = ROOT_DIR / "data" / "splits.json"
SYSMON_SAMPLE = ROOT_DIR / "data" / "curated" / "sysmon_rdp_sample.jsonl"


def test_process_network_dns_models_validate_and_reject_naive_timestamps():
    proc = ProcessEvent(
        event_id="p-007",
        timestamp_utc="2026-11-21T08:33:14+05:30",
        host_id="W23",
        user_id=None,  # nullable user_id supported for system/unattributed events
        process_guid="pg-w23-202",
        parent_process_guid="pg-w23-201",
        process_name="powershell.exe",
        command_line="powershell.exe -enc SQBFAFgA",
    )
    assert proc.timestamp_utc.hour == 3
    assert proc.user_id is None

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
            timestamp_utc="2026-11-21T03:03:14",
            host_id="W23",
            user_id="U17",
            process_guid="pg-1",
            process_name="cmd.exe",
        )


def test_sysmon_and_otrf_adapters_parse_real_event_formats(tmp_path):
    buckets = OtrfAdapter(scenario_id="sysmon_test").load_file(SYSMON_SAMPLE)
    assert len(buckets["auth_events"]) == 2
    assert len(buckets["process_events"]) == 1
    assert len(buckets["dns_events"]) == 1
    assert len(buckets["network_events"]) == 1
    assert buckets["dns_events"][0]["resolved_ip"] == "198.51.100.78"

    # Also test nested Winlogbeat format
    nested = [
        {
            "@timestamp": "2026-11-24T04:05:00Z",
            "winlog": {
                "event_id": 1,
                "computer_name": "WIN-SRV01",
                "event_data": {
                    "ProcessGuid": "{9999}",
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": "cmd.exe /c whoami",
                },
            },
        }
    ]
    parsed = SysmonAdapter(scenario_id="winlog").normalise_records(nested)
    assert parsed["process_events"][0]["process_name"] == "cmd.exe"
    assert parsed["process_events"][0]["user_id"] is None

    out_db = build_db_from_jsonl(SYSMON_SAMPLE, tmp_path / "sysmon.db")
    assert out_db.exists()


def test_atomic_db_build_preserves_existing_db_on_failure(tmp_path):
    db_path = build_telemetry_db(db_path=tmp_path / "telemetry.db", curated_dir=ROOT_DIR / "data" / "curated")
    original_bytes = db_path.read_bytes()

    # Create a broken curated directory with an empty dataset -> validation must fail atomically
    bad_curated = tmp_path / "bad_curated"
    bad_curated.mkdir()
    with pytest.raises(ValueError, match="empty telemetry database"):
        build_telemetry_db(db_path=db_path, curated_dir=bad_curated)

    assert db_path.read_bytes() == original_bytes


def test_ground_truth_ids_exist_in_built_database(telemetry_db):
    conn = sqlite3.connect(telemetry_db)
    try:
        all_ids = set()
        for tbl in ("auth_events", "process_events", "network_events", "dns_events"):
            rows = conn.execute(f"SELECT event_id FROM {tbl}").fetchall()
            all_ids.update(r[0] for r in rows)
    finally:
        conn.close()

    for name in ("rdp_powershell_lateral.json", "dev_benign_admin.json", "dev_dns_exfil.json"):
        gt = load_ground_truth(GT_DIR / name)
        assert set(gt.malicious_event_ids).issubset(all_ids)
        for edge in gt.expected_edges:
            assert set(edge.supporting_event_ids).issubset(all_ids)


def test_splits_file_has_sections():
    splits = load_split_config(SPLITS_PATH)
    assert "rdp_powershell_lateral" in splits.scenarios("curated")
    assert "dev_benign_admin" in splits.scenarios("dev")
    assert "dev_dns_exfil" in splits.scenarios("dev")
    assert splits.scenarios("test") == []
    # Every committed campaign today is synthetic and must be labelled as such.
    assert {c.provenance for c in splits.campaigns.values()} == {"synthetic"}


def test_ground_truth_campaigns_match_split_config():
    splits = load_split_config(SPLITS_PATH)
    for path in sorted(GT_DIR.glob("*.json")):
        gt = load_ground_truth(path)
        assert splits.campaign_of(gt.scenario_id) == gt.campaign_id
        assert splits.split_of(gt.scenario_id) == gt.split
        assert gt.provenance == splits.campaigns[gt.campaign_id].provenance
