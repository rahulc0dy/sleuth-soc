"""End-to-end lab labelling on a tiny, hand-made export (test fixture only)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from sleuthsoc.labeling import EmulationRun, cohen_kappa, label_events, load_run_log
from sleuthsoc.labeling.build import build_lab_dataset

RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "sigma"
NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'


def _proc(rec, ts, guid, parent, image, cmd, host="WS01.lab.local"):
    return (
        f'<Event {NS}><System><EventID>1</EventID><TimeCreated SystemTime="{ts}"/>'
        f"<EventRecordID>{rec}</EventRecordID><Computer>{host}</Computer></System><EventData>"
        f'<Data Name="ProcessGuid">{{{guid}}}</Data><Data Name="ParentProcessGuid">{{{parent}}}</Data>'
        f'<Data Name="Image">{image}</Data><Data Name="CommandLine">{cmd}</Data>'
        f'<Data Name="User">LAB\\alice</Data></EventData></Event>'
    )


def _net(rec, ts, guid, dst, host="WS01.lab.local"):
    return (
        f'<Event {NS}><System><EventID>3</EventID><TimeCreated SystemTime="{ts}"/>'
        f"<EventRecordID>{rec}</EventRecordID><Computer>{host}</Computer></System><EventData>"
        f'<Data Name="ProcessGuid">{{{guid}}}</Data><Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>'
        f'<Data Name="SourceIp">10.10.0.11</Data><Data Name="DestinationIp">{dst}</Data>'
        f'<Data Name="DestinationPort">443</Data><Data Name="Protocol">tcp</Data><Data Name="Initiated">true</Data>'
        f"</EventData></Event>"
    )


PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
EVENTS = [
    # Benign look-alike well before the run: encoded PowerShell that only prints the date.
    _proc(1, "2027-01-10T09:00:00Z", "B-1", "B-0", PS, "powershell.exe -NoProfile -enc RwBlAHQALQBEAGEAdABlAA=="),
    # Emulation root (carries the marker) and its descendants.
    _proc(2, "2027-01-10T14:02:12Z", "M-1", "X-0", PS, "powershell.exe -NoProfile -Command $null = 'SLEUTHSOC-RUN-r-0001'; Invoke-AtomicTest T1059.001"),
    _proc(3, "2027-01-10T14:02:20Z", "M-2", "M-1", PS, "powershell.exe -nop -w hidden -enc SQBFAFgA"),
    _net(4, "2027-01-10T14:02:25Z", "M-2", "203.0.113.9"),
    # Unrelated process on the same host during the run window.
    _proc(5, "2027-01-10T14:02:30Z", "U-1", "U-0", "C:\\Windows\\notepad.exe", "notepad.exe"),
]


@pytest.fixture
def lab_campaign(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "WS01_sysmon.xml").write_text("<Events>" + "".join(EVENTS) + "</Events>", encoding="utf-8")
    run_log = tmp_path / "run_log.jsonl"
    run_log.write_text(
        json.dumps(
            {
                "run_id": "r-0001",
                "campaign_id": "lab-test",
                "technique_id": "T1059.001",
                "hosts": ["WS01"],
                "start_utc": "2027-01-10T14:02:11Z",
                "end_utc": "2027-01-10T14:02:40Z",
                "marker": "SLEUTHSOC-RUN-r-0001",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return raw, run_log


def test_build_lab_dataset_labels_marker_tree_and_benign_lookalike(lab_campaign, tmp_path):
    raw, run_log = lab_campaign
    out = tmp_path / "build"
    summary = build_lab_dataset(
        raw_dir=raw, run_log=run_log, rules_dir=RULES_DIR, out_dir=out,
        campaign_id="lab-test", group_window_s=0,
    )

    labels = {
        json.loads(line)["event_id"]: json.loads(line)["label"]
        for line in (out / "event_labels.jsonl").read_text().splitlines()
    }
    assert labels == {"p-1": "benign", "p-2": "malicious", "p-3": "malicious", "n-4": "malicious", "p-5": "unscored"}

    alerts = [json.loads(x) for x in (out / "alerts.jsonl").read_text().splitlines()]
    alert_labels = {
        json.loads(x)["alert_id"]: json.loads(x) for x in (out / "alert_labels.jsonl").read_text().splitlines()
    }
    by_record = {a["source_record_ids"][0]: alert_labels[a["alert_id"]] for a in alerts}
    assert by_record["p-1"]["disposition"] == "benign"          # look-alike alert
    assert by_record["p-3"]["disposition"] == "malicious"       # encoded PowerShell in the run
    assert by_record["p-3"]["technique_ids"] == ["T1059.001"]
    assert by_record["n-4"]["disposition"] == "malicious"       # PowerShell C2 connection

    gt_files = sorted((out / "ground_truth").glob("*.json"))
    assert len(gt_files) == summary["ground_truth_files"] == len(alerts)
    gt = json.loads(gt_files[0].read_text())
    assert gt["provenance"] == "lab" and gt["label_source"] == "emulation-run-log"

    assert summary["runs_detected"] == summary["runs_total"] == 1
    assert summary["ingest"]["records_kept"] == 5
    datasheet = (out / "DATASHEET.md").read_text()
    assert "{{AUTO_SUMMARY}}" not in datasheet and "lab-test" in datasheet


def test_run_with_no_linked_events_is_flagged(lab_campaign, tmp_path):
    raw, run_log = lab_campaign
    run_log.write_text(run_log.read_text().replace("SLEUTHSOC-RUN-r-0001", "SLEUTHSOC-RUN-missing"))
    summary = build_lab_dataset(
        raw_dir=raw, run_log=run_log, rules_dir=RULES_DIR, out_dir=tmp_path / "b", campaign_id="lab-test",
    )
    assert summary["runs"][0]["malicious_events_linked"] == 0
    assert "No events linked" in summary["runs"][0]["warning"]


def test_run_log_rejects_other_campaigns(lab_campaign, tmp_path):
    raw, run_log = lab_campaign
    with pytest.raises(ValueError, match="other campaigns"):
        build_lab_dataset(raw_dir=raw, run_log=run_log, rules_dir=RULES_DIR, out_dir=tmp_path / "c", campaign_id="lab-x")


def test_run_log_validation(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text(json.dumps({"run_id": "r", "campaign_id": "c", "hosts": ["h"],
                               "start_utc": "2027-01-10T14:00:00+05:30", "end_utc": "2027-01-10T15:00:00Z"}) + "\n")
    with pytest.raises(ValueError, match="UTC"):
        load_run_log(bad)


def test_attacker_ip_logons_are_malicious():
    run = EmulationRun(run_id="r", campaign_id="c", hosts=["WS02"], start_utc="2027-01-10T15:00:00Z",
                       end_utc="2027-01-10T15:10:00Z", attacker_ips=["10.66.0.5"], attacker_accounts=["LAB\\eve"])
    rows = {"auth_events": [
        {"event_id": "a-1", "timestamp_utc": "2027-01-10T15:01:00Z", "host_id": "ws02.lab.local", "src_ip": "10.66.0.5", "user_id": "bob"},
        {"event_id": "a-2", "timestamp_utc": "2027-01-10T15:02:00Z", "host_id": "WS02", "src_ip": "10.10.0.3", "user_id": "eve@lab.local"},
        {"event_id": "a-3", "timestamp_utc": "2027-01-10T15:03:00Z", "host_id": "WS02", "src_ip": "10.10.0.3", "user_id": "bob"},
        {"event_id": "a-4", "timestamp_utc": "2027-01-10T18:00:00Z", "host_id": "WS02", "src_ip": "10.66.0.5", "user_id": "bob"},
    ]}
    labels = {k: v.label for k, v in label_events(rows, [run]).items()}
    assert labels == {"a-1": "malicious", "a-2": "malicious", "a-3": "unscored", "a-4": "benign"}


def test_cohen_kappa_known_values():
    a = {"1": "malicious", "2": "benign", "3": "benign", "4": "malicious"}
    perfect = cohen_kappa(a, dict(a))
    assert perfect.cohen_kappa == 1.0 and perfect.n_items == 4
    b = {"1": "malicious", "2": "malicious", "3": "benign", "4": "benign", "5": "benign"}
    rep = cohen_kappa(a, b)
    assert rep.observed_agreement == 0.5 and rep.cohen_kappa == 0.0 and rep.only_in_b == 1
