"""Real-world format loaders: Windows XML, Splunk exports, OTRF zips, 4688, collisions."""
from __future__ import annotations

import json
import sqlite3
import zipfile

from sleuthsoc.ingest.adapters.splunk_export import unwrap_result
from sleuthsoc.ingest.adapters.sysmon import SysmonAdapter, make_event_ids_unique
from sleuthsoc.ingest.adapters.windows_xml import parse_event_xml
from sleuthsoc.ingest.loaders import load_raw_file, scenario_id_for
from sleuthsoc.ingest.pipeline import build_telemetry_db

NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'

SYSMON_1_XML = f"""<?xml version="1.0" encoding="utf-8"?>
<Event {NS}><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>
<TimeCreated SystemTime="2026-11-24T04:02:03.1123456Z"/><EventRecordID>77</EventRecordID>
<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WIN-A.corp.local</Computer></System>
<EventData><Data Name="UtcTime">2026-11-24 04:02:03.112</Data>
<Data Name="ProcessGuid">{{AAAA-0001}}</Data><Data Name="ParentProcessGuid">{{AAAA-0000}}</Data>
<Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data><Data Name="CommandLine">cmd.exe /c whoami</Data>
<Data Name="User">CORP\\alice</Data></EventData></Event>"""

SECURITY_4624_XML = f"""<Event {NS}><System><EventID>4624</EventID>
<TimeCreated SystemTime="2026-11-24T04:01:45.000000000Z"/><EventRecordID>77</EventRecordID>
<Channel>Security</Channel><Computer>WIN-B.corp.local</Computer></System>
<EventData><Data Name="TargetUserName">bob</Data><Data Name="LogonType">10</Data>
<Data Name="IpAddress">198.51.100.7</Data></EventData></Event>"""


def test_parse_event_xml_flattens_system_and_eventdata():
    events = parse_event_xml(SYSMON_1_XML + SECURITY_4624_XML)
    assert [e["EventID"] for e in events] == [1, 4624]
    assert events[0]["Computer"] == "WIN-A.corp.local"
    assert events[0]["CommandLine"] == "cmd.exe /c whoami"
    assert events[1]["@timestamp"].startswith("2026-11-24T04:01:45")


def test_nanosecond_system_time_is_accepted():
    adapter = SysmonAdapter(scenario_id="x")
    buckets = adapter.normalise_records(parse_event_xml(SECURITY_4624_XML))
    assert buckets["auth_events"][0]["timestamp_utc"] == "2026-11-24T04:01:45Z"


def test_security_4688_creates_process_rows_with_pid_keys():
    rec = {
        "EventID": 4688,
        "@timestamp": "2026-11-24T05:00:00Z",
        "Computer": "WIN-C",
        "EventRecordID": "9",
        "NewProcessName": "C:\\Windows\\System32\\rundll32.exe",
        "NewProcessId": "0x1a2b",
        "ProcessId": "0x400",
        "CommandLine": "rundll32.exe payload.dll,Run",
        "SubjectUserName": "carol",
    }
    rows = SysmonAdapter(scenario_id="x").normalise_records([rec])["process_events"]
    assert rows[0]["process_name"] == "rundll32.exe"
    assert rows[0]["process_guid"] == f"pid-WIN-C-{0x1a2b}"
    assert rows[0]["parent_process_guid"] == f"pid-WIN-C-{0x400}"
    assert rows[0]["user_id"] == "carol"


def test_skip_mode_counts_bad_records_instead_of_failing():
    good = {"EventID": 4625, "@timestamp": "2026-11-24T05:00:00Z", "Computer": "H",
            "EventRecordID": "1", "TargetUserName": "x", "LogonType": "3"}
    bad_time = {"EventID": 1, "Computer": "H", "Image": "a.exe"}
    unsupported = {"EventID": 7, "@timestamp": "2026-11-24T05:00:00Z", "Computer": "H"}
    adapter = SysmonAdapter(scenario_id="x", errors="skip")
    buckets = adapter.normalise_records([good, bad_time, unsupported])
    assert len(buckets["auth_events"]) == 1
    stats = adapter.last_stats.as_dict()
    assert stats["records_failed"] == 1
    assert stats["records_skipped_unsupported"] == 1
    assert stats["records_kept"] == 1


def test_event_id_collisions_are_qualified_and_exact_duplicates_dropped():
    buckets = {
        "auth_events": [
            {"event_id": "a-77", "host_id": "A", "raw_payload": "1"},
            {"event_id": "a-77", "host_id": "B", "raw_payload": "2"},
            {"event_id": "a-77", "host_id": "A", "raw_payload": "1"},
        ]
    }
    stats = make_event_ids_unique(buckets)
    assert [r["event_id"] for r in buckets["auth_events"]] == ["a-77", "a-77@B"]
    assert stats == {"exact_duplicates_dropped": 1, "ids_qualified": 1}


def test_splunk_export_xml_raw_and_classic_fields():
    xml_result = {"_raw": SYSMON_1_XML, "host": "WIN-A", "sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"}
    assert unwrap_result(xml_result)[0]["EventID"] == 1

    classic = {
        "_raw": "LogName=Security\nEventCode=4624\n...",
        "_time": "2016-08-10T22:13:01.000+00:00",
        "EventCode": "4624",
        "ComputerName": "we8105desk.waynecorpinc.local",
        "Logon_Type": "3",
        "Account_Name": ["WE8105DESK$", "bob.smith"],
        "Source_Network_Address": "192.168.250.20",
        "RecordNumber": "123",
    }
    flat = unwrap_result(classic)[0]
    assert flat["EventID"] == 4624
    assert flat["TargetUserName"] == "bob.smith"
    assert flat["IpAddress"] == "192.168.250.20"
    rows = SysmonAdapter(scenario_id="bots").normalise_records([flat])["auth_events"]
    assert rows[0]["host_id"] == "we8105desk.waynecorpinc.local"
    assert rows[0]["timestamp_utc"] == "2016-08-10T22:13:01Z"


def test_zip_of_jsonl_loads_like_otrf_dataset(tmp_path):
    lines = [
        {"EventID": 1, "Hostname": "WS1", "@timestamp": "2026-01-01T00:00:01.000Z",
         "EventRecordID": 1, "Image": "C:\\x\\a.exe", "ProcessGuid": "{G1}", "CommandLine": "a"},
        {"EventID": 1, "Hostname": "WS2", "@timestamp": "2026-01-01T00:00:02.000Z",
         "EventRecordID": 1, "Image": "C:\\x\\b.exe", "ProcessGuid": "{G2}", "CommandLine": "b"},
    ]
    payload = "\n".join(json.dumps(x) for x in lines) + "\nnot json\n"
    zpath = tmp_path / "otrf_sample.json.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("otrf_sample.json", payload)

    assert scenario_id_for(zpath) == "otrf_sample"
    result = load_raw_file(zpath)
    assert result.scenario_id == "otrf_sample"
    ids = [r["event_id"] for r in result.buckets["process_events"]]
    assert len(ids) == 2 and len(set(ids)) == 2  # same EventRecordID on two hosts
    assert result.stats["json_lines_unparseable"] == 1
    assert result.stats["ids_qualified"] == 1


def test_build_pipeline_ingests_raw_dir_and_writes_report(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "lab_export.xml").write_text(SYSMON_1_XML + SECURITY_4624_XML, encoding="utf-8")
    db = build_telemetry_db(tmp_path / "t.db", curated_dir=tmp_path / "none", raw_dir=raw)
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("SELECT COUNT(*) FROM process_events").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM auth_events").fetchone()[0] == 1
        scen = conn.execute("SELECT DISTINCT scenario_id FROM auth_events").fetchone()[0]
    finally:
        conn.close()
    assert scen == "lab_export"
    report = json.loads((tmp_path / "t.db.ingest.json").read_text())
    assert report["raw_files"][0]["records_kept"] == 2
