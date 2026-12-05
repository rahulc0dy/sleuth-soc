"""Sigma subset evaluator and alert generation over canonical telemetry."""
from __future__ import annotations

from pathlib import Path

import pytest

from sleuthsoc.detection import (
    UnsupportedSigmaRule,
    compile_rule,
    generate_alerts,
    load_rule,
    load_rules,
    read_alerts_jsonl,
    write_alerts_jsonl,
)
from sleuthsoc.tools import InMemoryBackend, SQLiteBackend

RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "sigma"


def _rule(detection: dict, category: str = "process_creation", **extra) -> dict:
    return {"title": "t", "id": "r1", "logsource": {"category": category}, "detection": detection, **extra}


@pytest.mark.parametrize(
    "spec,event,expected",
    [
        ({"Image|endswith": "\\cmd.exe"}, {"Image": "C:\\Windows\\System32\\CMD.EXE"}, True),
        ({"Image|endswith": "\\cmd.exe"}, {"Image": "cmd.exe"}, True),  # file-name-only rows
        ({"Image|endswith": "\\cmd.exe"}, {"Image": "notcmd.exe"}, False),
        ({"CommandLine|contains": ["-enc", "-e "]}, {"CommandLine": "ps -ENC abc"}, True),
        ({"CommandLine|contains|all": ["a", "z"]}, {"CommandLine": "abc"}, False),
        ({"CommandLine|contains|all": ["a", "c"]}, {"CommandLine": "abc"}, True),
        ({"CommandLine": "whoami*"}, {"CommandLine": "WHOAMI /all"}, True),
        ({"CommandLine|re": "^net\\s+view"}, {"CommandLine": "net  view \\\\x"}, True),
        ({"IpAddress|cidr": "10.0.0.0/8"}, {"IpAddress": "10.2.3.4"}, True),
        ({"IpAddress|cidr": "10.0.0.0/8"}, {"IpAddress": "-"}, False),
        ({"LogonType": 10}, {"LogonType": "10"}, True),
        ({"ParentImage": None}, {}, True),
        ({"Image|startswith": "C:\\Temp"}, {}, False),
    ],
)
def test_field_matching(spec, event, expected):
    rule = load_rule(_rule({"sel": spec, "condition": "sel"}))
    assert compile_rule(rule)(event) is expected


def test_condition_operators_and_quantifiers():
    det = {
        "sel_a": {"A": "1"},
        "sel_b": {"B": "1"},
        "filter": {"C": "1"},
    }
    def ev(**kw):
        return {k: str(v) for k, v in kw.items()}

    assert compile_rule(load_rule(_rule({**det, "condition": "1 of sel_* and not filter"})))(ev(A=1)) is True
    assert compile_rule(load_rule(_rule({**det, "condition": "1 of sel_* and not filter"})))(ev(A=1, C=1)) is False
    assert compile_rule(load_rule(_rule({**det, "condition": "all of sel_*"})))(ev(A=1)) is False
    assert compile_rule(load_rule(_rule({**det, "condition": "all of sel_*"})))(ev(A=1, B=1)) is True
    assert compile_rule(load_rule(_rule({**det, "condition": "(sel_a or sel_b) and not filter"})))(ev(B=1)) is True
    assert compile_rule(load_rule(_rule({**det, "condition": "1 of them"})))(ev(C=1)) is True


def test_list_of_maps_is_or():
    rule = load_rule(_rule({"sel": [{"A": "1"}, {"B": "2"}], "condition": "sel"}))
    assert compile_rule(rule)({"B": "2"}) is True
    assert compile_rule(rule)({"A": "2"}) is False


@pytest.mark.parametrize(
    "detection,logsource",
    [
        ({"sel": {"A": "1"}, "condition": "sel | count() > 5"}, {"category": "process_creation"}),
        ({"keywords": ["mimikatz"], "condition": "keywords"}, {"category": "process_creation"}),
        ({"sel": {"A|base64offset": "x"}, "condition": "sel"}, {"category": "process_creation"}),
        ({"sel": {"A": "1"}, "condition": "missing"}, {"category": "process_creation"}),
        ({"sel": {"A": "1"}, "condition": "sel"}, {"category": "file_event"}),
    ],
)
def test_unsupported_features_fail_loudly(detection, logsource):
    with pytest.raises(UnsupportedSigmaRule):
        rule = load_rule({"title": "t", "id": "x", "logsource": logsource, "detection": detection})
        compile_rule(rule)(
            {"A": "1"}
        )


def test_starter_rules_load_and_carry_techniques():
    rules = load_rules(RULES_DIR)
    assert len(rules) >= 6
    by_id = {r.id: r for r in rules}
    assert "T1059.001" in by_id["sleuthsoc-proc-0001"].techniques
    assert by_id["sleuthsoc-auth-0001"].target_table == "auth_events"


def test_alerts_fire_on_attack_and_benign_lookalikes(telemetry_db, tmp_path):
    alerts = generate_alerts(SQLiteBackend(telemetry_db), load_rules(RULES_DIR))
    fired = {(a.rule_id, a.host_id) for a in alerts}
    assert ("sleuthsoc-proc-0001", "W23") in fired       # encoded PowerShell, attack
    assert ("sleuthsoc-proc-0001", "W03") in fired       # encoded PowerShell, DNS exfil scenario
    assert ("sleuthsoc-proc-0002", "W03") in fired       # cmd -> nslookup (needs ParentImage join)
    assert ("sleuthsoc-proc-0003", "W23") in fired       # net view \\W24
    assert ("sleuthsoc-net-0001", "W23") in fired        # PowerShell C2 (needs Image join)
    assert ("sleuthsoc-auth-0002", "W05") in fired       # benign admin RDP still alerts
    assert ("sleuthsoc-auth-0001", "W05") not in fired   # ...but not as external
    assert not any(a.rule_id == "sleuthsoc-proc-0001" and a.host_id == "W05" for a in alerts)

    first = alerts[0]
    assert first.alert_id.startswith("al-")
    text = first.seed_alert_text()
    assert first.rule_title in text and first.source_record_ids[0] in text
    start, end = first.investigation_window()
    assert start < first.timestamp_utc < end

    path = tmp_path / "alerts.jsonl"
    assert write_alerts_jsonl(alerts, path) == len(alerts)
    assert [a.alert_id for a in read_alerts_jsonl(path)] == [a.alert_id for a in alerts]


def test_grouping_merges_repeated_hits():
    rows = [
        {"event_id": f"a-{i}", "timestamp_utc": f"2026-01-01T00:0{i}:00Z", "host_id": "H",
         "user_id": "U", "event_type": "logon_failure", "logon_type": 3, "src_ip": "1.2.3.4"}
        for i in range(4)
    ]
    backend = InMemoryBackend({"auth_events": rows})
    rule = load_rule(_rule({"sel": {"EventID": 4625}, "condition": "sel"}, category="authentication"))
    assert len(generate_alerts(backend, [rule])) == 4
    grouped = generate_alerts(backend, [rule], group_window_s=120)
    assert len(grouped) == 1
    assert grouped[0].source_record_ids == ["a-0", "a-1", "a-2", "a-3"]
    assert grouped[0].last_seen_utc == "2026-01-01T00:03:00Z"
