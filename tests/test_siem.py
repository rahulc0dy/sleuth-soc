"""SIEM integration with a fake transport: alert mapping, read-only client, snapshot, poller."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from sleuthsoc.config import SiemConfig
from sleuthsoc.detection.alerts import Alert
from sleuthsoc.siem import (
    ELASTIC,
    WAZUH,
    AlertPoller,
    SearchClient,
    SiemAlertSource,
    SiemError,
    SiemEventFetcher,
    alert_from_elastic,
    alert_from_wazuh,
    build_case_snapshot,
)
from sleuthsoc.siem.sources import JsonlAlertSource
from sleuthsoc.tools import SQLiteBackend

WAZUH_ALERT = {
    "_id": "abc123",
    "_index": "wazuh-alerts-4.x-2027.01.10",
    "_source": {
        "timestamp": "2027-01-10T14:02:03.123+0000",
        "id": "1704895323.123456",
        "rule": {"level": 12, "id": "92057", "description": "Encoded PowerShell command",
                 "mitre": {"id": ["T1059.001"]}},
        "agent": {"id": "001", "name": "WS01", "ip": "10.0.0.11"},
        "data": {"win": {
            "system": {"eventID": "1", "computer": "WS01.lab.local", "eventRecordID": "5001",
                       "systemTime": "2027-01-10T14:02:03.1234567Z"},
            "eventdata": {"image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
                          "commandLine": "powershell -enc SQBFAFgA", "user": "LAB\\\\eve",
                          "processGuid": "{11111111-0000-0000-0000-000000000001}",
                          "parentProcessGuid": "{11111111-0000-0000-0000-000000000000}",
                          "utcTime": "2027-01-10 14:02:03.123"},
        }},
    },
}

ELASTIC_ALERT = {
    "_id": "e1",
    "_source": {
        "@timestamp": "2027-01-10T14:05:00.000Z",
        "kibana.alert.original_time": "2027-01-10T14:02:03.000Z",
        "kibana.alert.uuid": "uuid-1",
        "kibana.alert.rule.name": "Suspicious PowerShell",
        "kibana.alert.rule.rule_id": "rule-ps-1",
        "kibana.alert.severity": "high",
        "kibana.alert.rule.threat": [{"technique": [{"id": "T1059", "subtechnique": [{"id": "T1059.001"}]}]}],
        "host": {"name": "WS01"},
        "user": {"name": "eve"},
        "process": {"executable": "C:\\Windows\\powershell.exe", "command_line": "powershell -enc AAA"},
    },
}


def _archive_doc(n: int, event_id: int, **eventdata) -> dict:
    ts = (datetime(2027, 1, 10, 14, 0, tzinfo=timezone.utc) + timedelta(seconds=n)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {
        "_id": f"doc{n}",
        "_index": "wazuh-archives-4.x-2027.01.10",
        "sort": [ts, f"id{n:04d}"],
        "_source": {
            "timestamp": ts.replace("Z", "+0000").replace(".000+", ".000+"),
            "id": f"id{n:04d}",
            "agent": {"name": "WS01"},
            "data": {"win": {"system": {"eventID": str(event_id), "computer": "WS01", "eventRecordID": str(9000 + n),
                                        "systemTime": ts},
                             "eventdata": eventdata}},
        },
    }


class FakeTransport:
    def __init__(self, pages):
        self.pages = list(pages)
        self.calls = []

    def __call__(self, url, headers, body, timeout):
        self.calls.append((url, headers, json.loads(body)))
        page = self.pages.pop(0) if self.pages else []
        return {"hits": {"hits": page}}


def test_wazuh_alert_is_normalised():
    a = alert_from_wazuh(WAZUH_ALERT)
    assert a.origin == "wazuh" and a.external_id == "1704895323.123456"
    assert a.rule_id == "92057" and a.level == "critical" and a.techniques == ["T1059.001"]
    assert a.timestamp_utc == "2027-01-10T14:02:03Z"
    assert a.host_id == "WS01" and a.user_id == "LAB\\eve"
    assert a.process_name == "powershell.exe" and a.command_line == "powershell -enc SQBFAFgA"
    assert a.alert_id.startswith("wa-") and a.alert_id == alert_from_wazuh(WAZUH_ALERT).alert_id


def test_elastic_alert_is_normalised():
    a = alert_from_elastic(ELASTIC_ALERT)
    assert a.origin == "elastic" and a.rule_title == "Suspicious PowerShell"
    assert a.techniques == ["T1059.001"] and a.level == "high"
    assert a.timestamp_utc == "2027-01-10T14:02:03Z" and a.user_id == "eve"


def test_client_is_post_search_only():
    transport = FakeTransport([[WAZUH_ALERT]])
    client = SearchClient("https://siem.lab:9200/", username="u", password="p", transport=transport)
    client.search("wazuh-alerts-4.x-*", {"size": 1})
    url, headers, body = transport.calls[0]
    assert url == "https://siem.lab:9200/wazuh-alerts-4.x-*/_search"
    assert headers["Authorization"].startswith("Basic ")
    for bad in ("wazuh/_delete_by_query?x", "a b", "../x"):
        with pytest.raises(ValueError):
            client.search(bad, {})
    with pytest.raises(ValueError):
        SearchClient("ftp://x")


def test_client_from_config_reads_env(monkeypatch):
    monkeypatch.setenv("SIEM_USERNAME", "reader")
    monkeypatch.setenv("SIEM_PASSWORD", "pw")
    transport = FakeTransport([[]])
    SearchClient.from_config(SiemConfig(url="https://x:9200"), transport=transport).search("a", {})
    assert transport.calls[0][1]["Authorization"].startswith("Basic ")


def test_client_retries_then_raises(monkeypatch):
    attempts = []

    def flaky(url, headers, body, timeout):
        attempts.append(1)
        err = SiemError("busy")
        err.status = 503
        raise err

    client = SearchClient("https://x", transport=flaky, max_retries=1)
    import sleuthsoc.siem.client as mod

    monkeypatch.setattr(mod.time, "sleep", lambda s: None)  # no real waiting in tests
    with pytest.raises(SiemError):
        client.search("a", {})
    assert len(attempts) == 2


def test_alert_source_builds_bounded_query():
    transport = FakeTransport([[WAZUH_ALERT, {"_source": {"rule": {}}}]])
    source = SiemAlertSource(SearchClient("https://x", transport=transport), WAZUH, min_level=10)
    alerts = source.fetch("2027-01-10T00:00:00Z", limit=5)
    assert len(alerts) == 1  # the malformed document is skipped
    body = transport.calls[0][2]
    assert body["size"] == 5
    filters = body["query"]["bool"]["filter"]
    assert {"range": {"rule.level": {"gte": 10}}} in filters
    es = SiemAlertSource(SearchClient("https://x", transport=FakeTransport([[]])), ELASTIC)
    assert {"term": {"kibana.alert.workflow_status": "open"}} in es.build_query("t", None, 1)["query"]["bool"]["filter"]


def test_snapshot_pages_truncates_and_loads(tmp_path):
    docs = [
        _archive_doc(1, 4624, targetUserName="eve", logonType="10", ipAddress="203.0.113.9"),
        _archive_doc(2, 1, image="C:\\\\Windows\\\\powershell.exe", commandLine="powershell -enc AAA",
                     user="LAB\\\\eve", processGuid="{g1}", parentProcessGuid="{g0}", utcTime="2027-01-10 14:00:02.000"),
        _archive_doc(3, 3, image="C:\\\\Windows\\\\powershell.exe", processGuid="{g1}", sourceIp="10.0.0.11",
                     destinationIp="198.51.100.7", destinationPort="443", protocol="tcp", initiated="true",
                     utcTime="2027-01-10 14:00:03.000"),
        _archive_doc(4, 22, image="C:\\\\Windows\\\\powershell.exe", processGuid="{g1}", queryName="evil.invalid",
                     queryResults="198.51.100.7;", utcTime="2027-01-10 14:00:04.000"),
    ]
    transport = FakeTransport([docs[:2], docs[2:4], []])
    fetcher = SiemEventFetcher(SearchClient("https://x", transport=transport), WAZUH, max_events=3, page_size=2)
    alert = alert_from_wazuh(WAZUH_ALERT)
    manifest = build_case_snapshot(alert, fetcher, tmp_path / "case", window=("2027-01-10T13:30:00Z", "2027-01-10T15:00:00Z"))
    assert manifest.events_fetched == 3 and manifest.truncated
    second = transport.calls[1][2]
    assert second["search_after"] == docs[1]["sort"]
    should = transport.calls[0][2]["query"]["bool"]["should"]
    assert {"term": {"agent.name": "WS01"}} in should
    backend = SQLiteBackend(manifest.db_path)
    auth = backend.search("auth_events", columns=["event_id", "user_id", "src_ip", "logon_type"], filters=[],
                          start_utc="2027-01-10T00:00:00Z", end_utc="2027-01-11T00:00:00Z", limit=10)
    assert auth[0]["user_id"] == "eve" and auth[0]["src_ip"] == "203.0.113.9" and auth[0]["logon_type"] == 10
    proc = backend.search("process_events", columns=["process_name", "command_line"], filters=[],
                          start_utc="2027-01-10T00:00:00Z", end_utc="2027-01-11T00:00:00Z", limit=10)
    assert proc[0]["process_name"] == "powershell.exe"
    raw = (tmp_path / "case" / "raw" / f"{alert.alert_id}.jsonl").read_text().splitlines()
    assert json.loads(raw[0])["_siem"]["_id"] == "doc1"


def test_snapshot_needs_an_entity():
    fetcher = SiemEventFetcher(SearchClient("https://x", transport=FakeTransport([])), WAZUH)
    bare = Alert(alert_id="a", rule_id="r", rule_title="t", level="low", timestamp_utc="2027-01-10T00:00:00Z",
                 last_seen_utc="2027-01-10T00:00:00Z")
    with pytest.raises(ValueError):
        fetcher.build_query(bare, ("2027-01-10T00:00:00Z", "2027-01-10T01:00:00Z"))


def _alerts_file(tmp_path, n):
    path = tmp_path / "alerts.jsonl"
    with path.open("w") as fh:
        for i in range(n):
            ts = f"2027-01-10T10:{i:02d}:00Z"
            fh.write(Alert(alert_id=f"al-{i}", rule_id="r", rule_title="t", level="high", timestamp_utc=ts,
                           last_seen_utc=ts, host_id="WS01").model_dump_json() + "\n")
    return path


def test_poller_dedupes_caps_and_persists(tmp_path):
    source = JsonlAlertSource(_alerts_file(tmp_path, 5))
    seen = []
    state = tmp_path / "state.json"
    poller = AlertPoller(source, lambda a: seen.append(a.alert_id), state_path=state,
                         start_utc="2027-01-10T00:00:00Z", max_per_poll=3)
    poller.poll_once()
    assert seen == ["al-0", "al-1", "al-2"]
    again = AlertPoller(source, lambda a: seen.append(a.alert_id), state_path=state, max_per_poll=3)
    again.poll_once()
    again.poll_once()
    assert seen == ["al-0", "al-1", "al-2", "al-3", "al-4"]


def test_poller_circuit_breaker(tmp_path):
    source = JsonlAlertSource(_alerts_file(tmp_path, 6))
    now = [datetime(2027, 1, 10, 12, 0, tzinfo=timezone.utc)]
    calls = []
    failures = []

    def handler(alert):
        calls.append(alert.alert_id)
        raise RuntimeError("model down")

    poller = AlertPoller(source, handler, state_path=tmp_path / "s.json", start_utc="2027-01-10T00:00:00Z",
                         max_per_poll=10, breaker_threshold=2, breaker_cooldown_s=300,
                         on_failure=lambda a, e: failures.append(a.alert_id), clock=lambda: now[0])
    poller.poll_once()
    assert calls == ["al-0", "al-1"] and failures == ["al-0", "al-1"]
    assert poller.poll_once() == []  # breaker open: nothing consumed
    now[0] += timedelta(seconds=301)
    poller.poll_once()
    assert calls[2:] == ["al-2", "al-3"]
