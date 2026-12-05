"""Load the synthetic toy data into an OpenSearch node as if Wazuh had indexed it.

For the Docker demo only (``docker compose --profile demo up``). It writes:

* ``wazuh-archives-4.x-demo``: every toy event as a Wazuh Windows ``eventchannel`` document
* ``wazuh-alerts-4.x-demo``: every Sigma alert from ``make alerts`` as a Wazuh alert document

with an index template that maps strings as keywords, as Wazuh's own template
does. The data is the hand-written toy set: the demo shows the pipeline
working end to end, not detection quality.

This script writes to the SIEM. SleuthSOC itself never does: its search
client can only send ``_search`` requests.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sleuthsoc.detection.alerts import EventViewBuilder, iter_rows, read_alerts_jsonl  # noqa: E402
from sleuthsoc.tools.backend import EVENT_TABLES, SQLiteBackend  # noqa: E402

_LEVEL = {"critical": 13, "high": 10, "medium": 7, "low": 4, "informational": 3}
_SKIP = {"EventID", "Computer", "@timestamp", "event_id", "timestamp_utc", "host_id", "user_id", "scenario_id",
         "environment_id", "process_guid", "parent_process_guid", "process_name", "command_line", "src_ip",
         "dst_ip", "dst_port", "protocol", "direction", "domain", "record_type", "resolved_ip", "event_type",
         "logon_type"}

TEMPLATE = {
    "index_patterns": ["wazuh-*"],
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "dynamic_templates": [{"strings": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}],
            "properties": {"timestamp": {"type": "date"}, "rule": {"properties": {"level": {"type": "long"}}}},
        },
    },
}


def _wazuh_ts(ts: str) -> str:
    return ts.replace("Z", ".000+0000")


def _camel(key: str) -> str:
    return key[:1].lower() + key[1:]


def archive_doc(table: str, row: dict, view: dict) -> dict:
    eventdata = {_camel(k): str(v) for k, v in view.items() if k not in _SKIP and v not in (None, "")}
    return {
        "timestamp": _wazuh_ts(row["timestamp_utc"]),
        "id": row["event_id"],
        "agent": {"name": row["host_id"]},
        "decoder": {"name": "windows_eventchannel"},
        "location": "EventChannel",
        "data": {"win": {
            "system": {
                "eventID": str(view.get("EventID")),
                "computer": row["host_id"],
                "systemTime": row["timestamp_utc"],
                "eventRecordID": row["event_id"],
            },
            "eventdata": eventdata,
        }},
    }


def request(method: str, url: str, body: bytes | None = None, content_type: str = "application/json") -> dict:
    req = urllib.request.Request(url, data=body, method=method, headers={"Content-Type": content_type})
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 (demo node on the compose network)
        return json.loads(resp.read() or b"{}")


def wait_for(url: str, seconds: int = 180) -> None:
    deadline = time.time() + seconds
    while True:
        try:
            request("GET", f"{url}/_cluster/health?wait_for_status=yellow&timeout=5s")
            return
        except (urllib.error.URLError, OSError):
            if time.time() > deadline:
                raise
            time.sleep(3)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", default="http://localhost:9200")
    parser.add_argument("--db", default=str(ROOT / "data" / "telemetry.db"))
    parser.add_argument("--alerts", default=str(ROOT / "data" / "alerts.jsonl"))
    args = parser.parse_args()
    url = args.url.rstrip("/")
    wait_for(url)
    request("PUT", f"{url}/_index_template/sleuthsoc-demo-wazuh", json.dumps(TEMPLATE).encode())

    backend = SQLiteBackend(args.db)
    rows = {t: iter_rows(backend, t) for t in EVENT_TABLES}
    views = EventViewBuilder(rows.get("process_events", []))
    archive: dict[str, dict] = {}
    lines: list[str] = []
    for table, table_rows in rows.items():
        for row in table_rows:
            doc = archive_doc(table, row, views.view(table, row))
            archive[row["event_id"]] = doc
            lines += [json.dumps({"index": {"_index": "wazuh-archives-4.x-demo", "_id": row["event_id"]}}), json.dumps(doc)]
    alerts = list(read_alerts_jsonl(args.alerts))
    for alert in alerts:
        trigger = archive.get(alert.source_record_ids[0], {}) if alert.source_record_ids else {}
        doc = {
            "timestamp": _wazuh_ts(alert.timestamp_utc),
            "id": alert.alert_id,
            "rule": {"id": alert.rule_id, "description": alert.rule_title, "level": _LEVEL.get(alert.level, 7),
                     "mitre": {"id": alert.techniques}},
            "agent": {"name": alert.host_id},
            "data": trigger.get("data", {}),
            "full_log": alert.summary,
        }
        lines += [json.dumps({"index": {"_index": "wazuh-alerts-4.x-demo", "_id": alert.alert_id}}), json.dumps(doc)]
    body = ("\n".join(lines) + "\n").encode()
    result = request("POST", f"{url}/_bulk?refresh=true", body, "application/x-ndjson")
    if result.get("errors"):
        bad = [i for i in result["items"] if next(iter(i.values())).get("error")][:3]
        raise SystemExit(f"Bulk indexing reported errors: {bad}")
    print(f"Seeded {len(archive)} events and {len(alerts)} alerts into {url}")


if __name__ == "__main__":
    main()
