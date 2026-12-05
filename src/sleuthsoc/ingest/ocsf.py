"""Map SleuthSOC canonical rows to OCSF-aligned event dictionaries.

SleuthSOC keeps four narrow canonical tables because the agent's tools are
built on them. This module maps each row to the matching Open Cybersecurity
Schema Framework (OCSF) event class so data can be exchanged with OCSF-native
tools (for example Amazon Security Lake) and so new sources can be mapped
*from* OCSF later.

Scope and honesty notes:

* Field names follow OCSF 1.x attribute names for the four classes below.
  Output has not been validated against the OCSF schema server; treat it as
  "OCSF-aligned", not certified.
* Only fields SleuthSOC actually stores are mapped. Everything else in the
  original event stays in ``unmapped.raw_payload``.
"""
from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

OCSF_VERSION_TARGET = "1.x"

# table -> (class_uid, class_name, category_uid, category_name)
OCSF_CLASSES: dict[str, tuple[int, str, int, str]] = {
    "auth_events": (3002, "Authentication", 3, "Identity & Access Management"),
    "process_events": (1007, "Process Activity", 1, "System Activity"),
    "network_events": (4001, "Network Activity", 4, "Network Activity"),
    "dns_events": (4003, "DNS Activity", 4, "Network Activity"),
}

# activity_id per class for the single activity each canonical table records.
_ACTIVITY: dict[str, tuple[int, str]] = {
    "auth_events": (1, "Logon"),
    "process_events": (1, "Launch"),
    "network_events": (1, "Open"),
    "dns_events": (1, "Query"),
}

_DNS_TYPE_IDS = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "PTR": 12, "TXT": 16}


def _epoch_ms(ts: str) -> int:
    dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def _drop_none(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned = {k: _drop_none(v) for k, v in value.items()}
        return {k: v for k, v in cleaned.items() if v not in (None, {}, [])}
    if isinstance(value, list):
        return [_drop_none(v) for v in value if v is not None]
    return value


def to_ocsf(table: str, row: dict[str, Any]) -> dict[str, Any]:
    """Convert one canonical row into an OCSF-aligned event dictionary."""
    if table not in OCSF_CLASSES:
        raise ValueError(f"No OCSF mapping for table {table!r}")
    class_uid, class_name, category_uid, category_name = OCSF_CLASSES[table]
    activity_id, activity_name = _ACTIVITY[table]

    raw_payload = row.get("raw_payload")
    if isinstance(raw_payload, str):
        try:
            raw_payload = json.loads(raw_payload)
        except json.JSONDecodeError:
            raw_payload = {"_unparsed": raw_payload}

    event: dict[str, Any] = {
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "category_name": category_name,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": class_uid * 100 + activity_id,
        "time": _epoch_ms(row["timestamp_utc"]),
        "severity_id": 1,  # Informational: raw telemetry, not a finding
        "metadata": {
            "uid": row.get("event_id"),
            "version": OCSF_VERSION_TARGET,
            "product": {"name": "SleuthSOC canonical telemetry", "vendor_name": "SleuthSOC"},
        },
        "unmapped": {
            "scenario_id": row.get("scenario_id"),
            "environment_id": row.get("environment_id"),
            "raw_payload": raw_payload,
        },
    }

    if table == "auth_events":
        success = row.get("event_type") == "logon_success"
        event.update(
            {
                "status_id": 1 if success else 2,
                "status": "Success" if success else "Failure",
                "logon_type_id": row.get("logon_type"),
                "user": {"name": row.get("user_id")},
                "dst_endpoint": {"hostname": row.get("host_id")},
                "src_endpoint": {"ip": row.get("src_ip")},
            }
        )
    elif table == "process_events":
        event.update(
            {
                "device": {"hostname": row.get("host_id")},
                "actor": {"user": {"name": row.get("user_id")}},
                "process": {
                    "uid": row.get("process_guid"),
                    "name": row.get("process_name"),
                    "cmd_line": row.get("command_line"),
                    "parent_process": {"uid": row.get("parent_process_guid")},
                },
            }
        )
    elif table == "network_events":
        direction = row.get("direction")
        event.update(
            {
                "device": {"hostname": row.get("host_id")},
                "actor": {"process": {"uid": row.get("process_guid")}},
                "src_endpoint": {"ip": row.get("src_ip")},
                "dst_endpoint": {"ip": row.get("dst_ip"), "port": row.get("dst_port")},
                "connection_info": {
                    "protocol_name": row.get("protocol"),
                    "direction_id": {"inbound": 1, "outbound": 2}.get(str(direction), 0),
                    "direction": direction,
                },
            }
        )
    elif table == "dns_events":
        rtype = str(row.get("record_type") or "A")
        resolved = row.get("resolved_ip")
        event.update(
            {
                "device": {"hostname": row.get("host_id")},
                "actor": {"process": {"uid": row.get("process_guid")}},
                "query": {
                    "hostname": row.get("domain"),
                    "type": rtype,
                    "type_id": _DNS_TYPE_IDS.get(rtype, 99),
                },
                "answers": [{"rdata": resolved, "type": rtype}] if resolved else [],
            }
        )
    return _drop_none(event)


def iter_ocsf(rows_by_table: dict[str, Iterable[dict[str, Any]]]) -> Iterator[dict[str, Any]]:
    """Yield OCSF events for every row in every mapped table, sorted by time."""
    events = [
        to_ocsf(table, row)
        for table, rows in rows_by_table.items()
        if table in OCSF_CLASSES
        for row in rows
    ]
    events.sort(key=lambda e: (e["time"], e["metadata"]["uid"]))
    yield from events


def export_ocsf_jsonl(
    rows_by_table: dict[str, Iterable[dict[str, Any]]], path: str | Path
) -> int:
    """Write OCSF-aligned events as JSON lines; returns the number written."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out.open("w", encoding="utf-8") as fh:
        for event in iter_ocsf(rows_by_table):
            fh.write(json.dumps(event, sort_keys=True) + "\n")
            count += 1
    return count
