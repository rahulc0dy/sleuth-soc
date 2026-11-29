"""Normaliser for Windows Sysmon and Security Event Log JSON/JSONL telemetry."""
from __future__ import annotations

import json
import ntpath
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sleuthsoc.ingest.models import AuthEvent, DnsEvent, NetworkEvent, ProcessEvent

_IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


def _extract_event_fields(record: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Flatten common OTRF/Mordor, Winlogbeat, and Windows EVTX-JSON shapes."""
    if "winlog" in record and isinstance(record["winlog"], dict):
        wl = record["winlog"]
        ev_id = int(wl.get("event_id") or record.get("EventID") or 0)
        flat = dict(wl.get("event_data") or {})
        flat.setdefault("Computer", wl.get("computer_name") or record.get("host", {}).get("name"))
        flat.setdefault("@timestamp", record.get("@timestamp"))
        return ev_id, flat

    if "Event" in record and isinstance(record["Event"], dict):
        ev = record["Event"]
        sys_sec = ev.get("System") or {}
        ev_data = ev.get("EventData") or {}
        ev_id_raw = sys_sec.get("EventID")
        if isinstance(ev_id_raw, dict):
            ev_id_raw = ev_id_raw.get("#text")
        ev_id = int(ev_id_raw or 0)
        flat = dict(ev_data)
        flat.setdefault("Computer", sys_sec.get("Computer"))
        time_created = sys_sec.get("TimeCreated")
        if isinstance(time_created, dict) and time_created.get("@SystemTime"):
            flat.setdefault("@timestamp", time_created["@SystemTime"])
        return ev_id, flat

    ev_id = int(record.get("EventID") or record.get("event_id") or 0)
    return ev_id, record


def _normalise_sysmon_timestamp(fields: dict[str, Any]) -> datetime:
    """Parse Sysmon UtcTime or ISO-8601 @timestamp into timezone-aware UTC."""
    utc_time = fields.get("UtcTime")
    if utc_time:
        raw = str(utc_time).strip()
        if raw.endswith("Z") or re.search(r"[+-]\d{2}:?\d{2}$", raw):
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)
        # Sysmon UtcTime ("YYYY-MM-DD HH:MM:SS[.fff]") is explicitly documented as UTC.
        return datetime.fromisoformat(raw).replace(tzinfo=timezone.utc)

    ts_raw = fields.get("@timestamp") or fields.get("TimeCreated") or fields.get("timestamp_utc")
    if not ts_raw:
        raise ValueError("Missing UtcTime / @timestamp / timestamp_utc on Sysmon record")
    raw = str(ts_raw).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp '{ts_raw}' lacks timezone; refusing to guess.")
    return dt.astimezone(timezone.utc)


def _clean_guid(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value).strip().strip("{}")
    return s or None


def _clean_ip(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    if not s or s in ("-", "::", "0.0.0.0"):
        return None
    return s


def _parse_dns_resolved_ip(query_results: Any) -> str | None:
    if not query_results:
        return None
    match = _IP_RE.search(str(query_results))
    return match.group(0) if match else None


class SysmonAdapter:
    """Converts Windows Sysmon (1, 3, 22) and Security (4624, 4625) JSONL to canonical rows."""

    def __init__(
        self,
        *,
        scenario_id: str = "sysmon",
        environment_id: str = "default",
    ) -> None:
        self.scenario_id = scenario_id
        self.environment_id = environment_id

    def parse_jsonl(self, path: str | Path) -> dict[str, list[dict[str, Any]]]:
        """Parse a JSONL or JSON-array file into canonical table row dicts."""
        src = Path(path)
        text = src.read_text(encoding="utf-8").strip()
        if not text:
            return {"auth_events": [], "process_events": [], "network_events": [], "dns_events": []}

        if text.startswith("["):
            records = json.loads(text)
        else:
            records = [json.loads(line) for line in text.splitlines() if line.strip()]

        return self.normalise_records(records)

    def normalise_records(self, records: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        """Normalise raw Sysmon/Windows Security dictionaries into table buckets."""
        buckets: dict[str, list[dict[str, Any]]] = {
            "auth_events": [],
            "process_events": [],
            "network_events": [],
            "dns_events": [],
        }

        for idx, raw in enumerate(records, start=1):
            ev_id, fields = _extract_event_fields(raw)
            ts = _normalise_sysmon_timestamp(fields)
            ts_str = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
            host = str(fields.get("Computer") or fields.get("Hostname") or "unknown-host").strip()
            rec_id = str(fields.get("EventRecordID") or f"{self.scenario_id}-ev-{idx:05d}")
            raw_json = json.dumps(raw, sort_keys=True)

            if ev_id in (4624, 4625):
                event_type = "logon_success" if ev_id == 4624 else "logon_failure"
                user = str(fields.get("TargetUserName") or fields.get("SubjectUserName") or "").strip() or None
                logon_type = int(fields.get("LogonType") or 3)
                src_ip = _clean_ip(fields.get("IpAddress"))
                validated = AuthEvent(
                    event_id=f"a-{rec_id}" if not rec_id.startswith("a-") else rec_id,
                    timestamp_utc=ts,
                    user_id=user,
                    host_id=host,
                    event_type=event_type,
                    logon_type=logon_type,
                    src_ip=src_ip,
                    scenario_id=self.scenario_id,
                    environment_id=self.environment_id,
                )
                buckets["auth_events"].append(
                    {
                        "event_id": validated.event_id,
                        "timestamp_utc": ts_str,
                        "user_id": validated.user_id,
                        "host_id": validated.host_id,
                        "event_type": validated.event_type,
                        "logon_type": validated.logon_type,
                        "src_ip": str(validated.src_ip) if validated.src_ip else None,
                        "scenario_id": validated.scenario_id,
                        "environment_id": validated.environment_id,
                        "raw_payload": raw_json,
                    }
                )
            elif ev_id == 1:
                image = str(fields.get("Image") or fields.get("ProcessName") or "unknown.exe")
                proc_name = ntpath.basename(image) or image
                user = str(fields.get("User") or "").strip() or None
                guid = _clean_guid(fields.get("ProcessGuid")) or f"pg-{rec_id}"
                parent_guid = _clean_guid(fields.get("ParentProcessGuid"))
                validated = ProcessEvent(
                    event_id=f"p-{rec_id}" if not rec_id.startswith("p-") else rec_id,
                    timestamp_utc=ts,
                    host_id=host,
                    user_id=user,
                    process_guid=guid,
                    parent_process_guid=parent_guid,
                    process_name=proc_name,
                    command_line=str(fields.get("CommandLine") or ""),
                    scenario_id=self.scenario_id,
                    environment_id=self.environment_id,
                )
                buckets["process_events"].append(
                    {
                        "event_id": validated.event_id,
                        "timestamp_utc": ts_str,
                        "host_id": validated.host_id,
                        "user_id": validated.user_id,
                        "process_guid": validated.process_guid,
                        "parent_process_guid": validated.parent_process_guid,
                        "process_name": validated.process_name,
                        "command_line": validated.command_line,
                        "scenario_id": validated.scenario_id,
                        "environment_id": validated.environment_id,
                        "raw_payload": raw_json,
                    }
                )
            elif ev_id == 3:
                initiated = str(fields.get("Initiated") or "true").lower() in ("true", "1")
                proto = str(fields.get("Protocol") or "tcp").lower()
                if proto not in ("tcp", "udp"):
                    proto = "tcp"
                validated = NetworkEvent(
                    event_id=f"n-{rec_id}" if not rec_id.startswith("n-") else rec_id,
                    timestamp_utc=ts,
                    host_id=host,
                    process_guid=_clean_guid(fields.get("ProcessGuid")),
                    src_ip=str(fields.get("SourceIp")),
                    dst_ip=str(fields.get("DestinationIp")),
                    dst_port=int(fields.get("DestinationPort")),
                    protocol=proto,  # type: ignore[arg-type]
                    direction="outbound" if initiated else "inbound",
                    scenario_id=self.scenario_id,
                    environment_id=self.environment_id,
                )
                buckets["network_events"].append(
                    {
                        "event_id": validated.event_id,
                        "timestamp_utc": ts_str,
                        "host_id": validated.host_id,
                        "process_guid": validated.process_guid,
                        "src_ip": str(validated.src_ip),
                        "dst_ip": str(validated.dst_ip),
                        "dst_port": validated.dst_port,
                        "protocol": validated.protocol,
                        "direction": validated.direction,
                        "scenario_id": validated.scenario_id,
                        "environment_id": validated.environment_id,
                        "raw_payload": raw_json,
                    }
                )
            elif ev_id == 22:
                domain = str(fields.get("QueryName") or "").rstrip(".")
                if not domain:
                    continue
                resolved = _parse_dns_resolved_ip(fields.get("QueryResults"))
                validated = DnsEvent(
                    event_id=f"d-{rec_id}" if not rec_id.startswith("d-") else rec_id,
                    timestamp_utc=ts,
                    host_id=host,
                    process_guid=_clean_guid(fields.get("ProcessGuid")),
                    domain=domain,
                    record_type="A",
                    resolved_ip=resolved,
                    scenario_id=self.scenario_id,
                    environment_id=self.environment_id,
                )
                buckets["dns_events"].append(
                    {
                        "event_id": validated.event_id,
                        "timestamp_utc": ts_str,
                        "host_id": validated.host_id,
                        "process_guid": validated.process_guid,
                        "domain": validated.domain,
                        "record_type": validated.record_type,
                        "resolved_ip": str(validated.resolved_ip) if validated.resolved_ip else None,
                        "scenario_id": validated.scenario_id,
                        "environment_id": validated.environment_id,
                        "raw_payload": raw_json,
                    }
                )

        return buckets
