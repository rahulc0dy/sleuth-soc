"""Normaliser for Windows Sysmon and Security Event Log JSON/JSONL telemetry."""
from __future__ import annotations

import json
import ntpath
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from sleuthsoc.ingest.adapters.wazuh import flatten_wazuh_windows, is_wazuh_windows
from sleuthsoc.ingest.models import AuthEvent, DnsEvent, NetworkEvent, ProcessEvent

_IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_FRACTION_RE = re.compile(r"(?<=:\d\d)\.(\d+)")

SUPPORTED_EVENT_IDS = {1, 3, 22, 4624, 4625, 4688}


@dataclass
class IngestStats:
    """Counts reported after normalising one batch of raw records."""

    records_seen: int = 0
    records_kept: int = 0
    records_skipped_unsupported: int = 0
    records_failed: int = 0
    error_samples: list[str] = field(default_factory=list)
    error_types: Counter = field(default_factory=Counter)

    def record_error(self, exc: Exception) -> None:
        self.records_failed += 1
        self.error_types[type(exc).__name__] += 1
        if len(self.error_samples) < 5:
            self.error_samples.append(f"{type(exc).__name__}: {str(exc)[:200]}")

    def as_dict(self) -> dict[str, Any]:
        return {
            "records_seen": self.records_seen,
            "records_kept": self.records_kept,
            "records_skipped_unsupported": self.records_skipped_unsupported,
            "records_failed": self.records_failed,
            "error_types": dict(self.error_types),
            "error_samples": list(self.error_samples),
        }


def _trim_fraction(raw: str) -> str:
    """Normalise fractional seconds to exactly 6 digits.

    EVTX gives 7-9 digits and some exports give 1-2; Python 3.10's
    ``fromisoformat`` only accepts 3 or 6.
    """
    return _FRACTION_RE.sub(lambda m: "." + (m.group(1) + "000000")[:6], raw)


def _extract_event_fields(record: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Flatten common OTRF/Mordor, Winlogbeat/Elastic Agent, Wazuh, and Windows EVTX-JSON shapes."""
    if is_wazuh_windows(record):
        return flatten_wazuh_windows(record)
    if "winlog" in record and isinstance(record["winlog"], dict):
        wl = record["winlog"]
        ev_id = int(wl.get("event_id") or record.get("EventID") or 0)
        flat = dict(wl.get("event_data") or {})
        flat.setdefault("Computer", wl.get("computer_name") or (record.get("host") or {}).get("name"))
        flat.setdefault("@timestamp", record.get("@timestamp"))
        if wl.get("record_id") is not None:
            flat.setdefault("EventRecordID", wl.get("record_id"))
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
        raw = _trim_fraction(raw)
        if raw.endswith("Z") or re.search(r"[+-]\d{2}:?\d{2}$", raw):
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)
        # Sysmon UtcTime ("YYYY-MM-DD HH:MM:SS[.fff]") is explicitly documented as UTC.
        return datetime.fromisoformat(raw).replace(tzinfo=timezone.utc)

    ts_raw = fields.get("@timestamp") or fields.get("TimeCreated") or fields.get("timestamp_utc")
    if not ts_raw:
        raise ValueError("Missing UtcTime / @timestamp / timestamp_utc on Sysmon record")
    raw = _trim_fraction(str(ts_raw).strip())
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


def _hex_or_int(value: Any) -> int | None:
    if value is None or str(value).strip() in ("", "-"):
        return None
    text = str(value).strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def _pid_guid(host: str, pid: int | None) -> str | None:
    """Synthetic process key for Security 4688 events, which carry PIDs but no GUIDs.

    PIDs are reused by Windows, so these keys can merge unrelated processes over
    long windows. Sysmon's ProcessGuid should be preferred whenever available.
    """
    if pid is None:
        return None
    return f"pid-{host}-{pid}"


def _user_from_fields(fields: dict[str, Any], *names: str) -> str | None:
    for name in names:
        val = str(fields.get(name) or "").strip()
        if val and val != "-":
            return val
    return None


def make_event_ids_unique(
    buckets: dict[str, list[dict[str, Any]]],
    *,
    existing_ids: set[str] | None = None,
) -> dict[str, int]:
    """Resolve event_id collisions in place.

    Windows ``EventRecordID`` values restart per channel and per host, so real
    multi-host exports collide. Rows with an identical ID *and* identical raw
    payload are true duplicates and are dropped; other collisions are qualified
    with the host and then a counter. Returns counts of each action.
    """
    seen: dict[str, str] = {}
    if existing_ids:
        seen.update({eid: "" for eid in existing_ids})
    stats = {"exact_duplicates_dropped": 0, "ids_qualified": 0}
    for table, rows in buckets.items():
        kept: list[dict[str, Any]] = []
        for row in rows:
            eid = str(row["event_id"])
            payload = str(row.get("raw_payload", ""))
            if eid in seen:
                if seen[eid] == payload and payload:
                    stats["exact_duplicates_dropped"] += 1
                    continue
                base = f"{eid}@{row.get('host_id', 'unknown')}"
                candidate, n = base, 1
                while candidate in seen:
                    n += 1
                    candidate = f"{base}~{n}"
                row["event_id"] = candidate
                stats["ids_qualified"] += 1
                eid = candidate
            seen[eid] = payload
            kept.append(row)
        buckets[table] = kept
    return stats


class SysmonAdapter:
    """Converts Windows Sysmon (1, 3, 22) and Security (4624, 4625, 4688) events to canonical rows.

    ``errors="raise"`` (default) stops on the first malformed record, which suits
    curated fixtures. ``errors="skip"`` counts and skips bad records, which suits
    real exports; see ``last_stats`` after each call.
    """

    def __init__(
        self,
        *,
        scenario_id: str = "sysmon",
        environment_id: str = "default",
        errors: Literal["raise", "skip"] = "raise",
    ) -> None:
        self.scenario_id = scenario_id
        self.environment_id = environment_id
        self.errors = errors
        self.last_stats = IngestStats()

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

        self.last_stats = IngestStats()
        for idx, raw in enumerate(records, start=1):
            self.last_stats.records_seen += 1
            try:
                kept = self._normalise_one(idx, raw, buckets)
            except Exception as exc:  # real exports contain malformed rows
                if self.errors == "raise":
                    raise
                self.last_stats.record_error(exc)
                continue
            if kept:
                self.last_stats.records_kept += 1
            else:
                self.last_stats.records_skipped_unsupported += 1

        return buckets

    def _normalise_one(
        self, idx: int, raw: dict[str, Any], buckets: dict[str, list[dict[str, Any]]]
    ) -> bool:
        """Normalise one raw record into ``buckets``; return False for unsupported events."""
        before = sum(len(v) for v in buckets.values())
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
        elif ev_id == 4688:
            image = str(fields.get("NewProcessName") or "unknown.exe")
            proc_name = ntpath.basename(image) or image
            pid = _hex_or_int(fields.get("NewProcessId"))
            ppid = _hex_or_int(fields.get("ProcessId"))
            user = _user_from_fields(fields, "TargetUserName", "SubjectUserName")
            guid = _pid_guid(host, pid) or f"pg-{rec_id}"
            validated = ProcessEvent(
                event_id=f"p-{rec_id}" if not rec_id.startswith("p-") else rec_id,
                timestamp_utc=ts,
                host_id=host,
                user_id=user,
                process_guid=guid,
                parent_process_guid=_pid_guid(host, ppid),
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
                return False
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

        return sum(len(v) for v in buckets.values()) > before
