"""Field mappings for Wazuh and Elastic Security, and alert normalisation.

A profile says where each SIEM keeps the alert's rule, severity, entities and
time, and which index holds the raw events an investigation needs. Adding a
SIEM with an OpenSearch/Elasticsearch-compatible search API means adding a
profile, not new tools.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sleuthsoc.detection.alerts import Alert
from sleuthsoc.ingest.adapters.sysmon import _trim_fraction
from sleuthsoc.ingest.adapters.wazuh import _wazuh_ts


def get_path(doc: dict[str, Any], dotted: str) -> Any:
    """Read ``a.b.c`` from nested dicts, flat dotted keys ("kibana.alert.uuid"), or a mix."""
    if dotted in doc:
        return doc[dotted]
    parts = dotted.split(".")
    for i in range(len(parts), 0, -1):
        head = ".".join(parts[:i])
        if head in doc:
            value = doc[head]
            rest = ".".join(parts[i:])
            if not rest:
                return value
            return get_path(value, rest) if isinstance(value, dict) else None
    return None


def first(doc: dict[str, Any], paths: list[str]) -> Any:
    for path in paths:
        value = get_path(doc, path)
        if value not in (None, "", []):
            return value
    return None


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v not in (None, "")]
    return [str(value)]


def parse_utc(value: Any) -> datetime:
    """Parse a SIEM timestamp; one without a timezone is rejected rather than guessed."""
    raw = _trim_fraction(_wazuh_ts(str(value).strip()))
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError(f"SIEM timestamp {value!r} has no timezone")
    return dt.astimezone(timezone.utc)


def _iso(value: Any) -> str:
    return parse_utc(value).strftime("%Y-%m-%dT%H:%M:%SZ")


def _short_host(value: Any) -> str | None:
    return str(value).strip() if value else None


@dataclass(frozen=True)
class SiemProfile:
    kind: str
    alert_index: str
    event_index: str
    time_field: str
    alert_time_field: str
    tiebreak_field: str | None
    host_fields: list[str]
    user_fields: list[str]
    ip_fields: list[str]
    open_alert_filter: dict[str, Any] | None = None
    extra_event_filter: list[dict[str, Any]] = field(default_factory=list)

    def level_filter(self, min_level: int) -> dict[str, Any] | None:
        if self.kind == "wazuh":
            return {"range": {"rule.level": {"gte": min_level}}}
        return None


WAZUH = SiemProfile(
    kind="wazuh",
    alert_index="wazuh-alerts-4.x-*",
    # Needs <logall_json>yes</logall_json> on the manager and archives enabled in Filebeat.
    event_index="wazuh-archives-4.x-*",
    time_field="timestamp",
    alert_time_field="timestamp",
    tiebreak_field="id",
    host_fields=["agent.name"],
    user_fields=[
        "data.win.eventdata.targetUserName",
        "data.win.eventdata.subjectUserName",
        "data.win.eventdata.user",
    ],
    ip_fields=[
        "data.win.eventdata.ipAddress",
        "data.win.eventdata.sourceIp",
        "data.win.eventdata.destinationIp",
    ],
    extra_event_filter=[{"exists": {"field": "data.win.system.eventID"}}],
)

ELASTIC = SiemProfile(
    kind="elastic",
    alert_index=".alerts-security.alerts-default",
    event_index="logs-windows.sysmon_operational-*,logs-system.security-*,winlogbeat-*",
    time_field="@timestamp",
    alert_time_field="@timestamp",
    tiebreak_field=None,
    host_fields=["host.name"],
    user_fields=["user.name", "winlog.event_data.TargetUserName", "winlog.event_data.SubjectUserName"],
    ip_fields=["source.ip", "destination.ip"],
    open_alert_filter={"term": {"kibana.alert.workflow_status": "open"}},
)

PROFILES = {"wazuh": WAZUH, "elastic": ELASTIC}


def _wazuh_level(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def _user_from(doc: dict[str, Any], paths: list[str]) -> str | None:
    value = first(doc, paths)
    if not value or str(value).strip() in ("-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"):
        return None
    return str(value).replace("\\\\", "\\").strip()


def alert_from_wazuh(hit: dict[str, Any]) -> Alert:
    """Normalise one hit from ``wazuh-alerts-*`` into an Alert."""
    src = hit.get("_source") or hit
    rule = src.get("rule") or {}
    level = int(rule.get("level") or 0)
    ts = _iso(src.get("timestamp") or src.get("@timestamp"))
    ext_id = str(src.get("id") or hit.get("_id") or "")
    eventdata = ((src.get("data") or {}).get("win") or {}).get("eventdata") or {}
    rule_id = str(rule.get("id") or "unknown")
    record = ((src.get("data") or {}).get("win") or {}).get("system", {}).get("eventRecordID")
    cmd = (eventdata.get("commandLine") or "").replace("\\\\", "\\") or None
    image = (eventdata.get("image") or eventdata.get("newProcessName") or "").replace("\\\\", "\\")
    return Alert(
        alert_id=_alert_id("wazuh", ext_id or f"{rule_id}|{ts}"),
        rule_id=rule_id,
        rule_title=str(rule.get("description") or rule_id),
        level=_wazuh_level(level),
        techniques=_as_list((rule.get("mitre") or {}).get("id")),
        timestamp_utc=ts,
        last_seen_utc=ts,
        host_id=_short_host((src.get("agent") or {}).get("name")),
        user_id=_user_from(src, WAZUH.user_fields),
        source_table="",
        source_record_ids=[str(record)] if record else [],
        summary=_summary(rule.get("description"), image, cmd, src.get("full_log")),
        origin="wazuh",
        external_id=ext_id or None,
        src_ip=first(src, WAZUH.ip_fields[:2]),
        process_name=image.split("\\")[-1] or None if image else None,
        command_line=cmd,
    )


def alert_from_elastic(hit: dict[str, Any]) -> Alert:
    """Normalise one hit from Elastic Security's ``.alerts-security.alerts-*``."""
    src = hit.get("_source") or hit
    ts_raw = first(src, ["kibana.alert.original_time", "@timestamp"])
    ts = _iso(ts_raw)
    ext_id = str(first(src, ["kibana.alert.uuid"]) or hit.get("_id") or "")
    techniques: list[str] = []
    for threat in _as_list_of_dicts(get_path(src, "kibana.alert.rule.threat")):
        for tech in _as_list_of_dicts(threat.get("technique")):
            subs = _as_list_of_dicts(tech.get("subtechnique"))
            techniques.extend(str(s.get("id")) for s in subs if s.get("id"))
            if not subs and tech.get("id"):
                techniques.append(str(tech["id"]))
    severity = str(first(src, ["kibana.alert.severity"]) or "medium").lower()
    rule_id = str(first(src, ["kibana.alert.rule.rule_id", "kibana.alert.rule.uuid"]) or "unknown")
    title = str(first(src, ["kibana.alert.rule.name"]) or rule_id)
    cmd = first(src, ["process.command_line"])
    image = first(src, ["process.executable", "process.name"]) or ""
    record = first(src, ["winlog.record_id"])
    return Alert(
        alert_id=_alert_id("elastic", ext_id or f"{rule_id}|{ts}"),
        rule_id=rule_id,
        rule_title=title,
        level=severity if severity in ("low", "medium", "high", "critical") else "medium",
        techniques=techniques,
        timestamp_utc=ts,
        last_seen_utc=ts,
        host_id=_short_host(first(src, ELASTIC.host_fields)),
        user_id=_user_from(src, ELASTIC.user_fields),
        source_table="",
        source_record_ids=[str(record)] if record else [],
        summary=_summary(first(src, ["kibana.alert.reason"]) or title, str(image), cmd, None),
        origin="elastic",
        external_id=ext_id or None,
        src_ip=first(src, ["source.ip"]),
        process_name=str(image).replace("\\", "/").split("/")[-1] or None if image else None,
        command_line=str(cmd) if cmd else None,
    )


def _as_list_of_dicts(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    return []


def _alert_id(origin: str, external: str) -> str:
    return f"{origin[:2]}-{hashlib.sha1(external.encode()).hexdigest()[:12]}"


def _summary(description: Any, image: str, cmd: Any, full_log: Any) -> str:
    parts = [str(description or "").strip()]
    if image:
        parts.append(f"Process {image}")
    if cmd:
        parts.append(f"ran `{str(cmd)[:500]}`")
    elif full_log:
        parts.append(str(full_log)[:300])
    return " ".join(p for p in parts if p) + "."


NORMALISERS = {"wazuh": alert_from_wazuh, "elastic": alert_from_elastic}
