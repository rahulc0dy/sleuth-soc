"""Run Sigma rules over canonical telemetry and produce investigable alerts.

Each canonical row is turned into a *flat event view* with Windows/Sysmon field
names (the names Sigma rules use). The view starts from the original record in
``raw_payload`` and fills gaps from canonical columns, so curated CSV data and
real exports are evaluated the same way. Process context (``Image``,
``ParentImage``) is joined in from process rows by GUID.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Iterator, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sleuthsoc.detection.sigma import SigmaRule, compile_rule
from sleuthsoc.ingest.adapters.sysmon import _extract_event_fields
from sleuthsoc.tools.backend import EVENT_TABLES, QueryBackend

_ALL_TIME = ("0000-01-01T00:00:00Z", "9999-12-31T23:59:59Z")
_SCAN_LIMIT = 10_000_000
_LEVEL_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Alert(BaseModel):
    """One detection hit (or a group of hits) for the agent to investigate."""

    alert_id: str
    rule_id: str
    rule_title: str
    level: str
    techniques: list[str] = Field(default_factory=list)
    timestamp_utc: str
    last_seen_utc: str
    host_id: str | None = None
    user_id: str | None = None
    source_table: str = ""
    source_record_ids: list[str] = Field(default_factory=list)
    scenario_id: str | None = None
    environment_id: str | None = None
    summary: str = ""
    # Where the alert came from: "sigma" (generated here), "wazuh", "elastic" or "jsonl".
    origin: str = "sigma"
    # The SIEM's own alert ID, for linking back and de-duplication.
    external_id: str | None = None
    src_ip: str | None = None
    process_name: str | None = None
    command_line: str | None = None

    def entity_keys(self) -> list[str]:
        """Entities named in the alert, as ``type:value`` keys."""
        keys = []
        if self.host_id:
            keys.append(f"host:{self.host_id}")
        if self.user_id:
            keys.append(f"user:{self.user_id}")
        if self.src_ip:
            keys.append(f"ip:{self.src_ip}")
        return keys

    def seed_alert_text(self) -> str:
        """Natural-language objective handed to the investigation agent."""
        who = f" for user {self.user_id}" if self.user_id else ""
        where = f" on host {self.host_id}" if self.host_id else ""
        count = len(self.source_record_ids)
        hits = f" ({count} matching events until {self.last_seen_utc})" if count > 1 else ""
        return (
            f"Detection rule '{self.rule_title}' (severity {self.level}) fired{where}{who} "
            f"at {self.timestamp_utc}{hits}. Trigger event: {self.summary} "
            "Determine whether this is malicious, benign, or needs escalation, identify the "
            "affected entities, and cite source events for every conclusion."
        )

    def investigation_window(self, before_minutes: int = 30, after_minutes: int = 60) -> tuple[str, str]:
        start = _parse(self.timestamp_utc) - timedelta(minutes=before_minutes)
        end = _parse(self.last_seen_utc) + timedelta(minutes=after_minutes)
        return _fmt(start), _fmt(end)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def iter_rows(backend: QueryBackend, table: str) -> list[dict[str, Any]]:
    """Every row of one canonical table, oldest first (all columns, incl. raw_payload)."""
    if table not in backend.tables():
        return []
    cols = [c["name"] for c in backend.columns(table)]
    return backend.search(
        table, columns=cols, filters=[], start_utc=_ALL_TIME[0], end_utc=_ALL_TIME[1], limit=_SCAN_LIMIT
    )


def _raw_fields(row: dict[str, Any]) -> dict[str, Any]:
    raw = row.get("raw_payload")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return {}
    if not isinstance(raw, dict) or not raw:
        return {}
    if "winlog" in raw or "Event" in raw:
        _, flat = _extract_event_fields(raw)
    else:
        flat = raw  # flat Sysmon/Mordor record, or a curated CSV row
    return {k: v for k, v in flat.items() if not isinstance(v, (dict, list))}


class EventViewBuilder:
    """Builds Sigma-style flat views of canonical rows with process context joined in."""

    def __init__(self, process_rows: Iterable[dict[str, Any]]) -> None:
        self._by_guid: dict[tuple[str, str], dict[str, Any]] = {}
        for row in process_rows:
            guid = row.get("process_guid")
            if guid:
                self._by_guid[(str(row.get("host_id")), str(guid))] = row

    def _process(self, host: Any, guid: Any) -> dict[str, Any] | None:
        if not guid:
            return None
        return self._by_guid.get((str(host), str(guid)))

    @staticmethod
    def _image(proc: dict[str, Any] | None) -> str | None:
        if proc is None:
            return None
        raw = _raw_fields(proc)
        return raw.get("Image") or raw.get("NewProcessName") or proc.get("process_name")

    def view(self, table: str, row: dict[str, Any]) -> dict[str, Any]:
        ev = _raw_fields(row)
        host = row.get("host_id")
        ev.setdefault("Computer", host)

        def fill(key: str, value: Any) -> None:
            if ev.get(key) in (None, "") and value not in (None, ""):
                ev[key] = value

        if table == "process_events":
            fill("EventID", 1)
            fill("Image", self._image(row))
            fill("CommandLine", row.get("command_line"))
            fill("User", row.get("user_id"))
            fill("ProcessGuid", row.get("process_guid"))
            fill("ParentProcessGuid", row.get("parent_process_guid"))
            parent = self._process(host, row.get("parent_process_guid"))
            fill("ParentImage", self._image(parent))
            if parent is not None:
                fill("ParentCommandLine", parent.get("command_line"))
        elif table == "network_events":
            fill("EventID", 3)
            fill("SourceIp", row.get("src_ip"))
            fill("DestinationIp", row.get("dst_ip"))
            fill("DestinationPort", row.get("dst_port"))
            fill("Protocol", row.get("protocol"))
            fill("Initiated", "true" if row.get("direction") == "outbound" else "false")
            fill("Image", self._image(self._process(host, row.get("process_guid"))))
        elif table == "dns_events":
            fill("EventID", 22)
            fill("QueryName", row.get("domain"))
            fill("QueryResults", row.get("resolved_ip"))
            fill("Image", self._image(self._process(host, row.get("process_guid"))))
        elif table == "auth_events":
            fill("EventID", 4624 if row.get("event_type") == "logon_success" else 4625)
            fill("TargetUserName", row.get("user_id"))
            fill("LogonType", row.get("logon_type"))
            fill("IpAddress", row.get("src_ip"))
        return ev


def _summary(table: str, row: dict[str, Any]) -> str:
    if table == "process_events":
        return f"{row.get('process_name')} ran `{row.get('command_line') or ''}` ({row.get('event_id')})."
    if table == "network_events":
        return (
            f"{row.get('direction')} {row.get('protocol')} connection {row.get('src_ip')} -> "
            f"{row.get('dst_ip')}:{row.get('dst_port')} ({row.get('event_id')})."
        )
    if table == "dns_events":
        return f"DNS query for {row.get('domain')} resolved to {row.get('resolved_ip')} ({row.get('event_id')})."
    return (
        f"{row.get('event_type')} logon type {row.get('logon_type')} for {row.get('user_id')} "
        f"from {row.get('src_ip')} ({row.get('event_id')})."
    )


def _alert_id(rule_id: str, first_record: str) -> str:
    digest = hashlib.sha1(f"{rule_id}|{first_record}".encode()).hexdigest()[:12]
    return f"al-{digest}"


def generate_alerts(
    backend: QueryBackend,
    rules: Sequence[SigmaRule],
    *,
    group_window_s: int = 0,
    min_level: str = "informational",
) -> list[Alert]:
    """Evaluate rules over every row and return alerts sorted by time.

    With ``group_window_s > 0``, consecutive hits of the same rule on the same
    host and user within that many seconds of the previous hit merge into one
    alert, as most SIEMs do to reduce duplicate work.
    """
    floor = _LEVEL_ORDER.get(min_level, 0)
    rows_by_table = {t: iter_rows(backend, t) for t in EVENT_TABLES}
    views = EventViewBuilder(rows_by_table.get("process_events", []))

    alerts: list[Alert] = []
    for rule in rules:
        if _LEVEL_ORDER.get(rule.level, 2) < floor:
            continue
        table = rule.target_table
        predicate = compile_rule(rule)
        open_groups: dict[tuple[Any, Any], Alert] = {}
        for row in rows_by_table.get(table, []):
            if not predicate(views.view(table, row)):
                continue
            ts = str(row["timestamp_utc"])
            key = (row.get("host_id"), row.get("user_id"))
            current = open_groups.get(key)
            if (
                current is not None
                and group_window_s > 0
                and (_parse(ts) - _parse(current.last_seen_utc)).total_seconds() <= group_window_s
            ):
                current.source_record_ids.append(str(row["event_id"]))
                current.last_seen_utc = ts
                continue
            alert = Alert(
                alert_id=_alert_id(rule.id, str(row["event_id"])),
                rule_id=rule.id,
                rule_title=rule.title,
                level=rule.level,
                techniques=rule.techniques,
                timestamp_utc=ts,
                last_seen_utc=ts,
                host_id=row.get("host_id"),
                user_id=row.get("user_id"),
                source_table=table,
                source_record_ids=[str(row["event_id"])],
                scenario_id=row.get("scenario_id"),
                environment_id=row.get("environment_id"),
                summary=_summary(table, row),
                src_ip=row.get("src_ip"),
                process_name=row.get("process_name"),
                command_line=row.get("command_line"),
            )
            open_groups[key] = alert
            alerts.append(alert)
    alerts.sort(key=lambda a: (a.timestamp_utc, a.rule_id, a.alert_id))
    return alerts


def write_alerts_jsonl(alerts: Iterable[Alert], path: str | Path) -> int:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with out.open("w", encoding="utf-8") as fh:
        for a in alerts:
            fh.write(a.model_dump_json() + "\n")
            n += 1
    return n


def read_alerts_jsonl(path: str | Path) -> Iterator[Alert]:
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            yield Alert.model_validate_json(line)
