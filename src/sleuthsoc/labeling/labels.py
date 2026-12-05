"""Turn an emulation run log into event-level and alert-level labels.

Labelling rules (applied per run, then merged with malicious > unscored > benign):

* **malicious** - a process whose command line carries the run's ``marker``
  (or whose GUID is listed in ``process_guids``), every descendant of such a
  process, network and DNS events owned by those processes, and logons on the
  run's hosts from ``attacker_ips`` or ``attacker_accounts``. Only events inside
  the run window (plus ``slack_s``) count.
* **unscored** - any other event on the run's hosts inside the run window. It
  may be benign background activity or an attack side effect we cannot link,
  so it is excluded from scoring instead of guessed.
* **benign** - everything else. This relies on the lab running only the
  scripted benign workload outside emulation windows; state that assumption
  in the dataset's datasheet.
"""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from sleuthsoc.detection.alerts import Alert, iter_rows
from sleuthsoc.labeling.runlog import EmulationRun
from sleuthsoc.tools.backend import EVENT_TABLES, QueryBackend

Label = Literal["malicious", "unscored", "benign"]
_RANK = {"benign": 0, "unscored": 1, "malicious": 2}


class EventLabel(BaseModel):
    event_id: str
    source_table: str
    label: Label
    reason: str = ""
    run_ids: list[str] = Field(default_factory=list)
    technique_ids: list[str] = Field(default_factory=list)


class AlertLabel(BaseModel):
    alert_id: str
    rule_id: str
    disposition: Label
    malicious_record_ids: list[str] = Field(default_factory=list)
    run_ids: list[str] = Field(default_factory=list)
    technique_ids: list[str] = Field(default_factory=list)


def _host_key(host: Any) -> str:
    """Compare hosts case-insensitively by short name: WS01 == ws01.lab.local."""
    return str(host or "").split(".")[0].lower()


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _account_key(name: Any) -> str:
    """'LAB\\\\eve', 'eve@lab.local' and 'eve' all compare as 'eve'."""
    text = str(name or "").lower()
    text = text.split("\\")[-1]
    return text.split("@")[0]


def _merge(
    labels: dict[str, EventLabel], event_id: str, table: str, label: Label, reason: str, run: EmulationRun
) -> None:
    current = labels.get(event_id)
    if current is None or _RANK[label] > _RANK[current.label]:
        labels[event_id] = EventLabel(
            event_id=event_id,
            source_table=table,
            label=label,
            reason=reason,
            run_ids=[run.run_id],
            technique_ids=[run.technique_id] if run.technique_id else [],
        )
    elif _RANK[label] == _RANK[current.label]:
        if run.run_id not in current.run_ids:
            current.run_ids.append(run.run_id)
        if run.technique_id and run.technique_id not in current.technique_ids:
            current.technique_ids.append(run.technique_id)


def label_events(
    rows_by_table: Mapping[str, Sequence[dict[str, Any]]],
    runs: Iterable[EmulationRun],
    *,
    slack_s: int = 60,
) -> dict[str, EventLabel]:
    """Label every event in ``rows_by_table``; returns ``{event_id: EventLabel}``."""
    labels: dict[str, EventLabel] = {}
    procs = list(rows_by_table.get("process_events", []))
    children: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in procs:
        parent = row.get("parent_process_guid")
        if parent:
            children.setdefault((_host_key(row.get("host_id")), str(parent)), []).append(row)

    for run in runs:
        hosts = {_host_key(h) for h in run.hosts}
        start = _ts(run.start_utc) - timedelta(seconds=slack_s)
        end = _ts(run.end_utc) + timedelta(seconds=slack_s)
        attacker_ips = set(run.attacker_ips)
        attacker_accounts = {_account_key(a) for a in run.attacker_accounts}

        def in_scope(row: dict[str, Any], _h=hosts, _s=start, _e=end) -> bool:
            return _host_key(row.get("host_id")) in _h and _s <= _ts(row["timestamp_utc"]) <= _e

        # 1. Root attack processes, then descendants (by host + parent GUID).
        malicious_guids: set[tuple[str, str]] = set()
        for row in procs:
            if not in_scope(row):
                continue
            cmd = str(row.get("command_line") or "")
            guid = str(row.get("process_guid") or "")
            if (run.marker and run.marker in cmd) or guid in run.process_guids:
                malicious_guids.add((_host_key(row.get("host_id")), guid))
        frontier = list(malicious_guids)
        while frontier:
            parent_key = frontier.pop()
            for child in children.get(parent_key, []):
                key = (_host_key(child.get("host_id")), str(child.get("process_guid") or ""))
                if key not in malicious_guids and in_scope(child):
                    malicious_guids.add(key)
                    frontier.append(key)

        for table in EVENT_TABLES:
            for row in rows_by_table.get(table, []):
                if not in_scope(row):
                    continue
                eid = str(row["event_id"])
                host = _host_key(row.get("host_id"))
                guid = str(row.get("process_guid") or "")
                if table in ("process_events", "network_events", "dns_events") and (host, guid) in malicious_guids:
                    _merge(labels, eid, table, "malicious", "descends from the emulation marker process", run)
                elif table == "auth_events" and (
                    (row.get("src_ip") and row.get("src_ip") in attacker_ips)
                    or (row.get("user_id") and _account_key(row.get("user_id")) in attacker_accounts)
                ):
                    _merge(labels, eid, table, "malicious", "logon from attacker IP or account", run)
                else:
                    _merge(labels, eid, table, "unscored", "inside an emulation window but not linked", run)

    for table in EVENT_TABLES:
        for row in rows_by_table.get(table, []):
            eid = str(row["event_id"])
            if eid not in labels:
                labels[eid] = EventLabel(event_id=eid, source_table=table, label="benign")
    return labels


def label_events_from_backend(
    backend: QueryBackend, runs: Iterable[EmulationRun], *, slack_s: int = 60
) -> dict[str, EventLabel]:
    rows = {t: iter_rows(backend, t) for t in EVENT_TABLES}
    return label_events(rows, runs, slack_s=slack_s)


def label_alerts(alerts: Iterable[Alert], event_labels: Mapping[str, EventLabel]) -> list[AlertLabel]:
    """An alert is malicious if any trigger event is; unscored if any is unscored."""
    out: list[AlertLabel] = []
    for alert in alerts:
        labs = [event_labels[r] for r in alert.source_record_ids if r in event_labels]
        malicious = [lab for lab in labs if lab.label == "malicious"]
        if malicious:
            disposition: Label = "malicious"
        elif any(lab.label == "unscored" for lab in labs) or not labs:
            disposition = "unscored"
        else:
            disposition = "benign"
        run_ids = sorted({r for lab in malicious for r in lab.run_ids})
        techniques = sorted({t for lab in malicious for t in lab.technique_ids})
        out.append(
            AlertLabel(
                alert_id=alert.alert_id,
                rule_id=alert.rule_id,
                disposition=disposition,
                malicious_record_ids=[lab.event_id for lab in malicious],
                run_ids=run_ids,
                technique_ids=techniques,
            )
        )
    return out


def write_jsonl(items: Iterable[BaseModel], path: str | Path) -> int:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with out.open("w", encoding="utf-8") as fh:
        for item in items:
            fh.write(item.model_dump_json() + "\n")
            n += 1
    return n


def read_alert_labels(path: str | Path) -> list[AlertLabel]:
    return [
        AlertLabel.model_validate_json(line)
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def alert_ground_truth(
    alert: Alert,
    label: AlertLabel,
    event_labels: Mapping[str, EventLabel],
    *,
    provenance: str,
    label_source: str,
    split: str = "dev",
    campaign_id: str | None = None,
    license_text: str = "See dataset datasheet",
) -> dict[str, Any]:
    """Ground-truth JSON (GroundTruthScenario shape) for investigating one alert."""
    start, end = alert.investigation_window()
    malicious_in_window = sorted(
        eid
        for eid, lab in event_labels.items()
        if lab.label == "malicious" and (set(lab.run_ids) & set(label.run_ids))
    )
    unscored = sorted(
        eid for eid, lab in event_labels.items() if lab.label == "unscored" and (set(lab.run_ids) & set(label.run_ids))
    )
    return {
        "scenario_id": alert.alert_id,
        "title": f"{alert.rule_title} on {alert.host_id}",
        "split": split,
        "task_type": "seeded" if label.disposition == "malicious" else "benign",
        "campaign_id": campaign_id,
        "provenance": provenance,
        "label_source": label_source,
        "source": f"alert {alert.alert_id} from rule {alert.rule_id}",
        "license": license_text,
        "seed_alert": alert.seed_alert_text(),
        "time_window_utc": [start, end],
        "malicious_event_ids": malicious_in_window,
        "key_entities": [e for e in (f"host:{alert.host_id}" if alert.host_id else None,
                                     f"user:{alert.user_id}" if alert.user_id else None) if e],
        "expected_edges": [],
        "mitre_techniques": label.technique_ids,
        "unscored_notes": [f"{len(unscored)} events in the run window are unscored."] if unscored else [],
        "disposition": label.disposition,
    }


def sigma_derived_ground_truth(
    scenario_id: str,
    alerts: Iterable[Alert],
    *,
    min_level: str = "medium",
    time_window: tuple[str, str],
    seed_alert: str,
    source: str,
    license_text: str,
    split: str = "dev",
    campaign_id: str | None = None,
) -> dict[str, Any]:
    """Rule-derived labels for public datasets that ship without event-level truth.

    These labels only say "a detection rule considered this suspicious". They
    measure agreement with the rules, not true maliciousness; report them as
    such and never mix them with emulation-log labels in one table.
    """
    order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    floor = order[min_level]
    chosen = [a for a in alerts if order.get(a.level, 2) >= floor]
    ids = sorted({r for a in chosen for r in a.source_record_ids})
    techniques = sorted({t for a in chosen for t in a.techniques})
    return {
        "scenario_id": scenario_id,
        "title": f"Sigma-derived labels for {scenario_id}",
        "split": split,
        "task_type": "open_ended",
        "campaign_id": campaign_id,
        "provenance": "public",
        "label_source": f"sigma-derived(min_level={min_level})",
        "source": source,
        "license": license_text,
        "seed_alert": seed_alert,
        "time_window_utc": list(time_window),
        "malicious_event_ids": ids,
        "key_entities": [],
        "expected_edges": [],
        "mitre_techniques": techniques,
        "unscored_notes": ["Labels come from detection rules, not from an attack log."],
    }


def dump_json(obj: Any, path: str | Path) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
