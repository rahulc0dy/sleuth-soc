"""Build a labelled lab dataset: raw exports + run log + rules -> DB, alerts, labels.

Output layout (``out_dir``)::

    telemetry.db               canonical telemetry, read-only for the agent
    telemetry.db.ingest.json   what was kept, skipped, or failed during ingest
    alerts.jsonl               one Alert per rule hit (optionally grouped)
    event_labels.jsonl         malicious / unscored / benign per event
    alert_labels.jsonl         disposition per alert
    ground_truth/<alert>.json  per-alert ground truth for scored alerts
    summary.json               counts, per-rule precision, per-run coverage
    DATASHEET.md               pre-filled datasheet; finish the human sections
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from sleuthsoc.detection.alerts import generate_alerts, write_alerts_jsonl
from sleuthsoc.detection.sigma import load_rules
from sleuthsoc.ingest.pipeline import build_telemetry_db
from sleuthsoc.labeling.labels import (
    alert_ground_truth,
    dump_json,
    label_alerts,
    label_events_from_backend,
    write_jsonl,
)
from sleuthsoc.labeling.runlog import load_run_log
from sleuthsoc.tools.backend import SQLiteBackend

_DATASHEET_TEMPLATE = Path(__file__).resolve().parents[3] / "lab" / "DATASHEET_TEMPLATE.md"


def build_lab_dataset(
    *,
    raw_dir: str | Path,
    run_log: str | Path,
    rules_dir: str | Path,
    out_dir: str | Path,
    campaign_id: str,
    split: str = "dev",
    slack_s: int = 60,
    group_window_s: int = 300,
    license_text: str = "See DATASHEET.md",
) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    runs = load_run_log(run_log)
    foreign = sorted({r.campaign_id for r in runs} - {campaign_id})
    if foreign:
        raise ValueError(
            f"Run log contains runs for other campaigns {foreign}; build one campaign at a time."
        )

    db_path = build_telemetry_db(out / "telemetry.db", curated_dir=out / "_no_curated", raw_dir=raw_dir)
    backend = SQLiteBackend(db_path)

    rules = load_rules(rules_dir)
    alerts = generate_alerts(backend, rules, group_window_s=group_window_s)
    event_labels = label_events_from_backend(backend, runs, slack_s=slack_s)
    alert_labels = label_alerts(alerts, event_labels)

    write_alerts_jsonl(alerts, out / "alerts.jsonl")
    write_jsonl(sorted(event_labels.values(), key=lambda e: e.event_id), out / "event_labels.jsonl")
    write_jsonl(alert_labels, out / "alert_labels.jsonl")

    gt_dir = out / "ground_truth"
    gt_dir.mkdir(exist_ok=True)
    label_by_id = {lab.alert_id: lab for lab in alert_labels}
    written_gt = 0
    for alert in alerts:
        lab = label_by_id[alert.alert_id]
        if lab.disposition == "unscored":
            continue
        gt = alert_ground_truth(
            alert,
            lab,
            event_labels,
            provenance="lab",
            label_source="emulation-run-log",
            split=split,
            campaign_id=campaign_id,
            license_text=license_text,
        )
        dump_json(gt, gt_dir / f"{alert.alert_id}.json")
        written_gt += 1

    summary = _summarise(
        campaign_id=campaign_id,
        runs=runs,
        alerts=alerts,
        alert_labels=alert_labels,
        event_labels=event_labels,
        written_gt=written_gt,
        ingest_report=json.loads((out / "telemetry.db.ingest.json").read_text(encoding="utf-8")),
    )
    dump_json(summary, out / "summary.json")
    _write_datasheet(out / "DATASHEET.md", summary)
    return summary


def _summarise(*, campaign_id, runs, alerts, alert_labels, event_labels, written_gt, ingest_report):
    event_counts = Counter(lab.label for lab in event_labels.values())
    disp_counts = Counter(lab.disposition for lab in alert_labels)

    per_rule: dict[str, Counter] = {}
    for alert, lab in zip(alerts, alert_labels, strict=True):
        per_rule.setdefault(alert.rule_id, Counter())[lab.disposition] += 1
    rule_rows = {}
    for rule_id, c in sorted(per_rule.items()):
        scored = c["malicious"] + c["benign"]
        rule_rows[rule_id] = {
            "alerts": sum(c.values()),
            "malicious": c["malicious"],
            "benign": c["benign"],
            "unscored": c["unscored"],
            "precision_on_scored": round(c["malicious"] / scored, 4) if scored else None,
        }

    detected_runs = {r for lab in alert_labels for r in lab.run_ids}
    run_rows = []
    for run in runs:
        linked = sum(1 for lab in event_labels.values() if lab.label == "malicious" and run.run_id in lab.run_ids)
        run_rows.append(
            {
                "run_id": run.run_id,
                "technique_id": run.technique_id,
                "hosts": run.hosts,
                "malicious_events_linked": linked,
                "detected_by_any_alert": run.run_id in detected_runs,
                "warning": (
                    "No events linked to this run. Check the marker, Sysmon config, and log export."
                    if linked == 0
                    else None
                ),
            }
        )

    raw_files = ingest_report.get("raw_files", [])
    return {
        "campaign_id": campaign_id,
        "events": {"total": sum(event_counts.values()), **dict(event_counts)},
        "alerts": {"total": len(alerts), **dict(disp_counts)},
        "ground_truth_files": written_gt,
        "rules": rule_rows,
        "runs": run_rows,
        "runs_detected": sum(1 for r in run_rows if r["detected_by_any_alert"]),
        "runs_total": len(run_rows),
        "ingest": {
            "files": len(raw_files),
            "records_seen": sum(f.get("records_seen", 0) for f in raw_files),
            "records_kept": sum(f.get("records_kept", 0) for f in raw_files),
            "records_failed": sum(f.get("records_failed", 0) for f in raw_files),
            "records_skipped_unsupported": sum(f.get("records_skipped_unsupported", 0) for f in raw_files),
        },
    }


def _write_datasheet(path: Path, summary: dict[str, Any]) -> None:
    template = (
        _DATASHEET_TEMPLATE.read_text(encoding="utf-8")
        if _DATASHEET_TEMPLATE.exists()
        else "# Datasheet\n\n{{AUTO_SUMMARY}}\n"
    )
    auto = [
        f"- Campaign: `{summary['campaign_id']}`",
        (
            f"- Events: {summary['events']['total']} "
            f"(malicious {summary['events'].get('malicious', 0)}, "
            f"unscored {summary['events'].get('unscored', 0)}, benign {summary['events'].get('benign', 0)})"
        ),
        (
            f"- Alerts: {summary['alerts']['total']} "
            f"(malicious {summary['alerts'].get('malicious', 0)}, "
            f"benign {summary['alerts'].get('benign', 0)}, unscored {summary['alerts'].get('unscored', 0)})"
        ),
        f"- Emulation runs detected by at least one alert: {summary['runs_detected']} of {summary['runs_total']}",
        (
            f"- Raw records kept: {summary['ingest']['records_kept']} of {summary['ingest']['records_seen']} "
            f"({summary['ingest']['records_failed']} failed, "
            f"{summary['ingest']['records_skipped_unsupported']} unsupported event types)"
        ),
    ]
    path.write_text(template.replace("{{AUTO_SUMMARY}}", "\n".join(auto)), encoding="utf-8")
