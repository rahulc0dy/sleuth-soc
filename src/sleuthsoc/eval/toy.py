"""Build a labelled alert dataset from the bundled synthetic toy scenarios.

For regression tests and the CI evaluation smoke job only. The labels are the
hand-written ``malicious_event_ids`` in ``data/ground_truth``, so any number
computed on this set measures whether the pipeline works, not how well
SleuthSOC investigates. Its provenance is ``synthetic`` and the evaluation
report says so.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from sleuthsoc.detection.alerts import generate_alerts, write_alerts_jsonl
from sleuthsoc.detection.sigma import load_rules
from sleuthsoc.ingest.pipeline import build_telemetry_db, load_ground_truth
from sleuthsoc.ingest.splits import load_split_config
from sleuthsoc.labeling.labels import AlertLabel, EventLabel, write_jsonl
from sleuthsoc.tools.backend import SQLiteBackend


def build_toy_dataset(
    out_dir: str | Path,
    *,
    curated_dir: str | Path = "data/curated",
    ground_truth_dir: str | Path = "data/ground_truth",
    rules_dir: str | Path = "rules/sigma",
    splits_path: str | Path = "data/splits.json",
    context_dir: str | Path | None = "data/context",
) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    db = build_telemetry_db(out / "telemetry.db", curated_dir=curated_dir)
    alerts = generate_alerts(SQLiteBackend(db), load_rules(rules_dir))
    write_alerts_jsonl(alerts, out / "alerts.jsonl")

    malicious: dict[str, str] = {}
    for gt_path in sorted(Path(ground_truth_dir).glob("*.json")):
        gt = load_ground_truth(gt_path)
        for eid in gt.malicious_event_ids:
            malicious[eid] = gt.scenario_id
    backend = SQLiteBackend(db)
    event_labels = []
    for eid, scenario in sorted(malicious.items()):
        found = backend.find_record(eid)
        if found:
            event_labels.append(EventLabel(event_id=eid, source_table=found[0], label="malicious", run_ids=[scenario]))
    write_jsonl(event_labels, out / "event_labels.jsonl")

    splits = load_split_config(splits_path) if Path(splits_path).exists() else None
    labels, campaigns = [], {}
    for alert in alerts:
        hits = [r for r in alert.source_record_ids if r in malicious]
        labels.append(
            AlertLabel(
                alert_id=alert.alert_id,
                rule_id=alert.rule_id,
                disposition="malicious" if hits else "benign",
                malicious_record_ids=hits,
                run_ids=sorted({malicious[r] for r in hits}),
            )
        )
        scenario = alert.scenario_id or "unknown"
        campaigns[alert.alert_id] = (splits.campaign_of(scenario) if splits else None) or f"toy-{scenario}"
    write_jsonl(labels, out / "alert_labels.jsonl")
    (out / "alert_campaigns.json").write_text(json.dumps(campaigns, indent=2), encoding="utf-8")
    (out / "summary.json").write_text(
        json.dumps({"campaign_id": "toy", "provenance": "synthetic", "alerts": len(alerts)}, indent=2), encoding="utf-8"
    )
    if context_dir and Path(context_dir).is_dir():
        shutil.copytree(context_dir, out / "context", dirs_exist_ok=True)
    return out
