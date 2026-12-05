"""Analyst study: counterbalanced packets and analysis of the responses.

Design (within-subjects crossover). Alerts are split into two matched blocks,
A and B. Each participant triages one block **with** SleuthSOC reports and the
other **without**, and the order is rotated, giving four sequences::

    1: A with,    B without        3: B with,    A without
    2: A without, B with           4: B without, A with

so that block difficulty, learning and fatigue do not favour one condition.
Participants are assigned to sequences in rotation. See docs/analyst_study.md
for the protocol, consent and data handling.
"""
from __future__ import annotations

import csv
import json
import random
import shutil
import statistics
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

SEQUENCES = [
    [("A", True), ("B", False)],
    [("A", False), ("B", True)],
    [("B", True), ("A", False)],
    [("B", False), ("A", True)],
]
RESPONSE_COLUMNS = [
    "participant",
    "order",
    "alert_id",
    "condition",
    "start_utc",
    "end_utc",
    "disposition",
    "confidence_1to5",
    "trust_in_report_1to5",
    "notes",
]


def split_blocks(alert_ids: Sequence[str], labels: Mapping[str, str], *, seed: int = 0) -> dict[str, list[str]]:
    """Two blocks with the same mix of labels (stratified, seeded)."""
    rng = random.Random(seed)
    blocks: dict[str, list[str]] = {"A": [], "B": []}
    by_label: dict[str, list[str]] = {}
    for aid in alert_ids:
        by_label.setdefault(labels.get(aid, "unknown"), []).append(aid)
    turn = 0
    for _label, ids in sorted(by_label.items()):
        ids = sorted(ids)
        rng.shuffle(ids)
        for aid in ids:
            blocks["A" if turn % 2 == 0 else "B"].append(aid)
            turn += 1
    return blocks


def make_study_plan(
    alert_ids: Sequence[str], labels: Mapping[str, str], participants: Sequence[str], *, seed: int = 0
) -> dict[str, Any]:
    blocks = split_blocks(alert_ids, labels, seed=seed)
    rng = random.Random(seed + 1)
    plan: dict[str, Any] = {"seed": seed, "blocks": blocks, "participants": {}}
    for idx, pid in enumerate(participants):
        sequence = SEQUENCES[idx % len(SEQUENCES)]
        items = []
        for block, with_tool in sequence:
            ids = list(blocks[block])
            rng.shuffle(ids)  # item order within a block is randomised per participant
            items += [{"alert_id": a, "block": block, "condition": "with_report" if with_tool else "without_report"} for a in ids]
        plan["participants"][pid] = {"sequence": idx % len(SEQUENCES) + 1, "items": items}
    return plan


def write_packets(plan: dict[str, Any], cases_dir: str | Path, out_dir: str | Path, *, alerts: Mapping[str, dict[str, Any]]) -> Path:
    """One folder per participant: the alert list, reports only for 'with_report' items, a response sheet.

    The labels are never written into a packet.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "plan.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    for pid, part in plan["participants"].items():
        pdir = out / pid
        (pdir / "reports").mkdir(parents=True, exist_ok=True)
        lines = [f"# Triage packet for {pid}", "", "Work through the alerts in this order. Record start and end times.", ""]
        for n, item in enumerate(part["items"], start=1):
            a = alerts.get(item["alert_id"], {})
            with_report = item["condition"] == "with_report"
            lines.append(
                f"{n}. `{item['alert_id']}`: {a.get('rule_title', '')} on {a.get('host_id', '?')} at "
                f"{a.get('timestamp_utc', '?')}" + (" (SleuthSOC report: reports/" + item["alert_id"] + ".md)" if with_report else "")
            )
            if with_report:
                src = Path(cases_dir) / item["alert_id"] / "report.md"
                if src.exists():
                    shutil.copyfile(src, pdir / "reports" / f"{item['alert_id']}.md")
        (pdir / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        with (pdir / "responses.csv").open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=RESPONSE_COLUMNS)
            writer.writeheader()
            for n, item in enumerate(part["items"], start=1):
                writer.writerow({"participant": pid, "order": n, "alert_id": item["alert_id"], "condition": item["condition"]})
    return out


def _minutes(start: str, end: str) -> float | None:
    from datetime import datetime

    try:
        s = datetime.fromisoformat(start.replace("Z", "+00:00"))
        e = datetime.fromisoformat(end.replace("Z", "+00:00"))
    except ValueError:
        return None
    return round((e - s).total_seconds() / 60.0, 2)


def analyse_responses(response_files: Sequence[str | Path], labels: Mapping[str, str]) -> dict[str, Any]:
    """Time to verdict and accuracy with vs without reports, overall and paired per participant."""
    rows = []
    for path in response_files:
        with Path(path).open(encoding="utf-8", newline="") as fh:
            rows += [r for r in csv.DictReader(fh) if (r.get("disposition") or "").strip()]

    def correct(r: dict[str, str]) -> bool | None:
        truth = labels.get(r["alert_id"])
        if truth is None or truth == "unscored":
            return None
        said = r["disposition"].strip().lower()
        if truth in ("malicious", "benign"):
            return (said == "true_positive") == (truth == "malicious")
        return said == truth

    out: dict[str, Any] = {"n_responses": len(rows), "conditions": {}, "per_participant": {}}
    for cond in ("with_report", "without_report"):
        rs = [r for r in rows if r["condition"] == cond]
        mins = [m for m in (_minutes(r["start_utc"], r["end_utc"]) for r in rs) if m is not None]
        scored = [c for c in (correct(r) for r in rs) if c is not None]
        missed = [r for r in rs if labels.get(r["alert_id"]) == "malicious" and r["disposition"].strip().lower() in
                  ("benign_true_positive", "false_positive")]
        trust = [float(r["trust_in_report_1to5"]) for r in rs if (r.get("trust_in_report_1to5") or "").strip()]
        out["conditions"][cond] = {
            "n": len(rs),
            "minutes_median": statistics.median(mins) if mins else None,
            "accuracy": round(sum(scored) / len(scored), 4) if scored else None,
            "missed_malicious": len(missed),
            "trust_median": statistics.median(trust) if trust else None,
        }
    for pid in sorted({r["participant"] for r in rows}):
        med = {}
        for cond in ("with_report", "without_report"):
            mins = [m for m in (_minutes(r["start_utc"], r["end_utc"]) for r in rows if r["participant"] == pid and r["condition"] == cond) if m is not None]
            med[cond] = statistics.median(mins) if mins else None
        diff = None if None in med.values() else round(med["without_report"] - med["with_report"], 2)
        out["per_participant"][pid] = {**med, "minutes_saved_median": diff}
    out["note"] = (
        "With 3-5 participants, report medians, per-participant differences and every error; "
        "do not claim statistical significance."
    )
    return out
