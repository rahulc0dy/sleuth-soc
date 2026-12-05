"""Shadow mode: compare SleuthSOC's verdicts with how analysts actually closed the same alerts.

In shadow mode the poller investigates live alerts and writes verdicts to
``cases/``, but analysts triage exactly as before and never see them (or see
them only after closing). Afterwards, export the analysts' close reasons as a
CSV and run :func:`agreement_report`.

Analyst CSV columns (header required)::

    alert_id            SleuthSOC alert ID, or the SIEM's own ID (matched to external_id)
    disposition         true_positive | benign_true_positive | false_positive | undetermined
    closed_utc          when the analyst closed it (optional)
    analyst             pseudonymous analyst ID (optional; never real names in a shared report)
    minutes_spent       analyst triage time (optional)

The analyst's close reason is treated as the reference, while remembering
that analysts also make mistakes. Disagreements are listed for review rather
than scored as the agent's errors automatically.
"""
from __future__ import annotations

import csv
import json
import statistics
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from sleuthsoc.labeling.agreement import cohen_kappa

BENIGN = {"benign_true_positive", "false_positive"}
VALID = {"true_positive", "benign_true_positive", "false_positive", "undetermined"}


class AnalystClose(BaseModel):
    alert_id: str
    disposition: str
    closed_utc: str | None = None
    analyst: str | None = None
    minutes_spent: float | None = None


def read_analyst_csv(path: str | Path) -> list[AnalystClose]:
    rows = []
    with Path(path).open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            disp = (row.get("disposition") or "").strip().lower()
            if disp not in VALID:
                raise ValueError(f"Row for {row.get('alert_id')!r}: disposition {disp!r} is not one of {sorted(VALID)}")
            minutes = (row.get("minutes_spent") or "").strip()
            rows.append(
                AnalystClose(
                    alert_id=(row.get("alert_id") or "").strip(),
                    disposition=disp,
                    closed_utc=(row.get("closed_utc") or "").strip() or None,
                    analyst=(row.get("analyst") or "").strip() or None,
                    minutes_spent=float(minutes) if minutes else None,
                )
            )
    return rows


def load_verdicts(cases_dir: str | Path) -> list[dict[str, Any]]:
    out = []
    for vpath in sorted(Path(cases_dir).glob("*/verdict.json")):
        verdict = json.loads(vpath.read_text(encoding="utf-8"))
        alert_path = vpath.parent / "alert.json"
        alert = json.loads(alert_path.read_text(encoding="utf-8")) if alert_path.exists() else {}
        verdict["_external_id"] = alert.get("external_id")
        verdict["_rule_title"] = alert.get("rule_title")
        out.append(verdict)
    return out


def _binary(disposition: str) -> str:
    if disposition == "true_positive":
        return "malicious"
    if disposition in BENIGN:
        return "benign"
    return "undetermined"


def agreement_report(verdicts: list[dict[str, Any]], closes: list[AnalystClose]) -> dict[str, Any]:
    by_id: dict[str, dict[str, Any]] = {}
    for v in verdicts:
        by_id[v["alert_id"]] = v
        if v.get("_external_id"):
            by_id[str(v["_external_id"])] = v
    pairs = [(c, by_id[c.alert_id]) for c in closes if c.alert_id in by_id]
    unmatched = [c.alert_id for c in closes if c.alert_id not in by_id]
    investigated = [(c, v) for c, v in pairs if v.get("status") == "investigated"]

    agent_3 = {c.alert_id: v["disposition"] for c, v in investigated}
    human_3 = {c.alert_id: c.disposition for c, _ in investigated}
    agent_2 = {k: _binary(d) for k, d in agent_3.items()}
    human_2 = {k: _binary(d) for k, d in human_3.items()}
    kappa3 = cohen_kappa(agent_3, human_3)
    kappa2 = cohen_kappa(agent_2, human_2)

    # The failure a SOC cannot accept: analyst says malicious, agent says benign and did not escalate.
    missed = [
        {"alert_id": c.alert_id, "agent": v["disposition"], "analyst": c.disposition, "rule": v.get("_rule_title")}
        for c, v in investigated
        if c.disposition == "true_positive" and v["disposition"] in BENIGN and not v.get("escalate")
    ]
    disagreements = [
        {"alert_id": c.alert_id, "agent": v["disposition"], "escalate": v.get("escalate"), "analyst": c.disposition,
         "rule": v.get("_rule_title")}
        for c, v in investigated
        if _binary(v["disposition"]) != _binary(c.disposition)
    ]
    analyst_true_pos = sum(c.disposition == "true_positive" for c, _ in investigated)
    benign_agreed_no_escalation = sum(
        c.disposition in BENIGN and v["disposition"] in BENIGN and not v.get("escalate") for c, v in investigated
    )
    analyst_benign = sum(c.disposition in BENIGN for c, _ in investigated)
    minutes = [c.minutes_spent for c, _ in pairs if c.minutes_spent is not None]
    agent_seconds = [float(v.get("elapsed_seconds") or 0.0) for _, v in investigated]
    closed = sorted(c.closed_utc for c, _ in pairs if c.closed_utc)
    return {
        "alerts_closed_by_analysts": len(closes),
        "matched_to_verdicts": len(pairs),
        "unmatched_alert_ids": unmatched[:50],
        "not_investigated": sum(v.get("status") != "investigated" for _, v in pairs),
        "period": [closed[0], closed[-1]] if closed else None,
        "agreement_3way": kappa3.observed_agreement if kappa3.n_items else None,
        "kappa_3way": kappa3.cohen_kappa,
        "agreement_binary": kappa2.observed_agreement if kappa2.n_items else None,
        "kappa_binary": kappa2.cohen_kappa,
        "confusion_3way": kappa3.confusion,
        "analyst_true_positives": analyst_true_pos,
        "missed_true_positives": len(missed),
        "missed": missed,
        "benign_agreed_without_escalation": benign_agreed_no_escalation,
        "analyst_benign": analyst_benign,
        "escalation_rate": round(sum(bool(v.get("escalate")) for _, v in investigated) / len(investigated), 4)
        if investigated
        else None,
        "analyst_minutes_median": statistics.median(minutes) if minutes else None,
        "agent_seconds_median": round(statistics.median(agent_seconds), 1) if agent_seconds else None,
        "disagreements": disagreements[:200],
    }


def render_agreement_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Shadow-mode agreement",
        "",
        f"- Alerts closed by analysts: {report['alerts_closed_by_analysts']} "
        f"(matched to a SleuthSOC verdict: {report['matched_to_verdicts']}; not investigated: {report['not_investigated']})",
        f"- Period: {report['period'][0]} to {report['period'][1]}" if report.get("period") else "- Period: n/a",
        f"- Agreement, three-way: {report['agreement_3way']} (Cohen's kappa {report['kappa_3way']})",
        f"- Agreement, malicious vs benign: {report['agreement_binary']} (Cohen's kappa {report['kappa_binary']})",
        f"- **Analyst true positives the agent called benign without escalating: "
        f"{report['missed_true_positives']} of {report['analyst_true_positives']}**",
        f"- Benign alerts where the agent agreed and did not escalate: "
        f"{report['benign_agreed_without_escalation']} of {report['analyst_benign']}",
        f"- Agent escalation rate: {report['escalation_rate']}",
        f"- Median analyst minutes per alert: {report['analyst_minutes_median']}; "
        f"median agent seconds: {report['agent_seconds_median']}",
        "",
        "Analysts' close reasons are the reference here, but analysts also make mistakes. "
        "Review each disagreement before calling it an agent error.",
        "",
        "## Disagreements",
        "",
        "| Alert | Rule | Agent | Escalated | Analyst |",
        "|---|---|---|---|---|",
    ]
    for d in report["disagreements"]:
        lines.append(f"| `{d['alert_id']}` | {d.get('rule') or ''} | {d['agent']} | {d['escalate']} | {d['analyst']} |")
    if not report["disagreements"]:
        lines.append("| none | | | | |")
    return "\n".join(lines) + "\n"
