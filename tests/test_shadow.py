"""Phase F tooling: shadow-mode agreement and analyst study packets."""
from __future__ import annotations

import csv
import json
from collections import Counter

from sleuthsoc.shadow.agreement import AnalystClose, agreement_report, render_agreement_markdown
from sleuthsoc.shadow.study import analyse_responses, make_study_plan, write_packets


def _v(aid, disp, esc=False, status="investigated", ext=None):
    return {"alert_id": aid, "disposition": disp, "escalate": esc, "status": status, "_external_id": ext,
            "_rule_title": "r", "elapsed_seconds": 30.0}


def test_agreement_report_flags_missed_true_positives():
    verdicts = [
        _v("al-1", "true_positive"),
        _v("al-2", "false_positive", ext="1704.55"),
        _v("al-3", "false_positive"),                 # analyst says TP: missed
        _v("al-4", "benign_true_positive", esc=True),  # analyst says TP, but escalated: not missed
        _v("al-5", "undetermined", status="not_investigated"),
    ]
    closes = [
        AnalystClose(alert_id="al-1", disposition="true_positive", minutes_spent=12, closed_utc="2027-02-01T10:00:00Z"),
        AnalystClose(alert_id="1704.55", disposition="false_positive", minutes_spent=4, closed_utc="2027-02-03T10:00:00Z"),
        AnalystClose(alert_id="al-3", disposition="true_positive"),
        AnalystClose(alert_id="al-4", disposition="true_positive"),
        AnalystClose(alert_id="al-5", disposition="false_positive"),
        AnalystClose(alert_id="unknown", disposition="false_positive"),
    ]
    r = agreement_report(verdicts, closes)
    assert r["matched_to_verdicts"] == 5 and r["unmatched_alert_ids"] == ["unknown"] and r["not_investigated"] == 1
    assert r["missed_true_positives"] == 1 and r["missed"][0]["alert_id"] == "al-3"
    assert r["analyst_true_positives"] == 3
    assert r["agreement_binary"] == 0.5
    assert r["analyst_minutes_median"] == 8 and r["period"] == ["2027-02-01T10:00:00Z", "2027-02-03T10:00:00Z"]
    assert "al-3" in render_agreement_markdown(r)


def test_study_plan_is_counterbalanced(tmp_path):
    ids = [f"al-{i}" for i in range(8)]
    labels = {a: ("malicious" if i < 4 else "benign") for i, a in enumerate(ids)}
    plan = make_study_plan(ids, labels, ["P1", "P2", "P3", "P4"], seed=3)
    blocks = plan["blocks"]
    assert sorted(blocks["A"] + blocks["B"]) == sorted(ids)
    assert Counter(labels[a] for a in blocks["A"]) == Counter(labels[a] for a in blocks["B"])
    first = {pid: (p["items"][0]["block"], p["items"][0]["condition"]) for pid, p in plan["participants"].items()}
    assert len(set(first.values())) == 4  # every sequence used once
    for p in plan["participants"].values():
        conds = Counter(i["condition"] for i in p["items"])
        assert conds["with_report"] == conds["without_report"] == 4

    cases = tmp_path / "cases"
    for a in ids:
        (cases / a).mkdir(parents=True)
        (cases / a / "report.md").write_text(f"report {a}")
    out = write_packets(plan, cases, tmp_path / "study", alerts={a: {"rule_title": "r"} for a in ids})
    p1 = out / "P1"
    with_report = [i["alert_id"] for i in plan["participants"]["P1"]["items"] if i["condition"] == "with_report"]
    assert sorted(x.stem for x in (p1 / "reports").glob("*.md")) == sorted(with_report)
    assert "malicious" not in (p1 / "README.md").read_text()  # labels never reach participants
    assert json.loads((out / "plan.json").read_text())["seed"] == 3


def test_analyse_responses(tmp_path):
    path = tmp_path / "r.csv"
    rows = [
        ("P1", "al-1", "with_report", "2027-01-01T10:00:00Z", "2027-01-01T10:04:00Z", "true_positive", "4"),
        ("P1", "al-2", "without_report", "2027-01-01T10:05:00Z", "2027-01-01T10:15:00Z", "false_positive", ""),
        ("P1", "al-3", "without_report", "2027-01-01T10:16:00Z", "2027-01-01T10:24:00Z", "false_positive", ""),
    ]
    with path.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["participant", "alert_id", "condition", "start_utc", "end_utc", "disposition", "trust_in_report_1to5"])
        w.writerows(rows)
    out = analyse_responses([path], {"al-1": "malicious", "al-2": "benign", "al-3": "malicious"})
    assert out["conditions"]["with_report"]["minutes_median"] == 4.0
    assert out["conditions"]["without_report"]["missed_malicious"] == 1
    assert out["conditions"]["without_report"]["accuracy"] == 0.5
    assert out["per_participant"]["P1"]["minutes_saved_median"] == 5.0
