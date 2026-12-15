"""Alert-level evaluation: does SleuthSOC save analyst time without missing attacks?

Scoring unit is one alert. Labels come from the lab's emulation run log
(``make lab-data``), never from the agent's author:

* ``malicious`` / ``benign`` alerts are scored.
* ``unscored`` alerts (inside an attack window but not linked to it) are
  treated as **ambiguous**: they are excluded from accuracy and missed-attack
  rates, and used only to measure whether the agent escalates when it should.

Optional finer labels (``true_positive`` / ``benign_true_positive`` /
``false_positive``, e.g. from analysts in shadow mode) enable a three-way
disposition accuracy.

Headline metric: the **missed-malicious rate** = malicious alerts the agent
called benign *without* escalating, divided by all malicious alerts. An
escalated alert reaches a human, so it is not missed.

Intervals are bootstrapped by **resampling campaigns**, not alerts, because
alerts from one campaign are correlated. With one campaign the interval is
not meaningful and the report says so.
"""
from __future__ import annotations

import json
import random
import statistics
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sleuthsoc.detection.alerts import Alert, read_alerts_jsonl
from sleuthsoc.labeling.labels import AlertLabel, read_alert_labels
from sleuthsoc.tools.backend import SQLiteBackend

FINE_LABELS = {"true_positive", "benign_true_positive", "false_positive"}
SCORED_LABELS = {"malicious", "benign"} | FINE_LABELS
MALICIOUS_LABELS = {"malicious", "true_positive"}

FAILURE_CATEGORIES = (
    "not_investigated",
    "missed_malicious",
    "false_alarm",
    "needless_escalation",
    "missed_escalation",
    "budget_exhausted",
    "hallucinated_claim",
    "missed_pivot",
    "wrong_scope",
    "wrong_tool",
    "wrong_context",
    "format_error",
)


def _norm_entity(key: str) -> str:
    kind, _, value = key.partition(":")
    value = value.strip().lower()
    if kind in ("host", "user"):
        value = value.split("\\")[-1].split("@")[0]
        if kind == "host":
            value = value.split(".")[0]
    return f"{kind}:{value}"


class AlertDataset(BaseModel):
    """One campaign's alerts, labels and telemetry (the output folder of ``make lab-data``)."""

    root: str
    campaign_id: str
    provenance: str = "lab"
    db_path: str
    alerts: list[Alert]
    labels: dict[str, AlertLabel]
    event_label_index: dict[str, dict[str, Any]] = Field(default_factory=dict)
    context_dir: str | None = None
    # Optional per-alert campaign (when one folder mixes campaigns, as the toy set does).
    alert_campaigns: dict[str, str] = Field(default_factory=dict)

    def campaign_for(self, alert_id: str) -> str:
        return self.alert_campaigns.get(alert_id, self.campaign_id)

    def campaigns(self) -> list[str]:
        return sorted({self.campaign_for(a.alert_id) for a in self.alerts})

    @classmethod
    def load(cls, root: str | Path, *, campaign_id: str | None = None, provenance: str = "lab") -> AlertDataset:
        base = Path(root)
        summary_path = base / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
        cid = campaign_id or summary.get("campaign_id") or base.name
        labels = {lab.alert_id: lab for lab in read_alert_labels(base / "alert_labels.jsonl")}
        index: dict[str, dict[str, Any]] = {}
        ev_path = base / "event_labels.jsonl"
        if ev_path.exists():
            for line in ev_path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    if rec.get("label") == "malicious":
                        index[rec["event_id"]] = rec
        ctx = base / "context"
        camp_path = base / "alert_campaigns.json"
        alert_campaigns = json.loads(camp_path.read_text(encoding="utf-8")) if camp_path.exists() else {}
        provenance = summary.get("provenance", provenance)
        return cls(
            root=str(base),
            campaign_id=cid,
            provenance=provenance,
            db_path=str(base / "telemetry.db"),
            alerts=list(read_alerts_jsonl(base / "alerts.jsonl")),
            labels=labels,
            event_label_index=index,
            context_dir=str(ctx) if ctx.is_dir() else None,
            alert_campaigns=alert_campaigns,
        )

    def label_of(self, alert_id: str) -> str:
        lab = self.labels.get(alert_id)
        return lab.disposition if lab else "unscored"

    def scope_truth(self, alert_id: str, *, max_events: int = 500) -> list[str]:
        """Entities in every malicious event of the runs this alert belongs to."""
        lab = self.labels.get(alert_id)
        if lab is None or lab.disposition not in MALICIOUS_LABELS:
            return []
        runs = set(lab.run_ids)
        backend = SQLiteBackend(self.db_path)
        keys: set[str] = set()
        events = [e for e in self.event_label_index.values() if runs & set(e.get("run_ids") or [])][:max_events]
        for ev in events:
            row = backend.get_record(ev["source_table"], ev["event_id"])
            if row is None:
                continue
            if row.get("host_id"):
                keys.add(f"host:{row['host_id']}")
            if row.get("user_id"):
                keys.add(f"user:{row['user_id']}")
            if ev["source_table"] == "auth_events" and row.get("src_ip"):
                keys.add(f"ip:{row['src_ip']}")
            if row.get("domain"):
                keys.add(f"domain:{row['domain']}")
        return sorted(keys)

    def malicious_record_ids(self, alert_id: str) -> list[str]:
        lab = self.labels.get(alert_id)
        if lab is None:
            return []
        runs = set(lab.run_ids)
        return sorted(e for e, rec in self.event_label_index.items() if runs & set(rec.get("run_ids") or []))


class EvalResult(BaseModel):
    """One (alert, variant, trial) outcome, flattened for metrics and reporting."""

    campaign_id: str
    alert_id: str
    rule_id: str = ""
    variant: str
    trial: int = 1
    label: str
    status: str = "investigated"
    disposition: str = "undetermined"
    confidence: str = "low"
    escalate: bool = True
    stop_reason: str | None = None
    run_id: str | None = None
    scope_truth: list[str] = Field(default_factory=list)
    scope_predicted: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    timeline_ids: list[str] = Field(default_factory=list)
    malicious_record_ids: list[str] = Field(default_factory=list)
    # None for results written before this field existed.
    claims_checked: bool | None = None
    claims_total: int = 0
    claims_verified: int = 0
    claims_unsupported: int = 0
    tool_calls: int = 0
    tool_errors: int = 0
    total_tokens: int = 0
    cost_usd: float | None = 0.0
    elapsed_seconds: float = 0.0
    stop_detail: str | None = None
    error: str | None = None
    failures: list[str] = Field(default_factory=list)

    @property
    def scored(self) -> bool:
        return self.label in SCORED_LABELS

    @property
    def is_malicious(self) -> bool:
        return self.label in MALICIOUS_LABELS

    @property
    def predicted_benign(self) -> bool:
        return self.disposition in ("benign_true_positive", "false_positive")

    @property
    def missed(self) -> bool:
        return self.is_malicious and self.predicted_benign and not self.escalate

    def scope_recall(self) -> float | None:
        truth = {_norm_entity(k) for k in self.scope_truth}
        if not truth:
            return None
        pred = {_norm_entity(k) for k in self.scope_predicted}
        return len(truth & pred) / len(truth)


def classify_failures(r: EvalResult) -> list[str]:
    """Automatic failure taxonomy. Several categories can apply to one result."""
    out: list[str] = []
    if r.status == "not_investigated":
        return ["not_investigated"]
    if r.missed:
        out.append("missed_malicious")
    if r.label in ("benign", "benign_true_positive", "false_positive") and r.disposition == "true_positive":
        out.append("false_alarm")
    if r.label in ("benign", "benign_true_positive", "false_positive") and r.escalate:
        out.append("needless_escalation")
    if r.label == "unscored" and not r.escalate:
        out.append("missed_escalation")
    if r.stop_reason == "budget_exhausted":
        out.append("budget_exhausted")
    if r.claims_unsupported > 0:
        out.append("hallucinated_claim")
    if r.is_malicious and r.malicious_record_ids and not (set(r.malicious_record_ids) & set(r.timeline_ids)):
        out.append("missed_pivot")
    recall = r.scope_recall()
    if r.is_malicious and recall is not None and recall < 0.5 and not r.missed:
        out.append("wrong_scope")
    if r.tool_errors > 0:
        out.append("wrong_tool")
    if r.missed and any(e.startswith(("ctx:allow:", "ctx:case:")) for e in r.evidence_ids):
        out.append("wrong_context")
    if r.stop_detail and "protocol JSON" in r.stop_detail:
        out.append("format_error")
    return out


def _rate(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def _quantile(values: Sequence[float], q: float) -> float | None:
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    if len(vals) == 1:
        return vals[0]
    pos = q * (len(vals) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(vals) - 1)
    return round(vals[lo] + (vals[hi] - vals[lo]) * (pos - lo), 4)


def alert_metrics(results: Iterable[EvalResult]) -> dict[str, Any]:
    rs = list(results)
    scored = [r for r in rs if r.scored]
    mal = [r for r in scored if r.is_malicious]
    ben = [r for r in scored if not r.is_malicious]
    amb = [r for r in rs if r.label == "unscored"]
    decided = [r for r in scored if not r.escalate and r.status == "investigated"]

    def correct(r: EvalResult) -> bool:
        if r.label in FINE_LABELS:
            return r.disposition == r.label
        return (r.disposition == "true_positive") == r.is_malicious and r.disposition != "undetermined"

    fine = [r for r in decided if r.label in FINE_LABELS]
    escalated = [r for r in rs if r.escalate]
    recalls = [x for x in (r.scope_recall() for r in mal) if x is not None]
    claims_total = sum(r.claims_total for r in rs)
    costs = [r.cost_usd for r in rs if r.cost_usd is not None]
    return {
        "n_results": len(rs),
        "n_alerts": len({(r.campaign_id, r.alert_id) for r in rs}),
        "n_malicious": len(mal),
        "n_benign": len(ben),
        "n_ambiguous": len(amb),
        "missed_malicious_rate": _rate(sum(r.missed for r in mal), len(mal)),
        "malicious_called_true_positive": _rate(sum(r.disposition == "true_positive" for r in mal), len(mal)),
        "malicious_escalated": _rate(sum(r.escalate for r in mal), len(mal)),
        "false_alarm_rate": _rate(sum(r.disposition == "true_positive" for r in ben), len(ben)),
        # Benign alerts closed with a benign recommendation and no escalation: the time-saving share.
        "benign_resolved_without_escalation": _rate(
            sum(r.predicted_benign and not r.escalate for r in ben), len(ben)
        ),
        "decided_share": _rate(len(decided), len(scored)),
        "disposition_accuracy_decided": _rate(sum(correct(r) for r in decided), len(decided)),
        "disposition_accuracy_3way": _rate(sum(r.disposition == r.label for r in fine), len(fine)),
        "escalation_rate": _rate(len(escalated), len(rs)),
        "escalation_precision_ambiguous": _rate(sum(r.label == "unscored" for r in escalated), len(escalated)) if amb else None,
        "escalation_recall_ambiguous": _rate(sum(r.escalate for r in amb), len(amb)),
        "not_investigated_rate": _rate(sum(r.status == "not_investigated" for r in rs), len(rs)),
        "scope_recall_mean": round(statistics.fmean(recalls), 4) if recalls else None,
        "citation_validity": _rate(sum(r.claims_verified for r in rs), claims_total),
        "unsupported_claim_rate": _rate(sum(r.claims_unsupported for r in rs), claims_total),
        "tokens_median": _quantile([r.total_tokens for r in rs], 0.5),
        "tokens_p95": _quantile([r.total_tokens for r in rs], 0.95),
        "tool_calls_median": _quantile([r.tool_calls for r in rs], 0.5),
        "seconds_median": _quantile([r.elapsed_seconds for r in rs], 0.5),
        "seconds_p95": _quantile([r.elapsed_seconds for r in rs], 0.95),
        "cost_usd_median": _quantile(costs, 0.5) if len(costs) == len(rs) else None,
        "cost_usd_p95": _quantile(costs, 0.95) if len(costs) == len(rs) else None,
        "cost_usd_total": round(sum(costs), 6) if len(costs) == len(rs) else None,
    }


def failure_counts(results: Iterable[EvalResult]) -> dict[str, int]:
    counts = Counter(f for r in results for f in r.failures)
    return {c: counts.get(c, 0) for c in FAILURE_CATEGORIES}


BOOTSTRAP_METRICS = (
    "missed_malicious_rate",
    "false_alarm_rate",
    "benign_resolved_without_escalation",
    "disposition_accuracy_decided",
    "scope_recall_mean",
)


def cluster_bootstrap(
    results: Sequence[EvalResult],
    *,
    metrics: Sequence[str] = BOOTSTRAP_METRICS,
    n_boot: int = 1000,
    seed: int = 0,
    metric_fn: Callable[[Iterable[EvalResult]], dict[str, Any]] = alert_metrics,
) -> dict[str, Any]:
    """95% intervals from resampling whole campaigns with replacement."""
    by_campaign: dict[str, list[EvalResult]] = {}
    for r in results:
        by_campaign.setdefault(r.campaign_id, []).append(r)
    campaigns = sorted(by_campaign)
    out: dict[str, Any] = {"n_campaigns": len(campaigns), "n_boot": n_boot}
    if len(campaigns) < 2:
        out["warning"] = "Fewer than 2 campaigns: a campaign-clustered interval is not meaningful."
        return out
    rng = random.Random(seed)
    samples: dict[str, list[float]] = {m: [] for m in metrics}
    for _ in range(n_boot):
        pick = [rng.choice(campaigns) for _ in campaigns]
        values = metric_fn([r for c in pick for r in by_campaign[c]])
        for m in metrics:
            if values.get(m) is not None:
                samples[m].append(values[m])
    for m, vals in samples.items():
        if vals:
            out[m] = [_quantile(vals, 0.025), _quantile(vals, 0.975)]
    return out


def per_trial_spread(results: Sequence[EvalResult], metric: str) -> dict[str, Any]:
    """Mean and range of one metric across repeated trials."""
    trials = sorted({r.trial for r in results})
    values = [alert_metrics([r for r in results if r.trial == t]).get(metric) for t in trials]
    values = [v for v in values if v is not None]
    if not values:
        return {"mean": None, "min": None, "max": None, "trials": len(trials)}
    return {"mean": round(statistics.fmean(values), 4), "min": min(values), "max": max(values), "trials": len(trials)}
