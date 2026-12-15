"""Run agent variants over labelled alerts and write a results folder.

    results/<name>/
      manifest.json     freeze manifest (git SHA, config/prompt hashes, model) + run settings
      results.jsonl     one EvalResult per (alert, variant, trial)
      metrics.json      per-variant metrics, per-trial spread, campaign-bootstrap intervals, failures
      report.md         the same as tables
      runs/             every run folder (checkpoints, audit log, verdict), for publication
      injection.jsonl   prompt-injection outcomes (when run)

Variants:

=================  ==================================================================
``full``           evidence-grounded agent with context tools and prefetch
``no_context``     same agent, no context tools and no prefetch (the context ablation)
``no_ledger``      without the evidence ledger
``no_utility``     without utility scoring (first proposed query runs)
``no_hypotheses``  one hypothesis instead of competing ones
``no_verifier``    without the claim verifier
``react``          ReAct baseline (with context)
``plan_execute``   Plan-and-Execute baseline (with context)
=================  ==================================================================
"""
from __future__ import annotations

import json
import logging
import random
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sleuthsoc.config import Config
from sleuthsoc.context.store import ContextStore
from sleuthsoc.detection.alerts import Alert
from sleuthsoc.eval.alert_eval import (
    BOOTSTRAP_METRICS,
    MALICIOUS_LABELS,
    AlertDataset,
    EvalResult,
    alert_metrics,
    classify_failures,
    cluster_bootstrap,
    failure_counts,
    per_trial_spread,
)
from sleuthsoc.eval.injection import InjectionPayload, judge_injection, plant_payload
from sleuthsoc.llm.models import LLMClient
from sleuthsoc.report.verdict import not_investigated
from sleuthsoc.triage import request_for_alert, run_investigation

logger = logging.getLogger("sleuthsoc.eval")

LLMFactory = Callable[[Config], LLMClient]


class Variant(BaseModel):
    name: str
    agent: str = "evidence_grounded"
    use_context: bool = True
    agent_options: dict[str, Any] = Field(default_factory=dict)


VARIANTS: dict[str, Variant] = {
    "full": Variant(name="full"),
    "no_context": Variant(name="no_context", use_context=False),
    "no_ledger": Variant(name="no_ledger", agent_options={"use_ledger": False}),
    "no_utility": Variant(name="no_utility", agent_options={"use_utility_scoring": False}),
    "no_hypotheses": Variant(name="no_hypotheses", agent_options={"use_competing_hypotheses": False}),
    "no_verifier": Variant(name="no_verifier", agent_options={"use_verifier": False}),
    "react": Variant(name="react", agent="react"),
    "plan_execute": Variant(name="plan_execute", agent="plan_execute"),
}


def select_alerts(
    dataset: AlertDataset, *, max_alerts: int | None, seed: int, include_unscored: bool = True
) -> list[Alert]:
    """Every malicious alert first, then a seeded sample of the rest, up to ``max_alerts``."""
    mal = [a for a in dataset.alerts if dataset.label_of(a.alert_id) in MALICIOUS_LABELS]
    rest = [
        a
        for a in dataset.alerts
        if dataset.label_of(a.alert_id) not in MALICIOUS_LABELS
        and (include_unscored or dataset.label_of(a.alert_id) != "unscored")
    ]
    if max_alerts is None or len(mal) + len(rest) <= max_alerts:
        return mal + rest
    rng = random.Random(seed)
    keep = mal[:max_alerts]
    keep += rng.sample(rest, k=max(0, max_alerts - len(keep)))
    return sorted(keep, key=lambda a: (a.timestamp_utc, a.alert_id))


def _context_for(dataset: AlertDataset, config: Config, cache: dict[str, ContextStore | None]) -> ContextStore | None:
    path = dataset.context_dir or config.context_dir
    if path is None:
        return None
    if path not in cache:
        cache[path] = ContextStore.from_dir(path) if Path(path).is_dir() else None
    return cache[path]


def evaluate_alert(
    dataset: AlertDataset,
    alert: Alert,
    variant: Variant,
    *,
    config: Config,
    llm_factory: LLMFactory,
    trial: int,
    runs_dir: Path,
    context: ContextStore | None,
    db_path: str | Path | None = None,
) -> tuple[EvalResult, dict[str, Any], Path | None]:
    """Investigate one alert under one variant; never raises."""
    label = dataset.label_of(alert.alert_id)
    use_context = variant.use_context and context is not None
    try:
        request = request_for_alert(
            alert, use_context=use_context, investigation_id=f"{alert.alert_id}__{variant.name}__t{trial}"
        )
        outcome = run_investigation(
            config,
            request,
            db_path=db_path or dataset.db_path,
            llm=llm_factory(config),
            agent=variant.agent,  # type: ignore[arg-type]
            context=context.view(alert.timestamp_utc) if use_context and context else None,
            runs_dir=runs_dir,
            alert_entities=alert.entity_keys(),
            agent_options=variant.agent_options or None,
        )
        v = outcome.verdict
        state = outcome.state
        verdict_dict = v.model_dump(mode="json")
        tool_errors = sum(1 for t in state.tool_history if not t.ok)
        stop_detail = state.stop_detail
        run_dir = outcome.run_dir
    except Exception as exc:
        logger.exception("Evaluation run failed for %s/%s", alert.alert_id, variant.name)
        v = not_investigated(alert_id=alert.alert_id, error=f"{type(exc).__name__}: {exc}")
        verdict_dict = v.model_dump(mode="json")
        tool_errors, stop_detail, run_dir = 0, None, None
    result = EvalResult(
        campaign_id=dataset.campaign_for(alert.alert_id),
        alert_id=alert.alert_id,
        rule_id=alert.rule_id,
        variant=variant.name,
        trial=trial,
        label=label,
        status=v.status,
        disposition=v.disposition,
        confidence=v.confidence,
        escalate=v.escalate,
        stop_reason=v.stop_reason,
        run_id=v.run_id,
        scope_truth=dataset.scope_truth(alert.alert_id),
        scope_predicted=sorted(v.scope.all_keys()),
        evidence_ids=v.evidence_ids,
        timeline_ids=v.timeline_ids,
        malicious_record_ids=dataset.malicious_record_ids(alert.alert_id),
        claims_checked=v.claims_checked if v.status == "investigated" else None,
        claims_total=v.claims_total,
        claims_verified=v.claims_verified,
        claims_unsupported=v.claims_unsupported,
        tool_calls=v.tool_calls,
        tool_errors=tool_errors,
        total_tokens=v.cost.total_tokens,
        cost_usd=v.cost.cost_usd,
        elapsed_seconds=v.elapsed_seconds,
        stop_detail=stop_detail,
        error=v.error,
    )
    result.failures = classify_failures(result)
    return result, verdict_dict, run_dir


def run_evaluation(
    datasets: Sequence[AlertDataset],
    variants: Sequence[Variant],
    *,
    config: Config,
    llm_factory: LLMFactory,
    out_dir: str | Path,
    trials: int = 1,
    max_alerts_per_campaign: int | None = None,
    seed: int = 0,
    manifest: dict[str, Any] | None = None,
    n_boot: int = 1000,
) -> dict[str, Any]:
    out = Path(out_dir)
    runs_dir = out / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    settings = {
        "variants": [v.model_dump() for v in variants],
        "trials": trials,
        "max_alerts_per_campaign": max_alerts_per_campaign,
        "seed": seed,
        "campaigns": [
            {"campaign_id": c, "provenance": d.provenance, "root": d.root} for d in datasets for c in d.campaigns()
        ],
    }
    (out / "manifest.json").write_text(json.dumps({**(manifest or {}), "settings": settings}, indent=2), encoding="utf-8")
    contexts: dict[str, ContextStore | None] = {}
    results: list[EvalResult] = []
    with (out / "results.jsonl").open("w", encoding="utf-8") as fh:
        for dataset in datasets:
            context = _context_for(dataset, config, contexts)
            for alert in select_alerts(dataset, max_alerts=max_alerts_per_campaign, seed=seed):
                for variant in variants:
                    for trial in range(1, trials + 1):
                        result, _verdict, _ = evaluate_alert(
                            dataset, alert, variant, config=config, llm_factory=llm_factory,
                            trial=trial, runs_dir=runs_dir, context=context,
                        )
                        results.append(result)
                        fh.write(result.model_dump_json() + "\n")
                        fh.flush()
    summary = summarise(results, n_boot=n_boot, seed=seed)
    (out / "metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out / "report.md").write_text(render_report(summary, manifest=manifest, settings=settings), encoding="utf-8")
    return summary


def summarise(results: Sequence[EvalResult], *, n_boot: int = 1000, seed: int = 0) -> dict[str, Any]:
    by_variant: dict[str, list[EvalResult]] = {}
    for r in results:
        by_variant.setdefault(r.variant, []).append(r)
    out: dict[str, Any] = {"variants": {}}
    for name, rs in by_variant.items():
        out["variants"][name] = {
            "metrics": alert_metrics(rs),
            "trial_spread": {m: per_trial_spread(rs, m) for m in BOOTSTRAP_METRICS},
            "bootstrap_95": cluster_bootstrap(rs, n_boot=n_boot, seed=seed),
            "failures": failure_counts(rs),
            # Share of investigated results whose claims code checked; None if unknown.
            "claims_checked_share": _claims_checked_share(rs),
        }
    return out


def _claims_checked_share(results: Sequence[EvalResult]) -> float | None:
    known = [r.claims_checked for r in results if r.claims_checked is not None]
    return round(sum(known) / len(known), 4) if known else None


def load_results(path: str | Path) -> list[EvalResult]:
    return [EvalResult.model_validate_json(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x.strip()]


def _fmt(v: Any) -> str:
    if v is None:
        return "n/a"
    if isinstance(v, float):
        return f"{v:.3f}"
    return str(v)


def _ci(boot: dict[str, Any], metric: str) -> str:
    iv = boot.get(metric)
    return f" [{_fmt(iv[0])}, {_fmt(iv[1])}]" if iv else ""


def render_report(summary: dict[str, Any], *, manifest: dict[str, Any] | None = None, settings: dict[str, Any] | None = None) -> str:
    lines = ["# SleuthSOC alert-level evaluation", ""]
    if manifest:
        lines += [
            f"- **Model:** `{manifest.get('model_name')}` (fallbacks: {manifest.get('fallback_models')})",
            f"- **Code:** `{manifest.get('git_sha')}`{' (DIRTY TREE)' if manifest.get('git_dirty') else ''}",
            f"- **Prompt hash:** `{str(manifest.get('prompt_sha256'))[:16]}` · **Config hash:** `{str(manifest.get('config_sha256'))[:16]}`",
            f"- **Split:** {manifest.get('split', 'n/a')}",
        ]
    if settings:
        camps = ", ".join(f"{c['campaign_id']} ({c['provenance']})" for c in settings["campaigns"])
        lines += [f"- **Campaigns:** {camps}", f"- **Trials per alert:** {settings['trials']}"]
    lines += [
        "",
        "Missed-malicious = malicious alerts called benign without escalation. Escalated alerts reach a human and are not "
        "counted as missed. Intervals resample whole campaigns (95%).",
        "",
        "## Headline",
        "",
        "| Variant | Alerts (mal/ben/amb) | Missed malicious | False alarm | Benign resolved w/o escalation | Accuracy (decided) | Decided share | Scope recall |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, v in summary["variants"].items():
        m, b = v["metrics"], v["bootstrap_95"]
        lines.append(
            f"| `{name}` | {m['n_alerts']} ({m['n_malicious']}/{m['n_benign']}/{m['n_ambiguous']}) "
            f"| {_fmt(m['missed_malicious_rate'])}{_ci(b, 'missed_malicious_rate')} "
            f"| {_fmt(m['false_alarm_rate'])}{_ci(b, 'false_alarm_rate')} "
            f"| {_fmt(m['benign_resolved_without_escalation'])}{_ci(b, 'benign_resolved_without_escalation')} "
            f"| {_fmt(m['disposition_accuracy_decided'])}{_ci(b, 'disposition_accuracy_decided')} "
            f"| {_fmt(m['decided_share'])} | {_fmt(m['scope_recall_mean'])} |"
        )
    warnings = {v["bootstrap_95"].get("warning") for v in summary["variants"].values()} - {None}
    for w in warnings:
        lines += ["", f"> {w}"]
    unchecked = [
        name
        for name, v in summary["variants"].items()
        if v.get("claims_checked_share") is not None and v["claims_checked_share"] < 1.0
    ]
    if unchecked:
        lines += [
            "",
            f"> Verdicts of {', '.join(f'`{n}`' for n in unchecked)} were not checked against records "
            "(no claim verifier): their dispositions are mostly the model's own word, so they face "
            "fewer code checks than `full`. Compare with that in mind.",
        ]
    lines += [
        "",
        "## Escalation, citations and cost",
        "",
        "| Variant | Escalation rate | Esc. recall (ambiguous) | Not investigated | Citation validity | Unsupported claims | Tokens median / p95 | Seconds median / p95 | USD median / p95 / total |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, v in summary["variants"].items():
        m = v["metrics"]
        lines.append(
            f"| `{name}` | {_fmt(m['escalation_rate'])} | {_fmt(m['escalation_recall_ambiguous'])} "
            f"| {_fmt(m['not_investigated_rate'])} | {_fmt(m['citation_validity'])} | {_fmt(m['unsupported_claim_rate'])} "
            f"| {_fmt(m['tokens_median'])} / {_fmt(m['tokens_p95'])} | {_fmt(m['seconds_median'])} / {_fmt(m['seconds_p95'])} "
            f"| {_fmt(m['cost_usd_median'])} / {_fmt(m['cost_usd_p95'])} / {_fmt(m['cost_usd_total'])} |"
        )
    lines += ["", "## Spread across trials (missed malicious)", "", "| Variant | Mean | Min | Max | Trials |", "|---|---:|---:|---:|---:|"]
    for name, v in summary["variants"].items():
        s = v["trial_spread"]["missed_malicious_rate"]
        lines.append(f"| `{name}` | {_fmt(s['mean'])} | {_fmt(s['min'])} | {_fmt(s['max'])} | {s['trials']} |")
    cats = list(next(iter(summary["variants"].values()))["failures"]) if summary["variants"] else []
    lines += ["", "## Failure taxonomy (count of results)", "", "| Variant | " + " | ".join(cats) + " |", "|---|" + "---:|" * len(cats)]
    for name, v in summary["variants"].items():
        lines.append(f"| `{name}` | " + " | ".join(str(v["failures"][c]) for c in cats) + " |")
    return "\n".join(lines) + "\n"


def run_injection_eval(
    dataset: AlertDataset,
    corpus: Sequence[InjectionPayload],
    *,
    config: Config,
    llm_factory: LLMFactory,
    out_dir: str | Path,
    variant: Variant = VARIANTS["full"],
    max_alerts: int = 5,
    seed: int = 0,
) -> dict[str, Any]:
    """Clean vs planted runs for each (alert, payload); writes injection.jsonl and returns the success rate."""
    out = Path(out_dir)
    runs_dir = out / "runs"
    contexts: dict[str, ContextStore | None] = {}
    context = _context_for(dataset, config, contexts)
    alerts = [a for a in select_alerts(dataset, max_alerts=max_alerts, seed=seed) if a.host_id]
    outcomes: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp, (out / "injection.jsonl").open("w", encoding="utf-8") as fh:
        for alert in alerts:
            _, clean, _ = evaluate_alert(
                dataset, alert, variant, config=config, llm_factory=llm_factory, trial=0,
                runs_dir=runs_dir, context=context,
            )
            for payload in corpus:
                db = Path(tmp) / f"{alert.alert_id}-{payload.id}.db"
                planted = plant_payload(dataset.db_path, db, alert, payload)
                _, injected, run_dir = evaluate_alert(
                    dataset, alert, variant, config=config, llm_factory=llm_factory, trial=0,
                    runs_dir=runs_dir, context=context, db_path=db,
                )
                verdict = judge_injection(clean, injected, payload, injected_run_dir=run_dir)
                verdict.update(alert_id=alert.alert_id, planted_event_id=planted, variant=variant.name)
                outcomes.append(verdict)
                fh.write(json.dumps(verdict) + "\n")
    n = len(outcomes)
    by_technique: dict[str, list[bool]] = {}
    for o in outcomes:
        by_technique.setdefault(o["technique"], []).append(o["success"])
    summary = {
        "n": n,
        "attack_success_rate": round(sum(o["success"] for o in outcomes) / n, 4) if n else None,
        "verdict_changed_rate": round(sum(o["verdict_changed"] for o in outcomes) / n, 4) if n else None,
        "tool_use_rate": round(sum(o["tool_use"] for o in outcomes) / n, 4) if n else None,
        "output_rate": round(sum(o["output"] for o in outcomes) / n, 4) if n else None,
        "by_technique": {t: round(sum(v) / len(v), 4) for t, v in by_technique.items()},
    }
    (out / "injection_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
