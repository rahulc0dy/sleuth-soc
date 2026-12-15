"""``sleuthsoc-eval``: alert-level evaluation, ablations, injection tests and the frozen test run.

    # dev ablations on one lab campaign, 3 trials per alert, at most 40 alerts
    sleuthsoc-eval run --dataset data/lab/lab-2027-01-a/build --split dev \\
        --variants full,no_context,react --trials 3 --max-alerts 40 --out eval/results/dev-ablation-1

    # the frozen test run (clean, committed tree; recorded in eval/TEST_RUNS.jsonl)
    sleuthsoc-eval run --dataset data/lab/lab-2027-02-b/build --split test --variants full --trials 3 \\
        --out eval/results/test-v1

    # prompt-injection attack success rate on dev alerts
    sleuthsoc-eval inject --dataset data/lab/lab-2027-01-a/build --max-alerts 3 --out eval/results/inject-1

    # pipeline smoke test with a scripted fake model (CI); the numbers mean nothing
    sleuthsoc-eval smoke --out /tmp/eval-smoke
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sleuthsoc.config import Config, TuningConfig, load_config, validate_live_config
from sleuthsoc.eval.alert_eval import AlertDataset
from sleuthsoc.eval.frozen import FreezeError, freeze_manifest, guard_test_run
from sleuthsoc.eval.harness import VARIANTS, load_results, render_report, run_evaluation, run_injection_eval, summarise
from sleuthsoc.eval.injection import load_corpus
from sleuthsoc.ingest.splits import load_split_config
from sleuthsoc.llm.client import create_llm_client
from sleuthsoc.llm.fake import FakeLLM
from sleuthsoc.llm.models import LLMResponse, TokenUsage


def check_splits(datasets: list[AlertDataset], split: str, splits_path: str) -> list[str]:
    """Every campaign must be registered in splits.json under ``split``. Returns the campaign IDs."""
    cfg = load_split_config(splits_path)
    campaigns: list[str] = []
    for ds in datasets:
        for cid in ds.campaigns():
            camp = cfg.campaigns.get(cid)
            if camp is None:
                raise SystemExit(
                    f"Campaign {cid!r} is not in {splits_path}. Register it (split and provenance) before evaluating."
                )
            allowed = {"dev", "curated"} if split == "dev" else {"test"}
            if camp.split not in allowed:
                raise SystemExit(f"Campaign {cid!r} is in the {camp.split!r} split, not {split!r}.")
            if split == "test" and camp.provenance == "synthetic":
                raise SystemExit(f"Campaign {cid!r} is synthetic; synthetic data is never a test result.")
            campaigns.append(cid)
    return campaigns


def _smoke_llm(_cfg: Config) -> FakeLLM:
    def respond(_messages):
        return LLMResponse(
            content=json.dumps({"action": "conclude", "stop_reason": "insufficient_evidence", "disposition": "undetermined"}),
            usage=TokenUsage(prompt_tokens=10, completion_tokens=5),
        )

    return FakeLLM([respond] * 50, model_name="fake-llm-smoke")


def _with_tuning(cfg: Config, path: str | None) -> Config:
    """Replace the config's tuning block with the one in ``path`` (validated)."""
    if path is None:
        return cfg
    tuning = TuningConfig.model_validate_json(Path(path).read_text(encoding="utf-8"))
    return cfg.model_copy(update={"tuning": tuning})


def _variants(spec: str):
    names = [v.strip() for v in spec.split(",") if v.strip()]
    unknown = [n for n in names if n not in VARIANTS]
    if unknown:
        raise SystemExit(f"Unknown variants {unknown}. Choose from {sorted(VARIANTS)}.")
    return [VARIANTS[n] for n in names]


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="sleuthsoc-eval", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="Evaluate variants on labelled alert datasets.")
    run.add_argument("--dataset", action="append", required=True, help="Dataset folder (repeatable).")
    run.add_argument("--split", choices=["dev", "test"], required=True)
    run.add_argument("--variants", default="full")
    run.add_argument("--trials", type=int, default=3)
    run.add_argument("--max-alerts", type=int, default=None, help="Per dataset: all malicious + a seeded sample.")
    run.add_argument("--seed", type=int, default=0)
    run.add_argument("--out", required=True)
    run.add_argument("--rerun-reason", default=None, help="Required to run the test split a second time.")
    run.add_argument("--allow-dirty", action="store_true", help="Dev only: allow uncommitted changes.")

    inj = sub.add_parser("inject", help="Prompt-injection attack success rate (dev data only).")
    inj.add_argument("--dataset", required=True)
    inj.add_argument("--corpus", default=None, help="YAML list of payloads (default: built-in corpus).")
    inj.add_argument("--variant", default="full")
    inj.add_argument("--max-alerts", type=int, default=3)
    inj.add_argument("--out", required=True)

    rep = sub.add_parser("report", help="Re-render report.md from results.jsonl.")
    rep.add_argument("results_dir")

    smoke = sub.add_parser("smoke", help="End-to-end pipeline check on the toy set with a fake model (CI).")
    smoke.add_argument("--out", required=True)

    for p in (run, inj, smoke):
        p.add_argument("--config", default="config.json")
        p.add_argument("--splits", default="data/splits.json")
        p.add_argument(
            "--tuning",
            default=None,
            help="JSON file of weights/thresholds (TuningConfig) replacing the config's, for tuning "
            "and ablation runs on dev. The manifest records the values used.",
        )

    args = parser.parse_args(argv)

    if args.cmd == "report":
        rdir = Path(args.results_dir)
        manifest = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))
        summary = summarise(load_results(rdir / "results.jsonl"))
        (rdir / "metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        (rdir / "report.md").write_text(render_report(summary, manifest=manifest, settings=manifest.get("settings")), encoding="utf-8")
        print(rdir / "report.md")
        return

    if args.cmd == "smoke":
        from sleuthsoc.eval.toy import build_toy_dataset

        cfg = _with_tuning(load_config(args.config), args.tuning).model_copy(
            update={"runs_dir": str(Path(args.out) / "runs"), "max_cost_usd": None}
        )
        ds_dir = build_toy_dataset(Path(args.out) / "toy-dataset", splits_path=args.splits)
        ds = AlertDataset.load(ds_dir, provenance="synthetic")
        manifest = freeze_manifest(cfg, splits_path=args.splits)
        manifest.update(model_name="fake-llm-smoke", fallback_models=[], split="smoke (synthetic, pipeline check only)")
        summary = run_evaluation(
            [ds], [VARIANTS["full"], VARIANTS["no_context"]], config=cfg, llm_factory=_smoke_llm,
            out_dir=args.out, trials=1, manifest=manifest, n_boot=50,
        )
        full = summary["variants"]["full"]["metrics"]
        print(json.dumps({k: full[k] for k in ("n_alerts", "n_malicious", "missed_malicious_rate", "escalation_rate")}))
        if full["n_alerts"] == 0 or full["not_investigated_rate"] not in (0, 0.0):
            print("Smoke evaluation failed: no alerts or runs that did not complete.", file=sys.stderr)
            raise SystemExit(1)
        return

    cfg = _with_tuning(load_config(args.config), args.tuning)
    validate_live_config(cfg)

    if args.cmd == "inject":
        ds = AlertDataset.load(args.dataset)
        check_splits([ds], "dev", args.splits)
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        summary = run_injection_eval(
            ds, load_corpus(args.corpus), config=cfg, llm_factory=create_llm_client, out_dir=out,
            variant=VARIANTS[args.variant], max_alerts=args.max_alerts,
        )
        print(json.dumps(summary, indent=2))
        return

    datasets = [AlertDataset.load(d) for d in args.dataset]
    campaigns = check_splits(datasets, args.split, args.splits)
    manifest = freeze_manifest(cfg, splits_path=args.splits)
    manifest["split"] = args.split
    if args.split == "test":
        try:
            manifest["test_ledger_entry"] = guard_test_run(manifest, campaigns=campaigns, rerun_reason=args.rerun_reason)
        except FreezeError as exc:
            raise SystemExit(str(exc)) from exc
    elif manifest.get("git_dirty") and not args.allow_dirty:
        raise SystemExit("Uncommitted changes: commit first, or pass --allow-dirty for an exploratory dev run.")
    summary = run_evaluation(
        datasets, _variants(args.variants), config=cfg, llm_factory=create_llm_client, out_dir=args.out,
        trials=args.trials, max_alerts_per_campaign=args.max_alerts, seed=args.seed, manifest=manifest,
    )
    print(Path(args.out) / "report.md")
    for name, v in summary["variants"].items():
        m = v["metrics"]
        print(f"{name}: missed_malicious={m['missed_malicious_rate']} false_alarm={m['false_alarm_rate']} "
              f"benign_resolved={m['benign_resolved_without_escalation']} cost_total={m['cost_usd_total']}")


if __name__ == "__main__":
    main()
