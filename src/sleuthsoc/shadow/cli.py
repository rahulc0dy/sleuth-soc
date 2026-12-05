"""``sleuthsoc-shadow``: shadow-mode agreement and the analyst study.

    # CSV with one row per alert SleuthSOC has a verdict for, for analysts to fill in
    sleuthsoc-shadow template --cases cases --out closes.csv

    # compare analysts' close reasons with SleuthSOC's verdicts
    sleuthsoc-shadow agreement --cases cases --analyst closes.csv --out shadow_report.md

    # counterbalanced packets for 4 participants over the alerts in a lab dataset
    sleuthsoc-shadow study-plan --dataset data/lab/lab-2027-01-a/build --cases cases \\
        --participants P1,P2,P3,P4 --max-alerts 20 --out study/

    # analyse the filled-in response sheets
    sleuthsoc-shadow study-analyse --dataset data/lab/lab-2027-01-a/build study/*/responses.csv
"""
from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path

from sleuthsoc.shadow.agreement import agreement_report, load_verdicts, read_analyst_csv, render_agreement_markdown
from sleuthsoc.shadow.study import analyse_responses, make_study_plan, write_packets


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="sleuthsoc-shadow", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("template")
    t.add_argument("--cases", default="cases")
    t.add_argument("--out", required=True)
    a = sub.add_parser("agreement")
    a.add_argument("--cases", default="cases")
    a.add_argument("--analyst", required=True)
    a.add_argument("--out", required=True)
    p = sub.add_parser("study-plan")
    p.add_argument("--dataset", required=True)
    p.add_argument("--cases", default="cases")
    p.add_argument("--participants", required=True)
    p.add_argument("--max-alerts", type=int, default=20)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out", required=True)
    s = sub.add_parser("study-analyse")
    s.add_argument("--dataset", required=True)
    s.add_argument("responses", nargs="+")
    args = parser.parse_args(argv)

    if args.cmd == "template":
        verdicts = load_verdicts(args.cases)
        with Path(args.out).open("w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["alert_id", "disposition", "closed_utc", "analyst", "minutes_spent"])
            for v in verdicts:
                w.writerow([v["alert_id"], "", "", "", ""])
        print(f"Wrote {len(verdicts)} rows to {args.out}. Analysts fill in disposition (and optionally the rest).")
    elif args.cmd == "agreement":
        report = agreement_report(load_verdicts(args.cases), read_analyst_csv(args.analyst))
        Path(args.out).write_text(render_agreement_markdown(report), encoding="utf-8")
        Path(args.out).with_suffix(".json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"{args.out}: binary agreement {report['agreement_binary']}, "
              f"missed {report['missed_true_positives']} of {report['analyst_true_positives']} analyst true positives")
    elif args.cmd == "study-plan":
        from sleuthsoc.eval.alert_eval import AlertDataset

        ds = AlertDataset.load(args.dataset)
        with_case = [a for a in ds.alerts if (Path(args.cases) / a.alert_id / "report.md").exists()]
        if not with_case:
            raise SystemExit("No alert in the dataset has a SleuthSOC report in --cases. Triage them first.")
        rng = random.Random(args.seed)
        chosen = sorted(with_case, key=lambda a: a.alert_id)
        rng.shuffle(chosen)
        chosen = chosen[: args.max_alerts]
        labels = {a.alert_id: ds.label_of(a.alert_id) for a in chosen}
        plan = make_study_plan([a.alert_id for a in chosen], labels, args.participants.split(","), seed=args.seed)
        out = write_packets(plan, args.cases, args.out, alerts={a.alert_id: a.model_dump() for a in chosen})
        print(f"Packets written to {out}. Keep plan.json (it maps conditions) away from participants.")
    else:
        from sleuthsoc.eval.alert_eval import AlertDataset

        ds = AlertDataset.load(args.dataset)
        labels = {a.alert_id: ds.label_of(a.alert_id) for a in ds.alerts}
        print(json.dumps(analyse_responses(args.responses, labels), indent=2))


if __name__ == "__main__":
    main()
