"""Build a labelled lab dataset from raw exports, a run log, and detection rules.

    python scripts/build_lab_dataset.py --campaign lab-2027-01-a

Defaults expect data/lab/<campaign>/raw/ and data/lab/<campaign>/run_log.jsonl,
and write to data/lab/<campaign>/build/.
"""
from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from sleuthsoc.labeling.build import build_lab_dataset


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--campaign", required=True, help="Campaign ID, also the folder under data/lab/.")
    parser.add_argument("--lab-root", default="data/lab")
    parser.add_argument("--raw-dir", default=None)
    parser.add_argument("--run-log", default=None)
    parser.add_argument("--rules", default="rules/sigma")
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--split", default="dev", choices=["dev", "test"])
    parser.add_argument("--slack-s", type=int, default=60, help="Seconds added around each run window.")
    parser.add_argument("--group-window-s", type=int, default=300, help="Merge repeated hits within N seconds.")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    base = Path(args.lab_root) / args.campaign
    summary = build_lab_dataset(
        raw_dir=args.raw_dir or base / "raw",
        run_log=args.run_log or base / "run_log.jsonl",
        rules_dir=args.rules,
        out_dir=args.out_dir or base / "build",
        campaign_id=args.campaign,
        split=args.split,
        slack_s=args.slack_s,
        group_window_s=args.group_window_s,
    )
    print(json.dumps({k: summary[k] for k in ("events", "alerts", "runs_detected", "runs_total", "ingest")}, indent=2))
    for run in summary["runs"]:
        if run["warning"]:
            print(f"WARNING {run['run_id']}: {run['warning']}")


if __name__ == "__main__":
    main()
