"""Run Sigma rules over a telemetry database and write alerts as JSON lines.

    python scripts/generate_alerts.py --db data/telemetry.db --out data/alerts.jsonl
"""
from __future__ import annotations

import argparse
from collections import Counter

from sleuthsoc.detection import generate_alerts, load_rules, write_alerts_jsonl
from sleuthsoc.tools import SQLiteBackend


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", default="data/telemetry.db")
    parser.add_argument("--rules", default="rules/sigma")
    parser.add_argument("--out", default="data/alerts.jsonl")
    parser.add_argument("--group-window-s", type=int, default=0)
    parser.add_argument("--min-level", default="informational")
    args = parser.parse_args()

    alerts = generate_alerts(
        SQLiteBackend(args.db),
        load_rules(args.rules),
        group_window_s=args.group_window_s,
        min_level=args.min_level,
    )
    n = write_alerts_jsonl(alerts, args.out)
    print(f"Wrote {n} alerts to {args.out}")
    for (rule, level), count in sorted(Counter((a.rule_title, a.level) for a in alerts).items()):
        print(f"  {count:4d}  [{level}] {rule}")


if __name__ == "__main__":
    main()
