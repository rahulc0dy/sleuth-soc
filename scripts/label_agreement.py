"""Cohen's kappa between two alert-label files (JSON lines with alert_id and disposition).

    python scripts/label_agreement.py labels_a.jsonl labels_b.jsonl
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from sleuthsoc.labeling import cohen_kappa


def _load(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            item = json.loads(line)
            out[str(item["alert_id"])] = str(item["disposition"])
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("labels_a")
    parser.add_argument("labels_b")
    args = parser.parse_args()
    print(cohen_kappa(_load(args.labels_a), _load(args.labels_b)).model_dump_json(indent=2))


if __name__ == "__main__":
    main()
