"""Export a telemetry database as OCSF-aligned JSON lines.

    python scripts/export_ocsf.py --db data/telemetry.db --out data/telemetry.ocsf.jsonl
"""
from __future__ import annotations

import argparse

from sleuthsoc.detection.alerts import iter_rows
from sleuthsoc.ingest.ocsf import export_ocsf_jsonl
from sleuthsoc.tools import SQLiteBackend
from sleuthsoc.tools.backend import EVENT_TABLES


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", default="data/telemetry.db")
    parser.add_argument("--out", default="data/telemetry.ocsf.jsonl")
    args = parser.parse_args()
    backend = SQLiteBackend(args.db)
    n = export_ocsf_jsonl({t: iter_rows(backend, t) for t in EVENT_TABLES}, args.out)
    print(f"Wrote {n} OCSF-aligned events to {args.out}")


if __name__ == "__main__":
    main()
