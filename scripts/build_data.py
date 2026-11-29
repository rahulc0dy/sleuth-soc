"""Rebuild the offline telemetry SQLite database atomically from curated & Sysmon data.

Run from the repo root:
    python scripts/build_data.py
"""
from __future__ import annotations

import argparse
import sqlite3

from sleuthsoc.ingest.pipeline import build_telemetry_db


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="data/telemetry.db")
    parser.add_argument("--curated-dir", default="data/curated")
    parser.add_argument("--raw-dir", default="data/raw")
    args = parser.parse_args()

    db_path = build_telemetry_db(
        db_path=args.db,
        curated_dir=args.curated_dir,
        raw_dir=args.raw_dir,
    )
    conn = sqlite3.connect(db_path)
    try:
        counts = {
            tbl: conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            for tbl in ("users", "auth_events", "process_events", "network_events", "dns_events")
        }
    finally:
        conn.close()
    print(f"Built {db_path}: {counts}")


if __name__ == "__main__":
    main()
