"""Rebuild the offline telemetry SQLite database from source datasets.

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
    parser.add_argument("--toy-dir", default="data/toy")
    parser.add_argument("--curated-dir", default="data/curated")
    args = parser.parse_args()

    db_path = build_telemetry_db(
        db_path=args.db,
        toy_dir=args.toy_dir,
        curated_dir=args.curated_dir,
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
