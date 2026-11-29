"""Exercise A: build the toy database and run five queries against it.

Run from the repo root:   python scripts/ex_a_toy_db.py
"""
import argparse
from pathlib import Path

from sleuthsoc.ingest.toy import build_toy_db
from sleuthsoc.tools.db import open_readonly

QUERIES = [
    ("1. Events per type (GROUP BY)",
     "SELECT event_type, COUNT(*) AS n FROM auth_events GROUP BY event_type", ()),
    ("2. U17 events in a 02:55-03:30 window (BETWEEN, parameterised)",
     "SELECT event_id, timestamp_utc, host_id, event_type, src_ip FROM auth_events "
     "WHERE user_id = ? AND timestamp_utc BETWEEN ? AND ? ORDER BY timestamp_utc",
     ("U17", "2026-11-21T02:55:00Z", "2026-11-21T03:30:00Z")),
    ("3. Failed logons with the person's name (JOIN)",
     "SELECT e.event_id, u.full_name, u.department, e.host_id, e.src_ip "
     "FROM auth_events e JOIN users u ON u.user_id = e.user_id "
     "WHERE e.event_type = ? ORDER BY e.timestamp_utc", ("logon_failure",)),
    ("4. Users with more than 1 failure (GROUP BY + HAVING)",
     "SELECT user_id, COUNT(*) AS failures FROM auth_events "
     "WHERE event_type = 'logon_failure' GROUP BY user_id HAVING COUNT(*) > 1", ()),
    ("5. Remote interactive logons, logon_type 10 (ORDER BY)",
     "SELECT event_id, timestamp_utc, user_id, host_id, src_ip FROM auth_events "
     "WHERE logon_type = ? ORDER BY timestamp_utc", (10,)),
]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="data/toy/toy.db")
    parser.add_argument("--data-dir", default="data/toy")
    args = parser.parse_args()

    db_path = build_toy_db(args.db, args.data_dir)
    conn = open_readonly(db_path)
    for title, sql, params in QUERIES:
        print(f"\n{title}")
        for row in conn.execute(sql, params):
            print("  ", dict(row))
    conn.close()


if __name__ == "__main__":
    main()
