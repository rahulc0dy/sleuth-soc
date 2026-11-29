import sqlite3

import pytest

from sleuthsoc.tools.db import get_auth_events, open_readonly

WINDOW = ("2026-11-21T02:55:00Z", "2026-11-21T03:30:00Z")


def test_finds_the_u17_incident_window(telemetry_db):
    conn = open_readonly(telemetry_db)
    result = get_auth_events(conn, "U17", *WINDOW)
    ids = [r["event_id"] for r in result["rows"]]
    assert ids == ["a-009", "a-010", "a-011", "a-012", "a-013"]
    assert result["truncated"] is False
    conn.close()


def test_rows_are_oldest_first(telemetry_db):
    conn = open_readonly(telemetry_db)
    times = [r["timestamp_utc"] for r in get_auth_events(conn, "U17", *WINDOW)["rows"]]
    assert times == sorted(times)
    conn.close()


def test_sql_injection_string_is_just_a_name_nobody_has(telemetry_db):
    conn = open_readonly(telemetry_db)
    before_count = conn.execute("SELECT COUNT(*) FROM auth_events").fetchone()[0]
    evil = "U01'; DROP TABLE auth_events; --"
    result = get_auth_events(conn, evil, *WINDOW)
    assert result["rows"] == []
    assert conn.execute("SELECT COUNT(*) FROM auth_events").fetchone()[0] == before_count
    conn.close()


def test_connection_cannot_write(telemetry_db):
    conn = open_readonly(telemetry_db)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("DELETE FROM auth_events")
    conn.close()


def test_truncation_flag(telemetry_db):
    conn = open_readonly(telemetry_db)
    result = get_auth_events(conn, "U17", *WINDOW, limit=2)
    assert len(result["rows"]) == 2
    assert result["truncated"] is True
    conn.close()


@pytest.mark.parametrize("bad_limit", [0, -1, 501])
def test_bad_limit_rejected(telemetry_db, bad_limit):
    conn = open_readonly(telemetry_db)
    with pytest.raises(ValueError):
        get_auth_events(conn, "U17", *WINDOW, limit=bad_limit)
    conn.close()


def test_missing_database_gives_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        open_readonly(tmp_path / "nope.db")
