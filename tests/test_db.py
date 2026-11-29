import sqlite3

import pytest

from sleuthsoc.tools.db import get_auth_events, open_readonly

WINDOW = ("2026-11-21T02:55:00Z", "2026-11-21T03:30:00Z")


def test_finds_the_u17_incident_window(toy_db):
    conn = open_readonly(toy_db)
    result = get_auth_events(conn, "U17", *WINDOW)
    ids = [r["event_id"] for r in result["rows"]]
    assert ids == ["a-009", "a-010", "a-011", "a-012", "a-013"]
    assert result["truncated"] is False


def test_rows_are_oldest_first(toy_db):
    conn = open_readonly(toy_db)
    times = [r["timestamp_utc"] for r in get_auth_events(conn, "U17", *WINDOW)["rows"]]
    assert times == sorted(times)


def test_sql_injection_string_is_just_a_name_nobody_has(toy_db):
    conn = open_readonly(toy_db)
    evil = "U01'; DROP TABLE auth_events; --"
    result = get_auth_events(conn, evil, *WINDOW)
    assert result["rows"] == []
    # table must still exist and still hold all 16 rows
    assert conn.execute("SELECT COUNT(*) FROM auth_events").fetchone()[0] == 16


def test_connection_cannot_write(toy_db):
    conn = open_readonly(toy_db)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("DELETE FROM auth_events")


def test_truncation_flag(toy_db):
    conn = open_readonly(toy_db)
    result = get_auth_events(conn, "U17", *WINDOW, limit=2)
    assert len(result["rows"]) == 2
    assert result["truncated"] is True


@pytest.mark.parametrize("bad_limit", [0, -1, 501])
def test_bad_limit_rejected(toy_db, bad_limit):
    conn = open_readonly(toy_db)
    with pytest.raises(ValueError):
        get_auth_events(conn, "U17", *WINDOW, limit=bad_limit)


def test_missing_database_gives_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        open_readonly(tmp_path / "nope.db")
