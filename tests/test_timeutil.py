import pytest

from sleuthsoc.ingest.timeutil import to_utc


def test_mixed_offsets_land_on_one_timeline():
    out = to_utc(["2026-11-21T03:00:05Z", "2026-11-21T08:30:05+05:30", "2026-11-20T22:00:05-0500"])
    assert [t.strftime("%Y-%m-%dT%H:%M:%S") for t in out] == [
        "2026-11-21T03:00:05", "2026-11-21T03:00:05", "2026-11-21T03:00:05"
    ]
    assert str(out.dt.tz) == "UTC"


def test_naive_timestamps_are_rejected():
    with pytest.raises(ValueError, match="without timezone"):
        to_utc(["2026-11-21T03:00:05Z", "2026-11-21T03:00:05"])


def test_date_only_is_rejected():
    with pytest.raises(ValueError):
        to_utc(["2026-11-21"])
