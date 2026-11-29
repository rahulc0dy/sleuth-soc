from datetime import timezone

import pytest
from pydantic import ValidationError

from sleuthsoc.ingest.models import AuthEvent

GOOD = {
    "event_id": "a-012",
    "timestamp_utc": "2026-11-21T03:02:19Z",
    "user_id": "U17",
    "host_id": "W23",
    "event_type": "logon_success",
    "logon_type": 10,
    "src_ip": "203.0.113.50",
}


def test_valid_event_parses():
    ev = AuthEvent(**GOOD)
    assert ev.timestamp_utc.tzinfo == timezone.utc
    assert str(ev.src_ip) == "203.0.113.50"


def test_offset_timestamp_is_converted_to_utc():
    ev = AuthEvent(**{**GOOD, "timestamp_utc": "2026-11-21T08:32:19+05:30"})
    assert ev.timestamp_utc.hour == 3 and ev.timestamp_utc.minute == 2


@pytest.mark.parametrize("field,value", [
    ("event_type", "logon_maybe"),
    ("logon_type", 99),
    ("src_ip", "not-an-ip"),
    ("timestamp_utc", "2026-11-21T03:02:19"),   # no timezone
    ("user_id", ""),
])
def test_bad_values_rejected(field, value):
    with pytest.raises(ValidationError):
        AuthEvent(**{**GOOD, field: value})


def test_unknown_field_rejected():
    with pytest.raises(ValidationError):
        AuthEvent(**{**GOOD, "surprise": 1})


def test_event_is_immutable():
    ev = AuthEvent(**GOOD)
    with pytest.raises(ValidationError):
        ev.user_id = "U99"


def test_round_trip_through_json():
    ev = AuthEvent(**GOOD)
    assert AuthEvent.model_validate_json(ev.model_dump_json()) == ev
