"""Timestamp normalisation. Every timeline bug in Phase 2 starts here."""
import re

import pandas as pd

# A timestamp must end in Z or a UTC offset such as +05:30 / -0500.
_HAS_TZ = re.compile(r"(?:Z|[+-]\d{2}:?\d{2})$")


def to_utc(values) -> pd.Series:
    """Parse ISO-8601 strings with mixed offsets into one UTC timeline.

    Strings with no timezone are rejected. pandas would otherwise silently
    treat them as UTC, which can shift an event by hours and corrupt ordering.
    """
    s = pd.Series(list(values), dtype="object").astype(str)
    naive = ~s.str.contains(_HAS_TZ)
    if naive.any():
        bad = s[naive].tolist()
        raise ValueError(f"timestamps without timezone: {bad}")
    return pd.to_datetime(s, utc=True, format="ISO8601")
