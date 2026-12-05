"""Flatten Wazuh Windows ``eventchannel`` documents into Sysmon/Security field names.

Wazuh stores Windows events under ``data.win.system`` and ``data.win.eventdata``
with lower-camel-case keys (``commandLine``, ``processGuid``, ``targetUserName``)
and often doubles backslashes in values. This turns one Wazuh alert or archive
document into the flat field names the Sysmon adapter and Sigma rules expect
(``CommandLine``, ``ProcessGuid``, ``TargetUserName``).
"""
from __future__ import annotations

from typing import Any


def is_wazuh_windows(record: dict[str, Any]) -> bool:
    data = record.get("data")
    return isinstance(data, dict) and isinstance(data.get("win"), dict)


def _cap(key: str) -> str:
    return key[:1].upper() + key[1:] if key else key


def _unescape(value: Any) -> Any:
    if isinstance(value, str) and "\\\\" in value:
        return value.replace("\\\\", "\\")
    return value


def flatten_wazuh_windows(record: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Return ``(event_id, flat_fields)`` for a Wazuh Windows document."""
    win = record["data"]["win"]
    system = win.get("system") or {}
    eventdata = win.get("eventdata") or {}
    flat: dict[str, Any] = {_cap(k): _unescape(v) for k, v in eventdata.items() if not isinstance(v, (dict, list))}
    flat.setdefault("Computer", system.get("computer") or (record.get("agent") or {}).get("name"))
    if system.get("eventRecordID"):
        flat.setdefault("EventRecordID", system.get("eventRecordID"))
    ts = system.get("systemTime") or record.get("timestamp") or record.get("@timestamp")
    if ts:
        flat.setdefault("@timestamp", _wazuh_ts(str(ts)))
    try:
        ev_id = int(system.get("eventID") or 0)
    except (TypeError, ValueError):
        ev_id = 0
    return ev_id, flat


def _wazuh_ts(raw: str) -> str:
    """'2027-01-10T14:02:03.123+0000' -> '2027-01-10T14:02:03.123+00:00' (Python 3.10 needs the colon)."""
    if len(raw) >= 5 and raw[-5] in "+-" and raw[-4:].isdigit():
        return raw[:-2] + ":" + raw[-2:]
    return raw
