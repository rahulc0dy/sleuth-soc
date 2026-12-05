"""Unwrap Splunk search exports (e.g. Boss of the SOC datasets) into flat Windows events.

Splunk's JSON export writes one object per line, usually shaped as
``{"preview": false, "result": {"_raw": ..., "_time": ..., "host": ...,
"sourcetype": ..., <extracted fields>}}``. Three ``_raw`` shapes are handled:

1. XML (``XmlWinEventLog:*`` sourcetypes) -> parsed with ``windows_xml``.
2. JSON (Winlogbeat / Sysmon-as-JSON) -> decoded and passed through.
3. Classic ``WinEventLog:*`` text -> Splunk's extracted fields are used
   (``EventCode``, ``ComputerName``, ``Logon_Type``, ``Account_Name``,
   ``Source_Network_Address``, ...).

Shape 3 relies on the field names produced by the Splunk Add-on for Windows.
It is best-effort: check the counts printed by ``make data`` against your
export before trusting it.
"""
from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from typing import Any

from sleuthsoc.ingest.adapters.windows_xml import parse_event_xml

# Splunk TA field -> Windows/Sysmon field name expected by SysmonAdapter.
_CLASSIC_FIELD_MAP = {
    "EventCode": "EventID",
    "ComputerName": "Computer",
    "RecordNumber": "EventRecordID",
    "Logon_Type": "LogonType",
    "Source_Network_Address": "IpAddress",
    "New_Process_Name": "NewProcessName",
    "Process_Command_Line": "CommandLine",
    "New_Process_ID": "NewProcessId",
    "Creator_Process_ID": "ProcessId",
}


def _last(value: Any) -> Any:
    """Splunk multi-value fields arrive as lists; the target account is the last value."""
    if isinstance(value, list):
        return value[-1] if value else None
    return value


def _from_classic_fields(result: dict[str, Any]) -> dict[str, Any] | None:
    if "EventCode" not in result:
        return None
    flat: dict[str, Any] = {}
    for src, dst in _CLASSIC_FIELD_MAP.items():
        if src in result and result[src] not in (None, ""):
            flat[dst] = _last(result[src])
    flat.setdefault("Computer", result.get("host"))
    account = result.get("Account_Name")
    if account is not None:
        flat["TargetUserName"] = _last(account)
        if isinstance(account, list) and len(account) > 1:
            flat["SubjectUserName"] = account[0]
    if result.get("_time"):
        flat["@timestamp"] = result["_time"]
    try:
        flat["EventID"] = int(flat["EventID"])
    except (KeyError, TypeError, ValueError):
        return None
    return flat


def unwrap_result(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Turn one Splunk ``result`` object into zero or more flat event dicts."""
    raw = result.get("_raw")
    if isinstance(raw, str):
        stripped = raw.lstrip()
        if stripped.startswith("<"):
            events = parse_event_xml(stripped)
            for ev in events:
                ev.setdefault("Computer", result.get("host"))
            return events
        if stripped.startswith("{"):
            try:
                decoded = json.loads(stripped)
            except json.JSONDecodeError:
                decoded = None
            if isinstance(decoded, dict):
                return [decoded]
    classic = _from_classic_fields(result)
    return [classic] if classic else []


def is_splunk_export_record(record: dict[str, Any]) -> bool:
    return isinstance(record.get("result"), dict) and (
        "_raw" in record["result"] or "sourcetype" in record["result"]
    )


def iter_splunk_records(records: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """Yield flat Windows events from Splunk export records; non-results are skipped."""
    for rec in records:
        result = rec.get("result") if isinstance(rec.get("result"), dict) else None
        if result is None:
            continue
        yield from unwrap_result(result)
