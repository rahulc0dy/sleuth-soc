"""Parse Windows Event Log XML into the flat field dictionaries SysmonAdapter expects.

Handles the XML produced by ``wevtutil qe <log> /f:xml``, EVTX-to-XML
converters, and the ``_raw`` field of Splunk ``XmlWinEventLog`` events. Each
``<Event>`` becomes::

    {"EventID": 1, "Computer": "...", "@timestamp": "<SystemTime>",
     "EventRecordID": "...", "Channel": "...", "Provider": "...",
     <every EventData/Data Name=...>: <text>}

Parsing uses the standard-library expat parser, which does not resolve
external entities. Log content is still untrusted and is never executed.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path
from typing import Any

_XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>")
_NS_RE = re.compile(r"^\{[^}]*\}")


def _local(tag: str) -> str:
    return _NS_RE.sub("", tag)


def _child(elem: ET.Element, name: str) -> ET.Element | None:
    for c in elem:
        if _local(c.tag) == name:
            return c
    return None


def event_element_to_dict(event: ET.Element) -> dict[str, Any]:
    """Flatten one ``<Event>`` element."""
    flat: dict[str, Any] = {}
    system = _child(event, "System")
    if system is not None:
        for c in system:
            name = _local(c.tag)
            if name == "EventID":
                text = (c.text or "").strip()
                flat["EventID"] = int(text) if text.isdigit() else text
            elif name == "TimeCreated":
                if c.get("SystemTime"):
                    flat["@timestamp"] = c.get("SystemTime")
            elif name == "Provider":
                if c.get("Name"):
                    flat["Provider"] = c.get("Name")
            elif name in ("EventRecordID", "Channel", "Computer", "Level", "Task"):
                flat[name] = (c.text or "").strip()
            elif name == "Security" and c.get("UserID"):
                flat["SecurityUserID"] = c.get("UserID")
            elif name == "Execution":
                if c.get("ProcessID"):
                    flat["ExecutionProcessID"] = c.get("ProcessID")

    for section in ("EventData", "UserData"):
        data = _child(event, section)
        if data is None:
            continue
        if section == "UserData":
            # UserData wraps one provider-specific element whose children are fields.
            data = next(iter(data), None)
            if data is None:
                continue
        for idx, item in enumerate(data):
            key = item.get("Name") or _local(item.tag)
            if key == "Data":
                key = f"Data{idx}"
            flat.setdefault(key, (item.text or "").strip())
    return flat


def parse_event_xml(text: str) -> list[dict[str, Any]]:
    """Parse a string holding one ``<Event>``, an ``<Events>`` wrapper, or many events."""
    body = _XML_DECL_RE.sub("", text).strip()
    if not body:
        return []
    root = ET.fromstring(f"<SleuthSOCWrapper>{body}</SleuthSOCWrapper>")
    return [event_element_to_dict(e) for e in root.iter() if _local(e.tag) == "Event"]


def iter_xml_file(path: str | Path) -> Iterator[dict[str, Any]]:
    """Yield flattened events from an XML export file."""
    yield from parse_event_xml(Path(path).read_text(encoding="utf-8-sig"))
