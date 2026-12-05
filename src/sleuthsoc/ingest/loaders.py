"""Format-detecting loader for real-world Windows telemetry exports.

Supported inputs (detected per file):

* ``.jsonl`` / ``.json``  - OTRF Security-Datasets (Mordor), Winlogbeat, flat Sysmon JSON,
                            JSON arrays, and Splunk JSON exports (``{"result": {...}}``)
* ``.xml``                - ``wevtutil qe /f:xml`` output or any file of ``<Event>`` elements
* ``.zip``                - archives of the above (OTRF datasets ship zipped)

Every file is normalised with ``SysmonAdapter(errors="skip")``: malformed or
unsupported records are counted, not fatal, and the counts are returned so a
build can report exactly what was kept.
"""
from __future__ import annotations

import json
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sleuthsoc.ingest.adapters.splunk_export import is_splunk_export_record, unwrap_result
from sleuthsoc.ingest.adapters.sysmon import SysmonAdapter, make_event_ids_unique
from sleuthsoc.ingest.adapters.windows_xml import parse_event_xml

RAW_SUFFIXES = (".jsonl", ".json", ".xml", ".zip")
_MEMBER_SUFFIXES = (".jsonl", ".json", ".xml")


@dataclass
class LoadResult:
    """Canonical rows plus an account of how they were produced."""

    source: str
    scenario_id: str
    buckets: dict[str, list[dict[str, Any]]]
    stats: dict[str, Any] = field(default_factory=dict)

    @property
    def total_rows(self) -> int:
        return sum(len(v) for v in self.buckets.values())


def scenario_id_for(path: str | Path) -> str:
    """Derive a scenario ID from a file name: ``apt29_day1.json.zip`` -> ``apt29_day1``."""
    name = Path(path).name.removesuffix(".zip")
    for suffix in (".jsonl", ".json", ".xml"):
        name = name.removesuffix(suffix)
    return name or "raw"


def _iter_json_text(text: str) -> Iterator[dict[str, Any]]:
    body = text.strip()
    if not body:
        return
    if body.startswith("["):
        for item in json.loads(body):
            if isinstance(item, dict):
                yield item
        return
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            # Counted later as a failed record via a sentinel.
            yield {"__sleuthsoc_parse_error__": line[:200]}
            continue
        if isinstance(item, dict):
            yield item


def _flatten_records(records: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """Unwrap Splunk exports; pass everything else through unchanged."""
    for rec in records:
        if is_splunk_export_record(rec):
            yield from unwrap_result(rec["result"])
        else:
            yield rec


def _records_from_text(name: str, text: str) -> list[dict[str, Any]]:
    if name.lower().endswith(".xml"):
        return parse_event_xml(text)
    return list(_flatten_records(_iter_json_text(text)))


def iter_raw_records(path: str | Path) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """Yield ``(member_name, records)`` for a raw file or each member of a zip."""
    src = Path(path)
    if src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src) as zf:
            for info in zf.infolist():
                if info.is_dir() or not info.filename.lower().endswith(_MEMBER_SUFFIXES):
                    continue
                text = zf.read(info).decode("utf-8-sig", errors="replace")
                yield f"{src.name}:{info.filename}", _records_from_text(info.filename, text)
        return
    text = src.read_text(encoding="utf-8-sig", errors="replace")
    yield src.name, _records_from_text(src.name, text)


def load_raw_file(
    path: str | Path,
    *,
    scenario_id: str | None = None,
    environment_id: str | None = None,
    existing_ids: set[str] | None = None,
) -> LoadResult:
    """Load one raw export into canonical buckets with collision-free event IDs."""
    sid = scenario_id or scenario_id_for(path)
    env = environment_id or sid
    adapter = SysmonAdapter(scenario_id=sid, environment_id=env, errors="skip")
    merged: dict[str, list[dict[str, Any]]] = {
        "auth_events": [],
        "process_events": [],
        "network_events": [],
        "dns_events": [],
    }
    totals: dict[str, Any] = {
        "records_seen": 0,
        "records_kept": 0,
        "records_skipped_unsupported": 0,
        "records_failed": 0,
        "json_lines_unparseable": 0,
        "error_samples": [],
        "members": [],
    }
    for member, records in iter_raw_records(path):
        clean = []
        for rec in records:
            if "__sleuthsoc_parse_error__" in rec:
                totals["json_lines_unparseable"] += 1
            else:
                clean.append(rec)
        buckets = adapter.normalise_records(clean)
        stats = adapter.last_stats.as_dict()
        for key in ("records_seen", "records_kept", "records_skipped_unsupported", "records_failed"):
            totals[key] += stats[key]
        totals["error_samples"].extend(stats["error_samples"][: 5 - len(totals["error_samples"])])
        totals["members"].append(member)
        for table, rows in buckets.items():
            merged[table].extend(rows)

    totals.update(make_event_ids_unique(merged, existing_ids=existing_ids))
    totals["rows_by_table"] = {t: len(r) for t, r in merged.items()}
    return LoadResult(source=str(path), scenario_id=sid, buckets=merged, stats=totals)


def find_raw_files(raw_dir: str | Path) -> list[Path]:
    """All supported raw exports under ``raw_dir``, sorted for reproducible builds."""
    root = Path(raw_dir)
    if not root.exists():
        return []
    return sorted(
        p for p in root.rglob("*") if p.is_file() and p.name.lower().endswith(RAW_SUFFIXES)
    )
