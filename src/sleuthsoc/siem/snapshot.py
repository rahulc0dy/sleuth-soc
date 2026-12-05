"""Copy the telemetry one alert needs out of the SIEM into a local, read-only case snapshot.

The agent's tools never query the SIEM directly. For each alert SleuthSOC
pulls the raw events around it (same host, user or IP, inside the
investigation window, up to a cap), stores them unchanged as
``cases/<alert_id>/raw/<alert_id>.jsonl``, and builds ``telemetry.db`` from
them with the normal loaders. This has three effects:

* every citation points at a row whose raw SIEM document (with its ``_id``)
  is kept next to the report;
* the investigation can be re-run later, offline, on exactly the data the
  agent saw, which is what evaluation and audits need;
* the SIEM sees a few bounded searches per alert instead of one per tool call.

The cost is that the snapshot is only as wide as its query. Activity on other
hosts by other accounts is not in it. ``manifest.json`` records the query and
whether the event cap was hit, and the report lists a truncated snapshot as a
gap.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sleuthsoc.detection.alerts import Alert
from sleuthsoc.ingest.pipeline import build_telemetry_db
from sleuthsoc.siem.client import SearchClient, hits
from sleuthsoc.siem.profiles import SiemProfile


class SnapshotManifest(BaseModel):
    alert_id: str
    siem: str
    index: str
    window: tuple[str, str]
    entities: dict[str, Any] = Field(default_factory=dict)
    events_fetched: int = 0
    truncated: bool = False
    max_events: int
    query: dict[str, Any] = Field(default_factory=dict)
    created_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    db_path: str = ""
    ingest_report: dict[str, Any] = Field(default_factory=dict)


class SiemEventFetcher:
    """Fetch raw events for one alert's window and entities, paging with ``search_after``."""

    def __init__(
        self,
        client: SearchClient,
        profile: SiemProfile,
        *,
        index: str | None = None,
        max_events: int = 20000,
        page_size: int = 1000,
    ) -> None:
        self.client = client
        self.profile = profile
        self.index = index or profile.event_index
        self.max_events = max_events
        self.page_size = min(page_size, max_events)

    def build_query(self, alert: Alert, window: tuple[str, str]) -> dict[str, Any]:
        should: list[dict[str, Any]] = []
        if alert.host_id:
            should += [{"term": {f: alert.host_id}} for f in self.profile.host_fields]
        if alert.user_id:
            names = {alert.user_id, alert.user_id.split("\\")[-1]}
            should += [{"terms": {f: sorted(names)}} for f in self.profile.user_fields]
        if alert.src_ip:
            should += [{"term": {f: alert.src_ip}} for f in self.profile.ip_fields]
        if not should:
            raise ValueError(f"Alert {alert.alert_id} names no host, user or IP to scope a snapshot.")
        filters = [{"range": {self.profile.time_field: {"gte": window[0], "lte": window[1]}}}]
        filters += self.profile.extra_event_filter
        sort: list[dict[str, Any]] = [{self.profile.time_field: {"order": "asc"}}]
        if self.profile.tiebreak_field:
            sort.append({self.profile.tiebreak_field: {"order": "asc"}})
        return {
            "size": self.page_size,
            "sort": sort,
            "query": {"bool": {"filter": filters, "should": should, "minimum_should_match": 1}},
        }

    def fetch(self, alert: Alert, window: tuple[str, str]) -> tuple[list[dict[str, Any]], bool, dict[str, Any]]:
        """Return ``(documents, truncated, query)``. Each document keeps its SIEM ``_id`` and ``_index``."""
        query = self.build_query(alert, window)
        docs: list[dict[str, Any]] = []
        seen: set[str] = set()
        search_after = None
        while True:
            # Ask for one document past the cap so a truncated snapshot is detectable.
            remaining = self.max_events + 1 - len(docs)
            if remaining <= 0:
                break
            body = dict(query)
            body["size"] = min(self.page_size, remaining)
            if search_after is not None:
                body["search_after"] = search_after
            page = hits(self.client.search(self.index, body))
            if not page:
                break
            for hit in page:
                key = f"{hit.get('_index')}/{hit.get('_id')}"
                if key in seen:
                    continue
                seen.add(key)
                doc = dict(hit.get("_source") or {})
                doc["_siem"] = {"_id": hit.get("_id"), "_index": hit.get("_index")}
                docs.append(doc)
            if len(page) < body["size"] or not page[-1].get("sort"):
                break
            search_after = page[-1]["sort"]
        truncated = len(docs) > self.max_events
        return docs[: self.max_events], truncated, query


def build_case_snapshot(
    alert: Alert,
    fetcher: SiemEventFetcher,
    case_dir: str | Path,
    *,
    window: tuple[str, str] | None = None,
) -> SnapshotManifest:
    """Fetch, store and load one alert's telemetry; returns the manifest (db path inside)."""
    case = Path(case_dir)
    raw_dir = case / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    win = window or alert.investigation_window()
    docs, truncated, query = fetcher.fetch(alert, win)
    raw_path = raw_dir / f"{alert.alert_id}.jsonl"
    with raw_path.open("w", encoding="utf-8") as fh:
        for doc in docs:
            fh.write(json.dumps(doc, sort_keys=True) + "\n")
    db_path = case / "telemetry.db"
    build_telemetry_db(db_path, curated_dir=case / "_no_curated_", raw_dir=raw_dir)
    report_path = db_path.with_name(f"{db_path.name}.ingest.json")
    manifest = SnapshotManifest(
        alert_id=alert.alert_id,
        siem=fetcher.profile.kind,
        index=fetcher.index,
        window=win,
        entities={"host": alert.host_id, "user": alert.user_id, "ip": alert.src_ip},
        events_fetched=len(docs),
        truncated=truncated,
        max_events=fetcher.max_events,
        query=query,
        db_path=str(db_path),
        ingest_report=json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {},
    )
    (case / "manifest.json").write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
    return manifest
