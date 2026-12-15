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

The cost is that the snapshot is only as wide as its queries. A first round
fetches events sharing the alert's host, user or IP. A second, smaller round
then fetches events for the new hosts, users and IPs that the first round
revealed (the most frequent few, minus noise such as SYSTEM or loopback), so
one hop of lateral movement is visible. Activity two hops away is still not
in it. ``manifest.json`` records both queries and whether either event cap was
hit, and the report lists a truncated snapshot as a gap.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sleuthsoc.detection.alerts import Alert
from sleuthsoc.ingest.pipeline import build_telemetry_db
from sleuthsoc.siem.client import SearchClient, hits
from sleuthsoc.siem.profiles import SiemProfile, get_path

# Values that name no real entity, or one too common to be worth a second-hop query.
_NOISE_USERS = {"-", "system", "local service", "network service", "anonymous logon", "dwm-1", "umfd-0"}
_NOISE_IPS = {"-", "127.0.0.1", "::1", "0.0.0.0", "::"}
DEFAULT_SECOND_HOP_ENTITIES = 10
DEFAULT_SECOND_HOP_EVENTS = 5000


class SecondHop(BaseModel):
    """The bounded second snapshot round for entities the first round revealed."""

    entities: dict[str, list[str]] = Field(default_factory=dict)
    events_fetched: int = 0
    truncated: bool = False
    max_events: int = 0
    query: dict[str, Any] = Field(default_factory=dict)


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
    second_hop: SecondHop | None = None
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
        second_hop_entities: int = DEFAULT_SECOND_HOP_ENTITIES,
        second_hop_max_events: int = DEFAULT_SECOND_HOP_EVENTS,
    ) -> None:
        self.client = client
        self.profile = profile
        self.index = index or profile.event_index
        self.max_events = max_events
        self.page_size = min(page_size, max_events)
        # 0 disables the second round.
        self.second_hop_entities = second_hop_entities
        self.second_hop_max_events = second_hop_max_events

    def build_query(self, alert: Alert, window: tuple[str, str]) -> dict[str, Any]:
        entities = {
            "host": [alert.host_id] if alert.host_id else [],
            "user": [alert.user_id] if alert.user_id else [],
            "ip": [alert.src_ip] if alert.src_ip else [],
        }
        if not any(entities.values()):
            raise ValueError(f"Alert {alert.alert_id} names no host, user or IP to scope a snapshot.")
        return self.build_entity_query(entities, window)

    def build_entity_query(self, entities: dict[str, list[str]], window: tuple[str, str]) -> dict[str, Any]:
        """Query for events in ``window`` touching any of the given hosts, users or IPs."""
        should: list[dict[str, Any]] = []
        for host in entities.get("host", []):
            should += [{"term": {f: host}} for f in self.profile.host_fields]
        users = entities.get("user", [])
        if users:
            names = sorted({n for u in users for n in (u, u.split("\\")[-1])})
            should += [{"terms": {f: names}} for f in self.profile.user_fields]
        for ip in entities.get("ip", []):
            should += [{"term": {f: ip}} for f in self.profile.ip_fields]
        if not should:
            raise ValueError("No host, user or IP to scope a snapshot query.")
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
        docs, truncated = self._fetch_query(query, self.max_events)
        return docs, truncated, query

    def discover_entities(self, alert: Alert, docs: list[dict[str, Any]]) -> dict[str, list[str]]:
        """The most frequent hosts, users and IPs in ``docs`` that the alert did not name.

        Noise (SYSTEM and service accounts, machine accounts ending in ``$``, loopback
        and unspecified addresses) is skipped. At most ``second_hop_entities`` in total.
        """
        known_hosts = {alert.host_id.lower()} if alert.host_id else set()
        known_users = {alert.user_id.split("\\")[-1].lower()} if alert.user_id else set()
        known_ips = {alert.src_ip} if alert.src_ip else set()
        counts: Counter[tuple[str, str]] = Counter()
        for doc in docs:
            for kind, fields in (
                ("host", self.profile.host_fields),
                ("user", self.profile.user_fields),
                ("ip", self.profile.ip_fields),
            ):
                for f in fields:
                    for value in _values(get_path(doc, f)):
                        if kind == "host" and value.lower() not in known_hosts:
                            counts[(kind, value)] += 1
                        elif kind == "user":
                            short = value.split("\\")[-1].lower()
                            if short not in known_users and short not in _NOISE_USERS and not short.endswith("$"):
                                counts[(kind, value)] += 1
                        elif kind == "ip" and value not in known_ips and value not in _NOISE_IPS:
                            if not value.lower().startswith("fe80:"):
                                counts[(kind, value)] += 1
        picked: dict[str, list[str]] = {"host": [], "user": [], "ip": []}
        for (kind, value), _n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[: self.second_hop_entities]:
            picked[kind].append(value)
        return {k: v for k, v in picked.items() if v}

    def fetch_second_hop(
        self, alert: Alert, window: tuple[str, str], first_round: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], SecondHop | None]:
        """Fetch events for entities the first round revealed; returns only new documents."""
        if self.second_hop_entities <= 0 or self.second_hop_max_events <= 0:
            return [], None
        entities = self.discover_entities(alert, first_round)
        if not entities:
            return [], None
        query = self.build_entity_query(entities, window)
        docs, truncated = self._fetch_query(query, self.second_hop_max_events)
        seen = {_doc_key(d) for d in first_round}
        new = [d for d in docs if _doc_key(d) not in seen]
        return new, SecondHop(
            entities=entities,
            events_fetched=len(new),
            truncated=truncated,
            max_events=self.second_hop_max_events,
            query=query,
        )

    def _fetch_query(self, query: dict[str, Any], cap: int) -> tuple[list[dict[str, Any]], bool]:
        docs: list[dict[str, Any]] = []
        seen: set[str] = set()
        search_after = None
        while True:
            # Ask for one document past the cap so a truncated snapshot is detectable.
            remaining = cap + 1 - len(docs)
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
        truncated = len(docs) > cap
        return docs[:cap], truncated


def _values(value: Any) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    return [str(v).strip() for v in items if v not in (None, "") and str(v).strip()]


def _doc_key(doc: dict[str, Any]) -> str:
    meta = doc.get("_siem") or {}
    return f"{meta.get('_index')}/{meta.get('_id')}"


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
    extra, second_hop = fetcher.fetch_second_hop(alert, win, docs)
    docs = docs + extra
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
        truncated=truncated or bool(second_hop and second_hop.truncated),
        max_events=fetcher.max_events,
        query=query,
        second_hop=second_hop,
        db_path=str(db_path),
        ingest_report=json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {},
    )
    (case / "manifest.json").write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
    return manifest
