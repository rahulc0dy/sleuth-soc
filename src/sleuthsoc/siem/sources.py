"""Where alerts come from: a SIEM's alert index, or a local alerts.jsonl file."""
from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from sleuthsoc.detection.alerts import Alert, read_alerts_jsonl
from sleuthsoc.siem.client import SearchClient, hits
from sleuthsoc.siem.profiles import NORMALISERS, SiemProfile, parse_utc


class AlertSource(ABC):
    name: str = "abstract"

    @abstractmethod
    def fetch(self, since_utc: str, until_utc: str | None = None, *, limit: int = 100) -> list[Alert]:
        """Alerts with ``since_utc < time <= until_utc``, oldest first."""


class JsonlAlertSource(AlertSource):
    """Alerts already on disk, e.g. from ``make alerts`` or ``make lab-data``."""

    name = "jsonl"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def fetch(self, since_utc: str, until_utc: str | None = None, *, limit: int = 100) -> list[Alert]:
        if not self.path.exists():
            return []
        lo = parse_utc(since_utc)
        hi = parse_utc(until_utc) if until_utc else None
        out = []
        for alert in read_alerts_jsonl(self.path):
            ts = parse_utc(alert.timestamp_utc)
            if ts > lo and (hi is None or ts <= hi):
                out.append(alert)
        out.sort(key=lambda a: (a.timestamp_utc, a.alert_id))
        return out[:limit]


class SiemAlertSource(AlertSource):
    """Alerts from a Wazuh or Elastic alert index, through the read-only search client."""

    def __init__(
        self,
        client: SearchClient,
        profile: SiemProfile,
        *,
        index: str | None = None,
        min_level: int = 7,
        rule_ids: list[str] | None = None,
    ) -> None:
        self.client = client
        self.profile = profile
        self.index = index or profile.alert_index
        self.min_level = min_level
        self.rule_ids = rule_ids
        self.name = profile.kind
        self._normalise = NORMALISERS[profile.kind]

    def build_query(self, since_utc: str, until_utc: str | None, limit: int) -> dict[str, Any]:
        rng: dict[str, Any] = {"gt": since_utc}
        if until_utc:
            rng["lte"] = until_utc
        filters: list[dict[str, Any]] = [{"range": {self.profile.alert_time_field: rng}}]
        level = self.profile.level_filter(self.min_level)
        if level:
            filters.append(level)
        if self.profile.open_alert_filter:
            filters.append(self.profile.open_alert_filter)
        if self.rule_ids:
            field = "rule.id" if self.profile.kind == "wazuh" else "kibana.alert.rule.rule_id"
            filters.append({"terms": {field: self.rule_ids}})
        sort: list[dict[str, Any]] = [{self.profile.alert_time_field: {"order": "asc"}}]
        if self.profile.tiebreak_field:
            sort.append({self.profile.tiebreak_field: {"order": "asc"}})
        return {"size": limit, "sort": sort, "query": {"bool": {"filter": filters}}}

    def fetch(self, since_utc: str, until_utc: str | None = None, *, limit: int = 100) -> list[Alert]:
        response = self.client.search(self.index, self.build_query(since_utc, until_utc, limit))
        alerts = []
        for hit in hits(response):
            try:
                alerts.append(self._normalise(hit))
            except (ValueError, TypeError, KeyError):
                continue  # malformed alert documents are skipped, not fatal
        return alerts
