"""Poll an alert source and hand each new alert to a handler, read-only and fail-closed.

The poller only reads. It remembers the newest alert time it has seen and the
IDs of recent alerts in a small state file, re-reads a short overlap each
poll to catch alerts the SIEM indexed late, and skips duplicates. It caps how
many alerts it hands over per poll, so a flood of alerts cannot run up model
costs; the rest wait for the next poll.

If the handler raises, the alert is still reported, as ``not_investigated``,
through ``on_failure``. After ``breaker_threshold`` failures in a row (the
model provider is down, say) a circuit breaker opens: the poller stops
handling alerts for ``breaker_cooldown_s`` and leaves the rest unconsumed, to
be picked up when it closes. The poller never closes or changes an alert in
the SIEM; analysts keep triaging there as usual.
"""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from sleuthsoc.detection.alerts import Alert
from sleuthsoc.siem.profiles import parse_utc
from sleuthsoc.siem.sources import AlertSource

logger = logging.getLogger("sleuthsoc.poller")

_MAX_REMEMBERED = 5000


class PollState(BaseModel):
    last_seen_utc: str
    seen_ids: list[str] = Field(default_factory=list)
    polls: int = 0
    handled: int = 0
    failed: int = 0
    consecutive_failures: int = 0
    breaker_open_until: str | None = None


class AlertPoller:
    def __init__(
        self,
        source: AlertSource,
        handler: Callable[[Alert], Any],
        *,
        state_path: str | Path,
        start_utc: str | None = None,
        overlap_s: int = 120,
        max_per_poll: int = 10,
        on_failure: Callable[[Alert, Exception], None] | None = None,
        breaker_threshold: int = 3,
        breaker_cooldown_s: int = 600,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.breaker_threshold = breaker_threshold
        self.breaker_cooldown = timedelta(seconds=breaker_cooldown_s)
        self._now = clock or (lambda: datetime.now(timezone.utc))
        self.source = source
        self.handler = handler
        self.state_path = Path(state_path)
        self.overlap = timedelta(seconds=overlap_s)
        self.max_per_poll = max_per_poll
        self.on_failure = on_failure
        self.state = self._load_state(start_utc)

    def _load_state(self, start_utc: str | None) -> PollState:
        if self.state_path.exists():
            return PollState.model_validate_json(self.state_path.read_text(encoding="utf-8"))
        start = start_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return PollState(last_seen_utc=start)

    def _save_state(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(self.state.model_dump_json(indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def poll_once(self) -> list[tuple[Alert, Any]]:
        """Fetch new alerts and handle up to ``max_per_poll`` of them, oldest first."""
        if self.breaker_open:
            return []
        since = parse_utc(self.state.last_seen_utc) - self.overlap
        since_s = since.strftime("%Y-%m-%dT%H:%M:%SZ")
        # Fetch extra so duplicates from the overlap window do not crowd out new alerts.
        fetched = self.source.fetch(since_s, limit=self.max_per_poll + len(self.state.seen_ids[-500:]) + 10)
        seen = set(self.state.seen_ids)
        fresh = [a for a in fetched if (a.external_id or a.alert_id) not in seen][: self.max_per_poll]
        self.state.polls += 1
        results: list[tuple[Alert, Any]] = []
        for alert in fresh:
            key = alert.external_id or alert.alert_id
            try:
                outcome = self.handler(alert)
                self.state.handled += 1
                self.state.consecutive_failures = 0
            except Exception as exc:  # fail closed: report, never drop silently
                logger.exception("Handler failed for alert %s", alert.alert_id)
                self.state.failed += 1
                self.state.consecutive_failures += 1
                outcome = exc
                if self.on_failure is not None:
                    self.on_failure(alert, exc)
                if self.state.consecutive_failures >= self.breaker_threshold:
                    until = self._now() + self.breaker_cooldown
                    self.state.breaker_open_until = until.strftime("%Y-%m-%dT%H:%M:%SZ")
                    logger.error("Circuit breaker open until %s", self.state.breaker_open_until)
                    results.append((alert, outcome))
                    self.state.seen_ids.append(key)
                    self._save_state()
                    break
            results.append((alert, outcome))
            self.state.seen_ids.append(key)
            if alert.timestamp_utc > self.state.last_seen_utc:
                self.state.last_seen_utc = alert.timestamp_utc
            self._save_state()  # after every alert, so a crash never re-runs finished work
        self.state.seen_ids = self.state.seen_ids[-_MAX_REMEMBERED:]
        self._save_state()
        return results

    @property
    def breaker_open(self) -> bool:
        if not self.state.breaker_open_until:
            return False
        if self._now() >= parse_utc(self.state.breaker_open_until):
            self.state.breaker_open_until = None
            self.state.consecutive_failures = 0
            return False
        return True

    def run_forever(self, interval_s: float, stop: threading.Event | None = None) -> None:
        stop = stop or threading.Event()
        while not stop.is_set():
            try:
                handled = self.poll_once()
                if handled:
                    logger.info("Handled %d alert(s)", len(handled))
            except Exception:  # the SIEM being down must not kill the poller
                logger.exception("Poll failed; retrying in %.0fs", interval_s)
            stop.wait(interval_s)
