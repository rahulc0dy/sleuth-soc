"""Deliver each verdict and report to where analysts work: disk, a webhook, or TheHive.

Sinks are called by code after an investigation finishes; the model has no
way to reach them. Each sink only *publishes* a report. None of them closes
the SIEM alert or takes a response action.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import ssl
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from sleuthsoc.report.verdict import Verdict, render_verdict_markdown

HttpPost = Callable[[str, dict[str, str], bytes, float], int]


class CasePayload(BaseModel):
    alert: dict[str, Any] = Field(default_factory=dict)
    verdict: Verdict
    report_markdown: str = ""
    report: dict[str, Any] | None = None

    def full_markdown(self) -> str:
        parts = [render_verdict_markdown(self.verdict)]
        if self.report_markdown:
            parts.append("---\n\n" + self.report_markdown)
        return "\n".join(parts)


class CaseSink(ABC):
    name = "abstract"

    @abstractmethod
    def publish(self, payload: CasePayload) -> str:
        """Deliver the payload; return a reference (path, URL or ID)."""


class FileCaseSink(CaseSink):
    """``cases/<alert_id>/verdict.json``, ``report.md``, ``report.json`` and ``alert.json``."""

    name = "file"

    def __init__(self, cases_dir: str | Path) -> None:
        self.cases_dir = Path(cases_dir)

    def publish(self, payload: CasePayload) -> str:
        case = self.cases_dir / _safe_name(payload.verdict.alert_id)
        case.mkdir(parents=True, exist_ok=True)
        (case / "verdict.json").write_text(payload.verdict.model_dump_json(indent=2), encoding="utf-8")
        (case / "report.md").write_text(payload.full_markdown(), encoding="utf-8")
        if payload.alert:
            (case / "alert.json").write_text(json.dumps(payload.alert, indent=2, default=str), encoding="utf-8")
        if payload.report is not None:
            (case / "report.json").write_text(json.dumps(payload.report, indent=2, default=str), encoding="utf-8")
        return str(case)


def _require_https(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"):
        return
    raise ValueError(f"Refusing to send case data to {url!r}: use https (http is allowed only to localhost).")


def _default_post(ca_cert: str | None) -> HttpPost:
    ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()

    def post(url: str, headers: dict[str, str], body: bytes, timeout: float) -> int:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310
                return int(resp.status)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Case sink {url} answered HTTP {exc.code}") from exc

    return post


class WebhookCaseSink(CaseSink):
    """POST the payload as JSON. With a secret, adds ``X-SleuthSOC-Signature: sha256=<hmac>``."""

    name = "webhook"

    def __init__(
        self,
        url: str,
        *,
        secret_env: str | None = "SLEUTHSOC_WEBHOOK_SECRET",
        timeout_s: float = 10.0,
        ca_cert: str | None = None,
        post: HttpPost | None = None,
    ) -> None:
        _require_https(url)
        self.url = url
        self.secret = os.environ.get(secret_env) if secret_env else None
        self.timeout_s = timeout_s
        self._post = post or _default_post(ca_cert)

    def publish(self, payload: CasePayload) -> str:
        body = payload.model_dump_json().encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.secret:
            sig = hmac.new(self.secret.encode(), body, hashlib.sha256).hexdigest()
            headers["X-SleuthSOC-Signature"] = f"sha256={sig}"
        status = self._post(self.url, headers, body, self.timeout_s)
        return f"{self.url} (HTTP {status})"


_THEHIVE_SEVERITY = {"true_positive": 3, "undetermined": 2, "benign_true_positive": 1, "false_positive": 1}


class TheHiveCaseSink(CaseSink):
    """Create a TheHive 5 *alert* (``POST /api/v1/alert``). Analysts decide whether it becomes a case."""

    name = "thehive"

    def __init__(
        self,
        url: str,
        *,
        api_key_env: str = "THEHIVE_API_KEY",
        timeout_s: float = 10.0,
        ca_cert: str | None = None,
        post: HttpPost | None = None,
    ) -> None:
        _require_https(url)
        self.url = url.rstrip("/") + "/api/v1/alert"
        key = os.environ.get(api_key_env)
        if not key:
            raise RuntimeError(f"Set {api_key_env} to publish to TheHive.")
        self._auth = f"Bearer {key}"
        self.timeout_s = timeout_s
        self._post = post or _default_post(ca_cert)

    def build_body(self, payload: CasePayload) -> dict[str, Any]:
        v = payload.verdict
        observables = (
            [{"dataType": "hostname", "data": h} for h in v.scope.hosts]
            + [{"dataType": "other", "data": u, "tags": ["user"]} for u in v.scope.users]
            + [{"dataType": "ip", "data": i} for i in v.scope.ips]
            + [{"dataType": "domain", "data": d} for d in v.scope.domains]
        )
        title = payload.alert.get("rule_title") or v.alert_id
        return {
            "type": "sleuthsoc",
            "source": "SleuthSOC",
            "sourceRef": v.alert_id,
            "title": f"[{v.disposition}/{v.confidence}] {title}"[:500],
            "description": payload.full_markdown()[:100_000],
            "severity": _THEHIVE_SEVERITY.get(v.disposition, 2),
            "tags": ["sleuthsoc", f"disposition:{v.disposition}", f"confidence:{v.confidence}"]
            + (["escalate"] if v.escalate else []),
            "observables": observables,
        }

    def publish(self, payload: CasePayload) -> str:
        body = json.dumps(self.build_body(payload)).encode("utf-8")
        headers = {"Content-Type": "application/json", "Authorization": self._auth}
        status = self._post(self.url, headers, body, self.timeout_s)
        return f"thehive:{payload.verdict.alert_id} (HTTP {status})"


def _safe_name(value: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in "-_." else "_" for c in value)[:200]
    return cleaned or "alert"
