"""Read-only client for the OpenSearch / Elasticsearch ``_search`` API.

The Wazuh indexer is an OpenSearch fork, so one client serves Wazuh,
OpenSearch and Elasticsearch. It can only send ``POST /<index>/_search``: no
other path, method or endpoint is reachable through it, so a bug or a prompt
injection elsewhere cannot use it to change the SIEM. Give it credentials
scoped to read alerts and search events as well; the client is one layer, the
SIEM role is another.

TLS certificates are always verified. For a self-signed Wazuh indexer, pass
the CA bundle (``root-ca.pem``) as ``ca_cert``.
"""
from __future__ import annotations

import base64
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from sleuthsoc.config import SiemConfig

Transport = Callable[[str, dict[str, str], bytes, float], dict[str, Any]]

_INDEX_RE = re.compile(r"^[A-Za-z0-9_.*,\-]{1,255}$")
MAX_RESPONSE_BYTES = 50_000_000


class SiemError(RuntimeError):
    """The SIEM could not be queried (network, auth, TLS or query error)."""


class SearchClient:
    """POST-only ``_search`` client with retries on 429/5xx."""

    def __init__(
        self,
        base_url: str,
        *,
        username: str | None = None,
        password: str | None = None,
        api_key: str | None = None,
        ca_cert: str | None = None,
        timeout_s: float = 15.0,
        max_retries: int = 2,
        transport: Transport | None = None,
    ) -> None:
        if not base_url.startswith(("https://", "http://")):
            raise ValueError(f"SIEM url must start with https:// or http://, got {base_url!r}")
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self._headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if api_key:
            self._headers["Authorization"] = f"ApiKey {api_key}"
        elif username and password:
            token = base64.b64encode(f"{username}:{password}".encode()).decode()
            self._headers["Authorization"] = f"Basic {token}"
        self._ssl = ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()
        self._transport = transport or self._urllib_transport

    @classmethod
    def from_config(cls, cfg: SiemConfig, *, transport: Transport | None = None) -> SearchClient:
        def env(name: str | None) -> str | None:
            return os.environ.get(name) if name else None

        return cls(
            cfg.url,
            username=env(cfg.username_env),
            password=env(cfg.password_env),
            api_key=env(cfg.api_key_env),
            ca_cert=cfg.ca_cert,
            timeout_s=cfg.timeout_s,
            transport=transport,
        )

    def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        """Run one search. ``index`` may be a comma-separated list or a wildcard pattern."""
        if not _INDEX_RE.match(index):
            raise ValueError(f"Invalid index pattern {index!r}")
        url = f"{self.base_url}/{index}/_search"
        payload = json.dumps(body).encode("utf-8")
        attempt = 0
        while True:
            try:
                return self._transport(url, dict(self._headers), payload, self.timeout_s)
            except SiemError as exc:
                status = getattr(exc, "status", None)
                if status in (429, 502, 503, 504) and attempt < self.max_retries:
                    time.sleep(min(2.0**attempt, 10.0))
                    attempt += 1
                    continue
                raise

    def _urllib_transport(self, url: str, headers: dict[str, str], body: bytes, timeout: float) -> dict[str, Any]:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self._ssl) as resp:  # noqa: S310
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            detail = exc.read(2000).decode("utf-8", "replace") if exc.fp else ""
            err = SiemError(f"SIEM search failed with HTTP {exc.code}: {detail[:500]}")
            err.status = exc.code  # type: ignore[attr-defined]
            raise err from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SiemError(f"Cannot reach SIEM at {self.base_url}: {exc}") from exc
        if len(raw) > MAX_RESPONSE_BYTES:
            raise SiemError("SIEM response exceeded the size limit; narrow the query.")
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SiemError(f"SIEM returned invalid JSON: {exc}") from exc


def hits(response: dict[str, Any]) -> list[dict[str, Any]]:
    return list(((response or {}).get("hits") or {}).get("hits") or [])
