"""Read-only organisational context with provenance: assets, identities, allowlists,
runbooks, past cases and offline threat intelligence.

Real triage depends on context as much as on logs: who owns a host, whether an
account is an administrator, whether the activity matches an approved
exception, and how similar alerts were closed before. Each fact returned here
carries a citable ``source_record_id`` (``ctx:<kind>:<key>``), the file and
line it came from, and an ``as_of`` time, so the agent can cite context the
same way it cites a log row.

Two rules keep evaluation honest:

* **No future knowledge.** :meth:`ContextStore.view` takes a cutoff (the alert
  time). Past cases closed after the cutoff, and threat intel first seen after
  it, are hidden. Without this, an agent could "find" the answer in a case an
  analyst closed later.
* **Context is a lead, not proof.** An allowlist match or a benign past case
  says what is expected, not what happened. Attackers abuse allowlisted tools.
  The resolution check therefore never accepts context alone as sufficient
  evidence (see ``sleuthsoc.state.resolution``).

Directory layout (every file is optional)::

    context/
      manifest.json        {"as_of": "2027-01-01T00:00:00Z", "description": "..."}
      assets.csv           host_id, ip, owner, role, criticality, os, tags, notes
      identities.csv       user_id, display_name, department, title, groups,
                           privileged, service_account, enabled, manager
      allowlist.yaml       list of approved exceptions (see AllowlistEntry)
      runbooks/<rule_id>.md  Markdown with optional YAML front matter
      cases.jsonl          past cases (see PastCase)
      threat_intel.csv     indicator, type, verdict, source, first_seen, last_seen, description
"""
from __future__ import annotations

import csv
import fnmatch
import ipaddress
import json
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

CONTEXT_TABLES: tuple[str, ...] = (
    "context_assets",
    "context_identities",
    "context_allowlist",
    "context_runbooks",
    "context_cases",
    "context_threat_intel",
)
CONTEXT_PREFIX = "ctx:"

_TRUE = {"1", "true", "yes", "y"}


def _utc(value: str | datetime | None) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        raw = str(value).strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        if len(raw) == 10:  # YYYY-MM-DD
            raw += "T00:00:00+00:00"
        dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _norm(value: Any) -> str:
    """Case-insensitive short name: 'LAB\\\\Eve', 'eve@lab.local', 'EVE' -> 'eve'; 'WS01.lab.local' -> 'ws01'."""
    text = str(value or "").strip().lower()
    text = text.split("\\")[-1]
    text = text.split("@")[0]
    return text.split(".")[0] if not _looks_like_ip(text) else text


def _looks_like_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _split_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [p.strip() for p in re.split(r"[;|]", str(value)) if p.strip()]


def _bool(value: Any) -> bool:
    return str(value or "").strip().lower() in _TRUE


# --------------------------------------------------------------------------- models


class Asset(BaseModel):
    host_id: str
    ip: list[str] = Field(default_factory=list)
    owner: str | None = None
    role: str | None = None
    criticality: str | None = None
    os: str | None = None
    tags: list[str] = Field(default_factory=list)
    notes: str | None = None


class Identity(BaseModel):
    user_id: str
    display_name: str | None = None
    department: str | None = None
    title: str | None = None
    groups: list[str] = Field(default_factory=list)
    privileged: bool = False
    service_account: bool = False
    enabled: bool = True
    manager: str | None = None


class AllowlistEntry(BaseModel):
    """An approved exception. Every given criterion must match; omitted ones match anything."""

    id: str
    description: str
    rule_id: str | None = None
    host: str | None = None
    user: str | None = None
    process_name: str | None = None
    command_line_contains: str | None = None
    src_cidr: str | None = None
    domain_suffix: str | None = None
    approved_by: str | None = None
    expires: str | None = None

    @field_validator("src_cidr")
    @classmethod
    def _valid_cidr(cls, v: str | None) -> str | None:
        if v:
            ipaddress.ip_network(v, strict=False)
        return v

    def criteria(self) -> dict[str, str]:
        keys = ("rule_id", "host", "user", "process_name", "command_line_contains", "src_cidr", "domain_suffix")
        return {k: getattr(self, k) for k in keys if getattr(self, k)}


class Runbook(BaseModel):
    rule_id: str
    title: str = ""
    benign_patterns: list[str] = Field(default_factory=list)
    escalate_if: list[str] = Field(default_factory=list)
    body: str = ""


class PastCase(BaseModel):
    case_id: str
    rule_id: str | None = None
    rule_title: str | None = None
    host_id: str | None = None
    user_id: str | None = None
    disposition: Literal["true_positive", "benign_true_positive", "false_positive", "undetermined"]
    closed_utc: str
    analyst: str | None = None
    notes: str = ""


class Indicator(BaseModel):
    indicator: str
    type: Literal["ip", "domain", "hash", "url"]
    verdict: Literal["malicious", "suspicious", "benign"]
    source: str
    first_seen: str | None = None
    last_seen: str | None = None
    description: str = ""


# --------------------------------------------------------------------------- store


class ContextStore:
    """All context sources for one environment, loaded from a directory or built in code."""

    def __init__(
        self,
        *,
        assets: Iterable[tuple[Asset, str]] = (),
        identities: Iterable[tuple[Identity, str]] = (),
        allowlist: Iterable[tuple[AllowlistEntry, str]] = (),
        runbooks: Iterable[tuple[Runbook, str]] = (),
        cases: Iterable[tuple[PastCase, str]] = (),
        indicators: Iterable[tuple[Indicator, str]] = (),
        as_of: str | datetime | None = None,
        cutoff_utc: str | datetime | None = None,
        root: str | Path | None = None,
    ) -> None:
        self.as_of = _utc(as_of) or datetime.now(timezone.utc).replace(microsecond=0)
        self.cutoff = _utc(cutoff_utc)
        self.root = Path(root) if root else None
        self._assets = list(assets)
        self._identities = list(identities)
        self._allowlist = list(allowlist)
        self._runbooks = list(runbooks)
        self._cases = list(cases)
        self._indicators = list(indicators)

    # ------------------------------------------------------------------ loading

    @classmethod
    def from_dir(cls, path: str | Path) -> ContextStore:
        root = Path(path)
        if not root.is_dir():
            raise FileNotFoundError(f"Context directory {root} does not exist")
        manifest_path = root / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
        as_of = manifest.get("as_of")
        if as_of is None:
            mtimes = [p.stat().st_mtime for p in root.rglob("*") if p.is_file()]
            as_of = datetime.fromtimestamp(max(mtimes), tz=timezone.utc) if mtimes else None

        def rel(p: Path, line: int | None = None) -> str:
            name = p.name if p.parent == root else str(p.relative_to(root))
            return f"{name}:{line}" if line is not None else name

        assets: list[tuple[Asset, str]] = []
        for line, row in _csv_rows(root / "assets.csv"):
            assets.append(
                (
                    Asset(
                        host_id=row["host_id"],
                        ip=_split_list(row.get("ip")),
                        owner=row.get("owner") or None,
                        role=row.get("role") or None,
                        criticality=row.get("criticality") or None,
                        os=row.get("os") or None,
                        tags=_split_list(row.get("tags")),
                        notes=row.get("notes") or None,
                    ),
                    rel(root / "assets.csv", line),
                )
            )
        identities: list[tuple[Identity, str]] = []
        for line, row in _csv_rows(root / "identities.csv"):
            identities.append(
                (
                    Identity(
                        user_id=row["user_id"],
                        display_name=row.get("display_name") or None,
                        department=row.get("department") or None,
                        title=row.get("title") or None,
                        groups=_split_list(row.get("groups")),
                        privileged=_bool(row.get("privileged")),
                        service_account=_bool(row.get("service_account")),
                        enabled=row.get("enabled", "true") == "" or _bool(row.get("enabled", "true")),
                        manager=row.get("manager") or None,
                    ),
                    rel(root / "identities.csv", line),
                )
            )
        allowlist: list[tuple[AllowlistEntry, str]] = []
        allow_path = root / "allowlist.yaml"
        if allow_path.exists():
            data = yaml.safe_load(allow_path.read_text(encoding="utf-8")) or []
            entries = data.get("entries", []) if isinstance(data, dict) else data
            for idx, item in enumerate(entries, start=1):
                allowlist.append((AllowlistEntry(**item), f"allowlist.yaml#{idx}"))
        runbooks: list[tuple[Runbook, str]] = []
        rb_dir = root / "runbooks"
        if rb_dir.is_dir():
            for p in sorted(rb_dir.glob("*.md")):
                runbooks.append((_parse_runbook(p), rel(p)))
        cases: list[tuple[PastCase, str]] = []
        cases_path = root / "cases.jsonl"
        if cases_path.exists():
            for idx, text in enumerate(cases_path.read_text(encoding="utf-8").splitlines(), start=1):
                if text.strip():
                    cases.append((PastCase.model_validate_json(text), rel(cases_path, idx)))
        indicators: list[tuple[Indicator, str]] = []
        for line, row in _csv_rows(root / "threat_intel.csv"):
            indicators.append((Indicator(**{k: v for k, v in row.items() if v != ""}), rel(root / "threat_intel.csv", line)))
        return cls(
            assets=assets,
            identities=identities,
            allowlist=allowlist,
            runbooks=runbooks,
            cases=cases,
            indicators=indicators,
            as_of=as_of,
            root=root,
        )

    def view(self, cutoff_utc: str | datetime | None) -> ContextStore:
        """The same context as it stood at ``cutoff_utc`` (normally the alert time)."""
        return ContextStore(
            assets=self._assets,
            identities=self._identities,
            allowlist=self._allowlist,
            runbooks=self._runbooks,
            cases=self._cases,
            indicators=self._indicators,
            as_of=self.as_of,
            cutoff_utc=cutoff_utc,
            root=self.root,
        )

    def summary(self) -> dict[str, Any]:
        return {
            "root": str(self.root) if self.root else None,
            "as_of": _fmt(self.as_of),
            "cutoff_utc": _fmt(self.cutoff) if self.cutoff else None,
            "assets": len(self._assets),
            "identities": len(self._identities),
            "allowlist": len(self._allowlist),
            "runbooks": len(self._runbooks),
            "cases": len(self._cases),
            "indicators": len(self._indicators),
        }

    # ------------------------------------------------------------------ row helpers

    def _row(self, kind: str, key: str, provenance: str, fields: dict[str, Any], *, ts: datetime | None = None) -> dict[str, Any]:
        table = {
            "asset": "context_assets",
            "identity": "context_identities",
            "allow": "context_allowlist",
            "runbook": "context_runbooks",
            "case": "context_cases",
            "ti": "context_threat_intel",
        }[kind]
        row = {
            "source_record_id": f"{CONTEXT_PREFIX}{kind}:{key}",
            "event_id": f"{CONTEXT_PREFIX}{kind}:{key}",
            "source_table": table,
            "timestamp_utc": _fmt(ts or self._effective_as_of()),
            "provenance": provenance,
        }
        row.update({k: v for k, v in fields.items() if v not in (None, [], "")})
        return row

    def _effective_as_of(self) -> datetime:
        if self.cutoff is not None and self.cutoff < self.as_of:
            return self.cutoff
        return self.as_of

    def _visible_at_cutoff(self, ts: str | None) -> bool:
        if self.cutoff is None or ts is None:
            return True
        parsed = _utc(ts)
        return parsed is None or parsed <= self.cutoff

    # ------------------------------------------------------------------ lookups

    def lookup_asset(self, host: str) -> list[dict[str, Any]]:
        key = _norm(host)
        out = []
        for asset, prov in self._assets:
            if _norm(asset.host_id) == key or host in asset.ip:
                out.append(self._row("asset", asset.host_id, prov, asset.model_dump()))
        return out

    def lookup_identity(self, user: str) -> list[dict[str, Any]]:
        key = _norm(user)
        return [
            self._row("identity", ident.user_id, prov, ident.model_dump())
            for ident, prov in self._identities
            if _norm(ident.user_id) == key
        ]

    def check_allowlist(
        self,
        *,
        rule_id: str | None = None,
        host: str | None = None,
        user: str | None = None,
        process_name: str | None = None,
        command_line: str | None = None,
        src_ip: str | None = None,
        domain: str | None = None,
    ) -> list[dict[str, Any]]:
        """Entries whose every criterion matches the given facts. Expired entries are reported, flagged."""
        facts = {
            "rule_id": rule_id,
            "host": host,
            "user": user,
            "process_name": process_name,
            "command_line": command_line,
            "src_ip": src_ip,
            "domain": domain,
        }
        out = []
        for entry, prov in self._allowlist:
            if not entry.criteria():
                continue  # an entry with no criteria would allow everything; ignore it
            if not _entry_matches(entry, facts):
                continue
            expires = _utc(entry.expires)
            ref_time = self.cutoff or datetime.now(timezone.utc)
            expired = expires is not None and expires < ref_time
            fields = entry.model_dump()
            fields["matched_criteria"] = sorted(entry.criteria())
            fields["expired"] = expired
            fields["note"] = (
                "Expired exception: do not treat as approved."
                if expired
                else "Approved exception. It describes expected activity; still confirm the behaviour matches it."
            )
            out.append(self._row("allow", entry.id, prov, fields))
        return out

    def get_runbook(self, rule_id: str) -> list[dict[str, Any]]:
        return [
            self._row("runbook", rb.rule_id, prov, rb.model_dump())
            for rb, prov in self._runbooks
            if rb.rule_id == rule_id
        ]

    def find_similar_cases(
        self,
        *,
        rule_id: str | None = None,
        host: str | None = None,
        user: str | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Closed cases sharing the rule, host or user, best matches first. Never shows cases closed after the cutoff."""
        scored = []
        for case, prov in self._cases:
            if not self._visible_at_cutoff(case.closed_utc):
                continue
            score = 0
            matched = []
            if rule_id and case.rule_id == rule_id:
                score += 2
                matched.append("rule_id")
            if host and case.host_id and _norm(case.host_id) == _norm(host):
                score += 1
                matched.append("host")
            if user and case.user_id and _norm(case.user_id) == _norm(user):
                score += 1
                matched.append("user")
            if score:
                scored.append((score, case.closed_utc, case, prov, matched))
        scored.sort(key=lambda t: (t[0], t[1]), reverse=True)  # best match, then most recent
        rows = []
        for score, _closed, case, prov, matched in scored[: max(1, limit)]:
            fields = case.model_dump()
            fields["similarity"] = score
            fields["matched_on"] = matched
            rows.append(self._row("case", case.case_id, prov, fields, ts=_utc(case.closed_utc)))
        return rows

    def lookup_threat_intel(self, indicator: str) -> list[dict[str, Any]]:
        needle = indicator.strip().lower()
        out = []
        for ind, prov in self._indicators:
            if ind.indicator.strip().lower() != needle:
                continue
            if not self._visible_at_cutoff(ind.first_seen):
                continue
            out.append(self._row("ti", ind.indicator, prov, ind.model_dump()))
        return out

    def get(self, record_id: str) -> dict[str, Any] | None:
        """Resolve a ``ctx:<kind>:<key>`` citation back to its context row (ignores the cutoff)."""
        if not record_id.startswith(CONTEXT_PREFIX):
            return None
        try:
            kind, key = record_id[len(CONTEXT_PREFIX):].split(":", 1)
        except ValueError:
            return None
        unrestricted = self.view(None)
        if kind == "asset":
            rows = [r for r in unrestricted.lookup_asset(key) if r["source_record_id"] == record_id]
        elif kind == "identity":
            rows = unrestricted.lookup_identity(key)
        elif kind == "allow":
            rows = [
                unrestricted._row("allow", e.id, p, e.model_dump()) for e, p in self._allowlist if e.id == key
            ]
        elif kind == "runbook":
            rows = unrestricted.get_runbook(key)
        elif kind == "case":
            rows = [
                unrestricted._row("case", c.case_id, p, c.model_dump(), ts=_utc(c.closed_utc))
                for c, p in self._cases
                if c.case_id == key
            ]
        elif kind == "ti":
            rows = unrestricted.lookup_threat_intel(key)
        else:
            return None
        return rows[0] if rows else None


# --------------------------------------------------------------------------- helpers


def _csv_rows(path: Path) -> list[tuple[int, dict[str, str]]]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        # line 1 is the header, so data rows start on line 2
        return [(idx, {k: (v or "").strip() for k, v in row.items() if k}) for idx, row in enumerate(reader, start=2)]


def _parse_runbook(path: Path) -> Runbook:
    text = path.read_text(encoding="utf-8")
    meta: dict[str, Any] = {}
    body = text
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            meta = yaml.safe_load(parts[1]) or {}
            body = parts[2].strip()
    return Runbook(
        rule_id=str(meta.get("rule_id") or path.stem),
        title=str(meta.get("title") or ""),
        benign_patterns=_split_list(meta.get("benign_patterns")),
        escalate_if=_split_list(meta.get("escalate_if")),
        body=body[:4000],
    )


def _entry_matches(entry: AllowlistEntry, facts: dict[str, str | None]) -> bool:
    for key, expected in entry.criteria().items():
        if key == "command_line_contains":
            actual = facts.get("command_line")
            if not actual or expected.lower() not in actual.lower():
                return False
        elif key == "src_cidr":
            actual = facts.get("src_ip")
            try:
                if not actual or ipaddress.ip_address(actual) not in ipaddress.ip_network(expected, strict=False):
                    return False
            except ValueError:
                return False
        elif key == "domain_suffix":
            actual = (facts.get("domain") or "").lower().rstrip(".")
            suffix = expected.lower().lstrip(".")
            if not actual or not (actual == suffix or actual.endswith("." + suffix)):
                return False
        elif key in ("host", "user"):
            actual = facts.get(key)
            if not actual or not fnmatch.fnmatch(_norm(actual), _norm(expected) if "*" not in expected else expected.lower()):
                return False
        elif key == "process_name":
            actual = facts.get("process_name")
            if not actual or actual.lower().split("\\")[-1] != expected.lower():
                return False
        else:  # rule_id
            if facts.get(key) != expected:
                return False
    return True
