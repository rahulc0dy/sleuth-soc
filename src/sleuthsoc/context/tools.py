"""Context lookups exposed to the agent as validated, read-only tools."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sleuthsoc.context.store import ContextStore


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LookupAssetArgs(_Args):
    host_id: str = Field(min_length=1, description="Host name (short or FQDN) or IP address.")


class LookupIdentityArgs(_Args):
    user_id: str = Field(min_length=1, description="Account name, DOMAIN\\name or UPN.")


class CheckAllowlistArgs(_Args):
    rule_id: str | None = Field(default=None, min_length=1)
    host_id: str | None = Field(default=None, min_length=1)
    user_id: str | None = Field(default=None, min_length=1)
    process_name: str | None = Field(default=None, min_length=1)
    command_line: str | None = Field(default=None, min_length=1, max_length=4000)
    src_ip: str | None = Field(default=None, min_length=1)
    domain: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _at_least_one(self) -> CheckAllowlistArgs:
        if not any(v for v in self.model_dump().values()):
            raise ValueError("Give at least one fact to check against the allowlist.")
        return self


class GetRunbookArgs(_Args):
    rule_id: str = Field(min_length=1, description="Detection rule ID from the alert.")


class FindSimilarCasesArgs(_Args):
    rule_id: str | None = Field(default=None, min_length=1)
    host_id: str | None = Field(default=None, min_length=1)
    user_id: str | None = Field(default=None, min_length=1)
    limit: int = Field(default=5, ge=1, le=20)

    @model_validator(mode="after")
    def _at_least_one(self) -> FindSimilarCasesArgs:
        if not (self.rule_id or self.host_id or self.user_id):
            raise ValueError("Give rule_id, host_id or user_id.")
        return self


class LookupThreatIntelArgs(_Args):
    indicator: str = Field(min_length=1, description="IP address, domain, URL or file hash.")


class ContextToolbox:
    """Thin adapters from validated tool arguments to ContextStore lookups."""

    def __init__(self, store: ContextStore) -> None:
        self.store = store

    @staticmethod
    def _cap(rows: list[dict[str, Any]], max_rows_override: int | None) -> tuple[list[dict[str, Any]], bool]:
        if max_rows_override is not None and len(rows) > max_rows_override:
            return rows[: max(1, max_rows_override)], True
        return rows, False

    def lookup_asset(self, args: LookupAssetArgs, *, max_rows_override: int | None = None):
        return self._cap(self.store.lookup_asset(args.host_id), max_rows_override)

    def lookup_identity(self, args: LookupIdentityArgs, *, max_rows_override: int | None = None):
        return self._cap(self.store.lookup_identity(args.user_id), max_rows_override)

    def check_allowlist(self, args: CheckAllowlistArgs, *, max_rows_override: int | None = None):
        rows = self.store.check_allowlist(
            rule_id=args.rule_id,
            host=args.host_id,
            user=args.user_id,
            process_name=args.process_name,
            command_line=args.command_line,
            src_ip=args.src_ip,
            domain=args.domain,
        )
        return self._cap(rows, max_rows_override)

    def get_runbook(self, args: GetRunbookArgs, *, max_rows_override: int | None = None):
        return self._cap(self.store.get_runbook(args.rule_id), max_rows_override)

    def find_similar_cases(self, args: FindSimilarCasesArgs, *, max_rows_override: int | None = None):
        rows = self.store.find_similar_cases(
            rule_id=args.rule_id, host=args.host_id, user=args.user_id, limit=args.limit
        )
        return self._cap(rows, max_rows_override)

    def lookup_threat_intel(self, args: LookupThreatIntelArgs, *, max_rows_override: int | None = None):
        return self._cap(self.store.lookup_threat_intel(args.indicator), max_rows_override)


CONTEXT_TOOL_SPECS: list[tuple[str, str, type[BaseModel], str, float]] = [
    (
        "lookup_asset",
        "Asset inventory facts for a host or IP: owner, role, criticality, OS, tags.",
        LookupAssetArgs,
        "lookup_asset",
        0.10,
    ),
    (
        "lookup_identity",
        "Directory facts for an account: department, title, groups, privileged, service account, enabled.",
        LookupIdentityArgs,
        "lookup_identity",
        0.10,
    ),
    (
        "check_allowlist",
        "Approved exceptions matching the given facts. A match says the activity is expected, not that it is "
        "harmless: still confirm the observed behaviour fits the exception. Expired entries are flagged.",
        CheckAllowlistArgs,
        "check_allowlist",
        0.10,
    ),
    (
        "get_runbook",
        "The triage runbook for a detection rule: known benign patterns and when to escalate.",
        GetRunbookArgs,
        "get_runbook",
        0.05,
    ),
    (
        "find_similar_cases",
        "Past closed cases with the same rule, host or user, and how analysts closed them. Only cases closed "
        "before this alert are visible.",
        FindSimilarCasesArgs,
        "find_similar_cases",
        0.15,
    ),
    (
        "lookup_threat_intel",
        "Offline threat-intelligence verdicts for an IP, domain, URL or hash, with source and first-seen date.",
        LookupThreatIntelArgs,
        "lookup_threat_intel",
        0.10,
    ),
]
