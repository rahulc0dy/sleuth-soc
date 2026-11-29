"""Structured evidence ledger and competing-hypothesis manager (Phase 5)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from sleuthsoc.state.models import (
    EntityRef,
    EvidenceRecord,
    Hypothesis,
    HypothesisStatus,
    InvestigationState,
)
from sleuthsoc.tools.schemas import ToolResult


def _extract_entities_from_row(row: dict[str, Any]) -> list[EntityRef]:
    """Extract normalised EntityRef objects from a telemetry row."""
    found: list[EntityRef] = []
    if row.get("user_id"):
        found.append(EntityRef(entity_type="user", entity_id=str(row["user_id"])))
    if row.get("host_id"):
        found.append(EntityRef(entity_type="host", entity_id=str(row["host_id"])))
    if row.get("process_guid"):
        found.append(
            EntityRef(
                entity_type="process",
                entity_id=str(row["process_guid"]),
                label=row.get("process_name"),
            )
        )
    if row.get("parent_process_guid"):
        found.append(
            EntityRef(entity_type="process", entity_id=str(row["parent_process_guid"]))
        )
    for ip_field in ("src_ip", "dst_ip", "resolved_ip"):
        if row.get(ip_field):
            found.append(EntityRef(entity_type="ip", entity_id=str(row[ip_field])))
    if row.get("domain"):
        found.append(EntityRef(entity_type="domain", entity_id=str(row["domain"])))
    return found


def summarize_telemetry_row(table: str, row: dict[str, Any]) -> str:
    """Create a concise, factual summary string for a telemetry row."""
    if table == "auth_events":
        return (
            f"Auth {row.get('event_type')} for user={row.get('user_id')} "
            f"on host={row.get('host_id')} (logon_type={row.get('logon_type')}, "
            f"src_ip={row.get('src_ip')})"
        )
    if table == "process_events":
        return (
            f"Process {row.get('process_name')} ({row.get('process_guid')}) "
            f"started on host={row.get('host_id')} by user={row.get('user_id')} "
            f"parent={row.get('parent_process_guid')} cmd={row.get('command_line')!r}"
        )
    if table == "network_events":
        return (
            f"Network {row.get('direction')} {row.get('protocol')} "
            f"{row.get('src_ip')} -> {row.get('dst_ip')}:{row.get('dst_port')} "
            f"on host={row.get('host_id')} (process={row.get('process_guid')})"
        )
    if table == "dns_events":
        return (
            f"DNS {row.get('record_type')} query for {row.get('domain')} -> "
            f"{row.get('resolved_ip')} on host={row.get('host_id')} "
            f"(process={row.get('process_guid')})"
        )
    return f"Row {row.get('source_record_id')} from {table}"


def _parse_row_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc)
    raw = str(value).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class EvidenceLedger:
    """Manages source-linked EvidenceRecords and competing Hypotheses on InvestigationState."""

    def __init__(self, state: InvestigationState) -> None:
        self.state = state

    def ingest_tool_result(
        self,
        result: ToolResult,
        *,
        supports: list[str] | None = None,
        contradicts: list[str] | None = None,
    ) -> list[EvidenceRecord]:
        """Extract EvidenceRecords and EntityRefs from a successful ToolResult."""
        if not result.ok:
            return []

        newly_added: list[EvidenceRecord] = []
        for row in result.rows:
            src_id = str(row.get("source_record_id") or row.get("event_id") or "")
            src_table = str(row.get("source_table") or "")
            if not src_id or src_id.startswith("schema:") or not row.get("timestamp_utc"):
                continue

            entities = _extract_entities_from_row(row)
            for ent in entities:
                self.state.add_entity(ent)

            entity_keys = sorted({f"{e.entity_type}:{e.entity_id}" for e in entities})
            ev = EvidenceRecord(
                evidence_id=f"ev-{len(self.state.evidence) + 1:03d}",
                source_record_id=src_id,
                source_table=src_table,
                timestamp_utc=_parse_row_timestamp(row["timestamp_utc"]),
                entities=entity_keys,
                observed_fact=summarize_telemetry_row(src_table, row),
                supports=list(supports or []),
                contradicts=list(contradicts or []),
                query_id=result.query_id,
            )
            if self.state.add_evidence(ev):
                newly_added.append(ev)
        return newly_added

    def add_hypothesis(
        self,
        hypothesis_id: str,
        statement: str,
        *,
        confidence_note: str = "",
    ) -> Hypothesis:
        """Register a new hypothesis if its ID does not already exist."""
        for existing in self.state.hypotheses:
            if existing.hypothesis_id == hypothesis_id:
                return existing
        hyp = Hypothesis(
            hypothesis_id=hypothesis_id,
            statement=statement,
            status="active",
            confidence_note=confidence_note,
        )
        self.state.hypotheses.append(hyp)
        return hyp

    def link_evidence(
        self,
        *,
        source_record_id: str,
        hypothesis_id: str,
        stance: Literal["supports", "contradicts"],
        confidence_note: str | None = None,
    ) -> bool:
        """Link an existing evidence row to a hypothesis and update its status."""
        ev = self.get_by_source_id(source_record_id)
        hyp = self.get_hypothesis(hypothesis_id)
        if ev is None or hyp is None:
            return False

        if stance == "supports":
            if hypothesis_id not in ev.supports:
                ev.supports.append(hypothesis_id)
            if source_record_id not in hyp.evidence_for:
                hyp.evidence_for.append(source_record_id)
        else:
            if hypothesis_id not in ev.contradicts:
                ev.contradicts.append(hypothesis_id)
            if source_record_id not in hyp.evidence_against:
                hyp.evidence_against.append(source_record_id)

        self._recompute_hypothesis_status(hyp, confidence_note=confidence_note)
        return True

    def set_hypothesis_status(
        self,
        hypothesis_id: str,
        status: HypothesisStatus,
        confidence_note: str = "",
    ) -> bool:
        """Explicitly update a hypothesis status while preserving evidence links."""
        hyp = self.get_hypothesis(hypothesis_id)
        if hyp is None:
            return False
        hyp.status = status
        if confidence_note:
            hyp.confidence_note = confidence_note
        return True

    def _recompute_hypothesis_status(
        self, hyp: Hypothesis, *, confidence_note: str | None = None
    ) -> None:
        n_for = len(hyp.evidence_for)
        n_against = len(hyp.evidence_against)
        if n_against > 0 and n_for == 0:
            hyp.status = "refuted"
        elif n_against > 0:
            hyp.status = "weakened"
        elif n_for > 0:
            hyp.status = "supported"
        if confidence_note:
            hyp.confidence_note = confidence_note

    def get_by_source_id(self, source_record_id: str) -> EvidenceRecord | None:
        """Return the EvidenceRecord matching source_record_id, if present."""
        for ev in self.state.evidence:
            if ev.source_record_id == source_record_id:
                return ev
        return None

    def get_hypothesis(self, hypothesis_id: str) -> Hypothesis | None:
        """Return the Hypothesis matching hypothesis_id, if present."""
        for hyp in self.state.hypotheses:
            if hyp.hypothesis_id == hypothesis_id:
                return hyp
        return None

    def known_entity_keys(self) -> set[str]:
        """Return the set of `type:id` entity keys currently in InvestigationState."""
        return {f"{e.entity_type}:{e.entity_id}" for e in self.state.entities}
