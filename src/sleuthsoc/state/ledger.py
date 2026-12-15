"""Structured evidence ledger and weighted competing-hypothesis manager."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from sleuthsoc.state.models import (
    EntityRef,
    EvidenceAssessment,
    EvidenceRecord,
    Hypothesis,
    HypothesisKind,
    HypothesisStatus,
    InvestigationState,
)
from sleuthsoc.tools.schemas import MODEL_HIDDEN_FIELDS, ToolResult


def _extract_entities_from_row(row: dict[str, Any]) -> list[EntityRef]:
    """Extract normalised EntityRef objects safely from nullable telemetry fields."""
    env = str(row.get("environment_id") or row.get("scenario_id") or "default")
    found: list[EntityRef] = []
    if row.get("user_id"):
        found.append(EntityRef(entity_type="user", entity_id=str(row["user_id"]), environment_id=env))
    if row.get("host_id"):
        found.append(EntityRef(entity_type="host", entity_id=str(row["host_id"]), environment_id=env))
    if row.get("process_guid"):
        found.append(
            EntityRef(
                entity_type="process",
                entity_id=str(row["process_guid"]),
                environment_id=env,
                label=row.get("process_name"),
            )
        )
    if row.get("parent_process_guid"):
        found.append(
            EntityRef(
                entity_type="process",
                entity_id=str(row["parent_process_guid"]),
                environment_id=env,
            )
        )
    for ip_field in ("src_ip", "dst_ip", "resolved_ip"):
        if row.get(ip_field):
            found.append(EntityRef(entity_type="ip", entity_id=str(row[ip_field]), environment_id=env))
    if row.get("domain"):
        found.append(EntityRef(entity_type="domain", entity_id=str(row["domain"]), environment_id=env))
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
            + (
                f" decoded_command={row.get('decoded_command')!r}"
                if row.get("decoded_command")
                else ""
            )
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
    if table == "context_assets":
        return (
            f"Asset inventory: host={row.get('host_id')} role={row.get('role')} owner={row.get('owner')} "
            f"criticality={row.get('criticality')} tags={row.get('tags')}"
        )
    if table == "context_identities":
        return (
            f"Directory: user={row.get('user_id')} department={row.get('department')} title={row.get('title')} "
            f"groups={row.get('groups')} privileged={row.get('privileged')} "
            f"service_account={row.get('service_account')} enabled={row.get('enabled')}"
        )
    if table == "context_allowlist":
        return (
            f"Allowlist entry {row.get('id')}{' (EXPIRED)' if row.get('expired') else ''}: "
            f"{row.get('description')} [matched on {row.get('matched_criteria')}]"
        )
    if table == "context_runbooks":
        return f"Runbook for rule {row.get('rule_id')}: {row.get('title')}"
    if table == "context_cases":
        return (
            f"Past case {row.get('case_id')} (rule={row.get('rule_id')}, host={row.get('host_id')}, "
            f"user={row.get('user_id')}) closed {row.get('closed_utc')} as {row.get('disposition')}: "
            f"{str(row.get('notes') or '')[:160]}"
        )
    if table == "context_threat_intel":
        return (
            f"Threat intel: {row.get('type')} {row.get('indicator')} rated {row.get('verdict')} by "
            f"{row.get('source')} (first seen {row.get('first_seen')})"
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


DEFAULT_CONTEXT_RELIABILITY = 0.7
DEFAULT_DOMINANCE_RATIO = 2.0


def _estimate_row_reliability(
    table: str, row: dict[str, Any], *, context_reliability: float = DEFAULT_CONTEXT_RELIABILITY
) -> float:
    """Assign conservative deterministic reliability based on field completeness."""
    if table == "auth_events" and not row.get("src_ip"):
        return 0.75
    if table in ("network_events", "dns_events") and not row.get("process_guid"):
        return 0.8
    if table == "context_allowlist" and row.get("expired"):
        return 0.2
    if table in ("context_cases", "context_allowlist", "context_threat_intel"):
        # Human judgements and third-party ratings, not observations of this event.
        return context_reliability
    return 1.0


class EvidenceLedger:
    """Manages source-linked EvidenceRecords and weighted competing Hypotheses."""

    def __init__(
        self,
        state: InvestigationState,
        *,
        dominance_ratio: float = DEFAULT_DOMINANCE_RATIO,
        context_reliability: float = DEFAULT_CONTEXT_RELIABILITY,
    ) -> None:
        self.state = state
        self.dominance_ratio = dominance_ratio
        self.context_reliability = context_reliability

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

            env = str(row.get("environment_id") or row.get("scenario_id") or "default")
            entities = _extract_entities_from_row(row)
            for ent in entities:
                self.state.add_entity(ent)

            entity_keys = sorted({f"{e.entity_type}:{e.entity_id}" for e in entities})
            raw_fields = {
                k: v
                for k, v in row.items()
                if k not in ("source_record_id", "source_table", "raw_payload")
                and k not in MODEL_HIDDEN_FIELDS
                and v is not None
            }
            ev = EvidenceRecord(
                evidence_id=f"ev-{len(self.state.evidence) + 1:03d}",
                source_record_id=src_id,
                source_table=src_table,
                environment_id=env,
                timestamp_utc=_parse_row_timestamp(row["timestamp_utc"]),
                entities=entity_keys,
                observed_fact=summarize_telemetry_row(src_table, row),
                raw_fields=raw_fields,
                reliability=_estimate_row_reliability(
                    src_table, row, context_reliability=self.context_reliability
                ),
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
        rationale: str = "",
        kind: HypothesisKind | None = None,
    ) -> Hypothesis:
        """Register a new hypothesis if its ID does not already exist.

        Re-sending an existing hypothesis may set its ``kind`` if it had none yet.
        """
        for existing in self.state.hypotheses:
            if existing.hypothesis_id == hypothesis_id:
                if existing.kind is None and kind is not None:
                    existing.kind = kind
                return existing
        hyp = Hypothesis(
            hypothesis_id=hypothesis_id,
            statement=statement,
            kind=kind,
            status="active",
            rationale=rationale,
        )
        self.state.hypotheses.append(hyp)
        return hyp

    def link_evidence(
        self,
        *,
        source_record_id: str,
        hypothesis_id: str,
        stance: Literal["supports", "contradicts"],
        relevance: float = 1.0,
        reliability: float | None = None,
        note: str | None = None,
    ) -> bool:
        """Link a unique evidence record to a hypothesis with reliability/relevance weighting.

        Re-linking the same `source_record_id` updates its assessment in place so
        derived or repeated citations never double-count weight.
        """
        ev = self.get_by_source_id(source_record_id)
        hyp = self.get_hypothesis(hypothesis_id)
        if ev is None or hyp is None:
            return False

        # The model may lower a record's reliability (e.g. "this log source is spoofable") but
        # never raise it above the code's estimate: a model, or an injection it fell for, must
        # not be able to inflate weak evidence.
        try:
            requested = None if reliability is None else float(reliability)
        except (TypeError, ValueError):
            requested = None
        eff_rel = ev.reliability if requested is None else max(0.0, min(ev.reliability, requested))
        eff_relevance = max(0.0, min(1.0, relevance))

        # Update record-level stance links cleanly without duplicates.
        if stance == "supports":
            if hypothesis_id not in ev.supports:
                ev.supports.append(hypothesis_id)
            if hypothesis_id in ev.contradicts:
                ev.contradicts.remove(hypothesis_id)
        else:
            if hypothesis_id not in ev.contradicts:
                ev.contradicts.append(hypothesis_id)
            if hypothesis_id in ev.supports:
                ev.supports.remove(hypothesis_id)

        hyp.evidence_assessments[source_record_id] = EvidenceAssessment(
            source_record_id=source_record_id,
            stance=stance,
            reliability=eff_rel,
            relevance=eff_relevance,
            note=note or "",
        )
        self._recompute_hypothesis(hyp, note=note)
        return True

    def set_hypothesis_status(
        self,
        hypothesis_id: str,
        status: HypothesisStatus,
        rationale: str = "",
    ) -> bool:
        """Explicitly update a hypothesis status while preserving evidence weights."""
        hyp = self.get_hypothesis(hypothesis_id)
        if hyp is None:
            return False
        hyp.status = status
        if rationale:
            hyp.rationale = rationale
        return True

    def _recompute_hypothesis(self, hyp: Hypothesis, *, note: str | None = None) -> None:
        """Recompute deduplicated weighted scores and proportional status."""
        ev_for: list[str] = []
        ev_against: list[str] = []
        sup_score = 0.0
        con_score = 0.0

        for src_id, assessment in hyp.evidence_assessments.items():
            if assessment.stance == "supports":
                ev_for.append(src_id)
                sup_score += assessment.weight
            else:
                ev_against.append(src_id)
                con_score += assessment.weight

        hyp.evidence_for = ev_for
        hyp.evidence_against = ev_against
        hyp.support_score = round(sup_score, 4)
        hyp.contradict_score = round(con_score, 4)
        hyp.net_score = round(sup_score - con_score, 4)

        if con_score > 0 and sup_score == 0:
            hyp.status = "refuted"
        elif sup_score > 0 and con_score == 0:
            hyp.status = "supported"
        elif sup_score > 0 and con_score > 0:
            # Substantial dominance (>= 2x contradicting weight) stays supported while noting conflict.
            if sup_score >= self.dominance_ratio * con_score:
                hyp.status = "supported"
            elif con_score >= self.dominance_ratio * sup_score:
                hyp.status = "refuted"
            else:
                hyp.status = "weakened"
        else:
            hyp.status = "active"

        if note:
            hyp.rationale = note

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
