"""Source-linked investigation report builder and Markdown renderer."""
from __future__ import annotations

from pydantic import BaseModel, Field

from sleuthsoc.attack.mapper import AttackMapping
from sleuthsoc.state.graph import InvestigationGraph
from sleuthsoc.state.models import EntityRef, Hypothesis, InvestigationState, StopReason
from sleuthsoc.verifier.models import AtomicClaim, VerificationReport


class TimelineEntry(BaseModel):
    """Single chronological event in the rendered investigation timeline."""

    timestamp_utc: str
    source_record_id: str
    source_table: str
    summary: str


class InvestigationReport(BaseModel):
    """Structured report separating confirmed facts, hypotheses, and missing evidence."""

    investigation_id: str
    run_id: str | None = None
    agent_name: str
    stop_reason: StopReason | None = None
    confirmed_claims: list[AtomicClaim] = Field(default_factory=list)
    relabelled_claims: list[AtomicClaim] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    affected_entities: list[EntityRef] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    attack_mappings: list[AttackMapping] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    recommended_followup: list[str] = Field(default_factory=list)
    verification: VerificationReport = Field(default_factory=VerificationReport)
    entity_graph_mermaid: str = ""


def build_report_from_state(
    state: InvestigationState,
    *,
    checked_claims: list[AtomicClaim],
    verification: VerificationReport,
    attack_mappings: list[AttackMapping],
    missing_evidence: list[str] | None = None,
    recommended_followup: list[str] | None = None,
    graph: InvestigationGraph | None = None,
) -> InvestigationReport:
    """Assemble an InvestigationReport from state, verified claims, and ATT&CK mappings."""
    confirmed = [c for c in checked_claims if c.status == "verified"]
    relabelled = [c for c in checked_claims if c.status != "verified"]

    timeline = [
        TimelineEntry(
            timestamp_utc=ev.timestamp_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            source_record_id=ev.source_record_id,
            source_table=ev.source_table,
            summary=ev.observed_fact,
        )
        for ev in sorted(state.evidence, key=lambda e: (e.timestamp_utc, e.source_record_id))
    ]

    return InvestigationReport(
        investigation_id=state.investigation_id,
        run_id=state.run_id,
        agent_name=state.agent_name,
        stop_reason=state.stop_reason,
        confirmed_claims=confirmed,
        relabelled_claims=relabelled,
        hypotheses=list(state.hypotheses),
        affected_entities=list(state.entities),
        timeline=timeline,
        attack_mappings=attack_mappings,
        missing_evidence=list(missing_evidence or state.unresolved_questions),
        recommended_followup=list(recommended_followup or []),
        verification=verification,
        entity_graph_mermaid=graph.to_mermaid() if graph is not None else "",
    )


def render_markdown_report(report: InvestigationReport) -> str:
    """Render an InvestigationReport into an auditable Markdown document."""
    lines: list[str] = [
        f"# Investigation Report: {report.investigation_id}",
        f"- **Run ID:** `{report.run_id or report.investigation_id}`",
        f"- **Agent:** `{report.agent_name}`",
        f"- **Stop Reason:** `{report.stop_reason}`",
        (
            f"- **Verification:** {report.verification.verified_claims}/"
            f"{report.verification.total_claims} claims verified "
            f"(provenance rate: {report.verification.claim_provenance_rate:.2%})"
        ),
        "",
        "## 1. Confirmed Facts",
    ]
    if report.confirmed_claims:
        for claim in report.confirmed_claims:
            cites = ", ".join(f"`{cid}`" for cid in claim.cited_record_ids)
            levels = ", ".join(claim.verification_levels_passed) or "none"
            lines.append(
                f"- `[{claim.classification}]` {claim.text} "
                f"[sources: {cites} | verified: {levels}]"
            )
    else:
        lines.append("- No verified factual claims.")

    lines.extend(["", "## 2. Hypotheses & Unverified Claims"])
    if report.hypotheses:
        for hyp in report.hypotheses:
            lines.append(
                f"- **{hyp.hypothesis_id}** (`{hyp.status}`, support={hyp.support_score:.2f}, "
                f"contradict={hyp.contradict_score:.2f}, net={hyp.net_score:.2f}): {hyp.statement} "
                f"(for: {hyp.evidence_for or 'none'}, against: {hyp.evidence_against or 'none'})"
            )
            if hyp.rationale:
                lines.append(f"  - Rationale: {hyp.rationale}")
    else:
        lines.append("- None recorded.")

    if report.relabelled_claims:
        lines.append("")
        lines.append("### Relabelled Claims (Failed Verification)")
        for claim in report.relabelled_claims:
            lines.append(f"- {claim.text} *(Reason: {claim.verification_notes})*")

    lines.extend(["", "## 3. Chronological Timeline"])
    if report.timeline:
        for entry in report.timeline:
            lines.append(
                f"- `{entry.timestamp_utc}` [`{entry.source_record_id}` | `{entry.source_table}`] "
                f"{entry.summary}"
            )
    else:
        lines.append("- No timeline records captured.")

    lines.extend(["", "## 4. MITRE ATT&CK Mappings"])
    if report.attack_mappings:
        for m in report.attack_mappings:
            cites = ", ".join(f"`{eid}`" for eid in m.supporting_evidence_ids)
            lines.append(
                f"- **{m.technique_id} ({m.technique_name})** — *{m.tactic}* "
                f"[assessment: `{m.maliciousness_assessed}` | ATT&CK {m.attack_version} | evidence: {cites}]"
            )
            if m.observed_behaviour:
                lines.append(f"  - Observed: {m.observed_behaviour}")
            if m.technique_compatibility:
                lines.append(f"  - Compatibility note: {m.technique_compatibility}")
    else:
        lines.append("- No ATT&CK mappings supported by current evidence.")

    lines.extend(["", "## 5. Missing Evidence & Uncertainty"])
    if report.missing_evidence:
        for item in report.missing_evidence:
            lines.append(f"- {item}")
    else:
        lines.append("- None flagged.")

    lines.extend(["", "## 6. Recommended Human Follow-up"])
    if report.recommended_followup:
        for item in report.recommended_followup:
            lines.append(f"- {item}")
    else:
        lines.append(
            "- Review cited source records and confirm containment scope with endpoint owners."
        )

    if report.entity_graph_mermaid:
        lines.extend(["", "## 7. Entity Graph", "```mermaid", report.entity_graph_mermaid, "```"])

    return "\n".join(lines)
