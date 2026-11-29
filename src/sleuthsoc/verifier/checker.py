"""Claim verification against the EvidenceLedger and optional LLM judge."""
from __future__ import annotations

import json

from sleuthsoc.llm.models import LLMClient, Message
from sleuthsoc.state.models import EvidenceRecord, InvestigationState
from sleuthsoc.verifier.models import AtomicClaim, VerificationReport


class ClaimVerifier:
    """Checks factual claims for source provenance, ordering, and semantic support."""

    def verify_claims(
        self,
        claims: list[AtomicClaim],
        state: InvestigationState,
        *,
        use_llm_judge: bool = False,
        llm: LLMClient | None = None,
        prompt_version: str = "v1.0.0",
    ) -> tuple[list[AtomicClaim], VerificationReport]:
        """Verify each claim; unsupported claims are relabelled as hypotheses."""
        by_source_id: dict[str, EvidenceRecord] = {
            ev.source_record_id: ev for ev in state.evidence
        }
        # Also allow citing evidence_id (e.g. ev-001) by mapping it to its record.
        for ev in state.evidence:
            by_source_id.setdefault(ev.evidence_id, ev)

        checked: list[AtomicClaim] = []
        errors: list[str] = []
        verified_count = 0
        unsupported_count = 0

        for claim in claims:
            failure_reason = self._run_deterministic_checks(claim, by_source_id)
            if failure_reason is None and use_llm_judge and llm is not None:
                cited_evs = [by_source_id[cid] for cid in claim.cited_record_ids]
                failure_reason = self._run_llm_judge(
                    claim, cited_evs, llm=llm, prompt_version=prompt_version
                )

            if failure_reason is None:
                verified_count += 1
                checked.append(
                    claim.model_copy(
                        update={"status": "verified", "verification_notes": "Passed provenance checks."}
                    )
                )
            else:
                unsupported_count += 1
                errors.append(f"{claim.claim_id}: {failure_reason}")
                checked.append(
                    claim.model_copy(
                        update={
                            "status": "relabelled_hypothesis",
                            "verification_notes": failure_reason,
                        }
                    )
                )

        total = len(claims)
        provenance_rate = (verified_count / total) if total > 0 else 1.0
        unsupported_rate = (unsupported_count / total) if total > 0 else 0.0
        report = VerificationReport(
            total_claims=total,
            verified_claims=verified_count,
            unsupported_claims=unsupported_count,
            relabelled_claims=unsupported_count,
            claim_provenance_rate=round(provenance_rate, 4),
            unsupported_claim_rate=round(unsupported_rate, 4),
            errors=errors,
            passed=(unsupported_count == 0),
        )
        return checked, report

    def _run_deterministic_checks(
        self,
        claim: AtomicClaim,
        by_source_id: dict[str, EvidenceRecord],
    ) -> str | None:
        if not claim.cited_record_ids:
            return "No source_record_id citations provided."

        missing = [cid for cid in claim.cited_record_ids if cid not in by_source_id]
        if missing:
            return f"Cited record ID(s) not found in evidence ledger: {missing}"

        if claim.must_follow_record_id is not None:
            anchor = by_source_id.get(claim.must_follow_record_id)
            if anchor is None:
                return (
                    f"Ordering anchor '{claim.must_follow_record_id}' not found in evidence ledger."
                )
            cited_times = [by_source_id[cid].timestamp_utc for cid in claim.cited_record_ids]
            if min(cited_times) < anchor.timestamp_utc:
                return (
                    f"Timestamp ordering violated: {claim.cited_record_ids} precedes "
                    f"anchor {claim.must_follow_record_id} ({anchor.timestamp_utc.isoformat()})."
                )
        return None

    def _run_llm_judge(
        self,
        claim: AtomicClaim,
        cited_evidence: list[EvidenceRecord],
        *,
        llm: LLMClient,
        prompt_version: str,
    ) -> str | None:
        ev_text = "\n".join(
            f"- [{ev.source_record_id}] ({ev.timestamp_utc.isoformat()}) {ev.observed_fact}"
            for ev in cited_evidence
        )
        messages = [
            Message(
                role="system",
                content=(
                    "You are a strict evidence auditor. Given a factual claim and cited "
                    "telemetry facts, reply ONLY with JSON: "
                    '{"supports": true or false, "reason": "short explanation"}.'
                ),
            ),
            Message(
                role="user",
                content=f"Claim: {claim.text}\n\nCited Evidence:\n{ev_text}",
            ),
        ]
        resp = llm.complete(messages, tools=None, prompt_version=prompt_version)
        try:
            verdict = json.loads(resp.content.strip())
            if verdict.get("supports") is True:
                return None
            return f"LLM verifier rejected claim: {verdict.get('reason', 'unsupported')}"
        except json.JSONDecodeError:
            # Conservative fallback: if judge response is unparseable, mark unverified.
            return "LLM verifier returned non-JSON verdict."
