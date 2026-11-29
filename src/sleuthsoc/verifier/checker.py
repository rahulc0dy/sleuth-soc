"""Five-level claim verification against source-linked telemetry records."""
from __future__ import annotations

import json
import re
from typing import Any

from sleuthsoc.llm.models import LLMClient, Message
from sleuthsoc.state.models import EvidenceRecord, InvestigationState
from sleuthsoc.verifier.models import AtomicClaim, VerificationReport

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SIZE_VOLUME_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:kb|mb|gb|tb|bytes?)\b", re.IGNORECASE)

_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "user": ("user_id",),
    "user_id": ("user_id",),
    "host": ("host_id",),
    "host_id": ("host_id",),
    "source_ip": ("src_ip",),
    "src_ip": ("src_ip",),
    "destination_ip": ("dst_ip", "resolved_ip"),
    "dst_ip": ("dst_ip", "resolved_ip"),
    "destination_port": ("dst_port",),
    "dst_port": ("dst_port",),
    "process": ("process_guid", "process_name"),
    "process_name": ("process_name",),
    "process_guid": ("process_guid",),
    "parent_process_guid": ("parent_process_guid",),
    "domain": ("domain",),
    "logon_type": ("logon_type",),
    "event_type": ("event_type",),
    "protocol": ("protocol",),
    "direction": ("direction",),
    "command_line": ("command_line",),
}

_PREDICATE_EXPECTATIONS: dict[str, tuple[str, dict[str, Any]]] = {
    "authenticated_to": ("auth_events", {"event_type": "logon_success"}),
    "logon_success": ("auth_events", {"event_type": "logon_success"}),
    "failed_auth": ("auth_events", {"event_type": "logon_failure"}),
    "logon_failure": ("auth_events", {"event_type": "logon_failure"}),
    "executed": ("process_events", {}),
    "spawned": ("process_events", {}),
    "queried_dns": ("dns_events", {}),
    "resolved_to": ("dns_events", {}),
    "connected_to": ("network_events", {}),
    "network_flow": ("network_events", {}),
}


class ClaimVerifier:
    """Checks atomic claims across 5 levels: citation, time, entity, attribute/semantic, contradiction."""

    def verify_claims(
        self,
        claims: list[AtomicClaim],
        state: InvestigationState,
        *,
        use_llm_judge: bool = False,
        llm: LLMClient | None = None,
        prompt_version: str = "v1.0.0",
    ) -> tuple[list[AtomicClaim], VerificationReport]:
        """Verify each claim; unsupported or contradicted claims are relabelled as hypotheses."""
        by_source_id: dict[str, EvidenceRecord] = {
            ev.source_record_id: ev for ev in state.evidence
        }
        for ev in state.evidence:
            by_source_id.setdefault(ev.evidence_id, ev)

        checked: list[AtomicClaim] = []
        errors: list[str] = []
        verified_count = 0
        unsupported_count = 0

        for claim in claims:
            passed_levels, failure_reason = self._verify_single_claim(
                claim,
                by_source_id,
                state,
                use_llm_judge=use_llm_judge,
                llm=llm,
                prompt_version=prompt_version,
            )
            if failure_reason is None:
                verified_count += 1
                checked.append(
                    claim.model_copy(
                        update={
                            "status": "verified",
                            "verification_levels_passed": passed_levels,
                            "verification_notes": "Passed multi-level verification.",
                        }
                    )
                )
            else:
                unsupported_count += 1
                errors.append(f"{claim.claim_id}: {failure_reason}")
                checked.append(
                    claim.model_copy(
                        update={
                            "status": "relabelled_hypothesis",
                            "verification_levels_passed": passed_levels,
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

    def _verify_single_claim(
        self,
        claim: AtomicClaim,
        by_source_id: dict[str, EvidenceRecord],
        state: InvestigationState,
        *,
        use_llm_judge: bool,
        llm: LLMClient | None,
        prompt_version: str,
    ) -> tuple[list[str], str | None]:
        passed: list[str] = []

        # Level 1: Citation integrity
        if not claim.cited_record_ids:
            return passed, "L1 failed: No source_record_id citations provided."
        missing = [cid for cid in claim.cited_record_ids if cid not in by_source_id]
        if missing:
            return passed, f"L1 failed: Cited record ID(s) not in evidence ledger: {missing}"
        cited_evs = [by_source_id[cid] for cid in claim.cited_record_ids]
        passed.append("L1_citation")

        # Level 2: Temporal integrity
        if claim.must_follow_record_id is not None:
            anchor = by_source_id.get(claim.must_follow_record_id)
            if anchor is None:
                return passed, (
                    f"L2 failed: Ordering anchor '{claim.must_follow_record_id}' not in ledger."
                )
            if min(ev.timestamp_utc for ev in cited_evs) < anchor.timestamp_utc:
                return passed, (
                    f"L2 failed: Cited events {claim.cited_record_ids} precede "
                    f"anchor {claim.must_follow_record_id} ({anchor.timestamp_utc.isoformat()})."
                )
        passed.append("L2_temporal")

        # Level 3: Entity integrity
        l3_err = self._check_entity_integrity(claim, cited_evs)
        if l3_err is not None:
            return passed, f"L3 failed: {l3_err}"
        passed.append("L3_entity")

        # Level 4: Structured attribute, predicate, and semantic bounds
        l4_err = self._check_semantic_support(claim, cited_evs)
        if l4_err is not None:
            return passed, f"L4 failed: {l4_err}"
        passed.append("L4_semantic_support")

        # Level 5: Contradiction check + optional LLM judge
        l5_err = self._check_contradictions(claim, cited_evs, state)
        if l5_err is not None:
            return passed, f"L5 failed: {l5_err}"
        if use_llm_judge and llm is not None:
            judge_err = self._run_llm_judge(claim, cited_evs, llm=llm, prompt_version=prompt_version)
            if judge_err is not None:
                return passed, f"L5 failed: {judge_err}"
        passed.append("L5_contradiction")

        return passed, None

    def _check_entity_integrity(
        self, claim: AtomicClaim, cited_evs: list[EvidenceRecord]
    ) -> str | None:
        corpus_tokens = _collect_record_strings(cited_evs)

        for role_name, val in (("subject", claim.subject), ("object", claim.object)):
            if val is not None:
                norm = val.strip().lower()
                # Strip optional type prefix like "user:U17" -> "u17"
                short = norm.split(":", 1)[-1]
                if not any(norm in tok or short in tok for tok in corpus_tokens):
                    return f"Claim {role_name} '{val}' is absent from cited records {claim.cited_record_ids}."

        # Even if unstructured, every IPv4 explicitly asserted in text must appear in cited rows.
        for ip in _IPV4_RE.findall(claim.text):
            if not any(ip in tok for tok in corpus_tokens):
                return f"IP '{ip}' asserted in claim text does not appear in cited records."
        return None

    def _check_semantic_support(
        self, claim: AtomicClaim, cited_evs: list[EvidenceRecord]
    ) -> str | None:
        # Reject compound multi-sentence claims masquerading as a single atomic assertion.
        sentences = [s for s in re.split(r"[.!?]+(?:\s|$)", claim.text.strip()) if s.strip()]
        if len(sentences) > 2:
            return "Claim text contains multiple compound sentences; split into atomic claims."

        # Check structured predicate against cited table/event_type.
        if claim.predicate:
            pred = claim.predicate.strip().lower()
            if pred in _PREDICATE_EXPECTATIONS:
                expected_table, expected_vals = _PREDICATE_EXPECTATIONS[pred]
                matching_table = [ev for ev in cited_evs if ev.source_table == expected_table]
                if not matching_table:
                    return (
                        f"Predicate '{claim.predicate}' requires '{expected_table}', "
                        f"got {[ev.source_table for ev in cited_evs]}."
                    )
                for k, v in expected_vals.items():
                    if not any(
                        str(ev.raw_fields.get(k, "")).lower() == str(v).lower()
                        for ev in matching_table
                    ):
                        return f"Predicate '{claim.predicate}' requires {k}={v!r} in cited records."

        # Check every structured attribute against cited raw_fields.
        for attr_key, attr_val in claim.attributes.items():
            candidate_fields = _FIELD_ALIASES.get(attr_key.lower(), (attr_key,))
            matched = False
            for ev in cited_evs:
                for fname in candidate_fields:
                    if fname in ev.raw_fields and str(ev.raw_fields[fname]).lower() == str(attr_val).lower():
                        matched = True
                        break
                if matched:
                    break
            if not matched:
                return (
                    f"Attribute {attr_key}={attr_val!r} is not supported by cited record fields."
                )

        # Catch ungrounded data-volume claims (e.g. "10 GB exfiltrated") absent from telemetry.
        corpus_low = " ".join(_collect_record_strings(cited_evs))
        for vol in _SIZE_VOLUME_RE.findall(claim.text):
            if vol.lower() not in corpus_low:
                return f"Volume assertion '{vol}' is not backed by any cited telemetry field."

        return None

    def _check_contradictions(
        self,
        claim: AtomicClaim,
        cited_evs: list[EvidenceRecord],
        state: InvestigationState,
    ) -> str | None:
        cited_ids = {ev.source_record_id for ev in cited_evs}
        # If the agent asserts a malicious claim whose cited records were actually marked as
        # contradicting the malicious hypothesis (or supporting a benign one), flag conflict.
        if claim.classification == "malicious":
            for hyp in state.hypotheses:
                if (
                    "benign" in hyp.statement.lower()
                    and hyp.status == "supported"
                    and (cited_ids & set(hyp.evidence_for))
                ):
                    return (
                        f"Claim marked 'malicious', but cited evidence {sorted(cited_ids)} "
                        f"supports benign hypothesis '{hyp.hypothesis_id}'."
                    )
                if (
                    "benign" not in hyp.statement.lower()
                    and hyp.status == "refuted"
                    and (cited_ids & set(hyp.evidence_against))
                ):
                    return (
                        f"Claim marked 'malicious', but cited evidence contradicts "
                        f"refuted hypothesis '{hyp.hypothesis_id}'."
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
            return "LLM verifier returned non-JSON verdict."


def _collect_record_strings(cited_evs: list[EvidenceRecord]) -> list[str]:
    tokens: list[str] = []
    for ev in cited_evs:
        tokens.extend(e.lower() for e in ev.entities)
        tokens.append(ev.observed_fact.lower())
        for val in ev.raw_fields.values():
            tokens.append(str(val).lower())
    return tokens
