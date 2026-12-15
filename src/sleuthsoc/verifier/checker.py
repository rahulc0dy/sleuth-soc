"""Five-level claim verification against source-linked telemetry records."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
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
    "decoded_command": ("decoded_command",),
    "decoded": ("decoded_command",),
}

# Words ignored when a multi-word phrase is matched across a record's fields.
_PHRASE_STOPWORDS = frozenset(
    {"a", "an", "the", "of", "and", "or", "in", "on", "at", "for", "to", "from", "by", "with", "as", "is"}
)
# Separators for list-valued subjects/objects such as "whoami.exe, net.exe".
_LIST_SPLIT_RE = re.compile(r"\s*(?:,|;|\band\b)\s*", re.IGNORECASE)
# Word boundaries inside a record value; keeps paths, hyphens, dots and IPs intact.
_RECORD_WORD_SPLIT_RE = re.compile(r"[\s,;()\[\]{}\"'=|<>]+")
_MULTI_BACKSLASH_RE = re.compile(r"\\{2,}")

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
        judge_claim: Callable[[AtomicClaim], bool] | None = None,
    ) -> tuple[list[AtomicClaim], VerificationReport]:
        """Verify each claim; unsupported or contradicted claims are relabelled as hypotheses.

        With ``use_llm_judge``, ``judge_claim`` picks which claims also get the LLM judge
        (default: all of them).
        """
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
                use_llm_judge=use_llm_judge and (judge_claim is None or judge_claim(claim)),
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
            if val is None or not str(val).strip():
                continue
            if _entity_present(str(val), cited_evs, corpus_tokens):
                continue
            # A list written as one string ("whoami.exe, net.exe"): every item must be present.
            items = [i for i in _LIST_SPLIT_RE.split(str(val)) if i.strip()]
            missing = [i for i in items if not _entity_present(i, cited_evs, corpus_tokens)]
            if len(items) < 2 or missing:
                shown = f"'{val}'" if len(items) < 2 else f"'{val}' (missing: {missing})"
                return f"Claim {role_name} {shown} is absent from cited records {claim.cited_record_ids}."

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
                        _norm(ev.raw_fields.get(k, "")) == _norm(v) for ev in matching_table
                    ):
                        return f"Predicate '{claim.predicate}' requires {k}={v!r} in cited records."

        # Check every structured attribute against cited raw_fields.
        for attr_key, attr_val in claim.attributes.items():
            candidate_fields = _FIELD_ALIASES.get(attr_key.lower(), (attr_key,))
            # A list value asserts each element; every one must appear in a cited record field.
            wanted = attr_val if isinstance(attr_val, list) else [attr_val]
            values = {
                _norm(ev.raw_fields[fname])
                for ev in cited_evs
                for fname in candidate_fields
                if fname in ev.raw_fields
            }
            unmatched = [v for v in wanted if _norm(v) not in values]
            if not wanted or unmatched:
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
                    hyp.is_benign
                    and hyp.status == "supported"
                    and (cited_ids & set(hyp.evidence_for))
                ):
                    return (
                        f"Claim marked 'malicious', but cited evidence {sorted(cited_ids)} "
                        f"supports benign hypothesis '{hyp.hypothesis_id}'."
                    )
                if (
                    hyp.is_malicious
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
        try:
            resp = llm.complete(messages, tools=None, prompt_version=prompt_version)
        except (RuntimeError, TimeoutError, ValueError) as exc:
            # Fail closed: a claim the judge could not check is not treated as verified.
            return f"LLM verifier unavailable ({type(exc).__name__}); claim left unverified."
        text = resp.content.strip()
        start, end = text.find("{"), text.rfind("}")
        try:
            verdict = json.loads(text[start : end + 1] if 0 <= start < end else text)
        except json.JSONDecodeError:
            return "LLM verifier returned non-JSON verdict."
        if not isinstance(verdict, dict):
            return "LLM verifier returned non-JSON verdict."
        if verdict.get("supports") is True:
            return None
        return f"LLM verifier rejected claim: {verdict.get('reason', 'unsupported')}"


def _norm(value: Any) -> str:
    """Normalise a value for comparison: escaping, quotes, case and whitespace.

    Models often re-escape backslashes (``C:\\\\Admin`` for ``C:\\Admin``) or quote values;
    neither changes what the value asserts.
    """
    text = _MULTI_BACKSLASH_RE.sub(r"\\", str(value))
    text = text.strip().strip("\"'`").strip()
    return " ".join(text.casefold().split())


def _record_strings(ev: EvidenceRecord) -> list[str]:
    strings = [_norm(e) for e in ev.entities]
    strings.append(_norm(ev.observed_fact))
    strings.extend(_norm(v) for v in ev.raw_fields.values())
    return strings


def _collect_record_strings(cited_evs: list[EvidenceRecord]) -> list[str]:
    return [tok for ev in cited_evs for tok in _record_strings(ev)]


def _entity_present(value: str, cited_evs: list[EvidenceRecord], corpus_tokens: list[str]) -> bool:
    """Whether a claimed subject/object appears in the cited records.

    First as a whole (substring of one field, as before but normalised). Failing that, a
    multi-word phrase passes when every content word appears in the fields of one single
    cited record, e.g. "IT-Ops Systems Administrator" against department ``IT-Ops`` and
    title ``Systems Administrator``. Words must come from the same record, so facts from
    different records cannot be stitched together.
    """
    norm = _norm(value)
    # Strip optional type prefix like "user:U17" -> "u17"
    short = norm.split(":", 1)[-1]
    if any(norm in tok or short in tok for tok in corpus_tokens):
        return True
    words = [w for w in short.split() if w not in _PHRASE_STOPWORDS]
    if len(words) < 2:
        return False
    for ev in cited_evs:
        record_words = {w for s in _record_strings(ev) for w in _RECORD_WORD_SPLIT_RE.split(s) if w}
        if all(
            w in record_words or (len(w) >= 4 and any(w in rw for rw in record_words))
            for w in words
        ):
            return True
    return False
