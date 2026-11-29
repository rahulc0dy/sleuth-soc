from datetime import datetime, timezone

from sleuthsoc.attack import ATTACK_VERSION, map_evidence_to_attack
from sleuthsoc.report import build_report_from_state, render_markdown_report
from sleuthsoc.state import EvidenceRecord, InvestigationState
from sleuthsoc.verifier import AtomicClaim, ClaimVerifier


def _sample_state() -> InvestigationState:
    return InvestigationState(
        investigation_id="ver-test",
        agent_name="evidence_grounded",
        seed_alert="Check U17",
        evidence=[
            EvidenceRecord(
                evidence_id="ev-001",
                source_record_id="a-012",
                source_table="auth_events",
                timestamp_utc=datetime(2026, 11, 21, 3, 2, 19, tzinfo=timezone.utc),
                entities=["user:U17", "host:W23"],
                observed_fact="Auth logon_success for user=U17 on host=W23 (logon_type=10, src_ip=203.0.113.50)",
                query_id="query-0001",
            ),
            EvidenceRecord(
                evidence_id="ev-002",
                source_record_id="p-007",
                source_table="process_events",
                timestamp_utc=datetime(2026, 11, 21, 3, 3, 14, tzinfo=timezone.utc),
                entities=["host:W23", "process:pg-w23-202"],
                observed_fact="Process powershell.exe (pg-w23-202) started on host=W23 cmd='powershell.exe -nop -w hidden -enc SQBFAFgA'",
                query_id="query-0002",
            ),
        ],
    )


def test_verifier_catches_missing_id_and_invalid_timestamp_ordering():
    state = _sample_state()
    verifier = ClaimVerifier()
    claims = [
        AtomicClaim(
            claim_id="c-ok",
            text="powershell.exe ran after RDP logon.",
            cited_record_ids=["p-007"],
            must_follow_record_id="a-012",
        ),
        AtomicClaim(
            claim_id="c-bad-order",
            text="RDP logon happened after powershell.exe.",
            cited_record_ids=["a-012"],
            must_follow_record_id="p-007",
        ),
        AtomicClaim(
            claim_id="c-unbacked",
            text="Attacker exfiltrated 10GB over FTP.",
            cited_record_ids=["missing-999"],
        ),
    ]
    checked, rep = verifier.verify_claims(claims, state)
    assert rep.total_claims == 3
    assert rep.verified_claims == 1
    assert rep.unsupported_claims == 2
    assert not rep.passed
    assert checked[0].status == "verified"
    assert checked[1].status == "relabelled_hypothesis"
    assert checked[2].status == "relabelled_hypothesis"


def test_attack_mapper_requires_real_evidence_and_pins_version():
    state = _sample_state()
    mappings = map_evidence_to_attack(state.evidence)
    by_id = {m.technique_id: m for m in mappings}
    assert "T1021.001" in by_id
    assert "T1059.001" in by_id
    assert by_id["T1059.001"].attack_version == ATTACK_VERSION
    assert by_id["T1059.001"].supporting_evidence_ids == ["p-007"]

    # Proposed mapping with nonexistent evidence ID must be filtered out
    rejected = map_evidence_to_attack(
        state.evidence,
        proposed_mappings=[{"technique_id": "T1059.001", "supporting_evidence_ids": ["fake-1"]}],
    )
    assert rejected == []


def test_markdown_report_renders_all_required_sections():
    state = _sample_state()
    state.stop_reason = "resolved"
    claims, ver_rep = ClaimVerifier().verify_claims(
        [AtomicClaim(claim_id="c-1", text="PowerShell ran", cited_record_ids=["p-007"])],
        state,
    )
    report = build_report_from_state(
        state,
        checked_claims=claims,
        verification=ver_rep,
        attack_mappings=map_evidence_to_attack(state.evidence),
    )
    md = render_markdown_report(report)
    for heading in (
        "## 1. Confirmed Facts",
        "## 2. Hypotheses & Unverified Claims",
        "## 3. Chronological Timeline",
        "## 4. MITRE ATT&CK Mappings",
        "## 5. Missing Evidence & Uncertainty",
        "## 6. Recommended Human Follow-up",
    ):
        assert heading in md
    assert "`p-007`" in md
