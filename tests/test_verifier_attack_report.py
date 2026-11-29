from datetime import datetime, timezone

from sleuthsoc.attack import ATTACK_VERSION, map_evidence_to_attack
from sleuthsoc.report import (
    build_report_from_state,
    export_report_json,
    render_markdown_report,
)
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
                entities=["user:U17", "host:W23", "ip:203.0.113.50"],
                observed_fact="Auth logon_success for user=U17 on host=W23 (logon_type=10, src_ip=203.0.113.50)",
                raw_fields={
                    "event_id": "a-012",
                    "user_id": "U17",
                    "host_id": "W23",
                    "event_type": "logon_success",
                    "logon_type": 10,
                    "src_ip": "203.0.113.50",
                },
                query_id="query-0001",
            ),
            EvidenceRecord(
                evidence_id="ev-002",
                source_record_id="p-007",
                source_table="process_events",
                timestamp_utc=datetime(2026, 11, 21, 3, 3, 14, tzinfo=timezone.utc),
                entities=["host:W23", "process:pg-w23-202"],
                observed_fact="Process powershell.exe (pg-w23-202) started on host=W23 cmd='powershell.exe -nop -w hidden -enc SQBFAFgA'",
                raw_fields={
                    "event_id": "p-007",
                    "host_id": "W23",
                    "user_id": "U17",
                    "process_guid": "pg-w23-202",
                    "process_name": "powershell.exe",
                },
                query_id="query-0002",
            ),
            EvidenceRecord(
                evidence_id="ev-003",
                source_record_id="d-005",
                source_table="dns_events",
                timestamp_utc=datetime(2026, 11, 21, 3, 3, 20, tzinfo=timezone.utc),
                entities=["host:W23", "domain:c2-update.example.invalid", "ip:198.51.100.42"],
                observed_fact="DNS A query for c2-update.example.invalid -> 198.51.100.42 on host=W23",
                raw_fields={
                    "event_id": "d-005",
                    "host_id": "W23",
                    "domain": "c2-update.example.invalid",
                    "resolved_ip": "198.51.100.42",
                },
                query_id="query-0003",
            ),
        ],
    )


def test_five_level_verifier_catches_fabricated_semantics_even_with_valid_citations():
    state = _sample_state()
    verifier = ClaimVerifier()
    claims = [
        # Valid structured claim matching raw_fields & ordering
        AtomicClaim(
            claim_id="c-ok",
            text="powershell.exe ran on W23 after RDP logon.",
            subject="U17",
            predicate="executed",
            object="W23",
            attributes={"process_name": "powershell.exe"},
            classification="malicious",
            cited_record_ids=["p-007"],
            must_follow_record_id="a-012",
        ),
        # Valid DNS citation ID, but fabricated 10 GB exfiltration claim -> L4 catches!
        AtomicClaim(
            claim_id="c-exfil-lie",
            text="The attacker exfiltrated 10 GB of confidential data.",
            classification="malicious",
            cited_record_ids=["d-005"],
        ),
        # Valid citation ID, but attributes disagree with raw_fields (logon_type=2 vs 10) -> L4 catches!
        AtomicClaim(
            claim_id="c-bad-attr",
            text="U17 logged in interactively.",
            subject="U17",
            predicate="authenticated_to",
            object="W23",
            attributes={"logon_type": 2},
            cited_record_ids=["a-012"],
        ),
        # Valid citation ID, but wrong entity named -> L3 catches!
        AtomicClaim(
            claim_id="c-wrong-entity",
            text="U99 accessed host W23.",
            subject="U99",
            object="W23",
            cited_record_ids=["a-012"],
        ),
        # Invalid timestamp ordering -> L2 catches!
        AtomicClaim(
            claim_id="c-bad-order",
            text="RDP logon happened after powershell.exe.",
            cited_record_ids=["a-012"],
            must_follow_record_id="p-007",
        ),
    ]
    checked, rep = verifier.verify_claims(claims, state)
    assert rep.total_claims == 5
    assert rep.verified_claims == 1
    assert rep.unsupported_claims == 4
    assert not rep.passed
    assert checked[0].status == "verified"
    assert checked[0].verification_levels_passed == [
        "L1_citation",
        "L2_temporal",
        "L3_entity",
        "L4_semantic_support",
        "L5_contradiction",
    ]
    assert "L4 failed" in checked[1].verification_notes
    assert "L4 failed" in checked[2].verification_notes
    assert "L3 failed" in checked[3].verification_notes
    assert "L2 failed" in checked[4].verification_notes


def test_attack_mapper_separates_compatibility_from_maliciousness():
    state = _sample_state()
    mappings = map_evidence_to_attack(state.evidence, assessed_benign=True)
    by_id = {m.technique_id: m for m in mappings}
    assert by_id["T1021.001"].maliciousness_assessed == "benign_context"
    assert by_id["T1059.001"].attack_version == ATTACK_VERSION

    rejected = map_evidence_to_attack(
        state.evidence,
        proposed_mappings=[{"technique_id": "T1059.001", "supporting_evidence_ids": ["fake-1"]}],
    )
    assert rejected == []


def test_markdown_and_json_report_export():
    state = _sample_state()
    state.stop_reason = "resolved"
    claims, ver_rep = ClaimVerifier().verify_claims(
        [
            AtomicClaim(
                claim_id="c-1",
                text="PowerShell ran on W23",
                classification="malicious",
                cited_record_ids=["p-007"],
            )
        ],
        state,
    )
    report = build_report_from_state(
        state,
        checked_claims=claims,
        verification=ver_rep,
        attack_mappings=map_evidence_to_attack(state.evidence),
    )
    md = render_markdown_report(report)
    json_str = export_report_json(report)
    assert "## 1. Confirmed Facts" in md
    assert "`p-007`" in md
    assert '"claim_provenance_rate": 1.0' in json_str
