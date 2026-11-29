"""MITRE ATT&CK Enterprise reference mapping separating compatibility from maliciousness."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from sleuthsoc.state.models import EvidenceRecord

ATTACK_VERSION = "v16.1-curated"
MaliciousnessLevel = Literal[
    "confirmed_malicious",
    "suspicious",
    "benign_context",
    "undetermined",
]


class AttackTechnique(BaseModel):
    """Pinned MITRE ATT&CK Enterprise technique definition."""

    technique_id: str
    name: str
    tactic: str


class AttackMapping(BaseModel):
    """Evidence-backed mapping distinguishing observable compatibility from verdict."""

    technique_id: str
    technique_name: str
    tactic: str
    attack_version: str = ATTACK_VERSION
    supporting_evidence_ids: list[str] = Field(min_length=1)
    observed_behaviour: str = ""
    technique_compatibility: str = ""
    maliciousness_assessed: MaliciousnessLevel = "undetermined"
    rationale: str = ""


_DEFAULT_TECHNIQUES: dict[str, AttackTechnique] = {
    "T1110": AttackTechnique(technique_id="T1110", name="Brute Force", tactic="Credential Access"),
    "T1078": AttackTechnique(technique_id="T1078", name="Valid Accounts", tactic="Initial Access"),
    "T1021.001": AttackTechnique(
        technique_id="T1021.001", name="Remote Desktop Protocol", tactic="Lateral Movement"
    ),
    "T1021.002": AttackTechnique(
        technique_id="T1021.002", name="SMB/Windows Admin Shares", tactic="Lateral Movement"
    ),
    "T1059.001": AttackTechnique(
        technique_id="T1059.001", name="PowerShell", tactic="Execution"
    ),
    "T1059.003": AttackTechnique(
        technique_id="T1059.003", name="Windows Command Shell", tactic="Execution"
    ),
    "T1071.001": AttackTechnique(
        technique_id="T1071.001", name="Web Protocols", tactic="Command and Control"
    ),
    "T1071.004": AttackTechnique(
        technique_id="T1071.004", name="DNS", tactic="Command and Control"
    ),
    "T1087": AttackTechnique(
        technique_id="T1087", name="Account Discovery", tactic="Discovery"
    ),
    "T1135": AttackTechnique(
        technique_id="T1135", name="Network Share Discovery", tactic="Discovery"
    ),
}


class AttackTaxonomy:
    """Lookup container for pinned ATT&CK Enterprise techniques."""

    def __init__(
        self,
        techniques: dict[str, AttackTechnique] | None = None,
        version: str = ATTACK_VERSION,
    ) -> None:
        self.techniques = dict(techniques or _DEFAULT_TECHNIQUES)
        self.version = version

    @classmethod
    def from_stix_file(cls, path: str | Path, *, version: str) -> AttackTaxonomy:
        """Load Enterprise ATT&CK techniques from a local STIX 2.1 JSON bundle."""
        bundle = json.loads(Path(path).read_text(encoding="utf-8"))
        techniques: dict[str, AttackTechnique] = {}
        for obj in bundle.get("objects", []):
            if (
                obj.get("type") != "attack-pattern"
                or obj.get("revoked")
                or obj.get("x_mitre_deprecated")
            ):
                continue
            ext_id = ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    ext_id = str(ref["external_id"])
                    break
            if not ext_id:
                continue
            phases = [p.get("phase_name", "") for p in obj.get("kill_chain_phases", [])]
            tactic = phases[0].replace("-", " ").title() if phases else "Unknown"
            techniques[ext_id] = AttackTechnique(
                technique_id=ext_id,
                name=str(obj.get("name", ext_id)),
                tactic=tactic,
            )
        return cls(techniques=techniques, version=version)

    def get(self, technique_id: str) -> AttackTechnique | None:
        return self.techniques.get(technique_id)


def map_evidence_to_attack(
    evidence: list[EvidenceRecord],
    *,
    taxonomy: AttackTaxonomy | None = None,
    proposed_mappings: list[dict[str, object]] | None = None,
    assessed_benign: bool = False,
) -> list[AttackMapping]:
    """Produce ATT&CK mappings strictly grounded in observed EvidenceRecords.

    Compatibility with a technique does NOT automatically imply maliciousness:
    RDP or PowerShell observed in an assessed-benign context is tagged
    `benign_context` rather than escalated as malicious.
    """
    tax = taxonomy or AttackTaxonomy()
    valid_ids = {ev.source_record_id for ev in evidence} | {ev.evidence_id for ev in evidence}

    if proposed_mappings is not None:
        validated: list[AttackMapping] = []
        for item in proposed_mappings:
            tid = str(item.get("technique_id") or "")
            tech = tax.get(tid)
            if tech is None:
                continue
            raw_ids = [str(x) for x in (item.get("supporting_evidence_ids") or [])]
            kept_ids = [eid for eid in raw_ids if eid in valid_ids]
            if not kept_ids:
                continue
            mal_raw = str(item.get("maliciousness_assessed") or "")
            mal_level: MaliciousnessLevel = (
                mal_raw  # type: ignore[assignment]
                if mal_raw in ("confirmed_malicious", "suspicious", "benign_context", "undetermined")
                else ("benign_context" if assessed_benign else "suspicious")
            )
            validated.append(
                AttackMapping(
                    technique_id=tech.technique_id,
                    technique_name=tech.name,
                    tactic=tech.tactic,
                    attack_version=tax.version,
                    supporting_evidence_ids=kept_ids,
                    observed_behaviour=str(item.get("observed_behaviour") or ""),
                    technique_compatibility=(
                        str(item.get("technique_compatibility") or f"Compatible with {tech.name}.")
                    ),
                    maliciousness_assessed=mal_level,
                    rationale=str(item.get("rationale") or ""),
                )
            )
        return validated

    return _derive_grounded_mappings(evidence, tax, assessed_benign=assessed_benign)


def _derive_grounded_mappings(
    evidence: list[EvidenceRecord],
    tax: AttackTaxonomy,
    *,
    assessed_benign: bool = False,
) -> list[AttackMapping]:
    """Conservative, evidence-linked ATT&CK mapping from observed telemetry patterns."""
    buckets: dict[str, tuple[list[str], str, MaliciousnessLevel]] = {}

    auth_failures = [
        ev for ev in evidence if ev.source_table == "auth_events" and "logon_failure" in ev.observed_fact
    ]
    auth_rdp = [
        ev for ev in evidence if ev.source_table == "auth_events" and "logon_type=10" in ev.observed_fact
    ]

    if len(auth_failures) >= 2:
        buckets["T1110"] = (
            [ev.source_record_id for ev in auth_failures],
            "Multiple failed logon attempts observed.",
            "benign_context" if assessed_benign else "suspicious",
        )
    if auth_rdp:
        buckets["T1021.001"] = (
            [ev.source_record_id for ev in auth_rdp],
            "Remote Desktop (logon_type=10) authentication observed.",
            "benign_context" if assessed_benign else "undetermined",
        )

    has_encoded_ps = False
    for ev in evidence:
        fact_low = ev.observed_fact.lower()
        if ev.source_table == "process_events":
            if "powershell" in fact_low and ("-enc" in fact_low or "-w hidden" in fact_low):
                has_encoded_ps = True
                ids, _, _ = buckets.get("T1059.001", ([], "", "suspicious"))
                ids.append(ev.source_record_id)
                buckets["T1059.001"] = (
                    ids,
                    "PowerShell executed with hidden/encoded flags.",
                    "benign_context" if assessed_benign else "suspicious",
                )
            elif "powershell" in fact_low:
                ids, _, _ = buckets.get("T1059.001", ([], "", "undetermined"))
                ids.append(ev.source_record_id)
                buckets["T1059.001"] = (
                    ids,
                    "PowerShell script execution observed without obfuscation flags.",
                    "benign_context" if assessed_benign else "undetermined",
                )
            elif "cmd.exe" in fact_low:
                ids, _, _ = buckets.get("T1059.003", ([], "", "undetermined"))
                ids.append(ev.source_record_id)
                buckets["T1059.003"] = (
                    ids,
                    "Windows command shell execution observed.",
                    "benign_context" if assessed_benign else "undetermined",
                )
            elif "whoami" in fact_low:
                buckets["T1087"] = (
                    [ev.source_record_id],
                    "Account/privilege enumeration command observed.",
                    "benign_context" if assessed_benign else "suspicious",
                )
            elif "net.exe" in fact_low and "view" in fact_low:
                buckets["T1135"] = (
                    [ev.source_record_id],
                    "Network share enumeration via net view observed.",
                    "benign_context" if assessed_benign else "suspicious",
                )
        elif ev.source_table == "network_events":
            if ":445" in fact_low:
                buckets["T1021.002"] = (
                    [ev.source_record_id],
                    "Outbound SMB (port 445) connection observed.",
                    "benign_context" if assessed_benign else "suspicious",
                )
            elif (
                "outbound" in fact_low
                and ":443" in fact_low
                and "process=none" not in fact_low
                and has_encoded_ps
            ):
                buckets["T1071.001"] = (
                    [ev.source_record_id],
                    "Outbound HTTPS/443 connection initiated by encoded PowerShell process.",
                    "benign_context" if assessed_benign else "suspicious",
                )

    mappings: list[AttackMapping] = []
    for tid, (ev_ids, behaviour, mal_level) in buckets.items():
        tech = tax.get(tid)
        if tech is None or not ev_ids:
            continue
        dedup_ids = list(dict.fromkeys(ev_ids))
        mappings.append(
            AttackMapping(
                technique_id=tech.technique_id,
                technique_name=tech.name,
                tactic=tech.tactic,
                attack_version=tax.version,
                supporting_evidence_ids=dedup_ids,
                observed_behaviour=behaviour,
                technique_compatibility=(
                    f"Consistent with {tech.technique_id} ({tech.name}); "
                    "not proof of malicious intent by itself."
                ),
                maliciousness_assessed=mal_level,
                rationale=f"Supporting telemetry rows: {', '.join(dedup_ids)}",
            )
        )
    return mappings
