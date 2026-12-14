"""Typed structured claim and multi-level verification models."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

ClaimClassification = Literal["malicious", "benign_context", "uncertain"]


class AtomicClaim(BaseModel):
    """A single atomic factual claim backed by structured assertions and source IDs."""

    claim_id: str = Field(min_length=1)
    text: str = Field(min_length=1)
    subject: str | None = None
    predicate: str | None = None
    object: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)
    classification: ClaimClassification = "uncertain"
    cited_record_ids: list[str] = Field(default_factory=list)
    must_follow_record_id: str | None = None
    status: Literal["verified", "relabelled_hypothesis", "rejected"] = "verified"
    verification_levels_passed: list[str] = Field(default_factory=list)
    verification_notes: str = ""


class VerificationReport(BaseModel):
    """Summary of 5-level deterministic and optional LLM-judge claim checks."""

    total_claims: int = Field(default=0, ge=0)
    verified_claims: int = Field(default=0, ge=0)
    unsupported_claims: int = Field(default=0, ge=0)
    relabelled_claims: int = Field(default=0, ge=0)
    claim_provenance_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    # False when verification was switched off (the no_verifier ablation): every claim is
    # then passed through as "verified" without being checked.
    verifier_ran: bool = True
    unsupported_claim_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    errors: list[str] = Field(default_factory=list)
    passed: bool = True
