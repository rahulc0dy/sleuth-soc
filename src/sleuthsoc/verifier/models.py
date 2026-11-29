"""Typed claim and verification-report models (Phase 6)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class AtomicClaim(BaseModel):
    """A single factual claim extracted from an investigation report."""

    claim_id: str = Field(min_length=1)
    text: str = Field(min_length=1)
    cited_record_ids: list[str] = Field(default_factory=list)
    must_follow_record_id: str | None = None
    status: Literal["verified", "relabelled_hypothesis", "rejected"] = "verified"
    verification_notes: str = ""


class VerificationReport(BaseModel):
    """Summary of deterministic and optional LLM-judge claim checks."""

    total_claims: int = Field(default=0, ge=0)
    verified_claims: int = Field(default=0, ge=0)
    unsupported_claims: int = Field(default=0, ge=0)
    relabelled_claims: int = Field(default=0, ge=0)
    claim_provenance_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    unsupported_claim_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    errors: list[str] = Field(default_factory=list)
    passed: bool = True
