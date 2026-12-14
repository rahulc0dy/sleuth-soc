"""The verdict an analyst sees first: disposition, confidence, scope, evidence, gaps, next steps.

The model proposes a disposition and a confidence. Code then checks them:

* A ``true_positive`` needs at least one verified claim classified malicious.
  Without one, the verdict becomes ``undetermined`` and is escalated.
* A benign disposition (``benign_true_positive`` or ``false_positive``) with a
  verified malicious claim is a contradiction: ``undetermined``, escalated.
* ``high`` confidence needs the deterministic resolution check to have passed
  and no failed claims. Otherwise confidence is capped at ``medium``.
* A benign disposition is escalated when none of its claims verified, or when more
  than ``max_failed_claim_share`` of them failed: a recommendation to close must
  rest mostly on checked facts.
* Any stop other than ``resolved`` (escalate, insufficient evidence, budget,
  error) escalates to a human.
* A ``true_positive`` always escalates: an attack needs a person to respond.
  Its confidence is not capped for that reason alone.
* If the run failed, the verdict is ``not_investigated`` and goes to a human.
  SleuthSOC never closes an alert on its own (autonomy level L1).

Each override is recorded in ``checks`` so the analyst can see why.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from sleuthsoc.llm.cost import CostSummary, ModelPrice, summarize_cost
from sleuthsoc.llm.models import LLMCallLog
from sleuthsoc.report.renderer import InvestigationReport
from sleuthsoc.state.models import InvestigationState

Disposition = Literal["true_positive", "benign_true_positive", "false_positive", "undetermined"]
Confidence = Literal["high", "medium", "low"]
VerdictStatus = Literal["investigated", "not_investigated"]

DISPOSITIONS: tuple[str, ...] = ("true_positive", "benign_true_positive", "false_positive", "undetermined")
BENIGN_DISPOSITIONS = {"benign_true_positive", "false_positive"}
# A benign verdict with a larger share of failed claims goes to a human (see build_verdict).
DEFAULT_MAX_FAILED_CLAIM_SHARE = 0.5
_CONF_RANK = {"low": 0, "medium": 1, "high": 2}


class Scope(BaseModel):
    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)

    def all_keys(self) -> set[str]:
        return (
            {f"host:{h}" for h in self.hosts}
            | {f"user:{u}" for u in self.users}
            | {f"ip:{i}" for i in self.ips}
            | {f"domain:{d}" for d in self.domains}
            | {f"process:{p}" for p in self.processes}
        )


class Verdict(BaseModel):
    """Structured outcome of one alert investigation. Advisory only: a human decides."""

    schema_version: str = "1.0.0"
    alert_id: str
    investigation_id: str
    run_id: str | None = None
    agent_name: str | None = None
    status: VerdictStatus = "investigated"
    disposition: Disposition = "undetermined"
    confidence: Confidence = "low"
    escalate: bool = True
    summary: str = ""
    scope: Scope = Field(default_factory=Scope)
    evidence_ids: list[str] = Field(default_factory=list)
    timeline_ids: list[str] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)
    checks: list[str] = Field(default_factory=list)
    model_disposition: str | None = None
    model_confidence: str | None = None
    stop_reason: str | None = None
    resolution_status: str | None = None
    # False when no claim was checked against records (baselines, verifier ablation): the
    # disposition is then the model's own word, and comparisons should say so.
    claims_checked: bool = False
    claims_total: int = 0
    claims_verified: int = 0
    claims_unsupported: int = 0
    tool_calls: int = 0
    elapsed_seconds: float = 0.0
    cost: CostSummary = Field(default_factory=CostSummary)
    # Final hash of the run's audit.jsonl chain; see sleuthsoc.tools.audit.
    audit_head: str | None = None
    created_utc: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    error: str | None = None

    @property
    def predicted_malicious(self) -> bool:
        return self.disposition == "true_positive"

    @property
    def predicted_benign(self) -> bool:
        return self.disposition in BENIGN_DISPOSITIONS


_VERDICT_LINE = re.compile(
    r"VERDICT:\s*disposition\s*=\s*(?P<d>[a-z_]+)\s+confidence\s*=\s*(?P<c>[a-z]+)"
    r"(?:\s+escalate\s*=\s*(?P<e>yes|no))?",
    re.IGNORECASE,
)


def parse_verdict_line(text: str) -> tuple[str | None, str | None, bool | None]:
    """Parse the ``VERDICT:`` line the ReAct and Plan-and-Execute baselines end with."""
    matches = list(_VERDICT_LINE.finditer(text or ""))
    if not matches:
        return None, None, None
    m = matches[-1]
    disp = m.group("d").lower()
    conf = m.group("c").lower()
    esc = m.group("e")
    return (
        disp if disp in DISPOSITIONS else None,
        conf if conf in _CONF_RANK else None,
        None if esc is None else esc.lower() == "yes",
    )


def _scope_from_entity_keys(keys: Iterable[str]) -> Scope:
    scope = Scope()
    buckets = {"host": scope.hosts, "user": scope.users, "ip": scope.ips, "domain": scope.domains, "process": scope.processes}
    for key in sorted(set(keys)):
        kind, _, value = key.partition(":")
        if kind in buckets and value and value not in buckets[kind]:
            buckets[kind].append(value)
    return scope


def not_investigated(
    *, alert_id: str, investigation_id: str | None = None, error: str, run_id: str | None = None
) -> Verdict:
    """Fail-closed verdict: the alert goes to a human untouched."""
    return Verdict(
        alert_id=alert_id,
        investigation_id=investigation_id or alert_id,
        run_id=run_id,
        status="not_investigated",
        disposition="undetermined",
        confidence="low",
        escalate=True,
        summary="SleuthSOC could not investigate this alert. Triage it manually.",
        checks=["Fail closed: the investigation did not complete."],
        error=error,
    )


def build_verdict(
    state: InvestigationState,
    *,
    alert_id: str | None = None,
    report: InvestigationReport | None = None,
    llm_logs: Iterable[LLMCallLog] = (),
    pricing: Mapping[str, ModelPrice] | None = None,
    alert_entities: Iterable[str] = (),
    max_failed_claim_share: float = DEFAULT_MAX_FAILED_CLAIM_SHARE,
) -> Verdict:
    """Combine the model's proposal with code checks into a Verdict."""
    checks: list[str] = []
    model_disp = state.model_disposition
    model_conf = state.model_confidence
    model_escalate: bool | None = None
    if model_disp is None and state.final_report:
        model_disp, model_conf, model_escalate = parse_verdict_line(state.final_report)

    verified = list(report.confirmed_claims) if report else []
    failed = list(report.relabelled_claims) if report else []
    malicious_verified = [c for c in verified if c.classification == "malicious"]

    disposition: str = model_disp or "undetermined"
    if model_disp is None:
        checks.append("The model gave no disposition.")
    escalate = state.stop_reason != "resolved" or bool(model_escalate)
    if state.stop_reason != "resolved":
        checks.append(f"Stopped with '{state.stop_reason}': a human decides.")

    claims_checked = report is not None and report.verification.verifier_ran
    if not claims_checked:
        checks.append("No claims were checked against records: this disposition is the model's own word.")
    if report is not None:
        if disposition == "true_positive" and not malicious_verified:
            checks.append("Model said true_positive, but no verified claim is classified malicious.")
            disposition, escalate = "undetermined", True
        elif disposition in BENIGN_DISPOSITIONS and malicious_verified:
            ids = ", ".join(c.claim_id for c in malicious_verified)
            checks.append(f"Model said {disposition}, but verified claims {ids} are classified malicious.")
            disposition, escalate = "undetermined", True
        elif disposition in BENIGN_DISPOSITIONS:
            total = len(verified) + len(failed)
            if not verified:
                checks.append(f"Model said {disposition}, but none of its claims verified.")
                escalate = True
            elif len(failed) / total > max_failed_claim_share:
                checks.append(
                    f"Model said {disposition}, but {len(failed)} of {total} claims failed "
                    f"verification (more than {max_failed_claim_share:.0%})."
                )
                escalate = True
    if disposition == "undetermined":
        escalate = True

    confidence = model_conf or "low"
    if confidence == "high" and (state.resolution_status != "resolved" or failed):
        reason = "the resolution check had not passed" if state.resolution_status != "resolved" else "some claims failed verification"
        checks.append(f"Confidence capped at medium: {reason}.")
        confidence = "medium"
    if escalate and _CONF_RANK[confidence] > _CONF_RANK["medium"]:
        confidence = "medium"
    if disposition == "undetermined":
        confidence = "low"
    # A malicious verdict always goes to a human: someone has to respond, and SleuthSOC
    # never acts. Applied after the cap above, which is about doubt, not about severity.
    if disposition == "true_positive" and not escalate:
        checks.append("Malicious verdict: escalated so an analyst can respond.")
        escalate = True

    # Scope: entities in records that verified malicious claims cite; else the alert's own entities.
    ev_by_id = {ev.source_record_id: ev for ev in state.evidence}
    cited = [rid for c in (malicious_verified or verified) for rid in c.cited_record_ids]
    if malicious_verified:
        keys = [k for rid in cited if rid in ev_by_id for k in ev_by_id[rid].entities]
    else:
        keys = list(alert_entities)
    scope = _scope_from_entity_keys(keys)

    timeline_ids = [
        ev.source_record_id
        for ev in sorted(state.evidence, key=lambda e: (e.timestamp_utc, e.source_record_id))
        if not ev.source_table.startswith("context_")
    ]
    evidence_ids = list(dict.fromkeys(rid for c in verified for rid in c.cited_record_ids))

    gaps = list(report.missing_evidence) if report else list(state.unresolved_questions)
    next_steps = list(report.recommended_followup) if report else []
    summary = state.conclusion_summary or ""
    if not summary and state.final_report:
        summary = state.final_report.strip().split("\n\n")[0][:1000]

    verification = report.verification if report else None
    return Verdict(
        alert_id=alert_id or state.investigation_id,
        investigation_id=state.investigation_id,
        run_id=state.run_id,
        agent_name=state.agent_name,
        status="investigated",
        disposition=disposition,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        escalate=escalate,
        summary=summary,
        scope=scope,
        evidence_ids=evidence_ids,
        timeline_ids=timeline_ids,
        gaps=gaps,
        next_steps=next_steps,
        checks=checks,
        model_disposition=model_disp,
        model_confidence=model_conf,
        stop_reason=state.stop_reason,
        resolution_status=state.resolution_status,
        claims_checked=claims_checked,
        claims_total=verification.total_claims if verification else 0,
        claims_verified=verification.verified_claims if verification else 0,
        claims_unsupported=verification.unsupported_claims if verification else 0,
        tool_calls=state.usage.tool_calls,
        elapsed_seconds=state.usage.elapsed_seconds,
        cost=summarize_cost(llm_logs, pricing),
    )


_DISPLAY = {
    "true_positive": "True positive (malicious)",
    "benign_true_positive": "Benign true positive (authorised activity)",
    "false_positive": "False positive",
    "undetermined": "Undetermined",
}


def render_verdict_markdown(verdict: Verdict) -> str:
    """Short verdict block placed above the full investigation report."""
    if verdict.status == "not_investigated":
        return (
            f"# Alert {verdict.alert_id}: NOT INVESTIGATED\n\n"
            f"{verdict.summary}\n\n- **Error:** {verdict.error}\n"
        )
    action = "Escalate to an analyst" if verdict.escalate else "Analyst review (recommendation below)"
    lines = [
        f"# Alert {verdict.alert_id}: {_DISPLAY[verdict.disposition]}",
        "",
        f"- **Confidence:** {verdict.confidence}",
        f"- **Recommended handling:** {action}. SleuthSOC is advisory; it takes no action.",
        f"- **Stop reason:** `{verdict.stop_reason}` (resolution check: `{verdict.resolution_status}`)",
        f"- **Claims:** {verdict.claims_verified}/{verdict.claims_total} verified against cited records",
        (
            f"- **Cost:** {verdict.cost.total_tokens} tokens, {verdict.tool_calls} tool calls, "
            f"{verdict.elapsed_seconds:.1f}s, "
            + (f"${verdict.cost.cost_usd:.4f}" if verdict.cost.cost_usd is not None else "cost unknown")
        ),
    ]
    if verdict.summary:
        lines += ["", "## Summary", verdict.summary]
    scope_parts = [
        f"{label}: {', '.join(values)}"
        for label, values in (
            ("hosts", verdict.scope.hosts),
            ("users", verdict.scope.users),
            ("IPs", verdict.scope.ips),
            ("domains", verdict.scope.domains),
        )
        if values
    ]
    if scope_parts:
        lines += ["", "## Scope", *[f"- {p}" for p in scope_parts]]
    if verdict.checks:
        lines += ["", "## Code checks on the model's verdict", *[f"- {c}" for c in verdict.checks]]
    if verdict.gaps:
        lines += ["", "## Gaps", *[f"- {g}" for g in verdict.gaps]]
    if verdict.next_steps:
        lines += ["", "## Suggested next steps (advisory)", *[f"- {s}" for s in verdict.next_steps]]
    return "\n".join(lines) + "\n"


def verdict_to_dict(verdict: Verdict) -> dict[str, Any]:
    return verdict.model_dump(mode="json")
