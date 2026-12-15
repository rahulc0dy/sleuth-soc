"""Proposed Agent C: Canonical JSON-protocol Evidence-Grounded Investigation Agent."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

from sleuthsoc.agents.base import (
    BaseAgent,
    EventSink,
    InvestigationRequest,
)
from sleuthsoc.agents.prompts import PROMPT_VERSION, SECURITY_POLICY_PROMPT
from sleuthsoc.agents.utility import (
    CandidateAction,
    UtilityWeights,
    rank_candidate_actions,
)
from sleuthsoc.attack.mapper import AttackTaxonomy, map_evidence_to_attack
from sleuthsoc.llm.models import LLMClient, Message, ToolSpec
from sleuthsoc.report.json_export import export_report_json
from sleuthsoc.report.renderer import (
    InvestigationReport,
    build_report_from_state,
    render_markdown_report,
)
from sleuthsoc.state.graph import InvestigationGraph
from sleuthsoc.state.ledger import (
    DEFAULT_CONTEXT_RELIABILITY,
    DEFAULT_DOMINANCE_RATIO,
    EvidenceLedger,
)
from sleuthsoc.state.models import (
    HYPOTHESIS_KINDS,
    Budget,
    BudgetEnforcer,
    InvestigationState,
    ToolCallRecord,
)
from sleuthsoc.state.resolution import assess_resolution
from sleuthsoc.tools.registry import ToolRegistry
from sleuthsoc.verifier.checker import ClaimVerifier
from sleuthsoc.verifier.models import AtomicClaim, VerificationReport

_CANONICAL_PROTOCOL_INSTRUCTIONS = """You are running the Evidence-Grounded Investigation Loop.
Respond ONLY with a single valid JSON object (no markdown outside JSON, no native tool calls).

On Step 0, initialize at least two competing hypotheses (e.g. H1 benign explanation, H2 malicious activity),
each with a `kind`: "benign" (authorised or expected activity), "malicious" (attack or unauthorised
activity) or "other" (misconfiguration, faulty rule, test). Also give initial unresolved_questions, and propose 2-4 candidate queries in `candidates` so the deterministic
utility scorer can choose the highest-information-gain query.

Two valid JSON actions:

1) Propose candidate queries:
{
  "action": "propose_queries",
  "reasoning": "short summary of current gap",
  "hypotheses": [{"hypothesis_id": "H1", "kind": "benign" | "malicious" | "other", "statement": "..."}],
  "hypothesis_updates": [
    {
      "source_record_id": "a-012",
      "hypothesis_id": "H1",
      "stance": "supports" | "contradicts",
      "relevance": 1.0,
      "reliability": 0.5,
      "note": "..."
    }
  ],
  "unresolved_questions": ["question 1", "question 2"],
  "candidates": [
    {
      "tool_name": "search_auth_events",
      "arguments": {"user_id": "U17", "start_utc": "...", "end_utc": "..."},
      "targets_question": "question 1",
      "target_entities": ["user:U17"],
      "hypothesis_ids": ["H1", "H2"],
      "rationale": "why this distinguishes H1 vs H2"
    }
  ]
}

2) Conclude investigation once evidence is sufficient, cannot resolve the alert, or needs a human:
{
  "action": "conclude",
  "stop_reason": "resolved" | "insufficient_evidence" | "escalate",
  "disposition": "true_positive" | "benign_true_positive" | "false_positive" | "undetermined",
  "confidence": "high" | "medium" | "low",
  "reasoning": "final summary",
  "hypotheses": [{"hypothesis_id": "H1", "kind": "benign" | "malicious" | "other", "statement": "..."}],
  "hypothesis_updates": [...],
  "confirmed_claims": [
    {
      "claim_id": "c-1",
      "text": "One atomic factual assertion.",
      "subject": "U17",
      "predicate": "authenticated_to",
      "object": "W23",
      "attributes": {"logon_type": 10, "src_ip": "203.0.113.50"},
      "classification": "malicious" | "benign_context" | "uncertain",
      "cited_record_ids": ["a-012"],
      "must_follow_record_id": null
    }
  ],
  "missing_evidence": ["..."],
  "recommended_followup": ["..."],
  "attack_mappings": [
    {
      "technique_id": "T1021.001",
      "supporting_evidence_ids": ["a-012"],
      "observed_behaviour": "...",
      "maliciousness_assessed": "confirmed_malicious" | "suspicious" | "benign_context" | "undetermined",
      "rationale": "..."
    }
  ]
}

Dispositions: "true_positive" = malicious or unauthorised activity; "benign_true_positive" = the rule
fired correctly on authorised activity (admin work, approved tooling); "false_positive" = the rule matched
something it should not have; "undetermined" = the evidence cannot decide. Code checks your disposition
against the verified claims and may downgrade it or escalate.

IMPORTANT:
- Context tools (assets, identities, allowlist, runbooks, past cases, threat intel) describe what is
  expected. An allowlist match or a benign past case is not proof: confirm the telemetry fits it.
- Use "escalate" when evidence supports competing explanations (e.g. both benign and malicious) or
  when the potential impact requires a human decision. Escalating is a correct outcome, not a failure.
- When a "Resolution check" notice says the ledger already supports one hypothesis, conclude unless a
  specific unanswered question could still change the verdict.
- Only classify claims as "malicious" when telemetry genuinely indicates malicious activity.
- If the incident is benign maintenance/expected behaviour, classify claims as "benign_context" and leave `attack_mappings` empty or mark them "benign_context".
- `reliability` is optional: omit it to use the code's estimate. You may only lower it (e.g. a spoofable
  source); a value above the code's estimate is ignored.
- When a record counts against a hypothesis, record a `"contradicts"` update for it. Saying so only in
  `reasoning` does not change the ledger, and an uncontradicted hypothesis keeps its support.
- Every claim MUST be atomic and every attribute in `attributes` must match the cited telemetry fields.
  Copy attribute values exactly as they appear in the record (do not add escaping), give one object per
  claim, and cite every record the claim depends on."""


def _format_tool_catalog(specs: list[ToolSpec]) -> str:
    lines = ["AVAILABLE READ-ONLY TOOLS (pass tool_name + arguments inside `candidates`):"]
    for spec in specs:
        props = spec.parameters.get("properties", {})
        req = set(spec.parameters.get("required", []))
        params_desc = ", ".join(
            f"{k}{'*' if k in req else ''}: {v.get('type', 'any')}" for k, v in props.items()
        )
        lines.append(f"- {spec.name}({params_desc}): {spec.description}")
    return "\n".join(lines)


class EvidenceGroundedAgent(BaseAgent):
    """Evidence-ledger, competing-hypothesis, utility-scored, and multi-level verified agent."""

    agent_name = "evidence_grounded"

    def __init__(
        self,
        *,
        llm: LLMClient,
        registry: ToolRegistry,
        budget: Budget | None = None,
        prompt_version: str = PROMPT_VERSION,
        runs_dir: str | None = None,
        weights: UtilityWeights | None = None,
        taxonomy: AttackTaxonomy | None = None,
        use_ledger: bool = True,
        use_utility_scoring: bool = True,
        use_competing_hypotheses: bool = True,
        use_verifier: bool = True,
        use_llm_judge_in_verifier: bool = False,
        llm_judge: str = "off",
        dominance_ratio: float = DEFAULT_DOMINANCE_RATIO,
        context_reliability: float = DEFAULT_CONTEXT_RELIABILITY,
        event_sink: EventSink | None = None,
    ) -> None:
        super().__init__(
            llm=llm,
            registry=registry,
            budget=budget,
            prompt_version=prompt_version,
            runs_dir=runs_dir,
            event_sink=event_sink,
        )
        self.weights = weights or UtilityWeights()
        self.taxonomy = taxonomy or AttackTaxonomy()
        self.use_ledger = use_ledger
        self.use_utility_scoring = use_utility_scoring
        self.use_competing_hypotheses = use_competing_hypotheses
        self.use_verifier = use_verifier
        self.dominance_ratio = dominance_ratio
        self.context_reliability = context_reliability
        # "off" | "high_impact" | "all"; the older boolean flag means "all".
        if llm_judge not in ("off", "high_impact", "all"):
            raise ValueError(f"llm_judge must be 'off', 'high_impact' or 'all', not {llm_judge!r}")
        self.llm_judge = "all" if use_llm_judge_in_verifier else llm_judge
        self.use_llm_judge_in_verifier = self.llm_judge != "off"
        self.last_report: InvestigationReport | None = None
        self.last_graph: InvestigationGraph | None = None

    def run(self, request: InvestigationRequest) -> InvestigationState:
        """Execute the canonical JSON-protocol evidence-grounded investigation loop."""
        state, enforcer, run_logger = self._init_state(request)
        ledger = EvidenceLedger(
            state,
            dominance_ratio=self.dominance_ratio,
            context_reliability=self.context_reliability,
        )
        graph = InvestigationGraph(default_environment_id=request.scenario_id or "default")
        self.last_graph = graph
        self.last_report = None
        if self.use_ledger:
            for prefetched in self._prefetched:
                before = len(state.evidence)
                ledger.ingest_tool_result(prefetched)
                graph.ingest_rows(prefetched.rows, query_id=prefetched.query_id)
                self._emit_evidence(state, before)

        tool_catalog = _format_tool_catalog(self.registry.specs())
        messages: list[Message] = [
            Message(
                role="system",
                content=(
                    f"{SECURITY_POLICY_PROMPT}\n\n"
                    f"{_CANONICAL_PROTOCOL_INSTRUCTIONS}\n\n"
                    f"{tool_catalog}"
                ),
            ),
            Message(role="user", content=self._seed_prompt(request)),
        ]

        proposed_claims: list[AtomicClaim] = []
        proposed_attack: list[dict[str, Any]] | None = None
        missing_evidence: list[str] = []
        recommended_followup: list[str] = []
        format_repairs_used = 0

        step = 0
        final_turn = False
        last_nudged_status: str | None = None
        while True:
            if enforcer.exhaustion_reason() is not None:
                # Tool/row budget is spent. If tokens and time remain, give the model one
                # last turn to conclude from what it already has instead of dropping its work.
                if not final_turn and enforcer.can_run_llm_call()[0]:
                    final_turn = True
                    messages.append(
                        Message(
                            role="user",
                            content=(
                                "Tool budget exhausted: no more queries can run. Respond now with "
                                '`"action": "conclude"` using only evidence already retrieved. '
                                'Choose "insufficient_evidence" or "escalate" if it cannot decide.'
                            ),
                        )
                    )
                    self._emit("final_turn", reason=enforcer.exhaustion_reason())
                elif final_turn and format_repairs_used > 0 and enforcer.can_run_llm_call()[0]:
                    pass  # allow the single format-repair retry of the final conclude turn
                else:
                    state.stop_reason = "budget_exhausted"
                    break

            turn_context = self._build_state_context(state, graph, enforcer)
            turn_messages = messages + [Message(role="user", content=turn_context)]
            resp = self._call_llm_within_budget(
                state=state,
                enforcer=enforcer,
                messages=turn_messages,
                tools=None,  # Canonical protocol: always structured JSON, never mixed native tool_calls
            )
            if resp is None:
                break

            messages.append(Message(role="assistant", content=resp.content))
            decision = _extract_json_object(resp.content)

            # Reject unstructured plain-text or unexpected native calls; allow 1 structured repair.
            if decision is None or (decision.get("action") not in ("propose_queries", "conclude")):
                if resp.content.strip():
                    state.reasoning_summaries.append(
                        f"Unstructured output (not promoted to confirmed claims): {resp.content[:240]}"
                    )
                if format_repairs_used < 1 and enforcer.can_run_llm_call()[0]:
                    format_repairs_used += 1
                    messages.append(
                        Message(
                            role="user",
                            content=(
                                "Your previous reply was not valid protocol JSON. Respond ONLY with "
                                'a JSON object having `"action": "propose_queries"` or `"action": "conclude"`.'
                            ),
                        )
                    )
                    continue
                state.stop_reason = "budget_exhausted" if final_turn else "insufficient_evidence"
                state.stop_detail = "Model did not return valid protocol JSON."
                self._save_step(run_logger, step, state)
                break

            format_repairs_used = 0
            if decision.get("reasoning"):
                state.reasoning_summaries.append(str(decision["reasoning"]))
                self._emit("reasoning", step=step, text=str(decision["reasoning"]))

            # Stage 1: Apply hypothesis definitions/questions and defer unretrieved evidence updates.
            pending_updates = self._apply_pre_execution_updates(state, ledger, decision)

            if decision.get("action") == "conclude":
                # Flush any deferred updates referencing already-known records as rejected if invalid.
                self._resolve_post_execution_updates(state, ledger, pending_updates)
                self._apply_conclusion_stop_reason(
                    state, str(decision.get("stop_reason") or "resolved"), final_turn=final_turn
                )
                state.model_disposition = _choice(
                    decision.get("disposition"),
                    ("true_positive", "benign_true_positive", "false_positive", "undetermined"),
                )
                state.model_confidence = _choice(decision.get("confidence"), ("high", "medium", "low"))
                state.conclusion_summary = str(decision.get("reasoning") or "")[:2000] or None
                proposed_claims = _parse_claims(decision.get("confirmed_claims"))
                proposed_attack = decision.get("attack_mappings")
                missing_evidence = [str(x) for x in (decision.get("missing_evidence") or [])]
                recommended_followup = [
                    str(x) for x in (decision.get("recommended_followup") or [])
                ]
                self._emit_hypotheses(state)
                self._save_step(run_logger, step, state)
                break

            if final_turn:
                state.stop_reason = "budget_exhausted"
                state.stop_detail = "Model proposed more queries after the tool budget was spent."
                self._resolve_post_execution_updates(state, ledger, pending_updates)
                self._save_step(run_logger, step, state)
                break

            candidates = _extract_candidates(decision)
            if not candidates:
                self._resolve_post_execution_updates(state, ledger, pending_updates)
                state.stop_reason = "insufficient_evidence"
                state.stop_detail = "Model proposed no candidate queries and did not conclude."
                self._save_step(run_logger, step, state)
                break

            # Stage 2: Utility scoring chooses ONE candidate; execute within BudgetEnforcer.
            chosen = self._select_candidate(candidates, state, graph)
            records = self._execute_selected_candidate(
                chosen=chosen,
                state=state,
                enforcer=enforcer,
                step=step,
                messages=messages,
                ledger=ledger,
                graph=graph,
            )

            # Stage 3: Re-apply deferred updates against newly ingested evidence.
            self._resolve_post_execution_updates(state, ledger, pending_updates)
            self._emit_hypotheses(state)

            # Prompt replanning guidance if query failed or returned zero rows.
            if records and (not records[0].ok or records[0].row_count == 0):
                reason = records[0].error or "0 rows matched the query filters"
                messages.append(
                    Message(
                        role="user",
                        content=(
                            f"Replanning notice: `{chosen.tool_name}` yielded no usable evidence "
                            f"({reason}). Revise your plan or widen/pivot your query."
                        ),
                    )
                )

            # Deterministic resolution check: nudge the model once per status change.
            assessment = assess_resolution(state, dominance_ratio=self.dominance_ratio)
            state.resolution_status = assessment.status
            self._emit("resolution_check", step=step, **assessment.model_dump(mode="json"))
            if assessment.status != "open" and assessment.status != last_nudged_status:
                last_nudged_status = assessment.status
                if assessment.resolved:
                    notice = (
                        f"Resolution check: {assessment.reason} Conclude now with "
                        '`"stop_reason": "resolved"` unless a specific unanswered question '
                        "could still change the verdict."
                    )
                else:
                    notice = (
                        f"Resolution check: {assessment.reason} Either run one query that can "
                        'separate them or conclude with `"stop_reason": "escalate"`.'
                    )
                messages.append(Message(role="user", content=notice))

            self._save_step(run_logger, step, state)
            step += 1

        report = self._finalize_report(
            state=state,
            graph=graph,
            proposed_claims=proposed_claims,
            proposed_attack=proposed_attack,
            missing_evidence=missing_evidence,
            recommended_followup=recommended_followup,
        )
        self.last_report = report
        state.final_report = render_markdown_report(report)
        return self._finalize(
            run_logger,
            state,
            enforcer,
            report_json_text=export_report_json(report),
        )

    def _apply_conclusion_stop_reason(
        self, state: InvestigationState, requested: str, *, final_turn: bool
    ) -> None:
        """Map the model's requested stop reason, letting code overrule unjustified claims."""
        assessment = assess_resolution(state, dominance_ratio=self.dominance_ratio)
        state.resolution_status = assessment.status
        details: list[str] = []
        if requested == "escalate":
            state.stop_reason = "escalate"
        elif requested == "insufficient_evidence":
            state.stop_reason = "insufficient_evidence"
        elif assessment.conflict:
            state.stop_reason = "escalate"
            details.append(f"Model said resolved, but code found a conflict: {assessment.reason}")
        else:
            state.stop_reason = "resolved"
            if not assessment.resolved:
                details.append(f"Model concluded before the resolution check passed: {assessment.reason}")
        if final_turn:
            details.append("Concluded on the final turn after the tool budget was spent.")
        state.stop_detail = " ".join(details) or None

    def _emit_evidence(self, state: InvestigationState, start: int) -> None:
        """Announce ledger records added since ``start`` (for the live entity graph)."""
        new = state.evidence[start:]
        if not new:
            return
        self._emit(
            "evidence",
            records=[
                {
                    "source_record_id": e.source_record_id,
                    "source_table": e.source_table,
                    "timestamp_utc": e.timestamp_utc.isoformat().replace("+00:00", "Z"),
                    "entities": list(e.entities),
                    "observed_fact": e.observed_fact[:300],
                }
                for e in new[:200]
            ],
            # Display names, e.g. a process GUID's image name.
            labels={f"{x.entity_type}:{x.entity_id}": x.label for x in state.entities if x.label},
        )

    def _emit_hypotheses(self, state: InvestigationState) -> None:
        self._emit(
            "hypotheses",
            hypotheses=[
                {
                    "hypothesis_id": h.hypothesis_id,
                    "statement": h.statement,
                    "status": h.status,
                    "support_score": h.support_score,
                    "contradict_score": h.contradict_score,
                    "evidence_for": list(h.evidence_for),
                    "evidence_against": list(h.evidence_against),
                }
                for h in state.hypotheses
            ],
        )

    def _build_state_context(
        self,
        state: InvestigationState,
        graph: InvestigationGraph,
        enforcer: BudgetEnforcer,
    ) -> str:
        """Build compact structured state context including any rejected/deferred updates."""
        if not self.use_ledger:
            return (
                f"Remaining tool calls: {enforcer.remaining_calls()}/{state.budget.max_tool_calls}, "
                f"remaining rows: {enforcer.remaining_rows()}. Propose next query or conclude."
            )

        hyps = [
            {
                "id": h.hypothesis_id,
                "status": h.status,
                "support_score": h.support_score,
                "contradict_score": h.contradict_score,
                "statement": h.statement,
                "for": h.evidence_for,
                "against": h.evidence_against,
            }
            for h in state.hypotheses
        ]
        ev_preview = [
            {
                "id": ev.source_record_id,
                "table": ev.source_table,
                "ts": ev.timestamp_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "fact": ev.observed_fact,
            }
            for ev in state.evidence[-15:]
        ]
        snapshot: dict[str, Any] = {
            "remaining_tool_calls": enforcer.remaining_calls(),
            "remaining_rows": enforcer.remaining_rows(),
            "hypotheses": hyps,
            "unresolved_questions": state.unresolved_questions,
            "known_entities": sorted(f"{e.entity_type}:{e.entity_id}" for e in state.entities),
            "graph_edges_count": len(graph.edges),
            "recent_evidence": ev_preview,
        }
        if state.rejected_updates:
            snapshot["rejected_updates_to_correct"] = state.rejected_updates[-5:]
        return f"Current InvestigationState:\n{json.dumps(snapshot, indent=2)}"

    def _apply_pre_execution_updates(
        self,
        state: InvestigationState,
        ledger: EvidenceLedger,
        decision: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Register hypotheses/questions immediately; defer updates referencing unretrieved rows."""
        if "hypotheses" in decision and isinstance(decision["hypotheses"], list):
            items = decision["hypotheses"]
            if not self.use_competing_hypotheses:
                items = items[:1]
            for h in items:
                if not isinstance(h, dict):
                    continue
                hid = str(h.get("hypothesis_id") or "").strip()
                stmt = str(h.get("statement") or "").strip()
                kind = _choice(h.get("kind"), HYPOTHESIS_KINDS)
                if hid and stmt:
                    ledger.add_hypothesis(
                        hid,
                        stmt,
                        rationale=str(h.get("note") or ""),
                        kind=kind,  # type: ignore[arg-type]
                    )

        if "unresolved_questions" in decision and isinstance(
            decision["unresolved_questions"], list
        ):
            state.unresolved_questions = [
                str(q).strip() for q in decision["unresolved_questions"] if str(q).strip()
            ]

        deferred: list[dict[str, Any]] = list(state.deferred_updates)
        state.deferred_updates = []
        for upd in decision.get("hypothesis_updates") or []:
            if not isinstance(upd, dict):
                continue
            src_id = str(upd.get("source_record_id") or "")
            hid = str(upd.get("hypothesis_id") or "")
            stance = str(upd.get("stance") or "supports")
            if stance not in ("supports", "contradicts") or not src_id or not hid:
                state.rejected_updates.append({"update": upd, "reason": "Malformed update fields"})
                continue

            if ledger.get_by_source_id(src_id) is None or ledger.get_hypothesis(hid) is None:
                deferred.append(upd)
            else:
                ledger.link_evidence(
                    source_record_id=src_id,
                    hypothesis_id=hid,
                    stance=stance,  # type: ignore[arg-type]
                    relevance=float(upd.get("relevance", 1.0)),
                    reliability=upd.get("reliability"),
                    note=str(upd.get("note")) if upd.get("note") else None,
                )
        state.deferred_updates = deferred
        return deferred

    def _resolve_post_execution_updates(
        self,
        state: InvestigationState,
        ledger: EvidenceLedger,
        pending: list[dict[str, Any]],
    ) -> None:
        """Apply deferred updates satisfied by newly fetched rows; record failures cleanly."""
        still_missing: list[dict[str, Any]] = []
        for upd in pending:
            src_id = str(upd.get("source_record_id") or "")
            hid = str(upd.get("hypothesis_id") or "")
            stance = str(upd.get("stance") or "supports")
            ok = ledger.link_evidence(
                source_record_id=src_id,
                hypothesis_id=hid,
                stance=stance,  # type: ignore[arg-type]
                relevance=float(upd.get("relevance", 1.0)),
                reliability=upd.get("reliability"),
                note=str(upd.get("note")) if upd.get("note") else None,
            )
            if not ok:
                still_missing.append(
                    {
                        "update": upd,
                        "reason": f"Unresolved source_record_id={src_id!r} or hypothesis_id={hid!r}",
                    }
                )
        state.deferred_updates = []
        if still_missing:
            state.rejected_updates.extend(still_missing)

    def _select_candidate(
        self,
        candidates: list[CandidateAction],
        state: InvestigationState,
        graph: InvestigationGraph,
    ) -> CandidateAction:
        if not self.use_utility_scoring:
            return candidates[0]
        ranked = rank_candidate_actions(
            candidates,
            state,
            graph=graph,
            weights=self.weights,
            registry=self.registry,
        )
        return ranked[0].action

    def _execute_selected_candidate(
        self,
        *,
        chosen: CandidateAction,
        state: InvestigationState,
        enforcer: BudgetEnforcer,
        step: int,
        messages: list[Message],
        ledger: EvidenceLedger,
        graph: InvestigationGraph,
    ) -> list[ToolCallRecord]:
        if enforcer.exhaustion_reason() is not None:
            return []
        row_cap = enforcer.clamp_query_limit(chosen.arguments.get("limit"))
        if row_cap <= 0:
            return []

        state.usage.tool_calls += 1
        result = self.registry.execute(
            chosen.tool_name,
            chosen.arguments,
            max_rows_override=row_cap,
        )
        state.usage.rows_returned += result.row_count
        enforcer.refresh_elapsed()

        rec = ToolCallRecord(
            step=step,
            query_id=result.query_id,
            tool_name=result.tool_name,
            arguments=chosen.arguments,
            ok=result.ok,
            row_count=result.row_count,
            truncated=result.truncated,
            error=result.error,
            duration_ms=result.duration_ms,
        )
        state.tool_history.append(rec)
        self._emit_tool_call(rec, result.rows)

        if result.ok and self.use_ledger:
            before = len(state.evidence)
            ledger.ingest_tool_result(result)
            graph.ingest_rows(result.rows, query_id=result.query_id)
            self._emit_evidence(state, before)

        messages.append(
            Message(
                role="tool",
                tool_call_id=f"cand_{step}",
                name=chosen.tool_name,
                content=result.to_llm_text(),
            )
        )
        return [rec]

    @staticmethod
    def _high_impact_claim(state: InvestigationState) -> Callable[[AtomicClaim], bool]:
        """Claims worth a second-opinion judge: malicious ones, and all claims behind a
        benign verdict (they are what a recommendation to close rests on)."""
        benign_verdict = state.model_disposition in ("benign_true_positive", "false_positive")
        return lambda claim: benign_verdict or claim.classification == "malicious"

    def _finalize_report(
        self,
        *,
        state: InvestigationState,
        graph: InvestigationGraph,
        proposed_claims: list[AtomicClaim],
        proposed_attack: list[dict[str, Any]] | None,
        missing_evidence: list[str],
        recommended_followup: list[str],
    ) -> InvestigationReport:
        claims = list(proposed_claims)
        if not claims and self.use_ledger and state.evidence and state.stop_reason == "budget_exhausted":
            claims = [
                AtomicClaim(
                    claim_id=f"c-{i + 1}",
                    text=ev.observed_fact,
                    classification="uncertain",
                    cited_record_ids=[ev.source_record_id],
                )
                for i, ev in enumerate(state.evidence)
            ]

        if self.use_verifier:
            verifier = ClaimVerifier()
            checked_claims, verification = verifier.verify_claims(
                claims,
                state,
                use_llm_judge=self.use_llm_judge_in_verifier,
                llm=self.llm if self.use_llm_judge_in_verifier else None,
                prompt_version=self.prompt_version,
                judge_claim=self._high_impact_claim(state) if self.llm_judge == "high_impact" else None,
            )
        else:
            checked_claims = claims
            verification = VerificationReport(
                total_claims=len(claims),
                verified_claims=len(claims),
                unsupported_claims=0,
                relabelled_claims=0,
                claim_provenance_rate=1.0,
                unsupported_claim_rate=0.0,
                passed=True,
                verifier_ran=False,
            )

        assessed_benign = any(
            h.status == "supported" and h.is_benign for h in state.hypotheses
        ) and not any(h.status == "supported" and h.is_malicious for h in state.hypotheses)
        if not self.use_ledger or (proposed_attack is None and assessed_benign):
            attack_mappings = []
        else:
            attack_mappings = map_evidence_to_attack(
                state.evidence,
                taxonomy=self.taxonomy,
                proposed_mappings=proposed_attack,
                assessed_benign=assessed_benign,
            )

        return build_report_from_state(
            state,
            checked_claims=checked_claims,
            verification=verification,
            attack_mappings=attack_mappings,
            missing_evidence=missing_evidence or state.unresolved_questions,
            recommended_followup=recommended_followup,
            graph=graph if self.use_ledger else None,
        )


def _choice(value: Any, allowed: tuple[str, ...]) -> str | None:
    text = str(value or "").strip().lower()
    return text if text in allowed else None


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    """Best-effort extraction of a JSON object from plain or fenced model text."""
    text = raw.strip()
    if not text:
        return None
    fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, flags=re.DOTALL)
    candidate = fence_match.group(1) if fence_match else text
    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _extract_candidates(decision: dict[str, Any]) -> list[CandidateAction]:
    candidates: list[CandidateAction] = []
    raw_list = decision.get("candidates")
    if not isinstance(raw_list, list):
        return candidates
    for raw in raw_list:
        if isinstance(raw, dict) and raw.get("tool_name"):
            candidates.append(
                CandidateAction(
                    tool_name=str(raw["tool_name"]),
                    arguments=dict(raw.get("arguments") or {}),
                    targets_question=raw.get("targets_question"),
                    target_entities=[str(x) for x in (raw.get("target_entities") or [])],
                    hypothesis_ids=[str(x) for x in (raw.get("hypothesis_ids") or [])],
                    rationale=str(raw.get("rationale") or ""),
                )
            )
    return candidates


def _parse_claims(raw_claims: Any) -> list[AtomicClaim]:
    claims: list[AtomicClaim] = []
    if not isinstance(raw_claims, list):
        return claims
    for idx, item in enumerate(raw_claims):
        if not isinstance(item, dict) or not item.get("text"):
            continue
        cls_raw = str(item.get("classification") or "uncertain")
        classification = (
            cls_raw if cls_raw in ("malicious", "benign_context", "uncertain") else "uncertain"
        )
        claims.append(
            AtomicClaim(
                claim_id=str(item.get("claim_id") or f"c-{idx + 1}"),
                text=str(item["text"]),
                subject=str(item["subject"]) if item.get("subject") else None,
                predicate=str(item["predicate"]) if item.get("predicate") else None,
                object=str(item["object"]) if item.get("object") else None,
                attributes=dict(item.get("attributes") or {}),
                classification=classification,  # type: ignore[arg-type]
                cited_record_ids=[str(x) for x in (item.get("cited_record_ids") or [])],
                must_follow_record_id=(
                    str(item["must_follow_record_id"])
                    if item.get("must_follow_record_id")
                    else None
                ),
            )
        )
    return claims
