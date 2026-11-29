"""Proposed Agent C: Evidence-Grounded Investigation Agent (Phases 5 & 6)."""
from __future__ import annotations

import json
import re
import time
from typing import Any

from sleuthsoc.agents.base import BaseAgent, InvestigationRequest, format_seed_prompt
from sleuthsoc.agents.prompts import PROMPT_VERSION, SECURITY_POLICY_PROMPT
from sleuthsoc.agents.utility import (
    CandidateAction,
    UtilityWeights,
    rank_candidate_actions,
)
from sleuthsoc.attack.mapper import AttackTaxonomy, map_evidence_to_attack
from sleuthsoc.llm.models import LLMClient, Message, ToolCall
from sleuthsoc.report.renderer import (
    InvestigationReport,
    build_report_from_state,
    render_markdown_report,
)
from sleuthsoc.state.graph import InvestigationGraph
from sleuthsoc.state.ledger import EvidenceLedger
from sleuthsoc.state.models import Budget, InvestigationState, ToolCallRecord
from sleuthsoc.tools.registry import ToolRegistry
from sleuthsoc.verifier.checker import ClaimVerifier
from sleuthsoc.verifier.models import AtomicClaim, VerificationReport

EVIDENCE_AGENT_INSTRUCTIONS = """You are running the Evidence-Grounded Investigation Loop.
On Step 0, initialize competing hypotheses and unresolved questions, OR propose initial queries.
On each turn, respond with a JSON object in one of two forms:

1) Propose candidate next queries (the code will score them by utility and run the best one):
{
  "action": "propose_queries",
  "reasoning": "short summary of current gap",
  "hypotheses": [{"hypothesis_id": "H1", "statement": "..."}],
  "hypothesis_updates": [
    {"source_record_id": "a-012", "hypothesis_id": "H1", "stance": "contradicts", "note": "..."}
  ],
  "unresolved_questions": ["question 1", "question 2"],
  "candidates": [
    {
      "tool_name": "search_auth_events",
      "arguments": {"user_id": "U17", "start_utc": "...", "end_utc": "..."},
      "targets_question": "question 1",
      "target_entities": ["user:U17"],
      "hypothesis_ids": ["H1", "H2"],
      "rationale": "why this query helps"
    }
  ]
}

2) Conclude once evidence is sufficient or cannot resolve the alert:
{
  "action": "conclude",
  "stop_reason": "resolved",
  "reasoning": "final summary",
  "hypothesis_updates": [...],
  "confirmed_claims": [
    {"claim_id": "c-1", "text": "...", "cited_record_ids": ["a-012"]}
  ],
  "missing_evidence": ["..."],
  "recommended_followup": ["..."],
  "attack_mappings": [
    {"technique_id": "T1021.001", "supporting_evidence_ids": ["a-012"], "rationale": "..."}
  ]
}

You may also call tools directly if your model prefers native function calling."""


class EvidenceGroundedAgent(BaseAgent):
    """Evidence-ledger, competing-hypothesis, utility-scored, and verified agent."""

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
    ) -> None:
        super().__init__(
            llm=llm,
            registry=registry,
            budget=budget,
            prompt_version=prompt_version,
            runs_dir=runs_dir,
        )
        self.weights = weights or UtilityWeights()
        self.taxonomy = taxonomy or AttackTaxonomy()
        # Explicit ablation toggles matching SleuthSOC Section 6.5 (A1-A4).
        self.use_ledger = use_ledger
        self.use_utility_scoring = use_utility_scoring
        self.use_competing_hypotheses = use_competing_hypotheses
        self.use_verifier = use_verifier
        self.use_llm_judge_in_verifier = use_llm_judge_in_verifier
        self.last_report: InvestigationReport | None = None
        self.last_graph: InvestigationGraph | None = None

    def run(self, request: InvestigationRequest) -> InvestigationState:
        """Execute the evidence-grounded investigation loop with verification."""
        t_start = time.monotonic()
        state, logger = self._init_state(request)
        ledger = EvidenceLedger(state)
        graph = InvestigationGraph()
        self.last_graph = graph
        self.last_report = None

        tool_specs = self.registry.specs()
        messages: list[Message] = [
            Message(
                role="system",
                content=f"{SECURITY_POLICY_PROMPT}\n\n{EVIDENCE_AGENT_INSTRUCTIONS}",
            ),
            Message(role="user", content=format_seed_prompt(request)),
        ]

        proposed_claims: list[AtomicClaim] = []
        proposed_attack: list[dict[str, Any]] | None = None
        missing_evidence: list[str] = []
        recommended_followup: list[str] = []

        step = 0
        while True:
            if state.budget_exhausted_reason() is not None:
                state.stop_reason = "budget_exhausted"
                break

            turn_context = self._build_state_context(state, graph)
            turn_messages = messages + [Message(role="user", content=turn_context)]
            resp = self.llm.complete(
                turn_messages,
                tools=tool_specs,
                prompt_version=self.prompt_version,
            )
            self._record_llm_usage(state, t_start, resp)
            messages.append(
                Message(role="assistant", content=resp.content, tool_calls=resp.tool_calls)
            )

            decision = _extract_json_object(resp.content)
            if decision is not None:
                self._apply_state_updates(state, ledger, decision)

            # Case 1: Model explicitly concludes via JSON payload.
            if decision is not None and decision.get("action") == "conclude":
                stop = str(decision.get("stop_reason") or "resolved")
                state.stop_reason = (
                    "insufficient_evidence" if stop == "insufficient_evidence" else "resolved"
                )
                proposed_claims = _parse_claims(decision.get("confirmed_claims"))
                proposed_attack = decision.get("attack_mappings")
                missing_evidence = [str(x) for x in (decision.get("missing_evidence") or [])]
                recommended_followup = [
                    str(x) for x in (decision.get("recommended_followup") or [])
                ]
                self._save_step(logger, step, state)
                break

            # Case 2: Model proposes candidate queries in JSON or uses native tool_calls.
            candidates = self._extract_candidates(decision, resp.tool_calls)
            if not candidates:
                # No tool calls and no query candidates -> treat plain text as conclusion.
                state.stop_reason = (
                    "insufficient_evidence"
                    if "insufficient_evidence" in resp.content.lower()
                    else "resolved"
                )
                if resp.content.strip() and self.use_ledger and state.evidence:
                    # Fallback claim citing observed ledger records when plain text was returned.
                    proposed_claims = [
                        AtomicClaim(
                            claim_id="c-1",
                            text=resp.content.strip().splitlines()[0][:240],
                            cited_record_ids=[state.evidence[0].source_record_id],
                        )
                    ]
                self._save_step(logger, step, state)
                break

            chosen = self._select_candidate(candidates, state, graph)
            records = self._execute_selected_candidate(
                chosen=chosen,
                state=state,
                step=step,
                messages=messages,
                ledger=ledger,
                graph=graph,
                t_start=t_start,
            )
            if decision and decision.get("reasoning"):
                state.reasoning_summaries.append(str(decision["reasoning"]))
            elif records:
                state.reasoning_summaries.append(
                    f"Executed {chosen.tool_name} ({records[0].row_count} rows)"
                )

            self._save_step(logger, step, state)
            step += 1

            if state.budget_exhausted_reason() is not None:
                state.stop_reason = "budget_exhausted"
                break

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
        return self._finalize(logger, state, t_start)

    def _build_state_context(
        self, state: InvestigationState, graph: InvestigationGraph
    ) -> str:
        """Build compact, structured state context for the next investigation turn."""
        if not self.use_ledger:
            return (
                f"Remaining tool calls: "
                f"{state.budget.max_tool_calls - state.usage.tool_calls}/{state.budget.max_tool_calls}. "
                "Decide next query or conclude."
            )

        hyps = [
            {
                "id": h.hypothesis_id,
                "status": h.status,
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
            for ev in state.evidence[-12:]
        ]
        snapshot = {
            "remaining_tool_calls": state.budget.max_tool_calls - state.usage.tool_calls,
            "hypotheses": hyps,
            "unresolved_questions": state.unresolved_questions,
            "known_entities": sorted(f"{e.entity_type}:{e.entity_id}" for e in state.entities),
            "graph_edges_count": len(graph.edges),
            "recent_evidence": ev_preview,
        }
        return f"Current InvestigationState:\n{json.dumps(snapshot, indent=2)}"

    def _apply_state_updates(
        self,
        state: InvestigationState,
        ledger: EvidenceLedger,
        decision: dict[str, Any],
    ) -> None:
        """Apply hypothesis definitions, evidence links, and open questions."""
        if "hypotheses" in decision and isinstance(decision["hypotheses"], list):
            items = decision["hypotheses"]
            if not self.use_competing_hypotheses:
                items = items[:1]
            for h in items:
                hid = str(h.get("hypothesis_id") or "").strip()
                stmt = str(h.get("statement") or "").strip()
                if hid and stmt:
                    ledger.add_hypothesis(hid, stmt, confidence_note=str(h.get("note") or ""))

        for upd in decision.get("hypothesis_updates") or []:
            src_id = str(upd.get("source_record_id") or "")
            hid = str(upd.get("hypothesis_id") or "")
            stance = str(upd.get("stance") or "supports")
            note = upd.get("note")
            if stance in ("supports", "contradicts") and src_id and hid:
                ledger.link_evidence(
                    source_record_id=src_id,
                    hypothesis_id=hid,
                    stance=stance,  # type: ignore[arg-type]
                    confidence_note=str(note) if note else None,
                )

        if "unresolved_questions" in decision and isinstance(
            decision["unresolved_questions"], list
        ):
            state.unresolved_questions = [
                str(q).strip() for q in decision["unresolved_questions"] if str(q).strip()
            ]

    def _extract_candidates(
        self,
        decision: dict[str, Any] | None,
        tool_calls: list[Any],
    ) -> list[CandidateAction]:
        candidates: list[CandidateAction] = []
        if decision and isinstance(decision.get("candidates"), list):
            for raw in decision["candidates"]:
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
        for tc in tool_calls:
            candidates.append(
                CandidateAction(
                    tool_name=tc.name,
                    arguments=dict(tc.arguments),
                    rationale="Direct tool call requested by model.",
                )
            )
        return candidates

    def _select_candidate(
        self,
        candidates: list[CandidateAction],
        state: InvestigationState,
        graph: InvestigationGraph,
    ) -> CandidateAction:
        if not self.use_utility_scoring or len(candidates) == 1:
            return candidates[0]
        ranked = rank_candidate_actions(candidates, state, graph=graph, weights=self.weights)
        return ranked[0].action

    def _execute_selected_candidate(
        self,
        *,
        chosen: CandidateAction,
        state: InvestigationState,
        step: int,
        messages: list[Message],
        ledger: EvidenceLedger,
        graph: InvestigationGraph,
        t_start: float,
    ) -> list[ToolCallRecord]:
        tc = ToolCall(id=f"cand_{step}", name=chosen.tool_name, arguments=chosen.arguments)
        # Check tool execution via registry directly so we can ingest into ledger & graph.
        if state.budget_exhausted_reason() is not None:
            return []

        state.usage.tool_calls += 1
        result = self.registry.execute(tc.name, tc.arguments)
        state.usage.rows_returned += result.row_count
        state.usage.elapsed_seconds = round(time.monotonic() - t_start, 3)

        rec = ToolCallRecord(
            step=step,
            query_id=result.query_id,
            tool_name=result.tool_name,
            arguments=tc.arguments,
            ok=result.ok,
            row_count=result.row_count,
            truncated=result.truncated,
            error=result.error,
            duration_ms=result.duration_ms,
        )
        state.tool_history.append(rec)

        if result.ok and self.use_ledger:
            ledger.ingest_tool_result(result)
            graph.ingest_rows(result.rows, query_id=result.query_id)

        messages.append(
            Message(
                role="tool",
                tool_call_id=tc.id,
                name=tc.name,
                content=result.to_llm_text(),
            )
        )
        return [rec]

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
        # If no explicit claims were emitted (e.g. budget exhausted), synthesize from ledger.
        claims = list(proposed_claims)
        if not claims and self.use_ledger and state.evidence:
            claims = [
                AtomicClaim(
                    claim_id=f"c-{i + 1}",
                    text=ev.observed_fact,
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
            )

        is_benign_verdict = any(
            h.status == "supported" and "benign" in h.statement.lower()
            for h in state.hypotheses
        ) and not any(
            h.status == "supported" and "benign" not in h.statement.lower()
            for h in state.hypotheses
        )
        if not self.use_ledger or (proposed_attack is None and is_benign_verdict):
            attack_mappings = []
        else:
            attack_mappings = map_evidence_to_attack(
                state.evidence,
                taxonomy=self.taxonomy,
                proposed_mappings=proposed_attack,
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


def _parse_claims(raw_claims: Any) -> list[AtomicClaim]:
    claims: list[AtomicClaim] = []
    if not isinstance(raw_claims, list):
        return claims
    for idx, item in enumerate(raw_claims):
        if not isinstance(item, dict) or not item.get("text"):
            continue
        claims.append(
            AtomicClaim(
                claim_id=str(item.get("claim_id") or f"c-{idx + 1}"),
                text=str(item["text"]),
                cited_record_ids=[str(x) for x in (item.get("cited_record_ids") or [])],
                must_follow_record_id=(
                    str(item["must_follow_record_id"])
                    if item.get("must_follow_record_id")
                    else None
                ),
            )
        )
    return claims
