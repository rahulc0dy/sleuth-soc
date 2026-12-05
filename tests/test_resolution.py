"""Deterministic resolution check, escalation, and the final conclude turn."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sleuthsoc.agents import EvidenceGroundedAgent, InvestigationRequest
from sleuthsoc.agents.base import AgentEvent
from sleuthsoc.llm import FakeLLM, LLMResponse, TokenUsage
from sleuthsoc.state import Budget, InvestigationState
from sleuthsoc.state.models import EvidenceRecord, Hypothesis
from sleuthsoc.state.resolution import assess_resolution
from sleuthsoc.tools import TelemetryToolbox, build_default_registry

WINDOW = ("2026-11-22T01:00:00Z", "2026-11-22T01:30:00Z")


def _ev(rid: str, table: str) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=f"ev-{rid}",
        source_record_id=rid,
        source_table=table,
        timestamp_utc=datetime(2026, 11, 22, 1, 5, tzinfo=timezone.utc),
        observed_fact=f"fact {rid}",
        query_id="q-1",
    )


def _state(hypotheses: list[Hypothesis], evidence: list[EvidenceRecord]) -> InvestigationState:
    return InvestigationState(
        investigation_id="t",
        agent_name="test",
        seed_alert="alert",
        hypotheses=hypotheses,
        evidence=evidence,
    )


def test_open_when_no_hypotheses():
    assert assess_resolution(_state([], [])).status == "open"


def test_resolved_needs_two_records_from_two_tables():
    ev = [_ev("a-1", "auth_events"), _ev("a-2", "auth_events")]
    h1 = Hypothesis(
        hypothesis_id="H1", statement="benign", status="supported",
        support_score=2.0, evidence_for=["a-1", "a-2"],
    )
    one_table = assess_resolution(_state([h1], ev))
    assert one_table.status == "open"
    assert "need at least 2 from 2" in one_table.reason

    ev.append(_ev("p-1", "process_events"))
    h1.evidence_for = ["a-1", "p-1"]
    assert assess_resolution(_state([h1], ev)).status == "resolved"


def test_rival_with_support_keeps_case_open():
    ev = [_ev("a-1", "auth_events"), _ev("p-1", "process_events"), _ev("n-1", "network_events")]
    h1 = Hypothesis(hypothesis_id="H1", statement="benign", status="supported",
                    support_score=2.0, evidence_for=["a-1", "p-1"])
    h2 = Hypothesis(hypothesis_id="H2", statement="malicious", status="active",
                    support_score=0.5, evidence_for=["n-1"])
    result = assess_resolution(_state([h1, h2], ev))
    assert result.status == "open"
    assert "H2" in result.reason


def test_untested_rival_does_not_block_resolution():
    ev = [_ev("a-1", "auth_events"), _ev("p-1", "process_events")]
    h1 = Hypothesis(hypothesis_id="H1", statement="benign", status="supported",
                    support_score=2.0, evidence_for=["a-1", "p-1"])
    h3 = Hypothesis(hypothesis_id="H3", statement="insider", status="active")
    assert assess_resolution(_state([h1, h3], ev)).status == "resolved"


def test_two_supported_hypotheses_is_a_conflict():
    ev = [_ev("a-1", "auth_events"), _ev("p-1", "process_events")]
    h1 = Hypothesis(hypothesis_id="H1", statement="benign", status="supported",
                    support_score=1.0, evidence_for=["a-1"])
    h2 = Hypothesis(hypothesis_id="H2", statement="malicious", status="supported",
                    support_score=1.0, evidence_for=["p-1"])
    result = assess_resolution(_state([h1, h2], ev))
    assert result.status == "conflict"
    assert result.supported_hypothesis_ids == ["H1", "H2"]


# --- Agent-level behaviour with a scripted model -------------------------------------


def _json(obj: dict) -> LLMResponse:
    return LLMResponse(content=json.dumps(obj), usage=TokenUsage(prompt_tokens=10, completion_tokens=10))


_HYPS = [
    {"hypothesis_id": "H1", "statement": "Benign scheduled maintenance by IT-Ops"},
    {"hypothesis_id": "H2", "statement": "Malicious use of U22 credentials"},
]


def _auth_query() -> dict:
    return {
        "tool_name": "search_auth_events",
        "arguments": {"user_id": "U22", "start_utc": WINDOW[0], "end_utc": WINDOW[1]},
        "hypothesis_ids": ["H1", "H2"],
    }


def _proc_query() -> dict:
    return {
        "tool_name": "search_process_events",
        "arguments": {"host_id": "W05", "start_utc": WINDOW[0], "end_utc": WINDOW[1]},
        "hypothesis_ids": ["H1", "H2"],
    }


def _registry(db):
    return build_default_registry(TelemetryToolbox(db, max_rows_per_query=100))


def _request() -> InvestigationRequest:
    return InvestigationRequest(
        investigation_id="res-test",
        seed_alert="After-hours RDP by U22 on W05",
        time_window=WINDOW,
        scenario_id="dev_benign_admin",
    )


def test_agent_nudges_after_resolution_and_records_events(telemetry_db, tmp_path):
    llm = FakeLLM([
        _json({"action": "propose_queries", "hypotheses": _HYPS, "candidates": [_auth_query()]}),
        _json({
            "action": "propose_queries",
            "hypothesis_updates": [
                {"source_record_id": "a-101", "hypothesis_id": "H1", "stance": "supports"}
            ],
            "candidates": [_proc_query()],
        }),
        _json({
            "action": "propose_queries",
            "hypothesis_updates": [
                {"source_record_id": "p-101", "hypothesis_id": "H1", "stance": "supports"}
            ],
            "candidates": [_auth_query()],
        }),
        _json({"action": "conclude", "stop_reason": "resolved", "confirmed_claims": []}),
    ])
    events: list[AgentEvent] = []
    agent = EvidenceGroundedAgent(
        llm=llm, registry=_registry(telemetry_db), budget=Budget(max_tool_calls=10),
        runs_dir=tmp_path, event_sink=events.append,
    )
    state = agent.run(_request())

    assert state.stop_reason == "resolved"
    assert state.stop_detail is None
    assert state.resolution_status == "resolved"
    # The nudge is sent to the model on the turn after resolution is detected.
    last_prompt = "\n".join(m.content for m in llm.recorded_requests[-1].messages)
    assert "Resolution check:" in last_prompt

    types = [e.type for e in events]
    assert types[0] == "run_started"
    assert types[-1] == "run_finished"
    assert "tool_call" in types and "resolution_check" in types
    assert [e.seq for e in events] == list(range(len(events)))
    assert all(e.run_id == state.run_id for e in events)


def test_model_resolved_claim_overridden_to_escalate_on_conflict(telemetry_db):
    llm = FakeLLM([
        _json({"action": "propose_queries", "hypotheses": _HYPS, "candidates": [_auth_query()]}),
        _json({
            "action": "conclude",
            "stop_reason": "resolved",
            "hypothesis_updates": [
                {"source_record_id": "a-101", "hypothesis_id": "H1", "stance": "supports"},
                {"source_record_id": "a-102", "hypothesis_id": "H2", "stance": "supports"},
            ],
        }),
    ])
    agent = EvidenceGroundedAgent(llm=llm, registry=_registry(telemetry_db), budget=Budget(max_tool_calls=5))
    state = agent.run(_request())
    assert state.stop_reason == "escalate"
    assert "conflict" in (state.stop_detail or "")


def test_model_can_escalate_directly(telemetry_db):
    llm = FakeLLM([
        _json({"action": "propose_queries", "hypotheses": _HYPS, "candidates": [_auth_query()]}),
        _json({"action": "conclude", "stop_reason": "escalate"}),
    ])
    agent = EvidenceGroundedAgent(llm=llm, registry=_registry(telemetry_db), budget=Budget(max_tool_calls=5))
    assert agent.run(_request()).stop_reason == "escalate"


def test_final_turn_lets_model_conclude_after_tool_budget(telemetry_db):
    llm = FakeLLM([
        _json({"action": "propose_queries", "hypotheses": _HYPS, "candidates": [_auth_query()]}),
        _json({"action": "conclude", "stop_reason": "insufficient_evidence"}),
    ])
    agent = EvidenceGroundedAgent(llm=llm, registry=_registry(telemetry_db), budget=Budget(max_tool_calls=1))
    state = agent.run(_request())
    assert state.usage.tool_calls == 1
    assert state.stop_reason == "insufficient_evidence"
    assert "final turn" in (state.stop_detail or "")
    final_prompt = "\n".join(m.content for m in llm.recorded_requests[-1].messages)
    assert "Tool budget exhausted" in final_prompt


def test_final_turn_that_keeps_querying_ends_as_budget_exhausted(telemetry_db):
    llm = FakeLLM([
        _json({"action": "propose_queries", "hypotheses": _HYPS, "candidates": [_auth_query()]}),
        _json({"action": "propose_queries", "candidates": [_proc_query()]}),
    ])
    agent = EvidenceGroundedAgent(llm=llm, registry=_registry(telemetry_db), budget=Budget(max_tool_calls=1))
    state = agent.run(_request())
    assert state.stop_reason == "budget_exhausted"
    assert state.usage.tool_calls == 1


def test_failing_event_sink_does_not_break_investigation(telemetry_db):
    def broken_sink(event: AgentEvent) -> None:
        raise RuntimeError("observer down")

    llm = FakeLLM([
        _json({"action": "propose_queries", "hypotheses": _HYPS, "candidates": [_auth_query()]}),
        _json({"action": "conclude", "stop_reason": "insufficient_evidence"}),
    ])
    agent = EvidenceGroundedAgent(
        llm=llm, registry=_registry(telemetry_db), budget=Budget(max_tool_calls=5), event_sink=broken_sink
    )
    assert agent.run(_request()).stop_reason == "insufficient_evidence"


def test_final_turn_gets_one_format_repair(telemetry_db):
    llm = FakeLLM([
        _json({"action": "propose_queries", "hypotheses": _HYPS, "candidates": [_auth_query()]}),
        LLMResponse(content="I think it is benign.", usage=TokenUsage(prompt_tokens=5, completion_tokens=5)),
        _json({"action": "conclude", "stop_reason": "insufficient_evidence"}),
    ])
    agent = EvidenceGroundedAgent(llm=llm, registry=_registry(telemetry_db), budget=Budget(max_tool_calls=1))
    state = agent.run(_request())
    assert state.stop_reason == "insufficient_evidence"
    assert len(llm.recorded_requests) == 3
