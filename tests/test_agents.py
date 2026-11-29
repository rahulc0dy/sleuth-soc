import json

from sleuthsoc.agents import (
    CandidateAction,
    EvidenceGroundedAgent,
    InvestigationRequest,
    PlanExecuteAgent,
    ReActAgent,
    rank_candidate_actions,
)
from sleuthsoc.llm import FakeLLM, LLMResponse, TokenUsage, ToolCall
from sleuthsoc.state import Budget, InvestigationState, ToolCallRecord, load_run_steps
from sleuthsoc.tools import TelemetryToolbox, build_default_registry


def _make_registry(db_path):
    return build_default_registry(TelemetryToolbox(db_path, max_rows_per_query=100))


def test_react_agent_resolves_and_recovers_from_unknown_tool_and_bad_args(telemetry_db, tmp_path):
    reg = _make_registry(telemetry_db)
    llm = FakeLLM(
        [
            # Step 0: unknown tool name -> error fed back to model without crashing
            LLMResponse(
                content="Try unknown tool",
                tool_calls=[ToolCall(id="1", name="nonexistent_tool", arguments={})],
                usage=TokenUsage(prompt_tokens=10, completion_tokens=10),
            ),
            # Step 1: real tool call
            LLMResponse(
                content="Check U17 auth events",
                tool_calls=[
                    ToolCall(
                        id="2",
                        name="search_auth_events",
                        arguments={
                            "user_id": "U17",
                            "start_utc": "2026-11-21T02:55:00Z",
                            "end_utc": "2026-11-21T03:30:00Z",
                        },
                    )
                ],
                usage=TokenUsage(prompt_tokens=20, completion_tokens=15),
            ),
            # Step 2: conclude
            LLMResponse(
                content="Confirmed external RDP logon [a-012] after failures [a-009, a-010, a-011].",
                usage=TokenUsage(prompt_tokens=30, completion_tokens=20),
            ),
        ]
    )
    agent = ReActAgent(
        llm=llm,
        registry=reg,
        budget=Budget(max_tool_calls=5),
        runs_dir=tmp_path,
    )
    state = agent.run(
        InvestigationRequest(
            investigation_id="react-test-1",
            seed_alert="Check U17 on W23",
        )
    )
    assert state.stop_reason == "resolved"
    assert state.usage.tool_calls == 2
    assert not state.tool_history[0].ok
    assert state.tool_history[1].ok
    assert len(load_run_steps(tmp_path / "react-test-1")) == 3


def test_react_and_plan_execute_enforce_identical_tool_budget(telemetry_db):
    reg_a = _make_registry(telemetry_db)
    reg_b = _make_registry(telemetry_db)
    budget = Budget(max_tool_calls=2)

    loop_calls = [
        LLMResponse(
            tool_calls=[
                ToolCall(
                    id=f"c{i}",
                    name="inspect_schema",
                    arguments={},
                )
            ]
        )
        for i in range(5)
    ]
    react_state = ReActAgent(llm=FakeLLM(loop_calls), registry=reg_a, budget=budget).run(
        InvestigationRequest(investigation_id="b-react", seed_alert="Test budget")
    )

    plan_script = [
        LLMResponse(content='{"steps": ["Step 1", "Step 2", "Step 3"]}'),
        *loop_calls,
    ]
    pe_state = PlanExecuteAgent(llm=FakeLLM(plan_script), registry=reg_b, budget=budget).run(
        InvestigationRequest(investigation_id="b-pe", seed_alert="Test budget")
    )

    assert react_state.stop_reason == "budget_exhausted"
    assert pe_state.stop_reason == "budget_exhausted"
    assert react_state.usage.tool_calls == 2
    assert pe_state.usage.tool_calls == 2


def test_plan_execute_allows_single_repair_then_marks_failed(telemetry_db):
    reg = _make_registry(telemetry_db)
    llm = FakeLLM(
        [
            LLMResponse(content='{"steps": ["Query auth with repair"]}'),
            # Initial bad call (missing required start_utc/end_utc)
            LLMResponse(tool_calls=[ToolCall(id="1", name="search_auth_events", arguments={"user_id": "U17"})]),
            # Repair #1 also fails -> step should stop repairing and fail cleanly
            LLMResponse(tool_calls=[ToolCall(id="2", name="search_auth_events", arguments={"bad": 1})]),
            # Synthesis
            LLMResponse(content="insufficient_evidence: step failed after repair."),
        ]
    )
    agent = PlanExecuteAgent(llm=llm, registry=reg, budget=Budget(max_tool_calls=10))
    state = agent.run(InvestigationRequest(investigation_id="pe-repair", seed_alert="Check U17"))
    assert state.current_plan[0].repairs_used == 1
    assert state.current_plan[0].status == "failed"
    assert state.stop_reason == "insufficient_evidence"


def test_utility_scorer_prefers_novel_gap_relevant_queries_over_repeats():
    state = InvestigationState(
        investigation_id="u-test",
        agent_name="evidence_grounded",
        seed_alert="Check U17",
        unresolved_questions=["What processes ran on W23?"],
        tool_history=[
            ToolCallRecord(
                step=0,
                query_id="query-0001",
                tool_name="search_auth_events",
                arguments={"user_id": "U17"},
                ok=True,
            )
        ],
    )
    c_repeat = CandidateAction(
        tool_name="search_auth_events",
        arguments={"user_id": "U17"},
        targets_question="Who logged in?",
        target_entities=["user:U17"],
    )
    c_novel = CandidateAction(
        tool_name="search_process_events",
        arguments={"host_id": "W23"},
        targets_question="What processes ran on W23?",
        target_entities=["host:W23"],
    )
    ranked = rank_candidate_actions([c_repeat, c_novel], state)
    assert ranked[0].action.tool_name == "search_process_events"
    assert ranked[0].score > ranked[1].score


def test_evidence_agent_populates_ledger_graph_hypotheses_and_verifies_claims(telemetry_db, tmp_path):
    reg = _make_registry(telemetry_db)
    llm = FakeLLM(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "action": "propose_queries",
                        "hypotheses": [
                            {"hypothesis_id": "H1", "statement": "Benign user logon"},
                            {"hypothesis_id": "H2", "statement": "External RDP compromise"},
                        ],
                        "unresolved_questions": ["Did U17 log in from an external IP?"],
                        "candidates": [
                            {
                                "tool_name": "search_auth_events",
                                "arguments": {
                                    "user_id": "U17",
                                    "start_utc": "2026-11-21T02:55:00Z",
                                    "end_utc": "2026-11-21T03:30:00Z",
                                },
                                "targets_question": "Did U17 log in from an external IP?",
                                "target_entities": ["user:U17"],
                                "hypothesis_ids": ["H1", "H2"],
                            }
                        ],
                    }
                )
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "action": "conclude",
                        "stop_reason": "resolved",
                        "hypothesis_updates": [
                            {"source_record_id": "a-009", "hypothesis_id": "H1", "stance": "contradicts"},
                            {"source_record_id": "a-012", "hypothesis_id": "H2", "stance": "supports"},
                        ],
                        "confirmed_claims": [
                            {
                                "claim_id": "c-1",
                                "text": "U17 authenticated via RDP from 203.0.113.50.",
                                "cited_record_ids": ["a-012"],
                            },
                            {
                                "claim_id": "c-fake",
                                "text": "Hallucinated claim referencing missing row.",
                                "cited_record_ids": ["z-999"],
                            },
                        ],
                    }
                )
            ),
        ]
    )
    agent = EvidenceGroundedAgent(
        llm=llm,
        registry=reg,
        budget=Budget(max_tool_calls=10),
        runs_dir=tmp_path,
    )
    state = agent.run(InvestigationRequest(investigation_id="ev-test-1", seed_alert="Check U17"))

    assert state.stop_reason == "resolved"
    assert len(state.evidence) == 5
    assert state.hypotheses[0].status == "refuted"
    assert state.hypotheses[1].status == "supported"
    assert agent.last_report is not None
    # Verifier must keep c-1 and relabel c-fake!
    assert len(agent.last_report.confirmed_claims) == 1
    assert len(agent.last_report.relabelled_claims) == 1
    assert agent.last_report.verification.claim_provenance_rate == 0.5
    assert "T1021.001" in {m.technique_id for m in agent.last_report.attack_mappings}
