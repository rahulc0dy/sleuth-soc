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
from sleuthsoc.state import (
    Budget,
    Hypothesis,
    InvestigationState,
    ToolCallRecord,
    load_run_steps,
)
from sleuthsoc.tools import TelemetryToolbox, build_default_registry


def _make_registry(db_path):
    return build_default_registry(TelemetryToolbox(db_path, max_rows_per_query=100))


def test_react_agent_resolves_and_recovers_from_unknown_tool_and_bad_args(telemetry_db, tmp_path):
    reg = _make_registry(telemetry_db)
    llm = FakeLLM(
        [
            LLMResponse(
                content="Try unknown tool",
                tool_calls=[ToolCall(id="1", name="nonexistent_tool", arguments={})],
                usage=TokenUsage(prompt_tokens=10, completion_tokens=10),
            ),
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
    assert state.run_id is not None
    assert len(load_run_steps(tmp_path / state.run_id)) == 3


def test_react_and_plan_execute_enforce_identical_tool_and_row_budgets(telemetry_db):
    reg_a = _make_registry(telemetry_db)
    reg_b = _make_registry(telemetry_db)
    # Tight max_rows=3 ensures clamping prevents overrunning row budget!
    budget = Budget(max_tool_calls=5, max_rows=3)

    loop_calls = [
        LLMResponse(
            tool_calls=[
                ToolCall(
                    id=f"c{i}",
                    name="search_auth_events",
                    arguments={
                        "user_id": "U17",
                        "start_utc": "2026-11-21T02:55:00Z",
                        "end_utc": "2026-11-21T03:30:00Z",
                        "limit": 100,
                    },
                )
            ]
        )
        for i in range(4)
    ]
    react_state = ReActAgent(llm=FakeLLM(loop_calls), registry=reg_a, budget=budget).run(
        InvestigationRequest(investigation_id="b-react", seed_alert="Test row budget")
    )

    plan_script = [
        LLMResponse(content='{"steps": ["Step 1", "Step 2"]}'),
        *loop_calls,
    ]
    pe_state = PlanExecuteAgent(llm=FakeLLM(plan_script), registry=reg_b, budget=budget).run(
        InvestigationRequest(investigation_id="b-pe", seed_alert="Test row budget")
    )

    assert react_state.stop_reason == "budget_exhausted"
    assert pe_state.stop_reason == "budget_exhausted"
    assert react_state.usage.rows_returned <= 3
    assert pe_state.usage.rows_returned <= 3


def test_plan_execute_allows_single_repair_then_marks_failed(telemetry_db):
    reg = _make_registry(telemetry_db)
    llm = FakeLLM(
        [
            LLMResponse(content='{"steps": ["Query auth with repair"]}'),
            LLMResponse(tool_calls=[ToolCall(id="1", name="search_auth_events", arguments={"user_id": "U17"})]),
            LLMResponse(tool_calls=[ToolCall(id="2", name="search_auth_events", arguments={"bad": 1})]),
            LLMResponse(content="insufficient_evidence: step failed after repair."),
        ]
    )
    agent = PlanExecuteAgent(llm=llm, registry=reg, budget=Budget(max_tool_calls=10))
    state = agent.run(InvestigationRequest(investigation_id="pe-repair", seed_alert="Check U17"))
    assert state.current_plan[0].repairs_used == 1
    assert state.current_plan[0].status == "failed"
    assert state.stop_reason == "insufficient_evidence"


def test_utility_scorer_information_gain_prefers_unexplored_discriminating_table():
    state = InvestigationState(
        investigation_id="u-test",
        agent_name="evidence_grounded",
        seed_alert="Check U17",
        hypotheses=[
            Hypothesis(hypothesis_id="H1", statement="Benign admin", support_score=1.0, net_score=1.0),
            Hypothesis(hypothesis_id="H2", statement="Compromise", support_score=1.0, net_score=1.0),
        ],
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
        hypothesis_ids=["H1", "H2"],
    )
    c_novel = CandidateAction(
        tool_name="search_process_events",
        arguments={"host_id": "W23"},
        targets_question="What processes ran on W23?",
        target_entities=["host:W23"],
        hypothesis_ids=["H1", "H2"],
    )
    ranked = rank_candidate_actions([c_repeat, c_novel], state)
    assert ranked[0].action.tool_name == "search_process_events"
    assert ranked[0].breakdown["hypothesis_discrimination"] > ranked[1].breakdown["hypothesis_discrimination"]
    assert ranked[0].score > ranked[1].score


def test_evidence_agent_two_stage_deferred_updates_and_no_plaintext_claim_promotion(telemetry_db, tmp_path):
    reg = _make_registry(telemetry_db)
    # Turn 0 updates a-012 BEFORE search_auth_events runs -> deferred and applied post-query!
    # Also references invalid z-999 -> recorded in rejected_updates cleanly!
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
                        "hypothesis_updates": [
                            {"source_record_id": "a-009", "hypothesis_id": "H1", "stance": "contradicts"},
                            {"source_record_id": "a-012", "hypothesis_id": "H2", "stance": "supports"},
                            {"source_record_id": "z-999", "hypothesis_id": "H2", "stance": "supports"},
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
            # Turn 1: Unstructured plain text triggers format repair, never promoted to claim!
            LLMResponse(content="The attack appears to be DNS exfiltration."),
            # Turn 2: Repair returns proper structured conclude JSON
            LLMResponse(
                content=json.dumps(
                    {
                        "action": "conclude",
                        "stop_reason": "resolved",
                        "confirmed_claims": [
                            {
                                "claim_id": "c-1",
                                "text": "U17 authenticated via RDP from 203.0.113.50.",
                                "subject": "U17",
                                "predicate": "authenticated_to",
                                "object": "W23",
                                "attributes": {"logon_type": 10, "src_ip": "203.0.113.50"},
                                "classification": "malicious",
                                "cited_record_ids": ["a-012"],
                            }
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
    state = agent.run(
        InvestigationRequest(
            investigation_id="ev-test-2stage",
            seed_alert="Check U17",
            scenario_id="rdp_powershell_lateral",
        )
    )

    assert state.stop_reason == "resolved"
    assert len(state.evidence) == 5
    # Deferred a-009 and a-012 updates MUST have applied after search_auth_events!
    assert state.hypotheses[0].status == "refuted"
    assert state.hypotheses[1].status == "supported"
    # Invalid z-999 was cleanly recorded in rejected_updates
    assert len(state.rejected_updates) == 1
    assert agent.last_report is not None
    assert len(agent.last_report.confirmed_claims) == 1
    assert agent.last_report.confirmed_claims[0].claim_id == "c-1"
    # Check unique run artifacts written
    run_dir = tmp_path / (state.run_id or "")
    assert (run_dir / "report.json").exists()
    assert (run_dir / "report.md").exists()


def test_evidence_agent_plaintext_without_repair_never_promotes_claims(telemetry_db):
    reg = _make_registry(telemetry_db)
    llm = FakeLLM(
        [
            LLMResponse(content="Just plain text guessing compromise."),
            LLMResponse(content="Still plain text after repair."),
        ]
    )
    agent = EvidenceGroundedAgent(llm=llm, registry=reg, budget=Budget(max_tool_calls=5))
    state = agent.run(InvestigationRequest(investigation_id="no-promote", seed_alert="Check U17"))
    assert state.stop_reason == "insufficient_evidence"
    assert agent.last_report is not None
    assert agent.last_report.confirmed_claims == []
