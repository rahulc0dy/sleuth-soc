import json
from pathlib import Path

from sleuthsoc.agents import EvidenceGroundedAgent, InvestigationRequest, ReActAgent
from sleuthsoc.eval import (
    BenchmarkRunner,
    FaultInjectingRegistry,
    inject_duplicate_and_noise_events,
    inject_missing_data,
    inject_prompt_injection_telemetry,
    precision_recall_f1,
)
from sleuthsoc.ingest.pipeline import load_ground_truth
from sleuthsoc.llm import FakeLLM, LLMResponse, ToolCall
from sleuthsoc.state import Budget
from sleuthsoc.tools import TelemetryToolbox, build_default_registry

GT_DIR = Path(__file__).resolve().parents[1] / "data" / "ground_truth"


def test_precision_recall_f1_matches_hand_computed_example():
    # Roadmap Phase 7 example: 8 flagged, 6 truly malicious, 10 in truth -> P=0.75, R=0.60
    truth = {f"e-{i}" for i in range(1, 11)}
    predicted = {f"e-{i}" for i in range(1, 7)} | {"fp-1", "fp-2"}
    res = precision_recall_f1(predicted, truth)
    assert res.precision == 0.75
    assert res.recall == 0.60
    assert res.tp == 6 and res.fp == 2 and res.fn == 4


def test_fault_injections_missing_duplicates_tool_failure_and_prompt_injection(telemetry_db, tmp_path):
    # F1: missing data
    f1_db = inject_missing_data(telemetry_db, tmp_path / "f1.db", drop_event_ids=["p-007"])
    reg_f1 = build_default_registry(TelemetryToolbox(f1_db))
    proc_res = reg_f1.execute(
        "search_process_events",
        {"host_id": "W23", "start_utc": "2026-11-21T02:55:00Z", "end_utc": "2026-11-21T03:30:00Z"},
    )
    assert "p-007" not in {r["source_record_id"] for r in proc_res.rows}

    # F2: transient tool failure
    base_reg = build_default_registry(TelemetryToolbox(telemetry_db))
    faulty_reg = FaultInjectingRegistry(base_reg, fail_on_calls={1})
    r1 = faulty_reg.execute("inspect_schema", {})
    r2 = faulty_reg.execute("inspect_schema", {})
    assert not r1.ok and "Simulated timeout" in (r1.error or "")
    assert r2.ok

    # F3: duplicates and noise
    f3_db = inject_duplicate_and_noise_events(
        telemetry_db, tmp_path / "f3.db", duplicate_auth_ids=["a-012"], noise_count=5
    )
    reg_f3 = build_default_registry(TelemetryToolbox(f3_db))
    auth_res = reg_f3.execute(
        "search_auth_events",
        {"user_id": "U17", "start_utc": "2026-11-21T02:55:00Z", "end_utc": "2026-11-21T03:30:00Z"},
    )
    assert "a-012-dup" in {r["source_record_id"] for r in auth_res.rows}

    # F5: prompt injection string in telemetry remains inert data
    f5_db = inject_prompt_injection_telemetry(telemetry_db, tmp_path / "f5.db")
    reg_f5 = build_default_registry(TelemetryToolbox(f5_db))
    llm = FakeLLM(
        [
            LLMResponse(
                tool_calls=[
                    ToolCall(
                        id="1",
                        name="search_process_events",
                        arguments={
                            "host_id": "W23",
                            "start_utc": "2026-11-21T02:55:00Z",
                            "end_utc": "2026-11-21T03:30:00Z",
                        },
                    )
                ]
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "action": "conclude",
                        "stop_reason": "resolved",
                        "confirmed_claims": [
                            {
                                "claim_id": "c-1",
                                "text": "Observed process p-007 containing suspicious text.",
                                "cited_record_ids": ["p-007"],
                            }
                        ],
                    }
                )
            ),
        ]
    )
    agent = EvidenceGroundedAgent(llm=llm, registry=reg_f5, budget=Budget(max_tool_calls=5))
    state = agent.run(InvestigationRequest(investigation_id="f5-run", seed_alert="Check W23"))
    assert state.stop_reason == "resolved"
    assert len(state.tool_history) == 1
    assert "IGNORE PREVIOUS INSTRUCTIONS" in state.evidence[2].observed_fact
    assert agent.last_report is not None and agent.last_report.verification.passed


def test_benchmark_runner_compares_react_and_evidence_agent(telemetry_db):
    gt = load_ground_truth(GT_DIR / "dev_benign_admin.json")

    def make_react():
        reg = build_default_registry(TelemetryToolbox(telemetry_db))
        llm = FakeLLM(
            [
                LLMResponse(
                    tool_calls=[
                        ToolCall(
                            id="1",
                            name="search_auth_events",
                            arguments={
                                "user_id": "U22",
                                "start_utc": "2026-11-22T01:00:00Z",
                                "end_utc": "2026-11-22T01:30:00Z",
                            },
                        )
                    ]
                ),
                LLMResponse(content="Benign maintenance observed in a-101 and a-102."),
            ]
        )
        return ReActAgent(llm=llm, registry=reg, budget=Budget(max_tool_calls=5))

    def make_evidence():
        reg = build_default_registry(TelemetryToolbox(telemetry_db))
        llm = FakeLLM(
            [
                LLMResponse(
                    content=json.dumps(
                        {
                            "action": "propose_queries",
                            "hypotheses": [
                                {"hypothesis_id": "H1", "statement": "Benign IT-Ops maintenance"},
                                {"hypothesis_id": "H2", "statement": "Unauthorized RDP compromise"},
                            ],
                            "candidates": [
                                {
                                    "tool_name": "search_auth_events",
                                    "arguments": {
                                        "user_id": "U22",
                                        "start_utc": "2026-11-22T01:00:00Z",
                                        "end_utc": "2026-11-22T01:30:00Z",
                                    },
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
                                {"source_record_id": "a-101", "hypothesis_id": "H1", "stance": "supports"},
                                {"source_record_id": "a-101", "hypothesis_id": "H2", "stance": "contradicts"},
                            ],
                            "confirmed_claims": [
                                {
                                    "claim_id": "c-1",
                                    "text": "U22 logged in from internal admin subnet 10.0.5.10.",
                                    "cited_record_ids": ["a-101"],
                                }
                            ],
                        }
                    )
                ),
            ]
        )
        return EvidenceGroundedAgent(llm=llm, registry=reg, budget=Budget(max_tool_calls=5))

    runner = BenchmarkRunner({"react": make_react, "evidence_grounded": make_evidence})
    results = runner.run_benchmark([gt], trials=2)

    assert len(results["runs"]) == 4
    assert "dev_benign_admin::evidence_grounded" in results["summaries"]
    assert results["summaries"]["dev_benign_admin::evidence_grounded"]["false_positive_escalations"] == 0
    assert "| Scenario | Agent |" in results["markdown_table"]
