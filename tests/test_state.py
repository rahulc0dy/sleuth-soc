from sleuthsoc.state import (
    Budget,
    EvidenceLedger,
    InvestigationGraph,
    InvestigationState,
    RunLogger,
    load_checkpoint,
    load_run_steps,
)
from sleuthsoc.tools import TelemetryToolbox, build_default_registry


def test_state_roundtrip_and_checkpoint_replay(tmp_path):
    state = InvestigationState(
        investigation_id="inv-001",
        agent_name="react",
        seed_alert="Check U17 on W23",
        budget=Budget(max_tool_calls=15, max_rows=500),
    )
    logger = RunLogger(tmp_path, "inv-001")
    logger.save_metadata({"model_name": "fake-llm"})
    logger.save_step(0, state)
    state.stop_reason = "resolved"
    state.final_report = "All done."
    logger.save_step(1, state)
    logger.save_final(state)

    steps = load_run_steps(tmp_path / "inv-001")
    assert len(steps) == 2
    assert steps[0].stop_reason is None
    assert steps[1].stop_reason == "resolved"
    reloaded = load_checkpoint(tmp_path / "inv-001" / "final_state.json")
    assert reloaded == state


def test_evidence_ledger_deduplicates_and_weakens_refuted_hypothesis(telemetry_db):
    toolbox = TelemetryToolbox(telemetry_db)
    reg = build_default_registry(toolbox)
    res = reg.execute(
        "search_auth_events",
        {
            "user_id": "U17",
            "start_utc": "2026-11-21T02:55:00Z",
            "end_utc": "2026-11-21T03:30:00Z",
        },
    )

    state = InvestigationState(
        investigation_id="inv-ledger",
        agent_name="evidence_grounded",
        seed_alert="Check U17",
    )
    ledger = EvidenceLedger(state)
    graph = InvestigationGraph()

    added_first = ledger.ingest_tool_result(res)
    added_second = ledger.ingest_tool_result(res)  # duplicate ingestion must be ignored
    assert len(added_first) == 5
    assert added_second == []
    assert len(state.evidence) == 5

    graph.ingest_rows(res.rows, query_id=res.query_id)
    assert "user:U17" in graph.nodes
    assert "ip:203.0.113.50" in graph.nodes
    assert len(graph.edges) >= 5
    assert "flowchart LR" in graph.to_mermaid()

    h1 = ledger.add_hypothesis("H1", "Benign local user login")
    assert h1.status == "active"
    ledger.link_evidence(source_record_id="a-009", hypothesis_id="H1", stance="contradicts")
    assert ledger.get_hypothesis("H1").status == "refuted"

    ledger.add_hypothesis("H2", "External RDP compromise")
    ledger.link_evidence(source_record_id="a-012", hypothesis_id="H2", stance="supports")
    assert ledger.get_hypothesis("H2").status == "supported"
    # Contradicting evidence moves supported -> weakened while preserving both lists
    ledger.link_evidence(source_record_id="a-013", hypothesis_id="H2", stance="contradicts")
    assert ledger.get_hypothesis("H2").status == "weakened"
    assert ledger.get_hypothesis("H2").evidence_for == ["a-012"]
    assert ledger.get_hypothesis("H2").evidence_against == ["a-013"]
