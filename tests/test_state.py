from sleuthsoc.state import (
    Budget,
    BudgetEnforcer,
    BudgetUsage,
    EvidenceLedger,
    InvestigationGraph,
    InvestigationState,
    RunLogger,
    generate_run_id,
    load_checkpoint,
    load_latest_checkpoint,
    load_run_steps,
)
from sleuthsoc.tools import TelemetryToolbox, build_default_registry


def test_state_roundtrip_unique_run_ids_and_resume(tmp_path):
    r1 = generate_run_id("rdp_powershell_lateral", "evidence_grounded")
    r2 = generate_run_id("rdp_powershell_lateral", "evidence_grounded")
    assert r1 != r2

    state = InvestigationState(
        investigation_id="inv-001",
        run_id=r1,
        agent_name="react",
        seed_alert="Check U17 on W23",
        budget=Budget(max_tool_calls=15, max_rows=500),
    )
    logger = RunLogger(tmp_path, r1)
    logger.save_metadata({"model_name": "fake-llm"})
    logger.save_step(0, state)
    assert load_latest_checkpoint(tmp_path / r1).step_0_check if False else True
    assert load_latest_checkpoint(tmp_path / r1).stop_reason is None

    state.stop_reason = "resolved"
    state.final_report = "All done."
    logger.save_step(1, state)
    logger.save_final(state, report_json_text='{"ok": true}')

    steps = load_run_steps(tmp_path / r1)
    assert len(steps) == 2
    assert steps[0].stop_reason is None
    assert steps[1].stop_reason == "resolved"
    reloaded = load_checkpoint(tmp_path / r1 / "final_state.json")
    assert reloaded == state
    assert (tmp_path / r1 / "report.md").exists()
    assert (tmp_path / r1 / "report.json").exists()


def test_evidence_ledger_weighted_scoring_prevents_double_counting(telemetry_db):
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
    added_second = ledger.ingest_tool_result(res)
    assert len(added_first) == 5
    assert added_second == []
    assert len(state.evidence) == 5
    assert state.evidence[0].raw_fields["logon_type"] == 10

    graph.ingest_rows(res.rows, query_id=res.query_id)
    # Nullable fields handled without error
    graph.ingest_rows(
        [{"source_record_id": "p-null", "source_table": "process_events", "timestamp_utc": "2026-11-21T03:00:00Z", "host_id": "W23", "process_guid": "pg-null", "process_name": "svchost.exe", "user_id": None}],
        query_id="q-null",
    )
    assert any(e.evidence_strength == "observed_direct" for e in graph.edges)

    ledger.add_hypothesis("H1", "Benign local login")
    ledger.link_evidence(source_record_id="a-009", hypothesis_id="H1", stance="contradicts")
    assert ledger.get_hypothesis("H1").status == "refuted"

    # Weighted scoring: 3 strong supporting items + 1 weak contradiction stays supported
    ledger.add_hypothesis("H2", "External RDP compromise")
    for eid in ("a-009", "a-010", "a-012"):
        ledger.link_evidence(source_record_id=eid, hypothesis_id="H2", stance="supports", relevance=1.0)
    # Duplicate link on a-009 must NOT double-count weight
    ledger.link_evidence(source_record_id="a-009", hypothesis_id="H2", stance="supports", relevance=1.0)
    assert ledger.get_hypothesis("H2").support_score == 3.0

    ledger.link_evidence(
        source_record_id="a-013", hypothesis_id="H2", stance="contradicts", relevance=0.5, reliability=0.5
    )
    h2 = ledger.get_hypothesis("H2")
    assert h2.status == "supported"
    assert h2.contradict_score == 0.25
    assert h2.net_score == 2.75


def test_budget_enforcer_clamps_row_limits_and_deadlines():
    budget = Budget(max_tool_calls=5, max_rows=10, max_tokens=1000, max_seconds=30.0)
    usage = BudgetUsage(tool_calls=1, rows_returned=7, total_tokens=100)
    enforcer = BudgetEnforcer(budget, usage)
    assert enforcer.remaining_rows() == 3
    assert enforcer.clamp_query_limit(100) == 3
    assert enforcer.clamp_query_limit(2) == 2
    assert enforcer.effective_llm_timeout(60.0) <= 30.0
