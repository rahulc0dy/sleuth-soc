"""Phase D: context store, prefetch, verdict checks, triage pipeline, redaction, audit chain."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sleuthsoc.agents.base import InvestigationRequest
from sleuthsoc.cases.sinks import (
    CasePayload,
    FileCaseSink,
    TheHiveCaseSink,
    WebhookCaseSink,
)
from sleuthsoc.config import Config
from sleuthsoc.context.store import ContextStore
from sleuthsoc.detection import generate_alerts, load_rules
from sleuthsoc.llm import FakeLLM, LLMResponse, TokenUsage
from sleuthsoc.report.verdict import build_verdict, parse_verdict_line
from sleuthsoc.state.models import EvidenceRecord, Hypothesis, InvestigationState
from sleuthsoc.state.resolution import assess_resolution
from sleuthsoc.tools import SQLiteBackend
from sleuthsoc.tools.audit import (
    AuditEntry,
    AuditLogger,
    verify_audit_chain,
    verify_audit_file,
)
from sleuthsoc.tools.redact import redact_row, redact_text
from sleuthsoc.triage import (
    TriageEngine,
    prefetch_calls_for,
    request_for_alert,
    run_investigation,
)

ROOT = Path(__file__).resolve().parents[1]
CONTEXT_DIR = ROOT / "data" / "context"
WINDOW = ("2026-11-22T00:35:00Z", "2026-11-22T02:05:00Z")


@pytest.fixture
def context() -> ContextStore:
    return ContextStore.from_dir(CONTEXT_DIR)


@pytest.fixture
def benign_alert(telemetry_db):
    alerts = generate_alerts(
        SQLiteBackend(telemetry_db), load_rules(ROOT / "rules" / "sigma")
    )
    return next(
        a for a in alerts if a.rule_id == "sleuthsoc-auth-0002" and a.host_id == "W05"
    )


def _j(obj) -> LLMResponse:
    return LLMResponse(
        content=json.dumps(obj),
        usage=TokenUsage(prompt_tokens=100, completion_tokens=20),
    )


def _benign_script() -> list[LLMResponse]:
    return [
        _j(
            {
                "action": "propose_queries",
                "hypotheses": [
                    {
                        "hypothesis_id": "H1",
                        "statement": "Benign IT-Ops maintenance from the jump host",
                    },
                    {"hypothesis_id": "H2", "statement": "Compromised admin account"},
                ],
                "hypothesis_updates": [
                    {
                        "source_record_id": "ctx:allow:AL-001",
                        "hypothesis_id": "H1",
                        "stance": "supports",
                    },
                ],
                "candidates": [
                    {
                        "tool_name": "search_process_events",
                        "arguments": {
                            "host_id": "W05",
                            "start_utc": WINDOW[0],
                            "end_utc": WINDOW[1],
                        },
                    }
                ],
            }
        ),
        _j(
            {
                "action": "propose_queries",
                "hypothesis_updates": [
                    {
                        "source_record_id": "p-101",
                        "hypothesis_id": "H1",
                        "stance": "supports",
                    },
                    {
                        "source_record_id": "p-101",
                        "hypothesis_id": "H2",
                        "stance": "contradicts",
                    },
                ],
                "candidates": [
                    {
                        "tool_name": "search_auth_events",
                        "arguments": {
                            "user_id": "U22",
                            "start_utc": WINDOW[0],
                            "end_utc": WINDOW[1],
                        },
                    }
                ],
            }
        ),
        _j(
            {
                "action": "conclude",
                "stop_reason": "resolved",
                "disposition": "benign_true_positive",
                "confidence": "high",
                "reasoning": "U22 (IT-Ops) ran the approved patch check from the jump host.",
                "hypothesis_updates": [
                    {
                        "source_record_id": "a-101",
                        "hypothesis_id": "H1",
                        "stance": "supports",
                    },
                ],
                "confirmed_claims": [
                    {
                        "claim_id": "c-1",
                        "text": "U22 logged on to W05 over RDP from 10.0.5.10.",
                        "classification": "benign_context",
                        "cited_record_ids": ["a-101"],
                    }
                ],
                "recommended_followup": ["Confirm the patch window with IT-Ops."],
            }
        ),
    ]


# --------------------------------------------------------------------------- context store


def test_context_lookups_carry_provenance(context):
    asset = context.lookup_asset("W05.corp.local")
    assert asset and asset[0]["source_record_id"] == "ctx:asset:W05"
    assert asset[0]["provenance"].startswith("assets.csv:")
    ident = context.lookup_identity("CORP\\U22")
    assert ident[0]["privileged"] is True and "IT-Ops-Admins" in ident[0]["groups"]
    assert context.lookup_asset("10.0.5.10")[0]["host_id"] == "JUMP01"


def test_allowlist_matching_and_expiry(context):
    view = context.view("2026-11-22T01:05:00Z")
    hits = view.check_allowlist(user="U22", src_ip="10.0.5.10")
    assert [h["id"] for h in hits] == ["AL-001"]
    assert hits[0]["expired"] is False
    assert view.check_allowlist(user="U22", src_ip="10.9.9.9") == []
    old = view.check_allowlist(src_ip="203.0.113.50")
    assert old and old[0]["id"] == "AL-003" and old[0]["expired"] is True
    cmd = view.check_allowlist(
        host="W05",
        process_name="C:\\Windows\\powershell.exe",
        command_line="powershell -File C:\\Admin\\patch_check.ps1",
    )
    assert [h["id"] for h in cmd] == ["AL-002"]


def test_cutoff_hides_future_cases_and_intel(context):
    view = context.view("2026-11-22T01:05:00Z")
    cases = view.find_similar_cases(
        rule_id="sleuthsoc-auth-0002", host="W05", user="U22"
    )
    assert [c["case_id"] for c in cases] == ["C-1001"]  # C-1003 was closed later
    assert view.lookup_threat_intel("stage1.bad-exfil.invalid") == []
    assert context.view(None).lookup_threat_intel("stage1.bad-exfil.invalid")
    assert context.get("ctx:case:C-1003")["case_id"] == "C-1003"
    assert context.get("ctx:asset:W05")["host_id"] == "W05"
    assert context.get("ctx:nope:x") is None


def test_resolution_needs_telemetry_not_context_alone():
    state = InvestigationState(investigation_id="x", agent_name="t", seed_alert="s")
    for rid, table in (
        ("ctx:allow:AL-1", "context_allowlist"),
        ("ctx:case:C-1", "context_cases"),
    ):
        state.evidence.append(
            EvidenceRecord(
                evidence_id=rid,
                source_record_id=rid,
                source_table=table,
                timestamp_utc="2026-11-01T00:00:00Z",
                observed_fact="f",
                query_id="q",
            )
        )
    state.hypotheses = [
        Hypothesis(
            hypothesis_id="H1",
            statement="benign",
            status="supported",
            support_score=1.4,
            evidence_for=["ctx:allow:AL-1", "ctx:case:C-1"],
        ),
    ]
    result = assess_resolution(state)
    assert result.status == "open" and "telemetry" in result.reason


# --------------------------------------------------------------------------- redaction and audit


def test_redaction_keeps_identifiers():
    row = {
        "event_id": "p-1",
        "process_guid": "{abc}",
        "command_line": "net use \\\\dc01\\c$ Sup3rS3cret /user:LAB\\eve",
        "nested": {"x": "Authorization: Bearer abcdefghijklmnopqrstuv"},
    }
    out = redact_row(row)
    assert "Sup3rS3cret" not in out["command_line"] and out["event_id"] == "p-1"
    assert "abcdefghijklmnop" not in out["nested"]["x"]
    assert redact_text("powershell -enc SQBFAFgA") == "powershell -enc SQBFAFgA"
    assert "hunter2" not in redact_text("app.exe --password=hunter2")


def test_audit_chain_detects_edits_and_truncation(tmp_path):
    log = AuditLogger()
    for i in range(3):
        log.record(
            AuditEntry(query_id=f"q{i}", tool_name="t", validation_ok=True, row_count=i)
        )
    ok, head = verify_audit_chain(log.entries)
    assert ok and head == log.head
    path = tmp_path / "audit.jsonl"
    lines = [e.model_dump_json() for e in log.entries]
    path.write_text("\n".join(lines) + "\n")
    assert verify_audit_file(path, log.head)[0]
    path.write_text("\n".join(lines[:2]) + "\n")  # last entry deleted
    ok, detail = verify_audit_file(path, log.head)
    assert not ok and "not the recorded head" in detail
    tampered = json.loads(lines[1])
    tampered["row_count"] = 99
    path.write_text("\n".join([lines[0], json.dumps(tampered), lines[2]]) + "\n")
    assert not verify_audit_file(path)[0]


# --------------------------------------------------------------------------- verdict checks


def _state(**kw) -> InvestigationState:
    return InvestigationState(
        investigation_id="al-1", agent_name="evidence_grounded", seed_alert="s", **kw
    )


def test_verdict_downgrades_unsupported_true_positive():
    from sleuthsoc.report.renderer import InvestigationReport

    state = _state(
        stop_reason="resolved",
        resolution_status="resolved",
        model_disposition="true_positive",
        model_confidence="high",
    )
    verdict = build_verdict(
        state, report=InvestigationReport(investigation_id="al-1", agent_name="e")
    )
    assert (
        verdict.disposition == "undetermined"
        and verdict.escalate
        and verdict.confidence == "low"
    )
    assert any("no verified claim" in c for c in verdict.checks)


def test_verdict_caps_confidence_and_escalates_non_resolved_stops():
    state = _state(
        stop_reason="resolved",
        resolution_status="open",
        model_disposition="false_positive",
        model_confidence="high",
    )
    verdict = build_verdict(state)
    assert (
        verdict.disposition == "false_positive"
        and verdict.confidence == "medium"
        and not verdict.escalate
    )
    state = _state(
        stop_reason="budget_exhausted",
        model_disposition="false_positive",
        model_confidence="high",
    )
    verdict = build_verdict(state)
    assert verdict.escalate and verdict.confidence == "medium"


def test_baseline_verdict_line_is_parsed():
    text = "...report...\nVERDICT: disposition=true_positive confidence=medium escalate=yes"
    assert parse_verdict_line(text) == ("true_positive", "medium", True)
    state = _state(stop_reason="resolved", final_report=text)
    verdict = build_verdict(state)
    assert verdict.disposition == "true_positive" and verdict.escalate


# --------------------------------------------------------------------------- triage pipeline


def test_prefetch_calls_follow_alert_entities(benign_alert):
    names = [c.tool_name for c in prefetch_calls_for(benign_alert)]
    assert names[:4] == [
        "get_runbook",
        "lookup_asset",
        "lookup_identity",
        "check_allowlist",
    ]
    assert "lookup_threat_intel" in names  # alert has a source IP
    assert request_for_alert(benign_alert, use_context=False).prefetch == []


def test_triage_end_to_end_benign(telemetry_db, tmp_path, context, benign_alert):
    cfg = Config(
        model_name="fake/model",
        runs_dir=str(tmp_path / "runs"),
        db_path=str(telemetry_db),
    )
    llm = FakeLLM(_benign_script(), model_name="fake/model")
    engine = TriageEngine(
        cfg,
        llm_factory=lambda _c: llm,
        context=context,
        sinks=[FileCaseSink(tmp_path / "cases")],
        cases_dir=tmp_path / "cases",
    )
    result = engine.triage(benign_alert)
    v = result.verdict
    assert v.status == "investigated", v.error
    assert v.disposition == "benign_true_positive" and not v.escalate
    assert v.confidence == "high", v.checks
    assert v.evidence_ids == ["a-101"]
    assert v.audit_head and len(v.audit_head) == 64
    assert v.cost.cost_usd == 0.0 and v.cost.total_tokens == 360

    # Prefetched context reached the model before step 0, and the future case did not.
    first_prompt = llm.recorded_requests[0].messages[1].content
    assert "ctx:allow:AL-001" in first_prompt and "ctx:asset:W05" in first_prompt
    assert "C-1003" not in first_prompt

    case = tmp_path / "cases" / benign_alert.alert_id
    saved = json.loads((case / "verdict.json").read_text())
    assert saved["disposition"] == "benign_true_positive"
    assert "Benign true positive" in (case / "report.md").read_text()
    run_dir = Path(cfg.runs_dir) / result.run_id
    assert verify_audit_file(run_dir / "audit.jsonl", v.audit_head)[0]
    audit = [json.loads(x) for x in (run_dir / "audit.jsonl").read_text().splitlines()]
    assert audit[0]["tool_name"] == "get_runbook"  # prefetch is audited too


def test_triage_fails_closed(telemetry_db, tmp_path, benign_alert):
    cfg = Config(
        model_name="fake/model",
        runs_dir=str(tmp_path / "runs"),
        db_path=str(telemetry_db),
    )

    def broken(_cfg):
        raise RuntimeError("provider down")

    engine = TriageEngine(
        cfg, llm_factory=broken, sinks=[FileCaseSink(tmp_path / "cases")]
    )
    result = engine.triage(benign_alert)
    assert result.verdict.status == "not_investigated" and result.verdict.escalate
    assert "provider down" in result.verdict.error
    saved = json.loads(
        (tmp_path / "cases" / benign_alert.alert_id / "verdict.json").read_text()
    )
    assert saved["status"] == "not_investigated"


def test_context_ablation_removes_tools(telemetry_db, tmp_path):
    cfg = Config(
        model_name="fake/model",
        runs_dir=str(tmp_path / "runs"),
        db_path=str(telemetry_db),
    )
    llm = FakeLLM([_j({"action": "conclude", "stop_reason": "insufficient_evidence"})])
    req = InvestigationRequest(
        investigation_id="x", seed_alert="check W05", scenario_id="x"
    )
    run_investigation(cfg, req, db_path=telemetry_db, llm=llm, context=None)
    system = llm.recorded_requests[0].messages[0].content
    assert "lookup_asset" not in system and "search_auth_events" in system


def test_cost_cap_stops_run(telemetry_db, tmp_path):
    cfg = Config(
        model_name="paid/model",
        runs_dir=str(tmp_path / "runs"),
        db_path=str(telemetry_db),
        pricing={"paid/model": {"prompt": 1000.0, "completion": 1000.0}},
        max_cost_usd=0.05,
    )
    script = _benign_script()
    llm = FakeLLM(script, model_name="paid/model")
    req = InvestigationRequest(
        investigation_id="x", seed_alert="check W05", scenario_id="x"
    )
    out = run_investigation(cfg, req, db_path=telemetry_db, llm=llm)
    assert out.state.stop_reason == "budget_exhausted" and "Cost cap" in (
        out.state.stop_detail or ""
    )
    assert out.verdict.cost.cost_usd is not None and out.verdict.cost.cost_usd >= 0.05


# --------------------------------------------------------------------------- case sinks


def _payload() -> CasePayload:
    state = _state(
        stop_reason="resolved",
        model_disposition="false_positive",
        model_confidence="medium",
    )
    verdict = build_verdict(state, alert_entities=["host:W05", "ip:10.0.5.10"])
    return CasePayload(
        alert={"rule_title": "RDP"}, verdict=verdict, report_markdown="# report"
    )


def test_webhook_signs_payload(monkeypatch):
    import hashlib
    import hmac

    monkeypatch.setenv("SLEUTHSOC_WEBHOOK_SECRET", "s3cret")
    sent = {}

    def post(url, headers, body, timeout):
        sent.update(url=url, headers=headers, body=body)
        return 200

    sink = WebhookCaseSink("https://hooks.example/case", post=post)
    sink.publish(_payload())
    expected = hmac.new(b"s3cret", sent["body"], hashlib.sha256).hexdigest()
    assert sent["headers"]["X-SleuthSOC-Signature"] == f"sha256={expected}"
    with pytest.raises(ValueError):
        WebhookCaseSink("http://hooks.example/case", post=post)
    WebhookCaseSink(
        "http://localhost:9000/case", post=post
    )  # plain http only to localhost


def test_thehive_alert_body(monkeypatch):
    monkeypatch.setenv("THEHIVE_API_KEY", "k")
    sink = TheHiveCaseSink("https://hive.example", post=lambda *a: 201)
    body = sink.build_body(_payload())
    assert body["sourceRef"] == "al-1" and body["source"] == "SleuthSOC"
    assert {"dataType": "hostname", "data": "W05"} in body["observables"]
    assert "disposition:false_positive" in body["tags"]
    assert sink.publish(_payload()).endswith("(HTTP 201)")
