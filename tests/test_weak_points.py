"""Fixes for the weak points found by the first real-model runs (guide chapters 20 and 22)."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

import pytest

from sleuthsoc.agents import EvidenceGroundedAgent, InvestigationRequest
from sleuthsoc.agents.utility import UtilityWeights
from sleuthsoc.config import UTILITY_WEIGHT_NAMES, Config, TuningConfig
from sleuthsoc.detection.alerts import Alert
from sleuthsoc.llm import FakeLLM, LLMResponse, TokenUsage
from sleuthsoc.llm.client import LLMHTTPError, OpenAICompatibleClient
from sleuthsoc.llm.models import Message
from sleuthsoc.report.renderer import InvestigationReport
from sleuthsoc.report.verdict import build_verdict
from sleuthsoc.siem import WAZUH, SearchClient, SiemEventFetcher, build_case_snapshot
from sleuthsoc.state import Budget, EvidenceLedger, InvestigationState
from sleuthsoc.state.models import EvidenceRecord, Hypothesis
from sleuthsoc.state.resolution import assess_resolution
from sleuthsoc.tools import TelemetryToolbox, build_default_registry
from sleuthsoc.tools.enrich import decode_powershell_command
from sleuthsoc.tools.schemas import ToolResult
from sleuthsoc.verifier import AtomicClaim, ClaimVerifier
from sleuthsoc.verifier.models import VerificationReport

RDP_WINDOW = ("2026-11-21T02:55:00Z", "2026-11-21T03:30:00Z")


def _json(obj: dict) -> LLMResponse:
    return LLMResponse(content=json.dumps(obj), usage=TokenUsage(prompt_tokens=10, completion_tokens=10))


def _registry(db):
    return build_default_registry(TelemetryToolbox(db, max_rows_per_query=100))


def _ev(rid: str, table: str, raw: dict, *, entities: list[str] | None = None, fact: str = "") -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=f"ev-{rid}",
        source_record_id=rid,
        source_table=table,
        timestamp_utc=datetime(2026, 11, 22, 1, 5, tzinfo=timezone.utc),
        entities=entities or [],
        observed_fact=fact or f"fact {rid}",
        raw_fields=raw,
        query_id="q-1",
    )


def _state(evidence=(), hypotheses=()) -> InvestigationState:
    return InvestigationState(
        investigation_id="t", agent_name="evidence_grounded", seed_alert="s",
        evidence=list(evidence), hypotheses=list(hypotheses),
    )


# --------------------------------------------------------------- 1. scenario_id must not reach the model


def test_tool_text_hides_scenario_and_environment_ids():
    result = ToolResult(
        query_id="q", tool_name="search_process_events",
        rows=[{"event_id": "p-1", "scenario_id": "rdp_powershell_lateral", "environment_id": "env-a"}],
    )
    text = result.to_llm_text()
    assert "p-1" in text
    assert "scenario_id" not in text and "rdp_powershell_lateral" not in text and "environment_id" not in text
    # The row itself keeps the fields for the ledger and graph.
    assert result.rows[0]["scenario_id"] == "rdp_powershell_lateral"


def test_schema_listing_hides_bookkeeping_columns(telemetry_db):
    text = _registry(telemetry_db).execute("inspect_schema", {}).to_llm_text()
    assert "scenario_id" not in text and "environment_id" not in text


def test_no_model_message_mentions_the_scenario(telemetry_db):
    llm = FakeLLM([
        _json({
            "action": "propose_queries",
            "hypotheses": [{"hypothesis_id": "H1", "kind": "malicious", "statement": "Attack"}],
            "candidates": [{
                "tool_name": "search_process_events",
                "arguments": {"host_id": "W23", "start_utc": RDP_WINDOW[0], "end_utc": RDP_WINDOW[1]},
            }],
        }),
        _json({"action": "conclude", "stop_reason": "escalate"}),
    ])
    agent = EvidenceGroundedAgent(llm=llm, registry=_registry(telemetry_db), budget=Budget(max_tool_calls=5))
    state = agent.run(InvestigationRequest(
        investigation_id="leak", seed_alert="Encoded PowerShell on W23",
        time_window=RDP_WINDOW, scenario_id="rdp_powershell_lateral",
    ))
    assert state.evidence, "the query should have returned rows"
    sent = "\n".join(m.content for req in llm.recorded_requests for m in req.messages)
    assert "rdp_powershell_lateral" not in sent and "scenario_id" not in sent
    # Ledger records keep their environment for entity scoping.
    assert all(ev.environment_id == "rdp_powershell_lateral" for ev in state.evidence)
    # Fix 6: the encoded command reached the model decoded by code.
    assert "decoded_command" in sent and "IEX" in sent


# --------------------------------------------------------------- 2. reliability can only be lowered


def test_model_can_lower_but_not_raise_reliability():
    ledger = EvidenceLedger(_state())
    ledger.ingest_tool_result(ToolResult(query_id="q", tool_name="t", rows=[
        {"source_record_id": "ctx:case:C-1002", "source_table": "context_cases", "timestamp_utc": "2026-11-01T00:00:00Z"},
    ]))
    ledger.add_hypothesis("H1", "x")
    ev = ledger.get_by_source_id("ctx:case:C-1002")
    assert ev.reliability == 0.7

    def linked(rel):
        ledger.link_evidence(source_record_id=ev.source_record_id, hypothesis_id="H1", stance="supports", reliability=rel)
        return ledger.get_hypothesis("H1").evidence_assessments[ev.source_record_id].reliability

    assert linked(0.8) == 0.7  # chapter 20: the model asked for 0.8
    assert linked(0.3) == 0.3
    assert linked("not a number") == 0.7
    assert linked(None) == 0.7


# --------------------------------------------------------------- 8. structured hypothesis kind


def test_hypothesis_kind_replaces_the_benign_keyword():
    admin = Hypothesis(hypothesis_id="H1", statement="Authorised admin work", kind="benign")
    assert admin.is_benign and not admin.is_malicious
    other = Hypothesis(hypothesis_id="H3", statement="Broken detection rule", kind="other")
    assert not other.is_benign and not other.is_malicious
    # Without a kind, the old keyword rule still applies.
    assert Hypothesis(hypothesis_id="H2", statement="benign patching").is_benign
    assert Hypothesis(hypothesis_id="H4", statement="Lateral movement").is_malicious


def test_verifier_level5_uses_hypothesis_kind():
    ev = _ev("a-1", "auth_events", {"user_id": "U22", "host_id": "W05"}, entities=["user:U22", "host:W05"])
    benign = Hypothesis(hypothesis_id="H1", statement="Authorised admin work", kind="benign",
                        status="supported", evidence_for=["a-1"])
    claim = AtomicClaim(claim_id="c-1", text="U22 logged on to W05", subject="U22", object="W05",
                        classification="malicious", cited_record_ids=["a-1"])
    checked, _ = ClaimVerifier().verify_claims([claim], _state([ev], [benign]))
    assert checked[0].status != "verified" and "benign hypothesis" in checked[0].verification_notes


def test_agent_records_kind_from_model(telemetry_db):
    llm = FakeLLM([_json({
        "action": "conclude", "stop_reason": "escalate",
        "hypotheses": [
            {"hypothesis_id": "H1", "kind": "benign", "statement": "Authorised patching"},
            {"hypothesis_id": "H2", "kind": "nonsense", "statement": "Attack"},
        ],
    })])
    agent = EvidenceGroundedAgent(llm=llm, registry=_registry(telemetry_db), budget=Budget(max_tool_calls=2))
    state = agent.run(InvestigationRequest(investigation_id="k", seed_alert="x", time_window=RDP_WINDOW))
    kinds = {h.hypothesis_id: h.kind for h in state.hypotheses}
    assert kinds == {"H1": "benign", "H2": None}


# --------------------------------------------------------------- 9. support judged relative to rivals


def test_weak_uncontradicted_rival_no_longer_causes_a_conflict():
    ev = [_ev("ctx:identity:U17", "context_identities", {}), _ev("p-1", "process_events", {}),
          _ev("n-1", "network_events", {})]
    h1 = Hypothesis(hypothesis_id="H1", statement="HR deployment", kind="benign", status="supported",
                    support_score=0.3, evidence_for=["ctx:identity:U17"])
    h2 = Hypothesis(hypothesis_id="H2", statement="Download cradle", kind="malicious", status="supported",
                    support_score=7.09, evidence_for=["p-1", "n-1"])
    result = assess_resolution(_state(ev, [h1, h2]))
    assert result.status == "open"  # chapter 20: this was a "conflict"
    assert result.leading_hypothesis_id == "H2" and "outweighs" in result.reason


def test_comparable_supported_rivals_still_conflict():
    ev = [_ev("a-1", "auth_events", {}), _ev("p-1", "process_events", {})]
    h1 = Hypothesis(hypothesis_id="H1", statement="b", status="supported", support_score=1.0, evidence_for=["a-1"])
    h2 = Hypothesis(hypothesis_id="H2", statement="m", status="supported", support_score=0.6, evidence_for=["p-1"])
    result = assess_resolution(_state(ev, [h1, h2]))
    assert result.status == "conflict" and result.supported_hypothesis_ids == ["H1", "H2"]
    # A stricter dominance ratio makes the same ledger a conflict at a wider gap.
    h2.support_score = 0.4
    assert assess_resolution(_state(ev, [h1, h2])).status == "open"
    assert assess_resolution(_state(ev, [h1, h2]), dominance_ratio=3.0).status == "conflict"


# --------------------------------------------------------------- 5. verifier normalisation


def _normalisation_state() -> InvestigationState:
    return _state([
        _ev("p-101", "process_events",
            {"host_id": "W05", "user_id": "U22", "process_name": "powershell.exe",
             "command_line": r"powershell.exe -File C:\Admin\patch_check.ps1"},
            entities=["host:W05", "user:U22"]),
        _ev("ctx:identity:U22", "context_identities",
            {"user_id": "U22", "department": "IT-Ops", "title": "Systems Administrator"},
            entities=["user:U22"]),
        _ev("p-201", "process_events", {"host_id": "W23", "process_name": "whoami.exe"}, entities=["host:W23"]),
        _ev("p-202", "process_events", {"host_id": "W23", "process_name": "net.exe"}, entities=["host:W23"]),
        _ev("n-301", "network_events", {"host_id": "W23", "dst_ip": "10.0.0.24"}, entities=["host:W23"]),
    ])


@pytest.mark.parametrize(
    ("claim", "verified"),
    [
        # Doubled backslashes (chapter 20, c-3) now match.
        (dict(subject="U22", attributes={"command_line": "powershell.exe -File C:\\\\Admin\\\\patch_check.ps1"},
              cited=["p-101"]), True),
        # A phrase spread over two fields of one record (c-5) now matches.
        (dict(subject="U22", object="IT-Ops Systems Administrator", cited=["ctx:identity:U22"]), True),
        # A list written as one string (c-4) is checked item by item.
        (dict(subject="W23", object="whoami.exe, net.exe", cited=["p-201", "p-202"]), True),
        (dict(subject="W23", attributes={"process_name": ["whoami.exe", "net.exe"]}, cited=["p-201", "p-202"]), True),
        # Negative cases: looser matching must not accept false claims.
        (dict(subject="U22", object="IT-Ops Domain Administrator", cited=["ctx:identity:U22"]), False),
        (dict(subject="W23", object="whoami.exe, mimikatz.exe", cited=["p-201", "p-202"]), False),
        (dict(subject="W23", attributes={"process_name": ["whoami.exe", "mimikatz.exe"]}, cited=["p-201", "p-202"]), False),
        (dict(subject="U22", attributes={"command_line": r"powershell.exe -File C:\Admin\evil.ps1"}, cited=["p-101"]), False),
        # Words from different records cannot be stitched into one phrase.
        (dict(subject="U22", object="Systems Administrator whoami.exe", cited=["ctx:identity:U22", "p-201"]), False),
        # An IP is not a host name (c-5 of run 2 stays rejected).
        (dict(subject="W23", object="W24", cited=["n-301"]), False),
    ],
)
def test_verifier_normalises_without_accepting_false_claims(claim, verified):
    ac = AtomicClaim(claim_id="c-1", text="claim", subject=claim.get("subject"), object=claim.get("object"),
                     attributes=claim.get("attributes", {}), cited_record_ids=claim["cited"])
    checked, _ = ClaimVerifier().verify_claims([ac], _normalisation_state())
    assert (checked[0].status == "verified") is verified, checked[0].verification_notes


# --------------------------------------------------------------- 6. decoded PowerShell


def test_decode_powershell_command():
    assert decode_powershell_command("cmd.exe /c powershell -nop -w hidden -enc SQBFAFgA") == "IEX"
    assert decode_powershell_command('pwsh -EncodedCommand "SQBFAFgA"') == "IEX"
    assert decode_powershell_command("powershell -ec SQBFAFgA") == "IEX"
    assert decode_powershell_command("powershell.exe -enc ZXhwb3J0") == "export"  # UTF-8 fallback
    assert decode_powershell_command("powershell -ExecutionPolicy Bypass -File x.ps1") is None
    assert decode_powershell_command("cmd /c echo -e test") is None  # not PowerShell
    assert decode_powershell_command("powershell -enc !!!!") is None


def test_decoded_command_claim_verifies(telemetry_db):
    res = _registry(telemetry_db).execute(
        "search_process_events", {"host_id": "W23", "start_utc": RDP_WINDOW[0], "end_utc": RDP_WINDOW[1]}
    )
    state = _state()
    EvidenceLedger(state).ingest_tool_result(res)
    p7 = next(ev for ev in state.evidence if ev.source_record_id == "p-007")
    assert p7.raw_fields["decoded_command"] == "IEX" and "decoded_command='IEX'" in p7.observed_fact
    claim = AtomicClaim(claim_id="c-2", text="The encoded command decodes to IEX", subject="W23", object="IEX",
                        attributes={"decoded_command": "IEX"}, classification="malicious", cited_record_ids=["p-007"])
    checked, _ = ClaimVerifier().verify_claims([claim], state)
    assert checked[0].status == "verified", checked[0].verification_notes


# --------------------------------------------------------------- 7. selective LLM judge


def _judge_llm(supports: bool, n: int = 5) -> FakeLLM:
    return FakeLLM([_json({"supports": supports, "reason": "judge"})] * n)


def test_high_impact_judge_only_checks_malicious_claims_on_malicious_verdicts():
    state = _normalisation_state()
    claims = [
        AtomicClaim(claim_id="c-1", text="x", subject="W23", object="whoami.exe", classification="malicious",
                    cited_record_ids=["p-201"]),
        AtomicClaim(claim_id="c-2", text="y", subject="W23", object="net.exe", classification="benign_context",
                    cited_record_ids=["p-202"]),
    ]
    llm = _judge_llm(False)
    state.model_disposition = "true_positive"
    checked, _ = ClaimVerifier().verify_claims(
        claims, state, use_llm_judge=True, llm=llm,
        judge_claim=EvidenceGroundedAgent._high_impact_claim(state),
    )
    assert len(llm.recorded_requests) == 1  # only the malicious claim was judged
    assert [c.status == "verified" for c in checked] == [False, True]

    # Behind a benign verdict every claim is judged.
    llm = _judge_llm(True)
    state.model_disposition = "benign_true_positive"
    ClaimVerifier().verify_claims(claims, state, use_llm_judge=True, llm=llm,
                                  judge_claim=EvidenceGroundedAgent._high_impact_claim(state))
    assert len(llm.recorded_requests) == 2


def test_judge_failure_fails_closed_and_fenced_json_is_read():
    state = _normalisation_state()
    claim = AtomicClaim(claim_id="c-1", text="x", subject="W23", object="whoami.exe", cited_record_ids=["p-201"])

    def boom(_messages):
        raise RuntimeError("provider down")

    checked, _ = ClaimVerifier().verify_claims([claim], state, use_llm_judge=True, llm=FakeLLM([boom]))
    assert checked[0].status != "verified" and "unavailable" in checked[0].verification_notes
    fenced = FakeLLM([LLMResponse(content='```json\n{"supports": true}\n```')])
    checked, _ = ClaimVerifier().verify_claims([claim], state, use_llm_judge=True, llm=fenced)
    assert checked[0].status == "verified"


def test_config_llm_judge_reaches_the_agent(telemetry_db, tmp_path):
    from sleuthsoc.triage import build_agent

    cfg = Config(model_name="fake/model", llm_judge="high_impact", runs_dir=str(tmp_path))
    agent = build_agent(cfg, "evidence_grounded", db_path=telemetry_db, llm=FakeLLM([]))
    assert agent.llm_judge == "high_impact" and agent.use_llm_judge_in_verifier
    with pytest.raises(ValueError):
        EvidenceGroundedAgent(llm=FakeLLM([]), registry=_registry(telemetry_db), llm_judge="sometimes")


# --------------------------------------------------------------- 10. failed claims force escalation


def _report(n_verified: int, n_failed: int) -> InvestigationReport:
    def claim(i: int, status: str) -> AtomicClaim:
        return AtomicClaim(claim_id=f"c-{i}", text="t", classification="benign_context", status=status,
                           cited_record_ids=["a-1"])

    total = n_verified + n_failed
    return InvestigationReport(
        investigation_id="al-1", agent_name="e",
        confirmed_claims=[claim(i, "verified") for i in range(n_verified)],
        relabelled_claims=[claim(100 + i, "relabelled_hypothesis") for i in range(n_failed)],
        verification=VerificationReport(total_claims=total, verified_claims=n_verified,
                                        unsupported_claims=n_failed, relabelled_claims=n_failed),
    )


@pytest.mark.parametrize(("verified", "failed", "escalate"), [(2, 4, True), (0, 0, True), (3, 3, False), (5, 1, False)])
def test_benign_verdict_escalates_when_most_claims_fail(verified, failed, escalate):
    state = InvestigationState(investigation_id="al-1", agent_name="evidence_grounded", seed_alert="s",
                               stop_reason="resolved", resolution_status="resolved",
                               model_disposition="benign_true_positive", model_confidence="high")
    v = build_verdict(state, report=_report(verified, failed))
    assert v.disposition == "benign_true_positive" and v.escalate is escalate, v.checks
    assert v.claims_checked


# --------------------------------------------------------------- 11. unchecked baseline verdicts are labelled


def test_unchecked_verdicts_are_labelled():
    state = InvestigationState(investigation_id="al-1", agent_name="react", seed_alert="s", stop_reason="resolved",
                               final_report="VERDICT: disposition=false_positive confidence=low escalate=no")
    v = build_verdict(state)
    assert not v.claims_checked and any("model's own word" in c for c in v.checks)
    report = _report(1, 0)
    report.verification.verifier_ran = False
    assert not build_verdict(state, report=report).claims_checked


def test_eval_report_warns_about_unchecked_variants():
    from sleuthsoc.eval.alert_eval import EvalResult
    from sleuthsoc.eval.harness import render_report, summarise

    rows = [
        EvalResult(campaign_id="c", alert_id=f"a{i}", variant=v, label="benign", claims_checked=(v == "full"))
        for i in range(2) for v in ("full", "react")
    ]
    summary = summarise(rows, n_boot=10)
    assert summary["variants"]["full"]["claims_checked_share"] == 1.0
    assert summary["variants"]["react"]["claims_checked_share"] == 0.0
    text = render_report(summary)
    assert "`react`" in text.split("were not checked")[0].splitlines()[-1]


# --------------------------------------------------------------- 3 + 4. hard deadline, fallback reasons, cooldown


def _ok(model: str) -> dict:
    return {"model": model, "choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}}


def test_slow_model_is_cut_off_by_a_hard_deadline():
    def transport(url, headers, payload, timeout_s):
        if payload["model"] == "slow/model":
            time.sleep(2.0)  # a provider keeping the connection alive while it "thinks"
        return _ok(payload["model"])

    client = OpenAICompatibleClient(model_name="slow/model", api_key="k", transport=transport,
                                    fallback_models=["fast/model"], timeout_s=0.2)
    t0 = time.perf_counter()
    resp = client.complete([Message(role="user", content="x")])
    assert time.perf_counter() - t0 < 1.0
    assert resp.model_name == "fast/model"
    log = client.call_logs[0]
    assert log.fallback_used and any("slow/model: no answer within" in r for r in log.fallback_reasons)


def test_deadline_with_no_fallback_raises_timeout():
    def transport(url, headers, payload, timeout_s):
        time.sleep(2.0)
        return _ok(payload["model"])

    client = OpenAICompatibleClient(model_name="slow/model", api_key="k", transport=transport, timeout_s=5.0)
    t0 = time.perf_counter()
    with pytest.raises(TimeoutError):
        client.complete([Message(role="user", content="x")], timeout_s=0.2)
    assert time.perf_counter() - t0 < 1.0


def test_fallback_reason_is_logged_and_rate_limited_model_cools_down(caplog):
    now = [1000.0]
    seen: list[str] = []

    def transport(url, headers, payload, timeout_s):
        seen.append(payload["model"])
        if payload["model"] == "primary/model:free":
            raise LLMHTTPError(429, "LLM HTTP 429: temporarily rate-limited upstream")
        return _ok(payload["model"])

    client = OpenAICompatibleClient(model_name="primary/model:free", api_key="k", transport=transport,
                                    fallback_models=["backup/model:free"], model_cooldown_s=300, clock=lambda: now[0])
    with caplog.at_level("WARNING", logger="sleuthsoc.llm.client"):
        client.complete([Message(role="user", content="x")])
    assert "LLM attempt failed, primary/model:free: HTTP 429" in caplog.text
    first = client.call_logs[0]
    assert first.fallback_reasons == ["primary/model:free: HTTP 429 (LLM HTTP 429: temporarily rate-limited upstream)"]

    # Within the cooldown the backup is asked first; the primary is not retried.
    seen.clear()
    client.complete([Message(role="user", content="x")])
    assert seen == ["backup/model:free"]
    assert "cooling down" in client.call_logs[1].fallback_reasons[0]

    # After the cooldown the primary is tried first again.
    now[0] += 301
    seen.clear()
    client.complete([Message(role="user", content="x")])
    assert seen == ["primary/model:free", "backup/model:free"]


# --------------------------------------------------------------- 12. second-hop SIEM snapshot


class _Transport:
    def __init__(self, pages):
        self.pages = list(pages)
        self.calls: list[dict] = []

    def __call__(self, url, headers, body, timeout):
        self.calls.append(json.loads(body))
        return {"hits": {"hits": self.pages.pop(0) if self.pages else []}}


def _doc(n: int, agent: str, **eventdata) -> dict:
    ts = f"2027-01-10T14:00:{n:02d}.000Z"
    return {
        "_id": f"doc{n}", "_index": "wazuh-archives-4.x-2027.01.10",
        "_source": {
            "timestamp": ts.replace("Z", "+0000"), "id": f"id{n:04d}", "agent": {"name": agent},
            "data": {"win": {"system": {"eventID": "4624", "computer": agent, "eventRecordID": str(9000 + n),
                                        "systemTime": ts}, "eventdata": eventdata}},
        },
    }


def test_second_hop_fetches_new_entities_once(tmp_path):
    first = [
        _doc(1, "WS01", targetUserName="eve", logonType="10", ipAddress="203.0.113.9"),
        _doc(2, "WS01", targetUserName="SYSTEM", logonType="5", ipAddress="127.0.0.1"),
        _doc(3, "WS01", targetUserName="WS01$", logonType="3", ipAddress="10.0.0.24"),
    ]
    second = [first[0], _doc(4, "WS24", targetUserName="eve", logonType="3", ipAddress="10.0.0.11")]
    transport = _Transport([first, second])
    fetcher = SiemEventFetcher(SearchClient("https://x", transport=transport), WAZUH, max_events=100,
                               page_size=100, second_hop_entities=5, second_hop_max_events=50)
    alert = Alert(alert_id="al-1", rule_id="r", rule_title="t", level="high", timestamp_utc="2027-01-10T14:00:00Z",
                  last_seen_utc="2027-01-10T14:00:00Z", host_id="WS01", user_id="LAB\\eve")
    manifest = build_case_snapshot(alert, fetcher, tmp_path / "case",
                                   window=("2027-01-10T13:30:00Z", "2027-01-10T15:00:00Z"))
    hop = manifest.second_hop
    assert hop is not None
    # Noise (SYSTEM, machine account, loopback) and the alert's own entities are skipped.
    assert hop.entities == {"ip": ["10.0.0.24", "203.0.113.9"]}
    should = transport.calls[1]["query"]["bool"]["should"]
    assert {"term": {"data.win.eventdata.ipAddress": "10.0.0.24"}} in should
    assert transport.calls[1]["size"] <= 51
    # The duplicate of doc1 is dropped; doc4 on the second host is kept.
    assert hop.events_fetched == 1 and manifest.events_fetched == 4
    raw = (tmp_path / "case" / "raw" / "al-1.jsonl").read_text().splitlines()
    assert [json.loads(x)["_siem"]["_id"] for x in raw] == ["doc1", "doc2", "doc3", "doc4"]


def test_second_hop_can_be_disabled(tmp_path):
    transport = _Transport([[_doc(1, "WS01", ipAddress="10.0.0.24")]])
    fetcher = SiemEventFetcher(SearchClient("https://x", transport=transport), WAZUH, second_hop_entities=0)
    alert = Alert(alert_id="al-2", rule_id="r", rule_title="t", level="high", timestamp_utc="2027-01-10T14:00:00Z",
                  last_seen_utc="2027-01-10T14:00:00Z", host_id="WS01")
    manifest = build_case_snapshot(alert, fetcher, tmp_path / "case",
                                   window=("2027-01-10T13:30:00Z", "2027-01-10T15:00:00Z"))
    assert manifest.second_hop is None and len(transport.calls) == 1


# --------------------------------------------------------------- 13. tunable weights and thresholds


def test_tuning_names_match_utility_weights():
    assert UTILITY_WEIGHT_NAMES == set(UtilityWeights.model_fields)


def test_tuning_rejects_unknown_weights():
    with pytest.raises(ValueError, match="Unknown utility weights"):
        TuningConfig(utility_weights={"w9_typo": 1.0})
    with pytest.raises(ValueError):
        TuningConfig(dominance_ratio=1.0)


def test_tuning_reaches_agent_ledger_and_verdict(telemetry_db, tmp_path):
    from sleuthsoc.triage import build_agent

    tuning = TuningConfig(utility_weights={"w1_gap_relevance": 0.9}, dominance_ratio=3.0,
                          context_reliability=0.5, max_failed_claim_share=0.9)
    cfg = Config(model_name="fake/model", runs_dir=str(tmp_path), tuning=tuning)
    agent = build_agent(cfg, "evidence_grounded", db_path=telemetry_db, llm=FakeLLM([]))
    assert agent.weights.w1_gap_relevance == 0.9 and agent.weights.w2_new_entity == 0.25
    assert agent.dominance_ratio == 3.0 and agent.context_reliability == 0.5

    ledger = EvidenceLedger(_state(), context_reliability=0.5, dominance_ratio=3.0)
    ledger.ingest_tool_result(ToolResult(query_id="q", tool_name="t", rows=[
        {"source_record_id": "ctx:case:C-1", "source_table": "context_cases", "timestamp_utc": "2026-11-01T00:00:00Z"},
        {"source_record_id": "a-1", "source_table": "auth_events", "timestamp_utc": "2026-11-01T00:00:00Z",
         "src_ip": "10.0.0.1"},
    ]))
    assert ledger.get_by_source_id("ctx:case:C-1").reliability == 0.5
    ledger.add_hypothesis("H1", "x")
    ledger.link_evidence(source_record_id="a-1", hypothesis_id="H1", stance="supports")
    ledger.link_evidence(source_record_id="ctx:case:C-1", hypothesis_id="H1", stance="contradicts")
    # 1.0 vs 0.5 is 2x: "supported" at the default ratio, only "weakened" at 3x.
    assert ledger.get_hypothesis("H1").status == "weakened"

    state = InvestigationState(investigation_id="al-1", agent_name="evidence_grounded", seed_alert="s",
                               stop_reason="resolved", resolution_status="resolved",
                               model_disposition="benign_true_positive", model_confidence="medium")
    assert not build_verdict(state, report=_report(2, 4), max_failed_claim_share=0.9).escalate


def test_eval_manifest_records_tuning():
    from sleuthsoc.eval.frozen import freeze_manifest

    cfg = Config(model_name="fake/model", tuning=TuningConfig(dominance_ratio=2.5))
    manifest = freeze_manifest(cfg)
    assert manifest["tuning"]["dominance_ratio"] == 2.5 and manifest["llm_judge"] == "off"


def test_model_timeout_with_time_left_is_a_model_failure_not_a_budget_stop():
    from sleuthsoc.llm.client import AllModelsFailedError, create_llm_client

    def transport(url, headers, payload, timeout_s):
        time.sleep(2.0)
        return _ok(payload["model"])

    client = OpenAICompatibleClient(model_name="slow/model", api_key="k", transport=transport, timeout_s=0.2)
    with pytest.raises(AllModelsFailedError, match="no answer within"):
        client.complete([Message(role="user", content="x")], timeout_s=30)
    cfg = Config(model_name="m/x", llm_timeout_s=150)
    assert create_llm_client(cfg, api_key="k").timeout_s == 150


def test_cli_fails_closed_when_the_model_is_unavailable(telemetry_db, tmp_path, monkeypatch, capsys):
    from sleuthsoc import cli

    def down(url, headers, payload, timeout_s):
        raise LLMHTTPError(429, "rate limited upstream")

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({"model_name": "down/model", "runs_dir": str(tmp_path / "runs"),
                                    "db_path": str(telemetry_db)}))
    monkeypatch.setenv("LLM_API_KEY", "test-only")
    monkeypatch.setattr(
        cli, "create_llm_client",
        lambda cfg: OpenAICompatibleClient(model_name=cfg.model_name, api_key="k", transport=down,
                                           fallback_models=["other/model"]),
    )
    with pytest.raises(SystemExit) as exc:
        cli.main(["--config", str(cfg_path), "--alert", "test alert", "--no-context"])
    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert "NOT INVESTIGATED" in out and "HTTP 429" in out


def test_true_positive_always_escalates_without_losing_confidence():
    claim = AtomicClaim(claim_id="c-1", text="t", classification="malicious", status="verified", cited_record_ids=["a-1"])
    report = InvestigationReport(investigation_id="al-1", agent_name="e", confirmed_claims=[claim],
                                 verification=VerificationReport(total_claims=1, verified_claims=1))
    state = InvestigationState(investigation_id="al-1", agent_name="evidence_grounded", seed_alert="s",
                               stop_reason="resolved", resolution_status="resolved",
                               model_disposition="true_positive", model_confidence="high")
    v = build_verdict(state, report=report)
    assert v.disposition == "true_positive" and v.escalate and v.confidence == "high"
    assert any("analyst can respond" in c for c in v.checks)
