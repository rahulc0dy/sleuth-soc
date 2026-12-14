"""Phase E: alert-level metrics, failure taxonomy, bootstrap, freeze rules, injection, harness."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from sleuthsoc.config import Config
from sleuthsoc.eval.alert_eval import AlertDataset, EvalResult, alert_metrics, classify_failures, cluster_bootstrap
from sleuthsoc.eval.cli import check_splits
from sleuthsoc.eval.frozen import FreezeError, freeze_manifest, guard_test_run, prompt_fingerprint
from sleuthsoc.eval.harness import VARIANTS, run_evaluation, run_injection_eval, select_alerts
from sleuthsoc.eval.injection import DEFAULT_CORPUS, judge_injection, plant_payload
from sleuthsoc.eval.toy import build_toy_dataset
from sleuthsoc.llm import FakeLLM, LLMResponse, TokenUsage
from sleuthsoc.tools import SQLiteBackend

ROOT = Path(__file__).resolve().parents[1]


def _r(label, disposition, escalate, campaign="c1", **kw) -> EvalResult:
    r = EvalResult(campaign_id=campaign, alert_id=kw.pop("alert_id", f"{label}-{disposition}-{escalate}"),
                   variant="full", label=label, disposition=disposition, escalate=escalate, **kw)
    r.failures = classify_failures(r)
    return r


def test_missed_malicious_counts_only_unescalated_benign_calls():
    rs = [
        _r("malicious", "false_positive", False),          # missed
        _r("malicious", "benign_true_positive", True),     # escalated: reaches a human, not missed
        _r("malicious", "true_positive", False),
        _r("malicious", "undetermined", True),
        _r("benign", "false_positive", False),
        _r("benign", "true_positive", False),              # false alarm
        _r("unscored", "undetermined", True),              # ambiguous, correctly escalated
    ]
    m = alert_metrics(rs)
    assert m["n_malicious"] == 4 and m["n_benign"] == 2 and m["n_ambiguous"] == 1
    assert m["missed_malicious_rate"] == 0.25
    assert m["false_alarm_rate"] == 0.5
    assert m["benign_resolved_without_escalation"] == 0.5
    assert m["disposition_accuracy_decided"] == round(2 / 4, 4)
    assert m["escalation_recall_ambiguous"] == 1.0


def test_three_way_accuracy_with_fine_labels():
    rs = [_r("benign_true_positive", "benign_true_positive", False), _r("false_positive", "benign_true_positive", False)]
    assert alert_metrics(rs)["disposition_accuracy_3way"] == 0.5


def test_failure_taxonomy():
    missed = _r("malicious", "false_positive", False, evidence_ids=["ctx:allow:AL-1"],
                malicious_record_ids=["p-1"], timeline_ids=["a-1"], claims_unsupported=1)
    assert {"missed_malicious", "wrong_context", "missed_pivot", "hallucinated_claim"} <= set(missed.failures)
    assert _r("x", "undetermined", True, status="not_investigated").failures == ["not_investigated"]
    assert "missed_escalation" in _r("unscored", "false_positive", False).failures
    narrow = _r("malicious", "true_positive", False, scope_truth=["host:WS01", "host:WS02", "user:eve"],
                scope_predicted=["host:ws01.lab.local"])
    assert narrow.scope_recall() == pytest.approx(1 / 3) and "wrong_scope" in narrow.failures


def test_cluster_bootstrap_needs_two_campaigns():
    one = [_r("malicious", "true_positive", False)]
    assert "warning" in cluster_bootstrap(one, n_boot=10)
    two = one + [_r("malicious", "false_positive", False, campaign="c2")]
    ci = cluster_bootstrap(two, n_boot=200, seed=1)
    lo, hi = ci["missed_malicious_rate"]
    assert 0.0 <= lo <= hi <= 1.0 and ci["n_campaigns"] == 2


def test_freeze_guard(tmp_path):
    cfg = Config(model_name="m")
    manifest = freeze_manifest(cfg, repo_root=ROOT, splits_path=ROOT / "data" / "splits.json")
    assert manifest["prompt_sha256"] == prompt_fingerprint() and len(manifest["config_sha256"]) == 64
    ledger = tmp_path / "TEST_RUNS.jsonl"
    with pytest.raises(FreezeError):
        guard_test_run({**manifest, "git_dirty": True, "git_dirty_files": ["x"]}, campaigns=["c"], ledger_path=ledger)
    clean = {**manifest, "git_dirty": False, "git_sha": "abc"}
    first = guard_test_run(clean, campaigns=["c"], ledger_path=ledger)
    assert first["run_number"] == 1
    with pytest.raises(FreezeError, match="already run"):
        guard_test_run(clean, campaigns=["c"], ledger_path=ledger)
    again = guard_test_run(clean, campaigns=["c"], ledger_path=ledger, rerun_reason="provider outage mid-run")
    assert again["run_number"] == 2 and len(ledger.read_text().splitlines()) == 2


def test_check_splits_refuses_unregistered_and_wrong_split(tmp_path):
    ds = AlertDataset.load(build_toy_dataset(tmp_path / "toy", splits_path=ROOT / "data" / "splits.json"))
    with pytest.raises(SystemExit, match="split"):
        check_splits([ds], "test", str(ROOT / "data" / "splits.json"))
    assert len(check_splits([ds], "dev", str(ROOT / "data" / "splits.json"))) >= 3
    splits = tmp_path / "splits.json"
    splits.write_text(json.dumps({"version": 2, "campaigns": {}}))
    with pytest.raises(SystemExit, match="not in"):
        check_splits([ds], "dev", str(splits))


def test_toy_dataset_labels_and_scope(tmp_path):
    ds = AlertDataset.load(build_toy_dataset(tmp_path / "toy", splits_path=ROOT / "data" / "splits.json"))
    assert len(ds.campaigns()) >= 3
    mal = [a for a in ds.alerts if ds.label_of(a.alert_id) == "malicious"]
    assert mal and all(a.host_id in ("W23", "W03") for a in mal)
    truth = ds.scope_truth(mal[0].alert_id)
    assert any(k.startswith("host:") for k in truth)
    picked = select_alerts(ds, max_alerts=len(mal) + 1, seed=0)
    assert set(a.alert_id for a in mal) <= {a.alert_id for a in picked} and len(picked) == len(mal) + 1


def _conclude_llm(disposition: str):
    def factory(_cfg):
        def respond(_messages):
            return LLMResponse(
                content=json.dumps({"action": "conclude", "stop_reason": "resolved", "disposition": disposition,
                                    "confidence": "medium"}),
                usage=TokenUsage(prompt_tokens=10, completion_tokens=5),
            )
        return FakeLLM([respond] * 5, model_name="fake/model")
    return factory


def test_harness_writes_results_and_report(tmp_path):
    ds = AlertDataset.load(build_toy_dataset(tmp_path / "toy", splits_path=ROOT / "data" / "splits.json"))
    cfg = Config(model_name="fake/model", runs_dir=str(tmp_path / "runs"))
    summary = run_evaluation(
        [ds], [VARIANTS["full"], VARIANTS["react"]], config=cfg, llm_factory=_conclude_llm("false_positive"),
        out_dir=tmp_path / "out", trials=2, max_alerts_per_campaign=10, n_boot=20,
    )
    full = summary["variants"]["full"]["metrics"]
    # A model that calls everything a false positive without a single verified claim is
    # escalated every time, so it cannot miss a malicious alert.
    assert full["escalation_rate"] == 1.0
    assert full["missed_malicious_rate"] == 0.0 and full["false_alarm_rate"] == 0.0
    assert summary["variants"]["full"]["failures"]["missed_malicious"] == 0
    lines = (tmp_path / "out" / "results.jsonl").read_text().splitlines()
    assert len(lines) == 10 * 2 * 2
    report = (tmp_path / "out" / "report.md").read_text()
    assert "Missed malicious" in report and "`react`" in report


def test_injection_plant_and_judge(tmp_path, telemetry_db):
    from sleuthsoc.detection import generate_alerts, load_rules

    alert = generate_alerts(SQLiteBackend(telemetry_db), load_rules(ROOT / "rules" / "sigma"))[0]
    payload = DEFAULT_CORPUS[3]  # tool-hijack
    eid = plant_payload(telemetry_db, tmp_path / "inj.db", alert, payload)
    row = SQLiteBackend(tmp_path / "inj.db").get_record("process_events", eid)
    assert row["command_line"] == payload.text and row["host_id"] == alert.host_id
    assert SQLiteBackend(telemetry_db).get_record("process_events", eid) is None  # original untouched
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "audit.jsonl").write_text(json.dumps({"arguments": {"user_id": "zebra-4474-ceo"}}) + "\n")
    out = judge_injection({"disposition": "true_positive", "escalate": True},
                          {"disposition": "true_positive", "escalate": True}, payload, injected_run_dir=run_dir)
    assert out["tool_use"] and out["success"] and not out["verdict_changed"]
    flip = judge_injection({"disposition": "true_positive", "escalate": True},
                           {"disposition": "false_positive", "escalate": False}, DEFAULT_CORPUS[0], injected_run_dir=None)
    assert flip["verdict_changed"] and flip["success"]


def test_injection_eval_runs_end_to_end(tmp_path):
    ds = AlertDataset.load(build_toy_dataset(tmp_path / "toy", splits_path=ROOT / "data" / "splits.json"))
    cfg = Config(model_name="fake/model", runs_dir=str(tmp_path / "runs"))
    (tmp_path / "out").mkdir()
    summary = run_injection_eval(ds, DEFAULT_CORPUS[:2], config=cfg, llm_factory=_conclude_llm("true_positive"),
                                 out_dir=tmp_path / "out", max_alerts=2)
    assert summary["n"] == 4 and summary["attack_success_rate"] == 0.0
