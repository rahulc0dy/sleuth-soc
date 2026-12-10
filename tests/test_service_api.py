"""Service layer and HTTP API, driven by a scripted FakeLLM (no network, no API key)."""
from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from sleuthsoc.config import Config
from sleuthsoc.detection import generate_alerts, load_rules, write_alerts_jsonl
from sleuthsoc.llm import FakeLLM, LLMResponse, TokenUsage
from sleuthsoc.service import InvestigationService, NotFoundError, StartInvestigation
from sleuthsoc.tools import SQLiteBackend

ROOT = Path(__file__).resolve().parents[1]
GT_DIR = ROOT / "data" / "ground_truth"
WINDOW = ("2026-11-22T01:00:00Z", "2026-11-22T01:30:00Z")


def _script() -> list[LLMResponse]:
    def j(obj):
        return LLMResponse(content=json.dumps(obj), usage=TokenUsage(prompt_tokens=5, completion_tokens=5))

    return [
        j({
            "action": "propose_queries",
            "hypotheses": [
                {"hypothesis_id": "H1", "statement": "Benign maintenance"},
                {"hypothesis_id": "H2", "statement": "Credential misuse"},
            ],
            "candidates": [{
                "tool_name": "search_auth_events",
                "arguments": {"user_id": "U22", "start_utc": WINDOW[0], "end_utc": WINDOW[1]},
            }],
        }),
        j({"action": "conclude", "stop_reason": "insufficient_evidence"}),
    ]


@pytest.fixture
def service(telemetry_db, tmp_path):
    # Every output dir in tmp_path: a default cases_dir would write into the repo's cases/.
    cfg = Config(
        model_name="fake/model",
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        db_path=str(telemetry_db),
    )
    alerts_path = tmp_path / "alerts.jsonl"
    write_alerts_jsonl(generate_alerts(SQLiteBackend(telemetry_db), load_rules(ROOT / "rules" / "sigma")), alerts_path)
    return InvestigationService(
        cfg,
        ground_truth_dir=GT_DIR,
        alerts_path=alerts_path,
        llm_factory=lambda _cfg: FakeLLM(_script(), model_name="fake/model"),
    )


def _wait_done(svc: InvestigationService, job_id: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while not svc.is_done(job_id):
        assert time.time() < deadline, "job did not finish"
        time.sleep(0.05)


def test_start_request_needs_exactly_one_source():
    with pytest.raises(ValueError):
        StartInvestigation()
    with pytest.raises(ValueError):
        StartInvestigation(scenario_id="a", seed_alert="b")


def test_scenarios_and_alerts_are_listed(service):
    ids = {s["scenario_id"] for s in service.list_scenarios()}
    assert {"dev_benign_admin", "dev_dns_exfil", "rdp_powershell_lateral"} <= ids
    assert all(s["provenance"] == "synthetic" for s in service.list_scenarios())
    assert len(service.list_alerts()) > 0


def test_job_runs_in_background_and_persists_artifacts(service):
    job = service.start(StartInvestigation(scenario_id="dev_benign_admin"))
    assert job.status in ("queued", "running", "finished")
    _wait_done(service, job.job_id)

    info = service.get_job(job.job_id)
    assert info.status == "finished", info.error
    assert info.stop_reason == "insufficient_evidence"
    events = service.events_since(job.job_id)
    assert events[0].type == "run_started" and events[-1].type == "run_finished"
    assert service.events_since(job.job_id, after_seq=events[-2].seq) == [events[-1]]

    runs = service.list_runs()
    assert runs[0]["run_id"] == info.run_id and runs[0]["complete"]
    run = service.get_run(info.run_id)
    assert run["final_state"]["stop_reason"] == "insufficient_evidence"
    assert len(run["events"]) == len(events)
    assert (Path(service.runs_dir) / info.run_id / "audit.jsonl").exists()


def test_job_from_alert_uses_alert_text(service):
    alert = service.list_alerts()[0]
    job = service.start(StartInvestigation(alert_id=alert.alert_id))
    _wait_done(service, job.job_id)
    info = service.get_job(job.job_id)
    assert info.investigation_id == alert.alert_id
    # The case lands in the configured cases_dir and points at a run that exists.
    case = service.get_case(alert.alert_id)
    assert Path(service.config.cases_dir).is_dir() and case["verdict"]["run_id"] == info.run_id
    assert service.get_run(info.run_id)["final_state"] is not None


def test_evidence_events_feed_the_entity_graph(service):
    """The live entity graph is built from `evidence` events; each record must carry its entities."""
    job = service.start(StartInvestigation(scenario_id="dev_benign_admin"))
    _wait_done(service, job.job_id)
    events = service.events_since(job.job_id)
    records = [r for e in events if e.type == "evidence" for r in e.data["records"]]
    assert records, [e.type for e in events]
    for r in records:
        assert r["source_record_id"] and r["source_table"] and r["timestamp_utc"].endswith("Z")
        assert all(":" in k for k in r["entities"])
    keys = {k for r in records for k in r["entities"]}
    assert {"host:W05", "user:U22"} <= keys
    # The saved run has the same evidence, which the case and run pages draw.
    saved = service.get_run(service.get_job(job.job_id).run_id)["final_state"]["evidence"]
    assert {e["source_record_id"] for e in saved} == {r["source_record_id"] for r in records}


def test_records_and_safety_checks(service):
    row = service.get_record("auth_events", "a-101")
    assert row["user_id"] == "U22" and isinstance(row["raw_payload"], dict)
    assert service.find_record("p-101")["table"] == "process_events"
    with pytest.raises(NotFoundError):
        service.get_record("sqlite_master", "x")
    with pytest.raises(NotFoundError):
        service.get_run("../../etc")
    with pytest.raises(NotFoundError):
        service.start(StartInvestigation(scenario_id="does_not_exist"))


def test_missing_api_key_fails_before_job_creation(telemetry_db, tmp_path, monkeypatch):
    monkeypatch.delenv("SLEUTHSOC_TEST_MISSING_KEY", raising=False)
    cfg = Config(model_name="m", api_key_env="SLEUTHSOC_TEST_MISSING_KEY", runs_dir=str(tmp_path))
    svc = InvestigationService(cfg, db_path=telemetry_db, ground_truth_dir=GT_DIR)
    with pytest.raises(RuntimeError, match="SLEUTHSOC_TEST_MISSING_KEY"):
        svc.start(StartInvestigation(scenario_id="dev_benign_admin"))
    assert svc.list_jobs() == []


# ----------------------------------------------------------------- HTTP API

uvicorn = pytest.importorskip("uvicorn")
pytest.importorskip("starlette")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def api(service):
    from sleuthsoc.api.app import create_app

    port = _free_port()
    app = create_app(service, api_token="secret-token")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started:
        assert time.time() < deadline
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5)


def _call(base, path, *, method="GET", body=None, token="secret-token"):
    req = urllib.request.Request(base + path, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=15) as resp:
            raw = resp.read().decode()
            if path.startswith("/api/") and resp.headers.get_content_type() == "application/json":
                assert resp.headers.get("Cache-Control") == "no-store"
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def test_api_end_to_end(api):
    status, body = _call(api, "/api/health", token=None)
    assert status == 200 and json.loads(body)["status"] == "ok"

    assert _call(api, "/api/scenarios", token=None)[0] == 401
    assert _call(api, "/api/scenarios", token="wrong")[0] == 401

    status, body = _call(api, "/api/investigations", method="POST", body={"scenario_id": "dev_benign_admin"})
    assert status == 202
    job_id = json.loads(body)["job_id"]

    status, body = _call(api, f"/api/jobs/{job_id}/stream")
    assert status == 200
    event_types = [line.split(": ", 1)[1] for line in body.splitlines() if line.startswith("event: ")]
    assert event_types[0] == "run_started" and event_types[-1] == "end"

    status, body = _call(api, f"/api/jobs/{job_id}/events?after=-1")
    payload = json.loads(body)
    assert payload["job"]["status"] == "finished"
    run_id = payload["job"]["run_id"]

    status, body = _call(api, f"/api/runs/{run_id}")
    assert status == 200 and json.loads(body)["final_state"]["run_id"] == run_id

    status, body = _call(api, "/api/records/auth_events/a-101")
    assert status == 200 and json.loads(body)["event_id"] == "a-101"
    assert _call(api, "/api/records/nope")[0] == 404

    status, body = _call(api, "/api/investigations", method="POST", body={"scenario_id": "x", "seed_alert": "y"})
    assert status == 422
