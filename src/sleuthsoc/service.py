"""Application service layer shared by the CLI and the HTTP API.

Everything a user interface needs goes through this module: listing scenarios
and alerts, starting investigations in the background, streaming their progress
events, browsing finished runs, and opening the raw log row behind any
citation. Keeping it free of web-framework code lets it be unit-tested
directly and reused by a future frontend or MCP server.
"""
from __future__ import annotations

import json
import re
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from sleuthsoc.agents.base import AgentEvent, BaseAgent, EventSink, InvestigationRequest
from sleuthsoc.agents.evidence_agent import EvidenceGroundedAgent
from sleuthsoc.agents.plan_execute import PlanExecuteAgent
from sleuthsoc.agents.react import ReActAgent
from sleuthsoc.config import Config
from sleuthsoc.detection.alerts import Alert, read_alerts_jsonl
from sleuthsoc.ingest.pipeline import load_ground_truth
from sleuthsoc.llm.client import create_llm_client
from sleuthsoc.llm.models import LLMClient
from sleuthsoc.state.models import Budget, InvestigationState
from sleuthsoc.tools.audit import AuditLogger
from sleuthsoc.tools.backend import CANONICAL_TABLES, SQLiteBackend
from sleuthsoc.tools.registry import build_default_registry
from sleuthsoc.tools.telemetry import TelemetryToolbox

AgentName = Literal["evidence_grounded", "react", "plan_execute"]
JobStatus = Literal["queued", "running", "finished", "failed"]
_SAFE_ID = re.compile(r"^[A-Za-z0-9_.\-]{1,200}$")


class NotFoundError(LookupError):
    """Requested scenario, alert, run, job or record does not exist."""


class StartInvestigation(BaseModel):
    """Request to start one investigation. Give exactly one source of the objective."""

    agent: AgentName = "evidence_grounded"
    scenario_id: str | None = None
    alert_id: str | None = None
    seed_alert: str | None = Field(default=None, max_length=4000)
    time_window: tuple[str, str] | None = None

    @model_validator(mode="after")
    def _one_source(self) -> StartInvestigation:
        given = [x for x in (self.scenario_id, self.alert_id, self.seed_alert) if x]
        if len(given) != 1:
            raise ValueError("Provide exactly one of scenario_id, alert_id, or seed_alert.")
        return self


class JobInfo(BaseModel):
    job_id: str
    status: JobStatus
    agent: str
    run_id: str | None = None
    investigation_id: str
    created_utc: datetime
    finished_utc: datetime | None = None
    stop_reason: str | None = None
    error: str | None = None
    event_count: int = 0


@dataclass
class _Job:
    info: JobInfo
    events: list[AgentEvent] = field(default_factory=list)
    condition: threading.Condition = field(default_factory=threading.Condition)


LLMFactory = Callable[[Config], LLMClient]


def build_agent(
    config: Config,
    agent: AgentName,
    *,
    db_path: str | Path,
    llm: LLMClient,
    audit_logger: AuditLogger | None = None,
    event_sink: EventSink | None = None,
    runs_dir: str | Path | None = None,
) -> BaseAgent:
    """Construct an agent with the shared tool registry, budget and run logging."""
    toolbox = TelemetryToolbox(
        db_path,
        max_rows_per_query=config.max_rows_per_query,
        max_window_hours=config.max_window_hours,
        query_timeout_s=config.query_timeout_s,
    )
    registry = build_default_registry(toolbox, audit_logger=audit_logger or AuditLogger())
    kwargs: dict[str, Any] = {
        "llm": llm,
        "registry": registry,
        "budget": Budget.from_config(config),
        "runs_dir": str(runs_dir if runs_dir is not None else config.runs_dir),
        "event_sink": event_sink,
    }
    if agent == "react":
        return ReActAgent(**kwargs)
    if agent == "plan_execute":
        return PlanExecuteAgent(**kwargs)
    return EvidenceGroundedAgent(**kwargs)


def write_audit_log(runs_dir: str | Path, state: InvestigationState, audit_logger: AuditLogger) -> None:
    if not state.run_id:
        return
    path = Path(runs_dir) / state.run_id / "audit.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(e.model_dump_json() for e in audit_logger.entries) + "\n", encoding="utf-8"
    )


class InvestigationService:
    """Thread-safe facade used by the API. One instance per process."""

    def __init__(
        self,
        config: Config,
        *,
        db_path: str | Path | None = None,
        ground_truth_dir: str | Path = "data/ground_truth",
        alerts_path: str | Path | None = "data/alerts.jsonl",
        llm_factory: LLMFactory | None = None,
        max_concurrent_jobs: int = 1,
    ) -> None:
        self.config = config
        self.db_path = Path(db_path or config.db_path)
        self.runs_dir = Path(config.runs_dir)
        self.ground_truth_dir = Path(ground_truth_dir)
        self.alerts_path = Path(alerts_path) if alerts_path else None
        self._llm_factory = llm_factory or create_llm_client
        self._jobs: dict[str, _Job] = {}
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(max_concurrent_jobs)

    # ------------------------------------------------------------------ catalog

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "model_name": self.config.model_name,
            "fallback_models": self.config.fallback_models,
            "db_path": str(self.db_path),
            "db_exists": self.db_path.exists(),
            "runs_dir": str(self.runs_dir),
        }

    def list_scenarios(self) -> list[dict[str, Any]]:
        out = []
        for path in sorted(self.ground_truth_dir.glob("*.json")):
            gt = load_ground_truth(path)
            out.append(
                {
                    "scenario_id": gt.scenario_id,
                    "title": gt.title,
                    "split": gt.split,
                    "task_type": gt.task_type,
                    "provenance": gt.provenance,
                    "seed_alert": gt.seed_alert,
                    "time_window": list(gt.time_window_utc),
                }
            )
        return out

    def list_alerts(self) -> list[Alert]:
        if self.alerts_path is None or not self.alerts_path.exists():
            return []
        return list(read_alerts_jsonl(self.alerts_path))

    def get_alert(self, alert_id: str) -> Alert:
        for alert in self.list_alerts():
            if alert.alert_id == alert_id:
                return alert
        raise NotFoundError(f"Alert {alert_id!r} not found")

    # ------------------------------------------------------------------ jobs

    def _resolve_request(self, req: StartInvestigation) -> InvestigationRequest:
        if req.scenario_id:
            path = self.ground_truth_dir / f"{_safe(req.scenario_id)}.json"
            if not path.exists():
                raise NotFoundError(f"Scenario {req.scenario_id!r} not found")
            gt = load_ground_truth(path)
            return InvestigationRequest(
                investigation_id=gt.scenario_id,
                seed_alert=gt.seed_alert,
                time_window=req.time_window or gt.time_window_utc,
                scenario_id=gt.scenario_id,
            )
        if req.alert_id:
            alert = self.get_alert(req.alert_id)
            return InvestigationRequest(
                investigation_id=alert.alert_id,
                seed_alert=alert.seed_alert_text(),
                time_window=req.time_window or alert.investigation_window(),
                scenario_id=alert.scenario_id or alert.alert_id,
            )
        return InvestigationRequest(
            investigation_id="adhoc",
            seed_alert=str(req.seed_alert),
            time_window=req.time_window,
            scenario_id="adhoc",
        )

    def start(self, req: StartInvestigation) -> JobInfo:
        """Validate, then run the investigation on a background thread."""
        if not self.db_path.exists():
            raise NotFoundError(f"Telemetry database {self.db_path} does not exist; run `make data`.")
        request = self._resolve_request(req)
        llm = self._llm_factory(self.config)  # fails fast on a missing API key
        job_id = f"job-{uuid.uuid4().hex[:12]}"
        job = _Job(
            info=JobInfo(
                job_id=job_id,
                status="queued",
                agent=req.agent,
                investigation_id=request.investigation_id,
                created_utc=datetime.now(timezone.utc),
            )
        )
        with self._lock:
            self._jobs[job_id] = job
        thread = threading.Thread(
            target=self._run_job, args=(job, req.agent, request, llm), name=job_id, daemon=True
        )
        thread.start()
        return job.info.model_copy()

    def _record(self, job: _Job, event: AgentEvent) -> None:
        with job.condition:
            if event.run_id and job.info.run_id is None:
                job.info.run_id = event.run_id
            job.events.append(event)
            job.info.event_count = len(job.events)
            job.condition.notify_all()

    def _run_job(self, job: _Job, agent_name: AgentName, request: InvestigationRequest, llm: LLMClient) -> None:
        with self._slots:
            with job.condition:
                job.info.status = "running"
                job.condition.notify_all()
            audit = AuditLogger()
            try:
                agent = build_agent(
                    self.config,
                    agent_name,
                    db_path=self.db_path,
                    llm=llm,
                    audit_logger=audit,
                    event_sink=lambda ev: self._record(job, ev),
                    runs_dir=self.runs_dir,
                )
                state = agent.run(request)
                write_audit_log(self.runs_dir, state, audit)
                self._persist_events(job)
                with job.condition:
                    job.info.status = "finished"
                    job.info.stop_reason = state.stop_reason
            except Exception as exc:  # reported to the client, never swallowed
                with job.condition:
                    job.info.status = "failed"
                    job.info.error = f"{type(exc).__name__}: {exc}"
            finally:
                with job.condition:
                    job.info.finished_utc = datetime.now(timezone.utc)
                    job.condition.notify_all()

    def _persist_events(self, job: _Job) -> None:
        if not job.info.run_id:
            return
        path = self.runs_dir / job.info.run_id / "events.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with job.condition:
            lines = [e.model_dump_json() for e in job.events]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _job(self, job_id: str) -> _Job:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise NotFoundError(f"Job {job_id!r} not found")
        return job

    def get_job(self, job_id: str) -> JobInfo:
        job = self._job(job_id)
        with job.condition:
            return job.info.model_copy()

    def list_jobs(self) -> list[JobInfo]:
        with self._lock:
            jobs = list(self._jobs.values())
        return sorted((j.info.model_copy() for j in jobs), key=lambda i: i.created_utc, reverse=True)

    def events_since(self, job_id: str, after_seq: int = -1, *, wait_s: float = 0.0) -> list[AgentEvent]:
        """Events with ``seq > after_seq``; optionally wait up to ``wait_s`` for new ones."""
        job = self._job(job_id)
        with job.condition:
            if wait_s > 0 and job.info.status in ("queued", "running"):
                job.condition.wait_for(
                    lambda: any(e.seq > after_seq for e in job.events)
                    or job.info.status in ("finished", "failed"),
                    timeout=wait_s,
                )
            return [e for e in job.events if e.seq > after_seq]

    def is_done(self, job_id: str) -> bool:
        return self.get_job(job_id).status in ("finished", "failed")

    # ------------------------------------------------------------------ runs

    def _run_dir(self, run_id: str) -> Path:
        path = (self.runs_dir / _safe(run_id)).resolve()
        if self.runs_dir.resolve() not in path.parents or not path.is_dir():
            raise NotFoundError(f"Run {run_id!r} not found")
        return path

    def list_runs(self) -> list[dict[str, Any]]:
        if not self.runs_dir.exists():
            return []
        out = []
        for meta_path in self.runs_dir.glob("*/meta.json"):
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            final_path = meta_path.parent / "final_state.json"
            final = json.loads(final_path.read_text(encoding="utf-8")) if final_path.exists() else {}
            out.append(
                {
                    "run_id": meta_path.parent.name,
                    "saved_at_utc": meta.get("saved_at_utc"),
                    "agent_name": meta.get("agent_name"),
                    "scenario_id": meta.get("scenario_id"),
                    "model_name": meta.get("model_name"),
                    "stop_reason": final.get("stop_reason"),
                    "complete": final_path.exists(),
                }
            )
        return sorted(out, key=lambda r: r.get("saved_at_utc") or "", reverse=True)

    def get_run(self, run_id: str) -> dict[str, Any]:
        rdir = self._run_dir(run_id)

        def _json(name: str) -> Any:
            p = rdir / name
            return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

        def _jsonl(name: str) -> list[Any]:
            p = rdir / name
            if not p.exists():
                return []
            return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]

        report_md = rdir / "report.md"
        return {
            "run_id": rdir.name,
            "meta": _json("meta.json"),
            "final_state": _json("final_state.json"),
            "report": _json("report.json"),
            "report_markdown": report_md.read_text(encoding="utf-8") if report_md.exists() else None,
            "llm_calls": _jsonl("llm_calls.jsonl"),
            "events": _jsonl("events.jsonl"),
            "steps": sorted(p.name for p in rdir.glob("step_*.json")),
        }

    # ------------------------------------------------------------------ evidence

    def get_record(self, table: str, event_id: str) -> dict[str, Any]:
        """Raw canonical row behind a citation, with ``raw_payload`` decoded."""
        if table not in CANONICAL_TABLES:
            raise NotFoundError(f"Unknown table {table!r}")
        row = SQLiteBackend(self.db_path, query_timeout_s=self.config.query_timeout_s).get_record(table, event_id)
        if row is None:
            raise NotFoundError(f"No {table} row with id {event_id!r}")
        return _decode_payload(row)

    def find_record(self, event_id: str) -> dict[str, Any]:
        found = SQLiteBackend(self.db_path, query_timeout_s=self.config.query_timeout_s).find_record(event_id)
        if found is None:
            raise NotFoundError(f"No event with id {event_id!r}")
        table, row = found
        return {"table": table, "record": _decode_payload(row)}


def _decode_payload(row: dict[str, Any]) -> dict[str, Any]:
    out = dict(row)
    raw = out.get("raw_payload")
    if isinstance(raw, str):
        try:
            out["raw_payload"] = json.loads(raw)
        except json.JSONDecodeError:
            pass
    return out


def _safe(identifier: str) -> str:
    if not _SAFE_ID.match(identifier or ""):
        raise NotFoundError(f"Invalid identifier {identifier!r}")
    return identifier
