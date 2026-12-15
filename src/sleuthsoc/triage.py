"""Alert triage pipeline: one alert in, one verified, advisory verdict out.

    alert ─► (SIEM snapshot) ─► context as of alert time ─► prefetch lookups
          ─► agent ─► claim verifier ─► verdict checks ─► case sinks

Everything that runs an investigation goes through :func:`run_investigation`
(CLI, API, poller, evaluation harness), so they share one agent set-up, one
budget, one verdict logic and one audit trail. :class:`TriageEngine` adds what
an alert needs on top: a telemetry snapshot from the SIEM, the context view
cut off at the alert's time, case export, and fail-closed handling.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from sleuthsoc.agents.base import BaseAgent, EventSink, InvestigationRequest, PrefetchCall
from sleuthsoc.agents.evidence_agent import EvidenceGroundedAgent
from sleuthsoc.agents.plan_execute import PlanExecuteAgent
from sleuthsoc.agents.react import ReActAgent
from sleuthsoc.agents.utility import UtilityWeights
from sleuthsoc.cases.sinks import CasePayload, CaseSink
from sleuthsoc.config import Config
from sleuthsoc.context.store import ContextStore
from sleuthsoc.context.tools import ContextToolbox
from sleuthsoc.detection.alerts import Alert
from sleuthsoc.llm.client import create_llm_client
from sleuthsoc.llm.cost import ModelPrice
from sleuthsoc.llm.models import LLMClient
from sleuthsoc.report.json_export import export_report_json
from sleuthsoc.report.renderer import InvestigationReport
from sleuthsoc.report.verdict import Verdict, build_verdict, not_investigated, render_verdict_markdown
from sleuthsoc.state.models import Budget, InvestigationState
from sleuthsoc.tools.audit import AuditLogger
from sleuthsoc.tools.registry import build_default_registry
from sleuthsoc.tools.telemetry import TelemetryToolbox

logger = logging.getLogger("sleuthsoc.triage")

AgentName = Literal["evidence_grounded", "react", "plan_execute"]
AGENT_NAMES: tuple[str, ...] = ("evidence_grounded", "react", "plan_execute")
LLMFactory = Callable[[Config], LLMClient]


def pricing_of(config: Config) -> dict[str, ModelPrice]:
    return {name: ModelPrice(prompt=p.prompt, completion=p.completion) for name, p in config.pricing.items()}


def build_agent(
    config: Config,
    agent: AgentName,
    *,
    db_path: str | Path,
    llm: LLMClient,
    audit_logger: AuditLogger | None = None,
    event_sink: EventSink | None = None,
    runs_dir: str | Path | None = None,
    context: ContextStore | None = None,
    agent_options: dict[str, Any] | None = None,
) -> BaseAgent:
    """Construct an agent with the shared tool registry, budget and run logging."""
    toolbox = TelemetryToolbox(
        db_path,
        max_rows_per_query=config.max_rows_per_query,
        max_window_hours=config.max_window_hours,
        query_timeout_s=config.query_timeout_s,
    )
    registry = build_default_registry(
        toolbox,
        audit_logger=audit_logger or AuditLogger(),
        context=ContextToolbox(context) if context is not None else None,
    )
    kwargs: dict[str, Any] = {
        "llm": llm,
        "registry": registry,
        "budget": Budget.from_config(config),
        "runs_dir": str(runs_dir if runs_dir is not None else config.runs_dir),
        "event_sink": event_sink,
    }
    if agent == "react":
        built: BaseAgent = ReActAgent(**kwargs)
    elif agent == "plan_execute":
        built = PlanExecuteAgent(**kwargs)
    else:
        tuning = config.tuning
        options = {
            "llm_judge": config.llm_judge,
            "weights": UtilityWeights(**tuning.utility_weights),
            "dominance_ratio": tuning.dominance_ratio,
            "context_reliability": tuning.context_reliability,
            **(agent_options or {}),
        }
        built = EvidenceGroundedAgent(**kwargs, **options)
    built.pricing = pricing_of(config)
    return built


def write_audit_log(runs_dir: str | Path, state: InvestigationState, audit_logger: AuditLogger) -> None:
    if not state.run_id:
        return
    path = Path(runs_dir) / state.run_id / "audit.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(e.model_dump_json() + "\n" for e in audit_logger.entries), encoding="utf-8")


def prefetch_calls_for(alert: Alert) -> list[PrefetchCall]:
    """The context lookups every agent gets for an alert, before step 0."""
    calls: list[PrefetchCall] = [PrefetchCall(tool_name="get_runbook", arguments={"rule_id": alert.rule_id})]
    if alert.host_id:
        calls.append(PrefetchCall(tool_name="lookup_asset", arguments={"host_id": alert.host_id}))
    if alert.user_id:
        calls.append(PrefetchCall(tool_name="lookup_identity", arguments={"user_id": alert.user_id}))
    allow_args = {
        k: v
        for k, v in {
            "rule_id": alert.rule_id,
            "host_id": alert.host_id,
            "user_id": alert.user_id,
            "process_name": alert.process_name,
            "command_line": alert.command_line,
            "src_ip": alert.src_ip,
        }.items()
        if v
    }
    calls.append(PrefetchCall(tool_name="check_allowlist", arguments=allow_args))
    similar = {k: v for k, v in {"rule_id": alert.rule_id, "host_id": alert.host_id, "user_id": alert.user_id}.items() if v}
    calls.append(PrefetchCall(tool_name="find_similar_cases", arguments=similar))
    if alert.src_ip:
        calls.append(PrefetchCall(tool_name="lookup_threat_intel", arguments={"indicator": alert.src_ip}))
    return calls


def request_for_alert(alert: Alert, *, use_context: bool, investigation_id: str | None = None) -> InvestigationRequest:
    return InvestigationRequest(
        investigation_id=investigation_id or alert.alert_id,
        seed_alert=alert.seed_alert_text(),
        time_window=alert.investigation_window(),
        scenario_id=alert.scenario_id or alert.alert_id,
        alert=alert.model_dump(mode="json"),
        prefetch=prefetch_calls_for(alert) if use_context else [],
    )


@dataclass
class InvestigationOutcome:
    state: InvestigationState
    verdict: Verdict
    report: InvestigationReport | None
    report_markdown: str
    run_dir: Path | None
    audit_head: str
    llm_logs: list[Any] = field(default_factory=list)
    graph: Any | None = None


def run_investigation(
    config: Config,
    request: InvestigationRequest,
    *,
    db_path: str | Path,
    llm: LLMClient,
    agent: AgentName = "evidence_grounded",
    context: ContextStore | None = None,
    event_sink: EventSink | None = None,
    runs_dir: str | Path | None = None,
    alert_entities: Sequence[str] = (),
    agent_options: dict[str, Any] | None = None,
) -> InvestigationOutcome:
    """Run one investigation and write its run folder, including ``verdict.json``."""
    runs = Path(runs_dir if runs_dir is not None else config.runs_dir)
    audit = AuditLogger()
    built = build_agent(
        config,
        agent,
        db_path=db_path,
        llm=llm,
        audit_logger=audit,
        event_sink=event_sink,
        runs_dir=runs,
        context=context,
        agent_options=agent_options,
    )
    calls_before = len(llm.call_logs)
    state = built.run(request)
    write_audit_log(runs, state, audit)
    run_calls = list(llm.call_logs)[calls_before:]
    report = built.last_report if isinstance(built, EvidenceGroundedAgent) else None
    verdict = build_verdict(
        state,
        alert_id=request.investigation_id,
        report=report,
        llm_logs=run_calls,
        pricing=pricing_of(config),
        alert_entities=alert_entities,
        max_failed_claim_share=config.tuning.max_failed_claim_share,
    )
    verdict.audit_head = audit.head
    run_dir = runs / state.run_id if state.run_id else None
    if run_dir is not None:
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "verdict.json").write_text(verdict.model_dump_json(indent=2), encoding="utf-8")
        if context is not None:
            (run_dir / "context.json").write_text(json.dumps(context.summary(), indent=2), encoding="utf-8")
    return InvestigationOutcome(
        state=state,
        verdict=verdict,
        report=report,
        report_markdown=state.final_report,
        run_dir=run_dir,
        audit_head=audit.head,
        llm_logs=run_calls,
        graph=built.last_graph if isinstance(built, EvidenceGroundedAgent) else None,
    )


@dataclass
class TriageResult:
    alert: Alert
    verdict: Verdict
    run_id: str | None = None
    case_refs: list[str] = field(default_factory=list)
    snapshot: dict[str, Any] | None = None
    error: str | None = None


class TriageEngine:
    """Investigate alerts end to end and publish verdicts. Never raises for one bad alert."""

    def __init__(
        self,
        config: Config,
        *,
        llm_factory: LLMFactory | None = None,
        context: ContextStore | None = None,
        sinks: Sequence[CaseSink] = (),
        fetcher: Any | None = None,
        db_path: str | Path | None = None,
        agent: AgentName = "evidence_grounded",
        use_context: bool = True,
        runs_dir: str | Path | None = None,
        cases_dir: str | Path | None = None,
        agent_options: dict[str, Any] | None = None,
    ) -> None:
        self.config = config
        self.llm_factory = llm_factory or create_llm_client
        self.context = context
        self.sinks = list(sinks)
        self.fetcher = fetcher
        self.db_path = Path(db_path or config.db_path)
        self.agent = agent
        self.use_context = use_context and context is not None
        self.runs_dir = Path(runs_dir or config.runs_dir)
        self.cases_dir = Path(cases_dir or config.cases_dir)
        self.agent_options = agent_options

    def triage(self, alert: Alert, *, event_sink: EventSink | None = None) -> TriageResult:
        snapshot: dict[str, Any] | None = None
        try:
            db_path = self.db_path
            if self.fetcher is not None:
                from sleuthsoc.siem.snapshot import build_case_snapshot

                manifest = build_case_snapshot(alert, self.fetcher, self.cases_dir / alert.alert_id)
                snapshot = manifest.model_dump(mode="json")
                db_path = Path(manifest.db_path)
            if not Path(db_path).exists():
                raise FileNotFoundError(f"Telemetry database {db_path} does not exist")
            ctx = self.context.view(alert.timestamp_utc) if (self.use_context and self.context) else None
            request = request_for_alert(alert, use_context=self.use_context)
            outcome = run_investigation(
                self.config,
                request,
                db_path=db_path,
                llm=self.llm_factory(self.config),
                agent=self.agent,
                context=ctx,
                event_sink=event_sink,
                runs_dir=self.runs_dir,
                alert_entities=alert.entity_keys(),
                agent_options=self.agent_options,
            )
            verdict = outcome.verdict
            if snapshot and snapshot.get("truncated"):
                verdict.gaps.append(
                    f"The telemetry snapshot hit its cap of {snapshot['max_events']} events; activity may be missing."
                )
                verdict.escalate = True
            result = TriageResult(alert=alert, verdict=verdict, run_id=outcome.state.run_id, snapshot=snapshot)
            payload = CasePayload(
                alert=alert.model_dump(mode="json"),
                verdict=verdict,
                report_markdown=outcome.report_markdown,
                report=json.loads(export_report_json(outcome.report)) if outcome.report else None,
            )
        except Exception as exc:  # fail closed: a human gets the alert untouched
            logger.exception("Triage failed for %s", alert.alert_id)
            verdict = not_investigated(alert_id=alert.alert_id, error=f"{type(exc).__name__}: {exc}")
            result = TriageResult(alert=alert, verdict=verdict, snapshot=snapshot, error=verdict.error)
            payload = CasePayload(alert=alert.model_dump(mode="json"), verdict=verdict)
        for sink in self.sinks:
            try:
                result.case_refs.append(sink.publish(payload))
            except Exception as exc:  # one broken sink must not hide the verdict from the others
                logger.exception("Case sink %s failed for %s", sink.name, alert.alert_id)
                result.case_refs.append(f"{sink.name}: FAILED ({exc})")
        return result


def verdict_summary_line(result: TriageResult) -> str:
    v = result.verdict
    return (
        f"{result.alert.alert_id} [{result.alert.rule_title}] -> {v.disposition} "
        f"({v.confidence}{', escalate' if v.escalate else ''})"
    )


__all__ = [
    "AGENT_NAMES",
    "InvestigationOutcome",
    "TriageEngine",
    "TriageResult",
    "build_agent",
    "prefetch_calls_for",
    "render_verdict_markdown",
    "request_for_alert",
    "run_investigation",
    "verdict_summary_line",
    "write_audit_log",
]
