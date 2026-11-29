"""Practical CLI entrypoint for SleuthSOC investigations over SQLite or Sysmon JSONL."""
from __future__ import annotations

import argparse
import logging
from pathlib import Path

from sleuthsoc.agents.base import InvestigationRequest
from sleuthsoc.agents.evidence_agent import EvidenceGroundedAgent
from sleuthsoc.agents.plan_execute import PlanExecuteAgent
from sleuthsoc.agents.react import ReActAgent
from sleuthsoc.config import load_config, validate_live_config
from sleuthsoc.eval.metrics import evaluate_investigation
from sleuthsoc.ingest.pipeline import (
    build_db_from_jsonl,
    build_telemetry_db,
    load_ground_truth,
)
from sleuthsoc.llm.client import create_llm_client
from sleuthsoc.state.models import Budget
from sleuthsoc.tools.audit import AuditLogger
from sleuthsoc.tools.registry import build_default_registry
from sleuthsoc.tools.telemetry import TelemetryToolbox


def configure_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="sleuthsoc",
        description="Run an offline, read-only SleuthSOC cyber threat investigation.",
    )
    parser.add_argument("--config", default="config.json", help="Path to shared config JSON.")
    parser.add_argument(
        "--agent",
        choices=["evidence_grounded", "react", "plan_execute"],
        default="evidence_grounded",
        help="Agent architecture (default: evidence_grounded).",
    )
    parser.add_argument("--db", default=None, help="Override SQLite telemetry database path.")
    parser.add_argument(
        "--ingest-jsonl",
        default=None,
        help="Ingest a Windows Sysmon / OTRF JSONL export into an isolated DB before running.",
    )
    parser.add_argument(
        "--scenario",
        default=None,
        help="Scenario ID with ground truth under data/ground_truth/<scenario>.json.",
    )
    parser.add_argument("--alert", default=None, help="Security alert / investigation objective.")
    parser.add_argument("--start-utc", default=None, help="Optional initial window start (ISO UTC).")
    parser.add_argument("--end-utc", default=None, help="Optional initial window end (ISO UTC).")
    parser.add_argument("--verbose", action="store_true", help="Enable structured debug logging.")
    args = parser.parse_args(argv)

    configure_logging(args.verbose)
    cfg = load_config(args.config)
    validate_live_config(cfg)

    if args.ingest_jsonl:
        src_jsonl = Path(args.ingest_jsonl)
        db_path = Path(cfg.runs_dir) / f"{src_jsonl.stem}.db"
        build_db_from_jsonl(src_jsonl, db_path, scenario_id=src_jsonl.stem)
    else:
        db_path = Path(args.db or cfg.db_path)
        if not db_path.exists():
            build_telemetry_db(db_path=db_path)

    gt = None
    if args.scenario:
        gt_path = Path("data/ground_truth") / f"{args.scenario}.json"
        if gt_path.exists():
            gt = load_ground_truth(gt_path)

    seed_alert = args.alert or (
        gt.seed_alert
        if gt
        else "Investigate anomalous host, authentication, process, DNS, and network telemetry."
    )
    if args.start_utc and args.end_utc:
        time_window = (args.start_utc, args.end_utc)
    elif gt is not None:
        time_window = gt.time_window_utc
    else:
        time_window = None

    inv_id = args.scenario or (Path(args.ingest_jsonl).stem if args.ingest_jsonl else "adhoc")
    audit_logger = AuditLogger()
    toolbox = TelemetryToolbox(
        db_path,
        max_rows_per_query=cfg.max_rows_per_query,
        max_window_hours=cfg.max_window_hours,
        query_timeout_s=cfg.query_timeout_s,
    )
    registry = build_default_registry(toolbox, audit_logger=audit_logger)
    budget = Budget.from_config(cfg)
    llm = create_llm_client(cfg)

    if args.agent == "react":
        agent = ReActAgent(llm=llm, registry=registry, budget=budget, runs_dir=cfg.runs_dir)
    elif args.agent == "plan_execute":
        agent = PlanExecuteAgent(llm=llm, registry=registry, budget=budget, runs_dir=cfg.runs_dir)
    else:
        agent = EvidenceGroundedAgent(
            llm=llm, registry=registry, budget=budget, runs_dir=cfg.runs_dir
        )

    state = agent.run(
        InvestigationRequest(
            investigation_id=inv_id,
            seed_alert=seed_alert,
            time_window=time_window,
            scenario_id=args.scenario or inv_id,
        )
    )

    # Flush audit log inside the generated run folder.
    if state.run_id:
        audit_file = Path(cfg.runs_dir) / state.run_id / "audit.jsonl"
        audit_file.write_text(
            "\n".join(e.model_dump_json() for e in audit_logger.entries) + "\n",
            encoding="utf-8",
        )

    print(state.final_report)
    if state.run_id:
        print(f"\nArtifacts saved under: {Path(cfg.runs_dir) / state.run_id}")

    if gt is not None:
        report = agent.last_report if isinstance(agent, EvidenceGroundedAgent) else None
        graph = agent.last_graph if isinstance(agent, EvidenceGroundedAgent) else None
        metrics = evaluate_investigation(state, gt, report=report, graph=graph)
        print("\n--- Evaluation Metrics ---")
        print(metrics.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
