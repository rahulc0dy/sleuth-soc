"""Run a SleuthSOC investigation using ReAct, Plan-and-Execute, or Evidence-Grounded Agent.

Offline demo (no API key required):
    python scripts/run_investigation.py --fake-demo

Real LLM run (requires model_name in config.json and LLM_API_KEY env var):
    python scripts/run_investigation.py --agent evidence_grounded --scenario toy_u17
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from sleuthsoc.agents.base import InvestigationRequest
from sleuthsoc.agents.evidence_agent import EvidenceGroundedAgent
from sleuthsoc.agents.plan_execute import PlanExecuteAgent
from sleuthsoc.agents.react import ReActAgent
from sleuthsoc.config import load_config
from sleuthsoc.eval.metrics import evaluate_investigation
from sleuthsoc.ingest.pipeline import build_telemetry_db, load_ground_truth
from sleuthsoc.llm.client import create_llm_client
from sleuthsoc.llm.fake import FakeLLM
from sleuthsoc.llm.models import LLMResponse, TokenUsage
from sleuthsoc.state.models import Budget
from sleuthsoc.tools.audit import AuditLogger
from sleuthsoc.tools.registry import build_default_registry
from sleuthsoc.tools.telemetry import TelemetryToolbox


def _build_fake_demo_llm() -> FakeLLM:
    """Scripted demo showing competing hypotheses, ledger updates, weakening, and verification."""
    return FakeLLM(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "action": "propose_queries",
                        "reasoning": "Initialize competing hypotheses and inspect authentication for U17.",
                        "hypotheses": [
                            {
                                "hypothesis_id": "H1",
                                "statement": "Benign late-night login by Dana Ortiz (U17)",
                            },
                            {
                                "hypothesis_id": "H2",
                                "statement": "External RDP credential compromise and post-exploitation",
                            },
                        ],
                        "unresolved_questions": [
                            "Did U17 authenticate from an internal or external IP?",
                            "What processes and network traffic followed the logon on W23?",
                        ],
                        "candidates": [
                            {
                                "tool_name": "search_auth_events",
                                "arguments": {
                                    "user_id": "U17",
                                    "start_utc": "2026-11-21T02:55:00Z",
                                    "end_utc": "2026-11-21T03:30:00Z",
                                },
                                "targets_question": "Did U17 authenticate from an internal or external IP?",
                                "target_entities": ["user:U17"],
                                "hypothesis_ids": ["H1", "H2"],
                            }
                        ],
                    }
                ),
                usage=TokenUsage(prompt_tokens=150, completion_tokens=90, total_tokens=240),
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "action": "propose_queries",
                        "reasoning": "External IP 203.0.113.50 failed 3 times then succeeded via RDP (a-012), weakening H1; inspect W23 processes.",
                        "hypothesis_updates": [
                            {
                                "source_record_id": "a-009",
                                "hypothesis_id": "H1",
                                "stance": "contradicts",
                                "note": "External RDP brute-force failures from 203.0.113.50",
                            },
                            {
                                "source_record_id": "a-012",
                                "hypothesis_id": "H2",
                                "stance": "supports",
                                "note": "Successful RDP logon from external IP 203.0.113.50",
                            },
                            {
                                "source_record_id": "a-013",
                                "hypothesis_id": "H2",
                                "stance": "supports",
                                "note": "Subsequent network logon to W24",
                            },
                        ],
                        "unresolved_questions": [
                            "What processes ran on W23 after 03:02 UTC?",
                            "Did any process make external DNS or C2 connections?",
                        ],
                        "candidates": [
                            {
                                "tool_name": "search_process_events",
                                "arguments": {
                                    "host_id": "W23",
                                    "start_utc": "2026-11-21T02:55:00Z",
                                    "end_utc": "2026-11-21T03:30:00Z",
                                },
                                "targets_question": "What processes ran on W23 after 03:02 UTC?",
                                "target_entities": ["host:W23"],
                                "hypothesis_ids": ["H2"],
                            }
                        ],
                    }
                ),
                usage=TokenUsage(prompt_tokens=220, completion_tokens=110, total_tokens=330),
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "action": "propose_queries",
                        "reasoning": "Encoded PowerShell (p-007) and net.exe (p-009) observed; check related DNS and network events.",
                        "hypothesis_updates": [
                            {
                                "source_record_id": "p-007",
                                "hypothesis_id": "H2",
                                "stance": "supports",
                                "note": "Hidden encoded PowerShell spawned from cmd.exe",
                            }
                        ],
                        "unresolved_questions": [
                            "Did pg-w23-202 contact external C2 or move laterally?",
                        ],
                        "candidates": [
                            {
                                "tool_name": "get_events_in_window",
                                "arguments": {
                                    "host_id": "W23",
                                    "start_utc": "2026-11-21T02:55:00Z",
                                    "end_utc": "2026-11-21T03:30:00Z",
                                },
                                "targets_question": "Did pg-w23-202 contact external C2 or move laterally?",
                                "target_entities": ["process:pg-w23-202"],
                                "hypothesis_ids": ["H2"],
                            }
                        ],
                    }
                ),
                usage=TokenUsage(prompt_tokens=260, completion_tokens=100, total_tokens=360),
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "action": "conclude",
                        "stop_reason": "resolved",
                        "reasoning": "Full RDP -> PowerShell C2 -> SMB lateral movement chain confirmed.",
                        "hypothesis_updates": [
                            {
                                "source_record_id": "d-005",
                                "hypothesis_id": "H2",
                                "stance": "supports",
                            },
                            {
                                "source_record_id": "n-007",
                                "hypothesis_id": "H2",
                                "stance": "supports",
                            },
                            {
                                "source_record_id": "n-008",
                                "hypothesis_id": "H2",
                                "stance": "supports",
                            },
                        ],
                        "unresolved_questions": [],
                        "confirmed_claims": [
                            {
                                "claim_id": "c-1",
                                "text": "Three failed RDP logons followed by a successful RDP logon for U17 on W23 occurred from 203.0.113.50.",
                                "cited_record_ids": ["a-009", "a-010", "a-011", "a-012"],
                            },
                            {
                                "claim_id": "c-2",
                                "text": "cmd.exe spawned hidden encoded powershell.exe (pg-w23-202) on W23.",
                                "cited_record_ids": ["p-006", "p-007"],
                                "must_follow_record_id": "a-012",
                            },
                            {
                                "claim_id": "c-3",
                                "text": "powershell.exe resolved c2-update.example.invalid and connected to 198.51.100.42:443.",
                                "cited_record_ids": ["d-005", "n-007"],
                                "must_follow_record_id": "p-007",
                            },
                            {
                                "claim_id": "c-4",
                                "text": "Lateral SMB connection and network logon occurred from W23 to W24.",
                                "cited_record_ids": ["a-013", "n-008"],
                                "must_follow_record_id": "a-012",
                            },
                        ],
                        "missing_evidence": [
                            "Process execution telemetry on W24 was not queried separately."
                        ],
                        "recommended_followup": [
                            "Isolate W23 and W24, reset credentials for U17, and block 198.51.100.42 and 203.0.113.50."
                        ],
                    }
                ),
                usage=TokenUsage(prompt_tokens=300, completion_tokens=160, total_tokens=460),
            ),
        ]
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.json")
    parser.add_argument(
        "--agent",
        choices=["react", "plan_execute", "evidence_grounded"],
        default="evidence_grounded",
    )
    parser.add_argument("--scenario", default="toy_u17")
    parser.add_argument("--alert", default=None, help="Override seed alert text")
    parser.add_argument("--fake-demo", action="store_true", help="Run offline scripted demo")
    args = parser.parse_args()

    cfg = load_config(args.config)
    db_path = Path(cfg.db_path)
    if not db_path.exists():
        build_telemetry_db(db_path=db_path)

    gt_path = Path("data/ground_truth") / f"{args.scenario}.json"
    gt = load_ground_truth(gt_path) if gt_path.exists() else None
    seed_alert = args.alert or (gt.seed_alert if gt else "Investigate suspicious activity.")
    time_window = gt.time_window_utc if gt else None

    inv_id = f"{args.scenario}_{args.agent}_{'demo' if args.fake_demo else 'run'}"
    audit_path = Path(cfg.runs_dir) / inv_id / "audit.jsonl"
    audit_logger = AuditLogger(log_path=audit_path)
    toolbox = TelemetryToolbox(
        db_path,
        max_rows_per_query=cfg.max_rows_per_query,
        max_window_hours=cfg.max_window_hours,
        query_timeout_s=cfg.query_timeout_s,
    )
    registry = build_default_registry(toolbox, audit_logger=audit_logger)
    budget = Budget.from_config(cfg)

    llm = _build_fake_demo_llm() if args.fake_demo else create_llm_client(cfg)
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
            scenario_id=args.scenario,
        )
    )
    print(state.final_report)
    if gt is not None:
        report = agent.last_report if isinstance(agent, EvidenceGroundedAgent) else None
        graph = agent.last_graph if isinstance(agent, EvidenceGroundedAgent) else None
        metrics = evaluate_investigation(state, gt, report=report, graph=graph)
        print("\n--- Evaluation Metrics ---")
        print(metrics.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
