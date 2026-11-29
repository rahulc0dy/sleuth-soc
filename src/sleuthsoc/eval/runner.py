"""Reproducible benchmark runner for multi-agent and ablation comparisons."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sleuthsoc.agents.base import BaseAgent, InvestigationRequest
from sleuthsoc.agents.evidence_agent import EvidenceGroundedAgent
from sleuthsoc.eval.metrics import (
    InvestigationMetrics,
    aggregate_trials,
    evaluate_investigation,
)
from sleuthsoc.ingest.models import GroundTruthScenario

AgentFactory = Callable[[], BaseAgent]


class BenchmarkRunner:
    """Runs multiple agents across scenarios and trials, summarizing quality and cost."""

    def __init__(self, agent_factories: dict[str, AgentFactory]) -> None:
        self.agent_factories = dict(agent_factories)

    def run_benchmark(
        self,
        scenarios: list[GroundTruthScenario],
        *,
        trials: int = 1,
    ) -> dict[str, Any]:
        """Execute all configured agents across scenarios for `trials` repetitions."""
        all_metrics: list[InvestigationMetrics] = []
        grouped: dict[tuple[str, str], list[InvestigationMetrics]] = {}

        for scenario in scenarios:
            for agent_label, factory in self.agent_factories.items():
                for trial in range(1, trials + 1):
                    agent = factory()
                    req = InvestigationRequest(
                        investigation_id=f"{scenario.scenario_id}__{agent_label}__t{trial}",
                        seed_alert=scenario.seed_alert,
                        time_window=scenario.time_window_utc,
                        scenario_id=scenario.scenario_id,
                    )
                    state = agent.run(req)
                    report = (
                        agent.last_report
                        if isinstance(agent, EvidenceGroundedAgent)
                        else None
                    )
                    graph = (
                        agent.last_graph
                        if isinstance(agent, EvidenceGroundedAgent)
                        else None
                    )
                    metrics = evaluate_investigation(
                        state,
                        scenario,
                        report=report,
                        graph=graph,
                    )
                    # Override label so ablations (e.g. evidence_no_verifier) stay distinct.
                    metrics = metrics.model_copy(update={"agent_name": agent_label})
                    all_metrics.append(metrics)
                    grouped.setdefault((scenario.scenario_id, agent_label), []).append(metrics)

        summaries = {
            f"{sid}::{aname}": aggregate_trials(ms)
            for (sid, aname), ms in grouped.items()
        }
        return {
            "runs": [m.model_dump(mode="json") for m in all_metrics],
            "summaries": summaries,
            "markdown_table": format_summary_table(summaries),
        }


def format_summary_table(summaries: dict[str, dict[str, Any]]) -> str:
    """Render aggregated benchmark metrics as a concise Markdown table."""
    header = (
        "| Scenario | Agent | Event P | Event R | Ev Cov | Claim Prov | Calls | Tokens |\n"
        "|---|---|---:|---:|---:|---:|---:|---:|"
    )
    rows = [header]
    for key, s in sorted(summaries.items()):
        sid, aname = key.split("::", 1)
        rows.append(
            f"| `{sid}` | `{aname}` "
            f"| {s['event_precision']['mean']:.2f} "
            f"| {s['event_recall']['mean']:.2f} "
            f"| {s['evidence_coverage']['mean']:.2f} "
            f"| {s['claim_provenance_rate']['mean']:.2f} "
            f"| {s['tool_calls']['mean']:.1f} "
            f"| {s['total_tokens']['mean']:.0f} |"
        )
    return "\n".join(rows)
