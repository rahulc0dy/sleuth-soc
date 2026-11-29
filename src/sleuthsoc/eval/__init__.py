"""Evaluation metrics, fault injection, and reproducible benchmark runner."""
from sleuthsoc.eval.faults import (
    FaultInjectingRegistry,
    inject_duplicate_and_noise_events,
    inject_missing_data,
    inject_prompt_injection_telemetry,
)
from sleuthsoc.eval.metrics import (
    InvestigationMetrics,
    PrecisionRecallF1,
    aggregate_trials,
    evaluate_investigation,
    extract_cited_record_ids,
    precision_recall_f1,
)
from sleuthsoc.eval.runner import BenchmarkRunner, format_summary_table

__all__ = [
    "BenchmarkRunner",
    "FaultInjectingRegistry",
    "InvestigationMetrics",
    "PrecisionRecallF1",
    "aggregate_trials",
    "evaluate_investigation",
    "extract_cited_record_ids",
    "format_summary_table",
    "inject_duplicate_and_noise_events",
    "inject_missing_data",
    "inject_prompt_injection_telemetry",
    "precision_recall_f1",
]
