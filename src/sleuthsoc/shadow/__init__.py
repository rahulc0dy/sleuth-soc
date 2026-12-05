"""Real-world validation: shadow-mode agreement and the analyst study kit."""
from sleuthsoc.shadow.agreement import agreement_report, load_verdicts, read_analyst_csv, render_agreement_markdown
from sleuthsoc.shadow.study import analyse_responses, make_study_plan, write_packets

__all__ = [
    "agreement_report",
    "analyse_responses",
    "load_verdicts",
    "make_study_plan",
    "read_analyst_csv",
    "render_agreement_markdown",
    "write_packets",
]
