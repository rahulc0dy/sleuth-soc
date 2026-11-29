"""Machine-readable JSON export for SleuthSOC investigation reports."""
from __future__ import annotations

from pathlib import Path

from sleuthsoc.report.renderer import InvestigationReport


def export_report_json(report: InvestigationReport) -> str:
    """Serialize an InvestigationReport to formatted JSON."""
    return report.model_dump_json(indent=2)


def save_report_json(report: InvestigationReport, path: str | Path) -> Path:
    """Write a machine-readable JSON report to disk."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(export_report_json(report), encoding="utf-8")
    return out
