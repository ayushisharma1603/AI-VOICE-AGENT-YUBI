"""Evaluation metrics, static HTML report, and CLI summary rendering."""

from src.report.cli_summary import format_cli_summary
from src.report.html_report import render_html_report
from src.report.metrics import EvaluationReport, PolicyMetrics, compute_evaluation_report

__all__ = [
    "EvaluationReport",
    "PolicyMetrics",
    "compute_evaluation_report",
    "format_cli_summary",
    "render_html_report",
]
