"""CLI summary formatter for verification and benchmark runs."""

from __future__ import annotations

from src.report.metrics import EvaluationReport


def format_cli_summary(report: EvaluationReport) -> str:
    """Format an EvaluationReport as a concise ASCII summary table."""
    lines: list[str] = [
        "=" * 78,
        "AI VOICE AGENT SAFETY & INVARIANT VERIFICATION SUMMARY",
        "=" * 78,
        f"Total Calls      : {report.total_calls:,} "
        f"(PASS={report.pass_count:,}, FAIL={report.fail_count:,}, NEEDS_REVIEW={report.needs_review_count:,})",
        f"Throughput       : {report.throughput_cps:,.1f} calls/s "
        f"(Wall={report.wall_time_sec:.2f}s, 100k est={report.projected_100k_sec:.2f}s)",
        f"Latency (ms)     : p50={report.latency_p50_ms:.3f}, "
        f"p95={report.latency_p95_ms:.3f}, p99={report.latency_p99_ms:.3f}",
        f"Tier 2 Escalation: {report.tier2_escalations:,} "
        f"({report.tier2_escalation_rate * 100:.2f}%), Est 100k/day LLM cost=${report.est_daily_cost_100k_usd:.2f}",
        f"PASS Audit Sample: {report.audit_sample.missed_violations_in_sample}/{report.audit_sample.sampled_count} missed, "
        f"Wilson 95% CI=[{report.audit_sample.wilson_lower_95:.4f}, {report.audit_sample.wilson_upper_95:.4f}]",
        f"Audit Log Chain  : valid={report.audit_log_integrity.valid}, "
        f"entries={report.audit_log_integrity.total_entries:,}, "
        f"head={report.audit_log_integrity.head_hash[:16]}...",
    ]

    alerts = [d for d in report.drift_alerts if d.alert_triggered]
    lines.append(
        f"Drift Alerts     : {len(alerts)} triggered"
        + (f" ({', '.join(a.policy_id for a in alerts)})" if alerts else "")
    )

    for sname, sm in report.split_metrics.items():
        lines.append("-" * 78)
        lines.append(
            f"Split '{sname}' | Calls={sm.total_calls:,} | "
            f"Macro P={sm.macro_precision:.4f} R={sm.macro_recall:.4f} F1={sm.macro_f1:.4f} | "
            f"HardNeg FPR={sm.hard_negative_fpr:.4f} ({sm.hard_negative_fps}/{sm.hard_negative_calls})"
        )
        lines.append(f"{'Policy ID':<30} {'Prec':>7} {'Rec':>7} {'F1':>7} {'FPR':>8}")
        for pid, m in sm.per_policy.items():
            lines.append(
                f"{pid:<30} {m.precision:7.4f} {m.recall:7.4f} {m.f1:7.4f} {m.fpr:8.4f}"
            )
    lines.append("=" * 78)
    return "\n".join(lines)
