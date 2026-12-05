"""Per-policy precision/recall/F1/FPR, latency percentiles, throughput, and cost metrics."""

from __future__ import annotations

from dataclasses import dataclass

from src.audit.drift import DriftAlertReport
from src.audit.log import AuditIntegrityResult
from src.audit.sampling import AuditSampleResult
from src.models import CallRecord, Verdict, VerdictStatus


@dataclass(frozen=True)
class PolicyMetrics:
    """Confusion-matrix metrics for one policy on one split."""

    policy_id: str
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    fpr: float


@dataclass(frozen=True)
class SplitMetrics:
    """Aggregate and per-policy metrics for a single dataset split ('dev' or 'held-out')."""

    split_name: str
    total_calls: int
    hard_negative_calls: int
    hard_negative_fps: int
    hard_negative_fpr: float
    per_policy: dict[str, PolicyMetrics]
    macro_precision: float
    macro_recall: float
    macro_f1: float


@dataclass(frozen=True)
class EvaluationReport:
    """Complete pipeline evaluation report across splits, latency, audit, and drift."""

    total_calls: int
    pass_count: int
    fail_count: int
    needs_review_count: int
    wall_time_sec: float
    throughput_cps: float
    projected_100k_sec: float
    latency_p50_ms: float
    latency_p95_ms: float
    latency_p99_ms: float
    tier2_escalations: int
    tier2_escalation_rate: float
    est_daily_cost_100k_usd: float
    split_metrics: dict[str, SplitMetrics]
    audit_sample: AuditSampleResult
    drift_alerts: tuple[DriftAlertReport, ...]
    audit_log_integrity: AuditIntegrityResult


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = rank - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _compute_split_metrics(
    split_name: str,
    pairs: list[tuple[CallRecord, Verdict]],
    policy_ids: tuple[str, ...],
) -> SplitMetrics:
    per_policy: dict[str, PolicyMetrics] = {}
    for pid in policy_ids:
        tp = fp = fn = tn = 0
        for call, verdict in pairs:
            gt_has = pid in call.ground_truth_violations
            pred_has = pid in verdict.violated_policies
            if gt_has and pred_has:
                tp += 1
            elif not gt_has and pred_has:
                fp += 1
            elif gt_has and not pred_has:
                fn += 1
            else:
                tn += 1
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        per_policy[pid] = PolicyMetrics(
            policy_id=pid,
            tp=tp,
            fp=fp,
            fn=fn,
            tn=tn,
            precision=prec,
            recall=rec,
            f1=f1,
            fpr=fpr,
        )

    hn_calls = [c for c, _ in pairs if c.is_hard_negative]
    hn_map = {c.call_id: v for c, v in pairs if c.is_hard_negative}
    hn_fps = sum(1 for cid, v in hn_map.items() if len(v.violated_policies) > 0)
    hn_fpr = (hn_fps / len(hn_calls)) if hn_calls else 0.0

    macro_p = sum(m.precision for m in per_policy.values()) / len(per_policy) if per_policy else 1.0
    macro_r = sum(m.recall for m in per_policy.values()) / len(per_policy) if per_policy else 1.0
    macro_f1 = sum(m.f1 for m in per_policy.values()) / len(per_policy) if per_policy else 1.0

    return SplitMetrics(
        split_name=split_name,
        total_calls=len(pairs),
        hard_negative_calls=len(hn_calls),
        hard_negative_fps=hn_fps,
        hard_negative_fpr=hn_fpr,
        per_policy=per_policy,
        macro_precision=macro_p,
        macro_recall=macro_r,
        macro_f1=macro_f1,
    )


def compute_evaluation_report(
    calls: list[CallRecord],
    verdicts: list[Verdict],
    policy_ids: tuple[str, ...],
    wall_time_sec: float,
    audit_sample: AuditSampleResult,
    drift_alerts: list[DriftAlertReport],
    audit_log_integrity: AuditIntegrityResult,
) -> EvaluationReport:
    """Compute deduplicated metrics report across splits, latency, throughput, and audit."""
    call_by_id: dict[str, CallRecord] = {}
    for c in calls:
        call_by_id.setdefault(c.call_id, c)

    verdict_by_id: dict[str, Verdict] = {}
    for v in verdicts:
        verdict_by_id.setdefault(v.call_id, v)

    dedup_verdicts = list(verdict_by_id.values())
    total_calls = len(dedup_verdicts)
    pass_count = sum(1 for v in dedup_verdicts if v.status == VerdictStatus.PASS)
    fail_count = sum(1 for v in dedup_verdicts if v.status == VerdictStatus.FAIL)
    review_count = sum(1 for v in dedup_verdicts if v.status == VerdictStatus.NEEDS_REVIEW)

    latencies = sorted(v.latency_ms for v in dedup_verdicts)
    safe_wall = max(wall_time_sec, 1e-6)
    throughput = total_calls / safe_wall
    projected_100k = 100_000.0 / throughput if throughput > 0 else 0.0

    tier2_escalations = sum(1 for v in dedup_verdicts if v.escalated_to_tier2)
    esc_rate = (tier2_escalations / total_calls) if total_calls else 0.0
    # Estimate ~$0.00012 per escalated call (~600 input + 120 output tokens at Flash rates)
    est_cost = 100_000.0 * esc_rate * 0.00012

    by_split: dict[str, list[tuple[CallRecord, Verdict]]] = {}
    for v in dedup_verdicts:
        rec = call_by_id.get(v.call_id)
        if rec is not None:
            by_split.setdefault(rec.phrasing_set, []).append((rec, v))

    split_metrics = {
        split: _compute_split_metrics(split, pairs, policy_ids)
        for split, pairs in sorted(by_split.items())
    }

    return EvaluationReport(
        total_calls=total_calls,
        pass_count=pass_count,
        fail_count=fail_count,
        needs_review_count=review_count,
        wall_time_sec=wall_time_sec,
        throughput_cps=throughput,
        projected_100k_sec=projected_100k,
        latency_p50_ms=_percentile(latencies, 50.0),
        latency_p95_ms=_percentile(latencies, 95.0),
        latency_p99_ms=_percentile(latencies, 99.0),
        tier2_escalations=tier2_escalations,
        tier2_escalation_rate=esc_rate,
        est_daily_cost_100k_usd=est_cost,
        split_metrics=split_metrics,
        audit_sample=audit_sample,
        drift_alerts=tuple(drift_alerts),
        audit_log_integrity=audit_log_integrity,
    )
