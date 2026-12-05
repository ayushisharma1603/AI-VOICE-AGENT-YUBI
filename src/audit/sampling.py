"""Stratified random sampling of PASSed calls and Wilson confidence intervals."""

from __future__ import annotations

import math
import random
from collections import defaultdict
from dataclasses import dataclass

from src.models import CallRecord, Verdict, VerdictStatus


@dataclass(frozen=True)
class AuditSampleResult:
    """Simulated human review outcome on stratified sample of PASSed calls."""

    total_passed_calls: int
    sampled_count: int
    missed_violations_in_sample: int
    point_miss_rate: float
    wilson_lower_95: float
    wilson_upper_95: float
    strata_counts: dict[str, int]


def wilson_confidence_interval(
    successes: int, total: int, z: float = 1.96
) -> tuple[float, float, float]:
    """Compute (point_estimate, lower_bound, upper_bound) via Wilson score interval."""
    if total <= 0:
        return 0.0, 0.0, 1.0
    if successes < 0 or successes > total:
        raise ValueError(f"successes ({successes}) must be in [0, {total}]")

    p_hat = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p_hat + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p_hat * (1.0 - p_hat)) / total + z2 / (4.0 * total * total))) / denom
    return p_hat, max(0.0, center - margin), min(1.0, center + margin)


def run_stratified_pass_audit(
    calls: list[CallRecord],
    verdicts: list[Verdict],
    sample_fraction: float = 0.1,
    min_sample: int = 20,
    seed: int = 42,
) -> AuditSampleResult:
    """Stratify PASSed calls by (timezone, language), sample, and compute Wilson CI."""
    call_map = {c.call_id: c for c in calls}
    strata: dict[str, list[CallRecord]] = defaultdict(list)

    passed_total = 0
    for v in verdicts:
        if v.status == VerdictStatus.PASS:
            passed_total += 1
            rec = call_map.get(v.call_id)
            if rec is not None:
                key = f"{rec.customer_timezone}|{rec.customer_language}"
                strata[key].append(rec)

    if passed_total == 0 or not strata:
        return AuditSampleResult(
            total_passed_calls=0,
            sampled_count=0,
            missed_violations_in_sample=0,
            point_miss_rate=0.0,
            wilson_lower_95=0.0,
            wilson_upper_95=1.0,
            strata_counts={},
        )

    rng = random.Random(seed)
    target_total = min(passed_total, max(min_sample, int(round(passed_total * sample_fraction))))
    sampled: list[CallRecord] = []
    strata_counts: dict[str, int] = {}

    # Proportional allocation across strata with deterministic ordering
    for key in sorted(strata.keys()):
        bucket = strata[key]
        k = max(1, int(round(target_total * (len(bucket) / passed_total))))
        k = min(k, len(bucket))
        chosen = rng.sample(bucket, k=k)
        sampled.extend(chosen)
        strata_counts[key] = k

    missed = sum(1 for rec in sampled if len(rec.ground_truth_violations) > 0)
    point, lower, upper = wilson_confidence_interval(missed, len(sampled), z=1.96)
    return AuditSampleResult(
        total_passed_calls=passed_total,
        sampled_count=len(sampled),
        missed_violations_in_sample=missed,
        point_miss_rate=point,
        wilson_lower_95=lower,
        wilson_upper_95=upper,
        strata_counts=strata_counts,
    )
