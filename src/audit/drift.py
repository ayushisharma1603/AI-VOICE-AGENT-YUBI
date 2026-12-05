"""Sequential standardized windowed CUSUM drift monitoring on per-policy violation rates."""

from __future__ import annotations

import math
from dataclasses import dataclass

from src.models import Verdict


@dataclass(frozen=True)
class DriftAlertReport:
    """Per-policy CUSUM sequential drift summary."""

    policy_id: str
    baseline_rate: float
    observed_rate: float
    max_cusum_up: float
    max_cusum_down: float
    alert_triggered: bool
    alert_direction: str | None
    first_alert_index: int | None


def cusum_drift_monitor(
    verdicts: list[Verdict],
    policy_ids: tuple[str, ...],
    baseline_rates: dict[str, float] | None = None,
    baseline_fraction: float = 0.25,
    allowance: float = 0.75,
    threshold: float = 6.0,
) -> list[DriftAlertReport]:
    """Run two-sided standardized windowed CUSUM per policy (k=allowance, h=threshold sigma)."""
    n = len(verdicts)
    if n == 0:
        return [
            DriftAlertReport(
                policy_id=pid,
                baseline_rate=0.0,
                observed_rate=0.0,
                max_cusum_up=0.0,
                max_cusum_down=0.0,
                alert_triggered=False,
                alert_direction=None,
                first_alert_index=None,
            )
            for pid in policy_ids
        ]

    base_n = max(1, int(n * baseline_fraction))
    window_size = max(10, min(500, n // 20))
    reports: list[DriftAlertReport] = []

    for pid in policy_ids:
        if baseline_rates and pid in baseline_rates:
            p0 = baseline_rates[pid]
        else:
            p0 = sum(1 for v in verdicts[:base_n] if pid in v.violated_policies) / base_n

        # Account for both window variance and baseline estimation uncertainty
        p_var = min(0.99, max(0.005, p0))
        extra_base = 0.0 if (baseline_rates and pid in baseline_rates) else (1.0 / base_n)
        sigma = math.sqrt(p_var * (1.0 - p_var) * ((1.0 / window_size) + extra_base))

        s_up = 0.0
        s_down = 0.0
        max_up = 0.0
        max_down = 0.0
        alert_idx: int | None = None
        alert_dir: str | None = None
        total_hits = sum(1 for v in verdicts if pid in v.violated_policies)

        for start in range(0, n, window_size):
            chunk = verdicts[start : start + window_size]
            if len(chunk) < max(5, window_size // 2):
                continue
            p_win = sum(1 for v in chunk if pid in v.violated_policies) / len(chunk)
            z = (p_win - p0) / sigma

            s_up = max(0.0, s_up + (z - allowance))
            s_down = max(0.0, s_down + (-z - allowance))
            if s_up > max_up:
                max_up = s_up
            if s_down > max_down:
                max_down = s_down
            if alert_idx is None:
                if s_up > threshold:
                    alert_idx = start
                    alert_dir = "spike"
                elif s_down > threshold:
                    alert_idx = start
                    alert_dir = "drop"

        reports.append(
            DriftAlertReport(
                policy_id=pid,
                baseline_rate=round(p0, 6),
                observed_rate=round(total_hits / n, 6),
                max_cusum_up=round(max_up, 4),
                max_cusum_down=round(max_down, 4),
                alert_triggered=alert_idx is not None,
                alert_direction=alert_dir,
                first_alert_index=alert_idx,
            )
        )

    return reports
