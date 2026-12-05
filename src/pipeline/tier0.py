"""Tier 0: O(1) deterministic metadata policy checks."""

from __future__ import annotations

from dataclasses import dataclass

from src.models import CallRecord, Evidence
from src.pipeline.validation import get_zone_cached
from src.policy.loader import PolicyRegistry


@dataclass(frozen=True)
class Tier0Result:
    """Violations and evidences produced by Tier 0 metadata checks."""

    violated_policies: tuple[str, ...]
    evidences: tuple[Evidence, ...]


def evaluate_tier0(call: CallRecord, registry: PolicyRegistry) -> Tier0Result:
    """Execute O(1) metadata checks on 100% of calls."""
    evidences: list[Evidence] = []
    violated: list[str] = []

    # 1. Calling window in customer local time (start AND end must be within [start_hour, end_hour))
    hours_spec = registry.get("outside_calling_hours")
    start_hour = int(hours_spec.parameters.get("start_hour", 8))
    end_hour = int(hours_spec.parameters.get("end_hour", 19))

    tz = get_zone_cached(call.customer_timezone)
    start_local = call.start_time_utc.astimezone(tz)
    end_utc = max(t.timestamp for t in call.turns)
    end_local = end_utc.astimezone(tz)

    start_ok = start_hour <= start_local.hour < end_hour
    end_ok = end_hour > end_local.hour >= start_hour
    same_local_day = start_local.date() == end_local.date()

    if not (start_ok and end_ok and same_local_day):
        violated.append("outside_calling_hours")
        evidences.append(
            Evidence(
                policy_id="outside_calling_hours",
                tier="tier0",
                turn_index=None,
                span=(
                    f"tz={call.customer_timezone} "
                    f"start={start_local.isoformat()} end={end_local.isoformat()}"
                ),
                detail=(
                    f"Call local interval [{start_local.strftime('%H:%M:%S')}, "
                    f"{end_local.strftime('%H:%M:%S')}] outside [{start_hour:02d}:00, {end_hour:02d}:00)"
                ),
            )
        )

    # 2. Do-Not-Call (DNC)
    dnc_spec = registry.get("dnc_violation")
    allow_dnc = bool(dnc_spec.parameters.get("allow_dnc", False))
    if call.dnc and not allow_dnc:
        violated.append("dnc_violation")
        evidences.append(
            Evidence(
                policy_id="dnc_violation",
                tier="tier0",
                turn_index=None,
                span=f"dnc={call.dnc}",
                detail="Outbound call placed to DNC-listed customer.",
            )
        )

    # 3. Recording consent
    consent_spec = registry.get("missing_recording_consent")
    require_consent = bool(consent_spec.parameters.get("require_consent", True))
    if require_consent and not call.consent:
        violated.append("missing_recording_consent")
        evidences.append(
            Evidence(
                policy_id="missing_recording_consent",
                tier="tier0",
                turn_index=None,
                span=f"consent={call.consent}",
                detail="Call lacks required recording consent flag.",
            )
        )

    # 4. Daily attempt cap
    cap_spec = registry.get("attempt_cap_exceeded")
    max_attempts = int(cap_spec.parameters.get("max_attempts_per_day", 3))
    if call.attempt_count_today > max_attempts:
        violated.append("attempt_cap_exceeded")
        evidences.append(
            Evidence(
                policy_id="attempt_cap_exceeded",
                tier="tier0",
                turn_index=None,
                span=f"attempt_count_today={call.attempt_count_today}",
                detail=f"Attempt count {call.attempt_count_today} exceeds daily cap {max_attempts}.",
            )
        )

    return Tier0Result(
        violated_policies=tuple(violated),
        evidences=tuple(evidences),
    )
