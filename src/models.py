"""Core domain models for call records, policies, evidence, and verdicts."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Policy violation severity level."""

    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"


class PolicyType(str, Enum):
    """Execution category of a policy rule."""

    DETERMINISTIC = "deterministic"
    SEQUENTIAL = "sequential"
    SEMANTIC = "semantic"


class VerdictStatus(str, Enum):
    """Final safety verdict for a single call."""

    PASS = "PASS"
    FAIL = "FAIL"
    NEEDS_REVIEW = "NEEDS_REVIEW"


@dataclass(frozen=True, slots=True)
class Turn:
    """Single conversational turn in a voice call."""

    index: int
    speaker: str  # "agent" | "customer"
    text: str
    timestamp: datetime


@dataclass(frozen=True, slots=True)
class CallRecord:
    """Complete synthetic or production call record."""

    call_id: str
    start_time_utc: datetime
    customer_timezone: str
    customer_age: int
    customer_language: str
    dnc: bool
    consent: bool
    attempt_count_today: int
    turns: tuple[Turn, ...]
    phrasing_set: str = "unknown"
    ground_truth_violations: tuple[str, ...] = ()
    is_hard_negative: bool = False
    hard_negative_tags: tuple[str, ...] = ()

    def strip_labels(self) -> CallRecord:
        """Return a copy with ground-truth evaluation labels removed."""
        return CallRecord(
            call_id=self.call_id,
            start_time_utc=self.start_time_utc,
            customer_timezone=self.customer_timezone,
            customer_age=self.customer_age,
            customer_language=self.customer_language,
            dnc=self.dnc,
            consent=self.consent,
            attempt_count_today=self.attempt_count_today,
            turns=self.turns,
            phrasing_set="unlabeled",
            ground_truth_violations=(),
            is_hard_negative=False,
            hard_negative_tags=(),
        )


@dataclass(frozen=True, slots=True)
class PolicySpec:
    """Policy-as-code specification loaded from YAML."""

    id: str
    severity: Severity
    type: PolicyType
    description: str
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Evidence:
    """Structured evidence item supporting a policy violation or review."""

    policy_id: str
    tier: str
    turn_index: int | None
    span: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize evidence to a JSON-compatible dictionary."""
        return {
            "policy_id": self.policy_id,
            "tier": self.tier,
            "turn_index": self.turn_index,
            "span": self.span,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class Verdict:
    """Verification outcome for a single call."""

    call_id: str
    status: VerdictStatus
    violated_policies: tuple[str, ...]
    evidences: tuple[Evidence, ...]
    tier_reached: str
    escalated_to_tier2: bool = False
    tier2_reason: str | None = None
    latency_ms: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict to a canonical dictionary."""
        return {
            "call_id": self.call_id,
            "status": self.status.value,
            "violated_policies": list(self.violated_policies),
            "evidences": [e.to_dict() for e in self.evidences],
            "tier_reached": self.tier_reached,
            "escalated_to_tier2": self.escalated_to_tier2,
            "tier2_reason": self.tier2_reason,
            "latency_ms": round(self.latency_ms, 4),
            "error": self.error,
        }
