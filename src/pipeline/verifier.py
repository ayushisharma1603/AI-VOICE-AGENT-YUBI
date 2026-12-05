"""Tiered verification pipeline with fail-closed execution, concurrency, and idempotency."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from typing import Any

from src.models import CallRecord, Evidence, PolicySpec, PolicyType, Verdict, VerdictStatus
from src.pipeline.tier0 import evaluate_tier0
from src.pipeline.tier1 import evaluate_tier1
from src.pipeline.tier2_judge import LLMJudge, create_default_judge
from src.pipeline.validation import parse_raw_call, validate_call_record
from src.policy.loader import PolicyRegistry, load_policies


def _deterministic_audit_sample(call_id: str, sample_rate: float) -> bool:
    """Return True if call_id hashes into the random audit sample bucket."""
    if sample_rate <= 0.0:
        return False
    if sample_rate >= 1.0:
        return True
    digest = hashlib.sha256(call_id.encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:4], "big") % 10_000
    return bucket < int(sample_rate * 10_000)


def _worker_verify_chunk(
    args: tuple[list[CallRecord], PolicyRegistry, LLMJudge, float],
) -> list[Verdict]:
    """Top-level worker entry point for ProcessPoolExecutor (Windows spawn safe)."""
    chunk, registry, judge, audit_sample_rate = args
    pipe = VerificationPipeline(
        registry=registry,
        judge=judge,
        tier2_audit_sample_rate=audit_sample_rate,
    )
    return [pipe.verify_call(c) for c in chunk]


@dataclass(frozen=True)
class BatchVerificationResult:
    """Result of verifying a batch of calls with idempotent call_id deduplication."""

    verdicts: tuple[Verdict, ...]
    duplicates_skipped: int
    total_wall_ms: float


class VerificationPipeline:
    """Fail-closed 3-tier verification pipeline."""

    def __init__(
        self,
        registry: PolicyRegistry | None = None,
        judge: LLMJudge | None = None,
        tier2_audit_sample_rate: float = 0.05,
    ) -> None:
        self.registry = registry or load_policies()
        self.judge = judge or create_default_judge()
        self.tier2_audit_sample_rate = tier2_audit_sample_rate
        self._semantic_policies: tuple[PolicySpec, ...] = tuple(
            p for p in self.registry.policies if p.type == PolicyType.SEMANTIC
        )

    def verify_raw(self, payload: Any) -> Verdict:
        """Validate and verify an untrusted raw dict payload, failing closed on any error."""
        t0 = time.perf_counter()
        raw_id = "malformed"
        if isinstance(payload, dict) and isinstance(payload.get("call_id"), str):
            raw_id = payload["call_id"].strip() or "malformed"
        try:
            record = parse_raw_call(payload)
        except Exception as exc:
            return Verdict(
                call_id=raw_id,
                status=VerdictStatus.NEEDS_REVIEW,
                violated_policies=(),
                evidences=(
                    Evidence(
                        policy_id="fail_closed_validation",
                        tier="fail_closed",
                        turn_index=None,
                        span="raw_payload",
                        detail=f"Malformed input failed closed: {exc}",
                    ),
                ),
                tier_reached="fail_closed",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error=str(exc),
            )
        return self.verify_call(record)

    def verify_call(self, call: CallRecord) -> Verdict:
        """Verify a single CallRecord through Tiers 0 -> 1 -> 2, failing closed on any error."""
        t0 = time.perf_counter()
        safe_id = getattr(call, "call_id", None)
        call_id = safe_id.strip() if isinstance(safe_id, str) and safe_id.strip() else "invalid_call_id"

        try:
            clean_call = call.strip_labels()
            validate_call_record(clean_call)

            # Tier 0: O(1) metadata checks
            tier0_res = evaluate_tier0(clean_call, self.registry)
            tier_reached = "tier0"

            # Tier 1: transcript normalization, PII validators, sequential FSMs
            tier1_res = evaluate_tier1(clean_call, self.registry)
            tier_reached = "tier1"

            violated: list[str] = list(tier0_res.violated_policies) + list(tier1_res.violated_policies)
            evidences: list[Evidence] = list(tier0_res.evidences) + list(tier1_res.evidences)

            escalate_reasons = list(tier1_res.escalation_reasons)
            is_random_audit = _deterministic_audit_sample(
                clean_call.call_id, self.tier2_audit_sample_rate
            )
            escalated = bool(escalate_reasons) or is_random_audit
            tier2_reason: str | None = None

            if escalated:
                tier_reached = "tier2"
                tier2_reason = (
                    ",".join(escalate_reasons) if escalate_reasons else "random_audit_sample"
                )
                t2_violated, t2_evidences = self.judge.evaluate(clean_call, self._semantic_policies)
                violated.extend(t2_violated)
                evidences.extend(t2_evidences)

            unique_violated = tuple(sorted(set(violated)))
            status = VerdictStatus.FAIL if unique_violated else VerdictStatus.PASS
            return Verdict(
                call_id=clean_call.call_id,
                status=status,
                violated_policies=unique_violated,
                evidences=tuple(evidences),
                tier_reached=tier_reached,
                escalated_to_tier2=escalated,
                tier2_reason=tier2_reason,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error=None,
            )
        except Exception as exc:
            return Verdict(
                call_id=call_id,
                status=VerdictStatus.NEEDS_REVIEW,
                violated_policies=(),
                evidences=(
                    Evidence(
                        policy_id="fail_closed_error",
                        tier="fail_closed",
                        turn_index=None,
                        span="pipeline_exception",
                        detail=f"Checker failed closed: {exc}",
                    ),
                ),
                tier_reached="fail_closed",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error=str(exc),
            )

    def verify_batch(
        self, calls: Iterable[CallRecord], workers: int = 1
    ) -> BatchVerificationResult:
        """Verify calls concurrently with idempotent deduplication by call_id."""
        t0 = time.perf_counter()
        seen_ids: set[str] = set()
        unique_calls: list[CallRecord] = []
        duplicates_skipped = 0

        for call in calls:
            cid = getattr(call, "call_id", None)
            if isinstance(cid, str) and cid:
                if cid in seen_ids:
                    duplicates_skipped += 1
                    continue
                seen_ids.add(cid)
            unique_calls.append(call)

        if not unique_calls:
            return BatchVerificationResult(
                verdicts=(),
                duplicates_skipped=duplicates_skipped,
                total_wall_ms=(time.perf_counter() - t0) * 1000.0,
            )

        if workers <= 1 or len(unique_calls) < 32:
            verdicts = [self.verify_call(c) for c in unique_calls]
        else:
            chunk_size = max(1, (len(unique_calls) + workers - 1) // workers)
            chunks = [
                unique_calls[i : i + chunk_size] for i in range(0, len(unique_calls), chunk_size)
            ]
            payloads = [
                (chunk, self.registry, self.judge, self.tier2_audit_sample_rate)
                for chunk in chunks
            ]
            verdicts = []
            with ProcessPoolExecutor(max_workers=workers) as pool:
                for chunk_verdicts in pool.map(_worker_verify_chunk, payloads):
                    verdicts.extend(chunk_verdicts)

        return BatchVerificationResult(
            verdicts=tuple(verdicts),
            duplicates_skipped=duplicates_skipped,
            total_wall_ms=(time.perf_counter() - t0) * 1000.0,
        )
