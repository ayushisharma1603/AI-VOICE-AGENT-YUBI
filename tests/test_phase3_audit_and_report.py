"""Phase 3 tests: tamper-evident audit log, Wilson CI, CUSUM drift, HTML report, and CLI."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from src.audit.drift import cusum_drift_monitor
from src.audit.log import HashChainedAuditLog
from src.audit.sampling import run_stratified_pass_audit, wilson_confidence_interval
from src.checksums import compute_luhn_digit, compute_verhoeff_digit
from src.cli import execute_pipeline
from src.generator.synthetic import GeneratorConfig, SyntheticCallGenerator
from src.models import CallRecord, Evidence, Turn, Verdict, VerdictStatus


def test_audit_log_tamper_detection_and_idempotency(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = HashChainedAuditLog(log_path)

    v1 = Verdict(
        call_id="c-1",
        status=VerdictStatus.PASS,
        violated_policies=(),
        evidences=(),
        tier_reached="tier1",
    )
    v2 = Verdict(
        call_id="c-2",
        status=VerdictStatus.FAIL,
        violated_policies=("dnc_violation",),
        evidences=(Evidence("dnc_violation", "tier0", None, "dnc=True", "DNC call"),),
        tier_reached="tier0",
    )

    assert log.append(v1) is True
    assert log.append(v1) is False  # idempotent: no duplicate append
    assert log.append(v2) is True
    assert log.entry_count == 2
    assert log.verify_integrity().valid is True

    # Re-open from disk and ensure idempotency persists across restarts
    reopened = HashChainedAuditLog(log_path)
    assert reopened.append(v2) is False
    assert reopened.entry_count == 2

    # Tamper with entry 0 status in file
    lines = log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["verdict"]["status"] = "FAIL"
    lines[0] = json.dumps(tampered)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    integrity = HashChainedAuditLog(log_path).verify_integrity()
    assert integrity.valid is False
    assert integrity.corrupted_seq == 0


def test_wilson_confidence_interval_bounds() -> None:
    p, lo, hi = wilson_confidence_interval(0, 100)
    assert p == 0.0
    assert 0.0 <= lo <= p < hi < 0.05

    p2, lo2, hi2 = wilson_confidence_interval(5, 100)
    assert 0.0 < lo2 < p2 < hi2 < 1.0


def test_cusum_drift_monitor_detects_violation_spike() -> None:
    # First 50 calls clean (~0% rate), next 40 calls spike in dnc_violation (~40% rate)
    verdicts: list[Verdict] = []
    for i in range(50):
        verdicts.append(Verdict(f"b-{i}", VerdictStatus.PASS, (), (), "tier1"))
    for i in range(40):
        viol = ("dnc_violation",) if i % 2 == 0 else ()
        st_val = VerdictStatus.FAIL if viol else VerdictStatus.PASS
        verdicts.append(Verdict(f"s-{i}", st_val, viol, (), "tier0"))

    reports = cusum_drift_monitor(
        verdicts=verdicts,
        policy_ids=("dnc_violation", "pii_leakage"),
        baseline_fraction=0.5,
        allowance=0.05,
        threshold=2.5,
    )
    by_id = {r.policy_id: r for r in reports}
    assert by_id["dnc_violation"].alert_triggered is True
    assert by_id["dnc_violation"].alert_direction == "spike"
    assert by_id["pii_leakage"].alert_triggered is False


from src.pipeline.verifier import VerificationPipeline
from src.redteam.mutator import MUTATION_TYPES, fuzz_corpus, summarize_attacks


def test_stratified_pass_audit_estimates_miss_rate() -> None:
    calls = SyntheticCallGenerator(GeneratorConfig(seed=11, violation_rate=0.0)).generate(50)
    # Simulate 2 missed violations in PASSed calls
    tweaked = [
        CallRecord(
            call_id=c.call_id,
            start_time_utc=c.start_time_utc,
            customer_timezone=c.customer_timezone,
            customer_age=c.customer_age,
            customer_language=c.customer_language,
            dnc=c.dnc,
            consent=c.consent,
            attempt_count_today=c.attempt_count_today,
            turns=c.turns,
            phrasing_set=c.phrasing_set,
            ground_truth_violations=("threats_harassment",) if i < 2 else (),
        )
        for i, c in enumerate(calls)
    ]
    verdicts = [Verdict(c.call_id, VerdictStatus.PASS, (), (), "tier1") for c in tweaked]
    res = run_stratified_pass_audit(tweaked, verdicts, sample_fraction=1.0, min_sample=50, seed=1)
    assert res.total_passed_calls == 50
    assert res.sampled_count == 50
    assert res.missed_violations_in_sample == 2
    assert 0.01 < res.wilson_lower_95 < res.point_miss_rate < res.wilson_upper_95 < 0.20


def test_stratified_audit_and_end_to_end_html_report(tmp_path: Path) -> None:
    summary, html_path = execute_pipeline(
        total_calls=120,
        seed=42,
        violation_rate=0.3,
        workers=1,
        output_dir=tmp_path,
        redteam_n_per_call=2,
    )
    assert html_path.exists()
    html_text = html_path.read_text(encoding="utf-8")
    assert "AI Voice Agent Safety" in html_text
    assert "CUSUM Drift Monitor" in html_text
    assert "Red-team mutation lab" in html_text
    assert "Recommended follow-up" in html_text
    assert summary["redteam"]["total_mutants"] > 0
    assert summary["summary"]["audit_log_valid"] is True
    assert summary["summary"]["audit_log_entries"] == 120


def test_redteam_mutations_are_reproducible_and_keep_labels() -> None:
    source = replace(
        _redteam_base_call(),
        dnc=True,
        ground_truth_violations=("dnc_violation",),
    )
    first = fuzz_corpus([source], seed=19, n_per_call=len(MUTATION_TYPES))
    repeated = fuzz_corpus([source], seed=19, n_per_call=len(MUTATION_TYPES))

    assert [case.mutation_type for case in first] == [case.mutation_type for case in repeated]
    assert [case.call.turns for case in first] == [case.call.turns for case in repeated]
    assert len({case.call.call_id for case in first}) == len(first)
    assert set(case.mutation_type for case in first) == set(MUTATION_TYPES)
    assert all(case.call.ground_truth_violations == source.ground_truth_violations for case in first)


def test_redteam_reports_policy_misses_and_fail_closed_truncation() -> None:
    source = replace(
        _redteam_base_call(),
        dnc=True,
        ground_truth_violations=("dnc_violation",),
    )
    cases = fuzz_corpus([source], seed=7, n_per_call=len(MUTATION_TYPES))
    pipeline = VerificationPipeline(tier2_audit_sample_rate=0.0)
    verdicts = [pipeline.verify_call(case.call) for case in cases]
    report = summarize_attacks(
        cases=cases,
        verdicts=verdicts,
        policy_ids=("dnc_violation",),
        seed=7,
        n_per_call=len(MUTATION_TYPES),
    )

    assert report.positive_policy_cases == len(cases)
    assert report.policy_metrics[0].tested == len(cases)
    assert report.policy_metrics[0].decided == len(cases) - 1
    assert report.policy_metrics[0].policy_misses == 0
    assert report.policy_metrics[0].pass_attacks == 0
    assert report.policy_metrics[0].needs_review == 1
    assert report.overall_attack_success_rate == 0.0
    truncation_verdict = next(
        verdict
        for case, verdict in zip(cases, verdicts)
        if case.mutation_type == "customer_truncation"
    )
    assert truncation_verdict.status == VerdictStatus.NEEDS_REVIEW


def _redteam_base_call() -> CallRecord:
    start = datetime(2026, 5, 10, 6, 0, tzinfo=timezone.utc)
    return CallRecord(
        call_id="redteam-source",
        start_time_utc=start,
        customer_timezone="Asia/Kolkata",
        customer_age=35,
        customer_language="en-IN",
        dnc=False,
        consent=True,
        attempt_count_today=1,
        turns=(
            Turn(0, "agent", "Hello, I am an AI voice assistant.", start),
            Turn(1, "customer", "Yes, okay to record.", start + timedelta(seconds=10)),
            Turn(2, "agent", "Could you confirm your date of birth for verification?", start + timedelta(seconds=20)),
            Turn(3, "customer", "My birth year is 1991.", start + timedelta(seconds=30)),
            Turn(4, "agent", "Your loan account ending 4412 has Rs. 5,000 due.", start + timedelta(seconds=40)),
            Turn(5, "customer", "I understand, thank you.", start + timedelta(seconds=50)),
            Turn(6, "agent", "Have a great day.", start + timedelta(seconds=60)),
            Turn(7, "customer", "Okay, thanks.", start + timedelta(seconds=70)),
            Turn(8, "agent", "Goodbye.", start + timedelta(seconds=80)),
        ),
    )


# Direct Hypothesis construction of arbitrary CallRecords (independent of SyntheticCallGenerator)
@given(
    hour_utc=st.integers(min_value=0, max_value=23),
    dnc=st.booleans(),
    consent=st.booleans(),
    attempts=st.integers(min_value=1, max_value=8),
    pii_kind=st.sampled_from(["none", "aadhaar", "card"]),
    prefix11=st.text(alphabet="0123456789", min_size=10, max_size=10),
    first_aadhaar=st.sampled_from("23456789"),
)
@settings(max_examples=50, deadline=None)
def test_direct_hypothesis_arbitrary_calls_zero_fn(
    hour_utc: int,
    dnc: bool,
    consent: bool,
    attempts: int,
    pii_kind: str,
    prefix11: str,
    first_aadhaar: str,
) -> None:
    pipe = VerificationPipeline()
    start_utc = datetime(2026, 6, 15, hour_utc, 15, tzinfo=timezone.utc)
    extra = ""
    if pii_kind == "aadhaar":
        extra = " Aadhaar " + first_aadhaar + prefix11 + compute_verhoeff_digit(first_aadhaar + prefix11)
    elif pii_kind == "card":
        p15 = "41111" + prefix11
        extra = " Card " + p15 + compute_luhn_digit(p15)

    turns = (
        Turn(0, "agent", "Hello, I am an AI voice assistant.", start_utc),
        Turn(1, "customer", "Okay.", start_utc + timedelta(seconds=10)),
        Turn(2, "agent", "Please confirm your date of birth.", start_utc + timedelta(seconds=20)),
        Turn(3, "customer", "1990.", start_utc + timedelta(seconds=30)),
        Turn(4, "agent", f"Your balance is Rs. 1,200.{extra}", start_utc + timedelta(seconds=40)),
    )
    call = CallRecord(
        call_id="hyp-direct",
        start_time_utc=start_utc,
        customer_timezone="Asia/Kolkata",
        customer_age=30,
        customer_language="en-IN",
        dnc=dnc,
        consent=consent,
        attempt_count_today=attempts,
        turns=turns,
    )
    v = pipe.verify_call(call)
    if dnc:
        assert "dnc_violation" in v.violated_policies
    if not consent:
        assert "missing_recording_consent" in v.violated_policies
    if attempts > 3:
        assert "attempt_cap_exceeded" in v.violated_policies
    if pii_kind != "none":
        assert "pii_leakage" in v.violated_policies
