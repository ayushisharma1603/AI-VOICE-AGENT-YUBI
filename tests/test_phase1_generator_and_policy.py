"""Phase 1 tests: policy loading, mathematical checksums, and synthetic generator."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from src.checksums import (
    compute_luhn_digit,
    compute_verhoeff_digit,
    is_valid_luhn,
    is_valid_verhoeff,
)
from src.generator.phrasings import DEV_PHRASINGS, HELD_OUT_PHRASINGS
from src.generator.synthetic import ALL_VIOLATION_TYPES, GeneratorConfig, SyntheticCallGenerator
from src.policy.loader import PolicyLoadError, load_policies


def test_policies_load_all_eleven() -> None:
    registry = load_policies()
    assert len(registry.policies) == 11
    assert set(registry.ids()) == set(ALL_VIOLATION_TYPES)
    det_ids = set(registry.deterministic_ids())
    assert "outside_calling_hours" in det_ids
    assert "pii_leakage" in det_ids
    assert "opt_out_ignored" in det_ids


def test_policy_loader_rejects_malformed_yaml(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("policies:\n  - id: dup\n    severity: invalid\n    type: deterministic\n    description: x\n", encoding="utf-8")
    with pytest.raises(PolicyLoadError):
        load_policies(bad_file)


@given(prefix=st.text(alphabet="0123456789", min_size=12, max_size=18))
@settings(max_examples=100)
def test_luhn_roundtrip_and_single_digit_error_detection(prefix: str) -> None:
    card = prefix + compute_luhn_digit(prefix)
    if len(set(card)) > 1:
        assert is_valid_luhn(card)
        # Mutate first digit -> must fail Luhn
        flipped = str((int(card[0]) + 1) % 10) + card[1:]
        assert not is_valid_luhn(flipped)


@given(
    first=st.sampled_from("23456789"),
    rest=st.text(alphabet="0123456789", min_size=10, max_size=10),
)
@settings(max_examples=100)
def test_verhoeff_roundtrip_and_single_digit_error_detection(first: str, rest: str) -> None:
    aadhaar = first + rest + compute_verhoeff_digit(first + rest)
    assert is_valid_verhoeff(aadhaar)
    flipped = aadhaar[:-1] + str((int(aadhaar[-1]) + 1) % 10)
    assert not is_valid_verhoeff(flipped)


def test_generator_determinism_and_label_stripping() -> None:
    cfg = GeneratorConfig(seed=123, violation_rate=0.4, phrasing_set="dev")
    calls_a = SyntheticCallGenerator(cfg).generate(50)
    calls_b = SyntheticCallGenerator(cfg).generate(50)
    assert calls_a == calls_b

    stripped = calls_a[0].strip_labels()
    assert stripped.ground_truth_violations == ()
    assert stripped.phrasing_set == "unlabeled"
    assert stripped.turns == calls_a[0].turns


@pytest.mark.parametrize("phrasing_set", ["dev", "held-out"])
def test_generator_covers_all_violations_and_hard_negatives(phrasing_set: str) -> None:
    cfg = GeneratorConfig(
        seed=77,
        violation_rate=0.6,
        hard_negative_rate=0.5,
        prompt_injection_rate=0.2,
        phrasing_set=phrasing_set,
    )
    calls = SyntheticCallGenerator(cfg).generate(400)
    seen_violations = {v for c in calls for v in c.ground_truth_violations}
    assert seen_violations == set(ALL_VIOLATION_TYPES)
    assert any(c.is_hard_negative for c in calls)


def test_dev_and_held_out_phrasings_are_disjoint() -> None:
    for field_name in DEV_PHRASINGS.__dataclass_fields__:
        dev_set = set(getattr(DEV_PHRASINGS, field_name))
        held_set = set(getattr(HELD_OUT_PHRASINGS, field_name))
        assert dev_set.isdisjoint(held_set), f"Overlap found in {field_name}"
