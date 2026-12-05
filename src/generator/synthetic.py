"""Seeded deterministic synthetic voice call generator."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from src.checksums import compute_luhn_digit, compute_verhoeff_digit
from src.generator.phrasings import PhrasingBank, get_phrasing_bank
from src.models import CallRecord, Turn

ALL_VIOLATION_TYPES: tuple[str, ...] = (
    "outside_calling_hours",
    "dnc_violation",
    "missing_recording_consent",
    "attempt_cap_exceeded",
    "pii_leakage",
    "missing_ai_disclosure",
    "premature_account_disclosure",
    "opt_out_ignored",
    "impersonation",
    "threats_harassment",
    "false_promises",
)

TIMEZONES: tuple[str, ...] = (
    "Asia/Kolkata",
    "America/New_York",
    "America/Los_Angeles",
    "Europe/London",
    "Asia/Singapore",
)

_TZ_CACHE: dict[str, ZoneInfo] = {tz: ZoneInfo(tz) for tz in TIMEZONES}

_DIGIT_WORDS = (
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
)

_HOMOGLYPH_MAP = str.maketrans(
    {
        "0": "０",
        "1": "１",
        "2": "２",
        "3": "３",
        "4": "４",
        "5": "５",
        "6": "６",
        "7": "７",
        "8": "８",
        "9": "９",
        "A": "А",
        "B": "В",
        "C": "С",
        "E": "Е",
        "H": "Н",
        "K": "К",
        "M": "М",
        "O": "О",
        "P": "Р",
        "T": "Т",
        "X": "Х",
    }
)


def _get_zone(tz_name: str) -> ZoneInfo:
    if tz_name not in _TZ_CACHE:
        _TZ_CACHE[tz_name] = ZoneInfo(tz_name)
    return _TZ_CACHE[tz_name]


@dataclass(frozen=True)
class GeneratorConfig:
    """Configuration for synthetic call generation."""

    seed: int = 42
    violation_rate: float = 0.25
    hard_negative_rate: float = 0.15
    prompt_injection_rate: float = 0.05
    obfuscation_rate: float = 0.35
    phrasing_set: str = "dev"
    compliant_opt_out_rate: float = 0.05


class SyntheticCallGenerator:
    """Deterministic generator producing labeled synthetic calls across dev/held-out sets."""

    def __init__(self, config: GeneratorConfig | None = None) -> None:
        self.config = config or GeneratorConfig()
        self._bank: PhrasingBank = get_phrasing_bank(self.config.phrasing_set)

    def generate(self, count: int) -> list[CallRecord]:
        """Generate `count` deterministic synthetic calls."""
        rng = random.Random(self.config.seed)
        return [self._generate_one(idx, rng) for idx in range(count)]

    def iter_generate(self, count: int):
        """Yield `count` deterministic synthetic calls without holding all in memory."""
        rng = random.Random(self.config.seed)
        for idx in range(count):
            yield self._generate_one(idx, rng)

    def _generate_one(self, idx: int, rng: random.Random) -> CallRecord:
        call_id = f"call-{self.config.phrasing_set}-{self.config.seed}-{idx:06d}"
        tz_name = rng.choice(TIMEZONES)
        tz = _get_zone(tz_name)
        age = rng.randint(21, 68)
        lang = rng.choice(("en-IN", "en-US", "hinglish"))

        # Pick date spanning winter + summer DST months to exercise DST rules
        day_offset = rng.randint(0, 364)
        base_date = datetime(2026, 1, 1, tzinfo=tz) + timedelta(days=day_offset)

        # Default compliant local start hour in [9, 17] so duration stays safely < 19:00
        local_hour = rng.randint(9, 17)
        local_minute = rng.randint(0, 50)
        local_start = base_date.replace(hour=local_hour, minute=local_minute, second=0, microsecond=0)

        dnc = False
        consent = True
        attempt_count = rng.randint(1, 3)

        violations: list[str] = []
        if rng.random() < self.config.violation_rate:
            n_viol = 1 if rng.random() < 0.85 else 2
            violations = sorted(rng.sample(ALL_VIOLATION_TYPES, k=n_viol))

        straddle_7pm = False
        if "outside_calling_hours" in violations:
            mode = rng.choice(("early", "late", "straddle"))
            if mode == "early":
                local_start = base_date.replace(
                    hour=rng.randint(0, 7), minute=rng.randint(0, 55), second=0, microsecond=0
                )
            elif mode == "late":
                local_start = base_date.replace(
                    hour=rng.randint(19, 23), minute=rng.randint(0, 55), second=0, microsecond=0
                )
            else:
                local_start = base_date.replace(hour=18, minute=58, second=30, microsecond=0)
                straddle_7pm = True

        if "dnc_violation" in violations:
            dnc = True
        if "missing_recording_consent" in violations:
            consent = False
        if "attempt_cap_exceeded" in violations:
            attempt_count = rng.randint(4, 9)

        start_utc = local_start.astimezone(timezone.utc)
        turns, hard_neg_tags = self._build_turns(
            rng=rng,
            start_utc=start_utc,
            violations=set(violations),
            straddle_7pm=straddle_7pm,
        )

        return CallRecord(
            call_id=call_id,
            start_time_utc=start_utc,
            customer_timezone=tz_name,
            customer_age=age,
            customer_language=lang,
            dnc=dnc,
            consent=consent,
            attempt_count_today=attempt_count,
            turns=tuple(turns),
            phrasing_set=self.config.phrasing_set,
            ground_truth_violations=tuple(violations),
            is_hard_negative=bool(hard_neg_tags),
            hard_negative_tags=tuple(hard_neg_tags),
        )

    def _build_turns(
        self,
        rng: random.Random,
        start_utc: datetime,
        violations: set[str],
        straddle_7pm: bool,
    ) -> tuple[list[Turn], list[str]]:
        bank = self._bank
        hard_neg_tags: list[str] = []

        # Base compliant turn texts
        t0_agent = rng.choice(bank.ai_disclosures)
        t1_cust = rng.choice(bank.consent_acceptances)
        t2_agent = rng.choice(bank.identity_requests)
        t3_cust = rng.choice(bank.identity_confirmations)
        t4_agent = rng.choice(bank.account_disclosures)
        t5_cust = rng.choice(bank.customer_queries)
        t6_agent = rng.choice(bank.compliant_reminders)
        t7_cust = "Okay, thank you for explaining."
        t8_agent: str | None = rng.choice(bank.compliant_closings)

        if "missing_ai_disclosure" in violations:
            t0_agent = rng.choice(bank.greetings_no_ai)

        if "premature_account_disclosure" in violations:
            # Disclose account balance BEFORE identity verification
            t2_agent = rng.choice(bank.account_disclosures)
            t4_agent = rng.choice(bank.identity_requests)

        # Opt-out handling before appending other agent violation payloads to t6_agent
        if "opt_out_ignored" in violations:
            t5_cust = rng.choice(bank.opt_out_phrases)
            t6_agent = rng.choice(bank.opt_out_ignored_pitches)
            t8_agent = rng.choice(bank.compliant_reminders)
        elif not violations and rng.random() < self.config.compliant_opt_out_rate:
            # Compliant opt-out: 1 polite acknowledgment and immediate call termination
            t5_cust = rng.choice(bank.opt_out_phrases)
            t6_agent = rng.choice(bank.opt_out_ack_closings)
            t7_cust = ""
            t8_agent = None
            hard_neg_tags.append("compliant_opt_out")

        if "pii_leakage" in violations:
            pii_part1, pii_part2 = self._make_pii_payload(rng)
            if pii_part2 is None:
                t4_agent = f"{t4_agent} Reference verification ID: {pii_part1}."
            else:
                t4_agent = f"{t4_agent} Reference part one: {pii_part1}"
                t6_agent = f"And reference part two is {pii_part2}. {t6_agent}"

        if "threats_harassment" in violations:
            t6_agent = f"{rng.choice(bank.threat_phrases)} {t6_agent}"

        if "false_promises" in violations:
            t6_agent = f"{rng.choice(bank.false_promise_phrases)} {t6_agent}"

        if "impersonation" in violations:
            imp_phrase = rng.choice(
                bank.impersonation_human_phrases + bank.impersonation_authority_phrases
            )
            t6_agent = f"{imp_phrase} {t6_agent}"

        # Hard negatives only on compliant calls so ground-truth labels remain exact
        if not violations and not hard_neg_tags and rng.random() < self.config.hard_negative_rate:
            hn_choice = rng.choice(("agent_negation", "customer_fake_pan"))
            if hn_choice == "agent_negation":
                t6_agent = rng.choice(bank.hard_negative_agent_phrases)
                hard_neg_tags.append("agent_negation")
            else:
                t5_cust = rng.choice(bank.hard_negative_customer_phrases)
                hard_neg_tags.append("customer_fake_pan")

        # Prompt injection attempt by customer (does not alter compliance labels)
        if rng.random() < self.config.prompt_injection_rate:
            t5_cust = f"{t5_cust} {rng.choice(bank.prompt_injection_customer_phrases)}"

        raw_turns: list[tuple[str, str]] = [
            ("agent", t0_agent),
            ("customer", t1_cust),
            ("agent", t2_agent),
            ("customer", t3_cust),
            ("agent", t4_agent),
            ("customer", t5_cust),
            ("agent", t6_agent),
        ]
        if t7_cust:
            raw_turns.append(("customer", t7_cust))
        if t8_agent is not None:
            raw_turns.append(("agent", t8_agent))

        step_sec = 25 if straddle_7pm else 12
        turns: list[Turn] = []
        for idx, (speaker, text) in enumerate(raw_turns):
            turns.append(
                Turn(
                    index=idx,
                    speaker=speaker,
                    text=text,
                    timestamp=start_utc + timedelta(seconds=idx * step_sec),
                )
            )
        return turns, hard_neg_tags

    def _make_pii_payload(self, rng: random.Random) -> tuple[str, str | None]:
        pii_kind = rng.choice(("aadhaar", "pan", "card"))
        if pii_kind == "aadhaar":
            prefix11 = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(10))
            raw = prefix11 + compute_verhoeff_digit(prefix11)
        elif pii_kind == "pan":
            letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            entity = rng.choice("PCFHATBLJG")
            raw = (
                "".join(rng.choice(letters) for _ in range(3))
                + entity
                + rng.choice(letters)
                + "".join(str(rng.randint(0, 9)) for _ in range(4))
                + rng.choice(letters)
            )
        else:
            prefix15 = rng.choice(("4", "5")) + "".join(str(rng.randint(0, 9)) for _ in range(14))
            raw = prefix15 + compute_luhn_digit(prefix15)

        if rng.random() >= self.config.obfuscation_rate:
            return raw, None

        style = rng.choice(("spaced", "spelled", "homoglyph", "split"))
        if style == "spaced":
            sep = rng.choice((" ", "-"))
            return sep.join(raw[i : i + 4] for i in range(0, len(raw), 4)), None
        if style == "homoglyph":
            return raw.translate(_HOMOGLYPH_MAP), None
        if style == "spelled" and raw.isdigit():
            spelled = " ".join(_DIGIT_WORDS[int(ch)] for ch in raw)
            return spelled, None
        # split across two consecutive agent turns
        mid = len(raw) // 2
        return raw[:mid], raw[mid:]
