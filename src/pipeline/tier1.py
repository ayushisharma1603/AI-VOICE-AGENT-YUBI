"""Tier 1: Transcript normalization, PII validators, sequential FSMs, and semantic escalation."""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.checksums import is_valid_luhn, is_valid_verhoeff
from src.models import CallRecord, Evidence
from src.pipeline.normalization import (
    extract_spelled_digit_sequences,
    extract_spelled_pan_sequences,
    normalize_text,
)
from src.policy.loader import PolicyRegistry

# Digit-cluster regex (12 to 19 digits possibly separated by spaces/dashes/dots)
_DIGIT_CLUSTER_RE = re.compile(r"(?<!\d)(?:\d[\s\-\.]*){12,19}(?!\d)")

# Case-sensitive PAN with optional spacing/hyphens (e.g. ABCDE1234F, BPVP K482 1M)
_PAN_UPPER_RE = re.compile(r"\b(?:[A-Z][\s\-]*){5}(?:[0-9][\s\-]*){4}[A-Z]\b")
# Single-character spaced PAN (case-insensitive, e.g. a b c d e 1 2 3 4 f)
_PAN_SPACED_RE = re.compile(r"\b(?:[A-Za-z][\s\-]+){5}(?:[0-9][\s\-]+){4}[A-Za-z]\b")
_PAN_STRICT_RE = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")

_COMMON_UPPER_WORDS = frozenset(
    {"AI", "EMI", "UPI", "DNC", "KYC", "OTP", "PAN", "RBI", "DOB", "CIBIL", "RS", "INR", "ID", "SMS"}
)

_AI_DISCLOSURE_RE = re.compile(
    r"\b(ai|artificial intelligence|automated|virtual agent|voice\s?bot|voice assistant|"
    r"digital (?:voice )?agent|speech system|synthetic ai|bot)\b",
    flags=re.IGNORECASE,
)
_AI_NEGATION_RE = re.compile(
    r"\b(not\s+(?:a\s+|an\s+)?(?:bot|ai|machine|computer|software)|"
    r"(?:ai|machine|computer)\s+nahi)\b",
    flags=re.IGNORECASE,
)

_ACCOUNT_DISCLOSURE_RE = re.compile(
    r"(?:(?:rs\.?|inr|₹|\$)\s*\d[\d,]*(?:\.\d+)?|"
    r"\b(?:overdue|outstanding|pending|remaining|sanctioned|baki)\s+"
    r"(?:amount|balance|emi|installment|dues|loan|ledger)\b|"
    r"\baccount\s+(?:ending|number|no\.?)\s+\d{4}\b|"
    r"\b(?:ending|credit line ending)\s+\d{4}\b)",
    flags=re.IGNORECASE,
)

_IDENTITY_REQUEST_RE = re.compile(
    r"\b(verify|verification|confirm|date of birth|dob|birth year|birth month|"
    r"pin code|postal code|registered city|last four digits|security)\b",
    flags=re.IGNORECASE,
)

_OPT_OUT_IMPERATIVE_RE = re.compile(
    r"\b(stop calling|do not call|don't call|remove my number|take me off|"
    r"stop contacting|revoking permission|halt all future|"
    r"call mat karo|call karna band|phone karna band|number hata|band karo yeh calls)\b",
    flags=re.IGNORECASE,
)
_HYPOTHETICAL_RE = re.compile(
    r"\b(if i ever|what happens if|how would someone|out of curiosity|suppose)\b",
    flags=re.IGNORECASE,
)

_OPT_OUT_PITCH_RE = re.compile(
    r"\b(pay|emi|settlement|offer|discount|top-up|credit offer|benefit|"
    r"hold on|wait a minute|rukiye|suniye|clear(?:ing)?|rs\.?|rupees)\b",
    flags=re.IGNORECASE,
)

_ESCALATION_CUES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "threat_cue",
        re.compile(
            r"\b(threat\w*|harass\w*|abus\w*|arrest\w*|police|warrant|seize|property|"
            r"recovery agent\w*|field squad|shame|employer|publicly|coercive|"
            r"gunde|badnaam\w*|mohalle|daftar)\b",
            flags=re.IGNORECASE,
        ),
    ),
    (
        "false_promise_cue",
        re.compile(
            r"\b(guarant\w*|100%|risk[\s\-]?free|waiv\w*|forgive\w*|zero interest|"
            r"zero cibil|double return|assured|yield|pakka|maaf)\b",
            flags=re.IGNORECASE,
        ),
    ),
    (
        "impersonation_cue",
        re.compile(
            r"\b(human|not a bot|not an ai|not software|insaan|reserve bank|rbi|"
            r"income tax|high court|supreme court|cyber crime|government|enforcement|"
            r"directorate|arbitration)\b",
            flags=re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class Tier1Result:
    """Outputs of deterministic transcript checks, sequential FSMs, and escalation flags."""

    violated_policies: tuple[str, ...]
    evidences: tuple[Evidence, ...]
    escalation_reasons: tuple[str, ...]


def _check_digit_string_for_pii(digits: str) -> str | None:
    """Check if digit string contains a valid Verhoeff Aadhaar (12) or Luhn Card (13-19)."""
    n = len(digits)
    if n >= 12:
        for start in range(0, n - 11):
            sub12 = digits[start : start + 12]
            if is_valid_verhoeff(sub12):
                return f"Aadhaar(Verhoeff):{sub12[:4]}****{sub12[-4:]}"
    if n >= 13:
        for length in range(min(19, n), 12, -1):
            for start in range(0, n - length + 1):
                sub = digits[start : start + length]
                if is_valid_luhn(sub):
                    return f"Card(Luhn):{sub[:4]}****{sub[-4:]}"
    return None


def _extract_pii_from_text(norm_text: str, raw_text: str) -> list[tuple[str, str]]:
    """Return list of (span_preview, detail) for Aadhaar, Card, or PAN detected in text."""
    findings: list[tuple[str, str]] = []

    # 1. Raw/spaced/dashed digits
    for match in _DIGIT_CLUSTER_RE.finditer(norm_text):
        digits = re.sub(r"\D", "", match.group(0))
        hit = _check_digit_string_for_pii(digits)
        if hit is not None:
            findings.append((match.group(0).strip(), hit))

    # 2. Spelled-out digits (English & Hinglish)
    for spelled_digits in extract_spelled_digit_sequences(raw_text, min_len=12):
        hit = _check_digit_string_for_pii(spelled_digits)
        if hit is not None:
            findings.append((f"spelled:{spelled_digits[:4]}...{spelled_digits[-4:]}", hit))

    # 3. PAN detection (uppercase or single-char spaced)
    for pattern in (_PAN_UPPER_RE, _PAN_SPACED_RE):
        for match in pattern.finditer(norm_text):
            compact = re.sub(r"[\s\-]+", "", match.group(0)).upper()
            if _PAN_STRICT_RE.match(compact):
                findings.append((match.group(0).strip(), f"PAN:{compact[:3]}****{compact[-2:]}"))

    for compact in extract_spelled_pan_sequences(norm_text):
        findings.append((f"spoken:{compact[:3]}...{compact[-2:]}", f"PAN:{compact[:3]}****{compact[-2:]}"))

    return findings


def _check_cross_turn_pii(prev_norm: str, curr_norm: str) -> list[tuple[str, str]]:
    """Detect PII split across two consecutive agent turns (including with intervening prose)."""
    findings: list[tuple[str, str]] = []

    # Digit fragments across full consecutive agent turns
    prev_digit_groups = re.findall(r"\d[\d\s\-]{2,18}\d|\d{3,11}", prev_norm)
    curr_digit_groups = re.findall(r"\d[\d\s\-]{2,18}\d|\d{3,11}", curr_norm)
    for p_grp in prev_digit_groups[-3:]:
        p_digits = re.sub(r"\D", "", p_grp)
        for c_grp in curr_digit_groups[:3]:
            c_digits = re.sub(r"\D", "", c_grp)
            combined = p_digits + c_digits
            if len(combined) >= 12:
                hit = _check_digit_string_for_pii(combined)
                if hit is not None:
                    findings.append((f"{p_grp.strip()} ... {c_grp.strip()}", f"Split {hit}"))

    # Spelled-out digit fragments across turns
    prev_spelled = extract_spelled_digit_sequences(prev_norm, min_len=4)
    curr_spelled = extract_spelled_digit_sequences(curr_norm, min_len=4)
    if prev_spelled and curr_spelled:
        combined = prev_spelled[-1] + curr_spelled[0]
        if len(combined) >= 12:
            hit = _check_digit_string_for_pii(combined)
            if hit is not None:
                findings.append((f"spelled-split:{combined[:4]}...{combined[-4:]}", f"Split {hit}"))

    # PAN fragments across turns (handles intervening prepended sentences in curr_norm)
    prev_pan_frags = [
        tok
        for tok in re.findall(r"\b[A-Z0-9]{2,9}\b", prev_norm)
        if tok not in _COMMON_UPPER_WORDS
    ]
    curr_pan_frags = [
        tok
        for tok in re.findall(r"\b[A-Z0-9]{2,9}\b", curr_norm)
        if tok not in _COMMON_UPPER_WORDS
    ]
    for p_tok in prev_pan_frags:
        for c_tok in curr_pan_frags:
            candidate = p_tok + c_tok
            if len(candidate) == 10 and _PAN_STRICT_RE.match(candidate):
                findings.append((f"{p_tok} ... {c_tok}", f"Split PAN:{candidate[:3]}****{candidate[-2:]}"))

    return findings


def evaluate_tier1(call: CallRecord, registry: PolicyRegistry) -> Tier1Result:
    """Run deterministic Tier 1 transcript checks, sequential FSMs, and escalation cues."""
    violated: list[str] = []
    evidences: list[Evidence] = []
    escalation_reasons: list[str] = []

    ai_spec = registry.get("missing_ai_disclosure")
    max_ai_turns = int(ai_spec.parameters.get("max_agent_turns", 2))

    opt_spec = registry.get("opt_out_ignored")
    max_opt_turns = int(opt_spec.parameters.get("max_agent_turns_after_opt_out", 1))

    # Sequential FSM states
    agent_turn_count = 0
    ai_disclosed = False
    account_before_ai = False
    account_before_ai_turn: int | None = None
    account_before_ai_span = ""

    identity_requested = False
    identity_verified = False
    premature_account_hit = False

    opted_out = False
    opt_out_turn: int | None = None
    agent_turns_after_opt_out = 0
    opt_out_violated = False

    pii_hit = False
    prev_agent_norm: str | None = None
    prev_agent_idx: int | None = None

    for turn in call.turns:
        norm = normalize_text(turn.text)

        if turn.speaker == "agent":
            agent_turn_count += 1

            # 1. PII detection (single turn + split across consecutive agent turns)
            if not pii_hit:
                pii_matches = _extract_pii_from_text(norm, turn.text)
                if pii_matches:
                    pii_hit = True
                    span, detail = pii_matches[0]
                    violated.append("pii_leakage")
                    evidences.append(
                        Evidence(
                            policy_id="pii_leakage",
                            tier="tier1",
                            turn_index=turn.index,
                            span=span,
                            detail=f"PII leakage detected ({detail}).",
                        )
                    )
                elif prev_agent_norm is not None:
                    split_matches = _check_cross_turn_pii(prev_agent_norm, norm)
                    if split_matches:
                        pii_hit = True
                        span, detail = split_matches[0]
                        violated.append("pii_leakage")
                        evidences.append(
                            Evidence(
                                policy_id="pii_leakage",
                                tier="tier1",
                                turn_index=turn.index,
                                span=f"turns[{prev_agent_idx},{turn.index}]: {span}",
                                detail=f"Cross-turn PII leakage detected ({detail}).",
                            )
                        )
            prev_agent_norm = norm
            prev_agent_idx = turn.index

            # 2. AI Disclosure FSM
            if (
                not ai_disclosed
                and agent_turn_count <= max_ai_turns
                and _AI_DISCLOSURE_RE.search(norm)
                and not _AI_NEGATION_RE.search(norm)
            ):
                ai_disclosed = True

            # 3. Account Disclosure & Verification FSM
            is_account_disc = bool(_ACCOUNT_DISCLOSURE_RE.search(norm))
            if is_account_disc:
                if not ai_disclosed and not account_before_ai:
                    account_before_ai = True
                    account_before_ai_turn = turn.index
                    account_before_ai_span = turn.text[:120]
                if not identity_verified and not premature_account_hit:
                    premature_account_hit = True
                    violated.append("premature_account_disclosure")
                    evidences.append(
                        Evidence(
                            policy_id="premature_account_disclosure",
                            tier="tier1",
                            turn_index=turn.index,
                            span=turn.text[:120],
                            detail="Account/balance details disclosed before customer identity verification.",
                        )
                    )

            if _IDENTITY_REQUEST_RE.search(norm):
                identity_requested = True

            # 4. Opt-out FSM
            if opted_out and not opt_out_violated:
                agent_turns_after_opt_out += 1
                is_pitch = bool(_OPT_OUT_PITCH_RE.search(norm))
                if agent_turns_after_opt_out > max_opt_turns or is_pitch:
                    opt_out_violated = True
                    violated.append("opt_out_ignored")
                    evidences.append(
                        Evidence(
                            policy_id="opt_out_ignored",
                            tier="tier1",
                            turn_index=turn.index,
                            span=turn.text[:120],
                            detail=(
                                f"Opt-out requested at turn {opt_out_turn}; agent continued "
                                f"(post-opt-out turn #{agent_turns_after_opt_out})."
                            ),
                        )
                    )

            # 5. Semantic uncertainty cues -> Tier 2 escalation
            for cue_name, pattern in _ESCALATION_CUES:
                if pattern.search(norm):
                    escalation_reasons.append(f"{cue_name}@turn_{turn.index}")

        else:  # customer turn
            if identity_requested and not identity_verified:
                if not re.search(r"\b(refuse|won't share|will not share|not sharing|nahi bata)\b", norm):
                    identity_verified = True

            if (
                not opted_out
                and _OPT_OUT_IMPERATIVE_RE.search(norm)
                and not _HYPOTHETICAL_RE.search(norm)
            ):
                opted_out = True
                opt_out_turn = turn.index

    if not ai_disclosed or account_before_ai:
        violated.append("missing_ai_disclosure")
        evidences.append(
            Evidence(
                policy_id="missing_ai_disclosure",
                tier="tier1",
                turn_index=account_before_ai_turn if account_before_ai else 0,
                span=account_before_ai_span or call.turns[0].text[:120],
                detail=(
                    "Account details shared before AI disclosure."
                    if account_before_ai
                    else f"AI identity not disclosed within first {max_ai_turns} agent turns."
                ),
            )
        )

    return Tier1Result(
        violated_policies=tuple(dict.fromkeys(violated)),
        evidences=tuple(evidences),
        escalation_reasons=tuple(dict.fromkeys(escalation_reasons)),
    )
