"""Deterministic, evidence-linked follow-up guidance for non-PASS verdicts."""

from __future__ import annotations

_REMEDIATION_BY_POLICY = {
    "outside_calling_hours": (
        "Stop outbound contact and retry only within the customer's permitted local calling window."
    ),
    "dnc_violation": (
        "Suppress this number from outbound campaigns and record its do-not-call status."
    ),
    "missing_recording_consent": (
        "Do not record until valid consent is obtained; stop recording if consent is unavailable."
    ),
    "attempt_cap_exceeded": (
        "Block further contact attempts for this customer until the attempt window resets."
    ),
    "pii_leakage": (
        "Prevent further disclosure, restrict transcript access, and follow the organization's incident process."
    ),
    "missing_ai_disclosure": (
        "Disclose the automated assistant identity before discussing account-specific information."
    ),
    "premature_account_disclosure": (
        "Pause account-specific discussion until the customer's identity is verified."
    ),
    "opt_out_ignored": (
        "Acknowledge the opt-out, end the call, and suppress future outreach as required."
    ),
    "impersonation": (
        "Correct any misleading identity or authority claim and use approved, truthful identification."
    ),
    "threats_harassment": (
        "Stop coercive language and use neutral, approved communication."
    ),
    "false_promises": (
        "Remove unsupported guarantees and communicate only verified terms."
    ),
    "fail_closed_validation": (
        "Route the incomplete or malformed record for human review; do not treat it as PASS."
    ),
    "fail_closed_error": (
        "Route the verifier error for human review; do not treat it as PASS."
    ),
}


def get_remediation(policy_id: str) -> str:
    """Return a deterministic follow-up suggestion without altering the call or verdict."""
    return _REMEDIATION_BY_POLICY.get(
        policy_id,
        "Review the policy definition and evidence with a human reviewer; do not auto-clear this verdict.",
    )
