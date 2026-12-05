"""Fail-closed input validation for call records and raw payloads."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from src.models import CallRecord, Turn

MAX_TURNS = 500
MAX_TURN_CHARS = 10_000
MAX_TOTAL_CHARS = 200_000
_TRUNCATION_MARKERS = ("[truncated]", "<truncated>", "...[cut]", "<<<truncated>>>")

_TZ_CACHE: dict[str, ZoneInfo] = {}


class MalformedCallError(ValueError):
    """Raised when a call record is malformed, truncated, out-of-order, or oversized."""


def get_zone_cached(tz_name: str) -> ZoneInfo:
    """Resolve and cache an IANA timezone, raising MalformedCallError if invalid."""
    if not isinstance(tz_name, str) or not tz_name.strip():
        raise MalformedCallError("Empty customer_timezone")
    if tz_name not in _TZ_CACHE:
        try:
            _TZ_CACHE[tz_name] = ZoneInfo(tz_name)
        except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
            raise MalformedCallError(f"Unknown customer_timezone: {tz_name!r}") from exc
    return _TZ_CACHE[tz_name]


def validate_call_record(call: Any) -> None:
    """Validate structural invariants of a CallRecord; raise MalformedCallError on any defect."""
    if not isinstance(call, CallRecord):
        raise MalformedCallError(f"Expected CallRecord, got {type(call).__name__}")
    if not isinstance(call.call_id, str) or not call.call_id.strip():
        raise MalformedCallError("Missing or empty call_id")
    if not isinstance(call.start_time_utc, datetime) or call.start_time_utc.tzinfo is None:
        raise MalformedCallError("start_time_utc must be timezone-aware datetime")

    get_zone_cached(call.customer_timezone)

    if not isinstance(call.dnc, bool):
        raise MalformedCallError("dnc must be a bool")
    if not isinstance(call.consent, bool):
        raise MalformedCallError("consent must be a bool")
    if (
        not isinstance(call.attempt_count_today, int)
        or isinstance(call.attempt_count_today, bool)
        or call.attempt_count_today < 0
    ):
        raise MalformedCallError("attempt_count_today must be a non-negative integer")

    if not isinstance(call.turns, (tuple, list)) or len(call.turns) == 0:
        raise MalformedCallError("turns must be a non-empty sequence")
    if len(call.turns) > MAX_TURNS:
        raise MalformedCallError(f"Transcript exceeds max turns ({len(call.turns)} > {MAX_TURNS})")

    total_chars = 0
    prev_ts: datetime | None = None
    for expected_idx, turn in enumerate(call.turns):
        if not isinstance(turn, Turn):
            raise MalformedCallError(f"Turn {expected_idx} is not a Turn instance")
        if turn.index != expected_idx:
            raise MalformedCallError(
                f"Out-of-order or non-contiguous turn index: expected {expected_idx}, got {turn.index}"
            )
        if turn.speaker not in ("agent", "customer"):
            raise MalformedCallError(f"Invalid speaker at turn {expected_idx}: {turn.speaker!r}")
        if not isinstance(turn.text, str) or not turn.text.strip():
            raise MalformedCallError(f"Empty or non-string text at turn {expected_idx}")
        if len(turn.text) > MAX_TURN_CHARS:
            raise MalformedCallError(
                f"Turn {expected_idx} exceeds max length ({len(turn.text)} > {MAX_TURN_CHARS})"
            )
        lowered = turn.text.lower()
        if any(marker in lowered for marker in _TRUNCATION_MARKERS):
            raise MalformedCallError(f"Truncated transcript marker detected at turn {expected_idx}")

        total_chars += len(turn.text)
        if total_chars > MAX_TOTAL_CHARS:
            raise MalformedCallError(f"Transcript exceeds max total characters ({MAX_TOTAL_CHARS})")

        if not isinstance(turn.timestamp, datetime) or turn.timestamp.tzinfo is None:
            raise MalformedCallError(f"Turn {expected_idx} timestamp must be timezone-aware")
        if turn.timestamp < call.start_time_utc:
            raise MalformedCallError(
                f"Turn {expected_idx} timestamp precedes call start_time_utc"
            )
        if prev_ts is not None and turn.timestamp < prev_ts:
            raise MalformedCallError(f"Out-of-order timestamp at turn {expected_idx}")
        prev_ts = turn.timestamp


def parse_raw_call(payload: Any) -> CallRecord:
    """Parse an untrusted mapping into a validated CallRecord or raise MalformedCallError."""
    if not isinstance(payload, dict):
        raise MalformedCallError("Payload must be a JSON object/dict")
    required = (
        "call_id",
        "start_time_utc",
        "customer_timezone",
        "customer_age",
        "customer_language",
        "dnc",
        "consent",
        "attempt_count_today",
        "turns",
    )
    missing = [k for k in required if k not in payload]
    if missing:
        raise MalformedCallError(f"Missing required fields: {', '.join(missing)}")

    try:
        start_raw = payload["start_time_utc"]
        start_dt = (
            start_raw
            if isinstance(start_raw, datetime)
            else datetime.fromisoformat(str(start_raw).replace("Z", "+00:00"))
        )
        raw_turns = payload["turns"]
        if not isinstance(raw_turns, list):
            raise MalformedCallError("turns must be a list")
        turns: list[Turn] = []
        for idx, item in enumerate(raw_turns):
            if not isinstance(item, dict):
                raise MalformedCallError(f"Turn {idx} must be a dict")
            ts_raw = item.get("timestamp")
            if ts_raw is None:
                raise MalformedCallError(f"Turn {idx} missing timestamp")
            ts_dt = (
                ts_raw
                if isinstance(ts_raw, datetime)
                else datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
            )
            turns.append(
                Turn(
                    index=int(item.get("index", idx)),
                    speaker=str(item.get("speaker", "")),
                    text=item.get("text", ""),
                    timestamp=ts_dt,
                )
            )
        record = CallRecord(
            call_id=str(payload["call_id"]),
            start_time_utc=start_dt,
            customer_timezone=str(payload["customer_timezone"]),
            customer_age=int(payload["customer_age"]),
            customer_language=str(payload["customer_language"]),
            dnc=payload["dnc"],
            consent=payload["consent"],
            attempt_count_today=payload["attempt_count_today"],
            turns=tuple(turns),
        )
    except MalformedCallError:
        raise
    except (TypeError, ValueError) as exc:
        raise MalformedCallError(f"Malformed call payload: {exc}") from exc

    validate_call_record(record)
    return record
