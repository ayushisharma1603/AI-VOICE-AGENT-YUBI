"""Append-only SHA-256 hash-chained audit log with idempotent call_id deduplication."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.models import Verdict

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditIntegrityResult:
    """Verification outcome of the hash-chained audit log."""

    valid: bool
    total_entries: int
    head_hash: str
    corrupted_seq: int | None = None
    reason: str | None = None


def _compute_entry_hash(seq: int, prev_hash: str, verdict_dict: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"seq": seq, "prev_hash": prev_hash, "verdict": verdict_dict},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class HashChainedAuditLog:
    """Tamper-evident append-only JSONL audit log of verdicts."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seen_call_ids: set[str] = set()
        self._seq: int = 0
        self._head_hash: str = GENESIS_HASH
        self._load_existing_state()

    def _load_existing_state(self) -> None:
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                entry = json.loads(stripped)
                self._seq = int(entry["seq"]) + 1
                self._head_hash = str(entry["entry_hash"])
                cid = entry["verdict"]["call_id"]
                self._seen_call_ids.add(cid)

    @property
    def entry_count(self) -> int:
        """Number of unique verdicts currently recorded in the log."""
        return len(self._seen_call_ids)

    @property
    def head_hash(self) -> str:
        """Latest entry SHA-256 hash."""
        return self._head_hash

    def append(self, verdict: Verdict) -> bool:
        """Append verdict if call_id not yet recorded. Returns True if appended, False if duplicate."""
        if verdict.call_id in self._seen_call_ids:
            return False

        verdict_dict = verdict.to_dict()
        entry_hash = _compute_entry_hash(self._seq, self._head_hash, verdict_dict)
        record = {
            "seq": self._seq,
            "prev_hash": self._head_hash,
            "verdict": verdict_dict,
            "entry_hash": entry_hash,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")

        self._seen_call_ids.add(verdict.call_id)
        self._seq += 1
        self._head_hash = entry_hash
        return True

    def append_many(self, verdicts: list[Verdict] | tuple[Verdict, ...]) -> int:
        """Append multiple verdicts idempotently using buffered I/O. Returns count appended."""
        appended = 0
        lines: list[str] = []
        for verdict in verdicts:
            if verdict.call_id in self._seen_call_ids:
                continue
            verdict_dict = verdict.to_dict()
            entry_hash = _compute_entry_hash(self._seq, self._head_hash, verdict_dict)
            record = {
                "seq": self._seq,
                "prev_hash": self._head_hash,
                "verdict": verdict_dict,
                "entry_hash": entry_hash,
            }
            lines.append(
                json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
            )
            self._seen_call_ids.add(verdict.call_id)
            self._seq += 1
            self._head_hash = entry_hash
            appended += 1

        if lines:
            with self.path.open("a", encoding="utf-8") as f:
                f.writelines(lines)
        return appended

    def verify_integrity(self) -> AuditIntegrityResult:
        """Verify full hash chain from genesis entry to head."""
        if not self.path.exists():
            return AuditIntegrityResult(valid=True, total_entries=0, head_hash=GENESIS_HASH)

        expected_seq = 0
        expected_prev = GENESIS_HASH
        seen_ids: set[str] = set()

        with self.path.open("r", encoding="utf-8") as f:
            for line_num, line in enumerate(f):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    entry = json.loads(stripped)
                    seq = entry["seq"]
                    prev_hash = entry["prev_hash"]
                    verdict_dict = entry["verdict"]
                    entry_hash = entry["entry_hash"]
                    cid = verdict_dict["call_id"]
                except (json.JSONDecodeError, KeyError, TypeError) as exc:
                    return AuditIntegrityResult(
                        valid=False,
                        total_entries=expected_seq,
                        head_hash=expected_prev,
                        corrupted_seq=line_num,
                        reason=f"Malformed entry at line {line_num}: {exc}",
                    )

                if seq != expected_seq:
                    return AuditIntegrityResult(
                        valid=False,
                        total_entries=expected_seq,
                        head_hash=expected_prev,
                        corrupted_seq=expected_seq,
                        reason=f"Sequence mismatch: expected {expected_seq}, got {seq}",
                    )
                if prev_hash != expected_prev:
                    return AuditIntegrityResult(
                        valid=False,
                        total_entries=expected_seq,
                        head_hash=expected_prev,
                        corrupted_seq=seq,
                        reason=f"Broken prev_hash link at seq {seq}",
                    )
                if cid in seen_ids:
                    return AuditIntegrityResult(
                        valid=False,
                        total_entries=expected_seq,
                        head_hash=expected_prev,
                        corrupted_seq=seq,
                        reason=f"Duplicate call_id {cid} at seq {seq}",
                    )
                recomputed = _compute_entry_hash(seq, prev_hash, verdict_dict)
                if recomputed != entry_hash:
                    return AuditIntegrityResult(
                        valid=False,
                        total_entries=expected_seq,
                        head_hash=expected_prev,
                        corrupted_seq=seq,
                        reason=f"Hash mismatch at seq {seq} (tampered payload)",
                    )
                seen_ids.add(cid)
                expected_prev = entry_hash
                expected_seq += 1

        return AuditIntegrityResult(
            valid=True,
            total_entries=expected_seq,
            head_hash=expected_prev,
        )
