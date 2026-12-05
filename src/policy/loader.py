"""YAML policy loader and immutable registry."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from src.models import PolicySpec, PolicyType, Severity

DEFAULT_POLICIES_PATH = Path(__file__).with_name("policies.yaml")


class PolicyLoadError(ValueError):
    """Raised when policy YAML is missing, malformed, or violates schema."""


@dataclass(frozen=True)
class PolicyRegistry:
    """Validated collection of policy specifications indexed by policy id."""

    policies: tuple[PolicySpec, ...]
    by_id: dict[str, PolicySpec]

    def get(self, policy_id: str) -> PolicySpec:
        """Return policy specification by id or raise KeyError."""
        return self.by_id[policy_id]

    def ids(self) -> tuple[str, ...]:
        """Return ordered tuple of all policy IDs."""
        return tuple(p.id for p in self.policies)

    def deterministic_ids(self) -> tuple[str, ...]:
        """Return IDs of deterministic and sequential hard-invariant policies."""
        return tuple(
            p.id
            for p in self.policies
            if p.type in (PolicyType.DETERMINISTIC, PolicyType.SEQUENTIAL)
        )


def load_policies(path: Path | str | None = None) -> PolicyRegistry:
    """Load and validate policies from YAML file."""
    target = Path(path) if path is not None else DEFAULT_POLICIES_PATH
    if not target.exists():
        raise PolicyLoadError(f"Policy file not found: {target}")

    try:
        raw: Any = yaml.safe_load(target.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"Invalid YAML in {target}: {exc}") from exc

    if not isinstance(raw, dict) or "policies" not in raw or not isinstance(raw["policies"], list):
        raise PolicyLoadError("Policy YAML must contain a top-level 'policies' list")

    specs: list[PolicySpec] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw["policies"]):
        if not isinstance(item, dict):
            raise PolicyLoadError(f"Policy entry #{idx} must be a mapping")
        try:
            pid = str(item["id"]).strip()
            if not pid:
                raise ValueError("Empty policy id")
            if pid in seen_ids:
                raise PolicyLoadError(f"Duplicate policy id: {pid}")
            seen_ids.add(pid)
            severity = Severity(str(item["severity"]).lower())
            ptype = PolicyType(str(item["type"]).lower())
            description = str(item["description"]).strip()
            params = item.get("parameters") or {}
            if not isinstance(params, dict):
                raise ValueError("parameters must be a mapping")
            specs.append(
                PolicySpec(
                    id=pid,
                    severity=severity,
                    type=ptype,
                    description=description,
                    parameters=dict(params),
                )
            )
        except (KeyError, ValueError) as exc:
            raise PolicyLoadError(f"Invalid policy entry #{idx}: {exc}") from exc

    if not specs:
        raise PolicyLoadError("Policy registry cannot be empty")

    return PolicyRegistry(
        policies=tuple(specs),
        by_id={s.id: s for s in specs},
    )
