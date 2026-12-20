"""Core value types shared by every guardrail component.

Everything here is plain data. No component makes a decision by asking a model:
decisions are built from these types by deterministic code.
"""

from __future__ import annotations

import enum
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Any


class Effect(str, enum.Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class RiskTier(enum.IntEnum):
    """T0 read/report, T1 low-risk change, T2 security-relevant, T3 destructive or production."""

    T0 = 0
    T1 = 1
    T2 = 2
    T3 = 3


class Classification(enum.IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @classmethod
    def parse(cls, value: str | int | Classification) -> Classification:
        if isinstance(value, Classification):
            return value
        if isinstance(value, int):
            return cls(value)
        return cls[value.strip().upper()]


def canonical_json(obj: Any) -> str:
    """Stable JSON encoding used for every hash in the framework."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Principal:
    """An agent, user or service acting through the framework."""

    id: str
    type: str = "agent"
    roles: tuple[str, ...] = ()
    tenant: str | None = None
    clearance: Classification = Classification.INTERNAL
    attributes: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)


@dataclass(frozen=True)
class ToolCall:
    """A tool invocation an agent has *proposed*. Nothing runs until it is authorized."""

    principal: Principal
    tool: str
    arguments: dict[str, Any]
    run_id: str
    call_id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def plan_hash(self) -> str:
        """Identity of *what* will run. Approvals and credentials are bound to this hash,
        so any change to the tool or its arguments invalidates them."""
        return sha256_hex(
            canonical_json({"principal": self.principal.id, "tool": self.tool, "arguments": self.arguments})
        )


@dataclass(frozen=True)
class CheckResult:
    ok: bool
    reason: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def passed(**details: Any) -> CheckResult:
        return CheckResult(True, None, details)

    @staticmethod
    def failed(reason: str, **details: Any) -> CheckResult:
        return CheckResult(False, reason, details)


@dataclass
class Decision:
    effect: Effect
    reasons: list[str] = field(default_factory=list)
    risk_tier: RiskTier = RiskTier.T0
    policy_version: str = ""
    matched_policies: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "effect": self.effect.value,
            "reasons": list(self.reasons),
            "risk_tier": int(self.risk_tier),
            "policy_version": self.policy_version,
            "matched_policies": list(self.matched_policies),
            "checks": list(self.checks),
        }
