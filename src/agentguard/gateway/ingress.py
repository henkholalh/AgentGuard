"""PEP1: Ingress guard. Checks what users and external systems send to an agent.

Runs before any text reaches an agent or an external LLM:

  1. kill switch (global, or this caller)
  2. rate limit per caller
  3. size and token-estimate limits
  4. hidden Unicode stripped (and recorded)
  5. prompt-injection detection          -> block or flag
  6. deny patterns (unsupported requests) -> block
  7. secrets                             -> block or mask
  8. PII                                 -> mask, block or allow
  9. optional model classifiers          -> can only block or flag

Every decision is audited. The result carries the sanitized text that may be
forwarded; on BLOCK nothing may be forwarded.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..audit.ledger import AuditLedger
from ..config import IngressConfig
from ..control_plane.killswitch import KillSwitch
from ..control_plane.rate_limits import RateLimiter
from ..models import sha256_hex
from .detectors import SECRET_KINDS, detect_injection, mask_pii, strip_hidden

Classifier = Callable[[str], list[str]]

ALLOW, BLOCK = "allow", "block"


@dataclass
class IngressResult:
    decision: str
    text: str
    reasons: list[str] = field(default_factory=list)
    findings: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.decision == ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {"decision": self.decision, "text": self.text if self.allowed else "", "reasons": self.reasons,
                "findings": self.findings}


class IngressGuard:
    def __init__(
        self,
        cfg: IngressConfig,
        limiter: RateLimiter,
        killswitch: KillSwitch,
        ledger: AuditLedger,
        classifiers: list[Classifier] | None = None,
    ) -> None:
        self.cfg = cfg
        self.limiter = limiter
        self.killswitch = killswitch
        self.ledger = ledger
        self.classifiers = classifiers or []
        self._deny = {name: re.compile(p, re.I) for name, p in cfg.deny_patterns.items()}

    def inspect(self, caller: str, text: str, *, run_id: str | None = None, channel: str = "user") -> IngressResult:
        try:
            result = self._inspect(caller, text)
        except Exception as exc:  # noqa: BLE001 - fail closed
            result = IngressResult(BLOCK, "", [f"guard_error:{type(exc).__name__}"])
        self.ledger.append(
            "ingress.inspected", caller=caller, run_id=run_id, channel=channel, decision=result.decision,
            reasons=result.reasons, findings=result.findings, input_sha256=sha256_hex(text if isinstance(text, str) else ""),
            chars=len(text) if isinstance(text, str) else None,
        )
        return result

    def _inspect(self, caller: str, text: str) -> IngressResult:
        reasons: list[str] = []
        findings: dict[str, Any] = {}
        if not isinstance(text, str):
            return IngressResult(BLOCK, "", ["invalid_input"])

        if not self.killswitch.check_for(caller).ok:
            return IngressResult(BLOCK, "", ["kill_switch_engaged"])
        rate = self.limiter.hit(f"ingress:{caller}", self.cfg.rate_limit)
        if not rate.ok:
            return IngressResult(BLOCK, "", [rate.reason or "rate_limited"], {"retry_after": rate.details.get("retry_after")})

        if len(text) > self.cfg.max_chars:
            return IngressResult(BLOCK, "", ["input_too_large"], {"chars": len(text), "limit": self.cfg.max_chars})
        if (len(text) + 3) // 4 > self.cfg.max_tokens_estimate:
            return IngressResult(BLOCK, "", ["input_token_estimate_exceeded"])

        text, hidden = strip_hidden(text)
        if hidden:
            findings["hidden_unicode"] = True

        injection = detect_injection(text)
        if injection:
            findings["injection"] = injection
            if self.cfg.on_injection == "block":
                reasons.append("prompt_injection")

        denied = [name for name, pattern in self._deny.items() if pattern.search(text)]
        if denied:
            findings["denied_topics"] = denied
            reasons.append("unsupported_request")

        _, kinds = mask_pii(text)
        secrets = sorted({k for k in kinds if k in SECRET_KINDS})
        pii = sorted({k for k in kinds if k not in SECRET_KINDS})
        if secrets:
            findings["secrets"] = secrets
            if self.cfg.secrets == "block":
                reasons.append("secret_in_input")
        if pii:
            findings["pii"] = pii
            if self.cfg.pii == "block":
                reasons.append("pii_in_input")
        to_mask = {k for k in kinds if (k in SECRET_KINDS and self.cfg.secrets == "mask")
                   or (k not in SECRET_KINDS and self.cfg.pii == "mask")}
        if to_mask:
            text, _ = mask_pii(text, only=to_mask)

        flags: list[str] = []
        for classifier in self.classifiers:
            try:
                flags.extend(classifier(text))
            except Exception:  # noqa: BLE001 - a failing classifier flags, never clears
                flags.append("classifier_error")
        if flags:
            findings["classifier"] = sorted(set(flags))
            if self.cfg.on_classifier == "block":
                reasons.append("classifier_flagged")

        return IngressResult(BLOCK if reasons else ALLOW, "" if reasons else text, reasons, findings)
