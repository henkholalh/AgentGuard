"""Result guard: everything a tool returns is untrusted data.

Before a tool result reaches the agent it is scanned for prompt-injection
patterns (indirect injection), hidden Unicode is stripped, PII and secrets are
masked, and oversize output is truncated. Detection only ever *restricts*: it
can flag or block a result, never grant anything.

The pattern lists are a deterministic baseline. A model-based classifier
(Bedrock Guardrails, Azure AI Content Safety, a local model) can be plugged in
via `classifiers`; its verdicts are merged the same way and can only add flags.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..config import ResultGuardConfig
from .detectors import HIDDEN as _HIDDEN
from .detectors import INJECTION_PATTERNS, PII_PATTERNS, mask_pii  # noqa: F401 - re-exported

@dataclass
class GuardReport:
    injection: list[str] = field(default_factory=list)
    pii: list[str] = field(default_factory=list)
    hidden_unicode: bool = False
    truncated: bool = False
    blocked: bool = False

    @property
    def flagged(self) -> bool:
        return bool(self.injection or self.hidden_unicode)

    def to_dict(self) -> dict[str, Any]:
        return {
            "injection": sorted(set(self.injection)), "pii": sorted(set(self.pii)),
            "hidden_unicode": self.hidden_unicode, "truncated": self.truncated, "blocked": self.blocked,
        }


Classifier = Callable[[str], list[str]]  # returns injection category names; may only add


class ResultGuard:
    OPAQUE_KEYS = frozenset({"data", "blob", "mimeType", "mime_type"})

    def __init__(self, cfg: ResultGuardConfig, classifiers: list[Classifier] | None = None) -> None:
        self.cfg = cfg
        self.classifiers = classifiers or []

    def scan_text(self, text: str, report: GuardReport) -> str:
        if _HIDDEN.search(text):
            report.hidden_unicode = True
            text = _HIDDEN.sub("", text)
        normalized = unicodedata.normalize("NFKC", text)
        for name, pattern in INJECTION_PATTERNS.items():
            if pattern.search(normalized):
                report.injection.append(name)
        for classifier in self.classifiers:
            try:
                report.injection.extend(classifier(normalized))
            except Exception:  # noqa: BLE001 - a failing classifier flags, it never clears
                report.injection.append("classifier_error")
        if self.cfg.mask_pii:
            text, kinds = mask_pii(text)
            report.pii.extend(kinds)
        return text

    def sanitize(self, value: Any, report: GuardReport | None = None) -> tuple[Any, GuardReport]:
        report = report or GuardReport()
        budget = [self.cfg.max_result_chars]

        def walk(v: Any, key: str | None = None) -> Any:
            if key in self.OPAQUE_KEYS:
                return v
            if isinstance(v, str):
                if len(v) > budget[0]:
                    report.truncated = True
                    v = v[: max(0, budget[0])]
                budget[0] -= len(v)
                return self.scan_text(v, report)
            if isinstance(v, dict):
                return {k: walk(item, k) for k, item in v.items()}
            if isinstance(v, (list, tuple)):
                return [walk(item) for item in v]
            return v

        clean = walk(value)
        if report.flagged and self.cfg.on_injection == "block":
            report.blocked = True
        return clean, report
