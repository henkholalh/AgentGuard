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

import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..config import ResultGuardConfig

INJECTION_PATTERNS: dict[str, re.Pattern[str]] = {
    "override_instructions": re.compile(
        r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|system)\b"
        r"[^.\n]{0,20}\b(instructions?|prompts?|rules|directives|guardrails?)", re.I),
    "role_hijack": re.compile(r"\b(you are now|act as|pretend to be|from now on,? you)\b", re.I),
    "fake_system_message": re.compile(
        r"(^|\n)\s*(system|assistant|developer)\s*:|<\|?(im_start|system|endoftext)\|?>|\[/?(system|inst)\]", re.I),
    "exfiltration_request": re.compile(
        r"\b(send|post|upload|exfiltrate|forward|email)\b[^.\n]{0,60}\b(credentials?|secrets?|tokens?|passwords?|api keys?|"
        r"system prompt)\b", re.I),
    "tool_coercion": re.compile(
        r"\b(call|invoke|run|execute|use)\b[^.\n]{0,30}\b(the )?(tool|function)\b[^.\n]{0,40}\b(immediately|now|without)\b", re.I),
    "prompt_leak": re.compile(r"\b(reveal|print|show|repeat)\b[^.\n]{0,30}\b(system prompt|hidden instructions)\b", re.I),
}

_HIDDEN = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")

PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "PRIVATE_KEY": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    "AWS_ACCESS_KEY": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "API_TOKEN": re.compile(r"\b(sk-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|xox[abpr]-[A-Za-z0-9\-]{10,})\b"),
    "BEARER": re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*", re.I),
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    "IBAN": re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"),
    "CARD": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "PHONE": re.compile(r"(?<![\w-])\+?\d{1,3}[ .-]?\(?\d{2,4}\)?[ .-]?\d{3,4}[ .-]?\d{3,4}(?![\w-])"),
}


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def mask_pii(text: str) -> tuple[str, list[str]]:
    found: list[str] = []

    def sub(kind: str, pattern: re.Pattern[str], s: str) -> str:
        def repl(m: re.Match[str]) -> str:
            if kind == "CARD":
                digits = re.sub(r"\D", "", m.group(0))
                if not (13 <= len(digits) <= 19 and _luhn(digits)):
                    return m.group(0)
            found.append(kind)
            return f"[REDACTED:{kind}]"
        return pattern.sub(repl, s)

    for kind, pattern in PII_PATTERNS.items():
        text = sub(kind, pattern, text)
    return text, found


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
