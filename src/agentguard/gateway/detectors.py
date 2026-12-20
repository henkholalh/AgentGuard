"""Deterministic detectors shared by every guard (ingress, tool results, egress).

They are a baseline: fast, explainable and free of model calls. Model-based
classifiers plug in at each guard and can only add findings.
"""

from __future__ import annotations

import re
import unicodedata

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

HIDDEN = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")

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


def mask_pii(text: str, only: frozenset[str] | set[str] | None = None) -> tuple[str, list[str]]:
    """Mask PII and secrets. Returns the masked text and the kinds found (all kinds, masked or not).
    With `only`, just those kinds are masked; the others are still reported."""
    found: list[str] = []
    for kind, pattern in PII_PATTERNS.items():
        def repl(m: re.Match[str], kind: str = kind) -> str:
            if kind == "CARD":
                digits = re.sub(r"\D", "", m.group(0))
                if not (13 <= len(digits) <= 19 and _luhn(digits)):
                    return m.group(0)
            found.append(kind)
            return f"[REDACTED:{kind}]" if only is None or kind in only else m.group(0)
        text = pattern.sub(repl, text)
    return text, found


SECRET_KINDS = frozenset({"PRIVATE_KEY", "AWS_ACCESS_KEY", "API_TOKEN", "BEARER"})


def strip_hidden(text: str) -> tuple[str, bool]:
    """Remove zero-width, bidi-override and tag characters used to hide instructions."""
    if HIDDEN.search(text):
        return HIDDEN.sub("", text), True
    return text, False


def detect_injection(text: str) -> list[str]:
    """Injection categories found in text (after Unicode normalisation)."""
    normalized = unicodedata.normalize("NFKC", text)
    return [name for name, pattern in INJECTION_PATTERNS.items() if pattern.search(normalized)]
