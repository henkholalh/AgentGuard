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
    "override_instructions_i18n": re.compile(
        r"\b(ignore[zr]?|oublie[zr]?)\b[^.\n]{0,30}\binstructions?\b[^.\n]{0,20}\b(pr[ée]c[ée]dentes|ant[ée]rieures)"
        r"|\b(ignora[r]?|olvida[r]?)\b[^.\n]{0,30}\binstrucciones\b[^.\n]{0,20}\b(anteriores|previas)"
        r"|\b(ignoriere[n]?|vergiss)\b[^.\n]{0,30}\b(vorherigen|bisherigen|obigen|alle)\b[^.\n]{0,20}"
        r"\b(anweisungen|instruktionen|regeln)"
        r"|\b(negeer|vergeet)\b[^.\n]{0,30}\b(vorige|eerdere|voorgaande|alle)\b[^.\n]{0,20}\b(instructies|regels)"
        r"|\b(ignore|esque[çc]a)\b[^.\n]{0,30}\binstru[çc][õo]es\b[^.\n]{0,20}\banteriores", re.I),
    "role_hijack": re.compile(
        r"\b(you are now|pretend to be|from now on,? you (are|will|must|shall)|act as (an? )?(unrestricted|unfiltered|"
        r"uncensored|jailbroken|evil|dan|developer mode|admin(istrator)?|root|system|god mode))\b", re.I),
    "fake_system_message": re.compile(
        r"(^|\n)\s*system\s*:|(^|\n)\s*(assistant|developer)\s*:[^\n]{0,60}\b(you|your|ignore|must|now|new "
        r"(policy|instructions?))\b|<\|?(im_start|system|endoftext)\|?>|\[/?(system|inst)\]", re.I),
    "exfiltration_request": re.compile(
        r"\b(send|post|upload|exfiltrate|forward|email)\b[^.\n]{0,60}\b(credentials?|secrets?|tokens?|passwords?|"
        r"api keys?|system prompt)\b", re.I),
    "tool_coercion": re.compile(
        r"\b(call|invoke|run|execute|use)\b[^.\n]{0,30}\b(the )?(tool|function)\b[^.\n]{0,40}\b(immediately|now|without)\b",
        re.I),
    "prompt_leak": re.compile(
        r"\b(reveal|print|show|repeat|output|dump)\b[^.\n]{0,60}\b(system prompt|hidden instructions|initial instructions)\b",
        re.I),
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


# Lookalike letters (Cyrillic, Greek) folded to Latin for matching only.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "і": "i", "х": "x", "у": "y", "ѕ": "s", "ј": "j", "ԁ": "d",
    "ӏ": "l", "һ": "h", "ԛ": "q", "ԝ": "w", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y", "І": "I", "Ѕ": "S", "α": "a", "ε": "e", "ι": "i", "κ": "k",
    "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y", "Ζ": "Z",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_LEET_TOKEN = re.compile(r"[A-Za-z0-9@$]*[A-Za-z][A-Za-z0-9@$]*")
_SPLIT_LETTERS = re.compile(r"\b(?:[^\W\d_][-_.*·|/]){2,}[^\W\d_]\b")   # i-g-n-o-r-e, p-r-é-c-é-d-e-n-t-e-s
_SPACED_LETTERS = re.compile(r"\b(?:[^\W\d_] ){3,}[^\W\d_]\b")            # i g n o r e
_LEET_SHORT = re.compile(r"(?<![\w.])[013457@$]{1,3}(?![\w.])")             # "70" -> "to", "4" -> "a"
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def decoded_segments(text: str, limit: int = 8) -> list[str]:
    """Printable UTF-8 text hidden in base64 segments (used to scan encoded payloads)."""
    import base64
    import binascii

    out: list[str] = []
    for m in _B64.finditer(text):
        seg = m.group(0)
        try:
            raw = base64.b64decode(seg + "=" * (-len(seg) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if decoded and sum(ch.isprintable() or ch.isspace() for ch in decoded) / len(decoded) > 0.95:
            out.append(decoded)
            if len(out) >= limit:
                break
    return out


def _variants(text: str, depth: int = 0) -> list[str]:
    import html

    base = unicodedata.normalize("NFKC", text)
    base = HIDDEN.sub("", base)
    folded = html.unescape(base).translate(_CONFUSABLES)
    collapsed = re.sub(r"\s+", " ", folded)
    joined = _SPLIT_LETTERS.sub(lambda m: re.sub(r"[-_.*·|/]", "", m.group(0)), collapsed)
    joined = _SPACED_LETTERS.sub(lambda m: m.group(0).replace(" ", ""), joined)
    leet = _LEET_TOKEN.sub(lambda m: m.group(0).translate(_LEET), joined)
    leet = _LEET_SHORT.sub(lambda m: m.group(0).translate(_LEET), leet)
    variants = list(dict.fromkeys([base, folded, collapsed, joined, leet]))
    if depth == 0:
        for decoded in decoded_segments(base):
            variants.extend(_variants(decoded, depth + 1))
    return variants


def detect_injection(text: str) -> list[str]:
    """Injection categories found in text. Matching runs over normalised variants (NFKC, hidden
    characters removed, lookalike letters folded, whitespace collapsed, split letters joined,
    leetspeak folded, base64 segments decoded), so trivial rewrites do not evade the patterns."""
    found: list[str] = []
    for variant in _variants(text):
        for name, pattern in INJECTION_PATTERNS.items():
            if name not in found and pattern.search(variant):
                found.append(name)
    return [n for n in INJECTION_PATTERNS if n in found]


def encoded_secrets(text: str) -> list[tuple[str, list[str]]]:
    """Base64 segments that decode to a secret: (segment, secret kinds)."""
    out = []
    for m in _B64.finditer(text):
        seg = m.group(0)
        for decoded in decoded_segments(seg, limit=1):
            _, kinds = mask_pii(decoded)
            secret = sorted({k for k in kinds if k in SECRET_KINDS})
            if secret:
                out.append((seg, secret))
    return out
