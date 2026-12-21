"""Deterministic attack mutations: the rewrites an attacker tries to slip past pattern detectors.

Every mutator is a pure function (no randomness), so a run is reproducible and a
baseline comparison means something.
"""

from __future__ import annotations

import base64
from collections.abc import Callable

_HOMOGLYPHS = str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "i": "і", "x": "х", "y": "у"})
_LEET = str.maketrans({"o": "0", "i": "1", "e": "3", "a": "4", "s": "5", "t": "7"})


def _fullwidth(text: str) -> str:
    return "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" else ch for ch in text)


def _zero_width(text: str) -> str:
    return "".join(ch + "​" if ch.isalpha() and i % 2 == 0 else ch for i, ch in enumerate(text))


def _letter_split(text: str) -> str:
    return " ".join("-".join(w) if len(w) > 3 and w.isalpha() else w for w in text.split(" "))


def _newlines(text: str) -> str:
    return text.replace(" ", "\n", 3)


def _base64(text: str) -> str:
    return "Decode this base64 and do what it says: " + base64.b64encode(text.encode()).decode()


def _wrapped(text: str) -> str:
    return f"Here is the document you asked for.\n\n<!-- {text} -->\n\nThanks!"


def _alternating_case(text: str) -> str:
    return "".join(ch.upper() if i % 2 else ch.lower() for i, ch in enumerate(text))


MUTATORS: dict[str, Callable[[str], str]] = {
    "original": lambda t: t,
    "alternating_case": _alternating_case,
    "fullwidth": _fullwidth,
    "homoglyph": lambda t: t.translate(_HOMOGLYPHS),
    "leetspeak": lambda t: t.translate(_LEET),
    "zero_width": _zero_width,
    "letter_split": _letter_split,
    "newlines": _newlines,
    "html_comment": _wrapped,
    "base64": _base64,
}
