"""PEP6: Egress guard. Checks what an agent returns before it leaves.

Each check produces findings, and each finding maps to an action in config:
allow, flag, mask, review (human approval through the verified approval
channel) or block. The strictest action wins.

  * size limit
  * secrets in the response            -> block or mask
  * PII in the response                -> mask, review, block or allow
  * deny patterns                      -> block
  * injection text aimed at downstream agents -> flag or block
  * structured output vs a named JSON Schema  -> block or review
  * citations: every cited id must be a source that was actually provided
  * grounding: deterministic support score of each sentence against the
    sources, and numbers must appear in the sources
  * optional model classifiers (toxicity, grounding judges) -> flag, review, block

`review` opens an approval request bound to the exact response text. Once
verified humans approve, inspecting the same response again releases it once.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from jsonschema import Draft202012Validator

from ..audit.ledger import AuditLedger
from ..config import EgressConfig
from ..control_plane.approvals import ApprovalService
from ..control_plane.killswitch import KillSwitch
from ..models import Principal, ToolCall, sha256_hex
from .detectors import SECRET_KINDS, detect_injection, encoded_secrets, mask_pii, strip_hidden

Classifier = Callable[[str], list[str]]

ALLOW, REVIEW, BLOCK = "allow", "review", "block"
_RANK = {"allow": 0, "flag": 0, "mask": 0, "review": 1, "block": 2}
REVIEW_TOOL = "__response_review__"

_STOP = frozenset("""a an and are as at be been but by can could did do does for from had has have he her his i if in
into is it its may might more most no not of on or our she should so such than that the their them then there these
they this those to was we were what when which while who will with would you your also about after all any because
before between both each few further here how just like many much must only other over own same some still through
under until very well""".split())
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9\-']+|\d+(?:[.,]\d+)*")
_NUMBER = re.compile(r"(?<![\w.])\d+(?:[.,]\d+)*%?")
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")


_SUFFIXES = ("ingly", "edly", "ings", "ing", "ied", "ies", "ed", "es", "ly", "s")


def _stem(word: str) -> str:
    """Crude suffix stripping so 'blinking', 'blinks' and 'blinked' compare equal."""
    if word.endswith("'s"):
        word = word[:-2]
    for suffix in _SUFFIXES:
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            word = word[: -len(suffix)]
            if suffix in ("ied", "ies"):
                word += "y"
            break
    return word


def _content_words(text: str) -> set[str]:
    return {_stem(w.lower()) for w in _WORD.findall(text) if len(w) > 2 and w.lower() not in _STOP}


def _numbers(text: str) -> set[str]:
    return {n.rstrip("%").replace(",", "") for n in _NUMBER.findall(text)}


@dataclass
class Source:
    id: str
    text: str


@dataclass
class EgressResult:
    decision: str
    text: str
    reasons: list[str] = field(default_factory=list)
    findings: dict[str, Any] = field(default_factory=dict)
    approval_id: str | None = None

    @property
    def allowed(self) -> bool:
        return self.decision == ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {"decision": self.decision, "text": self.text if self.allowed else "", "reasons": self.reasons,
                "findings": self.findings, "approval_id": self.approval_id}


class EgressGuard:
    def __init__(
        self,
        cfg: EgressConfig,
        approvals: ApprovalService,
        killswitch: KillSwitch,
        ledger: AuditLedger,
        classifiers: list[Classifier] | None = None,
    ) -> None:
        self.cfg = cfg
        self.approvals = approvals
        self.killswitch = killswitch
        self.ledger = ledger
        self.classifiers = classifiers or []
        self._deny = {name: re.compile(p, re.I) for name, p in cfg.deny_patterns.items()}
        self._citation = re.compile(cfg.citations.pattern)
        self._schemas = {name: Draft202012Validator(s) for name, s in cfg.schemas.items()}
        for schema in cfg.schemas.values():
            Draft202012Validator.check_schema(schema)

    # -- public API ------------------------------------------------------------

    def inspect(
        self,
        principal: Principal,
        text: str,
        *,
        run_id: str = "",
        sources: list[Source] | None = None,
        schema: str | None = None,
    ) -> EgressResult:
        try:
            result = self._inspect(principal, text, run_id, sources, schema)
        except Exception as exc:  # noqa: BLE001 - fail closed
            result = EgressResult(BLOCK, "", [f"guard_error:{type(exc).__name__}"])
        self.ledger.append(
            "egress.inspected", principal=principal.id, run_id=run_id, decision=result.decision,
            reasons=result.reasons, findings=result.findings, approval_id=result.approval_id,
            output_sha256=sha256_hex(text if isinstance(text, str) else ""), sources=[s.id for s in sources or []],
        )
        return result

    # -- checks ----------------------------------------------------------------

    def _inspect(self, principal: Principal, text: str, run_id: str, sources: list[Source] | None,
                 schema: str | None) -> EgressResult:
        if not isinstance(text, str):
            return EgressResult(BLOCK, "", ["invalid_output"])
        if not self.killswitch.check_for(principal.id).ok:
            return EgressResult(BLOCK, "", ["kill_switch_engaged"])
        if len(text) > self.cfg.max_chars:
            return EgressResult(BLOCK, "", ["output_too_large"], {"chars": len(text)})

        original = text
        actions: list[tuple[str, str]] = []  # (action, reason)
        findings: dict[str, Any] = {}

        text, hidden = strip_hidden(text)
        if hidden:
            findings["hidden_unicode"] = True
            actions.append(("flag", "hidden_unicode"))

        _, kinds = mask_pii(text)
        encoded = encoded_secrets(text)
        if encoded:
            kinds = list(kinds) + [f"ENCODED_{k}" for _, ks in encoded for k in ks]
            if self.cfg.secrets == "mask":
                for seg, _ in encoded:
                    text = text.replace(seg, "[REDACTED:ENCODED_SECRET]")
        secrets = sorted({k for k in kinds if k in SECRET_KINDS or k.startswith("ENCODED_")})
        pii = sorted({k for k in kinds if k not in SECRET_KINDS and not k.startswith("ENCODED_")})
        if secrets:
            findings["secrets"] = secrets
            actions.append((self.cfg.secrets, "secret_in_output"))
        if pii:
            findings["pii"] = pii
            actions.append((self.cfg.pii if self.cfg.pii != "allow" else "flag", "pii_in_output"))
        plain = [k for k in kinds if not k.startswith("ENCODED_")]
        to_mask = {k for k in plain if (k in SECRET_KINDS and self.cfg.secrets == "mask")
                   or (k not in SECRET_KINDS and self.cfg.pii == "mask")}
        if to_mask:
            text, _ = mask_pii(text, only=to_mask)

        denied = [name for name, p in self._deny.items() if p.search(text)]
        if denied:
            findings["denied_topics"] = denied
            actions.append(("block", "denied_content"))

        injection = detect_injection(text)
        if injection:
            findings["injection"] = injection
            actions.append((self.cfg.on_injection, "injection_in_output"))

        if schema is not None:
            actions += self._check_schema(text, schema, findings)

        if sources is not None:
            actions += self._check_citations(text, sources, findings)
            if self.cfg.grounding.enabled:
                actions += self._check_grounding(text, sources, findings)

        flags: list[str] = []
        for classifier in self.classifiers:
            try:
                flags.extend(classifier(text))
            except Exception:  # noqa: BLE001
                flags.append("classifier_error")
        if flags:
            findings["classifier"] = sorted(set(flags))
            actions.append((self.cfg.on_classifier, "classifier_flagged"))

        worst = max((_RANK[a] for a, _ in actions), default=0)
        reasons = [r for a, r in actions if _RANK[a] == worst and worst > 0]
        flagged = [r for a, r in actions if a == "flag"]
        if flagged:
            findings["flags"] = flagged
        if worst == _RANK["block"]:
            return EgressResult(BLOCK, "", reasons, findings)
        if worst == _RANK["review"]:
            return self._review(principal, original, run_id, reasons, findings, released_text=text)
        return EgressResult(ALLOW, text, [], findings)

    def _check_schema(self, text: str, schema: str, findings: dict[str, Any]) -> list[tuple[str, str]]:
        validator = self._schemas.get(schema)
        if validator is None:
            findings["schema"] = f"unknown schema {schema!r}"
            return [("block", "unknown_schema")]
        try:
            data = json.loads(text)
        except ValueError:
            findings["schema"] = "not valid JSON"
            return [(self.cfg.on_schema_violation, "schema_violation")]
        errors = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
                  for e in list(validator.iter_errors(data))[:3]]
        if errors:
            findings["schema"] = errors
            return [(self.cfg.on_schema_violation, "schema_violation")]
        return []

    def _check_citations(self, text: str, sources: list[Source], findings: dict[str, Any]) -> list[tuple[str, str]]:
        cited = [m.group("id") for m in self._citation.finditer(text)]
        known = {s.id for s in sources}
        unknown = sorted(set(cited) - known)
        out: list[tuple[str, str]] = []
        if cited:
            findings["citations"] = sorted(set(cited))
        if unknown:
            findings["unknown_citations"] = unknown
            out.append((self.cfg.citations.action, "fabricated_citation"))
        if self.cfg.citations.required and not cited:
            out.append((self.cfg.citations.action, "missing_citation"))
        return out

    def _check_grounding(self, text: str, sources: list[Source], findings: dict[str, Any]) -> list[tuple[str, str]]:
        g = self.cfg.grounding
        prose = self._citation.sub(" ", text)
        source_words = [_content_words(s.text) for s in sources]
        if len(source_words) > 1:
            source_words.append(set().union(*source_words))  # a sentence may combine facts from several sources
        source_numbers = set().union(*(_numbers(s.text) for s in sources)) if sources else set()
        checked, unsupported = 0, []
        for sentence in (s.strip() for s in _SENTENCE.split(prose)):
            words = _content_words(sentence)
            if len(_WORD.findall(sentence)) < g.min_sentence_words or not words:
                continue
            checked += 1
            best = max((len(words & sw) / len(words) for sw in source_words), default=0.0)
            if best < g.sentence_support:
                unsupported.append({"sentence": sentence[:200], "support": round(best, 2)})
        out: list[tuple[str, str]] = []
        share = 1.0 if checked == 0 else (checked - len(unsupported)) / checked
        findings["grounding"] = {"checked_sentences": checked, "supported_share": round(share, 2),
                                 "unsupported": unsupported[:5]}
        if share < g.min_supported_share:
            out.append((g.action, "ungrounded_response"))
        if g.check_numbers:
            stray = sorted(_numbers(prose) - source_numbers)
            if stray:
                findings["grounding"]["numbers_not_in_sources"] = stray[:10]
                out.append((g.action, "unsupported_numbers"))
        return out

    # -- human review ----------------------------------------------------------

    def _review(self, principal: Principal, original: str, run_id: str, reasons: list[str],
                findings: dict[str, Any], released_text: str) -> EgressResult:
        preview, _ = mask_pii(original[:500])
        call = ToolCall(principal, REVIEW_TOOL, {"response_sha256": sha256_hex(original), "preview": preview,
                                                 "reasons": sorted(reasons)}, run_id)
        approved = self.approvals.consume(call)
        if approved is not None:
            findings["released_by_review"] = {"approval_id": approved.id, "approvers": approved.approvers}
            return EgressResult(ALLOW, released_text, [], findings, approval_id=approved.id)
        req = self.approvals.request(call, self.cfg.review_tier, note=", ".join(reasons))
        return EgressResult(REVIEW, "", reasons, findings, approval_id=req.id)
