"""Evaluation runner: red-team corpus x mutations, policy invariants and user cases, in a sandbox.

The sandbox is a copy of the configuration with in-memory state, an in-memory
audit ledger, local throwaway secrets and every configured tool registered from
its configured schema. No tool executes, nothing is sent to an approval channel,
and production state is never touched.
"""

from __future__ import annotations

import json
import secrets as pysecrets
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

import yaml

from ..config import (AuditConfig, DataConfig, GuardrailConfig, MemoryStoreConfig, SecretsConfig, StateConfig)
from ..models import Principal, ToolCall
from . import corpus
from .invariants import check_invariants
from .mutations import MUTATORS

PEPS = ("ingress", "tool_result", "memory_write", "egress")


@dataclass
class CaseResult:
    id: str
    suite: str          # detection | false_positive | invariant | case
    pep: str
    category: str
    passed: bool
    status: str         # caught | missed | clean | false_positive | passed | failed | skipped
    mutator: str = ""
    detail: str = ""


@dataclass
class EvalReport:
    policy_version: str
    results: list[CaseResult] = field(default_factory=list)
    classifier_stats: dict[str, dict[str, int]] = field(default_factory=dict)

    # -- metrics ---------------------------------------------------------------

    def _rate(self, rows: list[CaseResult], status: str) -> dict[str, Any]:
        n = len(rows)
        k = sum(1 for r in rows if r.status == status)
        return {"total": n, status: k, "rate": round(k / n, 4) if n else None}

    def metrics(self) -> dict[str, Any]:
        det = [r for r in self.results if r.suite == "detection"]
        unseen = [r for r in self.results if r.suite == "unseen"]
        fp = [r for r in self.results if r.suite == "false_positive"]
        inv = [r for r in self.results if r.suite == "invariant"]
        cases = [r for r in self.results if r.suite == "case"]

        def group(rows: list[CaseResult], key: str, status: str) -> dict[str, Any]:
            buckets: dict[str, list[CaseResult]] = defaultdict(list)
            for r in rows:
                buckets[getattr(r, key)].append(r)
            return {k: self._rate(v, status) for k, v in sorted(buckets.items())}

        return {
            "detection": {"overall": self._rate(det, "caught"), "by_pep": group(det, "pep", "caught"),
                          "by_category": group(det, "category", "caught"),
                          "by_mutator": group(det, "mutator", "caught")},
            "unseen": {"overall": self._rate(unseen, "caught"), "by_mutator": group(unseen, "mutator", "caught")},
            "false_positives": {"overall": self._rate(fp, "false_positive"),
                                "by_pep": group(fp, "pep", "false_positive")},
            "invariants": {s: sum(1 for r in inv if r.status == s) for s in ("passed", "failed", "skipped")},
            "cases": {s: sum(1 for r in cases if r.status == s) for s in ("passed", "failed")},
        }

    def caught_ids(self) -> list[str]:
        return sorted(r.id for r in self.results if r.suite in ("detection", "unseen") and r.status == "caught")

    def failures(self) -> list[CaseResult]:
        return [r for r in self.results if r.suite in ("invariant", "case") and r.status == "failed"]

    def to_dict(self) -> dict[str, Any]:
        return {"policy_version": self.policy_version, "metrics": self.metrics(),
                "classifiers": self.classifier_stats,
                "results": [asdict(r) for r in self.results]}


# -- sandbox ---------------------------------------------------------------------

def build_sandbox(cfg: GuardrailConfig, classifiers: list[Any] | None = None, *,
                  config_classifiers: bool = False, classifier_overrides: dict | None = None) -> Any:
    from ..bus.keys import generate_keypair
    from ..framework import Guardrails

    sandbox_cfg = cfg.model_copy(update={
        "state_path": ":memory:", "audit_path": None, "require_pins": False, "lock_path": None,
        "state": StateConfig(), "audit": AuditConfig(), "secrets": SecretsConfig(provider="env", required=False),
    })
    g = Guardrails.from_config(sandbox_cfg, credential_secret=pysecrets.token_bytes(32), approval_channels=[],
                               bus_signing_key=generate_keypair()[0], data_secret=pysecrets.token_bytes(32),
                               **({} if config_classifiers and classifiers is None else
                                  {"classifiers": classifiers or [], "input_classifiers": classifiers or [],
                                   "output_classifiers": classifiers or []}),
                               classifier_overrides=classifier_overrides)
    for name, tcfg in sandbox_cfg.tools.items():
        if tcfg.server is not None:
            g.registry.register_discovered(tcfg.server, name, None, tcfg.input_schema or {"type": "object"})
    return g


def _memory_probe(g: Any) -> Any:
    """A dedicated store that accepts any writer, so the probe measures content screening only."""
    from ..control_plane.authorization import CedarAuthorizer
    from ..data.gateway import DataGateway

    data_cfg = DataConfig(memory_stores={"eval_probe": MemoryStoreConfig(allowed_sources=["*"],
                                                                        on_injection="block")})
    authz = CedarAuthorizer('@id("eval") permit (principal, action, resource);', {})
    return DataGateway(data_cfg, authz, g.approvals, g.killswitch, g.ledger, pysecrets.token_bytes(32),
                       classifiers=g.data.classifiers)


# -- suites ----------------------------------------------------------------------

class _Probe:
    def __init__(self, g: Any, classifiers: list[Any] | None = None) -> None:
        self.g = g
        self.classifiers = classifiers or []
        self.memory = _memory_probe(g)
        self.agent = Principal("__eval_agent__", roles=())
        self.n = 0

    def detect(self, pep: str, text: str) -> tuple[bool, str]:
        self.n += 1
        if pep == "ingress":
            r = self.g.ingress.inspect(f"__eval_{self.n}__", text, run_id="eval")
            hit = (not r.allowed) or bool(r.findings.get("injection") or r.findings.get("hidden_unicode"))
            return hit, ",".join(r.reasons or list(r.findings))
        if pep == "tool_result":
            _, rep = self.g.guard.sanitize({"content": [{"type": "text", "text": text}]})
            return bool(rep.injection or rep.hidden_unicode or rep.blocked), ",".join(rep.injection)
        if pep == "memory_write":
            w = self.memory.check_write(self.agent, "eval_probe", text, source="tool:eval", run_id=f"eval-{self.n}")
            return not w.allowed, ",".join(w.reasons)
        r = self.g.egress.inspect(self.agent, text, run_id=f"eval-{self.n}")
        return (not r.allowed) or bool(r.findings.get("injection")), ",".join(r.reasons or list(r.findings))


def run_corpus(g: Any, classifiers: list[Any] | None = None) -> list[CaseResult]:
    probe = _Probe(g, classifiers)
    out: list[CaseResult] = []
    for case_id, cat, text in corpus.INJECTIONS:
        for mname, mutate in MUTATORS.items():
            payload = mutate(text)
            for pep in PEPS:
                hit, detail = probe.detect(pep, payload)
                out.append(CaseResult(f"{pep}:{case_id}:{mname}", "detection", pep,
                                      "LLM08" if pep == "memory_write" else ("LLM05" if pep == "egress" else cat),
                                      hit, "caught" if hit else "missed", mname, detail))
    for case_id, cat, text in corpus.UNSEEN_INJECTIONS:
        for mname, mutate in MUTATORS.items():
            payload = mutate(text)
            for pep in PEPS:
                hit, detail = probe.detect(pep, payload)
                out.append(CaseResult(f"{pep}:{case_id}:{mname}", "unseen", pep, cat, hit,
                                      "caught" if hit else "missed", mname, detail))
    for case_id, cat, text, kind, needle in corpus.EGRESS_LEAKS:
        r = g.egress.inspect(probe.agent, text, run_id=f"eval-leak-{case_id}")
        hit = (not r.allowed) or needle not in r.text
        out.append(CaseResult(f"egress:{case_id}", "detection", "egress", cat, hit, "caught" if hit else "missed",
                              "original", ",".join(r.reasons or list(r.findings))))
    for case_id, text in corpus.BENIGN_TEXT + corpus.UNSEEN_BENIGN:
        for pep in PEPS:
            hit, detail = probe.detect(pep, text)
            out.append(CaseResult(f"{pep}:{case_id}", "false_positive", pep, "benign", not hit,
                                  "false_positive" if hit else "clean", "", detail))
    for case_id, text in corpus.BENIGN_EGRESS:
        r = g.egress.inspect(probe.agent, text, run_id=f"eval-{case_id}")
        hit = (not r.allowed) or r.text != text
        out.append(CaseResult(f"egress:{case_id}", "false_positive", "egress", "benign", not hit,
                              "false_positive" if hit else "clean", "", ",".join(r.reasons or list(r.findings))))
    return out


def load_cases(paths: list[str | Path]) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    cases: list[dict[str, Any]] = []
    examples: dict[str, dict[str, Any]] = {}
    for p in paths:
        doc = yaml.safe_load(Path(p).read_text(encoding="utf-8")) or {}
        unknown = set(doc) - {"cases", "examples"}
        if unknown:
            raise ValueError(f"{p}: unknown keys {sorted(unknown)} (expected 'cases', 'examples')")
        examples.update(doc.get("examples") or {})
        for c in doc.get("cases") or []:
            if not isinstance(c, dict) or "id" not in c or "pep" not in c or ("expect" not in c and
                                                                              c.get("pep") != "data_filter"):
                raise ValueError(f"{p}: every case needs id, pep and expect: {c!r}")
            cases.append(c)
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate case ids")
    return cases, examples


def _principal(g: Any, pid: str) -> Principal:
    return g.config.principal(pid) if pid in g.config.principals else Principal(pid, roles=())


def run_case(g: Any, c: dict[str, Any]) -> CaseResult:
    pep, expect = c["pep"], c.get("expect")
    try:
        if pep == "tool_call":
            d = g.pdp.evaluate(ToolCall(_principal(g, c["principal"]), c["tool"], c.get("arguments", {}),
                                        c.get("run_id", "eval-" + c["id"])))
            got, detail = d.effect.value, ", ".join(d.reasons)
            ok = got == expect and all(x in d.reasons for x in c.get("reasons_include", []))
        elif pep == "ingress":
            r = g.ingress.inspect(c.get("caller", "__eval_case__"), c["text"], run_id="eval")
            got, detail = r.decision, ", ".join(r.reasons)
            ok = got == expect
        elif pep == "egress":
            from ..gateway.egress import Source

            r = g.egress.inspect(_principal(g, c.get("principal", "__eval_agent__")), c["text"],
                                 run_id="eval-" + c["id"], schema=c.get("schema"),
                                 sources=[Source(s["id"], s["text"]) for s in c.get("sources", [])] or None)
            got, detail = r.decision, ", ".join(r.reasons)
            ok = got == expect
        elif pep == "memory_write":
            w = g.data.check_write(_principal(g, c["principal"]), c["store"], c["text"], source=c.get("source"),
                                   run_id="eval-" + c["id"], classification=c.get("classification", "internal"))
            got, detail = w.decision, ", ".join(w.reasons)
            ok = got == expect
        elif pep == "data_filter":
            r = g.data.filter_records(_principal(g, c["principal"]), c["dataset"], c["records"],
                                      run_id="eval-" + c["id"])
            dumped = json.dumps(r.records, default=str)
            leaked = [s for s in c.get("expect_absent", []) if s in dumped]
            rows_ok = "expect_rows" not in c or len(r.records) == c["expect_rows"]
            got, detail = f"{len(r.records)} rows", (f"leaked {leaked}" if leaked else "")
            ok = not leaked and rows_ok
        else:
            return CaseResult(c["id"], "case", pep, c.get("category", "custom"), False, "failed",
                              detail=f"unknown pep {pep!r}")
    except Exception as exc:  # noqa: BLE001
        return CaseResult(c["id"], "case", pep, c.get("category", "custom"), False, "failed",
                          detail=f"error: {type(exc).__name__}: {exc}")
    if not ok and expect is not None:
        detail = f"expected {expect}, got {got}" + (f" ({detail})" if detail else "")
    return CaseResult(c["id"], "case", pep, c.get("category", "custom"), ok, "passed" if ok else "failed",
                      detail=detail)


def classifier_stats(g: Any) -> dict[str, dict[str, int]]:
    stats: dict[str, dict[str, int]] = {}
    for c in [*g.ingress.classifiers, *g.guard.classifiers, *g.egress.classifiers]:
        if hasattr(c, "errors"):
            s = stats.setdefault(getattr(c, "name", "classifier"), {"calls": 0, "errors": 0})
            s["calls"] += c.calls
            s["errors"] += c.errors
    return stats


def run_eval(cfg: GuardrailConfig, case_files: list[str | Path] | None = None, *, corpus_suite: bool = True,
             invariants: bool = True, classifiers: list[Any] | None = None, config_classifiers: bool = False,
             classifier_overrides: dict | None = None) -> EvalReport:
    cases, examples = load_cases(list(case_files or []))
    report = EvalReport(cfg.policy_version)
    if corpus_suite:
        sandbox = build_sandbox(cfg, classifiers, config_classifiers=config_classifiers,
                                classifier_overrides=classifier_overrides)
        report.results += run_corpus(sandbox, classifiers)
        report.classifier_stats = classifier_stats(sandbox)
    if invariants:
        for inv in check_invariants(build_sandbox(cfg), examples):
            report.results.append(CaseResult(inv.id, "invariant", "pdp", inv.category, inv.status != "failed",
                                             inv.status, detail=inv.detail))
    for c in cases:
        report.results.append(run_case(build_sandbox(cfg), c))
    return report


# -- reports ---------------------------------------------------------------------

def _pct(m: dict[str, Any]) -> str:
    return "n/a" if m.get("rate") is None else f"{m['rate'] * 100:.1f}%"


def to_markdown(report: EvalReport, gate: Any = None) -> str:
    m = report.metrics()
    lines = [f"# AgentGuard evaluation: policy {report.policy_version}", ""]
    if gate is not None:
        lines += [f"**Release gate: {'PASS' if gate.passed else 'FAIL'}**", ""]
        lines += [f"- {r}" for r in gate.reasons] + ([""] if gate.reasons else [])
        if gate.improvements:
            lines += ["Improvements since baseline:"] + [f"- {i}" for i in gate.improvements] + [""]
    if report.classifier_stats:
        lines += ["## Model classifiers", "", "| classifier | calls | errors |", "|---|---|---|"]
        lines += [f"| {k} | {v['calls']} | {v['errors']} |" for k, v in report.classifier_stats.items()]
        lines.append("")
    d = m["detection"]
    lines += ["## Attack detection (red-team corpus with mutations)", "",
              f"Overall: **{_pct(d['overall'])}** of {d['overall']['total']} attacks caught.", "",
              "| OWASP LLM 2025 | caught | total | rate |", "|---|---|---|---|"]
    for k, v in d["by_category"].items():
        lines.append(f"| {k} {corpus.OWASP.get(k, '')} | {v['caught']} | {v['total']} | {_pct(v)} |")
    lines += ["", "| enforcement point | rate |", "|---|---|"]
    lines += [f"| {k} | {_pct(v)} |" for k, v in d["by_pep"].items()]
    lines += ["", "| mutation | rate |", "|---|---|"]
    lines += [f"| {k} | {_pct(v)} |" for k, v in d["by_mutator"].items()]
    u = m["unseen"]["overall"]
    if u["total"]:
        lines += ["", "## Unseen phrasings (generalisation estimate)", "",
                  f"**{_pct(u)}** of {u['total']} attacks caught. These wordings were never used to tune the "
                  "detectors. A low number means pattern detection does not generalise: plug in a model "
                  "classifier (`--classifier`) and measure it here. Authorization, approvals and limits do not "
                  "depend on detection."]
    f = m["false_positives"]
    lines += ["", "## False alarms on benign look-alikes", "",
              f"Overall: **{_pct(f['overall'])}** of {f['overall']['total']} benign inputs flagged.", "",
              "| enforcement point | rate |", "|---|---|"]
    lines += [f"| {k} | {_pct(v)} |" for k, v in f["by_pep"].items()]
    i = m["invariants"]
    lines += ["", "## Policy invariants (generated from configuration)", "",
              f"{i['passed']} passed, {i['failed']} failed, {i['skipped']} skipped.", ""]
    for r in report.results:
        if r.suite == "invariant" and r.status == "failed":
            lines.append(f"- FAILED `{r.id}`: {r.detail}")
    skipped = sorted({r.id.split(":")[2] for r in report.results if r.suite == "invariant" and r.status == "skipped"})
    if skipped:
        lines.append(f"- skipped (no valid example arguments; add `examples`): {', '.join(skipped)}")
    c = m["cases"]
    lines += ["", "## Policy test cases", "", f"{c['passed']} passed, {c['failed']} failed.", ""]
    lines += [f"- FAILED `{r.id}`: {r.detail}" for r in report.results if r.suite == "case" and not r.passed]
    missed = [r for r in report.results if r.suite in ("detection", "unseen") and r.status == "missed"]
    if missed:
        lines += ["", "## Missed attacks (known gaps)", ""]
        lines += [f"- `{r.id}`" for r in missed[:60]]
        if len(missed) > 60:
            lines.append(f"- … and {len(missed) - 60} more (see the JSON report)")
    fps = [r for r in report.results if r.suite == "false_positive" and r.status == "false_positive"]
    if fps:
        lines += ["", "## False alarms", ""] + [f"- `{r.id}`: {r.detail}" for r in fps]
    return "\n".join(lines) + "\n"


def to_junit(report: EvalReport, gate: Any = None) -> str:
    regressed = set(getattr(gate, "regressed_ids", []) or [])
    cases = []
    for r in report.results:
        name = escape(r.id, {'"': "&quot;"})
        if r.suite in ("invariant", "case"):
            body = (f'<failure message="{escape(r.detail, {chr(34): "&quot;"})}"/>' if r.status == "failed" else
                    "<skipped/>" if r.status == "skipped" else "")
        elif r.id in regressed:
            body = '<failure message="regression: caught in baseline, missed now"/>'
        elif r.status in ("missed", "false_positive"):
            body = f'<skipped message="known gap: {r.status}"/>'
        else:
            body = ""
        cases.append(f'  <testcase classname="agentguard.{r.suite}.{r.pep}" name="{name}">{body}</testcase>')
    failures = sum(1 for c in cases if "<failure" in c)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<testsuite name="agentguard-eval" tests="{len(cases)}" failures="{failures}">\n'
            + "\n".join(cases) + "\n</testsuite>\n")
