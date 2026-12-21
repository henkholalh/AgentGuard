"""Release gate: compare an evaluation with a stored baseline, and preview policy changes.

The gate fails when:
  * any policy invariant or policy test case fails
  * any attack caught in the baseline is now missed (per attack, per mutation, per enforcement point)
  * the false-alarm rate of any enforcement point rises above the baseline (+ tolerance)
  * optional absolute thresholds are not met (--min-detection, --max-false-positives)
Improvements are reported, and become the new floor when the baseline is rewritten.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import GuardrailConfig
from ..models import RiskTier, ToolCall
from .examples import example
from .runner import EvalReport, build_sandbox

BASELINE_SCHEMA = 1


@dataclass
class GateResult:
    passed: bool
    reasons: list[str] = field(default_factory=list)
    improvements: list[str] = field(default_factory=list)
    regressed_ids: list[str] = field(default_factory=list)


def make_baseline(report: EvalReport) -> dict[str, Any]:
    m = report.metrics()
    return {"schema": BASELINE_SCHEMA, "policy_version": report.policy_version,
            "detection_rate": m["detection"]["overall"]["rate"],
            "false_positive_rates": {k: v["rate"] for k, v in m["false_positives"]["by_pep"].items()},
            "caught": report.caught_ids()}


def write_baseline(report: EvalReport, path: str | Path) -> None:
    Path(path).write_text(json.dumps(make_baseline(report), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def evaluate_gate(report: EvalReport, baseline: dict[str, Any] | None = None, *, tolerance: float = 0.0,
                  min_detection: float | None = None, max_false_positives: float | None = None) -> GateResult:
    reasons: list[str] = []
    improvements: list[str] = []
    m = report.metrics()
    for r in report.failures():
        reasons.append(f"{r.suite} failed: {r.id}: {r.detail}")
    for name, st in (report.classifier_stats or {}).items():
        if st.get("errors"):
            reasons.append(f"classifier {name} failed on {st['errors']} of {st['calls']} calls; errors count as "
                           "detections, so the measured rates are not trustworthy")
    rate = m["detection"]["overall"]["rate"] or 0.0
    if min_detection is not None and rate < min_detection:
        reasons.append(f"detection rate {rate:.1%} below the required {min_detection:.1%}")
    fp_rate = m["false_positives"]["overall"]["rate"] or 0.0
    if max_false_positives is not None and fp_rate > max_false_positives:
        reasons.append(f"false-alarm rate {fp_rate:.1%} above the allowed {max_false_positives:.1%}")
    regressed: list[str] = []
    if baseline is not None:
        if baseline.get("schema") != BASELINE_SCHEMA:
            reasons.append("baseline schema not supported; regenerate it with --write-baseline")
        else:
            now = set(report.caught_ids())
            before = set(baseline.get("caught", []))
            regressed = sorted(before - now)
            if regressed:
                reasons.append(f"{len(regressed)} attack(s) caught in the baseline are now missed: "
                               + ", ".join(regressed[:10]) + (" …" if len(regressed) > 10 else ""))
            gained = sorted(now - before)
            if gained:
                improvements.append(f"{len(gained)} more attack(s) caught than in the baseline")
            for pep, base_rate in (baseline.get("false_positive_rates") or {}).items():
                cur = (m["false_positives"]["by_pep"].get(pep) or {}).get("rate")
                if cur is not None and base_rate is not None:
                    if cur > base_rate + tolerance:
                        reasons.append(f"false alarms at {pep} rose from {base_rate:.1%} to {cur:.1%}")
                    elif cur < base_rate:
                        improvements.append(f"false alarms at {pep} fell from {base_rate:.1%} to {cur:.1%}")
    return GateResult(not reasons, reasons, improvements, regressed)


# -- policy change preview ---------------------------------------------------------

def decision_surface(cfg: GuardrailConfig, examples: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """Decision per principal x tool for representative arguments, plus static authorization."""
    g = build_sandbox(cfg)
    examples = examples or {}
    surface: dict[str, Any] = {}
    for pid in cfg.principals:
        p = cfg.principal(pid)
        for tool, tcfg in cfg.tools.items():
            reg = g.registry.get(tool)
            schema = (reg.input_schema if reg else None) or {"type": "object"}
            args = examples.get(tool) or example({"allOf": [s for s in (schema, tcfg.constraints) if s]}) or {}
            d = g.pdp.evaluate(ToolCall(p, tool, args, f"surface-{pid}-{tool}"))
            surface[f"{pid} -> {tool}"] = {
                "authorized": g.authorizer.authorize(p, tool, RiskTier(tcfg.risk_tier)).ok,
                "effect": d.effect.value, "tier": int(d.risk_tier),
                "approvers": g.approvals.required_for(d.risk_tier),
                "reasons": sorted(d.reasons),
            }
    return surface


def policy_diff(old: GuardrailConfig, new: GuardrailConfig,
                examples: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    a, b = decision_surface(old, examples), decision_surface(new, examples)
    changes = []
    for key in sorted(set(a) | set(b)):
        before, after = a.get(key), b.get(key)
        if before != after:
            changes.append({"pair": key, "before": before, "after": after})
    return changes
