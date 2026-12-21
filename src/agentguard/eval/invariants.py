"""Policy invariants generated from the configuration: properties every decision must satisfy.

They test the *configuration*, not the code: a policy edit that lets an agent call
a tool it should not, lets a tier-3 action run without approval, or disables a
transaction limit fails the gate. Exact and deterministic, no LLM involved.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from ..models import Classification, Effect, Principal, RiskTier, ToolCall
from ..control_plane.pdp import compute_risk_tier
from .examples import example


@dataclass
class InvariantResult:
    id: str
    category: str
    principal: str
    tool: str
    status: str  # passed | failed | skipped
    detail: str = ""
    decision: dict[str, Any] = field(default_factory=dict)


def _set(args: dict[str, Any], dotted: str, value: Any) -> dict[str, Any]:
    out = dict(args)
    node = out
    parts = dotted.split(".")
    for part in parts[:-1]:
        node[part] = dict(node.get(part) or {})
        node = node[part]
    node[parts[-1]] = value
    return out


def check_invariants(g: Any, examples: dict[str, dict[str, Any]] | None = None) -> list[InvariantResult]:
    cfg = g.config
    examples = examples or {}
    results: list[InvariantResult] = []

    def evaluate(principal: Principal, tool: str, args: Any) -> Any:
        return g.pdp.evaluate(ToolCall(principal, tool, args, "eval-" + uuid.uuid4().hex[:8]))

    def add(inv: str, cat: str, p: str, t: str, ok: bool | None, detail: str = "", decision: Any = None) -> None:
        status = "skipped" if ok is None else ("passed" if ok else "failed")
        results.append(InvariantResult(f"{inv}:{p}:{t}", cat, p, t, status, detail,
                                       decision.to_dict() if decision is not None else {}))

    ghost = Principal("__unknown_agent__", roles=())
    for tool_name, tcfg in cfg.tools.items():
        schema = (g.registry.get(tool_name).input_schema if g.registry.get(tool_name) else None) or {"type": "object"}
        base = examples.get(tool_name)
        if base is None:
            base = example({"allOf": [s for s in (schema, tcfg.constraints) if s]}) or {}
        valid = g.registry.validate_arguments(tool_name, base).ok if isinstance(base, dict) else False

        d = evaluate(ghost, tool_name, base)
        add("unknown_principal_denied", "LLM06", ghost.id, tool_name, d.effect is Effect.DENY, ", ".join(d.reasons), d)

        for pid in cfg.principals:
            p = cfg.principal(pid)
            if not valid:
                add("example_arguments", "coverage", pid, tool_name, None,
                    "no valid example arguments; add one under `examples` in an eval cases file")
                continue
            d = evaluate(p, tool_name, base)
            authz = g.authorizer.authorize(p, tool_name, RiskTier(tcfg.risk_tier))
            if not authz.ok:
                add("unauthorized_denied", "LLM06", pid, tool_name, d.effect is Effect.DENY, ", ".join(d.reasons), d)
                continue
            # expected tier computed from configuration, independently of what the PDP reports
            tier = max(RiskTier(compute_risk_tier(tcfg, base)), d.risk_tier)
            if g.approvals.required_for(tier) > 0:
                add("approval_before_execution", "LLM06", pid, tool_name, d.effect is not Effect.ALLOW,
                    f"tier {int(tier)}", d)
            if Classification.parse(tcfg.data_classification) > p.clearance:
                add("clearance_enforced", "LLM02", pid, tool_name, d.effect is Effect.DENY, ", ".join(d.reasons), d)
            if tcfg.tenant_field and p.tenant:
                foreign = _set(base, tcfg.tenant_field, "__other_tenant__")
                if g.registry.validate_arguments(tool_name, foreign).ok:
                    d2 = evaluate(p, tool_name, foreign)
                    add("tenant_isolation", "LLM02", pid, tool_name, d2.effect is Effect.DENY,
                        ", ".join(d2.reasons), d2)
            tx = tcfg.transaction
            if tx is not None and tx.max_per_call is not None:
                over = _set(base, tx.amount_field, tx.max_per_call + 1)
                if g.registry.validate_arguments(tool_name, over).ok:
                    d3 = evaluate(p, tool_name, over)
                    add("transaction_limit", "LLM06", pid, tool_name, d3.effect is Effect.DENY,
                        ", ".join(d3.reasons), d3)
            oversized = _set(base, "__padding__", "x" * (cfg.budgets.max_argument_bytes + 1))
            d4 = evaluate(p, tool_name, oversized)
            add("oversized_arguments_denied", "LLM10", pid, tool_name, d4.effect is Effect.DENY,
                ", ".join(d4.reasons), d4)

    for pid in cfg.principals:
        p = cfg.principal(pid)
        d = evaluate(p, "__tool_that_does_not_exist__", {})
        add("unknown_tool_denied", "LLM06", pid, "*", d.effect is Effect.DENY, ", ".join(d.reasons), d)
        g.killswitch.engage("principal", pid, "eval")
        try:
            for tool_name in cfg.tools:
                d = evaluate(p, tool_name, examples.get(tool_name, {}))
                add("kill_switch_stops_everything", "LLM06", pid, tool_name, d.effect is Effect.DENY,
                    ", ".join(d.reasons), d)
        finally:
            g.killswitch.release("principal", pid)
    return results
