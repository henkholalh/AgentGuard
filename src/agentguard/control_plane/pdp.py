"""Policy Decision Point: composes the deterministic services into one decision.

The order is fixed and every check must pass. Any exception inside a check is a
DENY (fail closed). The result is ALLOW, DENY or REQUIRE_APPROVAL with the risk
tier, the reasons, the Cedar policies that matched and the policy version, so
each decision can be explained and replayed.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..config import EscalationRule, GuardrailConfig, ToolConfig
from ..models import CheckResult, Decision, Effect, RiskTier, ToolCall
from .access_policy import AccessPolicyService
from .approvals import ApprovalService
from .authorization import CedarAuthorizer
from .budgets import ExecutionBudgetService
from .killswitch import CircuitBreaker, KillSwitch
from .tool_registry import ToolRegistry
from .transaction_limits import TransactionLimitService, extract_field


def _rule_matches(rule: EscalationRule, arguments: dict[str, Any]) -> bool:
    value = extract_field(arguments, rule.field)
    if value is None:
        return False
    if rule.equals is not None:
        return value == rule.equals
    if rule.in_ is not None:
        return value in rule.in_
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return True  # cannot compare: escalate (fail safe)
    return value > rule.greater_than  # type: ignore[operator]


def compute_risk_tier(tool: ToolConfig, arguments: dict[str, Any]) -> RiskTier:
    """Base tier from config, raised (never lowered) by escalation rules."""
    tier = tool.risk_tier
    for rule in tool.escalate:
        if _rule_matches(rule, arguments):
            tier = max(tier, rule.tier)
    return RiskTier(tier)


class PolicyDecisionPoint:
    def __init__(
        self,
        cfg: GuardrailConfig,
        registry: ToolRegistry,
        authorizer: CedarAuthorizer,
        access: AccessPolicyService,
        limits: TransactionLimitService,
        budgets: ExecutionBudgetService,
        killswitch: KillSwitch,
        breaker: CircuitBreaker,
        approvals: ApprovalService,
    ) -> None:
        self.cfg = cfg
        self.registry = registry
        self.authorizer = authorizer
        self.access = access
        self.limits = limits
        self.budgets = budgets
        self.killswitch = killswitch
        self.breaker = breaker
        self.approvals = approvals

    def _check_principal(self, call: ToolCall) -> CheckResult:
        """Identity is fixed outside the prompt: only registered principals, with exactly the configured
        roles, tenant and clearance, can be authorized. A forged or unregistered identity is denied."""
        pid = call.principal.id
        if pid not in self.cfg.principals:
            return CheckResult.failed("unknown_principal")
        expected = self.cfg.principal(pid)
        actual = call.principal
        if (tuple(sorted(actual.roles)) != tuple(sorted(expected.roles)) or actual.tenant != expected.tenant
                or actual.clearance != expected.clearance or actual.type != expected.type):
            return CheckResult.failed("principal_mismatch")
        return CheckResult.passed()

    def evaluate(self, call: ToolCall) -> Decision:
        decision = Decision(Effect.DENY, policy_version=self.cfg.policy_version)
        tool_cfg = self.cfg.tools.get(call.tool)

        def run(name: str, check: Callable[[], CheckResult]) -> bool:
            try:
                result = check()
            except Exception as exc:  # noqa: BLE001 - fail closed on any guard error
                decision.reasons.append(f"guard_error:{name}:{type(exc).__name__}")
                return False
            decision.checks.append(name)
            policies = result.details.get("policies")
            if policies:
                decision.matched_policies.extend(policies)
            if not result.ok:
                decision.reasons.append(result.reason or f"{name}_failed")
                return False
            return True

        if not run("principal", lambda: self._check_principal(call)):
            return decision
        if not run("kill_switch", lambda: self.killswitch.check(call)):
            return decision
        if tool_cfg is None or not run("tool_registry", lambda: self.registry.check_callable(call.tool)):
            if tool_cfg is None:
                decision.reasons.append("unknown_tool")
            return decision
        if not run("argument_schema", lambda: self.registry.validate_arguments(call.tool, call.arguments)):
            return decision
        tier = compute_risk_tier(tool_cfg, call.arguments)
        decision.risk_tier = tier
        steps: list[tuple[str, Callable[[], CheckResult]]] = [
            ("access_policy", lambda: self.access.check(call, tool_cfg)),
            ("authorization", lambda: self.authorizer.authorize(call.principal, call.tool, tier)),
            ("circuit_breaker", lambda: self.breaker.check(call.tool)),
            ("execution_budget", lambda: self.budgets.check(call, tool_cfg)),
            ("transaction_limits", lambda: self.limits.check(call, tool_cfg.transaction)),
        ]
        for name, check in steps:
            if not run(name, check):
                return decision
        if self.approvals.required_for(tier) > 0:
            decision.effect = Effect.REQUIRE_APPROVAL
            decision.reasons.append(f"risk_tier_{int(tier)}_requires_approval")
        else:
            decision.effect = Effect.ALLOW
        return decision
