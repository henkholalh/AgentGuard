"""Policy decision point: deterministic allow / deny / require_approval."""

from agentguard import Effect, RiskTier, ToolCall
from agentguard.control_plane.authorization import CedarAuthorizer, PolicyLoadError
from agentguard.control_plane.pdp import compute_risk_tier

import pytest


def call(g, principal, tool, args, run="r1"):
    return ToolCall(g.config.principal(principal), tool, args, run)


def test_tier0_allowed(g):
    d = g.pdp.evaluate(call(g, "ops-agent", "ticket", {"title": "x"}))
    assert d.effect is Effect.ALLOW
    assert "ops" in d.matched_policies
    assert d.policy_version == "test-1"


def test_unknown_tool_denied(g):
    d = g.pdp.evaluate(call(g, "ops-agent", "rm_rf", {}))
    assert d.effect is Effect.DENY and "unknown_tool" in d.reasons


def test_role_without_permit_denied(g):
    d = g.pdp.evaluate(call(g, "nobody", "ticket", {"title": "x"}))
    assert d.effect is Effect.DENY and "not_authorized" in d.reasons


def test_schema_violation_denied(g):
    d = g.pdp.evaluate(call(g, "ops-agent", "ticket", {"title": "x", "extra": 1}))
    assert d.effect is Effect.DENY and "invalid_arguments" in d.reasons


def test_oversized_arguments_denied(g):
    d = g.pdp.evaluate(call(g, "ops-agent", "ticket", {"title": "x" * 70000}))
    assert "arguments_too_large" in d.reasons


def test_tier2_requires_approval(g):
    d = g.pdp.evaluate(call(g, "ops-agent", "restart", {"host": "a", "env": "dev"}))
    assert d.effect is Effect.REQUIRE_APPROVAL and d.risk_tier is RiskTier.T2


def test_escalation_raises_tier(g):
    d = g.pdp.evaluate(call(g, "ops-agent", "restart", {"host": "a", "env": "prod"}))
    assert d.effect is Effect.REQUIRE_APPROVAL and d.risk_tier is RiskTier.T3


def test_escalation_never_lowers(cfg):
    tool = cfg.tools["restart"].model_copy(update={"escalate": [
        cfg.tools["restart"].escalate[0].model_copy(update={"tier": 0})]})
    assert compute_risk_tier(tool, {"env": "prod"}) is RiskTier.T2


def test_cedar_forbid_on_context(g):
    d = g.pdp.evaluate(call(g, "trainee", "restart", {"host": "a", "env": "prod"}))
    assert d.effect is Effect.DENY and "trainee" in d.matched_policies


def test_clearance(g):
    d = g.pdp.evaluate(call(g, "ops-agent", "secret_report", {}))
    assert d.effect is Effect.DENY and "insufficient_clearance" in d.reasons


def test_tenant_isolation(g):
    assert "cross_tenant_access" in g.pdp.evaluate(call(g, "pay-agent", "tenant_lookup", {"tenant": "globex"})).reasons
    assert "tenant_field_missing" in g.pdp.evaluate(call(g, "pay-agent", "tenant_lookup", {})).reasons
    assert g.pdp.evaluate(call(g, "pay-agent", "tenant_lookup", {"tenant": "acme"})).allowed


def test_fail_closed_on_guard_error(g, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("policy store down")
    monkeypatch.setattr(g.authorizer, "authorize", boom)
    d = g.pdp.evaluate(call(g, "ops-agent", "ticket", {"title": "x"}))
    assert d.effect is Effect.DENY
    assert d.reasons == ["guard_error:authorization:RuntimeError"]


def test_cedar_evaluation_error_denies(cfg):
    # This forbid errors (no such context key). Cedar would skip it; we deny instead.
    auth = CedarAuthorizer('permit(principal, action, resource);\n'
                           'forbid(principal, action, resource) when { context.missing == 1 };', cfg.tools)
    from agentguard import Principal
    res = auth.authorize(Principal("p"), "ticket", RiskTier.T0)
    assert not res.ok and res.reason == "policy_evaluation_error"


def test_bad_policy_rejected_at_load(cfg):
    with pytest.raises(PolicyLoadError):
        CedarAuthorizer("permit(principal, action", cfg.tools)


def test_kill_switch_scopes(g):
    c = call(g, "ops-agent", "ticket", {"title": "x"})
    g.killswitch.engage("tool", "ticket")
    assert "kill_switch_engaged" in g.pdp.evaluate(c).reasons
    g.killswitch.release("tool", "ticket")
    g.killswitch.engage("principal", "pay-agent")
    assert g.pdp.evaluate(c).allowed
    g.killswitch.engage("global")
    assert not g.pdp.evaluate(c).allowed
