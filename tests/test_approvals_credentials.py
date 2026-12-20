import pytest

from agentguard import ToolCall
from agentguard.config import ApprovalConfig
from agentguard.control_plane.approvals import ApprovalError, ApprovalService
from agentguard.control_plane.credentials import CredentialBroker, CredentialError
from agentguard.state import StateStore

from conftest import approver


def restart(g, env="prod", host="db"):
    return ToolCall(g.config.principal("ops-agent"), "restart", {"host": host, "env": env}, "r")


def test_four_eyes(g):
    req = g.approvals.request(restart(g), 3)
    assert req.required == 2
    g.approvals.approve(req.id, approver("alice"))
    with pytest.raises(ApprovalError, match="already approved"):
        g.approvals.approve(req.id, approver("alice"))
    assert g.approvals.consume(restart(g)) is None
    assert g.approvals.approve(req.id, approver("bob")).status == "approved"
    assert g.approvals.consume(restart(g)).id == req.id
    assert g.approvals.consume(restart(g)) is None  # single use


def test_only_named_approvers(g):
    req = g.approvals.request(restart(g), 2)
    with pytest.raises(ApprovalError, match="not an authorized approver"):
        g.approvals.approve(req.id, approver("mallory"))
    with pytest.raises(ApprovalError):
        g.approvals.approve(req.id, approver("ops-agent"))


def test_bound_to_arguments(g):
    req = g.approvals.request(restart(g, host="db"), 2)
    g.approvals.approve(req.id, approver("alice"))
    assert g.approvals.consume(restart(g, host="other")) is None


def test_request_is_idempotent(g):
    assert g.approvals.request(restart(g), 2).id == g.approvals.request(restart(g), 2).id


def test_expiry():
    now = [0.0]
    svc = ApprovalService(StateStore(), ApprovalConfig(approvers=["alice"], ttl_seconds=10), clock=lambda: now[0])
    from agentguard import Principal
    c = ToolCall(Principal("p"), "t", {}, "r")
    req = svc.request(c, 2)
    now[0] = 11
    assert svc.get(req.id).status == "expired"
    with pytest.raises(ApprovalError):
        svc.approve(req.id, approver("alice"))


def test_reject(g):
    req = g.approvals.request(restart(g), 2)
    g.approvals.reject(req.id, approver("alice"), "not in change window")
    assert g.approvals.consume(restart(g)) is None
    assert g.approvals.get(req.id).status == "rejected"


def test_no_approvers_fails_closed():
    svc = ApprovalService(StateStore(), ApprovalConfig(approvers=[]))
    from agentguard import Principal
    req = svc.request(ToolCall(Principal("p"), "t", {}, "r"), 2)
    with pytest.raises(ApprovalError, match="fail closed"):
        svc.approve(req.id, approver("anyone"))


def test_credentials_single_use_and_bound(g):
    c = restart(g)
    token = g.broker.issue(c)
    payload = g.broker.verify(token, "restart", c.plan_hash())
    assert payload["sub"] == "ops-agent"
    with pytest.raises(CredentialError, match="replay"):
        g.broker.verify(token, "restart", c.plan_hash())
    t2 = g.broker.issue(c)
    with pytest.raises(CredentialError, match="different tool"):
        g.broker.verify(t2, "ticket")
    with pytest.raises(CredentialError, match="different arguments"):
        g.broker.verify(t2, "restart", restart(g, host="x").plan_hash())
    with pytest.raises(CredentialError, match="bad signature"):
        g.broker.verify(t2[:-2] + "AA", "restart")


def test_credentials_expire():
    now = [0.0]
    b = CredentialBroker(b"k" * 32, StateStore(), ttl_seconds=5, clock=lambda: now[0])
    from agentguard import Principal
    c = ToolCall(Principal("p"), "t", {}, "r")
    tok = b.issue(c)
    now[0] = 6
    with pytest.raises(CredentialError, match="expired"):
        b.verify(tok, "t")


def test_short_secret_rejected():
    with pytest.raises(ValueError):
        CredentialBroker(b"short", StateStore())
