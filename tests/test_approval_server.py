"""Approval server: OIDC-protected REST API and signed Slack buttons, end to end."""

import json
import multiprocessing
import time
from urllib.parse import urlencode

import pytest
from starlette.testclient import TestClient

from agentguard import Guardrails, ToolCall
from agentguard.approval_server import ApprovalAPI
from agentguard.audit.ledger import AuditLedger
from agentguard.config import OIDCConfig
from agentguard.identity.oidc import OIDCVerifier
from agentguard.identity.slack import APPROVE_ACTION, REJECT_ACTION, slack_signature
from agentguard.identity.testing import LocalIdP

from conftest import SECRET, make_config

SLACK_SECRET = b"slack-signing-secret"


@pytest.fixture
def env(tmp_path):
    idp = LocalIdP()
    cfg = make_config(
        audit_path=str(tmp_path / "audit.jsonl"),
        approvals={
            "approvers": {"alice": {"emails": ["alice@example.com"], "slack_user_ids": ["U0ALICE"]},
                          "bob": {"emails": ["bob@example.com"], "slack_user_ids": ["U0BOB"]}},
            "oidc": {"issuer": idp.issuer, "audience": idp.audience},
            "slack": {"channel": "#approvals", "team_id": "T1", "assume_mfa": False},
        },
    )
    g = Guardrails.from_config(cfg, credential_secret=SECRET, approval_channels=[])
    replies = []
    api = ApprovalAPI(cfg, g.approvals, g.ledger, oidc=OIDCVerifier(cfg.approvals.oidc, cfg.approvals.approvers,
                                                                   jwks=idp.jwks),
                      slack_secret=SLACK_SECRET, slack_poster=lambda url, body, tok: replies.append(body))
    return g, idp, TestClient(api.app()), replies


def bearer(idp, name, mfa=True):
    return {"Authorization": "Bearer " + idp.token(f"sub-{name}", email=f"{name}@example.com", mfa=mfa)}


def pending(g, env="dev"):
    call = ToolCall(g.config.principal("ops-agent"), "restart", {"host": "h", "env": env}, "r")
    return g.approvals.request(call, 3 if env == "prod" else 2)


def test_requires_token(env):
    g, idp, client, _ = env
    req = pending(g)
    assert client.get("/v1/approvals").status_code == 401
    r = client.post(f"/v1/approvals/{req.id}/approve", headers={"Authorization": "Bearer garbage"})
    assert r.status_code == 401
    assert g.approvals.get(req.id).status == "pending"
    assert any(e["event"] == "approver.auth_failed" for e in g.ledger.entries())


def test_list_and_approve(env):
    g, idp, client, _ = env
    req = pending(g)
    listed = client.get("/v1/approvals", headers=bearer(idp, "alice")).json()["approvals"]
    assert [a["id"] for a in listed] == [req.id] and "plan_hash" not in listed[0]
    r = client.post(f"/v1/approvals/{req.id}/approve", headers=bearer(idp, "alice"))
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert r.json()["approvals"][0]["method"] == "oidc"


def test_tier3_needs_two_mfa_approvers(env):
    g, idp, client, _ = env
    req = pending(g, "prod")
    assert client.post(f"/v1/approvals/{req.id}/approve", headers=bearer(idp, "alice", mfa=False)).status_code == 403
    assert client.post(f"/v1/approvals/{req.id}/approve", headers=bearer(idp, "alice")).json()["status"] == "pending"
    assert client.post(f"/v1/approvals/{req.id}/approve", headers=bearer(idp, "alice")).status_code == 403
    assert client.post(f"/v1/approvals/{req.id}/approve", headers=bearer(idp, "bob")).json()["status"] == "approved"


def test_reject_with_note_and_404(env):
    g, idp, client, _ = env
    req = pending(g)
    r = client.post(f"/v1/approvals/{req.id}/reject", headers=bearer(idp, "bob"), json={"note": "change freeze"})
    assert r.json()["status"] == "rejected" and r.json()["note"] == "change freeze"
    assert client.post("/v1/approvals/nope/approve", headers=bearer(idp, "bob")).status_code == 404


def slack_post(client, payload, secret=SLACK_SECRET, ts=None):
    body = urlencode({"payload": json.dumps(payload)}).encode()
    ts = str(int(ts or time.time()))
    return client.post("/v1/slack/interactions", content=body, headers={
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": slack_signature(secret, ts, body)})


def click(user, approval_id, action=APPROVE_ACTION, team="T1"):
    return {"type": "block_actions", "user": {"id": user}, "team": {"id": team},
            "response_url": "https://hooks.slack.com/actions/x",
            "actions": [{"action_id": action, "value": approval_id}]}


def test_slack_approve_and_reject(env):
    g, idp, client, replies = env
    req = pending(g)
    assert slack_post(client, click("U0ALICE", req.id)).status_code == 200
    assert g.approvals.get(req.id).status == "approved"
    assert g.approvals.get(req.id).approvals[0]["method"] == "slack"
    req2 = pending(g, "prod")
    slack_post(client, click("U0BOB", req2.id, REJECT_ACTION))
    assert g.approvals.get(req2.id).status == "rejected"


def test_slack_cannot_approve_tier3_without_mfa_assurance(env):
    g, idp, client, replies = env
    req = pending(g, "prod")
    slack_post(client, click("U0ALICE", req.id))
    assert g.approvals.get(req.id).status == "pending"


def test_slack_forged_or_replayed_or_foreign_rejected(env):
    g, idp, client, _ = env
    req = pending(g)
    assert slack_post(client, click("U0ALICE", req.id), secret=b"wrong").status_code == 401
    assert slack_post(client, click("U0ALICE", req.id), ts=time.time() - 3600).status_code == 401
    assert slack_post(client, click("U0ALICE", req.id, team="T-evil")).status_code == 401
    assert slack_post(client, click("U0MALLORY", req.id)).status_code == 401
    assert g.approvals.get(req.id).status == "pending"


def test_approved_by_api_then_executed_by_gateway(env):
    """The full loop: gateway pauses, a verified human approves over HTTP, gateway runs it once."""
    import anyio

    g, idp, client, _ = env
    call = lambda: ToolCall(g.config.principal("ops-agent"), "restart", {"host": "h", "env": "dev"}, "r")  # noqa: E731

    async def run(c, cred):
        return "restarted"
    first = anyio.run(g.gateway.call, call(), run)
    assert first.status.value == "pending_approval"
    client.post(f"/v1/approvals/{first.approval_id}/approve", headers=bearer(idp, "alice"))
    assert anyio.run(g.gateway.call, call(), run).status.value == "ok"
    assert AuditLedger(g.ledger.path).verify() == (True, None)


# -- shared audit file across processes ---------------------------------------

def _writer(path, n, tag):
    ledger = AuditLedger(path)
    for i in range(n):
        ledger.append("concurrent", writer=tag, i=i)


def test_ledger_safe_across_processes(tmp_path):
    path = str(tmp_path / "shared.jsonl")
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_writer, args=(path, 40, t)) for t in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(30)
    ledger = AuditLedger(path)
    assert len(ledger.entries()) == 160
    assert ledger.verify() == (True, None)
