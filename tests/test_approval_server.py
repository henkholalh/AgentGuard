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


# -- web approval page and Teams ---------------------------------------------------------

def web_env(tmp_path):
    from agentguard.config import GuardrailConfig

    idp = LocalIdP()
    data = make_config(audit_path=str(tmp_path / "a.jsonl")).model_dump()
    data["approvals"].update({
        "approvers": {"alice": {"emails": ["alice@example.com"]}, "bob": {"emails": ["bob@example.com"]}},
        "oidc": {"issuer": idp.issuer, "audience": "spa-client"},
        "web": {"public_url": "https://approvals.example.com", "client_id": "spa-client",
                "extra_connect_origins": ["https://token.idp.example"]},
        "teams": {"url_secret": "AGENTGUARD_TEAMS_APPROVALS_WEBHOOK"},
    })
    data.pop("base_dir", None)
    cfg = GuardrailConfig.model_validate(data)
    g = Guardrails.from_config(cfg, credential_secret=SECRET, approval_channels=[])
    api = ApprovalAPI(cfg, g.approvals, g.ledger, oidc=OIDCVerifier(cfg.approvals.oidc, cfg.approvals.approvers,
                                                                   jwks=idp.jwks))
    return g, idp, TestClient(api.app())


def test_web_page_is_served_with_strict_security_headers(tmp_path):
    g, idp, client = web_env(tmp_path)
    r = client.get("/ui/")
    assert r.status_code == 200 and "AgentGuard approvals" in r.text and "<script src=\"/ui/approvals.js\">" in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
    assert "https://idp.local.test" in csp and "https://token.idp.example" in csp
    assert r.headers["x-frame-options"] == "DENY" and r.headers["referrer-policy"] == "no-referrer"
    js = client.get("/ui/approvals.js")
    assert js.headers["content-type"].startswith("text/javascript") and "code_challenge_method" in js.text
    assert "innerHTML" not in js.text                                   # server data rendered as text only
    assert client.get("/ui/../approval_server.py").status_code == 404
    assert client.get("/ui/secrets.txt").status_code == 404
    conf = client.get("/ui/config.json").json()
    assert conf == {"issuer": idp.issuer, "client_id": "spa-client", "scope": "openid profile email",
                    "use_token": "id_token", "redirect_uri": "https://approvals.example.com/ui/", "api_base": ""}


def test_web_flow_token_from_sign_in_approves_through_verified_api(tmp_path):
    g, idp, client = web_env(tmp_path)
    pending = g.approvals.request(ToolCall(g.config.principal("ops-agent"), "restart", {"host": "a", "env": "prod"},
                                           "r1"), 3)
    token = idp.token("sub-alice", email="alice@example.com", audience="spa-client")   # what PKCE sign-in returns
    listed = client.get("/v1/approvals", headers={"Authorization": f"Bearer {token}"}).json()["approvals"]
    assert [a["id"] for a in listed] == [pending.id] and "plan_hash" not in listed[0]
    r = client.post(f"/v1/approvals/{pending.id}/approve", headers={"Authorization": f"Bearer {token}"}, json={})
    assert r.status_code == 200 and r.json()["status"] == "pending"     # tier 3: needs a second person
    again = client.post(f"/v1/approvals/{pending.id}/approve", headers={"Authorization": f"Bearer {token}"}, json={})
    assert again.status_code == 403                                     # same person cannot approve twice


def test_web_and_teams_config_validation():
    from agentguard.config import GuardrailConfig

    base = make_config().model_dump()
    base.pop("base_dir", None)
    bad = dict(base, approvals={**base["approvals"], "teams": {}})
    with pytest.raises(ValueError, match="needs approvals.web"):
        GuardrailConfig.model_validate(bad)
    bad = dict(base, approvals={**base["approvals"], "web": {"public_url": "https://a.example", "client_id": "c"}})
    with pytest.raises(ValueError, match="needs approvals.oidc"):
        GuardrailConfig.model_validate(bad)
    with pytest.raises(ValueError, match="https"):
        GuardrailConfig.model_validate(dict(base, approvals={**base["approvals"], "oidc": {"issuer": "https://i",
                                       "audience": "a"}, "web": {"public_url": "http://a.example", "client_id": "c"}}))


def test_teams_card_links_to_verified_page():
    from agentguard.identity.teams import TeamsApprovalChannel

    g = Guardrails.from_config(make_config(), credential_secret=SECRET, approval_channels=[])
    posted = []
    g.approvals.add_channel(TeamsApprovalChannel("https://teams.example/hook", "https://approvals.example.com",
                                                 transport=lambda u, b, h: posted.append(json.loads(b)) or 202,
                                                 background=False))
    req = g.approvals.request(ToolCall(g.config.principal("ops-agent"), "restart", {"host": "db1", "env": "prod"},
                                       "r1"), 3)
    card = posted[0]["attachments"][0]["content"]
    assert card["actions"][0] == {"type": "Action.OpenUrl", "title": "Review and decide",
                                  "url": f"https://approvals.example.com/ui/#{req.id}"}
    text = json.dumps(card)
    assert '\\"host\\": \\"db1\\"' in text and "needs 2 different approvers" in text
    assert "Action.Submit" not in text and "Action.Execute" not in text  # no unverifiable in-Teams decisions
