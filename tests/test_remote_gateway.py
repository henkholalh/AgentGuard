"""Shared Tool/MCP gateway over Streamable HTTP: per-agent authentication, enforcement, audit."""

from __future__ import annotations

import contextlib

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from agentguard import Guardrails
from agentguard.gateway.mcp_proxy import META_KEY
from agentguard.gateway.remote import RemoteMCPGateway, build_remote_app
from agentguard.identity.agent_tokens import AgentTokenVerifier
from agentguard.identity.models import IdentityError
from agentguard.identity.testing import LocalIdP

from conftest import SECRET, make_config
from test_gateway import downstream_server, pins_for

pytestmark = pytest.mark.anyio


def remote_config(idp):
    return make_config(
        servers={"down": {"command": "unused"}},
        tools={"ticket": {"server": "down", "groups": ["ops"], "risk_tier": 0}},
        remote_gateway={"oidc": {"issuer": idp.issuer, "audience": "agentguard-gateway"},
                        "agents": {"app-ops": "ops-agent", "app-dev": "pay-agent"}},
    )


@contextlib.asynccontextmanager
async def running(idp):
    cfg = remote_config(idp)
    g = Guardrails.from_config(cfg, credential_secret=SECRET, approval_channels=[])
    g.registry._pins = await pins_for()
    server, seen = downstream_server("Create a ticket.")
    verifier = AgentTokenVerifier(cfg.remote_gateway, jwks=idp.jwks)
    proxy = RemoteMCPGateway(g.gateway, {"down": server}, verifier)
    app = build_remote_app(proxy)
    async with app.router.lifespan_context(app):
        yield g, app, seen


def http(app, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://testserver", headers=headers)


@contextlib.asynccontextmanager
async def agent(app, token):
    async with http(app, token) as h, Client(streamable_http_client("http://testserver/mcp", http_client=h)) as c:
        yield c


def tok(idp, sub, **kw):
    return idp.token(sub, audience="agentguard-gateway", **kw)


async def test_each_agent_gets_its_own_identity_and_policy():
    idp = LocalIdP()
    async with running(idp) as (g, app, seen):
        async with agent(app, tok(idp, "app-ops")) as ops:
            assert [t.name for t in (await ops.list_tools()).tools] == ["ticket"]
            res = await ops.call_tool("ticket", {"title": "disk full"})
            assert not res.is_error and res.meta[META_KEY]["status"] == "ok"
        async with agent(app, tok(idp, "app-dev")) as dev:            # pay-agent is not in group ops
            assert (await dev.list_tools()).tools == []
            res = await dev.call_tool("ticket", {"title": "x"})
            assert res.is_error and res.meta[META_KEY]["status"] == "denied"
    decisions = [e["data"] for e in g.ledger.entries() if e["event"] == "tool_call.decision"]
    assert [d["principal"] for d in decisions] == ["ops-agent", "pay-agent"]
    assert decisions[0]["run_id"].startswith("tok-ops-agent-")
    assert g.ledger.verify() == (True, None)


async def test_unauthenticated_and_forged_requests_are_rejected_and_audited():
    idp, evil = LocalIdP(), LocalIdP()
    async with running(idp) as (g, app, seen):
        async with http(app) as h:
            r = await h.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert r.status_code == 401 and "Bearer" in r.headers["www-authenticate"]
        for bad in (evil.token("app-ops", audience="agentguard-gateway"),        # wrong signing key
                    tok(idp, "app-unknown"),                                      # not a registered agent
                    idp.token("app-ops", audience="other-api"),                    # wrong audience
                    tok(idp, "app-ops", lifetime=-120)):                           # expired
            async with http(app, bad) as h:
                r = await h.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                assert r.status_code == 401
        async with http(app) as h:
            assert (await h.get("/healthz")).json()["ok"] is True
    failures = [e for e in g.ledger.entries() if e["event"] == "gateway.auth_failed"]
    assert len(failures) == 5
    from agentguard.observability import to_signals
    assert to_signals(failures[0])[0].kind == "auth_failure"


async def test_kill_switch_applies_to_remote_agents():
    idp = LocalIdP()
    async with running(idp) as (g, app, seen):
        g.killswitch.engage("principal", "ops-agent", "incident", actor="test")
        async with agent(app, tok(idp, "app-ops")) as ops:
            res = await ops.call_tool("ticket", {"title": "x"})
            assert res.is_error and "kill_switch_engaged" in res.meta[META_KEY]["decision"]["reasons"]
    assert not seen                                                      # tool never ran


def test_verifier_maps_subject_claim_and_caches():
    idp = LocalIdP()
    cfg = remote_config(idp).remote_gateway.model_copy(update={"subject_claim": "azp"})
    v = AgentTokenVerifier(cfg, jwks=idp.jwks)
    t = tok(idp, "ignored", azp="app-ops", jti="j1")
    ident = v.verify_agent(t)
    assert ident.principal_id == "ops-agent" and ident.token_id == "j1"
    assert v.verify_agent(t) is ident                                     # cached until expiry
    with pytest.raises(IdentityError):
        v.verify_agent(tok(idp, "app-ops"))                               # no azp claim


def test_config_rejects_unknown_or_non_agent_principals():
    idp = LocalIdP()
    with pytest.raises(ValueError, match="unknown principal"):
        make_config(remote_gateway={"oidc": {"issuer": idp.issuer, "audience": "a"}, "agents": {"x": "ghost"}})
