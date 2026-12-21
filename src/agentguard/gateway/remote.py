"""The Tool/MCP gateway (PEP4) as a shared network service: MCP over Streamable HTTP.

  agent --(Bearer token from your IdP)--> /mcp --> ToolGateway --> downstream MCP servers

* Every HTTP request must carry a valid agent token; it is verified before the MCP layer sees the
  request, and verified again inside each handler (stateless mode: no session can be taken over).
* The token's subject maps to a configured principal (`remote_gateway.agents`).
* Per-run budgets are keyed to the token (`jti`, else its hash): a fresh token starts a new run.
  Transaction limits, rate limits and the kill switch are per agent, across all tokens and replicas.
* Failed authentication is audited (`gateway.auth_failed`) and feeds the auth-failure alert rule.
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import AsyncIterator
from typing import Any

from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from ..identity.agent_tokens import AgentTokenVerifier, bearer_token
from ..identity.models import IdentityError
from ..models import Principal
from .mcp_proxy import MCPGateway
from .tool_gateway import ToolGateway


class RemoteMCPGateway(MCPGateway):
    def __init__(self, gateway: ToolGateway, downstream: dict[str, Any], verifier: AgentTokenVerifier,
                 name: str = "agentguard-gateway") -> None:
        super().__init__(gateway, None, downstream, name=name)
        self.verifier = verifier

    def _resolve(self, ctx: Any) -> tuple[Principal, str]:
        request = getattr(ctx, "request", None)  # the HTTP request that carried this MCP message
        headers = getattr(request, "headers", None) if request is not None else getattr(ctx, "headers", None)
        ident = self.verifier.verify_agent(bearer_token(headers))
        principal = self.gateway.cfg.principal(ident.principal_id)
        return principal, f"tok-{ident.principal_id}-{ident.token_id}"


class _AuthGate:
    """ASGI wrapper: reject unauthenticated requests before they reach the MCP transport."""

    def __init__(self, app: Any, verifier: AgentTokenVerifier, ledger: Any) -> None:
        self.app, self.verifier, self.ledger = app, verifier, ledger

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        try:
            ident = self.verifier.verify_agent(bearer_token(headers))
        except IdentityError as exc:
            client = scope.get("client") or (None,)
            self.ledger.append("gateway.auth_failed", reason=exc.detail, path=scope.get("path"), client=client[0])
            body = json.dumps({"error": str(exc)}).encode()
            await send({"type": "http.response.start", "status": 401, "headers": [
                (b"content-type", b"application/json"), (b"www-authenticate", b'Bearer error="invalid_token"')]})
            await send({"type": "http.response.body", "body": body})
            return
        scope.setdefault("state", {})["agentguard_principal"] = ident.principal_id
        await self.app(scope, receive, send)


def build_remote_app(proxy: RemoteMCPGateway, *, path: str = "/mcp", allowed_hosts: list[str] | None = None
                     ) -> Starlette:
    security = None
    if allowed_hosts:
        from mcp.server.transport_security import TransportSecuritySettings
        security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=allowed_hosts)
    manager = StreamableHTTPSessionManager(proxy.build_server(), stateless=True, json_response=True,
                                           security_settings=security)

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        async with proxy, manager.run():
            proxy.gateway.ledger.append("gateway.started", mode="remote", path=path,
                                        tools=sorted(proxy._tools))
            yield

    async def health(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "tools": len(proxy._tools)})

    gate = _AuthGate(manager.asgi_app, proxy.verifier, proxy.gateway.ledger)
    return Starlette(routes=[Route("/healthz", health), Route(path, endpoint=gate, methods=["GET", "POST", "DELETE"])],
                     lifespan=lifespan)
