"""Guard sidecar: PEP1 (ingress), PEP3 (message bus), PEP5 (data) and PEP6 (egress) over HTTP for agents in any language.

  POST /v1/ingress/inspect  {"caller": "user-42", "text": "...", "run_id": "...", "channel": "user"}
  POST /v1/egress/inspect   {"principal": "support-agent", "text": "...", "run_id": "...",
                             "sources": [{"id": "kb-12", "text": "..."}], "schema": "ticket_summary"}
  POST /v1/bus/relay        a signed agent-to-agent envelope (PEP3); returns the countersigned delivery
  GET  /v1/bus/public-key   the key agents use to verify deliveries
  POST /v1/data/filter      {"principal", "dataset", "records": [...], "run_id"}       (PEP5 read path)
  POST /v1/memory/write     {"principal", "store", "text", "source", "classification", "run_id"}
  POST /v1/memory/retrieve  {"principal", "store", "chunks": [{"text", "metadata"}], "run_id"}

Callers authenticate with a service token (`Authorization: Bearer <token>`,
token from AGENTGUARD_SERVICE_TOKEN). Run it as a sidecar on localhost or
behind your API gateway; end-user authentication belongs to that gateway.
"""

from __future__ import annotations

import hmac
import json
import re
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .framework import Guardrails
from .gateway.egress import Source
from .models import Principal

MAX_BODY = 1024 * 1024
_ID = re.compile(r"^[A-Za-z0-9_.:@\-]{1,128}$")


class GuardAPI:
    def __init__(self, guardrails: Guardrails, service_token: str) -> None:
        if len(service_token) < 32:
            raise ValueError("service token must be at least 32 characters")
        self.g = guardrails
        self._token = service_token.encode("utf-8")

    def _authorized(self, request: Request) -> bool:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        return scheme.lower() == "bearer" and hmac.compare_digest(token.strip().encode("utf-8"), self._token)

    async def _json(self, request: Request) -> dict[str, Any]:
        body = await request.body()
        if len(body) > MAX_BODY:
            raise ValueError("body too large")
        data = json.loads(body or b"{}")
        if not isinstance(data, dict):
            raise ValueError("expected a JSON object")
        return data

    def _deny(self, request: Request) -> JSONResponse:
        self.g.ledger.append("guard_api.auth_failed", path=request.url.path,
                             client=request.client.host if request.client else None)
        return JSONResponse({"error": "unauthorized"}, status_code=401)

    async def health(self, request: Request) -> Response:
        return JSONResponse({"ok": True, "policy_version": self.g.config.policy_version})

    async def ingress(self, request: Request) -> Response:
        if not self._authorized(request):
            return self._deny(request)
        try:
            data = await self._json(request)
            caller, text = data["caller"], data["text"]
            if not isinstance(caller, str) or not _ID.match(caller) or not isinstance(text, str):
                raise ValueError("caller must be an id and text a string")
        except (ValueError, KeyError):
            return JSONResponse({"error": "body needs 'caller' (id) and 'text' (string)"}, status_code=400)
        result = self.g.ingress.inspect(caller, text, run_id=data.get("run_id"), channel=str(data.get("channel", "user")))
        return JSONResponse(result.to_dict(), status_code=200)

    async def egress(self, request: Request) -> Response:
        if not self._authorized(request):
            return self._deny(request)
        try:
            data = await self._json(request)
            pid, text = data["principal"], data["text"]
            if not isinstance(pid, str) or not _ID.match(pid) or not isinstance(text, str):
                raise ValueError
            raw_sources = data.get("sources")
            sources = None
            if raw_sources is not None:
                sources = [Source(str(s["id"]), str(s["text"])) for s in raw_sources]
            schema = data.get("schema")
            if schema is not None and not isinstance(schema, str):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return JSONResponse({"error": "body needs 'principal', 'text'; optional 'sources' [{id,text}], 'schema'"},
                                status_code=400)
        principal = self.g.config.principal(pid) if pid in self.g.config.principals else Principal(pid, type="service")
        result = self.g.egress.inspect(principal, text, run_id=str(data.get("run_id", "")), sources=sources,
                                       schema=schema)
        return JSONResponse(result.to_dict(), status_code=200)

    async def bus_relay(self, request: Request) -> Response:
        if not self._authorized(request):
            return self._deny(request)
        try:
            envelope = await self._json(request)
        except ValueError:
            return JSONResponse({"error": "expected a JSON envelope"}, status_code=400)
        result = self.g.bus.relay(envelope)
        return JSONResponse(result.to_dict(), status_code=200 if result.ok else 403)

    async def bus_key(self, request: Request) -> Response:
        return JSONResponse({"public_key": self.g.bus.public_key, "algorithm": "Ed25519"})

    async def _data_call(self, request: Request, need: tuple[str, ...]) -> tuple[Any, dict[str, Any]] | Response:
        if not self._authorized(request):
            return self._deny(request)
        try:
            data = await self._json(request)
            if any(k not in data for k in need):
                raise KeyError
        except (ValueError, KeyError):
            return JSONResponse({"error": f"body needs {', '.join(need)}"}, status_code=400)
        pid = data["principal"]
        if not isinstance(pid, str) or pid not in self.g.config.principals:
            return JSONResponse({"error": "unknown principal"}, status_code=403)
        return self.g.config.principal(pid), data

    async def data_filter(self, request: Request) -> Response:
        got = await self._data_call(request, ("principal", "dataset", "records"))
        if isinstance(got, Response):
            return got
        principal, data = got
        r = self.g.data.filter_records(principal, str(data["dataset"]), data["records"],
                                       run_id=str(data.get("run_id", "")))
        return JSONResponse({"ok": r.ok, "records": r.records, "reasons": r.reasons, "report": r.report.to_dict()},
                            status_code=200 if r.ok or r.records else 403)

    async def memory_write(self, request: Request) -> Response:
        got = await self._data_call(request, ("principal", "store", "text"))
        if isinstance(got, Response):
            return got
        principal, data = got
        r = self.g.data.check_write(principal, str(data["store"]), data["text"], source=data.get("source"),
                                    run_id=str(data.get("run_id", "")),
                                    classification=str(data.get("classification", "internal")))
        return JSONResponse({"decision": r.decision, "text": r.text, "metadata": r.metadata, "reasons": r.reasons,
                             "findings": r.findings, "approval_id": r.approval_id},
                            status_code={"allow": 200, "review": 202}.get(r.decision, 403))

    async def memory_retrieve(self, request: Request) -> Response:
        got = await self._data_call(request, ("principal", "store", "chunks"))
        if isinstance(got, Response):
            return got
        principal, data = got
        chunks = data["chunks"] if isinstance(data["chunks"], list) else []
        r = self.g.data.retrieve(principal, str(data["store"]), [c for c in chunks if isinstance(c, dict)],
                                 run_id=str(data.get("run_id", "")))
        return JSONResponse({"ok": r.ok, "reasons": r.reasons, "dropped": r.dropped, "untrusted_data": True,
                             "chunks": [{"text": c.text, "metadata": c.metadata, "findings": c.findings}
                                        for c in r.chunks]}, status_code=200 if r.ok else 403)

    def app(self) -> Starlette:
        return Starlette(routes=[
            Route("/healthz", self.health),
            Route("/v1/bus/relay", self.bus_relay, methods=["POST"]),
            Route("/v1/bus/public-key", self.bus_key, methods=["GET"]),
            Route("/v1/data/filter", self.data_filter, methods=["POST"]),
            Route("/v1/memory/write", self.memory_write, methods=["POST"]),
            Route("/v1/memory/retrieve", self.memory_retrieve, methods=["POST"]),
            Route("/v1/ingress/inspect", self.ingress, methods=["POST"]),
            Route("/v1/egress/inspect", self.egress, methods=["POST"]),
        ])
