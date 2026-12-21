"""Approval server: the authenticated human-in-the-loop channel.

REST API (approvers authenticate with an OIDC bearer token from your IdP):

  GET  /v1/approvals?status=pending
  GET  /v1/approvals/{id}
  POST /v1/approvals/{id}/approve
  POST /v1/approvals/{id}/reject      {"note": "..."}

Slack interactive buttons (requests verified with the Slack signing secret):

  POST /v1/slack/interactions

The server shares the state store and audit ledger with the gateways. Run it
behind TLS (a reverse proxy, API Management or API Gateway); it binds to
localhost by default.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .audit.ledger import AuditLedger
from .config import GuardrailConfig
from .control_plane.approvals import ApprovalError, ApprovalService
from .identity.models import IdentityError, VerifiedApprover
from .identity.oidc import OIDCVerifier
from .identity.slack import APPROVE_ACTION, REJECT_ACTION, SlackIdentityResolver, default_poster, verify_slack_request

MAX_BODY = 64 * 1024
Poster = Callable[[str, dict[str, Any], str | None], None]


def _public(req: Any) -> dict[str, Any]:
    d = req.to_dict()
    d.pop("plan_hash", None)
    return d


class ApprovalAPI:
    def __init__(
        self,
        cfg: GuardrailConfig,
        approvals: ApprovalService,
        ledger: AuditLedger,
        *,
        oidc: OIDCVerifier | None = None,
        slack_secret: bytes | None = None,
        slack_poster: Poster | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.cfg = cfg
        self.approvals = approvals
        self.ledger = ledger
        self.oidc = oidc
        self.slack_cfg = cfg.approvals.slack
        self.slack_secret = slack_secret
        self.slack = SlackIdentityResolver(self.slack_cfg, cfg.approvals.approvers) if self.slack_cfg else None
        self.slack_poster = slack_poster or default_poster
        self.clock = clock

    # -- helpers ---------------------------------------------------------------

    async def _body(self, request: Request) -> bytes:
        body = await request.body()
        if len(body) > MAX_BODY:
            raise ValueError("body too large")
        return body

    def _identity_error(self, request: Request, exc: IdentityError, channel: str) -> JSONResponse:
        self.ledger.append("approver.auth_failed", channel=channel, path=request.url.path, reason=exc.detail,
                           client=request.client.host if request.client else None)
        return JSONResponse({"error": str(exc)}, status_code=401,
                            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'} if channel == "api" else None)

    def _authenticate(self, request: Request) -> VerifiedApprover:
        if self.oidc is None:
            raise IdentityError("OIDC sign-in is not configured", "approvals.oidc missing")
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise IdentityError("bearer token required")
        return self.oidc.verify(token.strip())

    # -- REST ------------------------------------------------------------------

    async def health(self, request: Request) -> Response:
        return JSONResponse({"ok": True})

    async def list_approvals(self, request: Request) -> Response:
        try:
            self._authenticate(request)
        except IdentityError as exc:
            return self._identity_error(request, exc, "api")
        status = request.query_params.get("status", "pending")
        items = self.approvals.list(None if status == "all" else status)
        return JSONResponse({"approvals": [_public(r) for r in items]})

    async def get_approval(self, request: Request) -> Response:
        try:
            self._authenticate(request)
        except IdentityError as exc:
            return self._identity_error(request, exc, "api")
        req = self.approvals.get(request.path_params["id"])
        if req is None:
            return JSONResponse({"error": "not found"}, status_code=404)
        return JSONResponse(_public(req))

    async def decide(self, request: Request) -> Response:
        try:
            approver = self._authenticate(request)
        except IdentityError as exc:
            return self._identity_error(request, exc, "api")
        approval_id, action = request.path_params["id"], request.path_params["action"]
        note = None
        try:
            body = await self._body(request)
            if body:
                note = json.loads(body).get("note")
        except (ValueError, AttributeError):
            return JSONResponse({"error": "invalid body"}, status_code=400)
        try:
            if action == "approve":
                req = self.approvals.approve(approval_id, approver)
            else:
                req = self.approvals.reject(approval_id, approver, note if isinstance(note, str) else None)
        except ApprovalError as exc:
            code = 404 if "no approval request" in str(exc) else 403
            return JSONResponse({"error": str(exc)}, status_code=code)
        return JSONResponse(_public(req))

    # -- Slack -----------------------------------------------------------------

    async def slack_interaction(self, request: Request) -> Response:
        if self.slack is None or self.slack_cfg is None:
            return JSONResponse({"error": "slack not configured"}, status_code=404)
        try:
            body = await self._body(request)
            verify_slack_request(
                self.slack_secret or b"", request.headers.get("x-slack-request-timestamp"),
                request.headers.get("x-slack-signature"), body,
                now=self.clock(), max_age=self.slack_cfg.max_request_age_seconds,
            )
            payload = json.loads(parse_qs(body.decode("utf-8")).get("payload", ["{}"])[0])
            user = payload.get("user") or {}
            team = (payload.get("team") or {}).get("id") or user.get("team_id")
            approver = self.slack.resolve(str(user.get("id", "")), team)
        except IdentityError as exc:
            return self._identity_error(request, exc, "slack")
        except ValueError:
            return JSONResponse({"error": "bad request"}, status_code=400)

        actions = payload.get("actions") or []
        if payload.get("type") != "block_actions" or not actions:
            return Response(status_code=200)
        action = actions[0]
        approval_id = str(action.get("value", ""))
        try:
            if action.get("action_id") == APPROVE_ACTION:
                req = self.approvals.approve(approval_id, approver)
                text = (f"✅ Approved by {approver.identity} ({len(req.approvals)}/{req.required})"
                        + (" — ready to run" if req.status == "approved" else " — waiting for another approver"))
            elif action.get("action_id") == REJECT_ACTION:
                self.approvals.reject(approval_id, approver, "rejected in Slack")
                text = f"⛔ Rejected by {approver.identity}"
            else:
                return Response(status_code=200)
        except ApprovalError as exc:
            text = f"Not accepted for {approver.identity}: {exc}"
        self._reply(payload.get("response_url"), f"Request `{approval_id}`: {text}")
        return Response(status_code=200)

    def _reply(self, response_url: str | None, text: str) -> None:
        if not response_url or not response_url.startswith("https://hooks.slack.com/"):
            return
        body = {"replace_original": False, "response_type": "in_channel", "text": text}

        def send() -> None:
            try:
                self.slack_poster(response_url, body, None)
            except Exception:  # noqa: BLE001
                pass
        threading.Thread(target=send, daemon=True).start()

    # -- app -------------------------------------------------------------------

    # -- web approval page -----------------------------------------------------

    def _security_headers(self) -> dict[str, str]:
        from urllib.parse import urlparse

        web = self.cfg.approvals.web
        origins = []
        if self.cfg.approvals.oidc is not None:
            u = urlparse(self.cfg.approvals.oidc.issuer)
            origins.append(f"{u.scheme}://{u.netloc}")
        if web is not None:
            origins += [o.rstrip("/") for o in web.extra_connect_origins]
        csp = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
               f"connect-src 'self' {' '.join(dict.fromkeys(origins))}; base-uri 'none'; form-action 'none'; "
               "frame-ancestors 'none'")
        return {"Content-Security-Policy": csp, "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "X-Frame-Options": "DENY"}

    async def ui_file(self, request: Request) -> Response:
        if self.cfg.approvals.web is None:
            return JSONResponse({"error": "web approvals not configured"}, status_code=404)
        name = request.path_params.get("name", "approvals.html")
        types = {"approvals.html": "text/html; charset=utf-8", "approvals.js": "text/javascript; charset=utf-8",
                 "approvals.css": "text/css; charset=utf-8"}
        if name not in types:  # fixed allowlist: no path traversal possible
            return JSONResponse({"error": "not found"}, status_code=404)
        body = (Path(__file__).parent / "web" / name).read_bytes()
        return Response(body, media_type=types[name], headers=self._security_headers())

    async def ui_config(self, request: Request) -> Response:
        web, oidc = self.cfg.approvals.web, self.cfg.approvals.oidc
        if web is None or oidc is None:
            return JSONResponse({"error": "web approvals not configured"}, status_code=404)
        return JSONResponse({"issuer": oidc.issuer, "client_id": web.client_id, "scope": web.scope,
                             "use_token": web.use_token, "redirect_uri": f"{web.public_url}/ui/", "api_base": ""},
                            headers=self._security_headers())

    async def ui_redirect(self, request: Request) -> Response:
        from starlette.responses import RedirectResponse
        return RedirectResponse("/ui/", status_code=307)

    def app(self) -> Starlette:
        return Starlette(routes=[
            Route("/ui", self.ui_redirect),
            Route("/ui/", self.ui_file),
            Route("/ui/config.json", self.ui_config),
            Route("/ui/{name:str}", self.ui_file),
            Route("/healthz", self.health),
            Route("/v1/approvals", self.list_approvals, methods=["GET"]),
            Route("/v1/approvals/{id}", self.get_approval, methods=["GET"]),
            Route("/v1/approvals/{id}/{action:str}", self.decide, methods=["POST"]),
            Route("/v1/slack/interactions", self.slack_interaction, methods=["POST"]),
        ])


def build_approval_api(cfg: GuardrailConfig) -> ApprovalAPI:
    from .cloud.runtime import open_runtime

    rt = open_runtime(cfg)
    ledger = rt.ledger
    approvals = ApprovalService(rt.store, cfg.approvals, ledger=ledger)
    oidc = OIDCVerifier(cfg.approvals.oidc, cfg.approvals.approvers) if cfg.approvals.oidc else None
    secret = None
    if cfg.approvals.slack:
        value = rt.secret(cfg.approvals.slack.signing_secret_env)
        secret = value.encode("utf-8") if value else None
    if oidc is None and secret is None:
        raise SystemExit("approval server needs approvals.oidc and/or approvals.slack (with its signing secret)")
    return ApprovalAPI(cfg, approvals, ledger, oidc=oidc, slack_secret=secret)
