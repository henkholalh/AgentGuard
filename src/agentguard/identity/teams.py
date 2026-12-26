"""Microsoft Teams approval notifications.

Each new approval request is posted to a Teams channel as an Adaptive Card through a Teams
Workflows webhook ("Post to a channel when a webhook request is received"). The card shows the
agent, tool, risk tier and exact arguments, and its button opens the web approval page, where
the approver signs in with SSO (OIDC, group and MFA checks) and decides.

Why the decision is not taken with a button inside Teams: a Workflows webhook cannot tell the
server who clicked. A Bot Framework bot could, but that needs a registered bot and token
validation; until then the verified web page is the decision point, so identity is never assumed.
"""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Callable
from typing import Any

from ..control_plane.approvals import ApprovalRequest

Transport = Callable[[str, bytes, dict[str, str]], int]


def _post(url: str, body: bytes, headers: dict[str, str]) -> int:
    import urllib.request

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - URL comes from the secret store
        return resp.status


def approval_card(request: ApprovalRequest, public_url: str) -> dict[str, Any]:
    args = json.dumps(request.arguments, indent=2, sort_keys=True)
    if len(args) > 1500:
        args = args[:1500] + "\n… (open the approval page for the full arguments)"
    need = f"needs {request.required} different approvers" if request.required > 1 else "needs 1 approver"
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
            "body": [
                {"type": "TextBlock", "text": f"Approval needed: {request.tool}", "weight": "Bolder", "size": "Medium",
                 "wrap": True, "color": "Attention" if request.tier >= 3 else "Default"},
                {"type": "FactSet", "facts": [
                    {"title": "Agent", "value": request.principal},
                    {"title": "Risk tier", "value": f"{request.tier} ({need})"},
                    {"title": "Request", "value": request.id}]},
                {"type": "TextBlock", "text": "Exact arguments", "weight": "Bolder", "wrap": True},
                {"type": "TextBlock", "text": args, "fontType": "Monospace", "wrap": True},
                {"type": "TextBlock", "isSubtle": True, "wrap": True,
                 "text": "Sign in on the approval page to approve or reject. The approval is bound to these exact "
                         "arguments and can be used once."}],
            "actions": [{"type": "Action.OpenUrl", "title": "Review and decide",
                         "url": f"{public_url}/ui/#{request.id}"}]}}]}


class TeamsApprovalChannel:
    def __init__(self, webhook_url: str, public_url: str, transport: Transport | None = None,
                 background: bool = True) -> None:
        self._url, self._public = webhook_url, public_url.rstrip("/")
        self._transport = transport or _post
        self._background = background

    def notify(self, request: ApprovalRequest) -> None:
        body = json.dumps(approval_card(request, self._public)).encode()

        def send() -> None:
            try:
                status = self._transport(self._url, body, {"Content-Type": "application/json"})
                if status >= 300:
                    raise RuntimeError(f"HTTP {status}")
            except Exception as exc:  # noqa: BLE001 - a notification failure must not affect enforcement
                code = getattr(exc, "code", None)  # HTTP status only: the webhook URL is a secret, never print it
                detail = f"HTTP {code}" if code else (str(exc) if isinstance(exc, RuntimeError) else "")
                print(f"agentguard: Teams notification failed: {type(exc).__name__} {detail}".rstrip(),
                      file=sys.stderr)

        if self._background:
            threading.Thread(target=send, daemon=True).start()
        else:
            send()
