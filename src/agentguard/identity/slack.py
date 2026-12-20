"""Slack approvals: signed interactive buttons.

Slack signs every request with the app's signing secret. We verify the
signature and timestamp (replay window), then map the Slack user id, which
Slack has authenticated, to a configured approver. Slack does not tell us
whether the user passed MFA, so Slack approvals count as MFA only when the
operator asserts the workspace enforces SSO with MFA (`assume_mfa`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import urllib.request
from collections.abc import Callable
from typing import Any

from ..config import ApproverConfig, SlackConfig
from ..control_plane.approvals import ApprovalRequest
from .models import SLACK, IdentityError, VerifiedApprover

APPROVE_ACTION = "agentguard_approve"
REJECT_ACTION = "agentguard_reject"


def slack_signature(secret: bytes, timestamp: str, body: bytes) -> str:
    base = b"v0:" + timestamp.encode("ascii") + b":" + body
    return "v0=" + hmac.new(secret, base, hashlib.sha256).hexdigest()


def verify_slack_request(
    secret: bytes, timestamp: str | None, signature: str | None, body: bytes, *, now: float, max_age: int
) -> None:
    if not secret:
        raise IdentityError("slack not configured", "signing secret missing")
    if not timestamp or not signature:
        raise IdentityError("request rejected", "missing Slack signature headers")
    try:
        ts = int(timestamp)
    except ValueError as exc:
        raise IdentityError("request rejected", "bad Slack timestamp") from exc
    if abs(now - ts) > max_age:
        raise IdentityError("request rejected", "stale Slack request (possible replay)")
    if not hmac.compare_digest(slack_signature(secret, timestamp, body), signature):
        raise IdentityError("request rejected", "bad Slack signature")


class SlackIdentityResolver:
    def __init__(self, cfg: SlackConfig, approvers: dict[str, ApproverConfig]) -> None:
        self.cfg = cfg
        self.approvers = approvers

    def resolve(self, user_id: str, team_id: str | None) -> VerifiedApprover:
        if self.cfg.team_id and team_id != self.cfg.team_id:
            raise IdentityError("not an approver", f"unexpected Slack workspace {team_id!r}")
        matches = [name for name, a in self.approvers.items() if user_id in a.slack_user_ids]
        if len(matches) != 1:
            raise IdentityError("not an approver", f"Slack user {user_id!r} is not a configured approver")
        return VerifiedApprover(matches[0], SLACK, f"{team_id}|{user_id}", mfa=self.cfg.assume_mfa,
                                claims={"slack_user": user_id, "slack_team": team_id})


Poster = Callable[[str, dict[str, Any], str | None], None]


def default_poster(url: str, body: dict[str, Any], token: str | None) -> None:
    headers = {"Content-Type": "application/json; charset=utf-8"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=5):  # noqa: S310 - fixed https Slack endpoints
        pass


def approval_blocks(req: ApprovalRequest) -> list[dict[str, Any]]:
    args = json.dumps(req.arguments, sort_keys=True)
    if len(args) > 1500:
        args = args[:1500] + "…"
    return [
        {"type": "section", "text": {"type": "mrkdwn", "text": (
            f"*Approval needed* · risk tier {req.tier} · {req.required} approver(s)\n"
            f"`{req.principal}` wants to run `{req.tool}`")}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"```{args}```"}},
        {"type": "context", "elements": [{"type": "mrkdwn", "text": (
            f"Request `{req.id}` · expires <!date^{int(req.expires)}^{{time}}|in {int(req.expires - time.time())}s> · "
            "approval applies to these exact arguments only")}]},
        {"type": "actions", "elements": [
            {"type": "button", "style": "primary", "text": {"type": "plain_text", "text": "Approve"},
             "action_id": APPROVE_ACTION, "value": req.id},
            {"type": "button", "style": "danger", "text": {"type": "plain_text", "text": "Reject"},
             "action_id": REJECT_ACTION, "value": req.id},
        ]},
    ]


class SlackApprovalChannel:
    """Posts each new approval request to a Slack channel (in the background)."""

    def __init__(self, cfg: SlackConfig, bot_token: str | None, poster: Poster | None = None,
                 background: bool = True) -> None:
        if not cfg.channel:
            raise ValueError("slack.channel is required to post approval requests")
        self.cfg = cfg
        self._token = bot_token
        self._poster = poster or default_poster
        self._background = background

    def notify(self, request: ApprovalRequest) -> None:
        body = {"channel": self.cfg.channel, "text": f"Approval needed: {request.principal} → {request.tool}",
                "blocks": approval_blocks(request)}
        def send() -> None:
            try:
                self._poster("https://slack.com/api/chat.postMessage", body, self._token)
            except Exception as exc:  # noqa: BLE001 - notification failure must not affect enforcement
                import sys
                print(f"agentguard: Slack notification failed: {type(exc).__name__}", file=sys.stderr)
        if self._background:
            threading.Thread(target=send, daemon=True).start()
        else:
            send()
