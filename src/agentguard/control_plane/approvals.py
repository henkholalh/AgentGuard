"""Approval Service (human-in-the-loop).

An approval is bound to the plan hash of one exact call (principal + tool +
arguments). It expires, it is single-use, and tier 3 needs two distinct
approvers (four-eyes). Agents cannot approve: approvers must be named in config
and can never be the requesting principal.

Approvers are accepted only as `VerifiedApprover` objects produced by an
identity verifier (OIDC token, signed Slack request). Each approver has a
maximum tier, tiers listed in `mfa_required_tiers` need an MFA-verified
session, and every attempt (accepted or refused) is written to the audit log.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from ..config import ApprovalConfig
from ..identity.models import UNVERIFIED_CLI, VerifiedApprover
from ..models import RiskTier, ToolCall
from ..state import StateStore

if TYPE_CHECKING:
    from ..audit.ledger import AuditLedger

PENDING, APPROVED, REJECTED, EXPIRED, CONSUMED = "pending", "approved", "rejected", "expired", "consumed"


class ApprovalError(Exception):
    pass


@dataclass
class ApprovalRequest:
    id: str
    plan_hash: str
    principal: str
    tool: str
    arguments: dict[str, Any]
    tier: int
    required: int
    status: str
    created: float
    expires: float
    approvals: list[dict[str, Any]] = field(default_factory=list)
    rejected_by: str | None = None
    note: str | None = None

    @property
    def approvers(self) -> list[str]:
        return [a["identity"] for a in self.approvals]

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d["approvers"] = self.approvers
        return d


class ApprovalChannel(Protocol):
    """Where approval requests are announced: CLI, Slack, Teams, Logic Apps, Step Functions..."""

    def notify(self, request: ApprovalRequest) -> None: ...


class ApprovalService:
    def __init__(
        self,
        store: StateStore,
        cfg: ApprovalConfig,
        clock: Callable[[], float] = time.time,
        channels: list[ApprovalChannel] | None = None,
        ledger: AuditLedger | None = None,
    ) -> None:
        self._store = store
        self._cfg = cfg
        self._clock = clock
        self._channels = channels or []
        self._ledger = ledger

    def add_channel(self, channel: ApprovalChannel) -> None:
        self._channels.append(channel)

    def _audit(self, event: str, **data: Any) -> None:
        if self._ledger is not None:
            self._ledger.append(event, **data)

    def required_for(self, tier: RiskTier | int) -> int:
        return int(self._cfg.required_approvals.get(int(tier), 0))

    # -- persistence helpers ---------------------------------------------------

    @staticmethod
    def _row(row: Any) -> ApprovalRequest:
        raw = json.loads(row["approvers"])
        approvals = [a if isinstance(a, dict) else {"identity": a, "method": "legacy"} for a in raw]
        return ApprovalRequest(
            id=row["id"], plan_hash=row["plan_hash"], principal=row["principal"], tool=row["tool"],
            arguments=json.loads(row["arguments"]), tier=row["tier"], required=row["required"],
            status=row["status"], created=row["created"], expires=row["expires"],
            approvals=approvals, rejected_by=row["rejected_by"], note=row["note"],
        )

    def _expire(self) -> None:
        self._store.execute(
            "UPDATE approvals SET status='expired' WHERE status IN ('pending','approved') AND expires<=?",
            (self._clock(),),
        )

    def get(self, approval_id: str) -> ApprovalRequest | None:
        self._expire()
        rows = self._store.query("SELECT * FROM approvals WHERE id=?", (approval_id,))
        return self._row(rows[0]) if rows else None

    def list(self, status: str | None = None) -> list[ApprovalRequest]:
        self._expire()
        if status:
            rows = self._store.query("SELECT * FROM approvals WHERE status=? ORDER BY created", (status,))
        else:
            rows = self._store.query("SELECT * FROM approvals ORDER BY created")
        return [self._row(r) for r in rows]

    # -- agent side ------------------------------------------------------------

    def request(self, call: ToolCall, tier: RiskTier | int, note: str | None = None) -> ApprovalRequest:
        """Create (or return the already-open) request for this exact call."""
        self._expire()
        plan = call.plan_hash()
        existing = self._store.query(
            "SELECT * FROM approvals WHERE plan_hash=? AND status IN ('pending','approved') ORDER BY created DESC",
            (plan,),
        )
        if existing:
            return self._row(existing[0])
        now = self._clock()
        req = ApprovalRequest(
            id=uuid.uuid4().hex[:12], plan_hash=plan, principal=call.principal.id, tool=call.tool,
            arguments=call.arguments, tier=int(tier), required=max(1, self.required_for(tier)),
            status=PENDING, created=now, expires=now + self._cfg.ttl_seconds, note=note,
        )
        self._store.execute(
            "INSERT INTO approvals(id, plan_hash, principal, tool, arguments, tier, required, status, created, expires,"
            " approvers, note) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (req.id, req.plan_hash, req.principal, req.tool, json.dumps(req.arguments, sort_keys=True), req.tier,
             req.required, req.status, req.created, req.expires, "[]", note),
        )
        for channel in self._channels:
            try:
                channel.notify(req)
            except Exception:  # noqa: BLE001 - a broken channel must not crash the gateway
                pass
        return req

    def consume(self, call: ToolCall) -> ApprovalRequest | None:
        """Atomically use an approved request for this exact call. Single use."""
        self._expire()
        plan = call.plan_hash()
        with self._store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE plan_hash=? AND principal=? AND status='approved' AND expires>? "
                "ORDER BY created LIMIT 1",
                (plan, call.principal.id, self._clock()),
            ).fetchone()
            if row is None:
                return None
            conn.execute("UPDATE approvals SET status='consumed' WHERE id=?", (row["id"],))
        req = self._row(row)
        req.status = CONSUMED
        return req

    # -- human side ------------------------------------------------------------

    def _check_approver(self, approver: VerifiedApprover, req: ApprovalRequest) -> None:
        if not isinstance(approver, VerifiedApprover):
            raise ApprovalError("approver identity is not verified")
        if not self._cfg.approvers:
            raise ApprovalError("no approvers are configured; approvals are impossible (fail closed)")
        if approver.method == UNVERIFIED_CLI and not self._cfg.allow_unverified_cli:
            raise ApprovalError("unverified approvals are disabled; sign in with your identity provider")
        entry = self._cfg.approvers.get(approver.identity)
        if entry is None:
            raise ApprovalError(f"{approver.identity!r} is not an authorized approver")
        if approver.identity == req.principal:
            raise ApprovalError("a principal cannot approve its own request")
        if req.tier > entry.max_tier:
            raise ApprovalError(f"{approver.identity!r} may approve up to tier {entry.max_tier}, request is tier {req.tier}")
        if req.tier in self._cfg.mfa_required_tiers and not approver.mfa:
            raise ApprovalError(f"tier {req.tier} requires an MFA-verified approver; sign in again with MFA")

    def _load(self, conn: Any, approval_id: str) -> ApprovalRequest:
        row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if row is None:
            raise ApprovalError(f"no approval request {approval_id!r}")
        return self._row(row)

    def approve(self, approval_id: str, approver: VerifiedApprover) -> ApprovalRequest:
        self._expire()
        try:
            with self._store.transaction() as conn:
                req = self._load(conn, approval_id)
                if req.status != PENDING:
                    raise ApprovalError(f"request is {req.status}, not pending")
                self._check_approver(approver, req)
                if approver.identity in req.approvers:
                    raise ApprovalError(
                        f"{approver.identity!r} already approved; a second, different approver is required")
                req.approvals.append({**approver.record(), "at": self._clock()})
                if len(req.approvals) >= req.required:
                    req.status = APPROVED
                conn.execute("UPDATE approvals SET approvers=?, status=? WHERE id=?",
                             (json.dumps(req.approvals), req.status, req.id))
        except ApprovalError as exc:
            self._audit("approval.refused", approval_id=approval_id, action="approve",
                        approver=getattr(approver, "record", lambda: {"identity": str(approver)})(), reason=str(exc))
            raise
        self._audit("approval.approved", approval_id=req.id, approver=approver.record(), status=req.status,
                    count=len(req.approvals), required=req.required, tier=req.tier, tool=req.tool,
                    principal=req.principal)
        return req

    def reject(self, approval_id: str, approver: VerifiedApprover, note: str | None = None) -> ApprovalRequest:
        self._expire()
        try:
            with self._store.transaction() as conn:
                req = self._load(conn, approval_id)
                if req.status not in (PENDING, APPROVED):
                    raise ApprovalError(f"request is {req.status}")
                # Anyone allowed to approve this tier may stop it; MFA is not needed to say no.
                if not isinstance(approver, VerifiedApprover) or approver.identity not in self._cfg.approvers:
                    raise ApprovalError("not an authorized approver")
                if approver.method == UNVERIFIED_CLI and not self._cfg.allow_unverified_cli:
                    raise ApprovalError("unverified approvals are disabled; sign in with your identity provider")
                req.status, req.rejected_by = REJECTED, approver.identity
                req.note = note or req.note
                conn.execute("UPDATE approvals SET status='rejected', rejected_by=?, note=? WHERE id=?",
                             (approver.identity, req.note, req.id))
        except ApprovalError as exc:
            self._audit("approval.refused", approval_id=approval_id, action="reject",
                        approver=getattr(approver, "record", lambda: {"identity": str(approver)})(), reason=str(exc))
            raise
        self._audit("approval.rejected", approval_id=req.id, approver=approver.record(), note=note,
                    tool=req.tool, principal=req.principal)
        return req
