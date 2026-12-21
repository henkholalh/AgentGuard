"""PEP4: the Tool / MCP gateway enforcement point (transport-agnostic).

Every proposed tool call runs this pipeline:

  1. decision point: kill switch, registry, schema, access, Cedar authz,
     circuit breaker, budget, transaction limits, risk tier
  2. deny                -> audit, return the denial to the agent as data
  3. require_approval    -> consume a matching human approval, or open a
                            request and return "pending" (nothing executes)
  4. reserve transaction -> atomic re-check of limits
  5. credential broker   -> single-use token for this exact call
  6. execute             -> with timeout; failures feed the circuit breaker
  7. result guard        -> injection scan, PII mask, tagged untrusted
  8. audit               -> every step, hash-chained

The MCP proxy (mcp_proxy.py) and any SDK/framework integration call `call()`.
"""

from __future__ import annotations

import enum
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import anyio

from ..audit.ledger import AuditLedger
from ..config import GuardrailConfig
from ..control_plane.approvals import ApprovalService
from ..control_plane.authorization import CedarAuthorizer
from ..control_plane.budgets import ExecutionBudgetService
from ..control_plane.credentials import CredentialBroker
from ..control_plane.killswitch import CircuitBreaker
from ..control_plane.pdp import PolicyDecisionPoint, compute_risk_tier
from ..control_plane.tool_registry import RegisteredTool, ToolRegistry
from ..control_plane.transaction_limits import TransactionLimitService
from ..models import Decision, Effect, Principal, RiskTier, ToolCall
from .result_guard import GuardReport, ResultGuard

Executor = Callable[[ToolCall, str], Awaitable[Any]]
"""Runs the real tool. Receives the call and its single-use credential."""


class Status(str, enum.Enum):
    OK = "ok"
    DENIED = "denied"
    PENDING_APPROVAL = "pending_approval"
    ERROR = "error"
    BLOCKED = "blocked"


@dataclass
class GatewayResult:
    status: Status
    call_id: str
    tool: str
    decision: Decision | None = None
    output: Any = None
    guard: GuardReport | None = None
    approval_id: str | None = None
    message: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def guardrail_meta(self) -> dict[str, Any]:
        body: dict[str, Any] = {"status": self.status.value, "call_id": self.call_id, "message": self.message}
        if self.decision is not None:
            body["decision"] = self.decision.to_dict()
        if self.approval_id:
            body["approval_id"] = self.approval_id
        if self.guard is not None:
            body["result_guard"] = self.guard.to_dict()
        return body


class ToolGateway:
    def __init__(
        self,
        cfg: GuardrailConfig,
        pdp: PolicyDecisionPoint,
        registry: ToolRegistry,
        authorizer: CedarAuthorizer,
        limits: TransactionLimitService,
        budgets: ExecutionBudgetService,
        approvals: ApprovalService,
        broker: CredentialBroker,
        breaker: CircuitBreaker,
        guard: ResultGuard,
        ledger: AuditLedger,
        data: Any = None,
    ) -> None:
        self.cfg = cfg
        self.pdp = pdp
        self.registry = registry
        self.authorizer = authorizer
        self.limits = limits
        self.budgets = budgets
        self.approvals = approvals
        self.broker = broker
        self.breaker = breaker
        self.guard = guard
        self.ledger = ledger
        self.data = data  # DataGateway (PEP5): filters records returned by tools bound to a dataset
        self._in_flight: dict[str, int] = {}
        self._slots_lock = threading.Lock()

    def _acquire_slot(self, principal_id: str, limit: int) -> bool:
        with self._slots_lock:
            if self._in_flight.get(principal_id, 0) >= limit:
                return False
            self._in_flight[principal_id] = self._in_flight.get(principal_id, 0) + 1
            return True

    def _release_slot(self, principal_id: str) -> None:
        with self._slots_lock:
            self._in_flight[principal_id] = max(0, self._in_flight.get(principal_id, 1) - 1)

    # -- discovery ---------------------------------------------------------------

    def visible_tools(self, principal: Principal) -> list[RegisteredTool]:
        """Agents only learn about tools they may call: active, pinned and authorized."""
        visible = []
        for tool in self.registry.active():
            try:
                ok = self.authorizer.authorize(principal, tool.name, RiskTier(tool.config.risk_tier)).ok
            except Exception:  # noqa: BLE001 - fail closed: hide on error
                ok = False
            if ok:
                visible.append(tool)
        return visible

    # -- the enforcement pipeline -----------------------------------------------

    async def call(self, call: ToolCall, executor: Executor) -> GatewayResult:
        audit = {"call_id": call.call_id, "run_id": call.run_id, "principal": call.principal.id, "tool": call.tool}
        self.ledger.append("tool_call.proposed", **audit, arguments=call.arguments, plan_hash=call.plan_hash())
        try:
            return await self._call(call, executor, audit)
        except Exception as exc:  # noqa: BLE001 - fail closed on anything unexpected
            self.ledger.append("tool_call.guard_error", **audit, error=type(exc).__name__)
            return GatewayResult(Status.DENIED, call.call_id, call.tool,
                                 message=f"denied: guardrail error ({type(exc).__name__}); failing closed")

    async def _call(self, call: ToolCall, executor: Executor, audit: dict[str, Any]) -> GatewayResult:
        decision = self.pdp.evaluate(call)
        self.ledger.append("tool_call.decision", **audit, decision=decision.to_dict())

        if decision.effect is Effect.DENY:
            return GatewayResult(Status.DENIED, call.call_id, call.tool, decision,
                                 message="denied by guardrail policy: " + ", ".join(decision.reasons))

        approval_id = None
        if decision.effect is Effect.REQUIRE_APPROVAL:
            approved = self.approvals.consume(call)
            if approved is None:
                req = self.approvals.request(call, decision.risk_tier, note=", ".join(decision.reasons))
                self.ledger.append("approval.requested", **audit, approval_id=req.id, tier=req.tier,
                                   required=req.required, expires=req.expires)
                return GatewayResult(
                    Status.PENDING_APPROVAL, call.call_id, call.tool, decision, approval_id=req.id,
                    message=(f"waiting for human approval {req.id} (risk tier {req.tier}, "
                             f"{req.required} approver(s)). Nothing was executed. Retry the identical call "
                             "after approval; any change to the arguments needs a new approval."),
                )
            approval_id = approved.id
            self.ledger.append("approval.consumed", **audit, approval_id=approved.id, approvers=approved.approvers)

        tool_cfg = self.cfg.tools[call.tool]
        limit = self.cfg.budgets.max_concurrent_calls
        if limit is not None and not self._acquire_slot(call.principal.id, limit):
            decision.effect = Effect.DENY
            decision.reasons.append("concurrency_limit")
            self.ledger.append("tool_call.denied_concurrency", **audit, limit=limit)
            return GatewayResult(Status.DENIED, call.call_id, call.tool, decision,
                                 message=f"denied: more than {limit} calls in flight for this agent")
        try:
            reserved, reservation = self.limits.reserve(call, tool_cfg.transaction)
            if not reserved.ok:
                decision.effect = Effect.DENY
                decision.reasons.append(reserved.reason or "transaction_limit")
                self.ledger.append("tool_call.denied_at_reserve", **audit, reason=reserved.reason)
                return GatewayResult(Status.DENIED, call.call_id, call.tool, decision,
                                     message=f"denied: {reserved.reason}")

            credential = self.broker.issue(call)
            self.budgets.record_call(call, tool_cfg)
            timeout = tool_cfg.timeout_seconds or self.cfg.budgets.tool_timeout_seconds
            try:
                with anyio.fail_after(timeout):
                    raw = await executor(call, credential)
            except TimeoutError:
                self.limits.release(reservation)
                self.breaker.record_failure(call.tool)
                self.ledger.append("tool_call.timeout", **audit, timeout=timeout)
                return GatewayResult(Status.ERROR, call.call_id, call.tool, decision, approval_id=approval_id,
                                     message=f"tool timed out after {timeout}s")
            except Exception as exc:  # noqa: BLE001
                self.limits.release(reservation)
                self.breaker.record_failure(call.tool)
                self.ledger.append("tool_call.failed", **audit, error=type(exc).__name__, detail=str(exc)[:500])
                return GatewayResult(Status.ERROR, call.call_id, call.tool, decision, approval_id=approval_id,
                                     message=f"tool failed: {type(exc).__name__}")
        finally:
            if limit is not None:
                self._release_slot(call.principal.id)

        self.limits.commit(reservation)
        self.breaker.record_success(call.tool)
        if tool_cfg.dataset is not None:
            if self.data is None:
                raw = None
                reasons = ["data_gateway_unavailable"]
            else:
                read, raw = self.data.apply_to_result(call.principal, tool_cfg.dataset, raw, tool_cfg.records_path,
                                                      call.run_id)
                reasons = read.reasons
            if raw is None:
                self.ledger.append("tool_call.withheld", **audit, approval_id=approval_id, reasons=reasons)
                return GatewayResult(Status.BLOCKED, call.call_id, call.tool, decision, approval_id=approval_id,
                                     message="tool ran, but its data was withheld by the data gateway: "
                                     + ", ".join(reasons))
        clean, report = self.guard.sanitize(raw)
        self.ledger.append("tool_call.completed", **audit, approval_id=approval_id, result_guard=report.to_dict())
        if report.blocked:
            return GatewayResult(Status.BLOCKED, call.call_id, call.tool, decision, guard=report,
                                 approval_id=approval_id,
                                 message="tool ran, but its output was withheld: possible prompt injection ("
                                 + ", ".join(sorted(set(report.injection))) + ")")
        return GatewayResult(Status.OK, call.call_id, call.tool, decision, output=clean, guard=report,
                             approval_id=approval_id, message="ok")


__all__ = ["ToolGateway", "GatewayResult", "Status", "Executor", "compute_risk_tier"]
