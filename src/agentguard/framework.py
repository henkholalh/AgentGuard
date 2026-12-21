"""Wires every guardrail component from one configuration."""

from __future__ import annotations

import os
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path

from .audit.ledger import AuditLedger
from .config import GuardrailConfig
from .control_plane.access_policy import AccessPolicyService
from .control_plane.approvals import ApprovalChannel, ApprovalService
from .control_plane.authorization import CedarAuthorizer
from .control_plane.budgets import ExecutionBudgetService
from .control_plane.credentials import CredentialBroker
from .control_plane.killswitch import CircuitBreaker, KillSwitch
from .control_plane.pdp import PolicyDecisionPoint
from .control_plane.tool_registry import ToolRegistry, load_pins
from .control_plane.transaction_limits import TransactionLimitService
from .bus.keys import generate_keypair
from .data.gateway import DataGateway
from .bus.message_bus import MessageBus
from .control_plane.rate_limits import RateLimiter
from .gateway.egress import EgressGuard
from .gateway.ingress import IngressGuard
from .gateway.result_guard import Classifier, ResultGuard, mask_pii
from .gateway.tool_gateway import ToolGateway
from .state import StateStore


@dataclass
class Guardrails:
    config: GuardrailConfig
    store: StateStore
    ledger: AuditLedger
    registry: ToolRegistry
    authorizer: CedarAuthorizer
    access: AccessPolicyService
    limits: TransactionLimitService
    budgets: ExecutionBudgetService
    approvals: ApprovalService
    broker: CredentialBroker
    killswitch: KillSwitch
    breaker: CircuitBreaker
    guard: ResultGuard
    pdp: PolicyDecisionPoint
    gateway: ToolGateway
    ingress: IngressGuard
    egress: EgressGuard
    bus: MessageBus
    data: DataGateway

    @classmethod
    def from_config(
        cls,
        config: GuardrailConfig | str | Path,
        *,
        credential_secret: bytes | None = None,
        approval_channels: list[ApprovalChannel] | None = None,
        classifiers: list[Classifier] | None = None,
        input_classifiers: list[Classifier] | None = None,
        output_classifiers: list[Classifier] | None = None,
        bus_signing_key: str | None = None,
        data_secret: bytes | None = None,
    ) -> Guardrails:
        cfg = config if isinstance(config, GuardrailConfig) else GuardrailConfig.load(config)
        store = StateStore(cfg.state_location())
        mask = (lambda s: mask_pii(s)[0]) if cfg.mask_pii_in_audit else None
        ledger = AuditLedger(cfg.resolve(cfg.audit_path), mask=mask)
        registry = ToolRegistry(cfg.tools, load_pins(cfg.resolve(cfg.lock_path)), cfg.require_pins,
                                cfg.budgets.max_argument_bytes)
        authorizer = CedarAuthorizer(cfg.policy_text(), cfg.tools)
        access = AccessPolicyService()
        limits = TransactionLimitService(store)
        budgets = ExecutionBudgetService(cfg.budgets)
        approvals = ApprovalService(store, cfg.approvals, channels=list(approval_channels or []), ledger=ledger)
        slack = cfg.approvals.slack
        if approval_channels is None and slack is not None and slack.channel:
            token = os.environ.get(slack.bot_token_env)
            if token:
                from .identity.slack import SlackApprovalChannel

                approvals.add_channel(SlackApprovalChannel(slack, token))
            else:
                print(f"agentguard: {slack.bot_token_env} not set; approval requests will not be posted to Slack",
                      file=sys.stderr)
        if credential_secret is None:
            env = os.environ.get(cfg.credential_secret_env)
            if env:
                credential_secret = env.encode("utf-8")
            else:
                credential_secret = secrets.token_bytes(32)
                print(f"agentguard: {cfg.credential_secret_env} not set; using an ephemeral credential secret",
                      file=sys.stderr)
        broker = CredentialBroker(credential_secret, store, cfg.credential_ttl_seconds)
        killswitch = KillSwitch(store)
        breaker = CircuitBreaker(store, cfg.circuit_breaker.failure_threshold, cfg.circuit_breaker.cooldown_seconds)
        guard = ResultGuard(cfg.result_guard, classifiers)
        pdp = PolicyDecisionPoint(cfg, registry, authorizer, access, limits, budgets, killswitch, breaker, approvals)
        if data_secret is None:
            env = os.environ.get(cfg.data.signing_secret_env)
            if env:
                data_secret = env.encode("utf-8")
            else:
                data_secret = secrets.token_bytes(32)
                if cfg.data.memory_stores:
                    print(f"agentguard: {cfg.data.signing_secret_env} not set; using an ephemeral data secret "
                          "(stored memory signatures will not verify after a restart)", file=sys.stderr)
        data = DataGateway(cfg.data, authorizer, approvals, killswitch, ledger, data_secret)
        gateway = ToolGateway(cfg, pdp, registry, authorizer, limits, budgets, approvals, broker, breaker, guard,
                              ledger, data)
        ingress = IngressGuard(cfg.ingress, RateLimiter(store), killswitch, ledger, input_classifiers)
        egress = EgressGuard(cfg.egress, approvals, killswitch, ledger, output_classifiers)
        if bus_signing_key is None:
            bus_signing_key = os.environ.get(cfg.bus.signing_key_env)
            if not bus_signing_key:
                bus_signing_key = generate_keypair()[0]
                if any(p.public_key for p in cfg.principals.values()):
                    print(f"agentguard: {cfg.bus.signing_key_env} not set; using an ephemeral bus key "
                          "(agents cannot verify deliveries across restarts)", file=sys.stderr)
        bus = MessageBus(cfg, store, authorizer, killswitch, ledger, bus_signing_key)
        ledger.append("framework.started", policy_version=cfg.policy_version, tools=sorted(cfg.tools))
        return cls(cfg, store, ledger, registry, authorizer, access, limits, budgets, approvals, broker, killswitch,
                   breaker, guard, pdp, gateway, ingress, egress, bus, data)
