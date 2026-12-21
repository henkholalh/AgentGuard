"""Wires every guardrail component from one configuration."""

from __future__ import annotations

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
from .gateway.result_guard import Classifier, ResultGuard
from .gateway.tool_gateway import ToolGateway
from .cloud.runtime import Runtime, open_runtime
from .cloud.secrets import SecretError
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
    runtime: Runtime | None = None

    def close(self) -> None:
        """Flush audit sinks and close state connections."""
        if self.runtime is not None:
            self.runtime.close()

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
        runtime: Runtime | None = None,
        classifier_overrides: dict | None = None,
    ) -> Guardrails:
        cfg = config if isinstance(config, GuardrailConfig) else GuardrailConfig.load(config)
        runtime = runtime or open_runtime(cfg)
        store, ledger = runtime.store, runtime.ledger
        if cfg.classifiers and classifiers is None and input_classifiers is None and output_classifiers is None:
            from .classifiers import build_classifiers

            built = build_classifiers(cfg.classifiers, runtime.secrets, classifier_overrides)
            input_classifiers, classifiers, output_classifiers = (built["ingress"], built["tool_result"],
                                                                  built["egress"])

        def secret(name: str, what: str, warn_if_missing: bool = True) -> str | None:
            value = runtime.secret(name)
            if value is None and runtime.secrets.required:
                raise SecretError(f"{what}: secret {name} not found in the {runtime.secrets.name} provider")
            if value is None and warn_if_missing:
                print(f"agentguard: {name} not set; using an ephemeral {what}", file=sys.stderr)
            return value
        registry = ToolRegistry(cfg.tools, load_pins(cfg.resolve(cfg.lock_path)), cfg.require_pins,
                                cfg.budgets.max_argument_bytes)
        authorizer = CedarAuthorizer(cfg.policy_text(), cfg.tools)
        access = AccessPolicyService()
        limits = TransactionLimitService(store)
        budgets = ExecutionBudgetService(cfg.budgets)
        approvals = ApprovalService(store, cfg.approvals, channels=list(approval_channels or []), ledger=ledger)
        slack = cfg.approvals.slack
        if approval_channels is None and slack is not None and slack.channel:
            token = runtime.secret(slack.bot_token_env)
            if token:
                from .identity.slack import SlackApprovalChannel

                approvals.add_channel(SlackApprovalChannel(slack, token))
            else:
                print(f"agentguard: {slack.bot_token_env} not set; approval requests will not be posted to Slack",
                      file=sys.stderr)
        teams = cfg.approvals.teams
        if approval_channels is None and teams is not None and cfg.approvals.web is not None:
            url = runtime.secret(teams.url_secret)
            if url:
                from .identity.teams import TeamsApprovalChannel

                approvals.add_channel(TeamsApprovalChannel(url, cfg.approvals.web.public_url))
            else:
                print(f"agentguard: {teams.url_secret} not set; approval requests will not be posted to Teams",
                      file=sys.stderr)
        if credential_secret is None:
            value = secret(cfg.credential_secret_env, "credential secret")
            credential_secret = value.encode("utf-8") if value else secrets.token_bytes(32)
        broker = CredentialBroker(credential_secret, store, cfg.credential_ttl_seconds)
        killswitch = KillSwitch(store, ledger=ledger)
        breaker = CircuitBreaker(store, cfg.circuit_breaker.failure_threshold, cfg.circuit_breaker.cooldown_seconds)
        guard = ResultGuard(cfg.result_guard, classifiers)
        pdp = PolicyDecisionPoint(cfg, registry, authorizer, access, limits, budgets, killswitch, breaker, approvals)
        if data_secret is None:
            value = secret(cfg.data.signing_secret_env, "data signing secret (stored memory signatures will not "
                           "verify after a restart)", warn_if_missing=bool(cfg.data.memory_stores))
            data_secret = value.encode("utf-8") if value else secrets.token_bytes(32)
        data = DataGateway(cfg.data, authorizer, approvals, killswitch, ledger, data_secret,
                           classifiers=classifiers)
        gateway = ToolGateway(cfg, pdp, registry, authorizer, limits, budgets, approvals, broker, breaker, guard,
                              ledger, data)
        ingress = IngressGuard(cfg.ingress, RateLimiter(store), killswitch, ledger, input_classifiers)
        egress = EgressGuard(cfg.egress, approvals, killswitch, ledger, output_classifiers)
        if bus_signing_key is None:
            bus_signing_key = secret(cfg.bus.signing_key_env, "bus key (agents cannot verify deliveries across "
                                     "restarts)", warn_if_missing=any(p.public_key for p in cfg.principals.values()))
            bus_signing_key = bus_signing_key or generate_keypair()[0]
        bus = MessageBus(cfg, store, authorizer, killswitch, ledger, bus_signing_key, classifiers=classifiers)
        obs = cfg.observability
        if obs.in_process_alerts:
            from .observability.alerts import AlertEngine, default_rules

            rules = (default_rules() if obs.default_alert_rules else []) + list(obs.alert_rules)
            ledger.add_sink(AlertEngine(rules, obs.alert_channels, ledger=ledger, killswitch=killswitch,
                                        secrets=runtime.secrets))
        ledger.append("framework.started", policy_version=cfg.policy_version, tools=sorted(cfg.tools))
        return cls(cfg, store, ledger, registry, authorizer, access, limits, budgets, approvals, broker, killswitch,
                   breaker, guard, pdp, gateway, ingress, egress, bus, data, runtime)
