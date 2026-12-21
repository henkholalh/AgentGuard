"""Open secrets, state and audit from configuration: the one place that knows about backends.

Used by the framework, the CLI and the approval server, so every process of a
deployment reads the same secrets and shares the same state and audit chain.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..audit.ledger import AuditLedger
from ..config import GuardrailConfig
from ..gateway.detectors import mask_pii
from ..state import PostgresStateStore, StateStore
from .secrets import CachingSecrets, SecretError, open_secrets
from .sinks import build_sinks


@dataclass
class Runtime:
    secrets: CachingSecrets
    store: Any
    ledger: AuditLedger

    def secret(self, name: str) -> str | None:
        return self.secrets.get(name)

    def close(self) -> None:
        self.ledger.close()
        self.store.close()
        if self.ledger.store is not None and self.ledger.store is not self.store:
            self.ledger.store.close()


def open_store(cfg: GuardrailConfig, secrets: CachingSecrets) -> Any:
    if cfg.state.backend == "postgres":
        dsn = secrets.get(cfg.state.dsn_secret)
        if not dsn:
            raise SecretError(f"state backend is postgres but secret {cfg.state.dsn_secret} is not set")
        return PostgresStateStore(dsn, cfg.state.connect_timeout_seconds)
    return StateStore(cfg.state_location())


def open_runtime(cfg: GuardrailConfig, *, secrets: CachingSecrets | None = None, store: Any = None,
                 sink_clients: dict[str, Any] | None = None, secret_client: Any = None) -> Runtime:
    secrets = secrets or open_secrets(cfg.secrets, cfg.base_dir, secret_client)
    store = store if store is not None else open_store(cfg, secrets)
    mask = (lambda s: mask_pii(s)[0]) if cfg.mask_pii_in_audit else None
    sinks = build_sinks(cfg.audit.sinks, sink_clients)
    otel = cfg.observability.otel
    if otel.enabled:
        from ..observability.otel import OTelSink, setup_otel

        mp, tp = setup_otel(otel.service_name, otel.traces, otel.metrics)
        sinks.append(OTelSink(mp, tp, traces=otel.traces, metrics=otel.metrics))
    if cfg.audit.backend == "database":
        # separate connection: an audit append can never be rolled back with a state transaction
        audit_store = store if getattr(store, "path", None) == ":memory:" else open_store(cfg, secrets)
        ledger = AuditLedger(mask=mask, sinks=sinks, store=audit_store)
    else:
        ledger = AuditLedger(cfg.resolve(cfg.audit_path) if cfg.audit_path else None, mask=mask, sinks=sinks)
    return Runtime(secrets, store, ledger)
