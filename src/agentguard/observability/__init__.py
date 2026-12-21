"""Observability: audit entries -> normalised signals -> OpenTelemetry metrics/traces and alert rules."""

from .alerts import AlertEngine, default_rules
from .signals import Signal, to_signals

__all__ = ["AlertEngine", "Signal", "default_rules", "to_signals"]
