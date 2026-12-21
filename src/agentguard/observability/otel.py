"""OpenTelemetry export: counters per signal and one span per audit entry (correlated by run_id).

Configure the destination with the standard variables, e.g.
OTEL_EXPORTER_OTLP_ENDPOINT=https://otlp.example:4318 and OTEL_EXPORTER_OTLP_HEADERS=... .
Works with any OTLP backend: Grafana/Tempo/Mimir, Datadog, Honeycomb, Azure Monitor, AWS
(ADOT collector to CloudWatch/X-Ray), Google Cloud (Managed Service for Prometheus/Trace).
"""

from __future__ import annotations

from typing import Any

from .signals import to_signals

METRICS = {
    "decision": ("agentguard.decisions", "Enforcement decisions by point and effect"),
    "detection": ("agentguard.detections", "Injection, hidden-text and secret detections"),
    "approval": ("agentguard.approvals", "Approval workflow events"),
    "auth_failure": ("agentguard.auth_failures", "Rejected authentication attempts"),
    "killswitch": ("agentguard.killswitch", "Kill switch engagements and releases"),
    "tool_error": ("agentguard.tool_errors", "Tool failures and timeouts"),
    "alert": ("agentguard.alerts", "Alerts fired by alert rules"),
}
ATTRS = ("pep", "effect", "reason", "principal", "tool", "category", "status", "surface", "action", "scope",
         "rule", "severity")


class OTelSink:
    def __init__(self, meter_provider: Any = None, tracer_provider: Any = None, traces: bool = True,
                 metrics: bool = True) -> None:
        from opentelemetry import metrics as otel_metrics
        from opentelemetry import trace as otel_trace

        meter = (meter_provider or otel_metrics.get_meter_provider()).get_meter("agentguard")
        self._tracer = (tracer_provider or otel_trace.get_tracer_provider()).get_tracer("agentguard") if traces else None
        self._counters = {k: meter.create_counter(name, description=desc) for k, (name, desc) in METRICS.items()} \
            if metrics else {}

    def __call__(self, entry: dict[str, Any]) -> None:
        signals = to_signals(entry)
        for sig in signals:
            counter = self._counters.get(sig.kind)
            if counter is not None:
                counter.add(1, {k: sig.attrs[k] for k in ATTRS if sig.attrs.get(k)})
        if self._tracer is not None:
            d = entry.get("data") or {}
            attrs = {"agentguard.event": entry.get("event", ""), "agentguard.seq": int(entry.get("seq", 0)),
                     "agentguard.hash": str(entry.get("hash", ""))[:16]}
            for key in ("run_id", "principal", "tool", "call_id", "approval_id", "message_id"):
                if d.get(key):
                    attrs[f"agentguard.{key}"] = str(d[key])[:120]
            if signals:
                attrs.update({f"agentguard.{k}": v for k, v in signals[0].attrs.items() if k in ATTRS and v})
            with self._tracer.start_as_current_span(entry.get("event", "agentguard"), attributes=attrs):
                pass


def setup_otel(service_name: str, traces: bool = True, metrics: bool = True) -> tuple[Any, Any]:
    """Create SDK providers with OTLP/HTTP exporters configured from OTEL_* environment variables."""
    try:
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError as exc:
        raise RuntimeError("OpenTelemetry export needs: pip install 'agentguard[otel]'") from exc
    resource = Resource.create({"service.name": service_name})
    tp = mp = None
    if traces:
        tp = TracerProvider(resource=resource)
        tp.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    if metrics:
        mp = MeterProvider(resource=resource, metric_readers=[PeriodicExportingMetricReader(OTLPMetricExporter())])
    return mp, tp
