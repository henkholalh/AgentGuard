"""Normalise audit ledger entries into a small set of signals with bounded-cardinality attributes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

PEP_OF_EVENT = {"tool_call.decision": "tool", "ingress.inspected": "ingress", "egress.inspected": "egress",
                "bus.delivered": "bus", "bus.rejected": "bus", "data.memory_write": "memory", "data.read": "data",
                "data.memory_read": "memory_read"}


@dataclass
class Signal:
    kind: str                      # decision | detection | approval | auth_failure | killswitch | tool_error | alert
    event: str
    attrs: dict[str, str] = field(default_factory=dict)

    def get(self, key: str) -> str:
        return self.attrs.get(key, "")


def _s(value: Any) -> str:
    return "" if value is None else str(value)[:120]


def to_signals(entry: dict[str, Any]) -> list[Signal]:
    event = entry.get("event", "")
    d = entry.get("data") or {}
    base = {"event": event, "run_id": _s(d.get("run_id"))}
    out: list[Signal] = []
    if event in PEP_OF_EVENT:
        pep = PEP_OF_EVENT[event]
        if event == "tool_call.decision":
            dec = d.get("decision") or {}
            effect, reasons = dec.get("effect"), dec.get("reasons") or []
        elif event.startswith("bus."):
            effect, reasons = event.split(".")[1], d.get("reasons") or []
        elif event == "data.read":
            effect, reasons = ("allow" if d.get("ok") else "deny"), d.get("reasons") or []
        elif event == "data.memory_read":
            effect, reasons = ("allow" if d.get("ok") else "deny"), d.get("reasons") or []
        else:
            effect, reasons = d.get("decision"), d.get("reasons") or []
        principal = d.get("principal") or d.get("caller") or d.get("sender")
        attrs = {**base, "pep": pep, "effect": _s(effect), "reason": _s(reasons[0] if reasons else ""),
                 "principal": _s(principal), "tool": _s(d.get("tool") or d.get("task") or d.get("store"))}
        out.append(Signal("decision", event, attrs))
        findings = d.get("findings") or (d.get("result_guard") if isinstance(d.get("result_guard"), dict) else {})
        cats = []
        if isinstance(findings, dict):
            cats = list(findings.get("injection") or [])
            payload = findings.get("payload_scan")
            if isinstance(payload, dict):
                cats += list(payload.get("injection") or [])
            if findings.get("hidden_unicode"):
                cats.append("hidden_unicode")
            cats += [f"secret:{k}" for k in findings.get("secrets") or []]
        for cat in dict.fromkeys(cats):
            out.append(Signal("detection", event, {**attrs, "category": _s(cat)}))
    elif event == "tool_call.completed":
        rg = d.get("result_guard") or {}
        for cat in dict.fromkeys((rg.get("injection") or []) + (["hidden_unicode"] if rg.get("hidden_unicode") else [])):
            out.append(Signal("detection", event, {**base, "pep": "tool_result", "principal": _s(d.get("principal")),
                                                   "tool": _s(d.get("tool")), "category": _s(cat)}))
    elif event.startswith("approval."):
        approver = d.get("approver")
        ident = approver.get("identity") if isinstance(approver, dict) else approver
        out.append(Signal("approval", event, {**base, "status": event.split(".", 1)[1], "approver": _s(ident),
                                              "tool": _s(d.get("tool")), "principal": _s(d.get("principal")),
                                              "reason": _s(d.get("reason"))}))
    elif event.endswith("auth_failed"):
        out.append(Signal("auth_failure", event, {**base, "surface": event.split(".")[0],
                                                  "reason": _s(d.get("reason") or d.get("error"))}))
    elif event.startswith("killswitch."):
        out.append(Signal("killswitch", event, {**base, "action": event.split(".")[1], "scope": _s(d.get("scope")),
                                                "target": _s(d.get("target")), "principal": _s(d.get("target")),
                                                "actor": _s(d.get("actor"))}))
    elif event in ("tool_call.failed", "tool_call.timeout", "tool_call.guard_error"):
        out.append(Signal("tool_error", event, {**base, "tool": _s(d.get("tool")), "principal": _s(d.get("principal")),
                                                "reason": event.split(".")[1]}))
    elif event == "alert.fired":
        out.append(Signal("alert", event, {**base, "rule": _s(d.get("rule")), "severity": _s(d.get("severity"))}))
    return out
