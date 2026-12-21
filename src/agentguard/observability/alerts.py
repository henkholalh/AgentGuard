"""Deterministic alert rules over the audit stream, with optional automatic containment.

A rule counts matching signals per group (e.g. per principal) in a sliding window.
When the count reaches the threshold it fires once, then stays quiet for the
cooldown. Every alert is written to the audit ledger (`alert.fired`) and sent to
the configured channels; a rule with `action: kill_switch` also engages the kill
switch for that principal, so a burst of injection attempts or denials contains
the agent without waiting for a human.
"""

from __future__ import annotations

import fnmatch
import json
import queue
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from typing import Any

from ..config import AlertChannel, AlertRule
from .signals import Signal, to_signals

SEVERITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}
MATCH_KEYS = {"signal", "event", "pep", "effect", "reason", "category", "status", "surface", "action", "tool",
              "principal", "approver", "severity", "rule"}


def default_rules() -> list[AlertRule]:
    return [
        AlertRule(name="kill-switch-engaged", match={"signal": "killswitch", "action": "engaged"},
                  severity="critical", cooldown_seconds=0),
        AlertRule(name="injection-burst", match={"signal": "detection"}, group_by="principal", threshold=5,
                  window_seconds=600, severity="high"),
        AlertRule(name="deny-spike", match={"signal": "decision", "effect": "deny"}, group_by="principal",
                  threshold=20, window_seconds=300, severity="medium"),
        AlertRule(name="approval-refusals", match={"signal": "approval", "status": "refused"}, group_by="approver",
                  threshold=3, window_seconds=600, severity="high"),
        AlertRule(name="auth-failures", match={"signal": "auth_failure"}, group_by="surface", threshold=10,
                  window_seconds=300, severity="high"),
        AlertRule(name="tool-failures", match={"signal": "tool_error"}, group_by="tool", threshold=10,
                  window_seconds=300, severity="medium"),
        AlertRule(name="classifier-errors", match={"signal": "detection", "category": "classifier_error*"},
                  threshold=5, window_seconds=300, severity="high"),
        AlertRule(name="secret-leak-attempt", match={"signal": "detection", "category": "secret:*"},
                  group_by="principal", threshold=1, window_seconds=60, severity="high"),
    ]


def _matches(rule: AlertRule, sig: Signal) -> bool:
    for key, pattern in rule.match.items():
        value = sig.kind if key == "signal" else sig.get(key)
        if not fnmatch.fnmatchcase(value, pattern):
            return False
    return True


Transport = Callable[[str, bytes, dict[str, str]], int]


def _post(url: str, body: bytes, headers: dict[str, str]) -> int:
    import urllib.request

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
        return resp.status


def format_alert(fmt: str, alert: dict[str, Any]) -> dict[str, Any]:
    title = f"AgentGuard {alert['severity'].upper()}: {alert['rule']}"
    detail = (f"{alert['count']} matching events in {alert['window_seconds']}s"
              + (f" for {alert['group_by']}={alert['group']}" if alert.get("group") else ""))
    if alert.get("action_taken"):
        detail += f". Action taken: {alert['action_taken']}"
    if fmt == "slack":
        return {"text": f"*{title}*\n{detail}"}
    if fmt == "teams":  # Teams Workflows ("Post to a channel when a webhook request is received")
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                        "version": "1.4", "body": [
                            {"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True,
                             "color": "Attention" if SEVERITY[alert["severity"]] >= 2 else "Default"},
                            {"type": "TextBlock", "text": detail, "wrap": True},
                            {"type": "FactSet", "facts": [{"title": k, "value": str(alert[k])} for k in
                                                          ("rule", "severity", "group", "count") if alert.get(k)]}]}}]}
    return {"source": "agentguard", **alert}


class AlertEngine:
    """Audit sink (in-process) or monitor component (fed from the shared ledger)."""

    def __init__(self, rules: list[AlertRule], channels: list[AlertChannel] | None = None, *, ledger: Any = None,
                 killswitch: Any = None, secrets: Any = None, clock: Callable[[], float] = time.time,
                 transport: Transport | None = None) -> None:
        self.rules = rules
        self.channels = channels or []
        self.ledger = ledger
        self.killswitch = killswitch
        self._clock = clock
        self._transport = transport or _post
        self._urls = {i: (secrets.get(c.url_secret) if secrets is not None and c.url_secret else None)
                      for i, c in enumerate(self.channels)}
        self._windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._last_fired: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self.fired: list[dict[str, Any]] = []
        self.delivery_errors = 0
        self._q: queue.Queue[tuple[AlertChannel, int, dict[str, Any]]] = queue.Queue(maxsize=1000)
        self._worker = threading.Thread(target=self._deliver_loop, name="alert-delivery", daemon=True)
        self._worker.start()

    # -- intake ----------------------------------------------------------------

    def __call__(self, entry: dict[str, Any]) -> None:
        if str(entry.get("event", "")).startswith("alert."):
            return  # never alert on alerts
        ts = float(entry.get("ts") or self._clock())
        for sig in to_signals(entry):
            for rule in self.rules:
                if _matches(rule, sig):
                    self._count(rule, sig, ts)

    def _count(self, rule: AlertRule, sig: Signal, ts: float) -> None:
        group = sig.get(rule.group_by) if rule.group_by else ""
        key = (rule.name, group)
        with self._lock:
            win = self._windows[key]
            win.append(ts)
            while win and win[0] <= ts - rule.window_seconds:
                win.popleft()
            if len(win) < rule.threshold:
                return
            last = self._last_fired.get(key)
            if last is not None and ts - last < rule.cooldown_seconds:
                return
            self._last_fired[key] = ts
            count = len(win)
            win.clear()
        self._fire(rule, group, count, sig)

    # -- firing ----------------------------------------------------------------

    def _fire(self, rule: AlertRule, group: str, count: int, sig: Signal) -> None:
        alert: dict[str, Any] = {"rule": rule.name, "severity": rule.severity, "group_by": rule.group_by,
                                 "group": group, "count": count, "window_seconds": rule.window_seconds,
                                 "last_event": sig.event, "run_id": sig.get("run_id")}
        if rule.action == "kill_switch" and group and self.killswitch is not None:
            if not self.killswitch.is_engaged("principal", group):
                self.killswitch.engage("principal", group, f"alert rule {rule.name}", actor=f"alert:{rule.name}")
                alert["action_taken"] = f"kill switch engaged for principal {group}"
        self.fired.append(alert)
        if self.ledger is not None:
            self.ledger.append("alert.fired", **alert)
        for i, channel in enumerate(self.channels):
            if SEVERITY[rule.severity] >= SEVERITY[channel.min_severity]:
                try:
                    self._q.put_nowait((channel, i, alert))
                except queue.Full:
                    self.delivery_errors += 1

    def _deliver_loop(self) -> None:
        while True:
            channel, i, alert = self._q.get()
            try:
                if channel.type == "stdout":
                    print(json.dumps({"logger": "agentguard.alert", **alert}), flush=True)
                else:
                    url = self._urls.get(i)
                    if not url:
                        raise RuntimeError("webhook URL secret not found")
                    status = self._transport(url, json.dumps(format_alert(channel.format, alert)).encode(),
                                             {"Content-Type": "application/json"})
                    if status >= 300:
                        raise RuntimeError(f"HTTP {status}")
            except Exception:  # noqa: BLE001 - alert delivery must never affect enforcement
                self.delivery_errors += 1
            finally:
                self._q.task_done()

    def flush(self, timeout: float = 5.0) -> None:
        end = time.monotonic() + timeout
        while self._q.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.01)


def follow(ledger: Any, consumers: list[Callable[[dict[str, Any]], None]], *, start_seq: int | None = None,
           poll_seconds: float = 2.0, stop: threading.Event | None = None, max_loops: int | None = None) -> int:
    """Tail a ledger (database or file) and feed new entries to consumers. Returns the last seq seen.
    start_seq None = start at the current end (only new events)."""
    last = start_seq if start_seq is not None else max((e["seq"] for e in ledger.entries()), default=0)
    loops = 0
    while not (stop and stop.is_set()):
        if ledger.store is not None:
            rows = ledger.store.query("SELECT entry FROM audit_log WHERE seq>? ORDER BY seq", (last,))
            new = [json.loads(r[0]) for r in rows]
        else:
            new = [e for e in ledger.entries() if e["seq"] > last]
        for entry in new:
            for consumer in consumers:
                try:
                    consumer(entry)
                except Exception:  # noqa: BLE001
                    pass
            last = entry["seq"]
        loops += 1
        if max_loops is not None and loops >= max_loops:
            break
        time.sleep(poll_seconds)
    return last
