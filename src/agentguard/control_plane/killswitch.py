"""Kill switch and circuit breakers (corrective guardrails).

The kill switch is operated by humans (CLI/API) and stops everything, one
principal, or one tool, immediately. Circuit breakers open automatically when
a tool keeps failing, and close again after a cooldown.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from ..models import CheckResult, ToolCall
from ..state import StateStore

SCOPES = ("global", "principal", "tool")


class KillSwitch:
    def __init__(self, store: StateStore, clock: Callable[[], float] = time.time, ledger: Any = None) -> None:
        self._store = store
        self._clock = clock
        self._ledger = ledger  # every engage/release is audited

    def engage(self, scope: str = "global", target: str = "*", reason: str | None = None,
               actor: str = "operator") -> None:
        if scope not in SCOPES:
            raise ValueError(f"scope must be one of {SCOPES}")
        target = "*" if scope == "global" else target
        self._store.execute(
            "INSERT INTO kill_switch(scope, target, engaged_at, reason) VALUES (?,?,?,?) ON CONFLICT(scope, target)"
            " DO UPDATE SET engaged_at=excluded.engaged_at, reason=excluded.reason",
            (scope, target, self._clock(), reason),
        )
        if self._ledger is not None:
            self._ledger.append("killswitch.engaged", scope=scope, target=target, reason=reason, actor=actor)

    def release(self, scope: str = "global", target: str = "*", actor: str = "operator") -> bool:
        target = "*" if scope == "global" else target
        released = self._store.execute("DELETE FROM kill_switch WHERE scope=? AND target=?", (scope, target)) > 0
        if self._ledger is not None and released:
            self._ledger.append("killswitch.released", scope=scope, target=target, actor=actor)
        return released

    def is_engaged(self, scope: str, target: str) -> bool:
        return bool(self._store.query("SELECT 1 FROM kill_switch WHERE scope=? AND target=?", (scope, target)))

    def status(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._store.query("SELECT * FROM kill_switch ORDER BY engaged_at")]

    def check(self, call: ToolCall) -> CheckResult:
        return self.check_for(call.principal.id, call.tool)

    def check_for(self, principal_id: str, tool: str | None = None) -> CheckResult:
        rows = self._store.query(
            "SELECT scope, target, reason FROM kill_switch WHERE scope='global' "
            "OR (scope='principal' AND target=?) OR (scope='tool' AND target=?)",
            (principal_id, tool or ""),
        )
        if rows:
            r = rows[0]
            return CheckResult.failed("kill_switch_engaged", scope=r["scope"], target=r["target"], note=r["reason"])
        return CheckResult.passed()


class CircuitBreaker:
    def __init__(
        self, store: StateStore, failure_threshold: int = 5, cooldown_seconds: float = 60,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._store = store
        self._threshold = failure_threshold
        self._cooldown = cooldown_seconds
        self._clock = clock

    def check(self, tool: str) -> CheckResult:
        rows = self._store.query("SELECT failures, opened_until FROM breakers WHERE tool=?", (tool,))
        if rows and rows[0]["opened_until"] > self._clock():
            return CheckResult.failed("circuit_open", tool=tool, until=rows[0]["opened_until"])
        return CheckResult.passed()

    def record_success(self, tool: str) -> None:
        self._store.execute("DELETE FROM breakers WHERE tool=?", (tool,))

    def record_failure(self, tool: str) -> None:
        with self._store.transaction() as conn:
            row = conn.execute("SELECT failures FROM breakers WHERE tool=?", (tool,)).fetchone()
            failures = (row["failures"] if row else 0) + 1
            opened_until = self._clock() + self._cooldown if failures >= self._threshold else 0.0
            if opened_until:
                failures = 0  # half-open after cooldown: next failure streak starts fresh
            conn.execute("INSERT INTO breakers(tool, failures, opened_until) VALUES (?,?,?) ON CONFLICT(tool)"
                         " DO UPDATE SET failures=excluded.failures, opened_until=excluded.opened_until",
                         (tool, failures, opened_until))
