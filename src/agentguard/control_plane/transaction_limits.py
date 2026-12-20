"""Transaction Limit Service: how much an agent may move or change.

Limits are per principal and tool over rolling windows (1 hour, 24 hours).
`check` is read-only (used by the decision point so a human is never asked to
approve something that would breach a limit). `reserve` re-checks and records
atomically, so concurrent calls cannot both squeeze under a limit.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from typing import Any

from ..config import TransactionConfig
from ..models import CheckResult, ToolCall
from ..state import StateStore

HOUR = 3600.0
DAY = 86400.0


def extract_field(arguments: dict[str, Any], dotted: str) -> Any:
    value: Any = arguments
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


class TransactionLimitService:
    def __init__(self, store: StateStore, clock: Callable[[], float] = time.time) -> None:
        self._store = store
        self._clock = clock

    def _amount(self, call: ToolCall, cfg: TransactionConfig) -> tuple[float, CheckResult | None]:
        if not cfg.amount_field:
            return 0.0, None
        raw = extract_field(call.arguments, cfg.amount_field)
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            return 0.0, CheckResult.failed("invalid_amount", field=cfg.amount_field)
        if raw < 0 or raw != raw:  # negative or NaN
            return 0.0, CheckResult.failed("invalid_amount", field=cfg.amount_field)
        return float(raw), None

    def _evaluate(self, conn: Any, call: ToolCall, cfg: TransactionConfig, amount: float) -> CheckResult:
        now = self._clock()
        if cfg.max_per_call is not None and amount > cfg.max_per_call:
            return CheckResult.failed("transaction_limit_per_call", amount=amount, limit=cfg.max_per_call)

        def window(seconds: float) -> tuple[float, int]:
            row = conn.execute(
                "SELECT COALESCE(SUM(amount),0) AS total, COUNT(*) AS n FROM transactions "
                "WHERE principal=? AND tool=? AND ts>=? AND state IN ('reserved','committed')",
                (call.principal.id, call.tool, now - seconds),
            ).fetchone()
            return float(row["total"]), int(row["n"])

        day_total, day_count = window(DAY)
        _, hour_count = window(HOUR)
        if cfg.max_per_day is not None and day_total + amount > cfg.max_per_day:
            return CheckResult.failed("transaction_limit_per_day", used=day_total, amount=amount, limit=cfg.max_per_day)
        if cfg.max_calls_per_hour is not None and hour_count >= cfg.max_calls_per_hour:
            return CheckResult.failed("transaction_rate_per_hour", count=hour_count, limit=cfg.max_calls_per_hour)
        if cfg.max_calls_per_day is not None and day_count >= cfg.max_calls_per_day:
            return CheckResult.failed("transaction_rate_per_day", count=day_count, limit=cfg.max_calls_per_day)
        return CheckResult.passed(amount=amount, used_today=day_total)

    def check(self, call: ToolCall, cfg: TransactionConfig | None) -> CheckResult:
        if cfg is None:
            return CheckResult.passed()
        amount, bad = self._amount(call, cfg)
        if bad:
            return bad
        with self._store.transaction() as conn:
            return self._evaluate(conn, call, cfg, amount)

    def reserve(self, call: ToolCall, cfg: TransactionConfig | None) -> tuple[CheckResult, str | None]:
        if cfg is None:
            return CheckResult.passed(), None
        amount, bad = self._amount(call, cfg)
        if bad:
            return bad, None
        with self._store.transaction() as conn:
            result = self._evaluate(conn, call, cfg, amount)
            if not result.ok:
                return result, None
            rid = uuid.uuid4().hex
            conn.execute(
                "INSERT INTO transactions(id, principal, tool, amount, ts, state) VALUES (?,?,?,?,?, 'reserved')",
                (rid, call.principal.id, call.tool, amount, self._clock()),
            )
            return result, rid

    def commit(self, reservation_id: str | None) -> None:
        if reservation_id:
            self._store.execute("UPDATE transactions SET state='committed' WHERE id=? AND state='reserved'",
                                (reservation_id,))

    def release(self, reservation_id: str | None) -> None:
        if reservation_id:
            self._store.execute("UPDATE transactions SET state='released' WHERE id=? AND state='reserved'",
                                (reservation_id,))
