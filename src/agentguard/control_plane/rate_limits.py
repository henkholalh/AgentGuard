"""Rate limiter: sliding-window request counts per caller, in the shared state store."""

from __future__ import annotations

import time
from collections.abc import Callable

from ..config import RateLimitConfig
from ..models import CheckResult
from ..state import StateStore


class RateLimiter:
    def __init__(self, store: StateStore, clock: Callable[[], float] = time.time) -> None:
        self._store = store
        self._clock = clock

    def hit(self, key: str, cfg: RateLimitConfig) -> CheckResult:
        """Count one request for `key` if it is within limits (atomic check-and-record)."""
        now = self._clock()
        with self._store.transaction() as conn:
            conn.execute("DELETE FROM rate_events WHERE key=? AND ts<?", (key, now - 3600))
            for window, limit, name in ((60, cfg.per_minute, "per_minute"), (3600, cfg.per_hour, "per_hour")):
                if limit is None:
                    continue
                count = conn.execute("SELECT COUNT(*) FROM rate_events WHERE key=? AND ts>=?",
                                     (key, now - window)).fetchone()[0]
                if count >= limit:
                    return CheckResult.failed(f"rate_limited_{name}", limit=limit, retry_after=window)
            conn.execute("INSERT INTO rate_events(key, ts) VALUES (?, ?)", (key, now))
        return CheckResult.passed()
