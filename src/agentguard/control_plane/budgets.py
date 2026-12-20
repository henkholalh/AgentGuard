"""Execution Budget Service: how long, how much and how often a run may act.

A run is one agent task. Its envelope caps tool calls, wall-clock time, cost and
tokens, and detects loops (the same call repeated). Once a run breaches its
envelope it is terminated and every further call is denied.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from ..config import BudgetConfig, ToolConfig
from ..models import CheckResult, ToolCall


@dataclass
class RunState:
    run_id: str
    principal_id: str
    started: float
    tool_calls: int = 0
    cost_usd: float = 0.0
    tokens: int = 0
    call_counts: Counter[str] = field(default_factory=Counter)
    terminated: str | None = None


class ExecutionBudgetService:
    def __init__(self, cfg: BudgetConfig, clock: Callable[[], float] = time.monotonic) -> None:
        self._cfg = cfg
        self._clock = clock
        self._runs: dict[str, RunState] = {}
        self._lock = threading.Lock()

    def open_run(self, run_id: str, principal_id: str) -> RunState:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                run = RunState(run_id, principal_id, self._clock())
                self._runs[run_id] = run
            return run

    def get(self, run_id: str) -> RunState | None:
        return self._runs.get(run_id)

    def _terminate(self, run: RunState, reason: str) -> CheckResult:
        run.terminated = run.terminated or reason
        return CheckResult.failed(f"budget_{reason}", run_id=run.run_id)

    def check(self, call: ToolCall, tool: ToolConfig) -> CheckResult:
        run = self.open_run(call.run_id, call.principal.id)
        cfg = self._cfg
        with self._lock:
            if run.principal_id != call.principal.id:
                return CheckResult.failed("run_principal_mismatch", run_id=run.run_id)
            if run.terminated:
                return CheckResult.failed(f"budget_{run.terminated}", run_id=run.run_id, terminated=True)
            if self._clock() - run.started > cfg.max_seconds:
                return self._terminate(run, "time_exceeded")
            if run.tool_calls >= cfg.max_tool_calls:
                return self._terminate(run, "tool_calls_exceeded")
            if run.cost_usd + tool.cost_usd > cfg.max_cost_usd:
                return self._terminate(run, "cost_exceeded")
            if cfg.max_tokens is not None and run.tokens > cfg.max_tokens:
                return self._terminate(run, "tokens_exceeded")
            if run.call_counts[call.plan_hash()] >= cfg.max_repeated_calls:
                return self._terminate(run, "loop_detected")
            return CheckResult.passed(
                tool_calls=run.tool_calls, cost_usd=round(run.cost_usd, 6), tokens=run.tokens
            )

    def record_call(self, call: ToolCall, tool: ToolConfig) -> None:
        run = self.open_run(call.run_id, call.principal.id)
        with self._lock:
            run.tool_calls += 1
            run.cost_usd += tool.cost_usd
            run.call_counts[call.plan_hash()] += 1

    def record_tokens(self, run_id: str, tokens: int) -> None:
        """Called by the orchestrator/SDK with model token usage."""
        with self._lock:
            run = self._runs.get(run_id)
            if run is not None:
                run.tokens += max(0, int(tokens))

    def terminate(self, run_id: str, reason: str = "terminated") -> None:
        with self._lock:
            run = self._runs.get(run_id)
            if run is not None:
                run.terminated = run.terminated or reason
