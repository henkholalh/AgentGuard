from agentguard import ToolCall
from agentguard.config import BudgetConfig, ToolConfig
from agentguard.control_plane.budgets import ExecutionBudgetService
from agentguard.control_plane.transaction_limits import TransactionLimitService
from agentguard.state import StateStore


def pay(g, amount, run="r"):
    return ToolCall(g.config.principal("pay-agent"), "pay", {"amount": amount}, run)


def test_per_call_limit(g):
    tx = g.config.tools["pay"].transaction
    assert g.limits.check(pay(g, 1001), tx).reason == "transaction_limit_per_call"
    assert g.limits.check(pay(g, 1000), tx).ok


def test_daily_limit_counts_reservations(g):
    tx = g.config.tools["pay"].transaction
    ok, rid = g.limits.reserve(pay(g, 900), tx)
    assert ok.ok and rid
    assert g.limits.reserve(pay(g, 700), tx)[0].reason == "transaction_limit_per_day"
    g.limits.release(rid)
    assert g.limits.reserve(pay(g, 700), tx)[0].ok


def test_rate_limit(g):
    tx = g.config.tools["pay"].transaction
    for _ in range(5):
        r, rid = g.limits.reserve(pay(g, 1), tx)
        g.limits.commit(rid)
    assert g.limits.reserve(pay(g, 1), tx)[0].reason == "transaction_rate_per_hour"


def test_invalid_amounts(g):
    tx = g.config.tools["pay"].transaction
    for bad in (-5, "100", True, float("nan")):
        assert g.limits.check(pay(g, bad), tx).reason == "invalid_amount"


def test_rolling_window():
    now = [1_000_000.0]
    svc = TransactionLimitService(StateStore(), clock=lambda: now[0])
    from agentguard.config import TransactionConfig
    from agentguard import Principal
    tx = TransactionConfig(amount_field="amount", max_per_day=100)
    c = ToolCall(Principal("p"), "pay", {"amount": 100}, "r")
    assert svc.reserve(c, tx)[0].ok
    assert not svc.check(c, tx).ok
    now[0] += 86401
    assert svc.check(c, tx).ok


def _budget(**kw):
    t = [0.0]
    return ExecutionBudgetService(BudgetConfig(**kw), clock=lambda: t[0]), t


def test_tool_call_budget():
    from agentguard import Principal
    svc, _ = _budget(max_tool_calls=2)
    tool = ToolConfig(risk_tier=0)
    for i in range(2):
        c = ToolCall(Principal("p"), "t", {"i": i}, "run")
        assert svc.check(c, tool).ok
        svc.record_call(c, tool)
    assert svc.check(ToolCall(Principal("p"), "t", {"i": 9}, "run"), tool).reason == "budget_tool_calls_exceeded"
    # terminated runs stay terminated
    assert not svc.check(ToolCall(Principal("p"), "t", {"i": 10}, "run"), tool).ok


def test_time_and_cost_budget():
    from agentguard import Principal
    svc, t = _budget(max_seconds=10, max_cost_usd=1.5)
    tool = ToolConfig(risk_tier=0, cost_usd=1.0)
    c = ToolCall(Principal("p"), "t", {}, "run")
    assert svc.check(c, tool).ok
    svc.record_call(c, tool)
    assert svc.check(ToolCall(Principal("p"), "t", {"x": 1}, "run"), tool).reason == "budget_cost_exceeded"
    svc2, t2 = _budget(max_seconds=10)
    c2 = ToolCall(Principal("p"), "t", {}, "run2")
    svc2.open_run("run2", "p")
    t2[0] = 11
    assert svc2.check(c2, tool).reason == "budget_time_exceeded"


def test_loop_detection():
    from agentguard import Principal
    svc, _ = _budget(max_repeated_calls=2)
    tool = ToolConfig(risk_tier=0)
    c = ToolCall(Principal("p"), "t", {"same": True}, "run")
    for _ in range(2):
        assert svc.check(c, tool).ok
        svc.record_call(c, tool)
    assert svc.check(c, tool).reason == "budget_loop_detected"


def test_run_cannot_be_hijacked_by_other_principal():
    from agentguard import Principal
    svc, _ = _budget()
    svc.open_run("run", "p")
    assert svc.check(ToolCall(Principal("q"), "t", {}, "run"), ToolConfig()).reason == "run_principal_mismatch"
