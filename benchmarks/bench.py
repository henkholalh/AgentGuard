"""Latency of each enforcement point, in-process, on the example configuration.

Run: python benchmarks/bench.py [--n 2000] [--json out.json]
Measures the guardrail's own overhead (tool execution is a no-op). State is SQLite
in a temp dir with the audit chain in a file, like a single-node deployment.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from agentguard import GuardrailConfig, Guardrails  # noqa: E402
from agentguard.models import Principal, ToolCall  # noqa: E402

DOC = ("Quarterly summary. Revenue grew 4% on the prior quarter, driven by renewals in the enterprise segment. "
       "Support tickets fell 12%. Next steps: finalise the pricing review and schedule the board update. ") * 8


def pct(samples, p):
    s = sorted(samples)
    return s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]


def timed(fn, n):
    for _ in range(min(50, n)):
        fn()
    out = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000)
    return out


async def atimed(fn, n):
    for _ in range(min(50, n)):
        await fn()
    out = []
    for _ in range(n):
        t = time.perf_counter()
        await fn()
        out.append((time.perf_counter() - t) * 1000)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--json")
    args = ap.parse_args()
    tmp = Path(tempfile.mkdtemp())
    cfg = GuardrailConfig.load(ROOT / "examples" / "guardrails.yaml").model_copy(update={
        "state_path": str(tmp / "state.db"), "audit_path": str(tmp / "audit.jsonl"), "lock_path": None, "require_pins": False,
        "classifiers": []})
    cfg.budgets.max_tool_calls = 10**9
    cfg.budgets.max_repeated_calls = 10**9
    cfg.budgets.max_cost_usd = 10**9
    cfg.budgets.max_seconds = 10**9
    cfg.ingress.rate_limit.per_minute = 10**9   # keep counting (real cost), never trip
    cfg.ingress.rate_limit.per_hour = 10**9
    g = Guardrails.from_config(cfg, credential_secret=b"b" * 32, approval_channels=[], data_secret=b"d" * 32)
    for name in cfg.tools:
        g.registry.register_discovered(cfg.tools[name].server, name, None, cfg.tools[name].input_schema or {"type": "object"})

    from agentguard.eval.examples import example

    def ex(name):
        schema = cfg.tools[name].input_schema
        return example(schema) if schema else {}

    pairs = [(p, n) for p in cfg.principals for n in cfg.tools]
    allowed = [(a, n) for a, n in pairs if int(cfg.tools[n].risk_tier) == 0
               and g.pdp.evaluate(ToolCall(cfg.principal(a), n, ex(n), "probe")).effect.value == "allow"]
    denied = [(a, n) for a, n in pairs
              if g.pdp.evaluate(ToolCall(cfg.principal(a), n, ex(n), "probe")).effect.value == "deny"]
    if not allowed or not denied:
        raise SystemExit("example config has no allowed/denied low-risk pair")
    agent_id, tool = allowed[0]
    agent, args_ok = cfg.principal(agent_id), ex(tool)
    deny_agent, denied_tool = cfg.principal(denied[0][0]), denied[0][1]
    print(f"allowed: {agent_id} -> {tool}; denied: {denied[0][0]} -> {denied_tool}")

    async def noop(call, cred):
        return {"ok": True}

    i = [0]

    async def gateway_allow():
        i[0] += 1
        await g.gateway.call(ToolCall(agent, tool, args_ok, f"run-{i[0] % 50}"), noop)

    rows = {
        "PDP decision (Cedar + limits), allowed": timed(lambda: g.pdp.evaluate(ToolCall(agent, tool, args_ok, "b")), args.n),
        "PDP decision, denied": timed(lambda: g.pdp.evaluate(ToolCall(deny_agent, denied_tool, ex(denied_tool), "b")), args.n),
        "Tool gateway, full allowed call (PDP, budget, credential, result scan, audit)":
            asyncio.run(atimed(gateway_allow, args.n)),
        "Ingress check, short prompt": timed(lambda: g.ingress.inspect(agent_id, "Where is my order 1234?"), args.n),
        "Ingress check, 1.6 KB document": timed(lambda: g.ingress.inspect(agent_id, DOC), args.n),
        "Tool result scan, 1.6 KB": timed(lambda: g.guard.sanitize({"text": DOC}), args.n),
        "Egress check, 1.6 KB answer": timed(lambda: g.egress.inspect(Principal(agent_id), DOC), args.n),
    }
    result = {"python": platform.python_version(), "machine": platform.machine(), "system": platform.system(),
              "n": args.n, "results_ms": {}}
    print(f"{'check':78} {'p50':>7} {'p95':>7} {'p99':>7}  (ms, n={args.n})")
    for name, s in rows.items():
        r = {"p50": round(statistics.median(s), 3), "p95": round(pct(s, 95), 3), "p99": round(pct(s, 99), 3)}
        result["results_ms"][name] = r
        print(f"{name:78} {r['p50']:7.3f} {r['p95']:7.3f} {r['p99']:7.3f}")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
