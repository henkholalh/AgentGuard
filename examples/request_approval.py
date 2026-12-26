"""Create a real pending approval, wait for a human decision, then retry the call.

Used for manual testing of the web approval page and Teams cards (see TESTING.md).
An in-process agent (it-ops-agent) asks the gateway to restart a server. The gateway
holds the call and opens an approval request; every approval channel in the config
is notified (Teams, Slack). Once you approve or reject it in the browser, the script
retries the exact same call and shows the outcome.

    cd examples
    python request_approval.py -c guardrails.local.yaml            # tier 2: one approver
    python request_approval.py -c guardrails.local.yaml --tier 3   # tier 3: two approvers + MFA

Run it from the same folder as `agentguard approval-server`, so both use the same
state.db and audit.jsonl.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import anyio
from mcp import Client

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from demo_server import build_server  # noqa: E402

from agentguard import Guardrails  # noqa: E402
from agentguard.gateway.mcp_proxy import META_KEY, MCPGateway  # noqa: E402


def outcome(result) -> dict:
    meta = (result.meta or {}).get(META_KEY, {})
    text = " | ".join(c.text for c in result.content if getattr(c, "text", None))
    print(f"  -> {meta.get('status', '?')}: {text[:300]}")
    return meta


async def main(config: str, tier: int, wait_seconds: float) -> int:
    g = Guardrails.from_config(config)
    args = {"host": "web-01", "environment": "prod" if tier == 3 else "staging"}
    try:
        proxy = MCPGateway(g.gateway, g.config.principal("it-ops-agent"), {"ops": build_server()})
        async with proxy, Client(proxy.build_server()) as c:
            print(f"Agent asks: restart_server {args}")
            meta = outcome(await c.call_tool("restart_server", args))
            approval_id = meta.get("approval_id")
            if not approval_id:
                print("No approval was requested (check the config and the output above).")
                return 1
            print(f"\nApproval request: {approval_id}")
            print("Open the web page (or the Teams card) and approve or reject it.")
            print(f"Waiting up to {int(wait_seconds)} s; Ctrl-C to stop.\n")

            deadline = time.monotonic() + wait_seconds
            status = "pending"
            while time.monotonic() < deadline:
                req = g.approvals.get(approval_id)
                status = req.status if req else "missing"
                if status != "pending":
                    break
                await anyio.sleep(3)
            req = g.approvals.get(approval_id)
            who = ", ".join(req.approvers) if req and req.approvers else (req.rejected_by if req else None)
            print(f"Decision: {status}" + (f" by {who}" if who else ""))

            print("\nAgent retries the exact same call:")
            outcome(await c.call_tool("restart_server", args))

        ok, bad = g.ledger.verify()
        print(f"\nAudit hash chain: {'intact' if ok else f'BROKEN at entry {bad}'}")
        return 0 if ok else 1
    finally:
        g.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("-c", "--config", default="guardrails.local.yaml")
    p.add_argument("--tier", type=int, choices=[2, 3], default=2)
    p.add_argument("--wait", type=float, default=900, help="seconds to wait for a decision")
    a = p.parse_args()
    sys.exit(anyio.run(main, a.config, a.tier, a.wait))
