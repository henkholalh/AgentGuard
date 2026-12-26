"""Act as an agent against the shared gateway (`agentguard gateway-server`). Manual test helper.

Gets an access token with the OAuth client-credentials flow (or takes one from
AGENTGUARD_AGENT_TOKEN), connects over MCP Streamable HTTP, lists the tools this
agent may see and calls one. See TESTING.md, test 3.

    export AGENT_TOKEN_URL=https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token
    export AGENT_CLIENT_ID=<agent app client id>
    export AGENT_CLIENT_SECRET=<agent app secret>          # never commit this
    export AGENT_SCOPE=api://agentguard-gateway/.default
    python gateway_client.py --url http://127.0.0.1:8090/mcp
    python gateway_client.py --url http://127.0.0.1:8090/mcp --no-token   # must be refused (401)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request

import anyio
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


def fetch_token() -> str:
    if os.environ.get("AGENTGUARD_AGENT_TOKEN"):
        return os.environ["AGENTGUARD_AGENT_TOKEN"]
    missing = [v for v in ("AGENT_TOKEN_URL", "AGENT_CLIENT_ID", "AGENT_CLIENT_SECRET", "AGENT_SCOPE")
               if not os.environ.get(v)]
    if missing:
        sys.exit(f"set {', '.join(missing)} (or AGENTGUARD_AGENT_TOKEN)")
    body = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": os.environ["AGENT_CLIENT_ID"],
        "client_secret": os.environ["AGENT_CLIENT_SECRET"],
        "scope": os.environ["AGENT_SCOPE"],
    }).encode()
    req = urllib.request.Request(os.environ["AGENT_TOKEN_URL"], data=body, method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)["access_token"]


async def main(url: str, use_token: bool, tool: str, arguments: dict) -> int:
    headers = {"Authorization": f"Bearer {fetch_token()}"} if use_token else {}
    async with httpx2.AsyncClient(headers=headers, timeout=30) as h:
        if not use_token:
            r = await h.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                             headers={"Accept": "application/json, text/event-stream"})
            print(f"without a token: HTTP {r.status_code} ({r.headers.get('www-authenticate', '')})")
            return 0 if r.status_code == 401 else 1
        async with Client(streamable_http_client(url, http_client=h)) as c:
            tools = [t.name for t in (await c.list_tools()).tools]
            print(f"tools visible to this agent: {', '.join(tools) or '(none)'}")
            result = await c.call_tool(tool, arguments)
            text = " | ".join(x.text for x in result.content if getattr(x, "text", None))
            print(f"{tool} -> {text[:300]}")
    return 0


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--url", default="http://127.0.0.1:8090/mcp")
    p.add_argument("--no-token", action="store_true", help="send no token; expect 401")
    p.add_argument("--tool", default="create_ticket")
    p.add_argument("--args", default='{"title": "AgentGuard shared gateway test"}', help="JSON arguments")
    a = p.parse_args()
    try:
        sys.exit(anyio.run(main, a.url, not a.no_token, a.tool, json.loads(a.args)))
    except Exception as exc:  # e.g. HTTP 401 for an unknown or invalid token
        while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
            exc = exc.exceptions[0]
        sys.exit(f"refused or failed: {type(exc).__name__}: {exc}")
