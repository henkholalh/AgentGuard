"""Credential Broker: agents never hold standing credentials.

For each authorized call the broker mints a short-lived, single-use token bound
to the principal, tool, run and plan hash. Downstream tools verify it (see
`verify`) before acting. Cloud adapters can exchange it for provider-native
short-lived credentials (AWS STS, Azure managed identity, GCP workload identity).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from typing import Any

from ..models import ToolCall
from ..state import StateStore


class CredentialError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class CredentialBroker:
    def __init__(
        self,
        secret: bytes,
        store: StateStore,
        ttl_seconds: float = 60,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if len(secret) < 32:
            raise ValueError("credential secret must be at least 32 bytes")
        self._secret = secret
        self._store = store
        self._ttl = ttl_seconds
        self._clock = clock

    def _sign(self, body: str) -> str:
        return _b64(hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).digest())

    def issue(self, call: ToolCall) -> str:
        now = self._clock()
        payload = {
            "v": 1, "sub": call.principal.id, "tool": call.tool, "run": call.run_id,
            "ph": call.plan_hash(), "iat": now, "exp": now + self._ttl, "nonce": secrets.token_hex(16),
        }
        body = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        return f"{body}.{self._sign(body)}"

    def verify(self, token: str, tool: str, plan_hash: str | None = None, consume: bool = True) -> dict[str, Any]:
        try:
            body, sig = token.split(".", 1)
        except ValueError as exc:
            raise CredentialError("malformed credential") from exc
        if not hmac.compare_digest(sig, self._sign(body)):
            raise CredentialError("bad signature")
        payload = json.loads(_unb64(body))
        now = self._clock()
        if payload.get("exp", 0) <= now:
            raise CredentialError("credential expired")
        if payload.get("tool") != tool:
            raise CredentialError("credential issued for a different tool")
        if plan_hash is not None and payload.get("ph") != plan_hash:
            raise CredentialError("credential issued for different arguments")
        if consume:
            self._store.execute("DELETE FROM nonces WHERE expires<=?", (now,))
            try:
                self._store.execute("INSERT INTO nonces(nonce, expires) VALUES (?,?)", (payload["nonce"], payload["exp"]))
            except Exception as exc:  # sqlite3.IntegrityError
                raise CredentialError("credential already used (replay)") from exc
        return payload
