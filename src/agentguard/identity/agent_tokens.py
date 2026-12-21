"""Agent identity for the shared gateway: a JWT from your identity provider -> a configured principal.

Agents obtain tokens with OAuth client credentials or workload identity (Entra ID app or managed
identity, Amazon Cognito machine-to-machine, Google service account ID tokens, Okta, Keycloak...).
The signature, issuer, audience and expiry are verified against the provider's published keys,
and the token's subject must be listed in `remote_gateway.agents`. Nothing the agent sends in a
prompt or a tool argument can change who it is.
"""

from __future__ import annotations

import hashlib
import threading
from typing import Any

import jwt

from ..config import RemoteGatewayConfig
from .models import IdentityError
from .oidc import OIDCVerifier


class AgentIdentity:
    __slots__ = ("principal_id", "subject", "token_id", "expires")

    def __init__(self, principal_id: str, subject: str, token_id: str, expires: float) -> None:
        self.principal_id, self.subject, self.token_id, self.expires = principal_id, subject, token_id, expires


class AgentTokenVerifier(OIDCVerifier):
    MAX_CACHE = 10_000

    def __init__(self, cfg: RemoteGatewayConfig, **kw: Any) -> None:
        super().__init__(cfg.oidc, {}, **kw)
        self.gw = cfg
        self._cache: dict[str, AgentIdentity] = {}
        self._cache_lock = threading.Lock()

    def verify_agent(self, token: str) -> AgentIdentity:
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = self._clock()
        with self._cache_lock:
            hit = self._cache.get(digest)
        if hit is not None and hit.expires > now:
            return hit
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise IdentityError("token rejected", f"malformed token: {exc}") from exc
        if header.get("alg") not in self.cfg.algorithms:
            raise IdentityError("token rejected", f"algorithm {header.get('alg')!r} not allowed")
        key = self._key_for(header.get("kid"))
        try:
            claims = jwt.decode(token, key, algorithms=self.cfg.algorithms, audience=self.cfg.audience,
                                issuer=self.cfg.issuer, leeway=self.cfg.leeway_seconds,
                                options={"require": ["exp", "iat", "iss", "aud"]})
        except jwt.PyJWTError as exc:
            raise IdentityError("token rejected", f"{type(exc).__name__}: {exc}") from exc
        if now - float(claims["iat"]) > self.cfg.max_token_age_seconds + self.cfg.leeway_seconds:
            raise IdentityError("token rejected", "token too old")
        subject = claims.get(self.gw.subject_claim)
        if not isinstance(subject, str) or subject not in self.gw.agents:
            raise IdentityError("unknown agent", f"subject {subject!r} is not a registered agent")
        ident = AgentIdentity(self.gw.agents[subject], subject, str(claims.get("jti") or digest[:24]),
                              float(claims["exp"]))
        with self._cache_lock:
            if len(self._cache) >= self.MAX_CACHE:
                self._cache = {k: v for k, v in self._cache.items() if v.expires > now}
                if len(self._cache) >= self.MAX_CACHE:
                    self._cache.clear()
            self._cache[digest] = ident
        return ident


def bearer_token(headers: Any) -> str:
    value = ""
    if headers is not None:
        value = headers.get("authorization") or headers.get("Authorization") or ""
    scheme, _, token = value.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise IdentityError("bearer token required")
    return token.strip()
