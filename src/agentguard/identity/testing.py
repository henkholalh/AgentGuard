"""A local, in-memory OpenID Connect issuer for tests, demos and development.

It signs real RS256 tokens and publishes a real JWKS, so the production
`OIDCVerifier` runs unchanged against it. Never use it in production.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm


class LocalIdP:
    def __init__(self, issuer: str = "https://idp.local.test", audience: str = "agentguard-approvals") -> None:
        self.issuer = issuer
        self.audience = audience
        self.kid = uuid.uuid4().hex[:8]
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    @property
    def jwks(self) -> dict[str, Any]:
        jwk = json.loads(RSAAlgorithm.to_jwk(self._key.public_key()))
        jwk.update({"kid": self.kid, "use": "sig", "alg": "RS256"})
        return {"keys": [jwk]}

    def token(
        self,
        sub: str,
        *,
        email: str | None = None,
        mfa: bool = True,
        groups: list[str] | None = None,
        lifetime: int = 600,
        issued_at: float | None = None,
        audience: str | None = None,
        issuer: str | None = None,
        **extra: Any,
    ) -> str:
        now = issued_at if issued_at is not None else time.time()
        claims: dict[str, Any] = {
            "iss": issuer or self.issuer, "aud": audience or self.audience, "sub": sub,
            "iat": int(now), "nbf": int(now), "exp": int(now + lifetime),
            "amr": ["pwd", "mfa"] if mfa else ["pwd"],
        }
        if email:
            claims["email"] = email
        if groups is not None:
            claims["groups"] = groups
        claims.update(extra)
        return jwt.encode(claims, self._key, algorithm="RS256", headers={"kid": self.kid})
