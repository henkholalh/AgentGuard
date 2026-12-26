"""OpenID Connect token verification for approvers.

Works with any compliant identity provider. A token is accepted only if:
  * its signature verifies against the issuer's published keys (JWKS),
    using an asymmetric algorithm from the allowlist (never `none` or HS*);
  * issuer, audience, expiry, not-before and issued-at are valid, and the
    token is not older than `max_token_age_seconds`;
  * it carries the required group, when one is configured;
  * it maps to exactly one configured approver, by subject or by verified email.

MFA is read from the standard `amr` (RFC 8176) or `acr` claims.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import jwt

from ..config import ApproverConfig, OIDCConfig
from .models import OIDC, IdentityError, VerifiedApprover

Fetch = Callable[[str], dict[str, Any]]


def _https_only(url: str) -> None:
    parsed = urlparse(url)
    local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
        raise IdentityError("identity provider misconfigured", f"refusing non-HTTPS URL {url}")


def default_fetch(url: str) -> dict[str, Any]:
    _https_only(url)
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "agentguard"})
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 - scheme checked above
        return json.loads(resp.read(1_000_000))


class OIDCVerifier:
    JWKS_TTL = 3600.0
    REFRESH_COOLDOWN = 60.0

    def __init__(
        self,
        cfg: OIDCConfig,
        approvers: dict[str, ApproverConfig],
        *,
        jwks: dict[str, Any] | None = None,
        fetch: Fetch | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.cfg = cfg
        self.approvers = approvers
        self._fetch = fetch or default_fetch
        self._clock = clock
        self._static = jwks is not None
        self._jwks: dict[str, Any] = jwks or {}
        self._fetched_at = clock() if jwks is not None else 0.0
        self._last_forced_refresh = float("-inf")
        self._lock = threading.Lock()

    # -- keys ------------------------------------------------------------------

    def _jwks_url(self) -> str:
        if self.cfg.jwks_url:
            return self.cfg.jwks_url
        discovery = self._fetch(self.cfg.issuer.rstrip("/") + "/.well-known/openid-configuration")
        if discovery.get("issuer") != self.cfg.issuer:
            raise IdentityError("identity provider misconfigured", "discovery document issuer mismatch")
        url = discovery.get("jwks_uri")
        if not url:
            raise IdentityError("identity provider misconfigured", "discovery document has no jwks_uri")
        return url

    def _refresh(self, force: bool = False) -> None:
        if self._static:
            return
        now = self._clock()
        with self._lock:
            fresh = self._jwks and now - self._fetched_at < self.JWKS_TTL
            if fresh and not force:
                return
            if force:
                # Unknown key id: refetch for key rotation, but at most once per cooldown so a flood of
                # tokens with random kids cannot turn the verifier into a JWKS-fetching amplifier.
                if now - self._last_forced_refresh < self.REFRESH_COOLDOWN:
                    return
                self._last_forced_refresh = now
            self._jwks = self._fetch(self._jwks_url())
            self._fetched_at = now

    def _key_for(self, kid: str | None) -> Any:
        self._refresh()
        for attempt in range(2):
            keys = [k for k in self._jwks.get("keys", []) if kid is None or k.get("kid") == kid]
            if len(keys) == 1:
                return jwt.PyJWK(keys[0]).key
            if len(keys) > 1:
                raise IdentityError("token rejected", "ambiguous signing key")
            if attempt == 0:
                self._refresh(force=True)  # key rotation
        raise IdentityError("token rejected", f"unknown signing key {kid!r}")

    # -- verification ----------------------------------------------------------

    def verify(self, token: str) -> VerifiedApprover:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise IdentityError("token rejected", f"malformed token: {exc}") from exc
        alg = header.get("alg")
        if alg not in self.cfg.algorithms:
            raise IdentityError("token rejected", f"algorithm {alg!r} not allowed")
        key = self._key_for(header.get("kid"))
        try:
            claims = jwt.decode(
                token, key, algorithms=self.cfg.algorithms, audience=self.cfg.audience, issuer=self.cfg.issuer,
                leeway=self.cfg.leeway_seconds, options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise IdentityError("token rejected", f"{type(exc).__name__}: {exc}") from exc

        if self._clock() - float(claims["iat"]) > self.cfg.max_token_age_seconds + self.cfg.leeway_seconds:
            raise IdentityError("token rejected", "token too old; sign in again")
        if self.cfg.required_group:
            groups = claims.get(self.cfg.groups_claim) or []
            if isinstance(groups, str):
                groups = [groups]
            if self.cfg.required_group not in groups:
                raise IdentityError("not an approver", f"missing group {self.cfg.required_group!r}")

        identity = self._resolve(claims)
        amr = claims.get("amr") or []
        mfa = bool(set(amr) & set(self.cfg.mfa_amr_values)) or (
            claims.get("acr") in self.cfg.mfa_acr_values if self.cfg.mfa_acr_values else False)
        email = claims.get(self.cfg.email_claim)
        return VerifiedApprover(
            identity=identity, method=OIDC, subject=f"{claims['iss']}|{claims['sub']}", mfa=mfa,
            claims={"email": email, "amr": amr, "acr": claims.get("acr")},
        )

    def _resolve(self, claims: dict[str, Any]) -> str:
        sub = str(claims["sub"])
        email = claims.get(self.cfg.email_claim)
        email_ok = isinstance(email, str) and claims.get("email_verified", True) is not False
        matches = {
            name for name, a in self.approvers.items()
            if sub in a.oidc_subjects or (email_ok and email.lower() in (e.lower() for e in a.emails))
        }
        if len(matches) != 1:
            raise IdentityError("not an approver",
                                (f"identity matches no approver (sub={sub!r}, {self.cfg.email_claim}={email!r})"
                                 if not matches else f"identity matches {sorted(matches)}"))
        return matches.pop()
