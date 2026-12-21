"""Google Cloud Model Armor: templates.sanitizeUserPrompt.

NOTE: request/response field names follow the Model Armor v1 REST reference as known to the authors; they
could not be re-verified against the live documentation when this adapter was written. Verify against
https://cloud.google.com/security-command-center/docs/reference/model-armor/rest before production use;
`agentguard eval --with-classifiers` will show immediately if no attack is ever detected.

POST https://modelarmor.{location}.rep.googleapis.com/v1/projects/{p}/locations/{l}/templates/{t}:sanitizeUserPrompt
  body     {"userPromptData": {"text": str}}
  response {"sanitizationResult": {"filterMatchState": "MATCH_FOUND" | "NO_MATCH_FOUND",
            "filterResults": {"pi_and_jailbreak": {"piAndJailbreakFilterResult": {"matchState": "MATCH_FOUND"}}}}}
Auth: OAuth2 bearer token (Application Default Credentials, scope cloud-platform).
"""

from __future__ import annotations

import json
from collections.abc import Callable

from ..config import ClassifierConfig
from .base import ClassifierAdapter, ClassifierError, Transport, urllib_transport

SCOPE = "https://www.googleapis.com/auth/cloud-platform"


class ModelArmor(ClassifierAdapter):
    def __init__(self, cfg: ClassifierConfig, surface: str, *, token_provider: Callable[[], str] | None = None,
                 transport: Transport | None = None) -> None:
        super().__init__(cfg, surface)
        if token_provider is None:
            try:
                import google.auth
                import google.auth.transport.requests
            except ImportError as exc:
                raise ClassifierError("Model Armor needs google-auth (pip install 'agentguard[gcp]')") from exc
            creds, _ = google.auth.default(scopes=[SCOPE])

            def token_provider() -> str:
                if not creds.valid:
                    creds.refresh(google.auth.transport.requests.Request())
                return creds.token

        self._token = token_provider
        self._transport = transport or urllib_transport
        self._url = (f"https://modelarmor.{cfg.location}.rep.googleapis.com/v1/projects/{cfg.project}/locations/"
                     f"{cfg.location}/templates/{cfg.template}:sanitizeUserPrompt")

    def _classify(self, chunk: str) -> list[str]:
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {self._token()}"}
        status, data = self._transport("POST", self._url, headers,
                                       json.dumps({"userPromptData": {"text": chunk}}).encode(),
                                       self.cfg.timeout_seconds)
        if status != 200 or not isinstance(data, dict):
            raise ClassifierError(f"HTTP {status}")
        result = data.get("sanitizationResult") or {}
        filters = result.get("filterResults") or {}
        pij = (filters.get("pi_and_jailbreak") or {}).get("piAndJailbreakFilterResult") or {}
        if pij.get("matchState") == "MATCH_FOUND":
            return [f"{self.name}:prompt_injection_or_jailbreak"]
        return []
