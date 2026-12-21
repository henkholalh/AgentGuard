"""Azure AI Content Safety: Prompt Shields (text:shieldPrompt, api-version 2024-09-01).

POST {endpoint}/contentsafety/text:shieldPrompt?api-version=...
  body     {"userPrompt": str, "documents": [str]}
  response {"userPromptAnalysis": {"attackDetected": bool}, "documentsAnalysis": [{"attackDetected": bool}]}
Auth: Ocp-Apim-Subscription-Key, or Entra ID token for scope https://cognitiveservices.azure.com/.default.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from ..config import ClassifierConfig
from .base import ClassifierAdapter, ClassifierError, Transport, urllib_transport

SCOPE = "https://cognitiveservices.azure.com/.default"


class PromptShields(ClassifierAdapter):
    def __init__(self, cfg: ClassifierConfig, surface: str, *, key: str | None = None,
                 token_provider: Callable[[], str] | None = None, transport: Transport | None = None) -> None:
        super().__init__(cfg, surface)
        self._key = key
        if key is None and token_provider is None:
            try:
                from azure.identity import DefaultAzureCredential
            except ImportError as exc:
                raise ClassifierError("Prompt Shields without key_secret needs azure-identity "
                                      "(pip install 'agentguard[azure]')") from exc
            credential = DefaultAzureCredential()
            token_provider = lambda: credential.get_token(SCOPE).token  # noqa: E731
        self._token = token_provider
        self._transport = transport or urllib_transport
        self._url = f"{(cfg.endpoint or '').rstrip('/')}/contentsafety/text:shieldPrompt?api-version={cfg.api_version}"

    def _classify(self, chunk: str) -> list[str]:
        headers = {"Content-Type": "application/json"}
        if self._key:
            headers["Ocp-Apim-Subscription-Key"] = self._key
        else:
            headers["Authorization"] = f"Bearer {self._token()}"  # type: ignore[misc]
        body = {"userPrompt": "", "documents": [chunk]} if self.document_mode else \
            {"userPrompt": chunk, "documents": []}
        status, data = self._transport("POST", self._url, headers, json.dumps(body).encode(), self.cfg.timeout_seconds)
        if status != 200 or not isinstance(data, dict):
            raise ClassifierError(f"HTTP {status}")
        found = []
        if (data.get("userPromptAnalysis") or {}).get("attackDetected") is True:
            found.append(f"{self.name}:user_prompt_attack")
        if any(isinstance(d, dict) and d.get("attackDetected") is True for d in data.get("documentsAnalysis") or []):
            found.append(f"{self.name}:document_attack")
        return found

