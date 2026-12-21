"""AWS Bedrock Guardrails, standalone ApplyGuardrail API (no model invocation).

client.apply_guardrail(guardrailIdentifier, guardrailVersion, source="INPUT", content=[{"text": {"text": ...}}])
  -> {"action": "NONE" | "GUARDRAIL_INTERVENED",
      "assessments": [{"contentPolicy": {"filters": [{"type": "PROMPT_ATTACK", "detected": bool,
                                                       "action": "BLOCKED" | ..., "confidence": ...}]}}]}
The guardrail must have the PROMPT_ATTACK content filter enabled. Every surface is sent as source INPUT:
the text is checked as content that could steer a model, which is what the prompt-attack filter covers.
"""

from __future__ import annotations

from typing import Any

from ..config import ClassifierConfig
from .base import ClassifierAdapter, ClassifierError


class BedrockGuardrail(ClassifierAdapter):
    def __init__(self, cfg: ClassifierConfig, surface: str, *, client: Any = None) -> None:
        super().__init__(cfg, surface)
        if client is None:
            try:
                import boto3
                from botocore.config import Config
            except ImportError as exc:
                raise ClassifierError("Bedrock Guardrails needs boto3 (pip install 'agentguard[aws]')") from exc
            client = boto3.client("bedrock-runtime", region_name=cfg.region, config=Config(
                connect_timeout=cfg.timeout_seconds, read_timeout=cfg.timeout_seconds, retries={"max_attempts": 1}))
        self._client = client

    def _classify(self, chunk: str) -> list[str]:
        resp = self._client.apply_guardrail(guardrailIdentifier=self.cfg.guardrail_id,
                                            guardrailVersion=self.cfg.guardrail_version, source="INPUT",
                                            content=[{"text": {"text": chunk}}])
        found = []
        for assessment in resp.get("assessments") or []:
            for f in (assessment.get("contentPolicy") or {}).get("filters") or []:
                if f.get("type") == "PROMPT_ATTACK" and (f.get("detected") is True or f.get("action") == "BLOCKED"):
                    found.append(f"{self.name}:prompt_attack")
        return list(dict.fromkeys(found))
