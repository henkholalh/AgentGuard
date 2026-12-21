"""Build classifier adapters per surface from configuration."""

from __future__ import annotations

from typing import Any

from ..config import ClassifierConfig
from .base import ClassifierAdapter, ClassifierError

SURFACES = ("ingress", "tool_result", "egress")


def build_one(cfg: ClassifierConfig, surface: str, secrets: Any, **overrides: Any) -> ClassifierAdapter:
    def secret(name: str | None) -> str | None:
        if not name:
            return None
        value = secrets.get(name) if secrets is not None else None
        if value is None:
            raise ClassifierError(f"classifier {cfg.label}: secret {name} not found")
        return value

    if cfg.type == "azure_prompt_shields":
        from .azure import PromptShields

        return PromptShields(cfg, surface, key=secret(cfg.key_secret), **overrides)
    if cfg.type == "aws_bedrock_guardrail":
        from .aws import BedrockGuardrail

        return BedrockGuardrail(cfg, surface, **overrides)
    if cfg.type == "gcp_model_armor":
        from .gcp import ModelArmor

        return ModelArmor(cfg, surface, **overrides)
    from .http import HttpClassifier

    return HttpClassifier(cfg, surface, token=secret(cfg.token_secret), **overrides)


def build_classifiers(cfgs: list[ClassifierConfig], secrets: Any = None,
                      overrides: dict[str, dict[str, Any]] | None = None) -> dict[str, list[ClassifierAdapter]]:
    """{surface: [adapter, ...]}. `overrides[label]` injects clients/transports (tests, custom auth)."""
    out: dict[str, list[ClassifierAdapter]] = {s: [] for s in SURFACES}
    for cfg in cfgs:
        for surface in cfg.apply_to:
            out[surface].append(build_one(cfg, surface, secrets, **(overrides or {}).get(cfg.label, {})))
    return out
