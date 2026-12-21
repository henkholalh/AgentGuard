"""Model-based injection classifiers: Azure Prompt Shields, AWS Bedrock Guardrails, Google Model Armor,
and any self-hosted text-classification model over HTTP.

Classifiers complement the deterministic pattern detectors. They can only add
findings: a classifier never clears text, and a classifier failure flags rather
than passes (configurable). Measure each one with `agentguard eval --with-classifiers`.
"""

from .base import ClassifierAdapter, ClassifierError
from .factory import build_classifiers

__all__ = ["ClassifierAdapter", "ClassifierError", "build_classifiers"]
