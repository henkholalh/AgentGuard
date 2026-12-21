"""Cloud portability: secret providers, state backends, audit sinks and the runtime that wires them.

Nothing in the enforcement path depends on a cloud SDK. Cloud SDKs are optional
extras (`pip install agentguard[aws|azure|gcp|postgres]`) imported lazily.
"""

from .runtime import Runtime, open_runtime
from .secrets import SecretError, SecretProvider, open_secrets

__all__ = ["Runtime", "SecretError", "SecretProvider", "open_runtime", "open_secrets"]
