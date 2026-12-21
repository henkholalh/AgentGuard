"""Secret providers: env, mounted files (Kubernetes / CSI Secrets Store), AWS Secrets Manager,
Azure Key Vault, GCP Secret Manager.

Contract: `get(name)` returns the secret, or None if it does not exist. Any
other failure (network, permissions) raises SecretError; the framework fails
closed rather than continue with a weaker secret.
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from ..config import SecretsConfig

_NAME = re.compile(r"^[A-Za-z0-9_.\-/]{1,256}$")


class SecretError(RuntimeError):
    pass


class SecretProvider(Protocol):
    name: str

    def get(self, name: str) -> str | None: ...


def _check(name: str) -> str:
    if not _NAME.match(name) or ".." in name:
        raise SecretError(f"invalid secret name {name!r}")
    return name


class EnvSecrets:
    name = "env"

    def get(self, name: str) -> str | None:
        return os.environ.get(_check(name)) or None


class FileSecrets:
    """One file per secret, e.g. a Kubernetes Secret or a CSI Secrets Store volume. Works the same on
    EKS (AWS Secrets Manager CSI provider), AKS (Key Vault provider) and GKE (Secret Manager provider)."""

    name = "file"

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)

    def get(self, name: str) -> str | None:
        path = self.directory / _check(name).replace("/", "_")
        try:
            return path.read_text(encoding="utf-8").strip() or None
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise SecretError(f"cannot read secret file {path.name}: {exc.strerror}") from exc


class AwsSecretsManager:
    name = "aws"

    def __init__(self, region: str | None = None, prefix: str = "", client: Any = None) -> None:
        if client is None:
            try:
                import boto3
            except ImportError as exc:
                raise SecretError("AWS provider needs boto3: pip install 'agentguard[aws]'") from exc
            client = boto3.client("secretsmanager", region_name=region)
        self._client = client
        self._prefix = prefix

    def get(self, name: str) -> str | None:
        try:
            resp = self._client.get_secret_value(SecretId=self._prefix + _check(name))
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "response", {}).get("Error", {}).get("Code")
            if code == "ResourceNotFoundException":
                return None
            raise SecretError(f"AWS Secrets Manager error for {name}: {code or type(exc).__name__}") from exc
        if "SecretString" in resp:
            return resp["SecretString"]
        binary = resp.get("SecretBinary")
        return binary.decode("utf-8") if isinstance(binary, (bytes, bytearray)) else None


class AzureKeyVault:
    """Key Vault secret names allow only letters, digits and dashes: `_`, `/` and `.` become `-`."""

    name = "azure"

    def __init__(self, vault_url: str, prefix: str = "", client: Any = None) -> None:
        if client is None:
            try:
                from azure.identity import DefaultAzureCredential
                from azure.keyvault.secrets import SecretClient
            except ImportError as exc:
                raise SecretError("Azure provider needs azure-identity and azure-keyvault-secrets: "
                                  "pip install 'agentguard[azure]'") from exc
            client = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential())
        self._client = client
        self._prefix = prefix

    @staticmethod
    def vault_name(name: str) -> str:
        return re.sub(r"[_./]", "-", name)

    def get(self, name: str) -> str | None:
        try:
            return self._client.get_secret(self.vault_name(self._prefix + _check(name))).value
        except Exception as exc:  # noqa: BLE001
            if type(exc).__name__ == "ResourceNotFoundError":
                return None
            raise SecretError(f"Azure Key Vault error for {name}: {type(exc).__name__}") from exc


class GcpSecretManager:
    """Reads the `latest` version. GCP secret ids allow letters, digits, `_` and `-`."""

    name = "gcp"

    def __init__(self, project: str, prefix: str = "", client: Any = None) -> None:
        if client is None:
            try:
                from google.cloud import secretmanager
            except ImportError as exc:
                raise SecretError("GCP provider needs google-cloud-secret-manager: "
                                  "pip install 'agentguard[gcp]'") from exc
            client = secretmanager.SecretManagerServiceClient()
        self._client = client
        self._project = project
        self._prefix = prefix

    def get(self, name: str) -> str | None:
        secret_id = re.sub(r"[./]", "-", self._prefix + _check(name))
        path = f"projects/{self._project}/secrets/{secret_id}/versions/latest"
        try:
            resp = self._client.access_secret_version(request={"name": path})
        except Exception as exc:  # noqa: BLE001
            if type(exc).__name__ == "NotFound":
                return None
            raise SecretError(f"GCP Secret Manager error for {name}: {type(exc).__name__}") from exc
        return resp.payload.data.decode("utf-8")


class CachingSecrets:
    """TTL cache in front of a provider (rotation is picked up after `ttl` seconds), with optional
    env fallback for local development."""

    def __init__(self, inner: SecretProvider, ttl: float, fallback_to_env: bool = False, required: bool = False,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.inner = inner
        self.name = inner.name
        self.required = required
        self._ttl = ttl
        self._fallback = EnvSecrets() if fallback_to_env and inner.name != "env" else None
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, str | None]] = {}

    def get(self, name: str) -> str | None:
        now = self._clock()
        with self._lock:
            hit = self._cache.get(name)
            if hit and now - hit[0] < self._ttl:
                return hit[1]
        value = self.inner.get(name)
        if value is None and self._fallback is not None:
            value = self._fallback.get(name)
        with self._lock:
            self._cache[name] = (now, value)
        return value

    def require(self, name: str) -> str:
        value = self.get(name)
        if value is None:
            raise SecretError(f"secret {name} not found in the {self.name} secret provider")
        return value


def open_secrets(cfg: SecretsConfig, base_dir: Path | None = None, client: Any = None) -> CachingSecrets:
    if cfg.provider == "env":
        inner: SecretProvider = EnvSecrets()
    elif cfg.provider == "file":
        d = Path(cfg.directory)
        inner = FileSecrets(d if d.is_absolute() or base_dir is None else base_dir / d)
    elif cfg.provider == "aws":
        inner = AwsSecretsManager(cfg.aws.region, cfg.prefix, client)
    elif cfg.provider == "azure":
        inner = AzureKeyVault(cfg.azure.vault_url or "", cfg.prefix, client)
    else:
        inner = GcpSecretManager(cfg.gcp.project or "", cfg.prefix, client)
    return CachingSecrets(inner, cfg.cache_seconds, cfg.fallback_to_env, cfg.is_required)
