"""Shared adapter behaviour: PII redaction, chunking, caching, timeouts, fail-flag."""

from __future__ import annotations

import hashlib
import json
import threading
import urllib.error
import urllib.request
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from ..config import ClassifierConfig
from ..gateway.detectors import mask_pii

# transport(method, url, headers, body_bytes, timeout) -> (status, parsed_json)
Transport = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, Any]]


class ClassifierError(RuntimeError):
    pass


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None,
                     timeout: float) -> tuple[int, Any]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - https enforced in config
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise ClassifierError(f"{type(exc).__name__}") from exc


class ClassifierAdapter:
    """Callable text -> list of finding names. Subclasses implement `_classify(chunk) -> list[str]`."""

    def __init__(self, cfg: ClassifierConfig, surface: str) -> None:
        self.cfg = cfg
        self.surface = surface              # ingress | tool_result | egress
        self.name = cfg.label
        self.calls = 0
        self.errors = 0
        self._cache: OrderedDict[str, list[str]] = OrderedDict()
        self._lock = threading.Lock()

    @property
    def document_mode(self) -> bool:
        """Tool results, memory and bus payloads are documents (indirect injection); ingress is a user prompt."""
        return self.surface != "ingress"

    def _classify(self, chunk: str) -> list[str]:  # pragma: no cover - abstract
        raise NotImplementedError

    def __call__(self, text: str) -> list[str]:
        if not text or not text.strip():
            return []
        payload = mask_pii(text)[0] if self.cfg.redact_pii else text
        key = hashlib.sha256(f"{self.surface}\0{payload}".encode()).hexdigest()
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return list(self._cache[key])
        found: list[str] = []
        try:
            step = self.cfg.max_chars
            for start in range(0, len(payload), step):
                self.calls += 1
                for item in self._classify(payload[start:start + step]):
                    if item not in found:
                        found.append(item)
        except Exception as exc:  # noqa: BLE001 - a failing classifier never clears text
            self.errors += 1
            if self.cfg.on_error == "ignore":
                return []
            return [f"classifier_error:{self.name}:{type(exc).__name__}"]
        if self.cfg.cache_size:
            with self._lock:
                self._cache[key] = found
                while len(self._cache) > self.cfg.cache_size:
                    self._cache.popitem(last=False)
        return list(found)
