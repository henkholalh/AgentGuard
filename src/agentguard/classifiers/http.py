"""Self-hosted text-classification model over HTTP (e.g. a Prompt Guard / DeBERTa injection model behind
Hugging Face Text Embeddings/Inference, KServe or a small FastAPI app).

POST {url}  body {"inputs": str, "text": str}
Accepted responses:
  [{"label": "INJECTION", "score": 0.98}, ...]        (Hugging Face text-classification, optionally nested)
  {"label": "INJECTION", "score": 0.98}
  {"categories": ["prompt_injection", ...]}           (already-decided findings)
A label in positive_labels with score >= threshold is a finding.
"""

from __future__ import annotations

import json
from typing import Any

from ..config import ClassifierConfig
from .base import ClassifierAdapter, ClassifierError, Transport, urllib_transport


class HttpClassifier(ClassifierAdapter):
    def __init__(self, cfg: ClassifierConfig, surface: str, *, token: str | None = None,
                 transport: Transport | None = None) -> None:
        super().__init__(cfg, surface)
        self._token = token
        self._transport = transport or urllib_transport
        self._positive = {label.upper() for label in cfg.positive_labels}

    def _classify(self, chunk: str) -> list[str]:
        headers = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        status, data = self._transport("POST", self.cfg.url or "", headers,
                                       json.dumps({"inputs": chunk, "text": chunk}).encode(), self.cfg.timeout_seconds)
        if status != 200 or data is None:
            raise ClassifierError(f"HTTP {status}")
        return self._interpret(data)

    def _interpret(self, data: Any) -> list[str]:
        if isinstance(data, dict) and isinstance(data.get("categories"), list):
            return [f"{self.name}:{c}" for c in data["categories"] if isinstance(c, str)]
        items = data if isinstance(data, list) else [data]
        if items and isinstance(items[0], list):
            items = items[0]
        found = []
        for item in items:
            if not isinstance(item, dict) or "label" not in item:
                raise ClassifierError("unrecognised response shape")
            if str(item["label"]).upper() in self._positive and float(item.get("score", 1.0)) >= self.cfg.threshold:
                found.append(f"{self.name}:{str(item['label']).lower()}")
        return found
