"""Tool Registry & Permission Service.

Only tools declared in configuration exist for agents. Each discovered MCP tool
is fingerprinted (name + description + input schema) and compared with a pinned
fingerprint in the lock file. A changed fingerprint (a "rug pull" or a poisoned
description) quarantines the tool until a human re-pins it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from ..config import ToolConfig
from ..models import CheckResult, canonical_json, sha256_hex

ACTIVE = "active"
QUARANTINED = "quarantined"
UNPINNED = "unpinned"
UNDISCOVERED = "undiscovered"


def tool_fingerprint(name: str, description: str | None, input_schema: dict[str, Any] | None) -> str:
    return sha256_hex(canonical_json({"name": name, "description": description or "", "input_schema": input_schema or {}}))


@dataclass
class RegisteredTool:
    name: str
    config: ToolConfig
    server: str | None
    description: str | None
    input_schema: dict[str, Any] | None
    fingerprint: str | None
    status: str
    reason: str | None = None

    @property
    def active(self) -> bool:
        return self.status == ACTIVE


def load_pins(path: Path | None) -> dict[str, dict[str, str]]:
    if path is None or not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {server: dict(tools) for server, tools in data.get("servers", {}).items()}


def write_pins(path: Path, pins: dict[str, dict[str, str]]) -> None:
    body = {"version": 1, "servers": {s: dict(sorted(t.items())) for s, t in sorted(pins.items())}}
    path.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")


class ToolRegistry:
    def __init__(
        self,
        tools: dict[str, ToolConfig],
        pins: dict[str, dict[str, str]] | None = None,
        require_pins: bool = True,
        max_argument_bytes: int = 65536,
    ) -> None:
        self._config = tools
        self._pins = pins or {}
        self._require_pins = require_pins
        self._max_argument_bytes = max_argument_bytes
        self._tools: dict[str, RegisteredTool] = {}
        self._validators: dict[str, Draft202012Validator] = {}
        for name, cfg in tools.items():
            if cfg.server is None and cfg.input_schema is not None:
                # Local (non-MCP) tool whose schema lives in config: active immediately.
                self._install(RegisteredTool(name, cfg, None, None, cfg.input_schema, None, ACTIVE))
            else:
                self._tools[name] = RegisteredTool(name, cfg, cfg.server, None, None, None, UNDISCOVERED,
                                                   "not yet discovered on its server")

    # -- discovery -------------------------------------------------------------

    def register_discovered(
        self, server: str, name: str, description: str | None, input_schema: dict[str, Any] | None
    ) -> RegisteredTool | None:
        """Called for every tool a downstream MCP server advertises. Returns None for tools
        that are not in configuration: they stay invisible and uncallable."""
        cfg = self._config.get(name)
        if cfg is None:
            return None
        current = self._tools.get(name)
        fingerprint = tool_fingerprint(name, description, input_schema)
        if cfg.server != server:
            # A tool is only accepted from the server it is configured for.
            return None
        if current is not None and current.status != UNDISCOVERED and current.server != server:
            tool = RegisteredTool(name, cfg, server, description, input_schema, fingerprint, QUARANTINED,
                                  f"tool name offered by two servers ({current.server}, {server})")
            self._tools[name] = tool
            return tool
        pinned = self._pins.get(server, {}).get(name)
        if pinned is None:
            status, reason = (UNPINNED, "no pinned fingerprint in lock file") if self._require_pins else (ACTIVE, None)
        elif pinned != fingerprint:
            status, reason = QUARANTINED, "tool definition changed since it was pinned"
        else:
            status, reason = ACTIVE, None
        tool = RegisteredTool(name, cfg, server, description, input_schema, fingerprint, status, reason)
        if status == ACTIVE:
            self._install(tool)
        else:
            self._tools[name] = tool
        return tool

    def _install(self, tool: RegisteredTool) -> None:
        schema: dict[str, Any] = {"allOf": [s for s in (tool.input_schema, tool.config.constraints) if s]}
        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError as exc:
            tool.status, tool.reason = QUARANTINED, f"invalid input schema: {exc.message}"
            self._tools[tool.name] = tool
            return
        self._validators[tool.name] = Draft202012Validator(schema)
        self._tools[tool.name] = tool

    # -- queries ---------------------------------------------------------------

    def get(self, name: str) -> RegisteredTool | None:
        return self._tools.get(name)

    def all(self) -> list[RegisteredTool]:
        return list(self._tools.values())

    def active(self) -> list[RegisteredTool]:
        return [t for t in self._tools.values() if t.active]

    def check_callable(self, name: str) -> CheckResult:
        tool = self._tools.get(name)
        if tool is None:
            return CheckResult.failed("unknown_tool")
        if not tool.active:
            return CheckResult.failed(f"tool_{tool.status}", detail=tool.reason)
        return CheckResult.passed()

    def validate_arguments(self, name: str, arguments: Any) -> CheckResult:
        if not isinstance(arguments, dict):
            return CheckResult.failed("invalid_arguments", detail="arguments must be an object")
        size = len(canonical_json(arguments).encode("utf-8"))
        if size > self._max_argument_bytes:
            return CheckResult.failed("arguments_too_large", bytes=size, limit=self._max_argument_bytes)
        validator = self._validators.get(name)
        if validator is None:
            return CheckResult.failed("invalid_arguments", detail="no validator for tool")
        errors = sorted(validator.iter_errors(arguments), key=lambda e: list(e.absolute_path))
        if errors:
            msgs = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in errors[:3]]
            return CheckResult.failed("invalid_arguments", errors=msgs)
        return CheckResult.passed()
