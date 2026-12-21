"""Authorization Service: who may call which tool, decided by Cedar policies.

Cedar ignores a policy whose evaluation errors. For a `forbid` that would fail
open, so this service treats *any* evaluation error as a deny.
"""

from __future__ import annotations

import json
from typing import Any

import cedarpy

from ..config import ToolConfig
from ..models import CheckResult, Classification, Principal, RiskTier


def _uid(entity_type: str, entity_id: str) -> dict[str, str]:
    return {"type": entity_type, "id": entity_id}


def _ref(entity_type: str, entity_id: str) -> str:
    return f"{entity_type}::{json.dumps(entity_id)}"


class PolicyLoadError(ValueError):
    pass


class CedarAuthorizer:
    ACTION_CALL = "call_tool"

    def __init__(self, policy_text: str, tools: dict[str, ToolConfig]) -> None:
        try:
            parsed = json.loads(cedarpy.policies_to_json_str(policy_text))
        except Exception as exc:  # noqa: BLE001 - cedar raises plain ValueError/RuntimeError
            raise PolicyLoadError(f"Cedar policies do not parse: {exc}") from exc
        self._policy_text = policy_text
        self._tools = tools
        # Map Cedar's positional ids (policy0...) to @id("...") annotations for readable audit records.
        self._policy_names = {
            pid: (body.get("annotations") or {}).get("id", pid)
            for pid, body in parsed.get("staticPolicies", {}).items()
        }
        if not self._policy_names:
            raise PolicyLoadError("no Cedar policies found: everything would be denied")

    def _principal_type(self, principal: Principal) -> str:
        return principal.type.capitalize()

    def _entities(self, principal: Principal, tool_name: str) -> list[dict[str, Any]]:
        tool = self._tools[tool_name]
        p_attrs: dict[str, Any] = {"clearance": int(principal.clearance)}
        if principal.tenant is not None:
            p_attrs["tenant"] = principal.tenant
        entities: list[dict[str, Any]] = [
            {
                "uid": _uid(self._principal_type(principal), principal.id),
                "attrs": p_attrs,
                "parents": [_uid("Role", r) for r in principal.roles],
            },
            {
                "uid": _uid("Tool", tool_name),
                "attrs": {
                    "risk_tier": tool.risk_tier,
                    "classification": int(Classification.parse(tool.data_classification)),
                    "server": tool.server or "",
                },
                "parents": [_uid("ToolGroup", g) for g in tool.groups],
            },
        ]
        entities += [{"uid": _uid("Role", r), "attrs": {}, "parents": []} for r in principal.roles]
        entities += [{"uid": _uid("ToolGroup", g), "attrs": {}, "parents": []} for g in tool.groups]
        return entities

    ACTION_DELEGATE = "delegate"

    def _agent_entity(self, p: Principal) -> list[dict[str, Any]]:
        attrs: dict[str, Any] = {"clearance": int(p.clearance)}
        if p.tenant is not None:
            attrs["tenant"] = p.tenant
        return [{"uid": _uid(self._principal_type(p), p.id), "attrs": attrs,
                 "parents": [_uid("Role", r) for r in p.roles]}] + \
               [{"uid": _uid("Role", r), "attrs": {}, "parents": []} for r in p.roles]

    def authorize_delegation(self, sender: Principal, recipient: Principal, task: str, depth: int,
                             root: bool) -> CheckResult:
        """May `sender` hand `task` to `recipient`? Resource is the recipient agent (with its roles)."""
        entities = self._agent_entity(sender)
        if recipient.id != sender.id:
            seen = {(e["uid"]["type"], e["uid"]["id"]) for e in entities}
            entities += [e for e in self._agent_entity(recipient) if (e["uid"]["type"], e["uid"]["id"]) not in seen]
        request = {
            "principal": _ref(self._principal_type(sender), sender.id),
            "action": _ref("Action", self.ACTION_DELEGATE),
            "resource": _ref(self._principal_type(recipient), recipient.id),
            "context": {"task": task, "depth": int(depth), "root": bool(root)},
        }
        result = cedarpy.is_authorized(request, self._policy_text, entities)
        errors = list(result.diagnostics.errors)
        matched = [self._policy_names.get(r, r) for r in result.diagnostics.reasons]
        if errors:
            return CheckResult.failed("policy_evaluation_error", errors=errors, policies=matched)
        if result.decision == cedarpy.Decision.Allow:
            return CheckResult.passed(policies=matched)
        return CheckResult.failed("delegation_not_authorized", policies=matched)

    def authorize_store(self, principal: Principal, action: str, store: str, store_classification: int) -> CheckResult:
        """`write_memory` / `read_memory` on MemoryStore::"<store>" (attrs: classification)."""
        entities = self._agent_entity(principal) + [
            {"uid": _uid("MemoryStore", store), "attrs": {"classification": int(store_classification)}, "parents": []}]
        request = {
            "principal": _ref(self._principal_type(principal), principal.id),
            "action": _ref("Action", action),
            "resource": _ref("MemoryStore", store),
            "context": {},
        }
        result = cedarpy.is_authorized(request, self._policy_text, entities)
        errors = list(result.diagnostics.errors)
        matched = [self._policy_names.get(r, r) for r in result.diagnostics.reasons]
        if errors:
            return CheckResult.failed("policy_evaluation_error", errors=errors, policies=matched)
        if result.decision == cedarpy.Decision.Allow:
            return CheckResult.passed(policies=matched)
        return CheckResult.failed(f"{action}_not_authorized", policies=matched)

    def authorize(self, principal: Principal, tool_name: str, risk_tier: RiskTier) -> CheckResult:
        if tool_name not in self._tools:
            return CheckResult.failed("not_authorized", detail="tool not registered")
        request = {
            "principal": _ref(self._principal_type(principal), principal.id),
            "action": _ref("Action", self.ACTION_CALL),
            "resource": _ref("Tool", tool_name),
            "context": {"risk_tier": int(risk_tier)},
        }
        result = cedarpy.is_authorized(request, self._policy_text, self._entities(principal, tool_name))
        errors = list(result.diagnostics.errors)
        matched = [self._policy_names.get(r, r) for r in result.diagnostics.reasons]
        if errors:
            return CheckResult.failed("policy_evaluation_error", errors=errors, policies=matched)
        if result.decision == cedarpy.Decision.Allow:
            return CheckResult.passed(policies=matched)
        return CheckResult.failed("not_authorized", policies=matched)
