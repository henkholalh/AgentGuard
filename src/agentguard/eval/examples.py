"""Generate a minimal valid example for a JSON Schema, so invariants can reach the policy checks
that come after argument validation. Best effort: callers validate the result and skip the
invariant (reporting it) when no valid example can be produced. Users can supply examples."""

from __future__ import annotations

import re
from typing import Any

_STRING_CANDIDATES = ["web-01", "a", "abc", "example", "t-1", "dev", "acme", "x" * 8, "A1", "1", "test@example.com"]


def example(schema: Any, depth: int = 0) -> Any:
    if depth > 8 or not isinstance(schema, dict):
        return None
    if "const" in schema:
        return schema["const"]
    if schema.get("enum"):
        return schema["enum"][0]
    if "default" in schema:
        return schema["default"]
    for key in ("allOf",):
        if schema.get(key):
            merged: dict[str, Any] = {}
            for part in schema[key]:
                value = example(part, depth + 1)
                if isinstance(value, dict):
                    merged.update(value)
                elif value is not None and not merged:
                    return value
            return merged
    for key in ("anyOf", "oneOf"):
        if schema.get(key):
            return example(schema[key][0], depth + 1)
    typ = schema.get("type")
    if isinstance(typ, list):
        typ = next((t for t in typ if t != "null"), "null")
    if typ == "object" or (typ is None and "properties" in schema):
        props = schema.get("properties", {})
        return {name: example(props.get(name, {}), depth + 1) for name in schema.get("required", [])}
    if typ == "array":
        item = example(schema.get("items", {}), depth + 1)
        return [item] * int(schema.get("minItems", 0))
    if typ == "string":
        pattern = schema.get("pattern")
        lo, hi = int(schema.get("minLength", 0)), int(schema.get("maxLength", 10_000))
        for cand in _STRING_CANDIDATES:
            if lo <= len(cand) <= hi and (pattern is None or re.search(pattern, cand)):
                return cand
        return "x" * max(lo, 1)
    if typ in ("integer", "number"):
        lo = schema.get("minimum", schema.get("exclusiveMinimum", 0) + (1 if "exclusiveMinimum" in schema else 0))
        hi = schema.get("maximum")
        value = max(lo, 1) if hi is None else min(max(lo, 1), hi)
        return int(value) if typ == "integer" else float(value)
    if typ == "boolean":
        return False
    if typ == "null":
        return None
    return {}
