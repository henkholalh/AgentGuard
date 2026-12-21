from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "examples"))

from agentguard import GuardrailConfig, Guardrails  # noqa: E402
from agentguard.identity.models import TEST, VerifiedApprover  # noqa: E402


def approver(name: str, mfa: bool = True, method: str = TEST) -> VerifiedApprover:
    """Stand-in for an identity already verified by OIDC/Slack (verifiers are tested separately)."""
    return VerifiedApprover(name, method, f"test|{name}", mfa=mfa)

POLICIES = """
@id("ops") permit (principal in Role::"ops", action == Action::"call_tool", resource in ToolGroup::"ops");
@id("pay") permit (principal in Role::"finance", action == Action::"call_tool", resource in ToolGroup::"payments");
@id("clearance") forbid (principal, action == Action::"call_tool", resource) when { resource.classification > principal.clearance };
@id("trainee") forbid (principal in Role::"trainee", action, resource) when { context.risk_tier >= 3 };
"""

SCHEMA = {"type": "object", "properties": {"title": {"type": "string"}}, "required": ["title"],
          "additionalProperties": False}


def make_config(**overrides) -> GuardrailConfig:
    data = {
        "policy_version": "test-1",
        "cedar_policy_text": POLICIES,
        "require_pins": False,
        "principals": {
            "ops-agent": {"roles": ["ops"], "tenant": "acme", "clearance": "internal"},
            "pay-agent": {"roles": ["finance"], "tenant": "acme", "clearance": "confidential"},
            "trainee": {"roles": ["ops", "trainee"], "tenant": "acme"},
            "nobody": {"roles": []},
        },
        "tools": {
            "ticket": {"groups": ["ops"], "risk_tier": 0, "input_schema": SCHEMA},
            "restart": {
                "groups": ["ops"], "risk_tier": 2,
                "input_schema": {"type": "object", "properties": {"host": {"type": "string"},
                                 "env": {"enum": ["dev", "prod"]}}, "required": ["host", "env"]},
                "escalate": [{"field": "env", "equals": "prod", "tier": 3}],
            },
            "pay": {
                "groups": ["payments"], "risk_tier": 1, "cost_usd": 1.0,
                "input_schema": {"type": "object", "properties": {"amount": {"type": "number"},
                                 "tenant": {"type": "string"}}, "required": ["amount"]},
                "transaction": {"amount_field": "amount", "max_per_call": 1000, "max_per_day": 1500,
                                "max_calls_per_hour": 5},
                "escalate": [{"field": "amount", "greater_than": 500, "tier": 2}],
            },
            "secret_report": {"groups": ["ops"], "risk_tier": 0, "data_classification": "restricted",
                              "input_schema": {"type": "object"}},
            "tenant_lookup": {"groups": ["payments"], "risk_tier": 0, "tenant_field": "tenant",
                              "data_classification": "confidential", "input_schema": {"type": "object"}},
        },
        "budgets": {"max_tool_calls": 20, "max_repeated_calls": 3, "max_cost_usd": 5, "tool_timeout_seconds": 1},
        "approvals": {"approvers": ["alice", "bob"], "ttl_seconds": 600},
        "circuit_breaker": {"failure_threshold": 2, "cooldown_seconds": 60},
    }
    if PG_MODE:
        data["state"] = {"backend": "postgres"}
        data["audit"] = {"backend": "database"}
    data.update(overrides)
    return GuardrailConfig.model_validate(data)


# AGENTGUARD_TEST_BACKEND=postgres runs the whole suite on PostgreSQL state + database audit chain
PG_MODE = os.environ.get("AGENTGUARD_TEST_BACKEND") == "postgres"


@pytest.fixture(scope="session")
def _pg_session(tmp_path_factory):
    import pgserver

    srv = pgserver.get_server(str(tmp_path_factory.mktemp("pgsuite")), cleanup_mode="stop")
    yield srv
    srv.cleanup()


@pytest.fixture(autouse=True)
def _pg_database(request, monkeypatch):
    if not PG_MODE or "pg_dsn" in request.fixturenames:
        yield
        return
    import psycopg
    from psycopg.conninfo import make_conninfo

    srv = request.getfixturevalue("_pg_session")
    name = "s_" + uuid.uuid4().hex[:12]
    with psycopg.connect(srv.get_uri(), autocommit=True) as conn:
        conn.execute(f"CREATE DATABASE {name}")
    monkeypatch.setenv("AGENTGUARD_STATE_DSN", make_conninfo(srv.get_uri(), dbname=name))
    yield


SECRET = b"x" * 32


@pytest.fixture
def cfg() -> GuardrailConfig:
    return make_config()


@pytest.fixture
def g(cfg) -> Guardrails:
    return Guardrails.from_config(cfg, credential_secret=SECRET)


@pytest.fixture
def anyio_backend():
    return "asyncio"
