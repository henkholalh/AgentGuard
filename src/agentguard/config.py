"""Declarative guardrail configuration (YAML), validated strictly.

Unknown keys are rejected so a typo can never silently disable a control.
Defaults are the *safe* choice: an unconfigured tool is tier 3, pins are required,
the framework fails closed.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .models import Classification, Principal

_ID = re.compile(r"^[A-Za-z0-9_.:@\-]{1,128}$")


def _check_id(value: str, what: str) -> str:
    if not _ID.match(value):
        raise ValueError(f"invalid {what} {value!r}: use letters, digits and _ . : @ - (max 128)")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class PrincipalConfig(_Strict):
    type: Literal["agent", "user", "service"] = "agent"
    roles: list[str] = Field(default_factory=list)
    tenant: str | None = None
    clearance: str = "internal"
    attributes: dict[str, Any] = Field(default_factory=dict)
    public_key: str | None = None  # Ed25519, base64url raw 32 bytes: signs inter-agent messages

    @field_validator("public_key")
    @classmethod
    def _key(cls, v: str | None) -> str | None:
        if v is not None:
            import base64
            try:
                raw = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
            except ValueError as exc:
                raise ValueError("public_key must be base64url") from exc
            if len(raw) != 32:
                raise ValueError("public_key must be a raw 32-byte Ed25519 key (base64url)")
        return v

    @field_validator("clearance")
    @classmethod
    def _clearance(cls, v: str) -> str:
        Classification.parse(v)
        return v

    @field_validator("roles")
    @classmethod
    def _roles(cls, v: list[str]) -> list[str]:
        return [_check_id(r, "role") for r in v]


class ServerConfig(_Strict):
    """A downstream MCP server. Exactly one of command or url."""

    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] | None = None
    url: str | None = None

    @model_validator(mode="after")
    def _one_transport(self) -> ServerConfig:
        if bool(self.command) == bool(self.url):
            raise ValueError("server needs exactly one of 'command' or 'url'")
        return self


class TransactionConfig(_Strict):
    amount_field: str | None = None
    max_per_call: float | None = Field(default=None, ge=0)
    max_per_day: float | None = Field(default=None, ge=0)
    max_calls_per_hour: int | None = Field(default=None, ge=0)
    max_calls_per_day: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _amount_needed(self) -> TransactionConfig:
        if (self.max_per_call is not None or self.max_per_day is not None) and not self.amount_field:
            raise ValueError("amount limits need 'amount_field'")
        return self


class EscalationRule(_Strict):
    """Raise the risk tier when an argument matches. Rules can only raise, never lower."""

    field: str
    tier: int = Field(ge=0, le=3)
    equals: Any = None
    in_: list[Any] | None = Field(default=None, alias="in")
    greater_than: float | None = None

    @model_validator(mode="after")
    def _one_condition(self) -> EscalationRule:
        given = [self.equals is not None, self.in_ is not None, self.greater_than is not None]
        if sum(given) != 1:
            raise ValueError("escalation rule needs exactly one of equals / in / greater_than")
        return self


class ToolConfig(_Strict):
    server: str | None = None
    groups: list[str] = Field(default_factory=list)
    risk_tier: int = Field(default=3, ge=0, le=3)
    data_classification: str = "internal"
    tenant_field: str | None = None
    constraints: dict[str, Any] | None = None
    input_schema: dict[str, Any] | None = None
    transaction: TransactionConfig | None = None
    escalate: list[EscalationRule] = Field(default_factory=list)
    cost_usd: float = Field(default=0.0, ge=0)
    timeout_seconds: float | None = Field(default=None, gt=0)
    dataset: str | None = None          # filter returned records through this dataset's rules (PEP5)
    records_path: str = "records"       # where the records list sits in the structured result

    @field_validator("data_classification")
    @classmethod
    def _classification(cls, v: str) -> str:
        Classification.parse(v)
        return v

    @field_validator("groups")
    @classmethod
    def _groups(cls, v: list[str]) -> list[str]:
        return [_check_id(g, "tool group") for g in v]


class BudgetConfig(_Strict):
    max_tool_calls: int = Field(default=50, ge=0)
    max_seconds: float = Field(default=600, gt=0)
    max_cost_usd: float = Field(default=10.0, ge=0)
    max_tokens: int | None = Field(default=None, ge=0)
    max_repeated_calls: int = Field(default=3, ge=1)
    tool_timeout_seconds: float = Field(default=30, gt=0)
    max_argument_bytes: int = Field(default=65536, gt=0)
    max_concurrent_calls: int | None = Field(default=8, ge=1)  # per agent, per gateway process; excess is denied


class ApproverConfig(_Strict):
    """How a human approver is recognised. Matching is on verified identity only."""

    emails: list[str] = Field(default_factory=list)
    oidc_subjects: list[str] = Field(default_factory=list)
    slack_user_ids: list[str] = Field(default_factory=list)
    max_tier: int = Field(default=3, ge=0, le=3)


# RFC 8176 authentication method references that indicate a second factor.
DEFAULT_MFA_AMR = ["mfa", "otp", "hwk", "swk", "sms", "fpt", "face", "iris", "retina", "vbm", "sc", "pop"]


class OIDCConfig(_Strict):
    """Any OpenID Connect identity provider: Entra ID, Okta, Google, Cognito, Keycloak, Auth0..."""

    issuer: str
    audience: str | list[str]
    jwks_url: str | None = None  # default: discovered from the issuer
    algorithms: list[str] = Field(default_factory=lambda: ["RS256", "ES256", "PS256"])
    email_claim: str = "email"
    groups_claim: str = "groups"
    required_group: str | None = None
    mfa_amr_values: list[str] = Field(default_factory=lambda: list(DEFAULT_MFA_AMR))
    mfa_acr_values: list[str] = Field(default_factory=list)
    leeway_seconds: int = Field(default=30, ge=0, le=300)
    max_token_age_seconds: int = Field(default=3600, gt=0)

    @field_validator("algorithms")
    @classmethod
    def _asymmetric_only(cls, v: list[str]) -> list[str]:
        bad = [a for a in v if a.lower() == "none" or a.upper().startswith("HS")]
        if bad or not v:
            raise ValueError(f"only asymmetric JWT algorithms are allowed, got {bad or 'none'}")
        return v


class SlackConfig(_Strict):
    signing_secret_env: str = "AGENTGUARD_SLACK_SIGNING_SECRET"
    bot_token_env: str = "AGENTGUARD_SLACK_BOT_TOKEN"
    channel: str | None = None
    team_id: str | None = None
    assume_mfa: bool = False  # only if the workspace enforces SSO with MFA
    max_request_age_seconds: int = Field(default=300, gt=0, le=600)


class WebApprovalConfig(_Strict):
    """Browser approval page served by the approval server; sign-in with OIDC authorization code + PKCE."""

    public_url: str                        # e.g. https://approvals.example.com (where the server is reachable)
    client_id: str                         # public (SPA) client registered at the identity provider
    scope: str = "openid profile email"
    use_token: Literal["id_token", "access_token"] = "id_token"  # which token the page sends to the API
    extra_connect_origins: list[str] = Field(default_factory=list)  # IdP endpoints on other origins (CSP)

    @field_validator("public_url")
    @classmethod
    def _https(cls, v: str) -> str:
        from urllib.parse import urlparse
        u = urlparse(v)
        if u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1"):
            raise ValueError("web.public_url must use https")
        return v.rstrip("/")


class TeamsApprovalConfig(_Strict):
    """Posts an Adaptive Card per approval request to a Teams channel (Teams Workflows webhook).
    The card's button opens the web approval page; the decision is made there after SSO sign-in."""

    url_secret: str = "AGENTGUARD_TEAMS_APPROVALS_WEBHOOK"


class ApprovalConfig(_Strict):
    ttl_seconds: float = Field(default=900, gt=0)
    required_approvals: dict[int, int] = Field(default_factory=lambda: {2: 1, 3: 2})
    approvers: dict[str, ApproverConfig] = Field(default_factory=dict)
    mfa_required_tiers: list[int] = Field(default_factory=lambda: [3])
    allow_unverified_cli: bool = False  # development only: trusts `--as NAME`
    oidc: OIDCConfig | None = None
    web: WebApprovalConfig | None = None
    teams: TeamsApprovalConfig | None = None
    slack: SlackConfig | None = None

    @field_validator("approvers", mode="before")
    @classmethod
    def _approver_list(cls, v: Any) -> Any:
        # Accept a plain list of names (no identity bindings) for development configs.
        if isinstance(v, list):
            return {name: {} for name in v}
        return v

    @field_validator("approvers")
    @classmethod
    def _approver_ids(cls, v: dict[str, ApproverConfig]) -> dict[str, ApproverConfig]:
        seen: dict[str, str] = {}
        for name, a in v.items():
            _check_id(name, "approver")
            for key in [*(f"email:{e.lower()}" for e in a.emails), *(f"sub:{s}" for s in a.oidc_subjects),
                        *(f"slack:{u}" for u in a.slack_user_ids)]:
                if key in seen and seen[key] != name:
                    raise ValueError(f"identity {key} is bound to two approvers ({seen[key]}, {name})")
                seen[key] = name
        return v

    @field_validator("required_approvals")
    @classmethod
    def _tiers(cls, v: dict[int, int]) -> dict[int, int]:
        for tier, n in v.items():
            if tier not in (0, 1, 2, 3) or n < 0:
                raise ValueError("required_approvals maps tier 0-3 to a non-negative count")
        if v.get(3, 0) < 2:
            raise ValueError("tier 3 requires four-eyes approval: required_approvals[3] must be >= 2")
        return v


class CircuitBreakerConfig(_Strict):
    failure_threshold: int = Field(default=5, ge=1)
    cooldown_seconds: float = Field(default=60, gt=0)


class ResultGuardConfig(_Strict):
    mask_pii: bool = True
    on_injection: Literal["flag", "block"] = "flag"
    max_result_chars: int = Field(default=100_000, gt=0)


def _check_patterns(v: dict[str, str]) -> dict[str, str]:
    for name, pattern in v.items():
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"deny pattern {name!r} is not a valid regex: {exc}") from exc
    return v


class RateLimitConfig(_Strict):
    per_minute: int | None = Field(default=30, ge=1)
    per_hour: int | None = Field(default=500, ge=1)


class IngressConfig(_Strict):
    """PEP1: what may reach an agent from users and external systems."""

    max_chars: int = Field(default=32_000, gt=0)
    max_tokens_estimate: int = Field(default=8_000, gt=0)  # ~4 characters per token
    on_injection: Literal["block", "flag"] = "block"
    on_classifier: Literal["block", "flag"] = "block"
    pii: Literal["mask", "block", "allow"] = "mask"
    secrets: Literal["block", "mask"] = "block"
    deny_patterns: dict[str, str] = Field(default_factory=dict)  # name -> regex: unsupported/forbidden requests
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)

    @field_validator("deny_patterns")
    @classmethod
    def _compile(cls, v: dict[str, str]) -> dict[str, str]:
        return _check_patterns(v)


class GroundingConfig(_Strict):
    enabled: bool = True
    min_sentence_words: int = Field(default=6, ge=1)
    sentence_support: float = Field(default=0.4, ge=0, le=1)   # share of a sentence's content words found in sources
    min_supported_share: float = Field(default=0.7, ge=0, le=1)  # share of sentences that must be supported
    check_numbers: bool = True                                    # numbers must appear in the sources
    action: Literal["flag", "review", "block"] = "review"


class CitationConfig(_Strict):
    pattern: str = r"\[(?:source:\s*)?(?P<id>[A-Za-z0-9_.:\-]{1,64})\]"
    required: bool = False
    action: Literal["flag", "review", "block"] = "block"  # citing a source that was never retrieved

    @field_validator("pattern")
    @classmethod
    def _has_id_group(cls, v: str) -> str:
        if "id" not in re.compile(v).groupindex:
            raise ValueError("citation pattern needs a named group 'id'")
        return v


class EgressConfig(_Strict):
    """PEP6: what an agent may return to users or downstream systems."""

    max_chars: int = Field(default=50_000, gt=0)
    pii: Literal["mask", "block", "review", "allow"] = "mask"
    secrets: Literal["block", "mask"] = "block"
    on_injection: Literal["flag", "block"] = "flag"
    on_classifier: Literal["flag", "review", "block"] = "review"
    deny_patterns: dict[str, str] = Field(default_factory=dict)
    schemas: dict[str, dict[str, Any]] = Field(default_factory=dict)  # named JSON Schemas for structured output
    on_schema_violation: Literal["block", "review"] = "block"
    grounding: GroundingConfig = Field(default_factory=GroundingConfig)
    citations: CitationConfig = Field(default_factory=CitationConfig)
    review_tier: int = Field(default=2, ge=1, le=3)

    @field_validator("deny_patterns")
    @classmethod
    def _compile(cls, v: dict[str, str]) -> dict[str, str]:
        return _check_patterns(v)


class FieldPolicy(_Strict):
    classification: str = "internal"
    action: Literal["drop", "mask", "hash"] = "drop"  # applied when the reader lacks clearance

    @field_validator("classification")
    @classmethod
    def _cls(cls, v: str) -> str:
        Classification.parse(v)
        return v


class DatasetConfig(_Strict):
    """Row and field rules for records a tool returns (PEP5 read path)."""

    classification: str = "internal"
    tenant_field: str | None = None
    row_classification_field: str | None = None
    fields: dict[str, FieldPolicy] = Field(default_factory=dict)
    unknown_fields: Literal["drop", "allow"] = "drop"
    mask_pii_in_text: bool = False
    max_rows_per_read: int = Field(default=100, ge=1)
    max_rows_per_run: int = Field(default=1000, ge=1)
    retention_days: int | None = Field(default=None, ge=1)

    @field_validator("classification")
    @classmethod
    def _cls(cls, v: str) -> str:
        Classification.parse(v)
        return v


class MemoryStoreConfig(_Strict):
    """A memory or RAG store agents write to (PEP5 write path)."""

    classification: str = "internal"
    allowed_sources: list[str] = Field(default_factory=lambda: ["user:*", "agent:*", "tool:*"])
    require_provenance: bool = True
    on_injection: Literal["block", "review"] = "block"
    pii: Literal["mask", "block", "allow"] = "mask"
    max_doc_chars: int = Field(default=20_000, gt=0)
    max_writes_per_run: int = Field(default=50, ge=1)
    retention_days: int | None = Field(default=None, ge=1)
    review_tier: int = Field(default=2, ge=1, le=3)

    @field_validator("classification")
    @classmethod
    def _cls(cls, v: str) -> str:
        Classification.parse(v)
        return v


class DataConfig(_Strict):
    signing_secret_env: str = "AGENTGUARD_DATA_SIGNING_SECRET"
    datasets: dict[str, DatasetConfig] = Field(default_factory=dict)
    memory_stores: dict[str, MemoryStoreConfig] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _ids(self) -> DataConfig:
        for name in [*self.datasets, *self.memory_stores]:
            _check_id(name, "dataset/store name")
        return self


class TaskConfig(_Strict):
    """A delegable task type between agents, with JSON Schemas for its input and result."""

    input: dict[str, Any] = Field(default_factory=lambda: {"type": "object"})
    output: dict[str, Any] = Field(default_factory=lambda: {"type": "object"})


class BusConfig(_Strict):
    """PEP3: agent-to-agent messages."""

    signing_key_env: str = "AGENTGUARD_BUS_SIGNING_KEY"
    max_message_bytes: int = Field(default=262_144, gt=0)
    max_age_seconds: int = Field(default=120, gt=0, le=3600)
    max_delegation_depth: int = Field(default=4, ge=1, le=32)
    max_delegations_per_run: int = Field(default=50, ge=1)
    require_known_tasks: bool = True
    tasks: dict[str, TaskConfig] = Field(default_factory=dict)
    on_injection: Literal["flag", "block"] = "flag"
    mask_pii: bool = False

    @field_validator("tasks")
    @classmethod
    def _task_ids(cls, v: dict[str, TaskConfig]) -> dict[str, TaskConfig]:
        for name in v:
            _check_id(name, "task name")
        return v


class AwsOptions(_Strict):
    region: str | None = None


class AzureOptions(_Strict):
    vault_url: str | None = None  # https://<vault>.vault.azure.net


class GcpOptions(_Strict):
    project: str | None = None


class SecretsConfig(_Strict):
    """Where the framework reads its secrets. Secret *names* are the existing *_env settings
    (e.g. AGENTGUARD_CREDENTIAL_SECRET); each provider maps them to its own naming rules."""

    provider: Literal["env", "file", "aws", "azure", "gcp"] = "env"
    directory: str = "/var/run/secrets/agentguard"   # file provider: one file per secret (k8s / CSI mount)
    prefix: str = ""                                   # e.g. "prod/agentguard/" in the secret manager
    required: bool | None = None                       # None: True for cloud providers, False for env
    fallback_to_env: bool = False
    cache_seconds: int = Field(default=300, ge=0)
    aws: AwsOptions = Field(default_factory=AwsOptions)
    azure: AzureOptions = Field(default_factory=AzureOptions)
    gcp: GcpOptions = Field(default_factory=GcpOptions)

    @model_validator(mode="after")
    def _opts(self) -> SecretsConfig:
        if self.provider == "azure" and not self.azure.vault_url:
            raise ValueError("secrets.azure.vault_url is required for the azure provider")
        if self.provider == "gcp" and not self.gcp.project:
            raise ValueError("secrets.gcp.project is required for the gcp provider")
        if self.provider == "azure" and not self.azure.vault_url.startswith("https://"):
            raise ValueError("secrets.azure.vault_url must be https")
        return self

    @property
    def is_required(self) -> bool:
        return self.required if self.required is not None else self.provider != "env"


class StateConfig(_Strict):
    backend: Literal["sqlite", "postgres"] = "sqlite"
    dsn_secret: str = "AGENTGUARD_STATE_DSN"  # postgres DSN, read through the secret provider
    connect_timeout_seconds: int = Field(default=10, gt=0)


class AuditSinkConfig(_Strict):
    type: Literal["stdout", "aws_cloudwatch", "azure_monitor", "gcp_logging"]
    # aws_cloudwatch
    log_group: str | None = None
    log_stream: str | None = None
    region: str | None = None
    # azure_monitor (Logs Ingestion API)
    endpoint: str | None = None
    rule_id: str | None = None
    stream_name: str | None = None
    # gcp_logging
    log_name: str | None = None
    project: str | None = None
    # batching (cloud sinks)
    batch_size: int = Field(default=50, ge=1, le=1000)
    flush_seconds: float = Field(default=2.0, gt=0)
    max_queue: int = Field(default=10_000, ge=100)

    @model_validator(mode="after")
    def _required(self) -> AuditSinkConfig:
        need = {"aws_cloudwatch": ("log_group", "log_stream"), "azure_monitor": ("endpoint", "rule_id", "stream_name"),
                "gcp_logging": ("log_name",)}.get(self.type, ())
        missing = [n for n in need if not getattr(self, n)]
        if missing:
            raise ValueError(f"audit sink {self.type} needs: {', '.join(missing)}")
        return self


class AuditConfig(_Strict):
    backend: Literal["file", "database"] = "file"  # database: one hash chain shared by all replicas
    sinks: list[AuditSinkConfig] = Field(default_factory=list)


class ClassifierConfig(_Strict):
    """A model-based injection classifier. It can only add findings; deterministic checks still decide."""

    type: Literal["azure_prompt_shields", "aws_bedrock_guardrail", "gcp_model_armor", "http"]
    name: str | None = None
    apply_to: list[Literal["ingress", "tool_result", "egress"]] = Field(
        default_factory=lambda: ["ingress", "tool_result"])
    timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    on_error: Literal["flag", "ignore"] = "flag"
    redact_pii: bool = True            # mask PII before text leaves for a third-party service
    max_chars: int = Field(default=10_000, ge=100)
    cache_size: int = Field(default=4096, ge=0)
    # azure_prompt_shields
    endpoint: str | None = None        # https://<resource>.cognitiveservices.azure.com
    key_secret: str | None = None      # omit to use Entra ID (managed / workload identity)
    api_version: str = "2024-09-01"
    # aws_bedrock_guardrail
    guardrail_id: str | None = None
    guardrail_version: str = "DRAFT"
    region: str | None = None
    # gcp_model_armor
    project: str | None = None
    location: str | None = None
    template: str | None = None
    # http (local / self-hosted model, e.g. a Prompt Guard or DeBERTa text-classification server)
    url: str | None = None
    token_secret: str | None = None
    positive_labels: list[str] = Field(default_factory=lambda: ["INJECTION", "JAILBREAK", "MALICIOUS", "LABEL_1"])
    threshold: float = Field(default=0.5, ge=0, le=1)
    allow_insecure_http: bool = False  # only for cluster-internal services

    @model_validator(mode="after")
    def _required(self) -> ClassifierConfig:
        need = {"azure_prompt_shields": ("endpoint",), "aws_bedrock_guardrail": ("guardrail_id",),
                "gcp_model_armor": ("project", "location", "template"), "http": ("url",)}[self.type]
        missing = [n for n in need if not getattr(self, n)]
        if missing:
            raise ValueError(f"classifier {self.type} needs: {', '.join(missing)}")
        for field_name in ("endpoint", "url"):
            value = getattr(self, field_name)
            if value:
                from urllib.parse import urlparse

                u = urlparse(value)
                local = u.hostname in ("localhost", "127.0.0.1", "::1")
                if u.scheme != "https" and not (u.scheme == "http" and (local or self.allow_insecure_http)):
                    raise ValueError(f"classifier {field_name} must be https (or http to localhost, or set "
                                     "allow_insecure_http for a cluster-internal service)")
        if not self.apply_to:
            raise ValueError("classifier apply_to must not be empty")
        return self

    @property
    def label(self) -> str:
        return self.name or self.type


class AlertRule(_Strict):
    name: str
    match: dict[str, str] = Field(default_factory=dict)  # signal/event/pep/effect/reason/category; '*' globs
    group_by: str | None = None                          # e.g. principal, tool, approver
    threshold: int = Field(default=1, ge=1)
    window_seconds: int = Field(default=300, ge=1)
    cooldown_seconds: int = Field(default=900, ge=0)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    action: Literal["none", "kill_switch"] = "none"     # kill_switch: engage for the group's principal

    @model_validator(mode="after")
    def _action(self) -> AlertRule:
        if self.action == "kill_switch" and self.group_by != "principal":
            raise ValueError(f"alert rule {self.name}: action kill_switch needs group_by: principal")
        return self


class AlertChannel(_Strict):
    type: Literal["stdout", "webhook"]
    url_secret: str | None = None                        # webhook URL is a secret (it authorizes posting)
    format: Literal["generic", "slack", "teams"] = "generic"
    min_severity: Literal["low", "medium", "high", "critical"] = "medium"

    @model_validator(mode="after")
    def _url(self) -> AlertChannel:
        if self.type == "webhook" and not self.url_secret:
            raise ValueError("webhook alert channel needs url_secret")
        return self


class OTelConfig(_Strict):
    enabled: bool = False
    service_name: str = "agentguard"
    traces: bool = True
    metrics: bool = True
    # endpoint and headers come from the standard OTEL_EXPORTER_OTLP_* environment variables


class ObservabilityConfig(_Strict):
    otel: OTelConfig = Field(default_factory=OTelConfig)
    default_alert_rules: bool = True
    alert_rules: list[AlertRule] = Field(default_factory=list)
    alert_channels: list[AlertChannel] = Field(default_factory=lambda: [AlertChannel(type="stdout")])
    in_process_alerts: bool = False                      # True: each process evaluates its own events;
                                                         # default: run `agentguard monitor` for a global view


class RemoteGatewayConfig(_Strict):
    """Tool/MCP gateway as a shared network service (MCP Streamable HTTP).

    Each agent authenticates with a token from your identity provider (OAuth client credentials,
    workload identity). The token's subject is mapped to a configured principal here, so the agent's
    identity comes from the platform, never from anything the agent says."""

    oidc: OIDCConfig                                     # issuer + audience of agent tokens
    subject_claim: str = "sub"                           # e.g. sub, azp, appid, client_id
    agents: dict[str, str]                               # token subject -> principal id
    host: str = "127.0.0.1"
    port: int = Field(default=8090, gt=0, lt=65536)
    path: str = "/mcp"
    allowed_hosts: list[str] = Field(default_factory=list)  # Host header allowlist (DNS rebinding protection)


class GuardrailConfig(_Strict):
    policy_version: str
    cedar_policies: str | None = None
    cedar_policy_text: str | None = None
    state_path: str = ":memory:"
    audit_path: str | None = None
    lock_path: str | None = None
    require_pins: bool = True
    credential_secret_env: str = "AGENTGUARD_CREDENTIAL_SECRET"
    credential_ttl_seconds: float = Field(default=60, gt=0)
    mask_pii_in_audit: bool = True
    principals: dict[str, PrincipalConfig] = Field(default_factory=dict)
    servers: dict[str, ServerConfig] = Field(default_factory=dict)
    tools: dict[str, ToolConfig] = Field(default_factory=dict)
    budgets: BudgetConfig = Field(default_factory=BudgetConfig)
    approvals: ApprovalConfig = Field(default_factory=ApprovalConfig)
    circuit_breaker: CircuitBreakerConfig = Field(default_factory=CircuitBreakerConfig)
    result_guard: ResultGuardConfig = Field(default_factory=ResultGuardConfig)
    ingress: IngressConfig = Field(default_factory=IngressConfig)
    egress: EgressConfig = Field(default_factory=EgressConfig)
    bus: BusConfig = Field(default_factory=BusConfig)
    data: DataConfig = Field(default_factory=DataConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)
    state: StateConfig = Field(default_factory=StateConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    classifiers: list[ClassifierConfig] = Field(default_factory=list)
    observability: ObservabilityConfig = Field(default_factory=ObservabilityConfig)
    remote_gateway: RemoteGatewayConfig | None = None

    base_dir: Path = Field(default=Path("."), exclude=True)

    @model_validator(mode="after")
    def _consistency(self) -> GuardrailConfig:
        if bool(self.cedar_policies) == bool(self.cedar_policy_text):
            raise ValueError("give exactly one of 'cedar_policies' (file) or 'cedar_policy_text'")
        for pid in self.principals:
            _check_id(pid, "principal id")
        for name, tool in self.tools.items():
            _check_id(name, "tool name")
            if tool.server is not None and tool.server not in self.servers:
                raise ValueError(f"tool {name!r} references unknown server {tool.server!r}")
            if tool.dataset is not None and tool.dataset not in self.data.datasets:
                raise ValueError(f"tool {name!r} references unknown dataset {tool.dataset!r}")
        for approver in self.approvals.approvers:
            if approver in self.principals:
                raise ValueError(f"approver {approver!r} is also a principal: agents cannot approve")
        if self.remote_gateway is not None:
            for subject, pid in self.remote_gateway.agents.items():
                if pid not in self.principals:
                    raise ValueError(f"remote_gateway.agents[{subject!r}] names unknown principal {pid!r}")
                if self.principals[pid].type != "agent":
                    raise ValueError(f"remote_gateway.agents[{subject!r}]: {pid!r} is not an agent")
        if self.approvals.teams is not None and self.approvals.web is None:
            raise ValueError("approvals.teams needs approvals.web: the card links to the web approval page")
        if self.approvals.web is not None and self.approvals.oidc is None:
            raise ValueError("approvals.web needs approvals.oidc")
        return self

    # -- loading -------------------------------------------------------------

    @classmethod
    def load(cls, path: str | Path) -> GuardrailConfig:
        path = Path(path).resolve()
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        cfg = cls.model_validate(data)
        cfg.base_dir = path.parent
        return cfg

    def resolve(self, relative: str | None) -> Path | None:
        if relative is None:
            return None
        p = Path(relative)
        return p if p.is_absolute() else (self.base_dir / p)

    def policy_text(self) -> str:
        if self.cedar_policy_text is not None:
            return self.cedar_policy_text
        path = self.resolve(self.cedar_policies)
        assert path is not None
        return path.read_text(encoding="utf-8")

    def state_location(self) -> str:
        if self.state_path == ":memory:":
            return self.state_path
        return str(self.resolve(self.state_path))

    def principal(self, principal_id: str) -> Principal:
        if principal_id not in self.principals:
            raise KeyError(f"unknown principal {principal_id!r}")
        p = self.principals[principal_id]
        return Principal(
            id=principal_id,
            type=p.type,
            roles=tuple(p.roles),
            tenant=p.tenant,
            clearance=Classification.parse(p.clearance),
            attributes=dict(p.attributes),
        )
