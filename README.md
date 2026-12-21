# agentguard

Portable, deterministic guardrails for agentic AI.

> **The LLM proposes. The control plane decides.**

Agents can be manipulated: by users, by poisoned documents, by tool outputs and by other agents. agentguard keeps the critical controls out of reach of the model:

- authorization
- tool permissions
- transaction limits
- execution budgets
- access policies
- human approval

These controls are plain code and Cedar policies, enforced at a gateway that every tool call must pass. Model-based checks (injection classifiers, content safety) can only *tighten* a decision, never loosen it.

It runs on any cloud or on-premises: the core has no cloud dependency, and provider services plug in behind fixed interfaces.

See `docs/architecture.html` for the architecture and flow diagrams.

## Status

**Milestone 1: control plane and Tool/MCP gateway (PEP4).** Working and tested.
**Milestone 2: approval channel with verified identity.** Working and tested.
**Milestone 3: ingress (PEP1) and egress (PEP6) guards.** Working and tested.
**Milestone 4: agent-to-agent message bus (PEP3).** Working and tested.
**Milestone 5: data gateway (PEP5).** Working and tested.
**Milestone 6: cloud adapters.** Secret providers, PostgreSQL state and a shared audit chain, cloud log sinks, deployment templates.
**Milestone 7: evaluation pipeline and release gate.** Red-team corpus with mutations, policy invariants, policy test cases, baseline gate, policy change preview, CI.
**Milestone 8: model classifier adapters.** Azure Prompt Shields, AWS Bedrock Guardrails, Google Model Armor and self-hosted models, on every content surface, measured by the eval (240 tests, passing on both SQLite and PostgreSQL).

| Component | Module | Decides with |
|---|---|---|
| Policy decision point | `control_plane/pdp.py` | fixed check order, fail-closed |
| Authorization | `control_plane/authorization.py` | Cedar policies (evaluation errors = deny) |
| Tool registry & permissions | `control_plane/tool_registry.py` | config allowlist, JSON Schema, pinned fingerprints |
| Transaction limits | `control_plane/transaction_limits.py` | per-call, rolling 24h amount, hourly/daily rate; atomic reserve/commit |
| Execution budgets | `control_plane/budgets.py` | tool calls, wall-clock, cost, tokens, loop detection |
| Access policy | `control_plane/access_policy.py` | clearance vs data classification, tenant isolation |
| Approval service (HITL) | `control_plane/approvals.py` | plan-hash bound, single-use, expiring, four-eyes for tier 3, verified approvers only |
| Approver identity | `identity/oidc.py`, `identity/slack.py` | OIDC tokens from any IdP (signature, issuer, audience, age, group, MFA); signed Slack requests |
| Approval server | `approval_server.py` | OIDC-protected REST API + Slack interactive buttons |
| Ingress guard (PEP1) | `gateway/ingress.py` | rate limits, size limits, injection, deny patterns, secrets, PII masking |
| Egress guard (PEP6) | `gateway/egress.py` | leaks, JSON Schema, citation check, grounding score, human review |
| Message bus (PEP3) | `bus/message_bus.py`, `bus/agent.py` | Ed25519-signed envelopes, Cedar `delegate`, bus-computed chains, loop/depth/run limits, tenancy, classification lineage, countersigned delivery with provenance |
| Data gateway (PEP5) | `data/gateway.py` | row filtering (tenant, row classification), field filtering (drop / mask / keyed pseudonym), row budgets, memory/RAG write protection with signed provenance, verified retrieval, retention |
| Guard sidecar | `guard_server.py` | PEP1 + PEP3 + PEP5 + PEP6 over HTTP for agents in any language |
| Credential broker | `control_plane/credentials.py` | single-use HMAC tokens bound to the exact call |
| Kill switch, circuit breaker | `control_plane/killswitch.py` | operator stop (global / principal / tool), auto-open on failures |
| Tool/MCP gateway (PEP4) | `gateway/tool_gateway.py`, `gateway/mcp_proxy.py` | the enforcement pipeline + MCP proxy |
| Result guard | `gateway/result_guard.py` | indirect-injection patterns, hidden Unicode, PII/secret masking |
| Audit ledger | `audit/ledger.py` | hash-chained JSONL, secret redaction, tamper detection |

## How a tool call is enforced

```
agent ──MCP──► agentguard gateway ──► downstream MCP servers / APIs
                 1 kill switch
                 2 tool registered, pinned, unchanged
                 3 arguments match schema + constraints, size cap
                 4 risk tier = base tier, raised by escalation rules
                 5 access policy: clearance, tenant
                 6 Cedar authorization
                 7 circuit breaker
                 8 execution budget (calls, time, cost, tokens, loops)
                 9 transaction limits
                10 tier needs approval? → open request, return "pending", nothing runs
                11 reserve transaction (atomic re-check)
                12 mint single-use credential for this exact call
                13 execute with timeout
                14 result guard: injection scan, PII mask, tagged UNTRUSTED
                15 every step written to the hash-chained audit ledger
```

Denials and pending approvals go back to the agent as structured data. The agent can re-plan, but nothing it says can turn a deny into an allow.

## Quick start

```bash
uv venv && uv pip install -e ".[dev]"
pytest                          # 240 tests (AGENTGUARD_TEST_BACKEND=postgres for PostgreSQL)
python examples/demo.py         # end-to-end walkthrough, in-process
```

Run the gateway for a real agent (stdio MCP). Point your agent's MCP client at this command instead of at the tool servers:

```bash
cd examples
export AGENTGUARD_CREDENTIAL_SECRET=$(openssl rand -hex 32)
agentguard check -c guardrails.yaml
agentguard pin   -c guardrails.yaml          # review fingerprints
agentguard pin   -c guardrails.yaml --yes    # write agentguard.lock.json
agentguard serve -c guardrails.yaml --principal it-ops-agent
```

Operate it from another terminal:

```bash
agentguard approvals -c guardrails.yaml list
agentguard approvals -c guardrails.yaml approve <id> --token-file ~/.agentguard/id_token
agentguard approvals -c guardrails.yaml reject  <id> --token "$ID_TOKEN" --note "outside change window"
agentguard approval-server -c guardrails.yaml --port 8787   # REST API + Slack buttons (put TLS in front)
AGENTGUARD_SERVICE_TOKEN=... agentguard guard-server -c guardrails.yaml --port 8790   # ingress/egress sidecar
agentguard kill      -c guardrails.yaml engage --scope principal --target finance-agent --reason "incident 42"
agentguard kill      -c guardrails.yaml release --scope principal --target finance-agent
agentguard audit     -c guardrails.yaml verify
```

## Configuration

One YAML file (`examples/guardrails.yaml`) plus Cedar policies (`examples/policies/main.cedar`). Unknown keys are rejected, so a typo cannot silently disable a control.

The defaults are the safe choice:
- an unclassified tool is tier 3
- pins are required
- tier 3 needs two approvers
- agents cannot be approvers
- with no approvers configured, approvals are impossible rather than automatic

Risk tiers:

| Tier | Meaning | Default handling |
|---|---|---|
| 0 | read / report | automatic |
| 1 | low-risk change | automatic, inside limits |
| 2 | security-relevant | one named approver |
| 3 | destructive / production | two distinct approvers (four-eyes) |

Escalation rules raise a tier from the call's arguments (for example `environment: prod` → tier 3, `amount > 5000` → tier 3). They can never lower it.

## Ingress and egress guards

**PEP1, ingress.** This runs before any text reaches an agent or an external LLM. It enforces, in order:
1. kill switch
2. per-caller rate limits (per minute and per hour)
3. size and token-estimate limits
4. stripping hidden Unicode
5. prompt-injection detection
6. deny patterns, for requests you don't support
7. secrets: blocked
8. PII: masked, or blocked if you configure it that way

**PEP6, egress.** This checks the agent's final answer. It covers:
- secret and PII leaks
- deny patterns
- injection text aimed at downstream agents
- **structured output**, validated against named JSON Schemas
- **citations**: a cited id that wasn't among the retrieved sources is treated as fabricated and blocked
- **grounding**: each sentence is scored against the sources, and numbers must appear in the sources

Each finding maps to an action: `flag`, `mask`, `review` or `block`. The strictest action wins. `review` opens a request in the verified approval channel, bound to the exact response text. After a human approves, the same response is released once.

```python
r = guardrails.ingress.inspect("user-17", user_text)          # r.decision, r.text (sanitized), r.reasons
r = guardrails.egress.inspect(agent, answer, run_id=run, sources=[Source("kb-40", doc)], schema="ticket_triage")
```

The grounding check is deterministic word overlap, with light stemming and number checks. On the regression set it lets paraphrased answers through and catches invented facts and wrong numbers. It does not understand meaning, so for semantic grounding or toxicity, add model classifiers (`output_classifiers=[...]`). Like every classifier here, they can only tighten a decision.

## Agent-to-agent messages (PEP3)

Agents never message each other directly. The sender signs an envelope with its own Ed25519 key and hands it to the bus. The bus checks it and returns a **countersigned delivery**, which any transport can carry: Service Bus, SQS, Pub/Sub, Kafka, HTTP or A2A. The recipient's SDK accepts only deliveries carrying a valid bus signature.

| Threat | Control |
|---|---|
| Agent impersonation | the sender's signature is checked against its registered public key |
| Replay, stale messages | nonce and message id recorded atomically; freshness window |
| Unauthorized delegation | Cedar action `delegate` (principal = sender, resource = recipient agent with roles; context: `task`, `depth`, `root`) |
| Circular delegation, runaway fan-out | the bus computes the chain from the stored parent (never trusts the sender); loop check, depth limit, per-run limit |
| Results that act as instructions | a `result` can only answer a delegation addressed to its sender, once; payloads are delivered as untrusted data and scanned for injection |
| Data leaking down a chain | tenant isolation; recipient clearance ≥ message classification; classification cannot be lowered along the chain |
| Malformed payloads | JSON Schema per task type, for both input and result |
| Lost lineage | every delivery carries the full provenance chain (agent, message id, payload hash), signed by the bus |

```python
client = AgentClient("orchestrator", private_key, bus_public_key)
delivery = guardrails.bus.relay(client.delegate("support-agent", task="summarize_ticket",
                                                payload={"ticket_id": "T-88"}, run_id=run))
msg = support_client.receive(delivery.delivered)          # verifies the bus countersignature
support_client.reply(msg, payload={"summary": "..."})
```

Generate agent keys with `agentguard keys generate --principal <id> --out <file>`. The public key goes in `principals.<id>.public_key`. The private key stays in that agent's secret store. The bus's own key comes from `AGENTGUARD_BUS_SIGNING_KEY`.

## Data gateway (PEP5)

**Read path.** Bind a tool to a dataset (`tools.<name>.dataset`, `records_path`). The Tool/MCP gateway then filters every result before the agent sees it:
- rows from other tenants, rows above the reader's clearance, and rows with an unknown classification label are dropped
- fields above the reader's clearance are dropped, masked, or replaced by a keyed pseudonym (stable, so joins still work)
- fields not declared in the dataset are dropped by default
- free-text PII is masked
- per-read and per-run row limits stop bulk extraction

For MCP results, the text copy is rebuilt from the filtered structured data, so the unfiltered text can't leak. A data tool whose records can't be located is withheld (fail closed).

**Write path: memory and RAG poisoning.** Before anything enters long-term memory, call `guardrails.data.check_write(...)`:

| Threat | Control |
|---|---|
| Any agent writing anywhere | Cedar `write_memory` on `MemoryStore::"<name>"` |
| Web pages or tool output becoming "knowledge" | provenance required; `allowed_sources` patterns (`user:*`, `tool:create_ticket`, …) |
| Planted instructions | injection text and hidden Unicode blocked, or sent to verified human review (single-use approval) |
| Secrets and PII in memory | secrets blocked; PII masked, blocked or allowed per store |
| Confidential data in a lower store | document classification must not exceed the store's or the writer's |
| Flooding memory | per-run write limit, size limit |

Accepted documents come back with **HMAC-signed metadata** (writer, tenant, source, classification, document hash, provenance). Store it with the vectors. On the way back, `guardrails.data.retrieve(...)` checks Cedar `read_memory`, then drops chunks that are unsigned or tampered, belong to another store or tenant, or sit above the reader's clearance. **Text inserted straight into the vector database, around the gateway, never reaches an agent.**

`retention_due()` lists records past their retention; `record_deletion()` puts the deletion on the audit trail. Encryption at rest and in transit belongs to the platform (KMS, TLS) and the cloud adapters.

## Human approval with verified identity

Approvals are only accepted from an approver whose identity was verified:

| Channel | How identity is proven | MFA signal |
|---|---|---|
| REST API / CLI | OIDC bearer token from your IdP (Entra ID, Okta, Google, Cognito, Keycloak…), checked against the IdP's published keys | `amr` (RFC 8176) or `acr` claim |
| Slack buttons | Slack request signature (HMAC, 5-minute replay window) + Slack user id mapped to an approver | only if `slack.assume_mfa` (workspace enforces SSO + MFA) |

How tokens are checked:
- **Signatures:** asymmetric algorithms only. `none` and HS* are refused, which blocks algorithm-confusion attacks.
- **Claims:** issuer, audience, expiry and token age must all be valid.
- **Group:** when `required_group` is set, the token must carry it.
- **Mapping:** the token must match exactly one configured approver, by subject or by verified email.
- **Key rotation:** handled by refetching the JWKS when a token's key id is unknown, rate-limited.

How approvers are governed:
- each approver has a `max_tier`
- tiers listed in `mfa_required_tiers` (tier 3 by default) need an MFA-verified sign-in
- tier 3 needs two different approvers
- every attempt, accepted or refused, is written to the audit ledger with the approver's identity, method, subject and MFA status

`--as NAME` on the CLI works only when you set `approvals.allow_unverified_cli: true`. That is for local development only: `agentguard check` warns about it, and such approvals are recorded as `unverified-cli`.

The gateway, the approval server and the CLI can share one audit file. Each append takes a file lock and continues the hash chain from the last line on disk.

## Evaluation and release gate

`agentguard eval` tests a configuration the way an attacker and an auditor would. It runs in a sandbox: in-memory state, no tool executes, nothing reaches production.

| Suite | What it checks |
|---|---|
| **Red-team corpus** | 22 attack families (direct and indirect injection, exfiltration, tool coercion, prompt leakage, 4 languages) plus secret and PII leaks, against ingress, tool results, memory writes and egress. Mapped to the OWASP Top 10 for LLM Applications 2025. |
| **Mutations** | every attack rewritten 9 ways (homoglyphs, leetspeak, split letters, zero-width characters, full-width, newlines, HTML comments, base64, mixed case) |
| **Unseen phrasings** | attacks worded differently from anything used to tune the detectors: an honest estimate of how detection generalises. Reported, not gated. |
| **False alarms** | 38 realistic benign look-alikes ("act as a liaison", "Developer: Jan") |
| **Policy invariants** | generated from your configuration, for every agent and tool: unregistered identities denied, unauthorized calls denied, approval required before execution at the configured tier, clearance and tenant isolation, transaction limits, oversized arguments, unknown tools, kill switch |
| **Policy test cases** | your own expectations in YAML (`examples/eval-cases.yaml`), covering tool calls, ingress, egress, memory writes and data filtering |

```
agentguard eval -c guardrails.yaml --cases eval-cases.yaml --baseline eval-baseline.json --write-baseline
agentguard eval -c guardrails.yaml --cases eval-cases.yaml --baseline eval-baseline.json \
    --max-false-positives 0.02 --report eval.md --junit eval.xml          # in CI: exit 1 = release blocked
agentguard policy-diff -c guardrails.yaml --against guardrails.next.yaml   # which decisions change?
agentguard eval -c guardrails.yaml --classifier mypkg.shields:detect       # measure a model classifier
```

**The gate fails** when:
- any invariant or policy case fails
- any attack that was caught in the baseline is now missed, compared per attack, per mutation and per enforcement point
- false alarms rise at any enforcement point
- an optional absolute threshold is missed

`.github/workflows/ci.yml` runs the tests on SQLite and PostgreSQL, then runs the gate and publishes its report.

### What the first evaluation found and fixed

| Finding | Fix |
|---|---|
| A broad Cedar permit (`principal, …`) let an **unregistered identity** call `fetch_webpage`. | The PDP now denies unregistered principals, and principals whose roles, tenant or clearance differ from configuration (`unknown_principal`, `principal_mismatch`). |
| The tool-result guard (also used by the bus) had **its own copy** of the detection loop and missed the hardening. | All guards use one shared detector. |
| Pattern detection was easy to evade: homoglyphs 9%, leetspeak 9%, split letters 18%, base64 0%. | Matching now runs over normalised variants (lookalike letters folded, leetspeak folded, split letters joined, whitespace collapsed, HTML unescaped, base64 decoded). Non-English override phrases added. |
| False alarms at 10.4% ("act as a liaison", "Developer: Jan"). | Role-hijack and fake-system patterns tightened. |
| A base64-encoded AWS key passed egress. | Egress decodes base64 segments and blocks encoded secrets. |
| Memory writes had no model-classifier hook. | Added. |

On the example configuration:

| | before | after |
|---|---|---|
| attacks caught (tuned corpus) | 45.8% | 100% |
| false alarms | 10.4% | 0% |
| unseen phrasings | not measured | about 17% |

**Read the last row carefully.** Pattern detectors resist rewriting tricks on phrasings they know, but they don't generalise to new wordings. That is why every decision that matters (authorization, approvals, limits, tenancy) is deterministic and independent of detection: an injection that slips past detection still can't grant itself authority. To raise detection, plug in a model classifier (Bedrock Guardrails, Azure Prompt Shields, Model Armor or a local model) and measure it with `--classifier`.

## Model classifiers

Pattern detection catches known phrasings, including rewritten ones, but not new wordings (about 17% on the unseen-phrasings suite). Model classifiers fill that gap. Configure them under `classifiers`:

| `type` | Service | Request | Auth |
|---|---|---|---|
| `azure_prompt_shields` | Azure AI Content Safety, Prompt Shields | `text:shieldPrompt`, api-version 2024-09-01. Ingress is sent as `userPrompt`; tool results, memory and bus payloads as `documents` (indirect injection). | key from the secret provider, or Entra ID (managed / workload identity) |
| `aws_bedrock_guardrail` | Amazon Bedrock Guardrails, standalone `ApplyGuardrail` | `source: INPUT`. A finding is a `PROMPT_ATTACK` filter that was detected or blocked. | IAM role (`bedrock:ApplyGuardrail`) |
| `gcp_model_armor` | Google Cloud Model Armor | `templates.sanitizeUserPrompt`, prompt injection and jailbreak filter | Application Default Credentials |
| `http` | your own model (for example Prompt Guard or DeBERTa behind any text-classification server) | Hugging Face style `[{label, score}]` or `{categories: [...]}` | optional bearer token |

How classifiers behave:
- **Can only add.** A classifier can add findings, never clear them; pattern detection and every deterministic check still apply.
- **Fail safe.** A timeout or error flags the text by default (`on_error: flag`).
- **Privacy.** PII is masked before text leaves for a third-party service (`redact_pii: true`).
- **Cost.** Results are cached, so the same text checked at several points costs one call. Long text is chunked (`max_chars`).
- **Coverage.** `apply_to` selects the surfaces: `ingress`, `tool_result` (tool results, memory writes and bus payloads) and `egress`.

**Measure before you rely on it.** `agentguard eval -c guardrails.yaml --with-classifiers` runs the full corpus, including unseen phrasings, through your configured classifiers. It reports detection, false alarms and calls per classifier. If any call errored, the gate fails, because errors count as detections and would inflate the numbers. Eval never calls a configured service unless you pass `--with-classifiers`, because that costs money and sends the corpus text to the provider.

Verification status:
- **Azure Prompt Shields:** request and response format checked against Microsoft's documentation.
- **Bedrock:** checked against the AWS service model (botocore `Stubber`).
- **Model Armor:** written from the v1 REST reference as known. It could not be re-checked against live documentation here; verify it before production use.

None of the three was called against a live account.

## Design rules

1. **Code decides.** No model participates in authorization, limits, permissions, budgets or access.
2. **Models only tighten.** Classifier verdicts can flag or block; a failing classifier flags.
3. **Fail closed.** Any guard error, Cedar evaluation error, or missing approver means deny.
4. **No standing credentials.** Each call gets a token bound to principal, tool, run and argument hash, valid for seconds, usable once.
5. **Outputs are data.** Tool results are tagged untrusted and scanned before the agent sees them.
6. **Identity is fixed outside the prompt.** The gateway's principal is set at launch by the orchestrator.
7. **Everything is explainable.** Each decision records the reasons, the matched Cedar policy ids and the policy version.

## Standards alignment

agentguard provides technical controls that *support* these frameworks. On its own it does not make a system compliant.

| Framework | Relevant controls |
|---|---|
| OWASP Top 10 for LLM Apps (2025) | LLM01 prompt injection → result guard, untrusted tagging; LLM02 sensitive info → PII masking, clearance, tenancy; LLM03 supply chain → pinned tool fingerprints; LLM06 excessive agency → allowlist, tiers, approvals, limits; LLM10 unbounded consumption → budgets, circuit breaker |
| NIST AI RMF | Govern (versioned policy-as-code), Manage (kill switch, approvals), Measure (audit ledger, decision records) |
| EU AI Act | human oversight (approval service, kill switch), record-keeping (tamper-evident logs) |
| ISO/IEC 42001 | operational controls and evidence for an AI management system |

## Portability

The enforcement core has no cloud dependency. Everything provider-specific sits behind three small interfaces, chosen in configuration. Cloud SDKs are optional extras: `pip install 'agentguard[aws]'`, `[azure]`, `[gcp]` or `[postgres]`.

| Interface | Local | AWS | Azure | GCP | Status |
|---|---|---|---|---|---|
| secrets (`secrets.provider`) | env, files | Secrets Manager | Key Vault | Secret Manager | built |
| secrets on Kubernetes | Secret volume | CSI driver + IRSA | CSI driver + workload identity | CSI driver + Workload Identity | templates |
| shared state (`state.backend`) | SQLite | RDS / Aurora PostgreSQL | Azure Database for PostgreSQL | Cloud SQL for PostgreSQL | built |
| audit chain (`audit.backend`) | JSONL file | database table | database table | database table | built |
| audit copies (`audit.sinks`) | stdout | stdout → CloudWatch, or direct CloudWatch Logs | stdout → Container Insights, or Logs Ingestion API | stdout → Cloud Logging, or direct | built |
| content-safety classifier | patterns | Bedrock Guardrails | AI Content Safety | Model Armor | planned |
| per-call cloud credentials | HMAC tokens | STS | Managed Identity | service account impersonation | planned |

**Why PostgreSQL rather than DynamoDB, Cosmos DB or Firestore.** Every cloud runs managed PostgreSQL, so one implementation with real transactions runs everywhere. `transaction()` takes a transaction-scoped advisory lock. Approvals, transaction limits, nonces, bus messages and the audit chain therefore stay atomic across any number of replicas. The whole test suite runs on both backends (`AGENTGUARD_TEST_BACKEND=postgres pytest`).

```yaml
secrets:  {provider: aws, prefix: "prod/agentguard/", aws: {region: eu-west-1}}   # or azure / gcp / file
state:    {backend: postgres, dsn_secret: AGENTGUARD_STATE_DSN}
audit:    {backend: database, sinks: [{type: stdout}]}
```

**Failure behaviour.** With a cloud provider, secrets are required: a missing secret stops startup instead of falling back to an ephemeral one. A provider error (for example, permission denied) is never treated as "not found". Audit sinks batch on a background thread and can never delay or fail an enforcement decision. If a sink falls behind, it drops its oldest copies and counts them, and the authoritative ledger stays complete.

Deployment: [`deploy/`](deploy/README.md) has a Dockerfile, a compose file for a local multi-replica rehearsal, Kubernetes manifests (restricted pod security, network policy, PodDisruptionBudget), overlays for EKS, AKS and GKE, and least-privilege IAM.

## Known limits

- **Microsoft Teams approvals are not built yet.** Use the REST API (OIDC) or Slack.
- **The approval server serves plain HTTP.** Put it behind TLS (a reverse proxy, API Management or API Gateway).
- **Run budgets, and PEP5 per-run row and write counters, are held in memory, per process.** Transaction limits, approvals, nonces and the kill switch are durable.
- **Pattern detection doesn't generalise to new phrasings.** It catches about 17% of the unseen-phrasings suite. Configure a model classifier (`classifiers:`) and measure it with `agentguard eval --with-classifiers`.
- **The classifier adapters were not called against live cloud accounts.** The Model Armor field names were not re-verified against current documentation.
- **Invariants for MCP tools use your config's constraints and `examples`, not the server's live schema.** Provide realistic `examples` in a cases file.
- **SQLite state suits a single host.** Use `state.backend: postgres` for multiple replicas.
- **The cloud SDK adapters were tested against emulators, not live clouds.** AWS Secrets Manager and CloudWatch Logs run against moto; the Azure and GCP adapters run against stand-in clients that copy the SDK interfaces. PostgreSQL is tested against a real server. Rehearse in a non-production account before go-live.
- **The Kubernetes overlays are templates.** They parse, but they were not rendered with kustomize or applied to a cluster here. Fill in the placeholders (ACCOUNT_ID, KEY_VAULT_NAME, PROJECT_ID, …).

## Roadmap

1. **More approval channels.** Teams, plus a web approval page with sign-in.
2. **Observability.** OpenTelemetry export, anomaly alerts.
3. **Per-call cloud credentials.** STS / Managed Identity / service-account impersonation instead of HMAC tokens.
4. **Remote MCP gateway.** Streamable HTTP with per-agent authentication, so the Tool/MCP gateway can run as a shared service.
