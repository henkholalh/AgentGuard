# Deploying AgentGuard

One container image, one configuration file, the same behaviour on every cloud.

```
deploy/
  docker-compose.yaml          two guard replicas + PostgreSQL, for a local rehearsal
  make-local-secrets.sh        random local secrets in ./secrets (file provider)
  kubernetes/base/             namespace, service account, guard-server, network policy, config
  kubernetes/overlays/aws      EKS: Secrets Manager via the CSI driver, IRSA
  kubernetes/overlays/azure    AKS: Key Vault via the CSI driver, workload identity
  kubernetes/overlays/gcp      GKE: Secret Manager via the CSI driver, Workload Identity
  iam/aws-policy.json          least-privilege IAM policy
```

## Secrets the framework reads

| Name | Purpose |
|---|---|
| `AGENTGUARD_STATE_DSN` | PostgreSQL connection string (`postgresql://user:pass@host:5432/db?sslmode=verify-full`) |
| `AGENTGUARD_CREDENTIAL_SECRET` | signs single-use tool credentials (32+ bytes) |
| `AGENTGUARD_DATA_SIGNING_SECRET` | signs memory/RAG provenance (32+ bytes; keep it stable or stored memory stops verifying) |
| `AGENTGUARD_BUS_SIGNING_KEY` | Ed25519 key that countersigns bus deliveries (`agentguard keys generate`) |
| `AGENTGUARD_SERVICE_TOKEN` | bearer token that agents present to the guard sidecar |

Slack and OIDC settings add their own (`approvals.slack.signing_secret_env`, `bot_token_env`). Naming per provider:
- **AWS:** `<prefix><NAME>`.
- **Azure Key Vault:** `_`, `.` and `/` become `-`, so `AGENTGUARD_STATE_DSN` is stored as `AGENTGUARD-STATE-DSN`.
- **GCP:** the secret id is `<NAME>`, and the latest version is read.

## Two ways to deliver secrets

1. **Mounted files (recommended on Kubernetes).** Keep `secrets.provider: file` and let the Secrets Store CSI driver mount secrets from the cloud's secret manager. The overlays do exactly that. The application never holds a cloud credential.
2. **Native SDK providers** (`aws`, `azure`, `gcp`) for platforms without Kubernetes: ECS/Fargate, Lambda, Azure Container Apps, Cloud Run. Credentials come from the platform identity (task role, managed identity, service account), never from config.

## Kubernetes

```
docker build --build-arg EXTRAS=postgres -t REGISTRY/agentguard:0.1.0 . && docker push REGISTRY/agentguard:0.1.0
# fill in the placeholders in the overlay (ACCOUNT_ID, REGION, KEY_VAULT_NAME, PROJECT_ID, ...)
kubectl apply -k deploy/kubernetes/overlays/aws      # or azure / gcp
```

Agents that call the guard need the label `agentguard-client: "true"` (see the network policy) and the service token.

The base applies these hardening settings:
- restricted Pod Security
- non-root user, read-only root filesystem, all capabilities dropped
- no service-account token mounted
- two replicas with a PodDisruptionBudget

## Least privilege per cloud

| Cloud | Identity | Grants |
|---|---|---|
| AWS | IRSA or EKS Pod Identity role `agentguard` | `iam/aws-policy.json`: `secretsmanager:GetSecretValue` on `prod/agentguard/*`; optional `logs:CreateLogStream`/`PutLogEvents` on `/agentguard/audit` |
| Azure | user-assigned managed identity, federated to the `agentguard` service account | `Key Vault Secrets User` on the vault; optional `Monitoring Metrics Publisher` on the data collection rule |
| GCP | Google service account `agentguard@PROJECT_ID`, bound with `roles/iam.workloadIdentityUser` | `roles/secretmanager.secretAccessor` on the five secrets; optional `roles/logging.logWriter`; `roles/cloudsql.client` if you use the Cloud SQL connector |

## Database

PostgreSQL 13+ on any managed service (RDS/Aurora, Azure Database for PostgreSQL Flexible Server, Cloud SQL). Tables are created at startup. Recommended setup:
- a dedicated database and role
- TLS (`sslmode=verify-full`)
- point-in-time recovery

The audit chain lives in the `audit_log` table. For immutability beyond the hash chain:
- export it regularly, or use a sink, to WORM storage (S3 Object Lock, immutable Blob storage, a locked Cloud Storage bucket)
- check it with `agentguard audit verify`

## What was verified, and what wasn't

- **Verified:**
  - PostgreSQL backend: full test suite on a real PostgreSQL 16, plus a live two-replica run (shared kill switch, shared audit chain).
  - File secret provider: tested.
  - AWS adapters: tested against moto.
  - Azure and GCP adapters: tested against stand-in clients.
- **Not verified here:**
  - building the image (no Docker on the build machine)
  - rendering the overlays with kustomize, or applying them to a cluster
  - calls to live AWS, Azure or GCP accounts

  Rehearse in a non-production account first.
