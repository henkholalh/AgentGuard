#!/bin/sh
# Generates random local secrets for docker compose into ./secrets (never commit that directory).
set -eu
umask 077
mkdir -p secrets
rand() { python3 -c 'import secrets; print(secrets.token_urlsafe(48))'; }
pw=$(rand)
printf %s "$pw" > secrets/pg_password
printf %s "postgresql://agentguard:${pw}@postgres:5432/agentguard" > secrets/AGENTGUARD_STATE_DSN
for n in AGENTGUARD_CREDENTIAL_SECRET AGENTGUARD_DATA_SIGNING_SECRET AGENTGUARD_SERVICE_TOKEN; do rand > "secrets/$n"; done
python3 -c 'import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())' \
  > secrets/AGENTGUARD_BUS_SIGNING_KEY
echo "local secrets written to ./secrets"
