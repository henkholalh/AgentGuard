# Manual testing with a real identity provider and Teams

These are the tests that automated tests can't cover, because they need a real company sign-in (SSO) and a real Teams channel:

| # | Test | Needs | Time |
|---|---|---|---|
| 1 | Web approval page with real SSO sign-in | An Entra ID app registration | ~30 min |
| 2 | Teams approval card | A Teams channel where you can add a workflow | ~10 min |
| 3 | Shared gateway with real agent tokens | Two more app registrations, one with a client secret | ~30 min |

Do them in order: test 2 builds on test 1. Test 3 is independent and optional.

The steps use **Microsoft Entra ID**. Any OpenID Connect provider works (Okta, Google, Cognito, Keycloak); only the registration screens differ.

> **Keep real values out of git.** Put your tenant ID, client IDs and approver emails in `examples/guardrails.local.yaml`, which `.gitignore` excludes. Keep webhook URLs, client secrets and tokens in environment variables only. Don't paste any of them into issues or chat.

---

## 0. Set up the office laptop

You need Python 3.11 or newer and git.

**macOS / Linux**
```bash
git clone https://github.com/henkholalh/AgentGuard.git
cd AgentGuard
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q                      # expect: all tests pass
python examples/demo.py        # expect: walkthrough ending with "hash chain intact"
```

**Windows (PowerShell)**
```powershell
git clone https://github.com/henkholalh/AgentGuard.git
cd AgentGuard
py -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest -q
python examples\demo.py
```

Notes:
- AgentGuard has been tested on macOS and Linux. Windows support is in the code but hasn't been tested yet. If something fails on Windows, save the error. WSL (Ubuntu on Windows) is a good fallback.
- If `pip install` is blocked by a company proxy, ask IT for the proxy settings (`pip config set global.proxy ...`).
- Many companies let only admins create app registrations. If **New registration** is greyed out, ask IT for a test app registration with the settings below, or use a free Microsoft 365 developer tenant.

Then make your private copy of the example config:
```bash
cd examples
cp guardrails.yaml guardrails.local.yaml        # Windows: copy guardrails.yaml guardrails.local.yaml
```
Run every command below from the `examples` folder, so all programs share the same `state.db` and `audit.jsonl`.

---

## Test 1: Web approval page with real SSO

### 1a. Register the page in Entra ID

1. Azure portal → **Microsoft Entra ID** → **App registrations** → **New registration**.
2. Fill in:
   - Name: `AgentGuard approvals (test)`
   - Supported account types: **Single tenant**
   - Redirect URI: platform **Single-page application (SPA)**, URI `http://localhost:8787/ui/`. The trailing slash matters.
3. Click **Register**. On the Overview page, copy:
   - **Application (client) ID**, shown below as `<CLIENT_ID>`
   - **Directory (tenant) ID**, shown below as `<TENANT_ID>`
4. Recommended: under **Token configuration** → **Add optional claim** → **ID** → tick **email**. This puts your email in the sign-in token so AgentGuard can match you as an approver.

You don't need a client secret: the page uses the authorization-code flow with PKCE.

### 1b. Configure AgentGuard

Edit `examples/guardrails.local.yaml`. Replace the whole `approvals:` section with:

```yaml
approvals:
  ttl_seconds: 900
  required_approvals: {2: 1, 3: 2}
  mfa_required_tiers: [3]
  allow_unverified_cli: false
  approvers:
    me:
      emails: [<your work email>]
    # colleague:                         # a second person, needed only for the tier-3 test
    #   emails: [<colleague work email>]
  oidc:
    issuer: https://login.microsoftonline.com/<TENANT_ID>/v2.0
    audience: <CLIENT_ID>                # the page sends the ID token, whose audience is the client ID
    # required_group: <group object id>  # leave out for the first run; see "Optional checks"
  web:
    public_url: http://localhost:8787
    client_id: <CLIENT_ID>
```

Check that the config is valid:
```bash
agentguard check -c guardrails.local.yaml
```

### 1c. Run it

**Terminal 1: the approval server**
```bash
agentguard approval-server -c guardrails.local.yaml --port 8787
```

**Terminal 2: an agent that needs approval**
```bash
python request_approval.py -c guardrails.local.yaml
```
It prints `pending_approval` and an approval ID, then waits for up to 15 minutes.

**Browser:** open `http://localhost:8787/ui/` and click **Sign in**. You are sent to Microsoft and come back to the page.

### 1d. What should happen

| Step | Expected result |
|---|---|
| Sign in | You return to the page and see your pending request |
| The request | Agent `it-ops-agent`, tool `restart_server`, tier 2, arguments `{"environment": "staging", "host": "web-01"}` |
| Click **Approve** and confirm | The request disappears from the pending list |
| Terminal 2 | `Decision: approved by me`, then the retry prints `ok: ... Restarted web-01 in staging`, then `Audit hash chain: intact` |

Then verify the audit log:
```bash
agentguard audit -c guardrails.local.yaml verify
```

### 1e. Negative checks (important for reviewers)

| Check | How | Expected result |
|---|---|---|
| Rejection | Run `request_approval.py` again, click **Reject**, add a note | Terminal 2 shows `Decision: rejected`; the retry is refused and nothing runs |
| Not an approver | Change your email in `approvers` to a different address, restart the server, sign in again | The page says the sign-in was not accepted; nothing can be approved |
| Tampered token | Browser dev tools → Application → Session storage → edit one character of `ag.token`, then reload | The page asks you to sign in again |
| Page security headers | Dev tools → Network → click `/ui/` → Response headers | `Content-Security-Policy` with `default-src 'none'`, `X-Frame-Options: DENY` |

Each refused sign-in is written to the audit log with the reason. To see the most recent one:
```bash
grep auth_failed audit.jsonl | tail -1                                   # macOS / Linux
Select-String auth_failed audit.jsonl | Select-Object -Last 1            # Windows
```
For "not an approver", the reason includes the token's `sub` and email. If your email isn't in the token, copy the `sub` value into the config instead:
```yaml
    me:
      oidc_subjects: [<sub value>]
```

### Optional checks

- **Tier 3 (two approvers and MFA):** enable the `colleague` approver, then run `python request_approval.py -c guardrails.local.yaml --tier 3`. Approve as yourself, then have your colleague approve from their own browser session; a private window works. You can't approve twice. Tier 3 also needs a sign-in done with MFA. If your approval is refused for MFA, send the `auth_failed` or `approval.refused` line from the audit log. Entra ID doesn't always put an MFA marker in ID tokens, so this is a finding worth recording.
- **Approver group:** in the app registration, go to **Token configuration** → **Add groups claim** → **Security groups**. Then set `required_group:` to the group's **object ID**. A user who isn't in that group must be refused.

---

## Test 2: Teams approval card

This builds on test 1. Keep the same config and servers.

### 2a. Create the webhook

1. In Teams, open the test channel → **⋯** → **Workflows**.
2. Choose the template **Send webhook alerts to a channel**. In some tenants it's called *Post to a channel when a webhook request is received*.
3. Finish the wizard and copy the URL it shows. **Treat this URL as a secret:** anyone who has it can post to the channel.

### 2b. Configure and run

Put the URL in an environment variable in the terminal that runs the **agent** (terminal 2). That's where approval requests are created and posted:
```bash
export AGENTGUARD_TEAMS_APPROVALS_WEBHOOK='<webhook url>'                # macOS / Linux
$env:AGENTGUARD_TEAMS_APPROVALS_WEBHOOK = '<webhook url>'                # Windows
```
Add this line inside the `approvals:` section of `guardrails.local.yaml`:
```yaml
  teams: {}
```
Restart terminal 1, then run `python request_approval.py -c guardrails.local.yaml` again in terminal 2.

### 2c. What should happen

| Step | Expected result |
|---|---|
| Teams channel | A card appears within a few seconds, showing the tool, agent, risk tier, request ID and the exact arguments |
| **Review and decide** button | Opens `http://localhost:8787/ui/#<approval id>` in the browser |
| Decide on the page | Same result as test 1 |

The card has no Approve button on purpose: a Teams webhook can't prove who clicked, while the signed-in page can.

Because `public_url` is `localhost`, the button works only on the laptop running the server. For a real deployment, set `public_url` to the HTTPS address of the approval server and add that address as a redirect URI in the app registration.

If no card appears, check terminal 2 for `agentguard: ... not set` or `Teams notification failed: ... HTTP <code>`. Also check the workflow's run history in Teams (**Workflows** → your flow → **Run history**).

---

## Test 3: Shared gateway with real agent tokens (optional)

This test is independent of tests 1 and 2. You register one app for the gateway (the API) and one for the agent (a client with a secret).

### 3a. Register the gateway API

1. **New registration**: name `AgentGuard gateway (test)`, single tenant, no redirect URI. Copy its client ID, shown below as `<GATEWAY_APP_ID>`.
2. **Expose an API** → **Add** next to Application ID URI → accept `api://<GATEWAY_APP_ID>`.
3. **App roles** → **Create app role**: display name `Agent`, allowed member types **Applications**, value `Agent.Invoke`.
4. **Manifest**: set `"requestedAccessTokenVersion": 2`. In older manifest views, the setting is `"accessTokenAcceptedVersion": 2`. Save. Without this, Entra issues v1 tokens with a different issuer, and AgentGuard will correctly refuse them.

### 3b. Register the agent

1. **New registration**: name `AgentGuard test agent`. Copy its client ID, shown below as `<AGENT_APP_ID>`.
2. **Certificates & secrets** → **New client secret**. Copy the value now; it's shown only once.
3. **API permissions** → **Add a permission** → **My APIs** → `AgentGuard gateway (test)` → **Application permissions** → `Agent.Invoke`. Then click **Grant admin consent**. This step may need IT.

### 3c. Configure and run

Add to `guardrails.local.yaml`:
```yaml
remote_gateway:
  oidc:
    issuer: https://login.microsoftonline.com/<TENANT_ID>/v2.0
    audience: <GATEWAY_APP_ID>           # v2 access tokens carry the API's client ID as audience
  subject_claim: azp                     # the calling app's client ID
  agents:
    "<AGENT_APP_ID>": it-ops-agent
```

**Terminal 1**
```bash
agentguard gateway-server -c guardrails.local.yaml      # listens on http://127.0.0.1:8090/mcp
```

**Terminal 2**
```bash
export AGENT_TOKEN_URL=https://login.microsoftonline.com/<TENANT_ID>/oauth2/v2.0/token
export AGENT_CLIENT_ID=<AGENT_APP_ID>
export AGENT_CLIENT_SECRET='<secret value>'
export AGENT_SCOPE=api://<GATEWAY_APP_ID>/.default
python gateway_client.py --no-token      # expect: HTTP 401
python gateway_client.py                 # expect: tool list, then "Created ticket ..."
```
On Windows, set the variables with `$env:NAME = 'value'`.

### 3d. What should happen

| Check | Expected result |
|---|---|
| No token | `HTTP 401 (Bearer ...)` |
| Real token | `tools visible to this agent: create_ticket, ...` and `create_ticket -> ... Created ticket ...` |
| Unknown agent: change `agents` to another ID and restart terminal 1 | `refused or failed: ...` and a `gateway.auth_failed` line in `audit.jsonl` saying the subject isn't a registered agent |
| Tampered token: `export AGENTGUARD_AGENT_TOKEN='<a token with one character changed>'` | Refused, with a `gateway.auth_failed` line giving the reason |

When you're done, delete the client secret in the portal.

---

## Reporting results

For each test, note **pass** or **fail**. For a failure, collect:
1. the step that failed;
2. the error text from the terminal or the page;
3. the last `auth_failed` / `refused` line from `audit.jsonl`;
4. your OS and Python version (`python --version`).

**Before sharing, remove secrets:** delete tokens (long strings starting with `eyJ`), client secrets and webhook URLs. Tenant and client IDs aren't secret, but you can mask them too.

When a test passes, the matching line under **Known limits** in `README.md` can be updated.
