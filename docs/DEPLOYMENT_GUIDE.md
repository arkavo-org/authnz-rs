# Production Deployment Guide

This guide covers deploying the authnz-rs service to production with SSL/TLS support using Let's Encrypt.

## Server Information

- **Production Server IP**: 71.179.48.230
- **Domain**: identity.arkavo.net
- **Service**: WebAuthn authentication/authorization server
- **Port**: 443 (HTTPS)

## Prerequisites

1. **Server Access**: SSH access to 71.179.48.230 with sudo privileges
2. **DNS Configuration**: A record pointing identity.arkavo.net → 71.179.48.230
3. **Firewall**: Ports 80 (HTTP) and 443 (HTTPS) open for incoming traffic
4. **Rust**: Rust toolchain installed on the server

## SSL/TLS Certificate Setup with Let's Encrypt

### Step 1: Install Certbot

On Ubuntu/Debian:
```bash
sudo apt update
sudo apt install certbot -y
```

On CentOS/RHEL:
```bash
sudo yum install certbot -y
```

On macOS (for testing):
```bash
brew install certbot
```

### Step 2: Verify DNS Configuration

Before requesting a certificate, verify that the DNS A record is properly configured:

```bash
# Check DNS resolution
dig identity.arkavo.net +short
# Should return: 71.179.48.230

# Alternative using nslookup
nslookup identity.arkavo.net
```

### Step 3: Stop Any Service Using Port 80

Certbot needs port 80 temporarily for domain validation:

```bash
# Check if anything is using port 80
sudo lsof -i :80

# Stop any conflicting service (example with nginx)
sudo systemctl stop nginx
# Or with apache
sudo systemctl stop apache2
```

### Step 4: Generate Let's Encrypt Certificate

Use Certbot's standalone mode to obtain a certificate:

```bash
sudo certbot certonly --standalone \
  -d identity.arkavo.net \
  --non-interactive \
  --agree-tos \
  --email your-email@example.com
```

Replace `your-email@example.com` with your actual email for renewal notifications.

**Certificate Files Location**:
- Certificate chain: `/etc/letsencrypt/live/identity.arkavo.net/fullchain.pem`
- Private key: `/etc/letsencrypt/live/identity.arkavo.net/privkey.pem`

### Step 5: Verify Certificate Files

```bash
# List certificate files
sudo ls -la /etc/letsencrypt/live/identity.arkavo.net/

# Check certificate expiration date
sudo openssl x509 -in /etc/letsencrypt/live/identity.arkavo.net/fullchain.pem -noout -enddate
```

The certificate is valid for 90 days from the issue date.

## Cryptographic Key Generation

The service requires three additional EC keys for WebAuthn and JWT operations (separate from TLS):

```bash
# Create a directory for application keys
sudo mkdir -p /etc/authnz-rs/keys
cd /etc/authnz-rs/keys

# Generate signing key for attestation envelope
sudo openssl ecparam -genkey -name prime256v1 -noout -out signkey.pem

# Generate JWT encoding key (PKCS8 format)
sudo openssl ecparam -genkey -noout -name prime256v1 | sudo openssl pkcs8 -topk8 -nocrypt -out encodekey.pem

# Extract public key for JWT decoding
sudo openssl ec -in encodekey.pem -pubout -out decodekey.pem

# Set appropriate permissions
sudo chmod 600 /etc/authnz-rs/keys/*.pem
sudo chown $(whoami):$(whoami) /etc/authnz-rs/keys/*.pem
```

To rotate the encoding/decoding pair without breaking outstanding tokens and
catalog attestations, publish the new key first through
`VERIFY_ONLY_KEY_PATHS` and keep the old one listed after the switch: see
[key-rotation.md](key-rotation.md).

## Service Configuration

### Environment Variables

Create a production environment configuration file:

```bash
sudo nano /etc/authnz-rs/production.env
```

Add the following content:

```bash
# Server Configuration
BIND_ADDRESS=192.0.2.6  # Specific IP address to bind to (optional, defaults to 0.0.0.0)
PORT=443

# TLS Certificate Paths
TLS_CERT_PATH=/etc/letsencrypt/live/identity.arkavo.net/fullchain.pem
TLS_KEY_PATH=/etc/letsencrypt/live/identity.arkavo.net/privkey.pem

# WebAuthn/JWT Cryptographic Keys
SIGN_KEY_PATH=/etc/authnz-rs/keys/signkey.pem
ENCODING_KEY_PATH=/etc/authnz-rs/keys/encodekey.pem
DECODING_KEY_PATH=/etc/authnz-rs/keys/decodekey.pem
# Verify-only public keys (next or retired; never sign). See docs/key-rotation.md.
# VERIFY_ONLY_KEY_PATHS=/etc/authnz-rs/keys/decodekey-old.pem

# DynamoDB Configuration (adjust as needed)
DYNAMODB_CREDENTIALS_TABLE=credentials
DYNAMODB_HANDLES_TABLE=handles
DYNAMODB_DEVICE_BINDINGS_TABLE=device_bindings
DYNAMODB_IDENTITY_LINKS_TABLE=identity_links
DYNAMODB_AGENT_DELEGATIONS_TABLE=agent_delegations
DYNAMODB_GUARDIANS_TABLE=guardians

# Agent credentials (docs/agent-credentials-contract.md v3)
# Agent tokens go to every audience listed here, and only the platform checks
# agent status, so list exactly these two. Never the KAS
# (https://kas.arkavo.net) nor "arkavo": either one stops startup.
AGENT_TOKEN_AUDIENCES=https://platform.arkavo.net,https://kg.arkavo.net
AGENT_AUTHORIZED_ACTORS=https://kg.arkavo.net
AGENT_DELEGATE_CLIENT_IDS=arkavo-edge
# The platform's status client: a confidential OIDC client that mints its
# service CWT with client_credentials. Register it with the triple below
# (_REDIRECT_URIS is required by the parser even for client_credentials; an
# unused URI is fine) and list the same client_id in AGENT_STATUS_CLIENT_IDS.
# Its secret goes into the platform's agent_status.client_secret. Without the
# triple the platform cannot mint the CWT, every status call fails, and every
# agent's entitlements are withheld.
OIDC_CLIENT_PLATFORMSTATUS_ID=<platform agent_status client_id>
OIDC_CLIENT_PLATFORMSTATUS_SECRET=<confidential; never paste>
OIDC_CLIENT_PLATFORMSTATUS_REDIRECT_URIS=https://identity.arkavo.net/oauth/unused
AGENT_STATUS_CLIENT_IDS=<platform agent_status client_id>
# AGENT_OWNER_APPRAISAL_TTL_SECONDS=43200
# AGENT_GUARDIAN_APPRAISAL_MAX_SECONDS=900

# The platform ERS's live Patreon source reads GET /entities/arkavo:<uuid>
# with this client's service CWT (production: opentdf-platform, the same
# client that reads publishing suspensions). Read-only: never put it on
# ADMIN_CLIENT_IDS, which also grants PUT /admin/users/:id/entitlements.
# ENTITY_CLIENT_IDS=opentdf-platform

# App Attest registration gate — see docs/app-attest-gate-deployment.md before
# setting these. The table is inert until the gate ships; APP_ATTEST_APP_ID is
# not, and the gate fails closed when it is unset.
# DYNAMODB_DEVICE_ATTEST_KEYS_TABLE=device_attest_keys
# APP_ATTEST_APP_ID=<comma-separated sha256(TeamID.BundleID), lower-case hex>

# AWS Region (if using AWS DynamoDB)
AWS_REGION=us-east-1

# Optional: DynamoDB Endpoint (for local development)
# DYNAMODB_ENDPOINT=http://localhost:8000

# OIDC (required for AuthZEN PEP service CWTs — see docs/pep-service-clients.md)
# OIDC_ISSUER=https://identity.arkavo.net
# OIDC_PLATFORM_AUDIENCE=https://platform.arkavo.net
# catalog-node and mcp-edge are registered; do not recreate them.
# Mint: python3 scripts/mint-pep-cwt.py catalog-node --eval

# Sign in with Apple token revocation (TN3194; docs/account-deletion.md).
# The team's Sign in with Apple key (Certificates, IDs & Profiles → Keys,
# "Sign in with Apple" enabled for com.arkavo.ArkavoCreator). Needs
# PATREON_KMS_KEY_ID too: the refresh tokens are sealed with that key.
# The tokens live on the identity_links rows: no new table or IAM grant.
# All unset ⇒ links are stored without a token and cannot be revoked
# (startup warns). Once set, a client that does not send authorization_code
# cannot link Apple.
# APPLE_TEAM_ID=M8GS7ZT95Y
# APPLE_SIWA_KEY_ID=<10-character key id>
# APPLE_SIWA_PRIVATE_KEY_PATH=/etc/authnz-rs/keys/AuthKey_<key id>.p8   # chmod 600
# Or, instead of the path, the PEM itself (newlines may be written as \n).
# Setting both is rejected: startup logs an error and revocation stays off.
# APPLE_SIWA_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
```

#### `identity_links` Table

Required for the `POST /oauth/apple/link` endpoint (and any future third-party
identity-linkage endpoint). Stores the mapping between an arkavo `user_id` and
a third-party identity provider's `subject` claim.

**Minimum-PII posture**: only the join key is persisted. No email, display
name, private-relay address, or `real_user_status` is written here, even if
the upstream IdP supplies it. Sign in with Apple is treated as an
authentication signal, not an identity source.

**Schema**

| Attribute   | Type   | Purpose                                                     |
|-------------|--------|-------------------------------------------------------------|
| `link_pk`   | String | Primary key. Format: `<provider>#<subject>` (e.g. `apple#001234.abc…`). |
| `user_id`   | String | UUID of the arkavo account the identity is bound to.        |
| `provider`  | String | IdP name (`apple`, future: `google`, `github`, …).          |
| `subject`   | String | The IdP's stable subject identifier (Apple's `sub` claim).  |
| `linked_at` | Number | Unix timestamp of the link operation.                       |

A conditional put on `link_pk` enforces uniqueness: re-linking the same
identity to the same user is idempotent, but binding it to a different user
returns HTTP `409 Conflict` (the conflicting `user_id` is not disclosed).

**Provisioning**

```bash
aws dynamodb create-table \
    --table-name identity_links \
    --attribute-definitions AttributeName=link_pk,AttributeType=S \
    --key-schema AttributeName=link_pk,KeyType=HASH \
    --billing-mode PAY_PER_REQUEST
```

**Future GSI** (not required for this release): a `user_id-index` on
`user_id` will be needed when an authenticated user wants to enumerate all
identities bound to their account ("which providers have I linked?"). Add it
when that endpoint ships — no rows need backfilling, GSI population happens
asynchronously on the existing data.

**Audit log peer address**: from 0.60.0 the audit lines of
`/oauth/apple/link`, `/oauth/patreon/link` and the unlinks name the peer of
the connection. `X-Forwarded-For` is ignored: a client that reaches
authnz-rs directly could write anything in it. Behind a reverse proxy the
lines name the proxy; correlate with the proxy's own log.

#### Sign in with Apple tokens (0.17.0)

Nothing to create. With revocation configured, `POST /oauth/apple/link`
stores the sealed Apple refresh token on the identity's own `identity_links`
row (`apple#<sub>`), in the same write as the link. The account-deletion
sweep leaves a link that holds a token until its last step, revokes the token
with Apple, then deletes the link. IAM on the identity links table needs
`dynamodb:UpdateItem`, `GetItem`, `DeleteItem` and `Scan` (links are now
written with `UpdateItem`, so a re-link keeps a stored token).

| Resource | Actions |
|---|---|
| the `DYNAMODB_IDENTITY_LINKS_TABLE` table | `dynamodb:UpdateItem`, `dynamodb:GetItem`, `dynamodb:DeleteItem`, `dynamodb:Scan` |
| `PATREON_KMS_KEY_ID` | nothing new (`kms:Encrypt` and `kms:Decrypt`, as Patreon linking uses) |

Check the startup log for `Sign in with Apple token revocation enabled`. A
`warn`/`error` line naming the missing or invalid variable means links are
still stored without a token.

A deletion that ends `failed` for a reason retrying cannot fix (Apple refused
a revocation with a 4xx other than 429, which is a key, client id or secret
problem; the account has stored tokens but revocation is not configured; or a
stored token is unreadable) has already removed the account and every other
datum. Only the Apple links holding the sealed tokens remain; sign-in through
them fails closed, and they keep those Apple IDs from being linked to another
account until revoked. Fix the problem and restart: the server retries
unfinished deletions at startup.

When Apple keeps refusing a token for a reason configuration cannot fix (for
example its `token_client_id` is a bundle id or Service ID the key no longer
covers), the token cannot be revoked from here. The log names the account
(`apple_token=revoke_failed user_id=<user_id>: Apple refused the request:
HTTP 400 <error>`). Confirm the refusal, and that the `identity_links` row's
`user_id` is that account and its `credentials` row is a tombstone (it has
`deleted_at`); then delete that `identity_links` row by hand and restart. The
startup resume completes the deletion. The person can still remove Arkavo
under Apple Account → Sign in with Apple.

A link whose account was deleted while the link was in flight, and whose
token Apple did not take back, keeps its row (logged as `reason=account
deleted during link, link kept`). The deletion may already be `completed`; to
revoke that token, set the tombstone's `deletion_state` to `failed` and
restart, so the startup resume sweeps it again:

```bash
aws dynamodb update-item --table-name "$DYNAMODB_CREDENTIALS_TABLE" \
  --key '{"user_id": {"S": "<user_id>"}}' \
  --condition-expression 'attribute_exists(deleted_at)' \
  --update-expression 'SET deletion_state = :f' \
  --expression-attribute-values '{":f": {"S": "failed"}}'
```

Rolling back to 0.16.1 after revocation was enabled: 0.16.1 does not know the
tokens. Its sweep deletes every identity link, token and all, and its link
write is a put that drops a stored token on a re-link. Tokens lost that way
are never revoked by the server (the person can still remove Arkavo under
Apple Account → Sign in with Apple). Nothing needs repairing after rolling
forward.

#### App Store membership (0.21.0)

No new table or IAM grant. A subscription is bound to an account by an
`identity_links` row `appstore#<original_transaction_id>` (`user_id`,
`created_at`; no token, so the account-deletion sweep's link step removes it),
and its state is the `app_store` map attribute on the account's `credentials`
row (see `.claude/rules/dynamodb-schema.md`). The calls it makes are the ones
the identity links table already needs (`dynamodb:UpdateItem`, `GetItem`,
`DeleteItem`, `Scan`) and the credentials table already has (`UpdateItem`,
`GetItem`).

#### Passkey sessions (0.23.0)

No new table, IAM grant or environment variable. `POST /session` writes an
`identity_links` row `session#<id>` (`PutItem`, `GetItem`, `UpdateItem`,
`DeleteItem`, which that table already needs). Each row carries
`expires_at` (unix seconds, the session's 24 h deadline), so enabling
DynamoDB TTL on that attribute later removes sessions that simply stop
renewing; until then ended sessions stay (retired, unusable) until the
account-deletion sweep. Without it the table, which account deletion scans,
only grows. Only rows with `expires_at` are affected:

```bash
aws dynamodb update-time-to-live --table-name prod-identity-links \
  --time-to-live-specification "Enabled=true, AttributeName=expires_at"
```

#### Game sessions (0.36.0)

No new table, IAM grant or environment variable. `POST /game/session`
writes an `identity_links` row `game-session#<id>` (`PutItem`, `GetItem`,
`DeleteItem`). Its `expires_at` is the game session's 30-day deadline, so
the TTL above, once enabled, also removes game sessions at their deadline.
Without it a game session nobody ends stays (refused) until its account is
deleted. The TTL also removes a passkey session's row at 24 h; sign-out
still ends that session's game session afterwards, because it then checks
the signature against the game session's own row.

The routes answer 503 while `GAME_TOKEN_AUDIENCES` is unset.

The auth CWT stays 1 h in this release (`PASSKEY_SESSION_TOKEN_SECONDS`).
It shortens to 15 min only after ArkavoKit, Creator and the iOS app renew
(docs/session-renewal.md).

#### `guardians` Table and Agent Trust State

Required before deploying 0.13.0: `POST /guardians` writes the table named
by `DYNAMODB_GUARDIANS_TABLE`. Create it, and grant the IAM actions below,
under exactly that name: `guardians` with the environment file above, or the
prefixed name when the other tables are prefixed (`prod-guardians` alongside
`prod-credentials` and `prod-agent-delegations`, as in the README). A table
under any other name leaves the owner paths working while every Guardian
enrollment and signed request fails with 503. The agent trust state
(contract v2) lives on the existing `agent_delegations` rows, so there is no
other new table; `agent_workloads` is not used (v1 was never deployed;
delete it if a staging environment created one). See
[docs/agent-credentials-contract.md](agent-credentials-contract.md) (v3) and
`.claude/rules/dynamodb-schema.md` for the full attribute list.

```bash
# The same value the server runs with, e.g. guardians or prod-guardians.
DYNAMODB_GUARDIANS_TABLE=guardians
aws dynamodb create-table --table-name "$DYNAMODB_GUARDIANS_TABLE" \
  --attribute-definitions AttributeName=guardian_id,AttributeType=S \
  --key-schema AttributeName=guardian_id,KeyType=HASH --billing-mode PAY_PER_REQUEST
```

`AGENT_TOKEN_AUDIENCES` must not list the KAS: agent status is checked by
the platform's entity resolver, never by the KAS, so a KAS that accepted
agent tokens would honour a quarantined or suspended agent's token until it
expires. The server refuses to start when the list contains
`https://kas.arkavo.net` or `arkavo` (the passkey CWT audience). Remove
the KAS from a running environment's list before deploying this release.

IAM: every agent trust-state write is a single conditional `UpdateItem` on
`agent_delegations` or `guardians` (no `TransactWriteItems` for agent trust;
see the 0.42.1 section below for registration, App Store, and market
transactions). The service role needs, in addition to the actions track 1
already uses on `agent_delegations` (`PutItem`, `UpdateItem`, `GetItem`,
`Query` on `root_user_id-index`, `Scan`):

| Table | Actions |
|---|---|
| `agent_delegations` | nothing new (`UpdateItem` and `GetItem` carry authorize, quarantine, recovery and appraisal) |
| the `DYNAMODB_GUARDIANS_TABLE` table | `dynamodb:PutItem`, `dynamodb:UpdateItem`, `dynamodb:GetItem` |

Existing (track-1) delegation rows carry no trust state. They read as
`unassessed`: `/agents/challenge` and `/agents/token` answer 403
`Forbidden: agent is unassessed; it needs an appraisal` until the owner runs
`POST /agents/authorize` for the same DID once (no DELETE needed), which is
the owner's bootstrap appraisal.

Optional appraisal lifetimes (out of range fails startup):
`AGENT_OWNER_APPRAISAL_TTL_SECONDS` (default 43200, at most 86400) and
`AGENT_GUARDIAN_APPRAISAL_MAX_SECONDS` (default and at most 900). Until a
Guardian is enrolled, every agent needs an owner passkey appraisal at least
every `AGENT_OWNER_APPRAISAL_TTL_SECONDS` (counted from the passkey tap) or
it is suspended and stops minting; the owner renews with
`POST /agents/{did}/appraisal`, which resends no entitlements.

An appraisal — owner or Guardian — renews eligibility only; it never extends
the delegation itself. The delegation expires `AGENT_DELEGATION_DAYS` (30
days) after the identity's last owner authorize, and only a fresh
`POST /agents/authorize` by the owner resets that clock. This matters most
after recovery: a recovered key can never be re-authorized by its owner
(only a Guardian may appraise it from then on), so a recovered key stops
minting at most 30 days after its last authorize even while a Guardian
keeps appraising it — the owner authorizes a new key before then.

#### Transactional writes and KMS encryption context (0.42.1)

No new tables or indexes. Passkey account creation
(`create_user_with_credential`), App Store link binding/moves
(`bind_app_store_link`, `move_app_store_link`), and market purchase linking
(`link_market_purchase`) now use `TransactWriteItems` across `credentials`,
`handles`, and `identity_links`. DynamoDB authorizes `TransactWriteItems` via
the underlying per-item actions on each referenced table:

| Resource | Actions |
|---|---|
| `DYNAMODB_CREDENTIALS_TABLE` | **`dynamodb:ConditionCheckItem`** (new, for App Store link transactions), plus existing `PutItem`, `UpdateItem`, `GetItem`, `DeleteItem`, `Scan`, and `Query` on `username-index` |
| `DYNAMODB_HANDLES_TABLE` | **`dynamodb:PutItem`** (new, for transactional handle reservation at registration), plus existing `GetItem`, `UpdateItem` |
| `DYNAMODB_IDENTITY_LINKS_TABLE` | existing `UpdateItem`, `GetItem`, `DeleteItem`, `Scan`, `BatchGetItem`, `PutItem` |
| `PATREON_KMS_KEY_ID` | existing `kms:Encrypt` and `kms:Decrypt`; new writes pass per-user `EncryptionContext` (`purpose=patreon_tokens, user_id=<uuid>` or `purpose=apple_tokens, user_id=<uuid>`) while `Decrypt` falls back to empty context (still pinning `key_id`) for pre-0.42.1 rows — ensure no key policy or IAM condition restricts `kms:EncryptionContext:*` |

#### Registration key bindings (0.57.0)

No new table or index. Two changes to `DYNAMODB_DEVICE_BINDINGS_TABLE`:

- Passkey account creation's `TransactWriteItems` now puts the
  registration key's binding too, so it needs `dynamodb:PutItem` on that
  table, which `POST /device-check/attest` already uses.
- A binding is written only where none exists, and a refused write asks
  for the stored item (`ReturnValuesOnConditionCheckFailure`), so an SDK
  retry of the same write succeeds.

0.57.0 also added `POST /device-check/assessment-challenge` and
`/assessment-token`, behind `ASSESSMENT_TOKEN_AUDIENCE`. 0.58.0 removed
both, unused: from then on the setting is not read, and the line can go
from the start script.

#### App Attest keys for verifiers, the Mac checks (0.58.0)

No new table or index. `device_bindings` gains two optional attributes,
`key_policy_verified` (Boolean) and `validation_category` (Number), written
with the binding; bindings from before read as unverified.

- `DEVICE_KEY_CLIENT_IDS`: the service clients that may call
  `GET /device-keys/:key_id` (production: `arks-media`). Unset ⇒ 403.
- `APP_ATTEST_KEY_POLICY`: `log` (the default) or `enforce`. Start with
  `log`, and add `authnz_rs::app_attest_policy=info` to `RUST_LOG` so each
  attestation's system name and result reach the log. Switch to `enforce`
  only when both hold: the logged names cover every app and device in use
  (it gates registration and `POST /device-check/attest` in every app),
  **and** every client build still in use handles 403
  `key_policy_rejected`. A client that only rebinds on the assert route's
  `Device Not Found` keeps a refused key and attests a new one each time
  it rebinds, spending keys it cannot reset. Agree the switch with the
  client teams first.
- The route reads `device_bindings` (`GetItem`) and `credentials`
  (`GetItem`), which identity already may.
- `POST /device-check/assessment-challenge` and `/assessment-token` are
  removed (above); drop `ASSESSMENT_TOKEN_AUDIENCE` from the start script.

#### Moderators' alert phones (0.59.0)

No new table, index or IAM action. The phones are one item in
`DYNAMODB_IDENTITY_LINKS_TABLE` (`GetItem`, `UpdateItem`), and listing reads
each moderator's `credentials` row (`GetItem`).

- `MODERATOR_PUSH_CLIENT_IDS`: the service clients that may call
  `GET`/`DELETE /moderators/push` (production: `owner-kas-relay`). Unset ⇒
  403.

#### The agent key's agreement to its owner (0.61.0)

No new table, index or IAM action. `agent_delegations` gains one optional
attribute, `proved_owner` (String), and existing rows need no change: a
delegation in force keeps minting and its owner renews it as before.

- `AGENT_OWNER_PROOF`: `enforce` (the default since 0.61.1; 0.61.0 defaulted
  to `log`) or `log`; anything else fails startup. Startup prints the mode to
  stdout, whatever `RUST_LOG` is: `Agent owner proof: Enforce`. Under
  `enforce` an authorize without the agent key's agreement becomes a claim
  that mints nothing until the agent calls `POST /agents/confirm`. Under
  `log` it is accepted and logged at warn (`authorized without its key's
  agreement`, target `authnz_rs::agent`): for development, or until the
  agent builds in use agree to their owner. Do not leave it set in
  production.
- Under `enforce`, agent builds must agree to their owner, by `proof` in the
  authorize or by `/agents/claim` and `/agents/confirm`: an older one stays
  at 403 `Forbidden: agent has not confirmed its owner` after a new
  authorize. A delegation in force is not affected.
- **Upgrading to 0.61.1 without the variable** therefore changes what an
  authorize does. To keep the old behaviour set `AGENT_OWNER_PROOF=log`
  explicitly, knowing that it accepts an agent without its agreement.
- 0.60.0 reads a claim that waits as `unassessed` and mints nothing for it.
  But it knows no agreement, so after a rollback every authorize counts as
  under `log`: prefer a fixed release to a rollback.

#### Publishing approval terms (0.70.0)

No new variable, table or permission. An approval may carry an end
(`expires_at` on the `credentials` row's `publishing_approval` map); see
`docs/creator-publishing-entitlement.md`, "Publishing approval".

- **Deploy the server before using `--days`.** Against a server from before
  0.70.0, `scripts/publishing-approval.py approve --days N` stores an
  approval with no end; the tool detects it, prints the `revoke` to run and
  exits with status 3.
- **A rollback past 0.70.0 removes every term**: the older binary does not
  read `expires_at`, so every approval with a term holds until revoked, and
  one that lapsed grants again. Before rolling back, revoke every unrevoked
  approval with a term, lapsed ones included (`revoke` acts on them), or
  fix forward instead. No route lists them: the read-only scan that finds
  their handles is in `docs/creator-publishing-entitlement.md`, under
  "Rollback".
- The approval history keeps the newest 100 records per account; each
  record dropped past that is logged at error level as an
  `audit publishing_approval_history outcome=dropped` line, its only record
  from then on. Approvals are limited to 10 per account per hour (429 with
  `Retry-After`); revocations are not.
- A `409` from the approval routes now carries a code
  (`end_in_force`, `record_unreadable`, `changed_concurrently`). Approving
  without `days` over an approval in force that has an end used to replace
  it; it is now `409 end_in_force` until the caller sends `days` or
  `no_end: true`.

### Systemd Service Setup

> **Not the live deployment.** `identity.arkavo.net` runs on macOS, where there
> is no systemd and no `/etc/authnz-rs/`. It is started by `sudo ./start.sh`
> from `production/`, in the foreground, with its environment set inside that
> script. This section is a reference for a Linux host; do not follow it when
> operating the current production box.

Create a systemd service file for automatic startup and management:

```bash
sudo nano /etc/systemd/system/authnz-rs.service
```

Add the following content:

```ini
[Unit]
Description=Arkavo AuthNZ Service
After=network.target

[Service]
Type=simple
User=authnz
Group=authnz
WorkingDirectory=/opt/authnz-rs
EnvironmentFile=/etc/authnz-rs/production.env
ExecStart=/opt/authnz-rs/target/release/authnz-rs
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/log/authnz-rs

# Allow binding to port 443
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

### Create Service User and Directories

```bash
# Create service user (no login shell)
sudo useradd -r -s /bin/false authnz

# Create application directory
sudo mkdir -p /opt/authnz-rs
sudo mkdir -p /var/log/authnz-rs

# Set ownership
sudo chown -R authnz:authnz /opt/authnz-rs
sudo chown -R authnz:authnz /var/log/authnz-rs

# Grant read access to certificate files
sudo chmod 644 /etc/letsencrypt/live/identity.arkavo.net/fullchain.pem
sudo chmod 640 /etc/letsencrypt/live/identity.arkavo.net/privkey.pem
sudo chown root:authnz /etc/letsencrypt/live/identity.arkavo.net/privkey.pem
```

### macOS: run as a service user

macOS lets an unprivileged process bind a port below 1024 on all addresses, but
not on one specific address. When `BIND_ADDRESS` names one, start the server
through `authnz-launch` from a LaunchDaemon:

```
authnz-launch <user> <address:port> <start script>
```

It runs as root only to open the TCP and UDP sockets. It then switches to
`<user>` for good, with that user's groups, and becomes the start script, which
must `exec` the server.
`BIND_ADDRESS` and `PORT` must match `<address:port>`, or startup fails.

Set `KeepAlive` in the LaunchDaemon: if the address is not up yet, the launcher
exits and launchd starts it again. Don't use launchd's own `Sockets` key. It
never retries a failed bind, and hands over an unbound socket instead.

Keep the launcher, the start script and the server binary owned by root and
writable only by root.

## Application Deployment

### Build and Deploy the Application

```bash
# On development machine: build release binary
cargo build --release

# Copy to production server
scp target/release/authnz-rs user@71.179.48.230:/tmp/

# On production server: move to application directory
sudo mv /tmp/authnz-rs /opt/authnz-rs/authnz-rs
sudo chown authnz:authnz /opt/authnz-rs/authnz-rs
sudo chmod 755 /opt/authnz-rs/authnz-rs
```

### Start the Service

```bash
# Reload systemd daemon
sudo systemctl daemon-reload

# Enable service to start on boot
sudo systemctl enable authnz-rs

# Start the service
sudo systemctl start authnz-rs

# Check status
sudo systemctl status authnz-rs

# View logs
sudo journalctl -u authnz-rs -f
```

## Certificate Renewal

Let's Encrypt certificates expire after 90 days. Set up automatic renewal:

### Automated Renewal with Cron

```bash
# Test renewal (dry run)
sudo certbot renew --dry-run

# Create renewal script
sudo nano /usr/local/bin/renew-authnz-cert.sh
```

Add the following content:

```bash
#!/bin/bash
set -e

# Renew certificate
certbot renew --quiet --deploy-hook "systemctl reload authnz-rs"

# Log renewal
echo "$(date): Certificate renewal completed" >> /var/log/authnz-rs/cert-renewal.log
```

Make it executable:

```bash
sudo chmod +x /usr/local/bin/renew-authnz-cert.sh
```

### Add Cron Job

```bash
# Edit root's crontab
sudo crontab -e

# Add the following line to run renewal check daily at 2:30 AM
30 2 * * * /usr/local/bin/renew-authnz-cert.sh
```

Alternatively, use systemd timers:

```bash
# Create timer unit
sudo nano /etc/systemd/system/certbot-renewal.timer
```

```ini
[Unit]
Description=Certbot Renewal Timer

[Timer]
OnCalendar=daily
RandomizedDelaySec=12h
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
# Create service unit
sudo nano /etc/systemd/system/certbot-renewal.service
```

```ini
[Unit]
Description=Certbot Renewal

[Service]
Type=oneshot
ExecStart=/usr/local/bin/renew-authnz-cert.sh
```

Enable the timer:

```bash
sudo systemctl enable certbot-renewal.timer
sudo systemctl start certbot-renewal.timer
```

## Firewall Configuration

Ensure ports 80 (for renewal) and 443 are open:

### Using UFW (Ubuntu/Debian)

```bash
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status
```

### Using firewalld (CentOS/RHEL)

```bash
sudo firewall-cmd --permanent --add-service=http
sudo firewall-cmd --permanent --add-service=https
sudo firewall-cmd --reload
sudo firewall-cmd --list-all
```

### Using iptables

```bash
sudo iptables -A INPUT -p tcp --dport 80 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 443 -j ACCEPT
sudo iptables-save | sudo tee /etc/iptables/rules.v4
```

## Verification

### Test HTTPS Connection

```bash
# Test with curl
curl -v https://identity.arkavo.net

# Check certificate details
openssl s_client -connect identity.arkavo.net:443 -servername identity.arkavo.net < /dev/null

# Test WebAuthn registration endpoint
curl -v https://identity.arkavo.net/register/testuser?handle=testuser.arkavo.social&did=did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK
```

### Monitoring and Logs

```bash
# View service logs
sudo journalctl -u authnz-rs -n 100 --no-pager

# Follow logs in real-time
sudo journalctl -u authnz-rs -f

# Check certificate expiration
sudo certbot certificates
```

## Troubleshooting

### Certificate Issues

**Problem**: Certificate not found or permission denied

```bash
# Verify certificate paths
sudo ls -la /etc/letsencrypt/live/identity.arkavo.net/

# Fix permissions
sudo chmod 644 /etc/letsencrypt/live/identity.arkavo.net/fullchain.pem
sudo chmod 640 /etc/letsencrypt/live/identity.arkavo.net/privkey.pem
sudo chown root:authnz /etc/letsencrypt/live/identity.arkavo.net/privkey.pem
```

**Problem**: Certbot fails to verify domain

```bash
# Check DNS
dig identity.arkavo.net +short

# Ensure port 80 is accessible
sudo lsof -i :80

# Check firewall
sudo ufw status
```

### Service Issues

**Problem**: Service fails to start

```bash
# Check service status and logs
sudo systemctl status authnz-rs
sudo journalctl -u authnz-rs -n 50 --no-pager

# Verify environment variables
sudo systemctl show authnz-rs | grep Environment

# Test configuration manually
source /etc/authnz-rs/production.env
/opt/authnz-rs/authnz-rs
```

**Problem**: Port 443 permission denied

```bash
# Option 1: Use systemd with AmbientCapabilities (recommended)
# Already configured in the systemd service file above

# Option 2: Set capability on binary (alternative)
sudo setcap 'cap_net_bind_service=+ep' /opt/authnz-rs/authnz-rs

# Option 3: Use reverse proxy (nginx/caddy) on port 443 → 8080
```

### DynamoDB Connection Issues

**Problem**: Cannot connect to DynamoDB

```bash
# Check AWS credentials
aws sts get-caller-identity

# Verify DynamoDB tables exist
aws dynamodb list-tables --region us-east-1

# Test table access
aws dynamodb describe-table --table-name credentials --region us-east-1
```

## Security Best Practices

1. **Keep Software Updated**:
   ```bash
   sudo apt update && sudo apt upgrade -y
   cargo update
   ```

2. **Regular Security Audits**:
   ```bash
   cargo audit
   cargo clippy
   ```

3. **Backup Cryptographic Keys**:
   ```bash
   sudo tar czf /root/authnz-keys-backup-$(date +%Y%m%d).tar.gz /etc/authnz-rs/keys/
   ```

4. **Monitor Certificate Expiration**:
   - Set up alerts for certificate expiration (30 days before)
   - Monitor renewal cron job logs

5. **Rate Limiting**:
   - Consider adding rate limiting via reverse proxy (nginx, caddy)
   - Or implement rate limiting in the application

6. **HSTS Headers**:
   - Consider adding Strict-Transport-Security headers via reverse proxy

## Maintenance Schedule

- **Daily**: Automatic certificate renewal check (cron job)
- **Weekly**: Review service logs for errors or unusual activity
- **Monthly**:
  - Verify certificate validity
  - Test backup and restore procedures
  - Review and rotate access logs
- **Quarterly**:
  - Update Rust dependencies
  - Security audit with `cargo audit`
  - Review and test disaster recovery plan

## Support and Monitoring

### Health Check Endpoint

`GET /health` (and `HEAD`) answers `200 ok` only while the session store
(Redis, or the in-memory store without `REDIS_URL`) takes a write and reads
it back; otherwise `503 session store unavailable`. Every sign-in writes its
ceremony there first, so a store that refuses writes (a full disk under
Redis, an ACL change) fails every sign-in. One probe answers all requests
for 5 seconds, so frequent checks cost the store little. The probe key is
`authnz:eph:health:probe-<random>`, one per process (`SET` with `EX`, then
`GET`): a Redis ACL must allow it, or `/health` stays 503.

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://identity.example/health
```

A check of the sign-in start itself (`GET /authenticate`, expecting 200)
covers the same path from outside.

### Monitoring Tools

Consider integrating:
- **Prometheus** + **Grafana**: Metrics and dashboards
- **Loki**: Log aggregation
- **Alertmanager**: Alert notifications for certificate expiration, service downtime

### Contact

For issues or questions:
- GitHub: https://github.com/arkavo/authnz-rs
- Documentation: See CLAUDE.md and README.md

---

**Last Updated**: 2025-11-11
