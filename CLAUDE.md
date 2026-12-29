# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

WebAuthn-based authentication and authorization service built with Rust, Axum, and DynamoDB. The system provides passwordless authentication using FIDO2/WebAuthn passkeys, **CWT (COSE_Sign1, ES256) tokens for Arkavo-issued credentials, JWT for OIDC `id_token`**, and decentralized identity (DID) support.

**Protocol Support**: HTTP/1.1, HTTP/2 with TLS 1.3, and HTTP/3 (QUIC) when built with `--features http3`.
HTTP/2 and HTTP/3 accept request header lists up to 128 KiB (`MAX_REQUEST_HEADER_LIST_BYTES`,
`main.rs` `connection_builder`, both TCP listeners); hyper's 16 KiB default
refused a patron's passkey CWT past about 37 active Patreon memberships
(about 400 bytes each); a larger list gets 431. 128 KiB holds the largest
ML-DSA-87 person token (65,536 characters) with a DeviceCheck token and a
post-quantum DPoP proof (#208). Keep it at or above the largest token
identity mints.

## Development Commands

Local key generation and DynamoDB table setup: the `local-dev-setup` skill.

### Running the Server

```bash
export SIGN_KEY_PATH=/path/to/signkey.pem
export ENCODING_KEY_PATH=/path/to/encodekey.pem
export DECODING_KEY_PATH=/path/to/decodekey.pem
export AGENT_TOKEN_AUDIENCES=https://platform.arkavo.net
cargo run   # HTTP on :8080; set TLS_CERT_PATH + TLS_KEY_PATH for HTTPS
```

Production runs from `production/start.sh` (the authoritative env for
identity.arkavo.net) via `production/build.sh`; see
[docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md).

### Configuration Reference

All configuration is via environment variables. Only the four above are
required at boot (the three key paths not under `TOKEN_SIGNER=kms`); everything else is optional and its feature is disabled
when unset.

| Variable | Purpose |
|---|---|
| `SIGN_KEY_PATH`, `ENCODING_KEY_PATH`, `DECODING_KEY_PATH` | EC P-256 keys (attestation envelope; CWT/JWT sign + verify). Encode/decode must be the same key pair or boot fails. Required unless `TOKEN_SIGNER=kms`, which reads none of them. |
| `VERIFY_ONLY_KEY_PATHS` | Comma-separated SPKI PEM paths of extra P-256 public keys that verify but never sign: the next key, published before a rotation, or a retired one, kept while its tokens and attestations must verify (#107). Published in `cose-keys` and `jwks.json` after the current key. A key equal to the current one, a duplicate, or a file that does not parse fails startup. Runbook: [docs/key-rotation.md](docs/key-rotation.md). |
| `TOKEN_SIGNER`, `TOKEN_SIGNER_KMS_KEY_ARN`, `MLDSA_CANARY_ACCOUNTS`, `MLDSA_CANARY_CLIENT_IDS` | The ML-DSA-87 KMS token key (#208, `token_signer.rs`). `TOKEN_SIGNER` is `pem` (default) or `kms`. **`kms` is the switch (Phase 2, a hard cutover):** the KMS key signs every token, the id_token (a JWS, `alg` `ML-DSA-87`) and the registration envelope included, and is the only key in `cose-keys` and `jwks.json` (an AKP JWK), so no ES256 token verifies; the three PEM key paths are not read, and `VERIFY_ONLY_KEY_PATHS`, a canary list, a key that cannot be read or a failed self-test fails startup. Back in `pem` mode with the ARN still set, the ML-DSA-87 tokens minted meanwhile still verify. Every token has a size ceiling (`token_signer::MAX_*_TOKEN_CHARS`, the wire contract's: person tokens 65,536 characters, the DeviceCheck token too since it carries the person claims, agent 12,288, others 8,192): a person token over it leaves out Patreon memberships from the end (warn log), any other is not minted. With the key's ARN set in `pem` mode, identity publishes the key verify-only in `cose-keys` (never `jwks.json`), runs a self-test signature at startup and signs only the canary's tokens with it: the listed account UUIDs (every token of that account, id_tokens and pseudonymous activity tokens excepted) and OIDC client ids (their service tokens). **A canary's token is never ES256**: a key that cannot be read at startup logs an error and is read again in the background (5 s, doubling to 5 min) until it answers, then published at once and signing 11 minutes later, once verifiers have fetched it. Until then every canary mint fails, as a failed KMS signature fails its own, and so does every request carrying an ML-DSA-87 token identity holds no key for, all with 503 and `Retry-After`, never 401. Publish the key one deploy before listing any canary, so verifiers have cached it first. A malformed entry, a list without the ARN, or a client id that is no registered client fails startup. Empty lists ⇒ no canary. |
| `AGENT_TOKEN_AUDIENCES` | **Required.** Comma-separated `aud` for agent CWTs from `POST /agents/token`. Use the audience your verifier checks (normally `OIDC_PLATFORM_AUDIENCE`). **Every agent token carries the whole list**: there is no per-request audience, so adding a verifier (the market's request API wants `https://market.arkavo.com`) makes every agent token valid there too. Each verifier must therefore require its own entitlement and proof of possession. |
| `AGENT_AUTHORIZED_ACTORS`, `AGENT_TOKEN_MINUTES` | Optional `act` claim and agent CWT lifetime (clamped to 15). |
| `ADMIN_CLIENT_IDS` | OIDC client_ids (service CWT `sub` = `client:<id>`) allowed on `PUT /admin/users/:id/entitlements` and `GET /entities/:id`. Empty ⇒ 403. |
| `ENTITY_CLIENT_IDS` | client_ids whose service CWTs may call `GET /entities/:id` only (read-only; production: `opentdf-platform`, the platform ERS's live Patreon source). `ADMIN_CLIENT_IDS` are accepted there too. Never put a resolver on the admin list: that also grants `PUT` entitlements. |
| `AGENT_DELEGATE_CLIENT_IDS` | OIDC client_ids that may request the `agents:delegate` scope, and whose access tokens `POST /agents/authorize` (and quarantine, recover and appraisal) accept as `Authorization: Bearer` (production: `arkavo-edge`). Empty ⇒ the scope is refused for every client. |
| `AGENT_STATUS_CLIENT_IDS` | client_ids whose service CWTs may call `GET /agents/:did/status` (intended for the platform entity resolver's `agent_status` client). Empty ⇒ 403, and the platform withholds every agent's entitlements. |
| `AGENT_OWNER_APPRAISAL_TTL_SECONDS`, `AGENT_GUARDIAN_APPRAISAL_MAX_SECONDS` | Appraisal lifetimes: owner default 43200 (12 h), at most 86400; Guardian default and maximum 900. Out of range fails startup. |
| `AGENT_OWNER_PROOF` | `enforce` (default since 0.61.1) or `log`; anything else fails startup, which prints the mode. What `POST /agents/authorize` does when the agent's key has not agreed to the owner (`agent_owner.rs`, contract v3). `log` writes the delegation and logs it at warn under `authnz_rs::agent`; `enforce` writes a claim that waits for the agent's `POST /agents/confirm`. A `proof` that is sent is checked in both; renewing a delegation in force needs none. An upgrade without the variable switches to `enforce`, where agent builds that send no agreement get 403 after a new authorize; `log` must be set explicitly and accepts an agent without its agreement, so not in production. |
| `MODERATION_CLIENT_IDS` | client_ids whose service CWTs may set, lift and read publishing suspensions (`PUT`/`DELETE`/`GET /admin/users/:id/publishing-suspension`). Empty ⇒ 403. See `docs/creator-publishing-entitlement.md`. |
| `MODERATOR_ADMIN_CLIENT_IDS` | client_ids whose service CWTs may grant, remove and read the `moderator` role (`PUT`/`DELETE`/`GET /admin/users/:id/moderator`; #182). An operator action: the secret stays on the identity host, and an id also on `MODERATION_CLIENT_IDS` fails startup. Empty ⇒ 403. See `docs/moderator-role.md`. |
| `PUBLISHING_APPROVAL_CLIENT_IDS` | client_ids whose service CWTs may approve, revoke and read an account's publishing approval (`PUT`/`DELETE`/`GET /admin/users/:id/publishing-approval`) and resolve a handle (`GET /admin/handles/:handle`), 0.67.0. An approval is a fourth source of the derived creator-publishing entitlement, behind the suspension; the token never says which source. May list the moderation client (0.68.0, owner decision 2026-12-26: whoever can block publishing also grants it; the suspension still wins), an operator's own client, or both; `scripts/publishing-approval.py` drives the routes from the identity host. Empty ⇒ 403, and recorded approvals grant nothing. See `docs/creator-publishing-entitlement.md`. |
| `OWNER_KAS_RELAY_CLIENT_IDS` | client_ids whose service CWTs may read owner-KAS routes and remove unregistered push tokens (`GET /owner-kas/routes/:id/relay`, `DELETE …/relay/push`; #148). Production: `owner-kas-relay`, the relay's (arkavo-rs) own client, never `arks-media`. Empty ⇒ 403 (startup warns). |
| `ACTIVITY_OWNER_CLIENT_IDS` | client_ids whose service CWTs may ask for an account's activity-log pseudonym (`POST /activity/owner`; #172): the KASes. Empty ⇒ 403. Needs `PATREON_KMS_KEY_ID`, else 503. |
| `MODERATOR_PUSH_CLIENT_IDS` | client_ids whose service CWTs may read and prune moderators' report-alert phones (`GET`/`DELETE /moderators/push`; 0.59.0, `docs/moderator-push.md`). Production: `owner-kas-relay`, its own grant beside `OWNER_KAS_RELAY_CLIENT_IDS`, never `arks-media`. Empty ⇒ 403 (startup warns). |
| `DEVICE_KEY_CLIENT_IDS` | client_ids whose service CWTs may call `GET /device-keys/:key_id` (production: `arks-media`): an App Attest key's public key, app, environment, Mac-check flag and build category, never the account (`docs/device-keys.md`). Limited per client (600 a minute), never per peer. Empty ⇒ 403 (startup warns). |
| `PATREON_PUBLISHER_CAMPAIGN_ID`, `PATREON_PUBLISHER_TIER_IDS` | Arkavo's own Patreon campaign id and the comma-separated Patreon **tier IDs** (not titles) that grant the derived creator-publishing entitlement `https://patreon.arkavo.com/attr/arkavo-creator/value/publish`. Both required; either unset/empty ⇒ never granted. State logged once at startup. |
| `APP_STORE_BUNDLE_ID`, `APP_STORE_APP_APPLE_ID`, `APP_STORE_PUBLISH_PRODUCT_IDS` | App Store Creator Membership. Bundle id (`com.arkavo.ArkavoCreator`), the app's numeric Apple ID (required on Production notifications) and the comma-separated auto-renewable product ids that grant the derived creator-publishing entitlement. This is the first (untagged) app; all three are required for it. With no usable app at all (this one or a tagged one, below) the feature is off (startup log line) and `POST /app-store/transactions` / `/app-store/notifications` answer 503. No new table. |
| `APP_STORE_<TAG>_BUNDLE_ID`, `_APP_APPLE_ID`, `_PUBLISH_PRODUCT_IDS`, `_ONLINE_PLAY_PRODUCT_IDS`, `_CREATOR_ACCESS_PRODUCT_PREFIX`, `_ENVIRONMENTS`; `APP_STORE_ONLINE_PLAY_PRODUCT_IDS`, `APP_STORE_CREATOR_ACCESS_PRODUCT_PREFIX` | Further App Store apps, one per operator-chosen `<TAG>` (never in a token), each with the untagged variables' meaning for its own bundle. **A product grants exactly one entitlement**: a `_PUBLISH_PRODUCT_IDS` product grants creator publishing, an `_ONLINE_PLAY_PRODUCT_IDS` product grants `https://arkavo.net/attr/network/value/online-play` (the Game Pass) and nothing else, and a product `<_CREATOR_ACCESS_PRODUCT_PREFIX><creator uuid>` (auto-renewable, one per creator, created by hand in App Store Connect) is a subscription to that creator (#189), which grants no entitlement: identity records it and answers the platform's lookup. An app needs its bundle id, Apple ID and at least one product or the prefix. A prefix that is not 1–64 product-id characters or starts a listed product skips the app; two apps whose prefixes or products could share an id are both skipped. A tagged app that is incomplete, repeats a bundle id or product id of the untagged app, or lists a product in both lists is skipped (error log); two tagged apps that share a bundle id or product id are both skipped. The other apps stay on. The untagged `APP_STORE_ONLINE_PLAY_PRODUCT_IDS` adds online-play products to the untagged app. |
| `APP_STORE_ENVIRONMENTS` | Comma-separated, default `Production,Sandbox`; only those two values are accepted. Sandbox is accepted on prod by owner decision (App Review buys there); every Sandbox grant is logged with `env=Sandbox`. `Xcode` and `LocalTesting` are always refused. |
| `MARKET_ISSUER`, `MARKET_CLAIM_KEYS_PATH`, `MARKET_ACCEPT_TEST_MODE` | market.arkavo.com lifetime membership (#141, `market.rs`). `MARKET_ISSUER` (`https://market.arkavo.com`) is the claims' `iss` and the base of `<issuer>/claim/<checkoutSessionId>`. `MARKET_CLAIM_KEYS_PATH` is a JWK Set file of the **pinned** P-256 claim keys; each `kid` must be its RFC 7638 thumbprint. The market's `/.well-known/jwks.json` is a rotation channel to read, never a trust anchor. The expected `aud` is `OIDC_ISSUER`. `MARKET_ACCEPT_TEST_MODE=true` accepts Stripe test-mode claims (default off). The first two are required; either unset ⇒ off (startup log line) and `POST /market/link` answers 503. A set but unusable value also leaves it off (warn). |
| `MARKET_LOOKUP_TOKEN` | The secret identity sends the market as `Authorization: Bearer` on `GET <MARKET_ISSUER>/subscriptions/<account uuid>`: the Game Pass's prepaid terms (#151), and since 0.71.0 a lifetime membership the market recorded for the account, which grants creator publishing and online play like a linked one. A `409 {"error":"unconfirmed"}` is one account's failure (its publishing unknown, `/entities` 503), never an outage. The same value as the market's `IDENTITY_LOOKUP_TOKEN`: at least 32 printable ASCII characters, no spaces. Needs `MARKET_ISSUER` and `MARKET_CLAIM_KEYS_PATH`. Unset ⇒ no lookup (startup log line); set but unusable ⇒ no lookup (warn, the value is never logged). **Setting it turns the lookup on for every human mint.** Rotate both sides together. Never log it. |
| `MARKET_DELETION_TOKEN` | The secret identity sends the market as `Authorization: Bearer` on `DELETE <MARKET_ISSUER>/subscriptions/<account uuid>`, which tells it an account is deleted so it removes its Game Pass record (owner decision 2026-12-24, `market/deletion.rs`). The same value as the market's deletion token and never `MARKET_LOOKUP_TOKEN`'s (an equal value leaves the signal off, error log); at least 32 printable ASCII characters, no spaces. Needs `MARKET_ISSUER` and `MARKET_CLAIM_KEYS_PATH`. Unset ⇒ off (startup log line). First try 20 minutes after the deletion, then a minute doubling to an hour, giving up with an error after 7 days; the outcome is the tombstone's `market_signal`. Calls start at most four a second, and a `429` holds them all for its `Retry-After`. **Set it only once the market's `DELETE` is live**: before, the market answers 405 and every deletion is retried until abandoned. Never log it. |
| `MARKET_ACCOUNT_TOKEN` | The secret the market sends identity as `Authorization: Bearer` on `GET /market/accounts/:handle` (0.71.0, `market/account.rs`), which turns the handle a buyer types before checkout into its account id, so the market can record the purchase for that account and answer the lookup above. At least 32 printable ASCII characters, no spaces, never the value of `MARKET_LOOKUP_TOKEN` or `MARKET_DELETION_TOKEN` (an equal value leaves it off, error log). Needs `MARKET_ISSUER` and `MARKET_CLAIM_KEYS_PATH`. Unset ⇒ the route answers 503. `200 {"account_id"}` only for a live account the handle names; `404` for anything else, never sooner than a fixed minimum time. At most 1,200 answers a minute in all (429 with `Retry-After`; the market keeps buyers' checks to 300). A storage fault is 503, never 404. Never log it. |
| `GAME_TOKEN_AUDIENCES`, `GAME_TOKEN_SECONDS` | Game-server tokens (#151, `game.rs`). `GAME_TOKEN_AUDIENCES` is the comma-separated `aud` values `POST /game/token` may mint for, one per game server (production: `https://game.arkavo.net`); the client names one. Unset ⇒ off (startup log line) and the route answers 503. A value that is `arkavo`, `OIDC_PLATFORM_AUDIENCE`, an OIDC client id or an `AGENT_TOKEN_AUDIENCES` member, starts with `arkavo:` or `owner-kas:`, or is not 1–128 printable ASCII characters without space or comma fails startup: the audience is the only thing that keeps a game token out of a verifier that ignores the content type (the OpenTDF platform's does). `GAME_TOKEN_SECONDS` is the lifetime, default 900, 60 to 3600; out of range fails startup. |
| `RESERVED_USERNAME_WORDS`, `RESERVED_USERNAME_SUBSTRINGS` | Usernames the operator reserves (`reserved_names.rs`, owner decision 2026-12-08), comma-separated, each 1 to 63 lowercase ASCII letters and digits (anything else fails startup). A word is refused as a whole username or a whole hyphen-separated part of one; a substring anywhere, hyphens removed. Both compare after folding look-alikes (`0`→`o`, `1`/`i`→`l`, then `rn`→`m`). Refused only for a name no account with a passkey holds: an existing account keeps its name. Answer: `reserved` from `GET /register/available/:username`, 403 `Username is reserved` from the start, before the ticket. The lists are operator config, never committed (no branding). Unset ⇒ none. |
| `USER_DEFAULT_ENTITLEMENTS` | Override the default entitlement FQNs written to new user rows. May not contain the creator-publishing FQN (derived only). |
| `ACTIVITY_TOKEN_AUDIENCES` | Comma-separated `aud` values `POST /activity/tokens` may mint for (#172): `activity:service` for the activity service, `activity:kas` for the KAS that opens log entries. Unset ⇒ 503. Needs `PATREON_KMS_KEY_ID`, else 503. Checked at startup like `GAME_TOKEN_AUDIENCES`, and against it. |
| `PORT`, `BIND_ADDRESS` | Defaults `8080`, `0.0.0.0`. |
| `LISTEN_FDS` | Set by `authnz-launch`, not by hand: `2` means the TCP and UDP sockets for `BIND_ADDRESS:PORT` are already open on descriptors 3 and 4 (`listeners.rs`). Any mismatch fails startup. Lets the server run as its own user on a port below 1024. |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | PEM chain + key. Setting either enables HTTPS. |
| `ENABLE_HTTP3` | QUIC listener on UDP/`PORT` (binary built with `--features http3`, TLS required). |
| `DYNAMODB_*_TABLE` | `CREDENTIALS`, `HANDLES`, `DEVICE_BINDINGS`, `IDENTITY_LINKS`, `PATREON_TOKENS`, `AGENT_DELEGATIONS`, `DEVICE_ATTEST_KEYS`, `GUARDIANS`. Default to the unprefixed table names in the DynamoDB Schema section. |
| `AWS_REGION`, `AWS_ENDPOINT_URL_DYNAMODB` | Standard AWS SDK settings (`load_defaults`); the endpoint override points at local DynamoDB. |
| `REDIS_URL` | Patreon snapshots, OIDC codes and refresh tokens, and short-lived ceremony state; in-memory fallback when unset. A set value that does not parse fails startup, and the value is never logged (it may hold a password). |
| `OIDC_ISSUER` | Issuer URL in tokens and the discovery doc. Required to act as an OIDC IdP. |
| `OIDC_CLIENT_<TAG>_ID`, `_REDIRECT_URIS`, `_SECRET` | One relying party per tag. `<TAG>` is operator-chosen and never appears in tokens. Omit `_SECRET` for public PKCE-S256 clients. A client_id of `arkavo` (the passkey CWT audience) fails startup. `_REDIRECT_URIS` is exact-match and required even for `client_credentials` service clients (use a dummy URI). Users sign in at `/oauth/authorize` with a passkey only (0.48.0). See `docs/pep-service-clients.md`. |
| `OIDC_PLATFORM_AUDIENCE` | Extra `aud` appended to every OIDC access token so any RP's token passes the OpenTDF platform's single-audience check. Also the only `resource` value (besides the client id) accepted under RFC 8707. `arkavo` (the passkey CWT audience) fails startup. |
| `APPLE_CLIENT_ID` | Comma-separated iOS bundle ids / web Service IDs whose id_tokens are accepted. |
| `APPLE_TEAM_ID`, `APPLE_SIWA_KEY_ID`, `APPLE_SIWA_PRIVATE_KEY_PATH` (or `APPLE_SIWA_PRIVATE_KEY`, the PEM itself; not both) | Sign in with Apple token revocation (TN3194, `apple_tokens.rs`). The team's Sign in with Apple key signs the ES256 client secret for Apple's `/auth/token` and `/auth/revoke`. Needs `PATREON_KMS_KEY_ID` too: the refresh tokens are sealed with the Patreon KMS sealer. All set ⇒ `POST /oauth/apple/link` requires `authorization_code` and account deletion revokes the stored tokens. Otherwise links are stored without a token, as before (startup warns; logs an error when the key is set but invalid, or the sealer is missing). The token is stored on the `identity_links` row; no table of its own. |
| `PATREON_CLIENT_<TAG>_ID`, `_SECRET`, `_REDIRECT_URIS`; `PATREON_KMS_KEY_ID` | One Patreon OAuth client per tag (legacy untagged `PATREON_CLIENT_ID/_SECRET/_REDIRECT_URIS` still works). A redirect URI may belong to one client only. Any malformed registration or missing KMS key disables Patreon entirely (link and unlink endpoints ⇒ 503). |
| `APP_ATTEST_APP_ID` | **Comma-separated set** of hex SHA-256 of `<TeamID>.<BundleID>`, one per app that registers users. An attestation is accepted when its `rpIdHash` matches any member; a single value is a one-element set. When non-empty, `POST /device-check/attest` enforces the match. Unset ⇒ recorded but not enforced (warns). **Mandatory on the registration-gate path and both age-range routes**, where unset fails closed (age range: 503). |
| `APP_ATTEST_KEY_POLICY` | `log` (default) or `enforce`; anything else fails startup. On every attestation identity reads the credCert's system name and, for `macosx`, compares Apple's Mac key-policy extension (`app_attest_policy.rs`); a Mac key with Apple's exact value is bound with `key_policy_verified`. `log` refuses nothing and logs each result at info under `authnz_rs::app_attest_policy` (name it in `RUST_LOG` where info is not logged); `enforce` refuses a Mac key without the value, a missing or unknown system and malformed authData, on registration too. |
| `GEOIP_MMDB_PATH` | Optional local MaxMind DB (`.mmdb`) path for server-side IP geolocation (`geo.rs`). Resolves the socket peer IP (`ConnectInfo<SocketAddr>`, never `X-Forwarded-For`) at passkey auth CWT mint and renewal time into an ML-KEM-1024 TDF-CBOR location envelope referenced by `arkavo_facts_id`. Requires `FACTS_KAS_*` (setting `GEOIP_MMDB_PATH` alone fails startup). Unset/empty ⇒ disabled. A set path that cannot be opened or parsed, or an ASN database, fails startup; another type that names neither country nor city warns. |
| `FACTS_KAS_URL`, `FACTS_KAS_MLKEM_PUBLIC_KEY_PATH`, `FACTS_KAS_MLKEM_KID`, `FACTS_POLICY_ATTRIBUTE` | Optional ML-KEM-1024 TDF-CBOR encryption for personal subject facts (`facts.rs`, `age_range.rs`). Encrypts `age_range` (stored verbatim on `session#<id>`) and `location` to `opentdf-platform`'s KAS key and serves encrypted bundles at `GET /facts/:facts_id` (gated by `ENTITY_CLIENT_IDS`/`ADMIN_CLIENT_IDS`). All three required vars unset ⇒ disabled (both age-range routes ⇒ 503); partially set, invalid key or a `FACTS_POLICY_ATTRIBUTE` that is not an attribute value FQN ⇒ fails startup. `FACTS_POLICY_ATTRIBUTE` defaults to `https://arkavo.net/attr/subject-facts/value/read`. See `docs/age-range-and-location.md`. |
| `WEBVH_SIGN_KEY_PATH` | Ed25519 key file for did:webvh minting and handle-binding updates (`--features webvh`). Unset ⇒ no new signed entries; existing logs still resolve. See `docs/did-handle-binding.md`. |
| `SITE_ASSETS_DIR` | Directory holding the operator's home page and site icons (`index.html`, `apple-touch-icon.png`, `favicon-32x32.png`, `favicon.ico`), served at `/` and the icon paths (`site.rs`, #138). Read once at boot. Unset ⇒ those paths answer 404. A directory that cannot be read, or holds none of the files, fails startup. |

## Architecture

Per-module detail lives in path-scoped rule files under `.claude/rules/`,
loaded when a matching file is read. Wire contracts live in `docs/`; a
contract changes only with the teams that build against it.

| Area | Source | Rules | Contract |
|---|---|---|---|
| Passkey registration and sign-in, credential algorithms | `authn.rs`, `credential_key.rs` | `authn.md` | |
| OIDC provider, OAuth bounce | `oidc.rs`, `main.rs` | `oidc.md` | `docs/pep-service-clients.md` |
| Apple sign-in (link-only) | `apple_signin.rs`, `apple_tokens.rs`, `identity.rs` | `federated-signin.md` | |
| Patreon link and snapshot | `patreon.rs` | `patreon.md` | |
| Agent delegation, the key's agreement, trust state, Guardians | `agent.rs`, `agent_owner.rs`, `agent_state.rs`, `guardian.rs` | `agents.md` | `docs/agent-credentials-contract.md` |
| App Attest / DeviceCheck | `device_check.rs`, `app_attest_policy.rs`, `device_keys.rs` | `device-check.md` | `docs/app-attest-preflight-contract.md`, `docs/device-keys.md` |
| Creator subscriptions (a viewer subscribes to a creator) | `creator_access.rs`, `app_store.rs` | `entitlements.md` | `docs/creator-access-purchase.md` |
| Derived entitlements, App Store, market, publishing approval, entity view | `publishing.rs`, `publishing_approval.rs`, `app_store.rs`, `market.rs`, `market/`, `entities.rs`, `entitlements.rs` | `entitlements.md` | `docs/creator-publishing-entitlement.md`, `docs/online-play-entitlement.md` |
| Moderator role, moderators' alert phones | `moderator.rs`, `db/moderator.rs`, `moderator_push.rs`, `db/moderator_push.rs` | `entitlements.md` | `docs/moderator-role.md`, `docs/moderator-push.md` |
| Purpose-token core (owner-KAS, game, activity) | `mint.rs`, `purpose_token.rs` | `purpose-tokens.md` | |
| Owner KAS token and routes | `owner_kas*.rs` | `owner-kas.md` | `docs/owner-kas-token.md`, `docs/owner-kas-routes.md` |
| Activity-log pseudonyms and tokens | `activity.rs`, `activity_token.rs` | `activity.md` | `docs/activity-pseudonyms.md` |
| Game-server token and game sessions | `game.rs`, `game_token.rs` | `game.md` | `docs/game-token.md` |
| Passkey sessions, credential attestations | `session.rs`, `passkeys.rs`, `credential_attestation.rs` | `sessions-passkeys.md` | `docs/session-renewal.md`, `docs/passkey-credential-attestation.md` |
| Account deletion | `account.rs`, `db/account.rs` | `account-deletion.md` | `docs/account-deletion.md`, `docs/account-deletion-lookup.md` |
| DynamoDB tables and rows | `db.rs`, `db/` | `dynamodb-schema.md` | |
| Operator home page and icons | `site.rs` | `site.md` | |
| Health check (session-store probe) | `health.rs` | `health.md` | |
| Server edge: connection, time, size and rate limits, response headers | `edge.rs`, `main.rs` | | |
| did:webvh passports, handle bindings | `webvh.rs` | `webvh.md` | `docs/did-handle-binding.md` |

Before changing a module, read its rule file even if the tool did not load
it. When a change adds a rule, put it in that file, not here; this file
holds only what applies across modules.

### Rules that apply everywhere

- **Accounts are created by passkey registration alone.** Apple sign-in
  reaches an account only through its `identity_links` row and never
  provisions one. `/oauth/authorize` accepts a passkey only.
- **The handle is permanent and never issued twice; the username is a
  changeable label.** Read `UserCredentials::handle`, never re-derive it.
- **Every write to a `credentials` row carries `LIVE_ROW`**
  (`attribute_exists(user_id) AND attribute_not_exists(deleted_at)`).
- **Tokens outlive the account, so every path that trusts a token re-checks
  the row** (`DynamoDBStore::is_account_live` / `get_user_by_id`). A new
  token-accepting path must do the same.
- **A "recent passkey assertion" check reads `cwt::passkey_assertion_time`**
  (`auth_time`, else `iat`), never `iat` alone: a renewed token must not
  pass for a fresh sign-in.
- **The ~99-year registration token is not a sign-in.** A route that acts
  for a signed-in person verifies its token with
  `authn::verify_passkey_sign_in` (or `agent::verify_passkey_auth_token`),
  never `verify_inbound_account_token` alone. Only `POST /session` and
  passkey enrollment take the registration token, within 300 s of
  registration.
- **`cwt::verify` refuses any protected content type and any `typ` claim.**
  Every purpose token (owner-KAS, game, activity, credential attestation) is typed so
  it can never pass as a sign-in token. Keep any new verifier refusing
  typed CWTs, and make any new purpose token a `purpose_token::Profile`,
  with an audience no untyped token carries.
- **A device or agent key signs only messages that start with a fixed
  context line**, one context per purpose.
- **Derived-only entitlements are never stored or delegated**: the whole
  `https://patreon.arkavo.com/` namespace, the creator attribute,
  `https://arkavo.net/attr/network/` and
  `https://arkavo.net/attr/log-reader/` are derived, never stored
  (`constants::is_derived_only`). Online play rides only in tokens that
  expire within an hour. `https://arkavo.net/attr/purchase/` is never
  stored or emitted (`constants::is_never_stored`): the platform grants it
  after asking `GET /accounts/:buyer/purchases/:creator` (#189). Nor is
  `https://arkavo.net/attr/official/` (#191): the platform grants it from
  its own source, and identity never mints it.
- **The `moderator` role rides only person tokens that expire within an
  hour** (passkey auth, its renewal, OIDC access and id tokens), read from
  the `credentials` row at each mint. Never a registration, DeviceCheck or
  agent token, and never granted except by `MODERATOR_ADMIN_CLIENT_IDS`.
- **Identity only entitles; it holds no purchase policy.** The market
  entitlements (`…/market/value/request`, `…/market/value/pay`) let an
  agent ask or attempt. What may be bought, for how much and how often is
  the market's, never stored, signed into a token or enforced here (owner
  decision 2026-11-10).
- **Rows that are an identity are retired or revoked, never deleted**:
  handles, passkey index rows, owner-KAS routes, agent delegations,
  Guardians.
- **No new DynamoDB table for 1:1 data**: it goes on the existing row.
- **Edge limits live in `edge.rs`.** A new unauthenticated route that
  makes the server hold state or sign joins a per-peer rate-limit group; a
  route that needs a body over 64 KiB sets its own `DefaultBodyLimit`. The
  peer is the socket address, never `X-Forwarded-For`.
- **Never log a bearer secret**: a market checkout session id
  (`SessionId::log_ref`), `MARKET_LOOKUP_TOKEN`, `MARKET_DELETION_TOKEN`, tokens. Never log an
  activity-log pseudonym either: beside an account it is the link that
  deleting the account must erase.
- **No log line carries a client address** (0.61.2). The Patreon and Apple
  link and unlink audit lines used to print the socket address beside the
  account, and the rate limiter's refusals and the connection debug lines
  printed it alone; nothing read it. The address is used only for limits
  and the sign-in country (`geo.rs`), never written.
- **Text a caller chose goes into a log line only through
  `edge::loggable`** (escaped, cut), and a 5xx body never carries a storage
  or session error's text: log it, answer a fixed string.
- **A mint reads the `credentials` row once**, with
  `DynamoDBStore::get_user_for_mint`, which carries what the derived
  entitlements need.
- **authnz-rs carries no branding.** Any organization can deploy it; logos
  and page text come from operator files, never from the repository.
- **Test keys, claims and fixtures are generated in test setup**, never
  committed.
- **Every fix or feature bumps `Cargo.toml`'s version in the same commit**
  (patch for a fix, minor for a feature).

### Security Architecture

**Token Strategy**:
- **Arkavo-issued tokens** (registration, auth, DeviceCheck assertion, OIDC access_token):
  - **Format**: CWT (CBOR Web Token, RFC 8392) using COSE_Sign1 + ES256
    (ML-DSA-87 for a canary, and for every token under `TOKEN_SIGNER=kms`).
  - **Inbound JWT is rejected** on all Arkavo authentication paths (hard cutover — no dual-format support).
  - **Validation**: exp/iat enforced with ±60s skew. Algorithm restricted to ES256.
- **OIDC `id_token`**: JWT (ES256; ML-DSA-87 under `TOKEN_SIGNER=kms`,
  `TokenSigners::mint_jwt`). Required by OIDC Core spec.
- **Apple `id_token`** (inbound): JWT validation against Apple's JWKS.
- **Key advertisement**:
  - `/.well-known/jwks.json` — JWKS for `id_token` verifiers (OIDC RPs).
  - `/.well-known/cose-keys` — COSE_Key Set for CWT verifiers (OpenTDF, native).
  - Same `kid` (RFC 7638 thumbprint) in both formats — JWKS advertises the base64url-encoded form; COSE_Key uses raw 32-byte hash.
  - Both list the **key set** (`keys::KeySet`): the current signing key first,
    then every `VERIFY_ONLY_KEY_PATHS` key. Every inbound CWT is verified by
    looking up its protected-header `kid` in the set (`cwt::verify`); an
    absent or unknown `kid` is `CwtError::UnknownKey`. Only the current key
    signs.
- **Discovery doc** (`/.well-known/openid-configuration`) advertises `access_token_format: "application/cwt"` and `cose_keys_uri` for CWT-aware RPs.
- **PoP**: `cnf` claim (RFC 8747) populated bound-at-issuance with the WebAuthn passkey COSE_Key, App Attest key or agent Ed25519 key. authnz-rs never verifies PoP; the platform KAS will enforce it (DPoP) for agent tokens once opentdf-platform P1 lands (a contract v1 consumer).

**WebAuthn Protection**:
- All authentication requires valid WebAuthn ceremony
- Passkeys stored in DynamoDB with user credentials
- Session-based state management prevents replay attacks
- Sessions expire after 10 minutes of inactivity

**Cryptographic Keys**:
- **TLS Keys** (optional, for HTTPS):
  - `TLS_CERT_PATH`: X.509 certificate chain in PEM format (fullchain.pem)
  - `TLS_KEY_PATH`: Private key in PEM format (privkey.pem)
  - If omitted, server runs over unencrypted HTTP
- **WebAuthn/CWT Keys** (required):
  - Signing key: ECDSA P-256 for attestation envelope signatures
  - Encoding/Decoding keys: ES256 for CWT/JWT generation and verification
  - Keys loaded from PEM files specified in environment variables

## Important Constants

When modifying token lifetimes, update these in authn.rs:
- Registration token: `chrono::Duration::weeks(5148)` (~99 years)
- Authentication token: `PASSKEY_SESSION_TOKEN_SECONDS` (3600 s; becomes
  900 s once clients renew, #108). Used only by `mint_auth_token` and the
  session renewal; DeviceCheck keeps `AUTH_TOKEN_HOURS`.
- Session: `SESSION_MAX_SECONDS` (86400) from the passkey assertion, with
  no idle limit (owner decision 2026-12-06, #183): `SESSION_IDLE_SECONDS`
  equals `SESSION_MAX_SECONDS`, so the idle check never ends a session
  before its deadline. Should an idle limit return, the enforced
  `SESSION_IDLE_LIMIT_SECONDS` stays at or above
  `PASSKEY_SESSION_TOKEN_SECONDS` + skew + `SESSION_RENEWAL_GRACE_SECONDS`
  (asserted at compile time), or the renewal an expired token's 401
  prompts is refused as idle.
- Game session: `GAME_SESSION_SECONDS` (2592000, 30 days from the passkey
  assertion, no idle limit). Only the game-token mint may read it.
- Session timeout: `Duration::seconds(600)` (10 minutes)
- App Attest registration ticket: `REG_TICKET_TTL_SECONDS` (600 s, the
  WebAuthn ceremony's lifetime), in `device_check.rs`.
- Passkey enrollment freshness: `ENROLLMENT_TOKEN_MAX_AGE_SECONDS` (300s).
  Must stay below the auth token lifetime — asserted at compile time in
  authn.rs — otherwise "freshly minted" degrades into "not yet expired".
