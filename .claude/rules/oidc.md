---
paths:
  - "src/oidc.rs"
  - "src/main.rs"
---

# OIDC provider and the OAuth bounce

## oidc.rs: OpenID Connect (OIDC) Provider endpoints

- `/.well-known/openid-configuration`: Discovery document
- `/.well-known/jwks.json`: JWKS (advertises the EC P-256 signing key as a JWK).
  It and the discovery document answer `Cache-Control: public, max-age=600`,
  like `cose-keys` (`PUBLIC_METADATA_CACHE`)
- `/oauth/authorize`: Authorization endpoint (code flow with PKCE)
- `/oauth/token`: Token endpoint (issues access_token CWT + id_token JWT, both ES256-signed;
  both ML-DSA-87 under `TOKEN_SIGNER=kms`, where `jwks.json` holds the AKP key
  alone and discovery's `id_token_signing_alg_values_supported` follows it,
  `OidcConfig::key_documents`)
- `POST /oauth/revoke` (RFC 7009): the client authenticates as at the token
  endpoint; revoking a refresh token ends its whole session. 200 for an
  unknown token or another client's, which stays; 503 when the store is down.
  With `token_type_hint=access_token` such a token is 400
  `unsupported_token_type` (RFC 7009 §2.2.1): 200 would tell the client that
  its access token is revoked, and none can be
- `/oauth/userinfo`: UserInfo endpoint. Takes only an access token whose
  `aud` names a registered OIDC client (#146); any other identity CWT is 401
- Issues OpenTDF-compatible claims: `iss`, `sub` (always `arkavo:UUID`),
  `aud`, `idp` (`webauthn` for every user token), `arkavo_account_id`,
  `arkavo_roles` (`user`, then `moderator` while the account holds it,
  re-read from the row at the code exchange and every refresh; #182),
  `arkavo_entitlements`
- Authorization codes and refresh tokens use Redis (`GETDEL` single-use) when
  connected, failing closed on Redis write/read errors rather than splitting
  across Redis and local memory; local memory is used only when `REDIS_URL`
  is unset. With it set, an unreachable Redis is 503
  `temporarily_unavailable`, for writes too (nothing is kept locally that
  another process would not find), never `invalid_grant`, on which a client
  throws its session away. A code whose refresh session could not be stored
  goes back for a retry. An access token that cannot be signed (an
  ML-DSA-87 canary whose KMS key is down or unread, #208) is the same 503
  `temporarily_unavailable` with `Retry-After`, and its code goes back too.
- **Refresh sessions** (0.60.0, `oidc::RefreshSession`; RFC 9700):
  - One record per session, `authnz:eph:oidc-refresh-session:<id>`, beside
    its current token's `oidc:refresh:<sha256>`: **two keys, however often the
    token rotates**. A token is its session's id (16 bytes), 32 random bytes
    and an HMAC over both by the session's key (16 bytes), so a spent one
    still names its session and proves that the session issued it: only then
    may it end the session. Never add a key per rotation, and never log a
    session id.
  - The session is good while its record exists; ending it deletes the record
    and the current token. A rotation overwrites the record only if it is
    still there (`SET … XX`), so it never revives an ended session.
  - A session lasts `REFRESH_SESSION_MAX_SECONDS` (30 days) from the code
    exchange, however often its token rotates; then `invalid_grant`.
  - The grant is peek → checks → mint → store the new token → read the old
    token and the session again → record the old one as spent → `GETDEL` it →
    record the new one. A failure before the take leaves the old token good,
    a failed take puts it back (`NX`, and only while the session still names
    it as current); a stored token its session does not accept
    (`RefreshSession::accepts`) is refused like a spent one; whoever loses the take gets `invalid_grant`
    and its new token is removed. The second read matters: minting takes
    seconds, and a session written from the first would undo a rotation that
    came between.
  - A spent token used again within `REFRESH_REUSE_GRACE_SECONDS` (60) is
    refused and the session goes on (two processes sharing one token file, a
    retry after a lost reply). Later than that it is theft: the session ends.
  - An account opens at most `REFRESH_SESSIONS_PER_HOUR` (10):
    `/oauth/authorize` with `offline_access` answers 429 `rate_limited` with
    `Retry-After` past that.
  - Tokens from before 0.60.0 name no session; they get one at their next
    refresh, and it counts from `session_created_at`. One whose record has no
    `auth_time` (opened with a registration token) is refused.
- **Redis access** (production's ACL user allows nothing else): commands
  `GET`, `SET` (with `EX`, `NX`, `XX`), `GETDEL`, `DEL`, keys under
  `authnz:`, `oidc:` and `patreon:`. A new command or prefix fails closed
  there: agree it with devsecops first.
  `oidc::tests::a_refresh_session_over_redis` runs against
  `AUTHNZ_TEST_REDIS_URL`.
- Confidential clients authenticate via `client_secret` (HTTP Basic or form
  body; Basic checks raw secret first, then RFC 6749 form-decoded). PKCE (S256)
  is required for public clients and also enforced for confidential clients
  whenever `code_challenge` was sent at `/oauth/authorize`. `redirect_uri` is
  checked against the stored authorization code record on `/oauth/token`.
- **Passkey only** (0.48.0): `/oauth/authorize` signs a user in with the
  WebAuthn-issued Arkavo CWT in `X-Auth-Token`, nothing else. An `idp` other
  than `webauthn`, an `id_token` parameter or an `X-Apple-Id-Token` header is
  refused with `invalid_request` (`only passkey sign-in is supported`) on the
  redirect URI, before any account lookup, even alongside a passkey CWT.
  The ~99-year registration CWT is not a sign-in: `login_required`.
  Apple and Google sign-in here were removed so no token or refresh record
  holds an email address; Google sign-in went entirely.
- The token endpoint refuses any code or refresh record whose `idp` is not
  `webauthn` (`invalid_grant`, `only passkey sign-in is supported`; it stays
  consumed): what 0.47 parked for Apple or Google sessions. A refresh record
  from before `idp` was stored counts as a passkey one only if its subject is
  `arkavo:…` (`idp_from_subject`).
- RFC 8707 `resource` on `/oauth/authorize` and `/oauth/token`: accepted when
  it names the client itself or `OIDC_PLATFORM_AUDIENCE` (both already in
  `aud`); anything else is `invalid_target` (on the client's redirect URI
  from authorize, JSON 400 from token). Omitted ⇒ unchanged behaviour.
- Public clients (no `_SECRET`) without a `code_challenge` are refused at
  authorize (`invalid_request` on the redirect URI), not just at the token
  exchange.
- No token, code or refresh record carries `email`, `email_verified` or
  `name` (0.48.0). Refresh records carry `idp`, `auth_time` and
  `session_created_at`, and live 30 days (`REFRESH_TOKEN_LIFETIME_SECONDS`)
  in Redis. Records 0.47 wrote still decode; their extra fields are dropped.
- A refresh fails `invalid_grant` once the account is deleted.

## OIDC Provider Flow (for OpenTDF and other RPs)

- Relying party (RP) redirects user-agent to `/oauth/authorize?response_type=code&client_id=...&redirect_uri=...&scope=openid&state=...&nonce=...`
- User-agent must already have signed in with a passkey: it presents the
  Arkavo CWT via the `X-Auth-Token` header
- Server resolves the Arkavo account (never provisions one), mints a single-use
  authorization code, redirects back to `redirect_uri` with `code` + `state`
- RP exchanges code at `/oauth/token` (HTTP Basic or form auth; PKCE for
  public clients). Server returns `access_token` (CWT, ES256) + `id_token`
  (JWT, ES256) (both 1h lifetime) with OpenTDF-compatible claims
- RP can call `/oauth/userinfo` with `Authorization: Bearer <access_token>`

## OAuth Integration

- Callback endpoint: `/oauth/:client/:provider`
- Validates client (arkavo, arkavocreator) and provider parameters
- Sanitizes OAuth codes and error messages to prevent injection
- Redirects to app-specific deep links (e.g., `arkavo://oauth/patreon?code=...`)
- Forwards the provider's `state` verbatim on both the code and the error
  redirect (`...?code=<code>&state=<state>`, #129) when it passes
  `validate_oauth_state` (1–100 ASCII alphanumerics, `-`, `_`); a malformed
  `state` bounces as `error=invalid_state` without it, an absent one as
  before. The **client** verifies `state`; the server never does (it holds
  none): a client that posts a bounced code to `POST /oauth/patreon/link`
  without comparing it can be made to link an attacker's Patreon account
