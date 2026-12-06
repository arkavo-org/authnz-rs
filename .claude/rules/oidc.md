---
paths:
  - "src/oidc.rs"
  - "src/main.rs"
---

# OIDC provider and the OAuth bounce

## oidc.rs: OpenID Connect (OIDC) Provider endpoints

- `/.well-known/openid-configuration`: Discovery document
- `/.well-known/jwks.json`: JWKS (advertises the EC P-256 signing key as a JWK)
- `/oauth/authorize`: Authorization endpoint (code flow with PKCE)
- `/oauth/token`: Token endpoint (issues access_token CWT + id_token JWT, both ES256-signed)
- `/oauth/userinfo`: UserInfo endpoint. Takes only an access token whose
  `aud` names a registered OIDC client (#146); any other identity CWT is 401
- Issues OpenTDF-compatible claims: `iss`, `sub` (always `arkavo:UUID`),
  `aud`, `idp` (`webauthn` for every user token), `arkavo_account_id`,
  `arkavo_roles` (`user`, then `moderator` while the account holds it,
  re-read from the row at the code exchange and every refresh; #182),
  `arkavo_entitlements`
- Authorization codes and refresh tokens use Redis (`GETDEL` single-use) when
  connected, failing closed on Redis write/read errors rather than splitting
  across Redis and local memory; local memory fallback is used only when Redis
  is unconfigured/disconnected.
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
