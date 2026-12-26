---
paths:
  - "src/session.rs"
  - "src/session_tests.rs"
  - "src/db/session.rs"
  - "src/passkeys.rs"
  - "src/passkeys_tests.rs"
  - "src/credential_attestation.rs"
  - "src/db/passkeys.rs"
---

# Passkey sessions and credential attestations

## session.rs: Passkey session renewal (#108)

- A session lets a client renew its passkey auth CWT without a new passkey
  prompt: at most `SESSION_MAX_SECONDS` (24 h) after the passkey assertion,
  with **no idle limit** (owner decision 2026-12-06, #183; 1 h, AAL2, before
  0.52.0). `SESSION_IDLE_SECONDS` equals `SESSION_MAX_SECONDS`, so the idle
  checks (renewal, game session open and mint, age range) never fire before
  the deadline; they stay so an idle limit can return. Should it, the
  enforced `SESSION_IDLE_LIMIT_SECONDS` is never below the last token's
  `exp` + skew + `SESSION_RENEWAL_GRACE_SECONDS`, so the renewal an expired
  token's 401 prompts succeeds. Contract:
  [docs/session-renewal.md](docs/session-renewal.md).
- `POST /session`: an *original* passkey auth CWT (no `auth_time`, assertion
  ≤ `SESSION_OPEN_MAX_AUTH_AGE_SECONDS` = 300 s), or since 0.52.0 the
  registration CWT within the same 300 s of registration (#183: a new
  account needs no second prompt). `opens_a_session` accepts only those two
  lifetimes (≤ 1 h + skew, or exactly the registration lifetime), read
  through `agent::verify_passkey_or_registration_claims`, which no other
  route may call: everywhere else a registration token is not a passkey
  sign-in. Plus a device public key
  (65-byte X9.63 P-256, the client's Secure Enclave key) and its signature
  over the open message. One session per token (`session_id` derives from
  the token's `cti`; 409 on a second open).
- `POST /session/refresh`: the device-key signature over
  `session_id` + the current single-use credential (`<generation>.<secret>`).
  The proof is checked **before** the row is touched, then idle, absolute and
  account liveness, then one conditional `UpdateItem` on the generation and
  hash (and the `age_range_rev` it read) rotates the credential; losing
  only on `age_range_rev` (an age range attached meanwhile) re-mints once
  from the new row. A presented generation below the stored one
  is reuse (RFC 9700): the session is deleted. Re-reads entitlements and the
  publishing suspension (`oidc::arkavo_user_claims`); a suspension does not
  end the session. Every refusal is 401 `{"error":"session_ended","reason"}`.
- `POST /session/signout`: device-key signature; retires the session row in
  place (`retire_session`: sets `ended_at`, removes `credential_hash` and
  `public_key`) so a `session_id` derived from a CWT `cti` can never be
  re-opened while the original token is still within the 300 s window (204,
  idempotent).
- A renewed token carries `arkavo_apple_linked` from the `credentials` row
  it re-reads (`passkey_auth_claims`), so a link or unlink on another Mac
  shows on the next renewal. The same re-read adds or drops the
  `moderator` role (#182).
- **A renewed token carries `auth_time` = the session's assertion time** and
  `exp` ≤ the 24 h deadline. Every "recent passkey assertion" check reads
  `cwt::passkey_assertion_time` (`auth_time` else `iat`): enrollment,
  `oidc::webauthn_auth_time`, `agent::verify_passkey_auth_token` (delegation,
  recovery, account deletion). A new freshness check must use it, never `iat`.
- Rows: `identity_links` `session#<id>`, `provider = session`
  (`db/session.rs`); `expires_at` is written for a future TTL. The deletion
  sweep's link step removes them.
- Signatures are raw r‖s (64 bytes), never DER.
- Besides the session and game contexts, the device key signs
  `arkavo-age-range-v1` (`sessionProof` on `POST /age-range`, `age_range.rs`,
  over the same message as the App Attest assertion), so only the device that
  opened a session attaches an age range to it.

## passkeys.rs: Passkey credential attestations (#104, catalog v2)

- `POST /passkeys/credential-attestation` (passkey auth CWT, body
  `{"credentialId": b64url}`): `{attestation}` = COSE_Sign1 (tag 18, never
  61), ES256 under the CWT kid, protected `content type`
  `application/arkavo-passkey-credential+cbor`, payload a text-keyed map of
  exactly `typ` (`arkavo-passkey-credential`), `iss`, `sub` (bare UUID, as in
  the passkey CWT), `credentialId` (bytes), `publicKey` (COSE_Key kty/crv/x/y
  only), `rpId`, `iat`. **No `exp`.** 404 for a credential the account does
  not hold or that was revoked. Format and verifier in the lib module
  `credential_attestation.rs`; contract
  [docs/passkey-credential-attestation.md](docs/passkey-credential-attestation.md),
  which tdf-iroh-s3, Creator and arkavo-ios verify against: change it only
  with them.
- `cwt::verify` refuses any protected `content type` and any `typ` claim, so
  an attestation never passes as a token. Keep both.
- **The format carries a P-256 point only.** `attestable_coordinates`
  answers 422 `unsupported_key_type` for every other
  `credential_key::CredentialKey` variant. A passkey of another algorithm
  needs a new attestation format agreed with the readers first: released
  ones require exactly the seven payload keys and a P-256 `publicKey`, and
  `MAX_ATTESTATION_BYTES` (4,096) was sized for one.
- **The handle rides protected-header label 15** (RFC 9597 CWT Claims,
  0.55.0): a map with the one text key `arkavo_handle`, the permanent handle
  from the row the route reads, when `attestable_handle` accepts it
  (`<valid username>.arkavo.social`), else omitted (warn). Never in the
  payload: released ArkavoKit readers (0.26.0 on) require exactly the seven
  payload keys and refuse the whole attestation on a duplicate label, an
  indefinite-length item, nesting over 16, bad UTF-8 or a leading U+FEFF, a
  simple value below 32, or over `MAX_ATTESTATION_BYTES` (4,096). Never put a
  changeable value (a display name) here: the attestation has no `exp`.
  `GOLDEN_ATTESTATION_WITH_HANDLE` is pinned by ArkavoKit, as
  `GOLDEN_ATTESTATION` is by tdf-iroh-s3: changing either breaks them.
- `GET /passkeys/credentials/:id/status` (public, `no-store`):
  `{sub, revoked, revokedAt?}`; 404 if never attested **or the account is
  deleted** (a tombstone or no row; 0.61.2), so it never names a deleted
  account. Revoked = the index row's `revoked_at` on a live account, or the
  account no longer holds the credential. `PasskeyStatus::account_deleted`
  carries the deletion to the handler; the row is still read, and kept.
- Index: `identity_links` row `passkey#<b64url id>` (`db/passkeys.rs`),
  written on first attestation, never deleted; the deletion sweep skips it in
  the link deletion and sets `revoked_at` = `deleted_at`. A future passkey
  removal route must revoke the row, not delete it. The signing key must stay
  in `/.well-known/cose-keys` while its attestations should verify.
