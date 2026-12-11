# Assessment-record token (`POST /device-check/assessment-token`)

authnz-rs#195. Owner decisions of 2026-12-07. arks, ArkavoKit and Creator
build against this document; change it only together with them.

## Why

arks accepts an assessment record only when a genuine Creator install on a
device bound to the account vouches for it. arks does not verify App Attest
itself. Identity does, and mints a short token naming that one record:

- Creator asks identity for a challenge, signs the challenge and the
  record's digest with its App Attest key, and trades the assertion for a
  token;
- the token is typed and its audience is arks's alone, so nothing else
  accepts it;
- it names one account, one key and one record digest, and lasts 300
  seconds.

Identity stores no record. arks keeps the record and never the token.

## Authentication (both routes)

`X-Auth-Token`: a passkey auth CWT, original or renewed, at most an hour
long, for a live account. The registration token, DeviceCheck tokens and
OIDC access tokens are refused (401 `unauthorized`).

## 1. `POST /device-check/assessment-challenge`

```json
{"keyId": "<App Attest key id>"}
```

- `keyId` is the key id as `POST /device-check/attest` bound it: padded
  standard base64 of 32 bytes. Anything else is 400 `invalid_request`, as
  is a body with another member.
- The key must be usable for a record (below), or 403 `device_not_bound`.
  This is checked before a challenge exists, so no assertion is spent on a
  key the token route would refuse.
- Identity stores `{account, keyId}` under 32 random bytes, in Redis
  (`SET NX EX`), for 300 seconds and one use. No cookie is involved. There
  is **no in-memory fallback**: when Redis does not accept the challenge
  the answer is 503 `assessment_tokens_unavailable`, and nothing else on
  the server is affected.

```json
200 {"challenge": "<unpadded base64url, 32 bytes>", "expiresAt": <unix s>}
```

## 2. `POST /device-check/assessment-token`

```json
{"keyId": "<App Attest key id>",
 "challenge": "<from step 1, unpadded base64url>",
 "recordDigest": "<unpadded base64url, 32 bytes>",
 "assertion": "<standard base64 of the CBOR assertion {signature, authenticatorData}>"}
```

### `clientDataHash`

```
clientDataHash = SHA-256( "arkavo-assessment-record-v1\n" ‖ challenge ‖ recordDigest )
```

- The context line is UTF-8 and ends in one line feed. `challenge` and
  `recordDigest` are the 32 raw bytes each, not their text.
- Creator calls `DCAppAttestService.generateAssertion(keyId,
  clientDataHash:)`.
- `recordDigest` is SHA-256 over the record's canonical bytes, as arks's
  intake contract defines them. Identity sees only the 32 bytes.
- The context line keeps this assertion apart from the DeviceCheck sign-in
  assertion, whose client data is a bare challenge string.

### Checks, in order

1. The caller's token (401). The body: every member present, no other,
   `challenge` and `recordDigest` 32 bytes each, `keyId` as above, a
   non-empty `assertion` (400 `invalid_request`). The per-account limit
   (429). **None of these spends the challenge.**
2. The challenge is taken (Redis `GETDEL`), so **any request that reaches
   this step spends it**, whatever follows. It must exist and name this
   account and `keyId`, else 400 `challenge_invalid`. Redis unreachable:
   503.
3. The key is usable for a record, else 403 `device_not_bound`.
4. The assertion: the CBOR parses; nonce = SHA-256(`authenticatorData` ‖
   `clientDataHash`); the ECDSA P-256 signature over the nonce verifies
   with the bound public key; `rpIdHash` is the binding's app id. Else 400
   `assertion_invalid`.
5. The `authenticatorData` counter is above the stored one, and the stored
   counter is advanced by compare-and-set, else 409 `counter_stale`. The
   challenge already stops replay; the counter is Apple's signal of a
   cloned or rolled-back key. So a client makes **one assertion at a time
   per key**: sign-in DeviceCheck assertions and record assertions alike.
6. The token is minted.

```json
200 {"token": "<unpadded base64url>", "expiresAt": <unix s>}
```

### A key usable for a record

- It has a binding, and the binding is the caller's account.
- The binding states the App Attest environment. Bindings written before
  0.25.0 do not: the device attests a **new** key, since a bound key is
  never attested again (below).
- The binding's app is in identity's accepted set (`APP_ATTEST_APP_ID`). A
  key of an app identity no longer accepts is `device_not_bound`, not
  `assertion_invalid`: no new assertion with it can pass.

## Responses (both routes)

Every body is JSON `{"error": "<code>"}`, with `Cache-Control: no-store`.

| Status | `error` | Meaning | Client should |
|---|---|---|---|
| 200 | | Challenge or token. | |
| 400 | `invalid_request` | Malformed body. | Fix the request. |
| 400 | `challenge_invalid` | Challenge missing, expired, used, or issued for another account or key. | Fetch a new challenge and sign again. |
| 400 | `assertion_invalid` | CBOR, signature or `rpIdHash`. | Fetch a new challenge and sign again; if it repeats, the key is broken: a new key. |
| 401 | `unauthorized` | Token missing, invalid, expired or over an hour long; not a passkey auth token; a deleted account. | Sign in or renew. |
| 403 | `device_not_bound` | No usable binding for `keyId` (above). | Attest a new key with `POST /device-check/attest`. |
| 409 | `counter_stale` | Counter not above the stored one, or a concurrent assertion won. | Serialize assertions; a new challenge and a fresh assertion. |
| 429 | `rate_limited` | 30 a minute per account on each route, plus the per-peer edge limit. `Retry-After` set. | Wait. |
| 500 | `server_error` | | Retry later. |
| 503 | `assessment_tokens_unavailable` | Not configured, or Redis unavailable. | Retry later. |

## The token

`token` is base64url (no padding) of CBOR tag 61 (CWT) around a COSE_Sign1:

- **Protected header**: `alg` (1) ES256, `kid` (4) the signing key's id in
  `/.well-known/cose-keys`, `content type` (3)
  **`application/arkavo-assessment+cwt`**. Unprotected header empty;
  external AAD empty. Identity's own verifier refuses any typed CWT, so the
  token never passes as a sign-in token.
- **Payload**: a CBOR map with exactly these keys, in this deterministic
  (RFC 8949 §4.2.1) order:

| Key | Claim | Value |
|---|---|---|
| 1 | `iss` | the issuer (`OIDC_ISSUER`, `https://identity.arkavo.net`) |
| 2 | `sub` | the account id, bare lowercase hyphenated UUID |
| 3 | `aud` | `ASSESSMENT_TOKEN_AUDIENCE`, one text string, never an array (production `arks:assessment-records`) |
| 4 | `exp` | `iat` + 300 |
| 6 | `iat` | mint time, unix seconds |
| 7 | `cti` | 16 random bytes |
| `"arkavo_device"` | | a map with exactly three text keys, in this order: `app_env` (`"production"` or `"development"`), `device_id` (the `keyId`, as sent), `app_id_hash` (the binding's app id: SHA-256 of `TeamID.BundleID`, 64 lowercase hex) |
| `"arkavo_record"` | | bstr, the 32-byte `recordDigest` |

No `cnf`, entitlement or handle.

`app_env` is the environment of the key's attestation. macOS always attests
in production, so every Mac key is `production`, Debug builds included; iOS
developer builds are `development`.

### Verifying (arks)

1. Strip tag 61. Require ES256, exactly the content type above, a `kid` in
   identity's COSE key set (cached; fetch again on an unknown `kid`), and a
   valid signature.
2. Require exactly the payload keys above, `iss` equal to the issuer, `aud`
   equal to arks's audience as one string, 0 < `exp - iat` ≤ 300, and
   `arkavo_device` exactly as above.
3. Check `exp` and `iat` against the server's clock, with 60 s of skew.
4. Require `arkavo_record` equal to the digest of the record submitted with
   it.

`assessment_token::verify` in this repository is the reference
implementation.

**One use.** Each token spends one challenge and one assertion counter, and
names one digest. arks's intake is idempotent by `(policyUuid,
assessmentId)` and stores no token, so a replay within 300 s submits only
the same record again.

## Device bindings

### The registration key is bound at registration (0.57.0)

The registration ticket carries the attested key's public key, app id and
environment, and `POST /register` writes the `device_bindings` row (counter
0) in the transaction that creates the account and claims its handle. The
key that created an account can therefore make records, and DeviceCheck
sign-in assertions, at once.

- A ticket issued before 0.57.0 carries no key: that account is created
  unbound, as before.
- A key already bound never refuses a registration: the account is created
  without the binding.
- Adding a passkey to an existing account binds nothing.

Accounts created before 0.57.0 bind a key on their first authenticated
`POST /device-check/attest`. Apple attests a key once, so such an account
binds a second key.

### A bound key is never bound again

`POST /device-check/attest` for a key id that already has a binding, for
any account, is **409**:

```json
{"error": "key_already_bound", "message": "App Attest key is already bound"}
```

Before 0.57.0 the same account could re-attest a key, which reset its
counter to 0 and made assertions captured before it acceptable again; the
body was the plain text `Device is already bound to a different account`
and only another account's binding was refused. A client keeps using a key
it bound, or attests a new one.

### Several keys per account

An account holds one binding per key; keys carry no device identity. A new
key adds a binding and nothing is replaced. A lost key (reinstall, restore,
`DCError.invalidKey`) is replaced the same way; its binding stays, unusable.
Clients never generate or attest keys in bulk: each attestation raises the
device's attested-key count, Apple's per-device risk metric.

## Configuration

| Variable | Purpose |
|---|---|
| `ASSESSMENT_TOKEN_AUDIENCE` | The one `aud`. Unset ⇒ both routes answer 503. More than one value, or a value another token carries, fails startup (as `GAME_TOKEN_AUDIENCES`). |
| `APP_ATTEST_APP_ID` | The accepted apps. Empty ⇒ both routes answer 503. |
| `REDIS_URL` | Required at request time; the challenges have no in-memory fallback. |

## What it does not do

- **It is not accepted by identity or any other Arkavo service.**
- **It cannot be renewed or revoked.** It lasts 300 seconds.
- **It says nothing about the record's content**: only that a key bound to
  the account signed its digest.
