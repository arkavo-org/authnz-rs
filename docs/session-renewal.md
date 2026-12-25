# Passkey session renewal (#108)

A **session** lets a client renew its passkey auth CWT without asking for
the passkey again:

- it lasts at most **24 h** after the passkey assertion that opened it
  (NIST SP 800-63B-4's AAL2 reauthentication limit);
- it has **no idle limit** (owner decision 2026-12-06, #183): a person
  signs in with the passkey once a day, however long the app goes unused,
  and again only for an action that needs a fresh passkey (below).
  `idleTimeoutSeconds` is 86400, so it never ends a session before
  `sessionExpiresAt`. Before 0.52.0 a session ended after 66 min without a
  renewal (`idleTimeoutSeconds` 3960).

The renewal is bound to a non-exportable P-256 key the client holds in the
Secure Enclave (the **device key**), and its credential rotates on every use
(RFC 9700). A refused renewal means a passkey sign-in.

Rollout order: this route ships first, then client renewal (ArkavoKit,
Creator, iOS), and only then does the auth CWT shorten from 1 h to 15 min.
Until then a renewed token lasts as long as a fresh one.

## Encodings

- `publicKey`: the device key's public key as the 65-byte uncompressed X9.63
  point (`04 || x || y`), what `SecKeyCopyExternalRepresentation` returns for
  an EC key. Base64url, no padding.
- Signatures: ECDSA P-256 over SHA-256 of the message bytes, as **raw
  `r || s` (64 bytes)**. Base64url, no padding. Not DER:
  `SecKeyCreateSignature(.ecdsaSignatureMessageX962SHA256)` returns DER,
  which the client must convert to `r || s`.
- Messages are UTF-8, lines joined by `\n`, no trailing newline.
- Times are unix seconds.

## Open: `POST /session`

Call it right after `POST /authenticate` or `POST /register`, with the
token it returned.

- `X-Auth-Token`: a passkey auth CWT from `POST /authenticate`, or (since
  0.52.0, #183) the registration CWT from `POST /register`, minted at most
  **300 s** ago. A renewed token (one carrying `auth_time`) cannot open a
  session, and a registration token older than 300 s opens nothing.
- Body:

  ```json
  {"publicKey": "<b64url X9.63>", "proof": "<b64url r||s>"}
  ```

  `proof` signs:

  ```
  arkavo-session-open-v1
  <sub of the token: the account UUID>
  <b64url of the token's cti>
  <publicKey exactly as sent>
  ```

- `201`:

  ```json
  {"sessionId": "<uuid>", "credential": "<generation>.<secret>",
   "sessionExpiresAt": 1790086400, "idleTimeoutSeconds": 86400}
  ```

  `sessionExpiresAt` is the assertion time + 86400. The client keeps
  `sessionId` and `credential`.

| Status | Body `error` | Meaning |
|---|---|---|
| 401 | `passkey_assertion_required` | No token, an invalid or expired one, a renewed one, one more than 300 s old, or a deleted account. Sign in with the passkey. |
| 400 | `invalid_public_key` | Not a 65-byte uncompressed P-256 point on the curve. |
| 400 | `invalid_proof` | Not 64 bytes, or not a valid signature by `publicKey` over the open message. |
| 409 | `session_exists` | This token already opened a session (`sessionId` is derived from its `cti`). |
| 503 | `signing_unavailable` | Identity could not yet check the token (#208). `Retry-After` is sent: open again with the same token, key and proof after it. |

## After registration (#183, 0.52.0)

Registration is the passkey sign-in: a new account needs no second
prompt. A client's registration ends like this:

1. `POST /register` answers with the registration CWT in `X-Auth-Token`
   (~99 years, `aud` `arkavo` only, the account's stored claims only).
2. Within 300 s, `POST /session` with that token and the device key, as
   above. `sessionExpiresAt` is the registration time + 86400.
3. At once, `POST /session/refresh`; no wait is needed. Its `token` is an
   ordinary renewed passkey auth CWT: at most an hour, the platform
   audience, the full claims (entitlements, roles), and `auth_time` = the
   registration.
4. The app uses that token from then on. The registration token is never
   presented to the platform: KAS rewrap and `/media/v1` refuse it (`aud`
   `arkavo` only), and a Patreon link finishes on a renewal.

Adding a passkey to an existing account (`POST /register` after a fresh
sign-in) answers with the same registration token, so it may open a session
the same way.

### When the open or the first renewal fails

Once `POST /register` succeeded the account and its passkey exist, so the
registration succeeds. Its result says whether a session was opened.
Without one, the app asks for a passkey sign-in (`POST /authenticate`,
then `POST /session`) before anything that needs a session, and never
carries on with the registration token.

| Step | Answer | Then |
|---|---|---|
| open | no reply, or `5xx` | Retry the open with the same token, key and proof while the registration is under 300 s old. |
| open | `409 session_exists` | The session was opened and its reply lost. Its credential cannot be recovered: sign in with the passkey. |
| open | `401 passkey_assertion_required` | The 300 s have passed, or the account is gone. Sign in with the passkey. |
| open | `400` | A client fault (key or proof). Sign in with the passkey. |
| first renewal | no reply, `500` or `503` | Retry with the same credential (after `Retry-After`, if sent). A `500` or `503` leaves the session unchanged. If the lost reply had rotated the credential, the retry answers `401` `reused` and ends the session: sign in with the passkey. |
| first renewal | `401 session_ended` | Sign in with the passkey. |

## Renew: `POST /session/refresh`

No token. Body:

```json
{"sessionId": "<uuid>", "credential": "<generation>.<secret>", "signature": "<b64url r||s>"}
```

`signature` signs:

```
arkavo-session-refresh-v1
<sessionId>
<credential>
```

`200`:

```json
{"token": "<passkey auth CWT>", "expiresAt": 1790003600,
 "credential": "<next generation>.<secret>", "sessionExpiresAt": 1790086400}
```

- The old credential is now spent. Store the new one before using the token.
- `token` is a passkey auth CWT, the same shape as `POST /authenticate`'s,
  with the entitlements, roles, publishing suspension and
  `arkavo_apple_linked` read again now. When subject facts are configured
  it carries `arkavo_facts_id`, a reference to an encrypted bundle holding
  the location resolved from this request's peer IP and the session's age
  range when one was attached (then also `arkavo_age_shared: true`;
  [age-range-and-location.md](age-range-and-location.md)). It adds
  `auth_time` = the time of
  the assertion that opened the session. Its `exp` never passes
  `sessionExpiresAt`.
- A renewed token never counts as a recent passkey assertion: adding a
  passkey, account deletion, agent recovery and delegation, and OIDC
  `max_age` all read `auth_time`, not `iat`. Those still need a real sign-in.

Every refusal is `401 {"error": "session_ended", "reason": "<reason>"}`,
and the client signs in with the passkey:

| `reason` | |
|---|---|
| `not_found` | No such session: never opened, signed out, or ended earlier. |
| `invalid_proof` | `signature` is not a valid signature by the session's device key. The session is kept. |
| `invalid_credential` | The credential is not the session's current one and not an older one. The session is kept. |
| `reused` | An already-spent credential: the session is ended (RFC 9700). |
| `idle` | No renewal for `idleTimeoutSeconds`. Not sent since 0.52.0: that is 86400 s, so a session reaches `expired` first. Treat it as ended. |
| `expired` | 24 h since the assertion. Ended. |
| `account_deleted` | The account was deleted. Ended. |

A malformed body is `400` or `422` (request parsing). A server failure is
`500` with the session unchanged: retry with the same credential. So is
`503 {"error": "signing_unavailable"}` with `Retry-After`: the token could
not be signed. Retry with the same credential once `Retry-After` has
passed.

**Serialize renewals.** Two renewals with the same credential end the
session: the second one presents a spent credential. A response lost in
transit has the same effect, so after a network error the client signs in
with the passkey again. Strict reuse detection is intended (owner decision,
#108).

## Sign out: `POST /session/signout`

```json
{"sessionId": "<uuid>", "signature": "<b64url r||s>"}
```

over

```
arkavo-session-signout-v1
<sessionId>
```

`204` once the session is gone, also when it did not exist. `401
{"error": "session_ended", "reason": "invalid_proof"}` when the signature
does not verify against the session's device key.

## When the client renews

When the app needs a token: before `expiresAt` while it is in use, when it
returns to the foreground holding an expired token, and once on a 401 from
a resource server. A session has no idle limit, so a renewal after hours
away succeeds until `sessionExpiresAt`; renewing on a background timer
gains nothing.

## What else the device key signs

The device key also signs the request for a game-server token
(`arkavo-game-token-v1`, [game-token.md](game-token.md)) and, with that token,
each request to a game server (`arkavo-game-request-v1`). It opens, mints
with and ends a game session (`arkavo-game-session-open-v1`,
`arkavo-game-session-token-v1`, `arkavo-game-session-end-v1`): 30 days of
game-token mints for this device, which outlives the session, so a client
that holds a game session keeps the device key after the session has ended.
Signing out ends the session's game session too. The session is not
changed by any of these. It also co-signs an age-range answer
(`arkavo-age-range-v1`, `sessionProof` on `POST /age-range`), which attaches
the encrypted age range to this session's row; renewals then reference it
through `arkavo_facts_id`. Every message the key signs starts with a fixed context
line. A client library must never sign caller-supplied bytes with it: the
sign-out message is only a context line and the session id, so raw signing
would let another party obtain one.

## `arkavo_apple_linked`

Every passkey auth CWT, from `POST /authenticate` and from every
`POST /session/refresh`, carries the top-level claim `arkavo_apple_linked`
(text key, CBOR boolean): `true` while the account has a linked Apple ID,
`false` otherwise. It is never omitted (0.42.0). Creator reads it to decide
whether to offer "Unlink Apple" (`DELETE /oauth/apple/link`) on any Mac,
not only the one that linked.

- It is read when the token is minted. A link or unlink on another device
  shows in this device's next renewal or sign-in.
- It may be `true` with nothing linked, after a link attempt that failed.
  The unlink then answers `204` and later tokens say `false`. It is never
  `false` while a link exists.
- The ~99-year registration token from `POST /register` carries the value
  at registration. Read the current value from the latest auth token.

## Server notes

- Row: `identity_links` `session#<sessionId>`, `provider = session`,
  `user_id`, `public_key` (B), `assertion_at`, `created_at`,
  `last_renewed_at`, `generation` (N), `credential_hash` (B, SHA-256 of the
  credential string), `expires_at` (= `assertion_at + 86400`, for a future
  DynamoDB TTL; TTL is not enabled on `prod-identity-links` today). Ended
  sessions are retired in place (`ended_at` set; the key and the credential
  removed), so the token that opened one cannot open it again; the
  account-deletion sweep deletes them with the other link rows.
- `sessionId` = UUID v8 from the first 16 bytes of
  SHA-256(`arkavo-session-id-v1` || cti).
- Renewal order: read the row; verify the signature (before anything that
  can end the session, so a caller without the device key cannot end it);
  check the credential, the deadlines and the account; then one conditional
  `UpdateItem` on `generation` and `credential_hash` rotates it. A
  conditional failure whose row now has a higher generation is reuse.
- A publishing suspension does not end a session (owner decision, #108):
  the renewed token simply lacks the publish entitlement.
