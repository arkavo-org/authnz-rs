# App Attest registration preflight — wire contract

**Status: implemented and enforcing.** `GET /device-check/register-challenge` and
`POST /device-check/register-attest` exist (Task 5, v0.11.0), and `/register` **requires** the
ticket they issue (Task 6, v0.12.0). The wire format below is what the server does, not what it
intends to do.

**Audience:** ArkavoKit, and anyone else registering users against this server.
**Plan:** `docs/superpowers/plans/2026-09-20-app-attest-registration-gate.md` (Tasks 5 and 6)
**Runbook:** `docs/app-attest-gate-deployment.md`

> **The deploy is one-way for clients.** A build that does not run this preflight cannot register
> once the enforcing version is live — there is no shadow mode. Sequence the client release
> first; see the runbook.

---

## The two calls

Both are **unauthenticated**. That is the point: the caller has no account yet.

### 1. `GET /device-check/register-challenge`

Request: no body, no auth, no parameters.

```http
HTTP/2 200
content-type: application/json
set-cookie: authnz-rs=<id>; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=600

{"challenge": "<string>"}
```

> **The session cookie carries the state.** The challenge is held server-side against the session,
> not encoded in the value. A client that drops the cookie between the two calls gets
> `session_invalid` on the second, which reads like a server bug and is not one. Use one cookie jar
> across both calls, and across the `/register` ceremony that follows.

`challenge` is opaque. Do not parse it. Hash it as bytes:
`clientDataHash = SHA256(challenge_utf8)`.

### 2. `POST /device-check/register-attest`

```json
{
  "key_id": "<base64, from DCAppAttestService.generateKey()>",
  "attestation_object": "<standard base64, from attestKey(_:clientDataHash:)>",
  "client_data_hash": "<standard base64 of SHA256(challenge)>"
}
```

Field names and base64 flavour match the existing `AttestationRequest`
(`device_check.rs:113`) — standard base64, **not** base64url, and not padded-stripped.

```http
HTTP/2 200
content-type: application/json

{"expires_at": 1790000300}
```

`expires_at` is a Unix timestamp. The ticket itself is **server-side, in the session** — it is
never sent to the client and there is nothing to store. `expires_at` exists so the client can tell
that its window has closed without a round trip.

**One challenge, one attempt.** The challenge is consumed whether or not attestation succeeds. Any
retry starts again at call 1.

**Ticket lifetime: 600 seconds** (300 before 0.53.0; the WebAuthn ceremony's lifetime). One-shot;
an account written by `/register` consumes it.

---

## Error responses

**Every non-2xx from these two endpoints is JSON with a stable `error` code:**

```json
{"error": "attest_registration_cap", "error_description": "human text, may change"}
```

Branch on `error`. **Never branch on `error_description` or on the status code alone** — the
description is for logs and is not part of this contract.

> This is a change from the current `DeviceCheckError` rendering, which returns a plain-text body
> (`device_check.rs:815`). Task 5 must emit JSON on these two routes. Without a stable token there
> is nothing for a client to discriminate on, which is how a misconfiguration becomes a permanent
> verdict — see below.

| `error` | Status | Meaning | Client should |
|---|---|---|---|
| `attest_rate_limited` | 429 | Per-key window budget spent. `Retry-After` header carries seconds. | **Retryable.** Surface the wait. |
| `attest_registration_cap` | 403 | Lifetime cap for this `key_id`. Never clears. | **Permanent.** The only code that may mean "this key is spent". |
| `app_id_mismatch` | 400 | `rpIdHash` is not in `APP_ATTEST_APP_ID`. Wrong app, or server misconfigured. | **Retryable.** Not the user's fault. |
| `app_id_not_configured` | 503 | `APP_ATTEST_APP_ID` unset; the gate refuses to admit anything. | **Retryable.** Server misconfiguration. |
| `attestation_invalid` | 400 | Attestation failed verification. With `APP_ATTEST_KEY_POLICY=enforce` (0.58.0, off by default), also a Mac key without Apple's Mac key policy, or a certificate naming no known system (`docs/device-keys.md`; `POST /device-check/attest` answers 403 `key_policy_rejected` instead). | **Retryable.** |
| `session_invalid` | 400 | No challenge in session — cookie dropped, or already consumed. | **Retryable** from call 1. |
| `attest_unavailable` | 503 | Backing store unreachable. | **Retryable.** |

### The one rule that matters

**`attest_registration_cap` is the only permanent refusal.** Everything else is retryable.

A 403 alone must not be read as permanent. `app_id_not_configured` is deliberately **503 rather
than 403** so a server misconfiguration cannot be mistaken for a barred device: at the first
enforcing deploy, an unset `APP_ATTEST_APP_ID` fails closed for *every* user simultaneously, and a
client that maps that to "this device can never register" tells the entire user base their hardware
is permanently rejected. The status code and the token both have to make that impossible.

ArkavoKit is aligned to this contract as of `561fd60`: `attest_registration_cap`, matched exactly,
is the only path to a permanent verdict. Unrecognized or absent tokens stay retryable.

### Acceptance criterion for Task 5 — the JSON body is not optional

**A Task 5 that ships without JSON error bodies silently disables the client's discrimination.**
With a plain-text body the client reads no token, falls back to "retryable", and the permanent case
becomes unreachable — so a genuinely spent `key_id` is told to retry, forever, with no signal that
anything is wrong. That failure is silent on both sides: the server looks correct, the client looks
correct, and only the user is stuck.

So Task 5 is not complete when the endpoints return the right status codes. It is complete when
they return the right `error` token in a JSON body. Test it by asserting on the parsed `error`
field, never on the status alone.

---

## What a 200 from `register-attest` now means

The ticket lives in the session for **600 seconds** and is spent by exactly one account written at
`/register`. Consequences a client must handle:

- **Check the name first, without attesting** (0.53.0, #193):
  `GET /register/available/:username` needs no ticket, token or cookie and answers 200 with
  `{"available": true}`, or `{"available": false, "reason": "taken" | "retired" | "invalid" |
  "reserved"}`; 429 `{"error":"rate_limited"}` with `Retry-After` (its own per-peer bucket, so
  checking names as the user types never spends the registration's); 503
  `{"error":"unavailable"}` on a storage fault. Advisory: the start decides again.
- **`GET /register/:username` decides the name before the ticket** (0.53.0; before, the ticket
  came first so an unattested caller learned nothing, which a handle's public `did.json` already
  told it). In order:
  - 400 `Invalid username: …` (text) and 403 `Username is reserved for federated identities`
    (text), as before;
  - **409 `Username is not available`** (text) for a name a live account holds when no
    `X-Auth-Token` is sent (401 before 0.53.0), and, as before, for a name whose handle was issued
    to a deleted account, another account or a legacy seed. With a token it is still a claim to
    be that account: 401 when the token is not that account's or not fresh;
  - then the ticket: **403**, JSON, below.
- **The ticket refusals** at `GET /register/:username` and `POST /register` are **403 with a JSON
  body** (0.53.0; plain text before):

  ```json
  {"error": "ticket_missing", "message": "Device attestation required: call GET /device-check/register-challenge then POST /device-check/register-attest before registering"}
  ```

  | `error` | Meaning | Client should |
  |---|---|---|
  | `ticket_missing` | The session holds no ticket: no preflight, a lost cookie, or a server restart. | Run the preflight. |
  | `ticket_expired` | The session's ticket lapsed (600 s) or was spent. | Run the preflight. |
  | `attest_registration_cap` | At finish: this key reached its lifetime cap. No `Retry-After`. | **Permanent for this key**: a new key. |
  | `attest_rate_limited` | At finish: this key's registrations for the window are used. `Retry-After` set. | Wait, or a new key. |

  Branch on `error`; `message` may change. No body here contains the word "reserved".
- **A finish that fails before the account is written keeps or gives back the ticket** (0.53.0),
  so a retry within its 600 s needs no new attestation: a failed WebAuthn ceremony (400, the
  ticket is never taken), `attest_rate_limited`, a storage fault before the account write, and
  a lost race for the handle (409 `Username is not available`: choose another name). A 500 on
  the account write itself does not give it back, because the account may have been written.
- **What a `POST /register` answer says about the account** (0.53.1, ArkavoKit#109). "No" means
  nothing of this passkey was stored, so the client may report the credential as unknown:

  | Answer | Stored |
  |---|---|
  | 200 with `X-Auth-Token` | Yes. |
  | 500 `{"error":"registered","message":"Account created; sign in"}` | Yes, but no token came back. Sign in name-free. Also the answer to a repeated delivery of a request that stored it. |
  | 400 `WebAuthn operation failed: …` or a JSON body rejection; 401 `CWT error: …` (the passkey's key cannot be bound into a token); 401 `Account exists; authenticate (X-Auth-Token) to add a passkey`; 403 ticket codes; 409 `Username is not available`; 429 `rate_limited`; 500 `Deserializing Session failed: …` or `Session operation failed: …` | No. |
  | 500 `Corrupt Session` | Unknown: recover as below. Usually nothing was stored (no ceremony open: a lost cookie, a restart, a lapsed ceremony), but a repeated delivery of the same request gets it too, and the client cannot know whether its network stack sent the request twice. Within 90 s of the first's write a repeat mostly answers 500 `registered` or 503 `registration_pending` instead, but not while the first is between taking the ceremony and marking it (two Redis commands, at worst the 60 s request deadline), nor after the mark lapses. Never re-send `POST /register` yourself. |
  | 503 `{"error":"registration_pending"}` with `Retry-After` | Unknown: a repeat of a request that may still write it. Recover as below. |
  | 500 `Database operation failed: …` or `Service setup incomplete: …`; 503 `{"error":"timeout"}`; no reply; any other 5xx | Unknown: recover as below. |

  Before 0.53.1, a 401 `CWT error`, a 500 `Missing token`, a 401 `Account exists…` (after a
  retried write on a legacy row) and a 500 `Corrupt Session` (on a repeated delivery) could all
  follow a stored passkey. Since 0.53.1 only the rows marked "Unknown" can.
- **Recovering an unknown outcome: do not register again.** Sign in name-free
  (`GET`/`POST /authenticate`) with the passkey just created:
  - **200:** the account exists.
  - **503 `{"error":"registration_pending"}` with `Retry-After`**: a
    registration that could still store this passkey is in progress. Wait, then post the
    **same assertion** again (the sign-in ceremony stays open, so no second prompt) or sign in
    again. Never remove the passkey on it. `Retry-After` is always present, in integer
    seconds (never a date), from 5 to 90 (since 0.54.1; before, from 1): the time a write
    that could still store the passkey may need, at most 90. Treat a later 404 as final only
    once that time has passed; each further 503 gives a new one.
  - **404 `Unknown Passkey`:** the account was not created. Since 0.54.1 this is final: from
    `GET /register` until any write of a passkey that ceremony created can no longer land, a
    sign-in with that passkey answers 503 instead. A new account's `POST /register` refused
    with nothing written ends that at once, so the 404 follows the refusal without a wait. Run the preflight and register again.
    Before 0.54.1, a registration identity had not yet verified (its body still arriving)
    could still write for 90 s after the client sent the `POST /register`, so a 404 was final
    only from then.
- **One ticket, one account.** An account written by `finish_register` consumes it, so a second
  registration needs a second attestation — and `attestKey` is once-per-key, so that means a fresh
  `key_id`.
- **The ticket's key is bound to the new account** (0.57.0, #195): `POST /register` writes its
  `device_bindings` row (counter 0) in the transaction that creates the account, so the key serves
  DeviceCheck sign-in assertions at once. Do not attest it again: `POST /device-check/attest` for a key that already has a binding,
  for any account, is **409** `{"error":"key_already_bound"}` (before 0.57.0 the same account could
  re-attest, which reset the counter, and the 409 was plain text for another account only). A ticket
  from before 0.57.0, or a key bound already, creates the account unbound; it binds a new key on its
  first `POST /device-check/attest`.

`APP_ATTEST_APP_ID` is now **mandatory in production**: unset, `register-attest` answers
`app_id_not_configured` (503) and nobody can register at all.

## Open, and not settled by this document

- ~~**Whether macOS can be gated at all.**~~ **Settled 2026-09-20.** Creator's `rpIdHash` is
  `SHA256("M8GS7ZT95Y.com.arkavo.ArkavoCreator")`, not a CDhash: binding is per App ID, so a static
  `APP_ATTEST_APP_ID` entry pins it and both platforms are gateable. Both hashes must be in the
  set — a single value would refuse the other app outright.
- **Whether the per-key budget means anything.** `attestKey` is once-per-key, so a client mints a
  fresh `key_id` per attestation and never meets the limit. `attest_rate_limited` and
  `attest_registration_cap` are therefore near-unreachable through the normal client path today.
  They are specified because the contract must be stable before the policy is decided, not because
  the policy is decided.
