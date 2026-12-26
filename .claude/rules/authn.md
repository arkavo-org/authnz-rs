---
paths:
  - "src/authn.rs"
  - "src/credential_key.rs"
  - "src/authentication_tests.rs"
  - "src/registration_gate_tests.rs"
---

# Passkey registration and sign-in

## authn.rs: WebAuthn authentication flow

- `start_register`: Initiates passkey registration with DID validation
- `finish_register`: Completes registration, stores credential, issues CWT
- `start_authentication`: Initiates passkey authentication (`GET /authenticate[?account=<uuid>]`); name-free without `account`, limited to that account's passkeys with it
- `finish_authentication`: Verifies authentication, issues CWT; replies `{token, handle}`
- Account token generation with 99-year registration tokens (~5148 weeks)
- Authentication tokens expire in 1 hour
- Uses attestation envelope with ECDSA signature for registration response
  (ML-DSA-87 by the KMS key under `TOKEN_SIGNER=kms`, over a fixed context
  line then the JSON; no client verifies it)

## Registration Flow

- **The name is decided before the ticket** (#193, owner decision
  2026-12-07, reversing the ticket-first rule): `authn::name_status` is the
  one decision, read by `start_register` and by `GET
  /register/available/:username` (no ticket, token or cookie; its own
  `name_check` rate-limit group; `{available, reason}` with `taken`,
  `retired`, `invalid`, `reserved`; 503 `unavailable` on a storage fault).
  A test pins that the availability answer predicts the start. A name a live
  account with a passkey holds answers **409 `Username is not available`**
  without `X-Auth-Token` (401 before 0.53.0); with one, the token is checked
  as before. A taken name must not cost an attestation: each raises the
  device's attested-key count, which cannot be reset in production.
- **Requires a verified App Attest registration ticket in the session**
  (`GET /device-check/register-challenge` → `POST /device-check/register-attest`),
  checked after the name. 403 JSON `{error, message}` (`TicketRefusal`):
  `ticket_missing`, `ticket_expired`, and at finish `attest_registration_cap`
  (no `Retry-After`) or `attest_rate_limited` (`Retry-After`). No body names
  "reserved": ArkavoKit reads a 403 containing it as a reserved username.
  `finish_register` re-checks it, charges the `device_attest_keys` budget,
  and removes it: one attestation, one account. **A finish that writes
  nothing gives the ticket back** (`give_back_ticket`, its own `expires_at`):
  `attest_rate_limited`, a storage fault on the charge, and a refused
  conditional account write (`LinkConflict` 409, a non-empty legacy row 401),
  which also release the charged slot (`release_attest_registration`,
  conditional on the count it set). Never after an ambiguous write error: the
  account may exist, and one ticket buys one account. A WebAuthn failure
  never takes it.
- **A new account's registration key is bound in its transaction** (#195,
  0.57.0): `RegistrationTicket::device_binding` goes to
  `create_user_with_credential`. A ticket without the key (an older binary)
  or a key already bound creates the account unbound, never a refusal: a
  registration answer is a wire contract (docs/app-attest-preflight-contract.md).
- **Lost-reply recovery** (ArkavoKit#109, 0.53.1): once the WebAuthn check passes,
  `finish_register` computes the token's `cnf` (a failure is a 401 with
  nothing written or spent) and puts a pending-registration marker
  (`EPH_NS_REG_PENDING`, keyed by the SHA-256 of the credential id,
  `REGISTRATION_SETTLE_SECONDS` = 90, asserted against the router's 60 s
  deadline), **before** the ticket take and the budget charge, which can
  stall. It is removed on every exit that wrote nothing and after a
  successful write; never after an ambiguous write error and never when the
  handler is dropped, so it lapses after any write that could still land.
  A failed put refuses the finish with nothing written. After the write,
  no failure answers as a refusal: a token that cannot be minted or put in
  the header is 500 `{"error":"registered"}`. The marker is put after the
  WebAuthn check, so a finish before it (body still arriving, a stalled
  `GETDEL`, or a `POST` not sent yet) is covered by the **open-registration
  mark** (0.54.1): `start_register` puts it before the options go out
  (`EPH_NS_REG_OPEN`, keyed by the user id it issued, the user handle every
  passkey of that ceremony carries; `REGISTRATION_OPEN_SECONDS` = ceremony
  TTL + `REGISTRATION_SETTLE_SECONDS`, asserted against the request
  deadline). A failed put refuses the start. Only the finish that took a
  new account's ceremony removes it (that user id was issued to that
  ceremony alone): once it wrote the account, or on a definite refusal, the
  account write never sent or refused outright (`registration_refused`:
  WebAuthn failure, `cnf`, the marker put, the ticket, the budget charge,
  the handle race). Never after an ambiguous write. Two of these are store
  faults, a failed marker put (Redis) and a failed budget charge
  (DynamoDB): they count as definite only because both stop before the
  account write is sent, and the ceremony is already taken, so nothing for
  that user id can be written and a second delivery of the same body finds
  no ceremony. A change that moves the account write earlier, or the
  ceremony take later, must revisit them. An enrollment's mark lapses,
  since another ceremony may be open for the account. Two concurrent
  ceremonies cannot clobber each other's marker: the key is the credential.
  After a successful write the marker is set to **stored** (90 s, best
  effort). A `POST /register` that finds no open ceremony (no session key,
  or the state already taken) answers from the marker of the credential id
  in its body (unverified; it only picks the marker): stored ⇒ 500
  `registered`, writing ⇒ 503 `registration_pending`, none ⇒ 500 `Corrupt
  Session`, unreadable ⇒ 503 `registration_pending` with `Retry-After` 90. A repeat that arrives
  while the first is between taking the ceremony and putting its marker
  (two Redis commands, no command timeout) or after the marker lapsed still
  gets `Corrupt Session`, so the contract lists it as unknown. Making it
  exact would need a mark put before the ceremony is taken (proposed, not
  built).
- **Credential algorithms** (`credential_key.rs`, 0.57.1).
  `CredentialKey` is the one reader of a passkey's key type; nothing else
  matches the library's `COSEKeyType`. `finish_register` stores only the
  algorithms in `REGISTRATION_ACCEPTS` (ES256 on P-256), and refuses any
  other as it always has: 401 `CWT error: unsupported credential key type
  (only P-256 EC2 is supported)`, nothing written, the ticket kept. The
  three consumers (the token's `cnf`, the credential attestation, the
  did:key) match every `CredentialKey` variant with no wildcard, so a new
  bound key does not compile until each has decided. Every other key is
  `Unbound`, which says nothing about sign-in: webauthn-rs 0.5 verifies
  only ES256, RS256 and EdDSA signatures. An algorithm joins
  `REGISTRATION_ACCEPTS` only when all three bind it, and each is a wire
  contract with another team (the platform's `cnf`,
  `docs/passkey-credential-attestation.md`), never a change here alone.
  Sign-in verifies whatever key is stored, through the library. **A row
  from before 0.54.1 may hold an RS256 key**: until the first `cnf`
  (2026-05-24) registration accepted one outright, and from then until
  0.54.1 the passkey was stored before its `cnf` was built, so the finish
  answered 401 for a credential it had already written. Such a passkey
  signs in and gets no attestation (422) and no did:key.
  - **The options offer more than the finish stores.** `pubKeyCredParams`
    is webauthn-rs's default list (ES256, RS256; the high-level builder has
    no setter), pinned by `the_registration_options_offer_es256_then_rs256`.
    An authenticator that picks RS256 makes a passkey the finish refuses.
    webauthn-rs 0.6 offers ES384 first: an upgrade must set the offer, or
    bind P-384 first, or every authenticator that supports ES384 is refused.
  - Size budgets (`BUDGET_PUBLIC_KEY_BYTES`, `BUDGET_SIGNATURE_BYTES`:
    ML-DSA-87, FIPS 204) are asserted against the request body limit
    (`edge.rs`) and a large registration token (75 memberships of one tier
    each, a 25-tier ladder and the whole key in `cnf`: about 34 KiB of the
    128 KiB header list, `a_patron_token_is_capped_at_75_active_memberships`).
    Not a bound: the tiers within one membership are not capped. No such
    algorithm is accepted; the budgets only keep a limit from being set
    below one.
- Client requests `/register/:username?handle=...&did=...`
- Validates DID format and handle consistency, after the ticket: a bad
  `did` or a `handle` not starting with the username is 400 (500 before
  0.53.0), the text unchanged
- **The handle is permanent; the username is a changeable label** (owner
  decision 2026-11-03, #132). The handle `<username>.arkavo.social` is
  stored on the `credentials` row at `create_user` (`handle`; a row from
  before 0.27.1 reads as `<username>.arkavo.social`), and every reader
  uses `UserCredentials::handle` (deletion, webvh `alsoKnownAs`, the
  `prod-handles` row), never re-deriving it from the username
- **A handle is never issued twice.** A new username (no live user row) is
  refused with 409 `Username is not available` when its handle already has
  a `handles` row of any kind: retired by a deletion, another account's, or
  a legacy seed. Checked after the ticket and before `create_user`, so a
  refused registrant leaves no row. So a deleted account's username is not
  registrable again until registration can issue a handle different from
  the username
- Legacy DIDs embed the username (`dids:<username>`). Since 0.39.0
  `/dids/:id/…` resolves a legacy name path through the permanent handle
  row, never the current username (`.claude/rules/webvh.md`). A rename
  must still first persist `handle` on rows from before 0.27.1, whose
  `handle` is otherwise read back from the username
- A passkey sign-in calls `webvh::refresh_handle_binding` before minting
  its token (non-fatal; `.claude/rules/webvh.md`)
- **Operator-reserved names** (`reserved_names.rs`, owner decision
  2026-12-08): `RESERVED_USERNAME_WORDS` (a whole name or a whole
  hyphen-separated part) and `RESERVED_USERNAME_SUBSTRINGS` (anywhere,
  hyphens removed), both after folding `0`→`o`, `1`/`i`→`l`, `rn`→`m`.
  `name_status` answers `ReservedByOperator` (availability `reserved`; the
  start 403 `Username is reserved`, before the ticket) for a free name, a
  retired or issued handle's name, and a legacy row with no passkey (a new
  claim); never for an account that holds a passkey, which keeps its name and
  enrolls more under it. The lists are operator config, never committed
- Rejects the `apple-` / `google-` username namespace (HTTP 403): those rows
  are IdP-provisioned with zero credentials, and the zero-credential
  exemption below would otherwise let anyone knowing the IdP `sub` enroll a
  passkey onto a federated account
- Adding a passkey to an account that already has one requires an
  `X-Auth-Token` CWT minted within `ENROLLMENT_TOKEN_MAX_AGE_SECONDS`
  (5 min) — i.e. fresh proof of control from `POST /authenticate`, not any
  still-valid long-lived registration token (HTTP 401 otherwise)
- Creates user in DynamoDB with retry logic (max 3 retries)
- Generates WebAuthn challenge and stores registration state in session
- Client completes WebAuthn ceremony
- Server verifies registration via `/register` POST
- Stores credential in DynamoDB
- Returns attestation envelope (signed with ECDSA) + CWT in X-Auth-Token header (COSE_Sign1, ES256)
- That registration CWT opens a passkey session (`POST /session`) within
  300 s of registration (#183, 0.52.0), so a new account is fully signed in
  without a second prompt; the client renews at once for a normal 1 h
  token. Contract: `docs/session-renewal.md` "After registration"

## Authentication Flow

- `GET /authenticate` starts a name-free ceremony: it reads no record and lists no credentials, and the passkey's user handle names the account at the finish. The reply includes `"mediation":"conditional"` (webauthn-rs forces it), a browser-autofill hint native clients ignore
- `GET /authenticate?account=<uuid>` limits the ceremony to that account's passkeys (re-authentication). Only this start retrieves the account's credentials from DB (authoritative — no token-embedded fallback); a missing or tombstoned account answers 500 `User Not Found`, one with no passkey 500 `User Has No Credentials`, and a malformed `account` gets axum's query rejection (400 `Failed to deserialize query string: …`). There is no `/authenticate/:username` route
- Both starts generate a WebAuthn challenge, store the ceremony (`PendingAuthentication`) as `auth_state` in the session, and set the session cookie the POST must carry
- Client may send a CWT in X-Auth-Token; the server verifies it (exp/iat enforced with ±60s skew). An expired or invalid token refuses the start with 401 `CWT error: …`. A valid token for another account is refused (500 `User Not Found` at an account-scoped start, 403 `Passkey belongs to another account` at a name-free finish). Clients should not forward a cached token to the name-free start (a stale one refuses the start meant to replace it), and must not forward one to `?account=` (a token for another account there answers 500 `User Not Found`, which ArkavoKit reads as "already deleted")
- Client completes the WebAuthn ceremony and POSTs the `PublicKeyCredential` (not a `{"challenge": …}` object) to `/authenticate`
- `POST /authenticate` outcomes, status and exact body:
  - 200 `{"token":"<CWT>","handle":"<username>"}`: verified; the CWT expires in 1 hour. It always carries `arkavo_apple_linked` (CBOR bool, `true` or `false`, never omitted; `UserCredentials::apple_linked`): Creator offers "Unlink Apple" from it on every Mac. `passkey_auth_claims` requires it, so a new passkey mint cannot leave it out. The registration token carries it too (its value at mint), unless the row could not be read
  - 400 `{"token":""}`: ceremony failure. The assertion did not verify (challenge, signature, origin, user verification, a credential the scoped start did not list); a name-free assertion's user handle is missing or not a 16-byte UUID; or a scoped assertion carries a user handle that is not the account's UUID (`finish_account_authentication` checks this itself: webauthn-rs's scoped finish ignores the user handle, which is not signed)
  - 404 `Unknown Passkey`: name-free only. The user handle names no live account, or the account does not hold that credential id. Decided before the signature check, and it carries no account data. Clients treat this body as final, so it must not change. Since 0.53.1 it is decided only after the pending-registration check finds no marker and a second consistent read still lacks the passkey (a registration that wrote and removed its marker between the reads is seen); since 0.54.1 also only when no registration is open for the user handle
  - 503 `{"error":"registration_pending","message":…}` with `Retry-After`: name-free only (ArkavoKit#109, 0.53.1). The passkey is not stored, and a `POST /register` that verified it may still write it (its marker stands: `Retry-After` is the time until that write can no longer land), or a registration is open for its user handle (0.54.1: the time until the mark lapses), or a mark could not be read (90). Decided before the ceremony is taken, so the same assertion may be posted again. Never a 404 while a write could land. **`Retry-After` is always sent, integer seconds, 5 to 90** (`registration_pending_response` clamps; 1 to 90 before 0.54.1): clients read only delta-seconds (a date or no header is their own default) and take a later 404 as final only after it, so it must cover a write that may still land. The same header on `POST /register`'s 503
  - 403 `Passkey belongs to another account`: name-free only, the X-Auth-Token mismatch above; also decided before the signature check
  - 500 `Corrupt Session`: the session holds no open ceremony (no start, a lost cookie, or a finished ceremony such as a replayed POST)
  - 500 `User Not Found`: account-scoped only; the account was deleted between start and finish. ArkavoKit maps this text to `.alreadyDeleted`, so it must not change
  - 503 `{"error":"signing_unavailable","message":…}` with `Retry-After` 5: the token could not be signed (an ML-DSA-87 canary account whose KMS key is down or unread, #208). The ceremony is spent: start a new one after `Retry-After`. Either start answers the same, before any ceremony, for an `X-Auth-Token` the unread key may have signed (`edge::late_key_tokens`). Registration's finish keeps its 500 `registered` for any mint failure
  - A DynamoDB error answers 500 `Database operation failed: …` and leaves the ceremony open (the record is read before `auth_state` is removed), so the client can retry the POST
- The name-free start uses webauthn-rs's `allow_backup_eligible_upgrade = false`; the scoped start uses `true`. Neither finish saves the `AuthenticationResult` credential update (counter, backup state). So a passkey stored as not backup-eligible that now reports backup eligibility fails every name-free finish with 400 while the scoped one accepts it, and clone detection compares against the counter stored at registration
