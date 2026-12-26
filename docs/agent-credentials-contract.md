# Agent credentials contract

**Version:** v3, proposed (2026-12-22, authnz-rs 0.61.0). v2 is of 2026-09-28.
**Owner:** authnz-rs (identity.arkavo.net)
**Design:** the agent trust state machine amendment of 2026-09-27, tracked at [arkavo-org/arkavo-edge#711](https://github.com/arkavo-org/arkavo-edge/issues/711).

Other repos cite this file as "authnz-rs docs/agent-credentials-contract.md v3". Any change to a name, shape, header, status code or bound below is a new version.

## What changed from v2

An agent's key agrees to its owner. An authorize was the owner's word alone; v3 adds the agent's, a signature that names the owner (see "The agent's agreement to its owner").

- `POST /agents/authorize` takes an optional `proof`, and its response adds `confirmed`.
- `POST /agents/claim` and `POST /agents/confirm` are new: an agent that does not know its owner when it is authorized (a scanned QR code) reads who claims it and agrees afterwards.
- `AGENT_OWNER_PROOF` decides what becomes of an authorize the key has not agreed to: `enforce` (the default since 0.61.1; `log` in 0.61.0) makes it a claim that waits for the key, `log` keeps v2's behaviour.
- One new pinned refusal body: `Forbidden: agent has not confirmed its owner`.
- `GET /agents/delegations` entries add `confirmed`; the discovery document adds two endpoints.

A v2 client that sends no `proof` sees no difference under `log`. Delegations written before v3 stay in force and are renewed by their owner without a proof, under either setting.

## What changed from v1

v1 was never deployed. v2 replaces it:

- **An agent identity is one key.** The identity is the agent DID (the CWT `sub`). The `agent_workloads` table, `wl-…` ids, `workload_name` and the `arkavo_workload` claim are gone. `name` is a label.
- **Trust state on the identity:** `unassessed`, `eligible` (until `appraised_until`), `quarantined`, and `suspended` (derived: `eligible` whose appraisal has expired).
- **Appraisal.** `POST /agents/authorize` is the owner's bootstrap appraisal. `POST /agents/{did}/appraisal` renews it (the owner, or an enrolled Guardian).
- **Token/version binding.** Agent tokens carry `arkavo_state_version`; the platform withholds a token whose version differs from the identity's current `state_version`.
- **Endpoints move** from `/agents/workloads/{workload_id}/…` to `/agents/{did}/…`.

## States

| State | Stored? | Tokens minted? | Entered by |
|---|---|---|---|
| `unassessed` | yes | no | a delegation row written before v2; owner recovery; a claim that waits for the agent's key (v3) |
| `eligible` | yes, with `appraised_until` | yes, until `appraised_until` | an appraisal: the owner (authorize, or `/appraisal`) or an enrolled Guardian (`/appraisal`) |
| `suspended` | no: `eligible` with `now ≥ appraised_until` | no | time |
| `quarantined` | yes, a latch | no | the owner or an enrolled Guardian (`/quarantine`) |

- `state_version` is server-assigned and never decreases. It increases by exactly 1 when the stored state changes (`unassessed` → `eligible`, any → `quarantined`, `quarantined` → `unassessed`), when the swarm changes, when the delegation is revoked (`DELETE /agents/delegations/{did}`), and when an authorize starts a new delegation over one that was revoked, expired, or written before v2. A renewal (`eligible` → `eligible`, including out of `suspended`) and a change of entitlements or `short_lived` leave it unchanged, so a renewal never invalidates the tokens the identity already holds. A swarm change does invalidate them: a token minted in an earlier swarm never matches again, even after the agent moves back.
- A claim that waits holds its owner's appraisal without being appraised yet: `unassessed`, with the `appraised_until` it will have once the key agrees. The agreement makes it `eligible` (`state_version + 1`). Until then it is nobody's agent: see "The agent's agreement to its owner".
- An appraisal (owner or Guardian) never clears a quarantine, and never extends the delegation itself: the delegation expires `AGENT_DELEGATION_DAYS` (30) days after the identity's last authorize, and only an owner re-authorize (not `/appraisal`) resets that clock.
- Recovery is owner-only and moves the identity to `unassessed`. Once recovered, the key is Guardian-appraised for the rest of its delegation; the owner's authorize and `/appraisal` are refused for that key from then on, so the owner cannot change its entitlements, swarm, or delegation lifetime either. Because a recovered key can never be re-authorized, it stops minting at most 30 days after its last authorize even while a Guardian keeps appraising it — the owner's path from there is a new key. A Guardian's appraisals (each at most 15 min) renew the appraisal, not the delegation, as for any key.

## Configuration

| Variable | Meaning | Default | Allowed |
|---|---|---|---|
| `AGENT_OWNER_APPRAISAL_TTL_SECONDS` | how long an owner appraisal lasts, counted from the owner's passkey assertion (`auth_time`), not from the request | 43200 (12 h) | 1 to 86400 (24 h) |
| `AGENT_GUARDIAN_APPRAISAL_MAX_SECONDS` | the latest `appraised_until` a Guardian may set, from now | 900 (15 min) | 1 to 900 |
| `AGENT_OWNER_PROOF` | what an authorize the agent's key has not agreed to becomes: a claim that waits, or a delegation and a log line | `enforce` | `enforce`, `log` |

A value outside its range stops the server at startup. So does an `AGENT_TOKEN_AUDIENCES` list containing `arkavo` (the passkey auth CWT audience, which an agent token must never carry) or `https://kas.arkavo.net` (the KAS does not ask for agent status, so it must not accept agent tokens). The bounds follow NIST SP 800-63B-4 reauthentication: 12 h is the AAL3 bound (§2.3.3), 24 h the AAL2 bound (§2.3.2, a synced passkey is at most AAL2), and 15 min the AAL3 inactivity bound, which is also the agent token's maximum lifetime.

**Operating without a Guardian.** Until a Guardian is enrolled for an owner, every agent of that owner needs an owner appraisal at least every `AGENT_OWNER_APPRAISAL_TTL_SECONDS` (12 h by default), counted from the owner's passkey tap; otherwise it becomes `suspended` and stops minting. The owner renews with `POST /agents/{did}/appraisal`, which resends no entitlements (authorizing again works too).

## Agent token (CWT)

Minted by `POST /agents/token` after the agent signs the challenge from `GET /agents/challenge` (wire unchanged from the identity-plane end state). COSE_Sign1, ES256, CBOR tag 61, sent base64url without padding.

The challenge signature is verified with strict Ed25519 verification against the key in the DID. A DID whose key is not a valid Ed25519 point, or is a small-order (weak) point, is refused (400) at `/agents/authorize`, `/agents/challenge`, `/agents/token` and on the `/agents/{did}/…` endpoints: under such a key a signature nobody made could verify.

| Claim | CBOR key | Value |
|---|---|---|
| `iss` | 1 | `https://identity.arkavo.net` |
| `sub` | 2 | the agent's `did:key` (Ed25519): the agent identity |
| `aud` | 3 | array: `AGENT_TOKEN_AUDIENCES` |
| `exp`, `iat` | 4, 6 | `exp − iat ≤ 900`; `≤ 300` when the delegation is `short_lived`; `exp ≤ appraised_until`; and `exp ≤` the delegation's `expires_at` |
| `cti` | 7 | 16 random bytes |
| `cnf` | 8 | `{1: COSE_Key (OKP, Ed25519, the agent key), 2: kid = the DID bytes}` |
| `act` | `"act"` | `[{"sub": <each AGENT_AUTHORIZED_ACTORS entry>}]`, omitted when empty |
| `arkavo_account_id` | text | the owner's account UUID |
| `arkavo_roles` | text | `["agent"]` |
| `arkavo_entitlements` | text | delegated FQNs ∩ what the owner holds now (see "Entitlements every account holds") |
| `arkavo_npe` | text | `{type: "agent", delegation_id: <DID>, depth: 0, chain: []}` |
| `arkavo_state_version` | text | **new in v2:** unsigned integer, the identity's `state_version` when the token was minted |
| `arkavo_swarm` | text | the SwarmKit `kit_id` of the delegation. **Omitted** while the agent has no swarm (an agent onboarded by trust QR before specialization); the platform then withholds its entitlements. |

`arkavo_workload` (v1) is not minted.

A token is minted (and a challenge issued) only while the identity is `eligible`: the delegation exists, is not revoked or expired, and `now < appraised_until`. Every `AGENT_TOKEN_AUDIENCES` verifier accepts the token and only the platform asks for status, so issuance itself refuses every other state. The challenge write is itself conditioned on the identity being `eligible`, unrevoked, `appraised_until` after the server's time and the delegation not past `expires_at`, so a quarantine or revocation that lands after `/agents/challenge` read the identity stores no challenge; the endpoint reads the identity again and answers the refusal that now applies. The time in that condition is the server's clock when it sends the write, so at the exact moment an appraisal or delegation ends a challenge may still be stored; `/agents/token` reads the identity again before minting and refuses then.

Informative 4xx answers of the issuance endpoints (not pinned; clients retry):
- `/agents/challenge` may answer 409 `Conflict: agent changed concurrently; retry` when its conditioned write keeps losing to concurrent changes while the identity still reads `eligible`. When the final read shows a state that refuses issuance, the endpoint answers that state's refusal (for example 403 `Workload quarantined`) or 404 instead.
- `/agents/token` answers 400 `Challenge mismatch` when the delegation changed owner between the challenge and the token request; request a new challenge.

The token is minted from a strongly consistent read of the identity taken after every other lookup the request makes, so a quarantine, revocation, expiry, appraisal change or re-authorize that lands while the request is in flight applies to it: it carries the entitlements, lifetime (`short_lived`), swarm and `state_version` of that read, and its `exp` is bounded by that read's `appraised_until`. A token whose `exp` would not be after its `iat` is never minted: the request is refused with `Forbidden: agent appraisal expired; it needs a fresh appraisal` when the appraisal has ended, or `Delegation expired` when the delegation has.

### Entitlements every account holds

Two entitlements are held by every live account without being stored on it, so any account holder can delegate them and a mint keeps them whatever the owner stores:

| FQN | Meaning |
|---|---|
| `https://arkavo.net/attr/market/value/request` | The agent may ask the market (`https://market.arkavo.com`) for a purchase on its owner's behalf. The owner still pays. |
| `https://arkavo.net/attr/market/value/pay` | The agent may attempt a purchase at the market by itself (0.37.0). Identity only entitles the attempt: what it may buy, for how much and how often is the market's purchase authority, which identity neither stores nor signs into the token. Separate from `request`, so an agent that may ask cannot spend. |

- Each name is matched exactly, and each is delegated by itself: holding one never implies the other. No other value of `https://arkavo.net/attr/market/` is held by anyone, and none can be stored on an account (`PUT /admin/users/{id}/entitlements` answers 400).
- They appear only in agent tokens whose owner delegated them, never in a person's own token.
- **Audience.** An agent token's `aud` is the whole `AGENT_TOKEN_AUDIENCES` list; there is no per-request audience. Once that list includes the market, every agent token names both the platform and the market. A verifier must therefore not rely on `aud` alone: the market requires its entitlement and a per-request signature by the `cnf` key (arkavo-com/market `docs/market-identity-interface.md`, "Requests: the tokens identity issues"), and the platform ignores an entitlement it does not define.

## Refusal bodies (part of v3)

Every error response from the endpoints below has a `text/plain` body. Clients such as arkavo-edge sort 403s by this text, so the bodies below are part of this contract: changing any of them is a new contract version.

| Body (exact, no trailing newline) | Since | Status | Returned by | Meaning |
|---|---|---|---|---|
| `Workload quarantined` | v1 | 403 | `/agents/challenge`, `/agents/token`, `/agents/authorize`, `/agents/{did}/appraisal` | The identity's quarantine latch is set. Unchanged from v1: "workload" now means the agent identity. Takes precedence over `Delegation revoked` and `Delegation expired`: a latched key gets this body whatever its delegation's liveness. |
| `Delegation revoked` | v1 | 403 | `/agents/challenge`, `/agents/token`, `/agents/{did}/appraisal` | Revoked by `DELETE /agents/delegations/{did}`. |
| `Forbidden: agent has not confirmed its owner` | v3 | 403 | `/agents/challenge`, `/agents/token`, `/agents/{did}/appraisal`, `/agents/{did}/quarantine`, `/agents/{did}/recover` | A claim waits for the agent's key to agree. The agent reads it (`POST /agents/claim`) and agrees (`POST /agents/confirm`), or the owner authorizes again with a `proof`. |
| `Forbidden: agent is unassessed; it needs an appraisal` | v2 | 403 | `/agents/challenge`, `/agents/token` | No current appraisal: a row written before v2 (the owner authorizes again), or a recovered identity (a Guardian appraises it). |
| `Forbidden: agent appraisal expired; it needs a fresh appraisal` | v2 | 403 | `/agents/challenge`, `/agents/token` | Suspended: the owner (authorize or `/appraisal`) or a Guardian (`/appraisal`) renews it. |
| `Forbidden: agent was recovered; only a Guardian may appraise it` | v2 | 403 | `/agents/authorize`, `/agents/{did}/appraisal` (owner) | The owner may not appraise a key it has recovered; the owner's path back is a new key. |
| `Forbidden: passkey assertion is older than the owner appraisal lifetime; sign in again` | v2 | 403 | `/agents/authorize`, `/agents/{did}/appraisal` (owner) | The owner's passkey assertion is older than `AGENT_OWNER_APPRAISAL_TTL_SECONDS`: sign in again (a fresh passkey tap) and retry. |

v1's `Forbidden: delegation predates workloads; …` and `Forbidden: agent DID is not the workload's current binding` are not returned. Other 4xx bodies are informative and may change within v3. A client that sorts 403s by text (arkavo-edge) must know every row; the "v3" row is the one a v2 client lacks.

## Operator authorization (owner bootstrap appraisal)

`POST /agents/authorize`

Authentication, first match wins:
- `X-Auth-Token: <passkey auth CWT>` (the 1-hour CWT from `POST /authenticate`); or
- `Authorization: Bearer <OIDC access token>` carrying scope `agents:delegate` (see below). Considered only when `X-Auth-Token` is absent.

Request (JSON):

| Field | Type | Rule |
|---|---|---|
| `agent_did` | string | `did:key:z6Mk…` (Ed25519): the identity. The key must be a valid Ed25519 point that is not small-order (weak); any other key is 400. |
| `name` | string | a label for people; not an identifier. 1–64 characters, no control characters; anything else is 400. |
| `entitlements` | string[] | each held by the owner now (see "Entitlements every account holds"); empty is refused (403) |
| `swarm` | string | optional, 1–128 chars when present: the SwarmKit `kit_id`. Omit it (or send `null`) before the agent has a kit; an empty string is 400. |
| `short_lived` | bool | optional, default `false`: tokens for this delegation live ≤ 300 s |
| `proof` | string | optional (or `null`), v3: the agent key's agreement to the authorizing owner, below. Checked whenever it is sent, under either `AGENT_OWNER_PROOF`; one that does not hold is 400 and nothing is written. |

A v1 `workload_name` field is ignored.

Response 200: `{"success": true, "message": "Agent authorized successfully", "agent": "did:key:…", "state": "eligible", "state_version": 1, "appraised_until": 1790043200, "confirmed": true}`

- `confirmed` (v3): the agent's key has agreed to this owner, in this request or before.
- Under `AGENT_OWNER_PROOF=enforce` an authorize that starts something the key has not agreed to is written as a claim that waits: 200 with `"state": "unassessed"`, `"confirmed": false`, `"message": "Waiting for the agent to confirm its owner"`, and the `appraised_until` the appraisal will have.

The per-owner agent limit (`MAX_AGENTS_PER_USER` live delegations) applies only when an authorize adds a delegation; re-authorizing a live one the owner already holds (including a row written before v2) is never refused for it.

Semantics:
- Authorize writes the delegation and the owner's appraisal: `state = eligible`, `appraised_by = owner`, and `appraised_until` = the owner's passkey assertion time + `AGENT_OWNER_APPRAISAL_TTL_SECONDS`, never later than now + that. The assertion time is the passkey auth CWT's `iat` (its `auth_time` once renewed by `POST /session/refresh`, docs/session-renewal.md), or the Bearer token's `auth_time` (a refreshed token keeps the original). Once that moment has passed, authorize is refused (403 `Forbidden: passkey assertion is older than the owner appraisal lifetime; sign in again`).
- A new DID starts at `state_version = 1`.
- Authorizing the same DID again as its owner, while its delegation is live, replaces the delegation (entitlements, `short_lived`, `swarm`) and renews the appraisal. Omitting `swarm` keeps the current one. `state_version` is unchanged if the identity was `eligible` (or `suspended`) and the swarm stays the same; it increases by 1 if the swarm changes (including the first specialization, no swarm → a kit) or the identity was `unassessed`.
- Authorizing a DID whose delegation was revoked or has expired starts a new delegation: `state_version` increases by 1, so no token of the old delegation passes the platform again. This also applies to a revoked or expired delegation of another owner.
- The write is conditioned on the row the server read, not only its `state_version` (a renewal keeps that): a renewal lands only while the delegation is still the owner's and live, and a new delegation replaces a revoked or expired one only while it is still revoked or expired and still its previous owner's. When the row changed in between, the server reads it again and decides again, so another owner's concurrent renewal is answered 409, never taken over.
- Refused (403 `Workload quarantined`) while the DID's latch is set, whatever its delegation's liveness: revoking or letting a delegation expire is no way out of quarantine.
- Refused (403 `Forbidden: agent was recovered; only a Guardian may appraise it`) once the DID has been recovered.
- Refused (409) while another owner's delegation of the DID is live, including one written before v2. v3: with two exceptions. A claim that waits never stands in another owner's way, and a live delegation the key never agreed to gives way to a request whose `proof` names its owner. Both start a new delegation (`state_version + 1`), conditioned on the key still not having agreed. A delegation the key agreed to stands until it is revoked or expires.
- v3: renewing a live delegation needs no agreement, so one from before v3 is renewed as before. Anything else (a new DID, a revoked or expired delegation, a claim that waits) needs the key's agreement, in `proof` or from before: the last owner a key agreed to is remembered on the identity, so that owner may authorize it again without a new proof until the key agrees to another one.
- v3: the key's agreement lifts neither the quarantine latch nor a recovery.
- A delegation row written before v2 has no state: it reads as `unassessed` at `state_version = 0`, cannot mint, and its own owner's authorize upgrades it (`state_version = 1`).

Errors: 400 invalid DID or field, a `proof` that does not hold, or the owner already holds `MAX_AGENTS_PER_USER` live delegations (a new delegation only); 422 missing required JSON field (`agent_did`, `name`, `entitlements`); 401 missing, invalid or stale operator credential; 403 entitlements empty or not held, scope or client not allowed, quarantined, recovered, or a passkey assertion older than the appraisal lifetime; 409 live delegation of another owner, or `agent changed concurrently; retry`.

## The agent's agreement to its owner

New in v3. The agent's key signs a message that names the owner. Every proof an agent sends has the same form:

```
proof = <unix_ts>.<base64url-no-pad Ed25519 signature>
```

`unix_ts` is decimal seconds and at most 300 s from the server's time, either way. The signature is verified strictly against the key in the DID. The signed bytes are UTF-8 and start with a line that fixes the purpose, so neither message can stand for the other, for a challenge or for a Guardian's enrollment:

| Purpose | Sent to | Signed bytes |
|---|---|---|
| agree to an owner | `/agents/authorize`, `/agents/confirm` | `"arkavo-agent-owner" "\n" owner_uuid "\n" agent_did "\n" unix_ts` |
| ask who claims the key | `/agents/claim` | `"arkavo-agent-claim" "\n" agent_did "\n" unix_ts` |

`owner_uuid` is the owner's account UUID, hyphenated, lower case, without the `arkavo:` prefix that an access token's `sub` has. `agent_did` is the DID exactly as sent. The agreement names the owner, so no other account can use it, and it is dated, so an old one does not count again once the key has moved on.

An agent agrees only to an owner the person running it has approved. `owner_username` is a label its account chose and can change; `owner` is what the signature covers and what the agent token's `arkavo_account_id` will carry, so an agent that knows its owner compares that.

**When the agent knows its owner at authorize** (one program holds the agent's key and the owner's sign-in): send `proof` with the authorize. The delegation is in force at once.

**When it does not** (the owner scans the agent's QR code): the owner authorizes without a proof, and the agent then agrees:

1. `POST /agents/claim` until it answers 200. It answers 404 until somebody has authorized the key; ask again after a few seconds.
2. Show the owner and the entitlements to the person at the agent.
3. On approval, `POST /agents/confirm` with that `owner`. The agent can run the challenge exchange from then on.

Under `log` the same calls work on a delegation already in force: the agreement is recorded and changes nothing else.

While a claim waits:

- `/agents/challenge` and `/agents/token` answer 403 `Forbidden: agent has not confirmed its owner`, as do quarantine, recover and `/appraisal` for the claimant and its Guardians, so a claim leaves no mark on the key.
- Once the claim is revoked or expired, quarantine, recover and `/appraisal` still answer that; `/agents/challenge` and `/agents/token` answer 403 `Delegation revoked` or `Delegation expired`, as for any dead delegation.
- `GET /agents/{did}/status` answers 404.
- Any account may authorize the DID in its place.
- Its owner sees it in `GET /agents/delegations` (`"state": "unassessed"`, `"confirmed": false`, `"appraised_until": null`) and may revoke it.

### `POST /agents/claim`

No credential but the proof. Request: `{"agent_did": "did:key:…", "proof": string}`.

Response 200:

```json
{ "agent": "did:key:…", "owner": "<owner account UUID>", "owner_username": "alice",
  "name": "build agent", "entitlements": ["https://…"],
  "state": "unassessed", "appraised_until": 1790043200, "confirmed": false }
```

It describes the live claim or delegation on the key. `state` is as defined under **States**; `appraised_until` is when the owner's appraisal ends, also while the claim waits. The proof is checked before anything is read, so only the key's holder learns who the owner is.

Errors: 400 invalid DID; 401 `Invalid proof: …` when the proof does not hold; 403 the request carries `X-Guardian-Signature`; 404 `Delegation not found`: nobody claims the key, the claim was revoked or has expired, or its owner's account is gone; 422 missing field; 429 with `Retry-After`.

### `POST /agents/confirm`

No credential but the proof. Request: `{"agent_did": "did:key:…", "owner": "<owner account UUID>", "proof": string}`.

Response 200: as for `/agents/claim`, after the call.

- A claim that waits becomes `eligible` until its `appraised_until`, `state_version + 1`. An appraisal that ended meanwhile leaves it `suspended`: the owner renews it as usual.
- A delegation already in force has the agreement recorded; `state` and `state_version` stay as they are.
- Repeating it changes nothing.

Errors: 400 invalid DID or `owner`; 401, 403 (Guardian), 422 and 429 as for `/agents/claim`; 403 `Workload quarantined`; 404 `Delegation not found` as for `/agents/claim`, or `owner` is not the account that claims the key now (read the claim again); 409 `agent changed concurrently; retry`.

## The `agents:delegate` OIDC scope

Unchanged from v1.

- Requested at `GET /oauth/authorize` as part of `scope` (e.g. `openid offline_access agents:delegate`) by a client listed in `AGENT_DELEGATE_CLIENT_IDS` (production: `arkavo-edge`). Other clients get `error=invalid_scope` on their redirect URI.
- The user must authenticate with `X-Auth-Token: <passkey auth CWT>`. A registration CWT gets `error=invalid_scope`. Since 0.48.0 `/oauth/authorize` accepts a passkey only, for every scope: an `idp` other than `webauthn`, or an Apple id_token, gets `error=invalid_request` (`only passkey sign-in is supported`).
- The access token carries `scope` (text key, the granted space-separated scope string) and `auth_time` (text key, integer seconds: the WebAuthn assertion time behind the passkey auth CWT, its `iat`, or its own `auth_time` when it was renewed). Refreshed access tokens carry the original `auth_time`; refresh never renews it.
- `/agents/authorize`, quarantine, recover and appraisal accept the token, as `Authorization: Bearer`, when: signature and `iss` verify; `exp` has not passed; `scope` contains `agents:delegate` (else 403); `aud` contains an `AGENT_DELEGATE_CLIENT_IDS` entry (else 403); `idp = "webauthn"` (else 403); `auth_time` is present and `now − auth_time` is within the endpoint's limit (else 401: run the passkey ceremony again). Limits: authorize, quarantine and appraisal 3600 s; recover 300 s.
- On every one of those endpoints `X-Auth-Token` takes precedence: the Bearer token is considered only when `X-Auth-Token` is absent.
- An access token sent as `X-Auth-Token` is refused (401 `Unauthorized: X-Auth-Token must be a passkey auth CWT`): a token carrying `scope` is never a passkey auth CWT, whatever its audience. A renewed passkey auth CWT (`POST /session/refresh`) carries `auth_time` but no `scope`, and is accepted with `auth_time` as its assertion time, so it never passes for a fresh sign-in.
- `GET /oauth/authorize` honours the OIDC `max_age` parameter (integer seconds, ≥ 0) for passkey sign-in: when the presented passkey auth CWT's assertion time (`iat`, or `auth_time` once renewed) is more than `max_age` seconds old, it answers `401 {"error": "login_required", …}`, and the client runs a new passkey authentication and retries. Clients that need a fresh assertion — e.g. before `recover`, which needs `auth_time` ≤ 300 s old — send `max_age=300`.

## Appraisal

`POST /agents/{did}/appraisal`

Callers:
- an enrolled Guardian of the agent's owner (`X-Guardian-Signature`, below), checked first; or
- the owner, with `X-Auth-Token: <passkey auth CWT>` or, when that header is absent, `Authorization: Bearer <agents:delegate access token>` with `now − auth_time ≤ 3600`.

Request: `{"appraised_until": <unix seconds> | null, "evidence_ref": string (1–1024 chars, no control characters) | null}`. Both fields are optional.

- The caller's latest: for the owner, its passkey assertion time (auth CWT `iat`, a renewed auth CWT's `auth_time`, or Bearer `auth_time`) + `AGENT_OWNER_APPRAISAL_TTL_SECONDS`, never later than now + that, and refused (403 `Forbidden: passkey assertion is older than the owner appraisal lifetime; sign in again`) once past; for a Guardian, `now + AGENT_GUARDIAN_APPRAISAL_MAX_SECONDS`.
- `appraised_until` omitted: the caller's latest.
- `appraised_until` present: must be later than now (else 400); a value beyond the caller's latest is lowered to it. The response reports the value stored.
- `evidence_ref` is recorded for audit and not returned.
- The most recent appraisal wins: an appraisal sets `appraised_until` outright, not by extending whatever value is stored, so a Guardian renewal of an owner-appraised agent can shorten a 12 h owner appraisal down to at most 15 min — and it changes `appraised_by` to `guardian`.
- The owner may also use this endpoint to move a track-1 (pre-v2) row from `unassessed` straight to `eligible`, the same as any other owner appraisal. Re-authorizing (`POST /agents/authorize`) does the same and also refreshes the delegation (entitlements, `short_lived`, `swarm`).

Response 200: the status body (below) after the call: `state = eligible`, `appraised_by` = `owner` or `guardian`.

- `unassessed` → `eligible`: `state_version + 1`.
- `eligible` (or `suspended`) → `eligible`: `state_version` unchanged.

Errors: 400 bad body, bad DID, or an `appraised_until` not in the future; 401 bad or missing credential, stale `auth_time`, or a replayed, unknown or revoked Guardian signature; 403 the agent belongs to another owner, `Forbidden: agent has not confirmed its owner`, `Workload quarantined`, `Delegation revoked`, `Delegation expired`, the owner appraising a recovered key (`Forbidden: agent was recovered; only a Guardian may appraise it`), an owner assertion older than the appraisal lifetime (`Forbidden: passkey assertion is older than the owner appraisal lifetime; sign in again`), or a Guardian whose enrolled key is the agent's own key (`Forbidden: an agent cannot appraise itself`); 404 unknown DID; 409 `agent changed concurrently; read its status and retry` (the write is conditioned on the version read and on the delegation being live, so a concurrent revocation or quarantine makes it re-read).

## Quarantine

`POST /agents/{did}/quarantine`

Callers:
- the owner, with `X-Auth-Token: <passkey auth CWT>` or, when that header is absent, `Authorization: Bearer <agents:delegate access token>` with `now − auth_time ≤ 3600`; or
- a Guardian enrolled by that owner (`X-Guardian-Signature`, below). `X-Guardian-Signature` is checked before either owner credential.

Request: `{"incident": string (1–256 chars, no control characters), "evidence_ref": string (1–1024 chars, no control characters) | null}`. `evidence_ref` is optional: omit it or send `null`; an empty string is refused (400).

Response 200: the status body after the call.
- Not latched → `quarantined`: latches, `state_version + 1`, records `incident`, `evidence_ref`, who and when. This applies whatever the delegation's liveness: the latch is on the key. The write is conditioned on the owner and the `state_version` the server read: a key reassigned to another owner in between is refused (403), and a concurrent state change is re-read (up to three times, then 409).
- Already quarantined with the same `incident`: 200, nothing changes (same `state_version`).
- Already quarantined with a different `incident`: 409, nothing changes.
- Not latched, and `incident` equals the incident the last recovery cleared (`last_cleared_incident`): 409, nothing changes. A cleared incident cannot re-latch; report a new incident id.

Errors: 400 bad body or DID; 401 bad or missing credential, stale `auth_time`, or a replayed Guardian signature; 403 caller is neither the owner nor one of the owner's Guardians, the Bearer token lacks the scope or the client, or `Forbidden: agent has not confirmed its owner`; 404 unknown DID; 409 as above, or `agent changed concurrently; retry` when the write raced a concurrent change (e.g. a recovery landing between the read and the write) — retry the request.

The latch holds until recovery. While quarantined, `/agents/challenge`, `/agents/token`, `/agents/authorize` and `/agents/{did}/appraisal` refuse the DID with 403 `Workload quarantined`, also once its delegation is revoked or expired.

## Recovery

`POST /agents/{did}/recover`

Caller: the owner only, with a passkey assertion at most 300 s old: `X-Auth-Token: <passkey auth CWT>` whose `iat` is at most 300 s old or, when that header is absent, `Authorization: Bearer <agents:delegate access token>` with `now − auth_time ≤ 300`. Guardians, agent tokens and service CWTs cannot recover.

Request: `{"incident": string (1–256 chars, no control characters)}` — must equal the latched incident.

Effect, in one conditional write: `state = unassessed`, `state_version + 1`, `incident` cleared and recorded as `last_cleared_incident`, `recovered_at` set, the appraisal removed. The delegation itself is kept, and `recovered_at` is never removed. **Once recovered, the key is Guardian-appraised for the rest of its delegation; the owner's path back is a new key.** The identity mints again only after a Guardian appraises it, and Guardian renewals (each at most 15 min) keep it eligible, as for any key — but an appraisal never extends the delegation itself: the owner may not re-authorize this key (authorize and `/appraisal` answer 403 `Forbidden: agent was recovered; only a Guardian may appraise it` for that key from now on, so the owner cannot change its entitlements, swarm, or delegation lifetime either), so a recovered key stops minting at most `AGENT_DELEGATION_DAYS` (30) days after its last authorize, even while a Guardian keeps appraising it — the owner's path from there is a new key. Until a Guardian is enrolled for the owner, a recovered identity stays `unassessed`; the owner authorizes a new key instead.

Response 200: the status body. Errors: 400 malformed or empty JSON body, bad DID, or a bad `incident`; 401 missing, invalid or stale credential; 403 not the owner, the Bearer token lacks the scope or the client, or `Forbidden: agent has not confirmed its owner`; 404 unknown DID; 409 not quarantined, incident mismatch, or concurrent change; 415 if `Content-Type` isn't `application/json`; 422 missing or mistyped `incident` field.

## Revocation

`DELETE /agents/delegations/{did}` (the owner: `X-Auth-Token` passkey auth CWT, or from 0.37.0 an `agents:delegate` `Authorization: Bearer` token of an allowlisted client whose `auth_time` is at most 3600 s old, as for quarantine; `X-Auth-Token` wins when both are sent; a Guardian is refused) sets `revoked_at` and increases `state_version` by 1, in one write conditioned on the owner and the version the server read, so no concurrent renewal or appraisal can clear the revocation and keep its version. Response 204, also for an already revoked delegation (which moves the version again). The cascade to child delegations (none while every delegation is depth 0) moves each child's version too.

## Agent status

`GET /agents/{did}/status`

Authentication: `X-Auth-Token: <service CWT>` — an access token from `POST /oauth/token` `grant_type=client_credentials` (so `arkavo_roles` contains `service-account` and `sub = client:<client_id>`) for a client listed in `AGENT_STATUS_CLIENT_IDS`. Not `Authorization: Bearer`.

Response 200 (`Cache-Control: no-store`):

```json
{ "agent": "did:key:…", "owner": "<owner account UUID>", "swarm": "<kit_id>",
  "state": "eligible", "state_version": 42,
  "appraised_until": 1790000900, "appraised_by": "guardian",
  "incident": null, "valid_until": 1790000005 }
```

- Read with a strongly consistent read of the identity's row.
- `state` is `unassessed`, `eligible`, `suspended` or `quarantined`; authnz-rs derives `suspended`.
- `valid_until = now + 5` (seconds), and no later than `appraised_until` while `eligible`. A consumer caches for at most `min(valid_until − now, 5)` seconds. The status lease and the appraisal are different clocks: the lease bounds how stale an answer may be, the appraisal how long the identity stays eligible.
- `state_version` as defined under **States**. `appraised_until` and `appraised_by` (`owner` or `guardian`) are `null` until the identity is appraised, and again after recovery. `swarm` is `""` while the agent has no swarm.
- `owner` equals the agent token's `arkavo_account_id`.
- A DID with no delegation, whose delegation is revoked or expired, or whose claim waits for the agent's key (v3), answers 404 — unless its quarantine latch is set, which is reported (200, `quarantined`, with the incident) whatever the delegation's liveness.

Errors: 400 malformed DID; 401 missing or invalid token; 403 not a service CWT or client not allowlisted; 404 as above.

Platform rule (informative; opentdf-platform, arkavo entity resolver): withhold an agent token's entitlements when the status call fails or is non-200, `state ≠ eligible`, `state_version` is 0 or lower than the last one seen for the DID (the per-DID high-water mark), the token's `arkavo_state_version` is missing or differs from `state_version` in either direction, `agent ≠ sub`, the token has no `arkavo_swarm`, `swarm ≠ arkavo_swarm`, or `owner ≠ arkavo_account_id`. A token carrying `arkavo_state_version` is checked as an agent's whatever else it carries.

## Guardians

`POST /guardians`

Caller: the owner (`X-Auth-Token` passkey auth CWT, with a passkey assertion at most 300 s old, as for recovery; an older one is 401 since 0.60.0). Request: `{"public_key": "<base64url, no padding, 32-byte Ed25519 public key>", "name": string (1–64 chars), "proof": "<base64url, no padding, Ed25519 signature>"}`. `proof` is the Guardian key's signature, verified strictly, over the UTF-8 bytes `"arkavo-guardian-enroll" "\n" owner_uuid "\n" public_key`, where `owner_uuid` is the enrolling owner's account UUID (hyphenated, lower case; the account the auth CWT authenticates, not an `arkavo:` prefixed form) and `public_key` is the base64url string sent. Proof of possession stops anyone who merely learns a Guardian's public key from enrolling it first, and binding the owner stops a captured proof from being replayed by another owner. `guardian_id` is not chosen by the caller: it is a UUID derived from the enrolled key's SHA-256, so the same key always enrolls under the same id. Response 200: `{"guardian_id": "<uuid>"}`. Errors: 400 key not 32 bytes, not a valid point, or weak (small-order), or `proof` missing, malformed, or not a valid signature by that key over that owner's enrollment; 401; 409 the key is already enrolled — by any owner, including a Guardian since revoked. A key enrolls at most once, so it has exactly one replay clock, and a revoked key cannot come back with a fresh one; enroll a new key instead.

`GET /guardians` (0.60.0)

Caller: the owner (`X-Auth-Token` passkey auth CWT). Response 200: `{"guardians": [{"guardian_id": "<uuid>", "name": string, "public_key": "<base64url, no padding>", "created_at": <unix>, "revoked": bool, "revoked_at": <unix, only when revoked>}]}`: every Guardian the owner enrolled, revoked ones included, so an owner can see which keys may quarantine and appraise its agents. Errors: 401; 403 the request carries `X-Guardian-Signature`; 429 with `Retry-After`.

`DELETE /guardians/{guardian_id}`

Caller: the owner who enrolled the Guardian (`X-Auth-Token` passkey auth CWT). No body. Response 204, also when the Guardian is already revoked. Errors: 401 missing or invalid credential; 403 the Guardian was enrolled by another owner, or the request carries `X-Guardian-Signature`; 404 unknown `guardian_id` (including one that is not a canonical UUID). From then on the Guardian's requests are refused with 401 and the same body as an unknown `guardian_id`, however they are signed. Quarantines it already latched stay latched (recovery clears them) and keep `guardian:<guardian_id>` as who latched them; appraisals it made stay until they expire.

Guardian request authentication:

```
X-Guardian-Signature: <guardian_id>.<unix_ts>.<base64url-no-pad Ed25519 signature>
signed bytes (UTF-8): METHOD "\n" PATH "\n" unix_ts "\n" hex(sha256(body))
```

- `METHOD` upper case (`POST`); `PATH` is the request path exactly as sent, without query string (for example `/agents/did:key:z6Mk…/appraisal`); `unix_ts` decimal seconds; `hex` lower case; `body` the exact request body bytes (empty body hashes the empty string).
- `|now − unix_ts| ≤ 60` s.
- Verified with strict Ed25519 verification against the public key enrolled under `guardian_id`, never a key carried by the request. A `guardian_id` that is not a canonical UUID (hyphenated, lower case), unknown, or revoked is refused (401) exactly as a signature that does not verify.
- Replay protection: the server stores `last_signed_at`, the `unix_ts` of the most recent request from that Guardian whose signature verified — the clock advances whenever a request's signature verifies, regardless of whether the request then succeeds or is refused for another reason. A request whose `unix_ts` is not strictly greater than `last_signed_at` is refused (401), even inside the ±60 s window. A Guardian therefore sends at most one request per second, with increasing timestamps; a Guardian renewing appraisals for several agents spaces its requests accordingly.
- Guardian throughput: because a Guardian's signed requests all share this one replay clock with whole-second timestamps that must strictly increase, a Guardian makes at most one signed request per second — about 900 agents at the 15-minute Guardian appraisal cap, fewer if it keeps headroom for quarantines. A Guardian client should allocate timestamps monotonically (`max(now, last + 1)`) and never send signed requests in parallel; a renewal and a quarantine stamped with the same second collide, and the second one to reach the server gets 401.
- A Guardian may call only quarantine and appraisal, only for its owner's agents. Any other agent-plane request carrying `X-Guardian-Signature` (`/agents/authorize`, `/agents/claim`, `/agents/confirm`, `/agents/delegations`, `/agents/challenge`, `/agents/token`, recover, status, `POST /guardians`, `GET /guardians`, `DELETE /guardians/{guardian_id}`) gets 403 whether or not the signature verifies. That 403 applies to a well-formed request: a malformed JSON body or query string on one of those endpoints is rejected by request parsing (400/415/422) before the handler runs — quarantine and appraisal are the exception, since they read the raw body themselves and authenticate the caller (Guardian or owner) before parsing it as JSON.
- Out of scope in v3: the Guardian's own health state, its observation pipeline, and escalation to the owner (the Guardian notifies the owner through its own channel, arkavo-edge#630 CAEP/SSF).

## Discovery

`GET /.well-known/agent-configuration` carries `agent_state_endpoint` (`<issuer>/agents/{did}`: a template; append `/quarantine`, `/recover`, `/appraisal` or `/status`), `guardian_registration_endpoint` (`<issuer>/guardians`), `short_lived_token_lifetime_seconds` (`min(agent_token_lifetime_seconds, 300)`), `agent_status_lease_seconds` (5), `owner_appraisal_ttl_seconds`, `guardian_appraisal_max_seconds`, `agent_claim_endpoint` (`<issuer>/agents/claim`) and `agent_confirmation_endpoint` (`<issuer>/agents/confirm`), both new in v3, and `contract_version` (`"v3"`). v1's `agent_workloads_endpoint` and `workload_status_lease_seconds` are gone.
