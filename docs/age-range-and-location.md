# Plain-Fact Claims: Location and Declared Age Range

Passkey auth CWTs carry two optional plain-fact claims for downstream OpenTDF
subject mappings. Identity never makes content-access decisions from them;
OpenTDF policy combines these facts with content attributes to return `ALLOW`
or `DENY`. Neither claim's value is ever logged.

Both claims appear **only on passkey auth CWTs** (sign-in `POST /authenticate`,
session renewal `POST /session/refresh`, and `POST /age-range`). They are never
emitted on ~99-year registration tokens, OIDC access tokens, DeviceCheck
assertion tokens, or purpose tokens.

## `arkavo_location` (Server-Side IP Geolocation)

Derived at mint/renewal time from the socket peer IP (`ConnectInfo<SocketAddr>`)
against a local MaxMind DB (`.mmdb`) configured by `GEOIP_MMDB_PATH`.

- `X-Forwarded-For` is never read.
- Peer IPs are never logged or stored in DynamoDB.
- The app needs no CoreLocation permission (`Shared Location = No`).
- Omitted when `GEOIP_MMDB_PATH` is unset or when the peer IP does not resolve
  to a valid ISO 3166-1 alpha-2 country code.

CBOR map shape:

```json
{
  "country": "US",
  "region": "US-TX"
}
```

- `country`: ISO 3166-1 alpha-2 uppercase country code (always present when the
  claim is emitted).
- `region`: ISO 3166-2 uppercase subdivision code (`<COUNTRY>-<SUB>`, omitted
  when the database has no subdivision for the IP).

Because location is resolved at mint and renewal time, a traveling viewer's
region updates automatically on the next `POST /session/refresh`.

## `arkavo_age_range` (App Attest–Bound `DeclaredAgeRange`)

Asserted by the client from Apple's `DeclaredAgeRange` framework and proven
with an Apple App Attest assertion from a device already bound to the account
(`/device-check/attest`).

Because Apple answers for the person signed in to iCloud on that device, the
verified facts are stored **per device session** on the `identity_links`
session row (`session#<sessionId>`, max 24 h) — never globally on the account
row. Renewals on that session (`POST /session/refresh`) carry the same facts
without asking Apple again; another device's session (or a Creator-minted
session) never inherits them, and retiring or deleting the session removes
`age_range`.

CBOR map shape:

```json
{
  "bracket": "18+",
  "lower_bound": 18,
  "declaration": "self_declared",
  "verified_at": 1790000000
}
```

- `bracket`: server-computed canonical string for exact-match OpenTDF subject
  mappings (`IN` / `NOT_IN`):
  - both bounds: `"<lower>-<upper>"` (e.g. `"13-15"`, `"16-17"`)
  - lower bound only: `"<lower>+"` (e.g. `"18+"`, `"21+"`)
  - upper bound only: `"0-<upper>"` (e.g. `"0-12"`)
- `lower_bound`, `upper_bound`: optional inclusive bounds in years (`0..=150`,
  at least one required, `lower_bound <= upper_bound`).
- `declaration`: optional source from Apple's `AgeRangeDeclaration`
  (`self_declared`, `guardian_declared`, `confirmed`,
  `checked_by_other_method`, `guardian_checked_by_other_method`,
  `government_id_checked`, `payment_checked`, `unknown`).
- `verified_at`: Unix timestamp when identity verified the App Attest assertion.

### Endpoints

Both routes require a valid passkey auth CWT in `X-Auth-Token` and sit in the
`ceremony` per-peer rate-limit group.

#### 1. `GET /age-range/challenge`

Returns a single-use challenge (300 s TTL) bound to the caller's account:

```json
{
  "challenge": "<base64url random token>",
  "expiresAt": 1790000300
}
```

#### 2. `POST /age-range`

After opening a session via `POST /session`, the client builds the canonical
newline-delimited payload:

```text
arkavo-age-range-v1
<challenge>
<sessionId>
<lowerBound or empty>
<upperBound or empty>
<declaration or empty>
```

computes `clientDataHash = SHA256(utf8(payload))`, signs it via
`DCAppAttestService.generateAssertion(keyId, clientDataHash:)`, and posts:

```json
{
  "sessionId": "<session UUID from POST /session>",
  "challenge": "<challenge>",
  "keyId": "<App Attest keyId>",
  "assertion": "<standard base64 CBOR assertion>",
  "lowerBound": 18,
  "upperBound": null,
  "declaration": "self_declared"
}
```

Identity verifies the single-use challenge, session ownership and liveness,
device ownership, `APP_ATTEST_APP_ID` (when configured), ECDSA P-256 signature
over `SHA256(authenticatorData || clientDataHash)`, and strictly monotonic
counter, attaches `age_range` to that session row, and returns a fresh passkey
auth CWT preserving `auth_time` and capped at `min(caller.exp, session_deadline)`:

```json
{
  "token": "<passkey auth CWT>",
  "expiresAt": 1790003600,
  "ageRange": {
    "bracket": "18+",
    "lowerBound": 18,
    "declaration": "self_declared",
    "verifiedAt": 1790000000
  }
}
```
