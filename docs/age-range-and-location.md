# Encrypted Subject Facts: Location and Declared Age Range (TDF-CBOR + ML-KEM-1024)

Personal subject facts (`age_range` and `location`) are encrypted as
spec-compliant **TDF-CBOR** documents (`tdf = "cbor"`, `version = [1, 0, 0]`,
`type = "mlkem-wrapped"`, FIPS 203 ML-KEM-1024) to the OpenTDF platform's KAS
public key and referenced from passkey auth CWTs via a compact opaque
`arkavo_facts_id` claim (~43 chars).

- **No plaintext personal facts in CWTs:** Services that verify passkey auth
  CWTs (`tdf-iroh-s3`, `arkavo-rs`, `owner-kas`, `activity`) see only an opaque
  `arkavo_facts_id` they cannot dereference.
- **No plaintext personal facts in DynamoDB or Redis:** `authnz-rs` holds only
  the platform's ML-KEM-1024 **public** key and never decrypts `age_range` or
  `location` after sealing them.
- **Fail closed:** Without `FACTS_KAS_URL`, `FACTS_KAS_MLKEM_PUBLIC_KEY_PATH`,
  and `FACTS_KAS_MLKEM_KID`, both age-range routes return `503` (the
  challenge too, so a client never spends an App Attest assertion) and setting
  `GEOIP_MMDB_PATH` alone fails startup.
- **Zero logging:** Neither peer IPs, locations, age ranges, nor TDF payloads
  are ever logged.
- **App set required:** Both age-range routes answer `503` while
  `APP_ATTEST_APP_ID` is empty: with no app set, an app under any Apple team
  could bind a key and claim any age.

`arkavo_facts_id` appears **only on passkey auth CWTs** (`POST /authenticate`,
`POST /age-range`, `POST /session/refresh`) and is omitted when neither fact is
present. When the session has an attached `age_range_tdf`, the CWT also carries
the presence-only boolean `arkavo_age_shared: true` (omitted otherwise) so the
client can tell whether age facts are attached without revealing the bracket or
declaration. Neither claim ever appears on ~99-year registration tokens, OIDC
access tokens, DeviceCheck assertion tokens, or purpose tokens.

## Configuration

| Variable | Purpose |
|---|---|
| `FACTS_KAS_URL` | KAS URL written into TDF-CBOR `keyAccess[0].url` (e.g. `https://platform.arkavo.net/kas`). |
| `FACTS_KAS_MLKEM_PUBLIC_KEY_PATH` | Path to the platform KAS's ML-KEM-1024 SPKI `PUBLIC KEY` PEM (OID `2.16.840.1.101.3.4.4.3`). |
| `FACTS_KAS_MLKEM_KID` | KAS key ID written into `keyAccess[0].kid` (required for `mlkem-wrapped`). |
| `FACTS_POLICY_ATTRIBUTE` | Optional TDF policy attribute value FQN, `https://<host>/attr/<name>/value/<value>` (default `https://arkavo.net/attr/subject-facts/value/read`); anything else fails startup. |
| `GEOIP_MMDB_PATH` | Optional local MaxMind DB (`.mmdb`) path for server-side IP geolocation from `ConnectInfo<SocketAddr>` (never `X-Forwarded-For`). Requires `FACTS_KAS_*`. Startup fails when the file cannot be opened or parsed, or is an ASN database (it loads but holds no countries); another type whose name says neither country nor city loads with a warning. IPv4, IPv6 and IPv4-mapped peers resolve in both IPv4 and IPv6 databases. |

## Encrypted TDF-CBOR Payloads

Each TDF-CBOR is AES-256-GCM encrypted with a fresh 32-byte payload key wrapped
via `mlkem-wrapped` (ML-KEM-1024) to `FACTS_KAS_MLKEM_PUBLIC_KEY_PATH`, tagged
with `FACTS_POLICY_ATTRIBUTE`, and protected by an `HS256` `policyBinding` and
`GMAC` `rootSignature`.

### 1. Age-Range TDF (per device session, stored verbatim on `session#<id>`)

```json
{
  "v": 1,
  "kind": "age_range",
  "sub": "<user_id UUID>",
  "session_id": "<session_id UUID>",
  "session_exp": 1790086400,
  "age_range": {
    "bracket": "18+",
    "lower_bound": 18,
    "declaration": "self_declared",
    "verified_at": 1790000000
  }
}
```

- Stored as opaque binary attribute `age_range_tdf` on the device-bound session
  row (`identity_links`, `session#<id>`, max 24 h); removed when the session
  retires or is deleted. A session that is simply abandoned keeps its row,
  `age_range_tdf` included, until DynamoDB TTL on `expires_at` removes it
  ([DEPLOYMENT_GUIDE](DEPLOYMENT_GUIDE.md), "Passkey sessions") or the
  account is deleted.
- Another device's session never inherits it: attaching it takes the
  session's own device key (`sessionProof`, below).
- On `POST /session/refresh`, `authnz-rs` copies `age_range_tdf` verbatim into
  the new `FactsBundle` without decrypting it. A renewal that read the row
  just before an age range was attached re-mints from the new row
  (`age_range_rev`), so the renewed token references it.
- `bracket` is server-computed for OpenTDF's `IN` / `NOT_IN` subject mappings:
  `"<lo>-<hi>"`, `"<lo>+"`, or `"0-<hi>"`.
- `declaration`: optional source from Apple's `AgeRangeDeclaration`, in
  snake_case: `self_declared`, `guardian_declared`, `confirmed`, and the six
  cases Apple has deprecated but shipping OS versions still deliver:
  `payment_checked`, `government_id_checked`, `checked_by_other_method`,
  `guardian_payment_checked`, `guardian_government_id_checked`,
  `guardian_checked_by_other_method`. Any other lowercase snake_case token (a
  case Apple adds later) is accepted and stored as `unknown`, which claims
  nothing; anything else is 400. The client signs the token it sent.

### 2. Location TDF (minted per passkey CWT, never stored on the session)

```json
{
  "v": 1,
  "kind": "location",
  "sub": "<user_id UUID>",
  "facts_id": "<facts_id>",
  "exp": 1790003600,
  "location": {
    "country": "US"
  }
}
```

- `country`: ISO 3166-1 alpha-2 uppercase country code.
- No region or anything finer, whatever the GeoIP database holds (0.61.2;
  before it, an optional ISO 3166-2 `region` was added where the database had
  one).
- Re-resolved from `ConnectInfo<SocketAddr>` on every `POST /session/refresh`
  so traveling viewers get their current country automatically.

## Endpoints

### `GET /age-range/challenge`

Requires a valid passkey auth CWT in `X-Auth-Token` (`ceremony` rate-limit
group). Returns a single-use 300 s challenge bound to the caller's account:

```json
{
  "challenge": "<base64url random token>",
  "expiresAt": 1790000300
}
```

### `POST /age-range`

Requires a valid passkey auth CWT in `X-Auth-Token` (`ceremony` rate-limit
group). After opening a session via `POST /session`, the client signs the
SHA-256 of the canonical newline-delimited payload with its bound App Attest
key (`DCAppAttestService.generateAssertion`), and signs the same payload with
the session's device key (the key given to `POST /session`; ES256 over the
UTF-8 bytes, raw r‖s, base64url, as for `POST /session/refresh`):

```text
arkavo-age-range-v1
<challenge>
<sessionId>
<lowerBound or empty>
<upperBound or empty>
<declaration or empty>
```

Request body:

```json
{
  "sessionId": "<session UUID from POST /session>",
  "challenge": "<challenge>",
  "keyId": "<App Attest keyId>",
  "assertion": "<standard base64 CBOR assertion>",
  "sessionProof": "<base64url raw r||s signature by the session device key>",
  "lowerBound": 18,
  "upperBound": null,
  "declaration": "self_declared"
}
```

The session proof means another device bound to the account cannot attach its
answer to a session it did not open, because it does not hold that session's
key. (`POST /session` accepts any P-256 key, so the proof shows the session's
key co-signed, not that it lives in the same hardware as the App Attest key.)

Identity verifies the single-use challenge, session ownership and liveness,
that the caller's token has not passed its `exp` (401 `token has expired`),
`sessionProof` against the session's device key (401 otherwise, checked before
the App Attest key so a refusal never spends its counter), device ownership,
the binding's app against `APP_ATTEST_APP_ID`, the App Attest signature, the
strictly monotonic counter (400 when it does not increase, including when a
concurrent request advanced it first), that the account still exists (401),
and seals the answer. Every refusal comes before anything is written. It then
advances the counter; stores the ML-KEM-1024 TDF-CBOR on `session#<id>`;
stores the encrypted `FactsBundle` in `EphemeralStore` (TTL = token lifetime);
and returns a fresh passkey auth CWT carrying `arkavo_facts_id` and
`arkavo_age_shared: true` (preserving `auth_time` and capped at
`min(caller.exp, session_deadline)`):

```json
{
  "token": "<passkey auth CWT carrying arkavo_facts_id>",
  "expiresAt": 1790003600,
  "ageRange": {
    "bracket": "18+",
    "lowerBound": 18,
    "declaration": "self_declared",
    "verifiedAt": 1790000000
  }
}
```

### `GET /facts/:facts_id`

Authorized exclusively to service CWTs (passed in `X-Auth-Token`) listed in
`ENTITY_CLIENT_IDS` or `ADMIN_CLIENT_IDS` (same gate as `GET /entities/:id`,
for `opentdf-platform`).
Returns `404` when unknown, expired or its account has been deleted (that
bundle is evicted), or `200 OK` with
`Cache-Control: private, max-age=<remaining>`:

```json
{
  "factsId": "<facts_id>",
  "sub": "<user_id UUID>",
  "exp": 1790003600,
  "ageRangeTdf": "<unpadded base64url TDF-CBOR>",
  "locationTdf": "<unpadded base64url TDF-CBOR>"
}
```

`opentdf-platform`'s composite ERS unwraps the TDF-CBORs in-process with its
own ML-KEM-1024 KAS key, verifies `policyBinding`, `rootSignature`, `sub`,
`session_exp` / `facts_id`, and caches the unwrapped properties by immutable
`facts_id`.
