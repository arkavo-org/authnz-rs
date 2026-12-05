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
  and `FACTS_KAS_MLKEM_KID`, `POST /age-range` returns `503` and setting
  `GEOIP_MMDB_PATH` alone fails startup.
- **Zero logging:** Neither peer IPs, locations, age ranges, nor TDF payloads
  are ever logged.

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
| `FACTS_POLICY_ATTRIBUTE` | Optional TDF policy attribute FQN (default `https://arkavo.net/attr/subject-facts/value/read`). |
| `GEOIP_MMDB_PATH` | Optional local MaxMind DB (`.mmdb`) path for server-side IP geolocation from `ConnectInfo<SocketAddr>` (never `X-Forwarded-For`). Requires `FACTS_KAS_*`. |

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
  retires or is deleted.
- On `POST /session/refresh`, `authnz-rs` copies `age_range_tdf` verbatim into
  the new `FactsBundle` without decrypting it.
- `bracket` is server-computed for OpenTDF's `IN` / `NOT_IN` subject mappings:
  `"<lo>-<hi>"`, `"<lo>+"`, or `"0-<hi>"`.
- Allowed `declaration` values: `self_declared`, `guardian_declared`,
  `confirmed`, `checked_by_other_method`, `guardian_checked_by_other_method`,
  `government_id_checked`, `payment_checked`, `unknown`.

### 2. Location TDF (minted per passkey CWT, never stored on the session)

```json
{
  "v": 1,
  "kind": "location",
  "sub": "<user_id UUID>",
  "facts_id": "<facts_id>",
  "exp": 1790003600,
  "location": {
    "country": "US",
    "region": "US-TX"
  }
}
```

- `country`: ISO 3166-1 alpha-2 uppercase country code.
- `region`: optional ISO 3166-2 uppercase subdivision code (`<COUNTRY>-<SUB>`).
- Re-resolved from `ConnectInfo<SocketAddr>` on every `POST /session/refresh`
  so traveling viewers get their current region automatically.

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
key (`DCAppAttestService.generateAssertion`):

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
  "lowerBound": 18,
  "upperBound": null,
  "declaration": "self_declared"
}
```

Identity verifies the single-use challenge, session ownership/liveness, device
ownership, `APP_ATTEST_APP_ID` (when set), App Attest signature, and monotonic
counter; seals `age_range` as an ML-KEM-1024 TDF-CBOR onto `session#<id>`;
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
Returns `404` when unknown/expired, or `200 OK` with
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
