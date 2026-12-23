# App Attest keys for verifiers: `GET /device-keys/:key_id`

**Status: implemented (0.58.0).**

**Audience:** a service that verifies App Attest assertions itself, made by
keys identity bound: the key-release service (arks) checks the assertion a
Mac app seals into what it protects. Change this contract only with the
teams that build against it.

Identity verifies each key's attestation once, when it binds the key, and
does not keep the attestation. This route states what that check found.
It never names the account.

## Request

```http
GET /device-keys/<key id>
X-Auth-Token: <service CWT>
```

- **The key id** is the key's 32 bytes (`SHA-256` of its uncompressed
  P-256 point, as Apple defines it) as **unpadded base64url**, exactly 43
  characters. Apple's `keyId` is padded standard base64; convert it. Anything
  else is `400 {"error":"invalid_request"}`, including the standard alphabet
  and padding.
- **The caller** presents a service CWT (`client_credentials`, role
  `service-account`) whose client is on `DEVICE_KEY_CLIENT_IDS`. No token or
  an invalid one is `401 {"error":"unauthorized"}`; any other client, or a
  person's token, is `403 {"error":"forbidden"}`. Both are decided before the
  key id is read.
- **Rate:** 600 lookups per client per minute; beyond it `429
  {"error":"rate_limited"}` with `Retry-After`. Never limited per address.

## Answer

`200`, `Cache-Control: no-store`, JSON:

| Member | Value |
|---|---|
| `keyId` | as in the path |
| `publicKey` | standard base64 of the key's DER SubjectPublicKeyInfo |
| `appIdHash` | the attested `rpIdHash`, 64 lowercase hex digits; **absent** when identity no longer accepts that app (`APP_ATTEST_APP_ID`) |
| `appEnv` | `production` or `development`, from the attestation's aaguid; **absent** on a key bound before it was stored |
| `keyPolicyVerified` | `true` when the key passed the Mac checks below; **absent** otherwise, never `false` |
| `validationCategory` | integer, the attestation's `apple_validation_category_01`; **absent** when the attestation had none or the key was bound before it was stored |

A verifier checks that the SHA-256 of the point in `publicKey` is the key id
before it uses the key.

`404 {"error":"not_found"}`: no key is bound under that id, or its account is
deleted or being deleted (the tombstone is read, so this holds from the
moment of deletion, before the bindings are removed).

`500 {"error":"server_error"}`: identity could not read its store. Any answer
but 200 and 404 is a fault between the services, never a verdict on the key.

A key is bound once and never rewritten, so an answer changes only when the
account is deleted (404) or its app leaves `APP_ATTEST_APP_ID` (no
`appIdHash`). A verifier may keep a 200 in memory for an hour; that is the agreed
exception to `no-store`. Past that, it asks again, so a deleted account's
keys stop within about an hour of the deletion.

## The Mac checks

Identity reads two of Apple's credential-certificate extensions when it
verifies an attestation, after the chain to Apple's root:

- **The system** (`1.2.840.113635.100.8.7`): the OCTET STRING under context
  tag [1026] (bytes `BF 88 02`). `macosx` on a Mac, `iphoneos` on an iPhone
  or iPad. Read by tag and by DER structure, never by searching for a string.
- **The key policy** (`1.2.840.113635.100.8.6`): on a Mac, Apple's guide
  requires one fixed value, `SEQUENCE { [3] EXPLICIT OCTET STRING }` around
  the 66 bytes whose base64 is
  `MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB`.
  iOS keys carry the extension with another value, so its presence alone
  does not identify a Mac.

A key **passes the Mac checks** (`keyPolicyVerified`) only when it names
`macosx` and its key policy is exactly Apple's value, and its authData parses
by structure (below). An `iphoneos` key is accepted and never passes them.

`APP_ATTEST_KEY_POLICY` decides what a failure does, on every attestation
path (`POST /device-check/attest` and the registration preflight):

- `log` (the default): nothing is refused. A key that fails binds without
  the flag, and every attestation is logged with its system name, policy
  result and category (log target `authnz_rs::app_attest_policy`, at info).
- `enforce`: a `macosx` key without Apple's exact value, a missing or
  unknown system name, and malformed authData are refused.
  `POST /device-check/attest` answers **403**
  `{"error":"key_policy_rejected","message":"…"}`: permanent for that key,
  and `message` is for people, never to be matched. The registration
  preflight answers its retryable `attestation_invalid` (400). A
  deployment switches to `enforce` only once every client build in use
  handles that answer.

A key passes the Mac checks in either mode. Keys bound before 0.58.0 never
carry the flag: their attestations were not kept, so they cannot be checked.
They keep working for sign-in.

### The build category

`apple_validation_category_01` is a CBOR byte string of 4 bytes, least
significant first (`02 00 00 00` is 2) in authData's extensions map: 2
TestFlight, 3 development-signed, 4 App Store, 5 enterprise or ad hoc, 6
Developer ID. A Mac attestation always reports the production aaguid, even
from a development build, so the category is what tells the builds apart.
Identity records it and refuses nothing on it.

authData is read by structure, never by its flags byte: Apple sets the
extension-data flag on a Mac assertion with no credential data and leaves it
clear on an iOS attestation that has extensions. An attestation's authData is
rpIdHash, flags, counter, aaguid, the credential id, the credential key (one
CBOR map), then at most one CBOR map of extensions, then nothing.

## In the device token

The DeviceCheck token (`POST /device-check/assert`) carries the same flag in
its `arkavo_npe` map: `key_policy_verified`, CBOR `true`, absent otherwise.
`device_id` there is the key id as Apple returns it (padded standard base64).
