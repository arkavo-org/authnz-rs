# Passkey credential attestations

Issue: [#104](https://github.com/arkavo-org/authnz-rs/issues/104). Consumer:
catalog v2 ([tdf-iroh-s3#27](https://github.com/arkavo-org/tdf-iroh-s3/issues/27)),
Creator and arkavo-ios.

A creator signs a catalog pointer with their passkey (a WebAuthn assertion,
RP ID `identity.arkavo.net`). Whoever verifies the pointer (the node on
write, a viewer on read) has to learn which Arkavo account the passkey
belongs to without trusting the node. The IdP already holds that binding, so
it signs a statement of it: a **credential attestation**. A public route says
whether the passkey has since been revoked.

## Issuing: `POST /passkeys/credential-attestation`

- `X-Auth-Token`: the account's **passkey auth CWT** (`aud = arkavo`, from
  `POST /authenticate`). The ~99-year registration token and OIDC access
  tokens are refused (401), as everywhere a passkey auth CWT is required. The
  token's age is not checked beyond its 1 h lifetime.
- Body: `{"credentialId": "<base64url, no padding>"}`. Unknown fields are
  refused. A body that is not that JSON is refused by request parsing
  (400/415/422).
- `200 {"attestation": "<base64url, no padding, of the COSE_Sign1 bytes>"}`,
  `Cache-Control: no-store`.

Every error body is `{"error": "<token>", "error_description": "…"}`:

| Status | `error` | When |
|---|---|---|
| 400 | `invalid_credential_id` | Not canonical base64url without padding (no `=`, URL-safe alphabet, zero trailing bits), or not 1–1023 bytes |
| 401 | `unauthorized` | Missing or invalid passkey auth CWT, or a deleted account |
| 404 | `unknown_credential` | The account does not hold this credential, or it was revoked |
| 409 | `credential_conflict` | The credential is already indexed to another account |
| 422 | `unsupported_key_type` | Not a P-256 (ES256) key, e.g. an RS256 passkey, which registration also admits. Catalog v2 verifies ES256 only |
| 500 | `server_error` | Storage failure; retry |
| 503 | `signing_unavailable` | The attestation key could not sign, or identity could not yet check the token sent (#208); retry after `Retry-After` |

An account with several passkeys asks once per credential, whenever it
likes. Each call signs a fresh attestation with a new `iat`; any of them is
valid.

**Ask again at every publish; never keep one across publishes.** An
attestation carries what identity states at its `iat` (since 0.55.0 the
handle, see [The handle](#the-handle-label-15)), so a copy kept from an
earlier publish goes on publishing an older statement.

## The attestation

**Envelope:** COSE_Sign1 with tag 18 (`0xD2`). Verifiers accept it tagged
or untagged. It is **never** tagged 61 (CWT). External AAD: empty.

**Protected header:**

| Label | Value |
|---|---|
| 1 (`alg`) | -7 (ES256) |
| 4 (`kid`) | the kid of a key in `/.well-known/cose-keys` (the CWT signing key current when it was minted) |
| 3 (`content type`) | text `"application/arkavo-passkey-credential+cbor"` |
| 15 (CWT Claims, RFC 9597) | since 0.55.0: a map with one text key, `arkavo_handle`, the account's permanent handle. See [The handle](#the-handle-label-15) |

No `crit`. Nothing unprotected. The header is encoded deterministically
(RFC 8949 §4.2.1): labels in the order 1, 3, 4, 15, every item
definite-length. The whole attestation is at most **4,096 bytes**; identity
never mints a longer one, and verifiers refuse one.

**Payload:** a CBOR map with text-string keys, exactly these seven, no others:

| Key | Type | Value |
|---|---|---|
| `typ` | text | `"arkavo-passkey-credential"` |
| `iss` | text | `https://identity.arkavo.net` (the IdP's `OIDC_ISSUER`) |
| `sub` | text | the account's `sub` exactly as in its **passkey auth CWT**: the bare account UUID (`0a1b2c3d-…`), not the OIDC `arkavo:<uuid>` form |
| `credentialId` | bytes | the raw credential id |
| `publicKey` | map | COSE_Key: `1` (kty) = 2 (EC2), `-1` (crv) = 1 (P-256), `-2` (x) = 32 bytes, `-3` (y) = 32 bytes. The key stored at registration; no `alg`, no `kid` |
| `rpId` | text | `"identity.arkavo.net"` |
| `iat` | integer | issue time, Unix seconds |

There is **no `exp`**. It states that the credential belonged to `sub` at
`iat`, so a pointer signed later, while the creator is offline, still
verifies. Whether the credential is still good is the status route's
question.

### The handle (label 15)

Since 0.55.0 the protected header carries the account's permanent handle,
so a viewer can show who published a catalog from something identity
signed, without asking anyone:

```
15: { "arkavo_handle": "alice.arkavo.social" }
```

- The value is the handle issued at registration and never changed:
  `<username>.arkavo.social`, the username 1 to 63 lowercase ASCII letters,
  digits and inner hyphens. Display the username (the part before
  `.arkavo.social`).
- It is in the protected header, never the payload: released verifiers
  require exactly the seven payload keys and ignore unknown protected
  labels, and the signature covers the protected header.
- Absent on attestations minted before 0.55.0, and when the account's
  handle does not have that shape. Absent means "no name", never an error.
- Only what never changes rides here, because the attestation has no
  expiry. A changeable display name will never be put in it.

**Reading it** (what `credential_attestation::verify` does, and what
ArkavoKit reads): label 15 is a map; the text key `arkavo_handle` appears in
it exactly once; its value is text of the shape above. Anything else (not a
map, the key missing or repeated, another type, another shape) is no handle,
and the attestation still verifies. Other keys in the map are ignored, and
so are other unknown protected labels.

**Rules for anything added to the protected header later.** Released
verifiers parse the whole protected header strictly and refuse the entire
attestation, whatever is inside label 15 or any other label, when it has:

- a label that appears twice, label 15 included;
- an indefinite-length item;
- nesting deeper than 16 levels below the header map;
- text that is not valid UTF-8, or that starts with U+FEFF;
- a one-byte simple value below 32;
- a total attestation over 4,096 bytes.

So a new claim goes into the label-15 map as another text key, encoded
deterministically, with no tags, floats or indefinite forms, and is never
listed in `crit`. A new payload key, or a new `typ`, would break every
released verifier.

**Never a token.** It has no `aud`, `exp` or `scope`. Every CWT verifier
must refuse it; authnz-rs's own (`cwt::verify`) refuses three ways: no tag 61,
a protected `content type` (no CWT here carries one), a `typ` claim (no CWT
carries one). tdf-iroh-s3's `auth.rs` should refuse a payload with `typ`
too.

### Verifying

1. Decode the COSE_Sign1 (tag 18 or none; refuse tag 61). Protected `alg` must
   be ES256 and `content type` the text above; refuse `crit`.
2. Find `kid` in `https://identity.arkavo.net/.well-known/cose-keys` and verify
   the ES256 signature (`Sig_structure` with empty external AAD).
3. Parse the payload strictly: exactly the seven keys, each once, with the
   types above; `typ` as given; `iss` = `https://identity.arkavo.net`;
   `rpId` = `identity.arkavo.net`; `publicKey` a valid P-256 point.
   Read the handle from label 15 as described above, if present.
4. Then the caller's own binding (catalog v2: `sub == pointer.owner`,
   `credentialId == assertion.credentialId`), and verify the WebAuthn
   assertion against `publicKey`.

The WebAuthn relying party accepts exactly one origin,
`https://identity.arkavo.net`, for RP ID `identity.arkavo.net`
(`constants::WEBAUTHN_RP_ORIGIN` / `WEBAUTHN_RP_ID`), so a verifier requires
`clientDataJSON.origin == "https://identity.arkavo.net"` and
`authenticatorData.rpIdHash == SHA-256("identity.arkavo.net")`. Synced
passkeys report `signCount` 0: ignore it.

`credential_attestation::verify` in this repo implements steps 1–3 against
a key set, selecting the key by `kid`, and is what the tests pin.

### Key rotation

Because an attestation has no expiry, the key that signed it must stay
listed in `/.well-known/cose-keys` for as long as pointers signed under it
should verify. `cose-keys` lists the current signing key and every
verify-only key (`VERIFY_ONLY_KEY_PATHS`, #107), so a verifier must select
the key by `kid`, never assume the set has one key. A retired key stays
listed until no stored catalog bundle cites its `kid`; a leaked key is
removed at once. Runbook: [key-rotation.md](key-rotation.md).

## Status: `GET /passkeys/credentials/{credentialId}/status`

Public, no token. `{credentialId}` is base64url without padding, the same
canonical form as above.

- `200 {"sub": "<uuid>", "revoked": false}`
- `200 {"sub": "<uuid>", "revoked": true, "revokedAt": <unix secs>}` (`revokedAt`
  omitted when the time is not known)
- `404 {"error": "unknown_credential", …}`: no attestation was ever issued for
  this credential (so no pointer can cite it), or the account it belonged to
  is deleted. A 404 names no account.
- `400 {"error": "invalid_credential_id", …}`
- `429 {"error": "rate_limited"}` with `Retry-After` (seconds): the caller's
  address made more than 300 requests at once or more than 10 a second after
  that. It says nothing about the credential: ask again after `Retry-After`.
- `Cache-Control: no-store` on every answer: the node checks it on write to
  refuse a revoked passkey, which a cache would defeat.

A credential is revoked when its index row is marked revoked or when the
account no longer holds it. A deleted account's credential is not reported
as revoked: it answers 404 from the moment of deletion, before and after the
deletion sweep, so the route never publishes a deleted account's id beside
its passkey (0.61.2; before, `200` with the `sub`, `revoked: true` and
`revokedAt` = the deletion time). The node and arks already treat a 404 as
gone. There is no passkey-removal route yet; account deletion is today's
only removal. A route added later must mark the row revoked, never delete
it.

The node refuses a publish on 404 or `revoked: true`, and an unreachable IdP
is its 502.

## Storage

One `identity_links` row per attested credential (no new table):
`link_pk = passkey#<base64url credentialId>`, `user_id`, `provider =
passkey`, `subject = <base64url credentialId>`, `linked_at` (first
attestation), `revoked_at` (optional). Written by the first attestation of
the credential, conditional on no row or this account's unrevoked row, so it
never moves to another account or comes back from revocation. Passkeys
registered before #104 get their row on their first attestation.

Account deletion's sweep leaves these rows in place (the identity-link
deletion skips `provider = passkey`) and sets `revoked_at` to the deletion
time if it is not set. No sign-in path reads them: federated sign-in
resolves only `apple` rows.
