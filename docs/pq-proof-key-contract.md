# Post-quantum proof key: wire contract, draft 1

Status: **draft, nothing built.** It follows the switch of identity's token
key to ML-DSA-87 and does not change it. Owner: identity. It changes only
with the teams that build against it: the kits (OpenTDFKit, ArkavoKit), the
platform, arks, the node, the game server, the market and Edge.

Marks: **[F]** checked fact, **[A]** assumption still to confirm.

## 0. Goal

After the token switch, every token identity signs is ML-DSA-87, but the
keys that tokens bind with `cnf` are still classical. These are the keys
that prove a request comes from the token's holder: DPoP proofs, signed
rewrap requests, game requests and owner-KAS requests. This contract makes
each of those keys an ML-DSA-87 key. At the end, configuration refuses
classical proofs everywhere.

**What stays classical, and why [F]:** two things are fixed by the
platform vendor, not by us:
- the passkey assertion at sign-in (WebAuthn, ES256);
- App Attest's attestation and assertions (P-256).

Both are live challenge-response ceremonies, not long-lived signatures.
The registration token binds the session key (§3.1).

## 1. The proof key

- **Algorithm [F]:**
  - ML-DSA-87 (COSE `alg` -50), pure, with an empty context;
  - COSE_Key `kty` AKP (7), `pub` (-1) the raw 2,592-byte public key;
  - signatures of 4,627 bytes.
  - These are the same rules as identity's token key (RFC 9964).
- **On Apple devices:**
  - **[F]** CryptoKit's `SecureEnclave.MLDSA87.PrivateKey` (iOS/macOS 26 and later) holds the key in the Secure Enclave, so it can't be exported.
  - One key per device and session. An agent has its own key (§3.6).
  - **[F]** The viewer targets iOS 27.0 and Creator 2.0 requires macOS 27, so every device they run on has the Secure Enclave type.
- **Elsewhere:**
  - Edge, agents and services use a software ML-DSA-87 key (aws-lc-rs or Go `crypto/mldsa`), stored as that platform stores keys today.
  - A key that can be exported is weaker. A verifier can't tell the difference, so this contract doesn't distinguish them.

## 2. The key's thumbprint

- **[F]** The RFC 9679 COSE Key Thumbprint, SHA-256, 32 bytes. The input is the deterministic CBOR encoding (RFC 8949 §4.2.1) of a COSE_Key holding only the key type's required parameters.
- **[A]** For AKP the required parameters are `kty`, `alg` and `pub` (RFC 9964 to confirm). So the input is the map `{1: 7, 3: -50, -1: h'<2,592 bytes>'}`, with keys in deterministic order 1, 3, -1.
- **[F]** This value is not the RFC 7638 JWK thumbprint that identity uses as its own key's `kid`. Each verifier computes the COSE form.

## 3. `cnf` in identity's tokens

**Form:** `cnf` (claim 8) = `{5: h'<32-byte thumbprint>'}`. Label 5 is
`ckt`, RFC 9679, registered in the IANA CWT Confirmation Methods registry
**[F]**. Identity never puts the public key itself in a token.

**Size [F]:** `{5: 32 bytes}` is about 37 bytes, against about 80 for
today's P-256 COSE_Key. Every bound token gets slightly smaller, so no
ceiling in the ML-DSA-87 token contract changes.

| Token | The ML-DSA-87 proof key it binds |
|---|---|
| Registration | the session key (§3.1) |
| Passkey auth, renewal | the session key (§3.1) |
| OIDC access | the session key |
| DeviceCheck | a key App Attest vouches for (§3.3) |
| Game | the session key |
| Owner-KAS | the per-attempt request key (§3.4) |
| Agent | the agent's ML-DSA-87 key (§3.6) |
| Service (`client_credentials`), id_token | open (§7) |

### 3.1 The session key at sign-in

A token minted at sign-in must already bind the session key. So the key
reaches identity during the ceremony:
1. The passkey sign-in start takes `proofKey`, the AKP `pub` in base64url, with a proof (§4) over the start request.
2. Identity keeps the key's thumbprint with the ceremony state, and derives the WebAuthn challenge from its nonce and that thumbprint. The passkey assertion then covers the key.
3. The finish mints with `cnf` = that thumbprint.

`POST /session` stores the same key in place of today's P-256 point. The
open and renewal proofs are ML-DSA-87 signatures under it, over today's
context lines.

### 3.2 Renewal

A renewal is signed by the session key, and the token it mints binds the
same key.

### 3.3 DeviceCheck

The App Attest key can't be ML-DSA. Instead, the app puts the proof key's
thumbprint into the App Attest client data:
`clientDataHash = SHA-256(context line ‖ thumbprint ‖ server challenge)`.
Identity checks that hash as part of the assertion, then mints the
DeviceCheck token with `cnf` = that thumbprint.

The device claim then rests on Apple's P-256 chain **[F: unavoidable]**,
while each request proof is ML-DSA-87.

### 3.4 Owner-KAS

The request key's parameter carries the AKP `pub` (base64url) in place of
x/y. The token binds its thumbprint.

### 3.5 Game

The game token binds the session key. The game server verifies the §4
proof in place of today's ES256 request signature.

### 3.6 Agents

The agent key becomes ML-DSA-87, and the agent token binds its thumbprint.

**Open (Edge) [A]:** an agent's DID is derived from its Ed25519 key, so a
new key type changes agent DIDs. Edge decides between a new DID per agent
and a re-key entry.

## 4. The proof

**Format:** a COSE_Sign1 (tag 18), base64url without padding, sent in the
`PoP-Proof` request header **[A: name]**. It is not `DPoP`, so standard
DPoP (JWT) parsers never see it.

**Protected header:**
- `alg` -50;
- content type `application/pop+cwt`, so a proof never passes as a token;
- nothing else.

The unprotected header is empty, and there is no `crit`.

**Payload, a CWT claims map:**

| Claim | Key | Value |
|---|---|---|
| `cnf` | 8 | `{1: COSE_Key}`, the AKP proof key itself (`kty` 7, `alg` -50, `pub`) |
| `iat` | 6 | seconds |
| `cti` | 7 | 16 random bytes, never reused |
| `htm` | `"htm"` | the HTTP method |
| `htu` | `"htu"` | the request URI, without query or fragment |
| `ath` | `"ath"` | SHA-256 of the token as sent, 32 bytes |
| `rbh` | `"rbh"` | SHA-256 of the request body, on signed requests (rewrap) **[A: aligned with the platform's signed request fields]** |

**Signature:** pure ML-DSA-87, empty context, over the COSE Sig_structure.

**Size [F, arithmetic]:** 4,627 (signature) + 2,592 (key) + about 200, so
about 7,420 bytes, about 9,900 base64url characters.
- Guaranteed maximum: **12,288 characters.**

## 5. Verifier rules

A verifier that requires proof of possession, for each request:
1. Decode the proof. Check:
   - `alg` -50;
   - the exact content type;
   - an empty unprotected header and no `crit`;
   - at most 12,288 characters.
2. Read `cnf.1`:
   - it must be an AKP key with `alg` -50 and a 2,592-byte `pub`;
   - its RFC 9679 thumbprint (§2) must equal the token's `cnf.5`.
3. Verify the signature under that key.
4. Check the request:
   - `htm` and `htu` match the request;
   - `iat` is within ±60 s;
   - `cti` hasn't been seen within the replay window (at least 120 s);
   - `ath` matches the presented token;
   - on signed requests, `rbh` matches the body.
5. **Accepted proof keys, by configuration.**
   - During the transition, each verifier accepts both today's classical proof and §4.
   - At the end, each verifier accepts only §4 proofs.

## 6. Order

**Rule: a token carrying `cnf.5` never reaches a verifier that doesn't
accept §4.** Such a verifier refuses it, which would lock the app out. So
the verifiers come before any app binds a key.

1. This contract, agreed.
2. **The verifiers:** the platform (DPoP and signed rewrap), arks (owner-KAS), the game server, the market and Edge (agent proofs).
   - Each accepts §4 for `cnf.5`, and gets the accepted-keys setting.
   - Nothing changes for tokens without `cnf.5`.
3. **Identity (minor version):**
   - accept ML-DSA-87 keys at sign-in start, `/session`, the request-key routes and agent authorize;
   - mint `cnf.5` only for a key the client sent, so a client that sends none sees no change;
   - every `cnf` identity mints today goes on unchanged.
4. **The kits:**
   - a `SecureEnclave.MLDSA87` signer;
   - the §4 proof builder;
   - signed rewrap requests under §4.
5. **The apps:** Creator, the viewer, Roadfall and Edge ship builds that send their key and a §4 proof on every request.
6. **The end, by configuration:**
   - identity refuses classical keys, and existing sessions holding a P-256 key end (game sessions included), so each person signs in once;
   - each verifier accepts only §4 proofs;
   - tokens bound to classical keys last an hour or less.

## 7. Open items

- **[A]** AKP's required thumbprint parameters (RFC 9964).
- **[A]** The header name.
- **[A]** The platform's signed request fields, for `rbh`.
- **[A]** Whether service tokens bind a key.
- **[A]** Agent DIDs (Edge, §3.6).
- **[A]** Secure Enclave ML-DSA-87 signing latency, to measure.
- **[A]** The replay window and cache scope per verifier.
- **[A]** The proof at sign-in start (§3.1), where no token exists yet: which claims it carries in place of `ath`, and what identity compares in place of the token's `cnf.5`.
- **Settled:**
  - Minimum OS: the viewer targets iOS 27.0 and Creator macOS 27, so `SecureEnclave.MLDSA87` is available wherever either app runs **[F, app code read]**. Roadfall and Edge aren't checked.
