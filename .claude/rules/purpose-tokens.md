---
paths:
  - "src/mint.rs"
  - "src/purpose_token.rs"
  - "src/owner_kas_token.rs"
  - "src/game_token.rs"
  - "src/activity_token.rs"
---

# Purpose-token core (#156)

- **A new purpose token is a `Profile`, not another format module.** Add it
  to `purpose_token::PROFILES`, which the compile-time and unit checks read.
  Profiles are defined in code; an operator configures only audiences and
  lifetimes.
- `purpose_token` owns the bytes: the header, the claim order, `cnf` and the
  reference verifier. `mint` refuses a claim the profile does not list, so a
  token is never built from the full user claims.
- `mint.rs` owns the steps: rate limit, live account, signature, audit line
  (the account and the audience, never the token) and `no-store`. A route
  keeps its own request, authentication, error codes and answer.
- `owner_kas_token`, `game_token` and `activity_token` are typed views of
  their profiles. Other teams verify those tokens: their bytes and their
  routes' answers do not change here. A profile flag a
  token does not use adds nothing to its bytes.
- Claim kinds a profile may allow: `cnf` (`bound`), `arkavo_handle` and
  entitlements (`may_entitle`). The assessment-record token's
  `arkavo_record` and `arkavo_device` went with it (0.58.0).
- **A configured audience goes through `mint::parse_audiences`**, with every
  other token's audiences as `taken`, then `mint::refuse_client_ids`. In
  `main.rs` each list joins `taken` for the next. Only purpose audiences are
  compared: `AGENT_TOKEN_AUDIENCES` normally equals the platform audience.
- Steps 3 and 4 of #156 (a generic route, the market token) are not built.
- **Every mint takes `&impl signer::CoseSigner`** (`signer.rs`), which names
  the header's `alg` and signs the `Sig_structure`: today's `p256`
  `SigningKey` (ES256) or `MlDsa87Key` (ML-DSA-87, COSE -50, AKP, RFC 9964;
  pure, empty context), or its async form `AsyncCoseSigner` (`mint_with`),
  which the KMS key (`kms_signer.rs`, #208) implements. A new mint takes a
  signer trait, never `SigningKey`.
- **A handler signs through `AppState::token_signers`** (`token_signer.rs`),
  never `cwt_signing_key` directly: `mint_cwt`, `mint_purpose` (with the
  account the token is for) or `mint_attestation`. It picks the KMS key for
  the `MLDSA_CANARY_*` accounts and clients and the PEM key for everyone
  else. A KMS failure fails only that mint, never falls back to ES256; nor
  does a key that could not be read at startup, which `main.rs`
  (`retry_canary_key`) reads again in the background (5 s, doubling to
  300 s), publishes in the key set at once (`KeySet::expect_late_key`), and
  installs in the signer only `LATE_KEY_HOLD_SECONDS` (660) later, once
  every verifier's `cose-keys` cache (600 s) can hold it. A key read but
  not publishable (its `kid` or key already in the set) ends the retry with
  an error line: the canary stays off until a restart. Do not restart
  identity in the 11 minutes after a late read: the new process reads the
  key at startup and signs at once, and a verifier that cached a key list
  without it refuses those tokens for up to 10 minutes.
  Every canary line (startup choice, self-test, retry, each signature, a
  failed or bad KMS signature) logs under `token_signer::LOG_TARGET`
  (`authnz_rs::token_signer`); production shows the info lines only with
  `authnz_rs::token_signer=info` in `RUST_LOG`. The SDK's raw error text
  stays at debug under `authnz_rs::kms_signer`, so that setting never
  shows it. A KMS failure logs
  only the call, a short class and the AWS error code
  (`kms_signer::kms_failure`); the error's own text names the role, account
  and key ARN, so it is logged at debug only. No mint reaches the PEM token
  key: `AppState::cwt_signing_key` exists only in tests.
  `AppState::signing_key` stays, but it is the registration attestation
  envelope's key (`SIGN_KEY_PATH`), never a token's; `None` under
  `TOKEN_SIGNER=kms`, where the KMS key signs the envelope over
  `token_signer::ENVELOPE_CONTEXT` then the payload's JSON
  (`TokenSigners::sign_envelope`).
- **`TOKEN_SIGNER=kms`** (`TokenSigners::kms`, `main::build_kms_signers`):
  the KMS key signs every token (pseudonymous ones too: with every token
  ML-DSA-87 the key names nobody) and id_tokens (`mint_jwt`), and the key
  set is that key alone (`KeySet::with_current`). Nothing falls back: a
  key that cannot be read or fails its self-test stops startup, and so do
  `VERIFY_ONLY_KEY_PATHS` and the canary lists. `kms_mode_tests.rs` holds
  the pem → kms → pem test.
- **Size ceilings** (`token_signer::MAX_*_TOKEN_CHARS`, `ceiling_of`): the
  ML-DSA-87 wire contract's guaranteed maximums, in unpadded base64url
  characters; the DeviceCheck token carries the person claims and shares
  the person ceiling. `mint_cwt` sizes the token before signing
  (`cwt::header_chars`), so trimming costs no signature; a person token over
  65,536 leaves out Patreon memberships from the end with their campaign
  values (`fit`; the publisher campaign is first, a creator's own campaign
  keeps its values), any other kind, a purpose token over 8,192 or an
  id_token over 65,536 is `CwtError::TooLarge`. Keep a new token kind under
  a ceiling of its own.
- **While that key is unread, an ML-DSA-87 token under a `kid` the set
  does not hold may be its**: `verify_sign1` answers
  `CwtError::SignerUnavailable`, not `UnknownKey`, and the edge
  (`edge::late_key_tokens`) answers 503 for one in `X-Auth-Token` or
  `Authorization: Bearer` before any route can answer 401. A token checked
  from a body (the owner-KAS route's attestation) maps it to 503 itself.
- **A pseudonymous profile is never canary-signed** (`Profile::pseudonymous`,
  the activity token): a canary key's signature would tell which account a
  pseudonym belongs to. Set it on any profile whose `sub` is not the account.
- **A canary mint that cannot be signed is `CwtError::SignerUnavailable`**,
  answered 503 with `Retry-After` (`edge::signer_unavailable`) on every
  route, never 401 or 500: a client signs in again on a 401. Keep a new
  route's error type mapping it the same way.
