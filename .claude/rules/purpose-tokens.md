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
  else. A KMS failure fails only that mint, never falls back to ES256.
