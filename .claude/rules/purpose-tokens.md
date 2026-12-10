---
paths:
  - "src/mint.rs"
  - "src/purpose_token.rs"
  - "src/owner_kas_token.rs"
  - "src/game_token.rs"
  - "src/activity_token.rs"
  - "src/assessment_token.rs"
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
- `owner_kas_token`, `game_token`, `activity_token` and `assessment_token`
  are typed views of their profiles. Other teams verify those tokens: their
  bytes and their routes' answers do not change here. A profile flag a
  token does not use adds nothing to its bytes.
- Claim kinds a profile may allow: `cnf` (`bound`), `arkavo_handle`,
  entitlements (`may_entitle`), `arkavo_record` (a 32-byte digest) and
  `arkavo_device` (a map of `app_env`, `device_id`, `app_id_hash`, in that
  order) (#195).
- **A configured audience goes through `mint::parse_audiences`**, with every
  other token's audiences as `taken`, then `mint::refuse_client_ids`. In
  `main.rs` each list joins `taken` for the next. Only purpose audiences are
  compared: `AGENT_TOKEN_AUDIENCES` normally equals the platform audience.
- Steps 3 and 4 of #156 (a generic route, the market token) are not built.
