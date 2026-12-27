---
paths:
  - "src/account.rs"
  - "src/account_tests.rs"
  - "src/db/account.rs"
---

# Account deletion

## account.rs: Account deletion (#88, App Store guideline 5.1.1(v))

- `DELETE /account`: passkey auth CWT (`X-Auth-Token`) minted within
  `ACCOUNT_DELETION_TOKEN_MAX_AGE_SECONDS` (300 s); `agent::verify_passkey_auth_token`
  (token checks only, no account lookup, so a retry still verifies). 202
  `{deletion_id, status, requested_at, completes_by}`; a retry returns the same id.
- **At once**: the `credentials` row is replaced by a tombstone (`db/account.rs`,
  one put on `LIVE_ROW`) holding only `user_id`, `deleted_at`, `deletion_id`,
  `deletion_state`, `deletion_attempts` and, until the sweep completes,
  `deletion_handle`. `get_user_by_id` reports a tombstone as absent, and with
  no `username` it leaves the `username-index` GSI. **Before** the tombstone,
  `claim_handle_row` makes sure the handle has a row naming the account (a
  failure fails the request), so registration, which refuses a handle with
  any row, cannot issue it in the gap. A row from before 0.6.0 (no
  `user_id`) is claimed only when its `did` is the account's (0.67.1):
  otherwise deletion left it holding the DID, and the resolveHandle Lambda
  answered it after the account was gone. After it, the row is **retired**
  (best effort, and again by the sweep): `retire_handle_if_owned` removes
  `did` and `user_id` and sets `retired_at`, so the resolveHandle Lambda
  answers 404 and the handle, and with it the username, is never issued
  again (#132). Retirement never writes a missing row.
- **The request runs in its own task** (`accept_deletion`): axum drops a
  handler when its client disconnects, which could leave a tombstone with no
  sweep. The sweep is scheduled right after the tombstone, before the work
  the request also does. A retry for a pending deletion schedules the sweep
  if this process has none (`SWEEPING`: one per account per process; another
  instance may run one too, a sweep is idempotent).
- **Every write to a credentials row carries `LIVE_ROW`**
  (`attribute_exists(user_id) AND attribute_not_exists(deleted_at)`):
  `add_credential`, `put_user_entitlements`, `put_webvh_log` (was an upsert),
  publishing suspension set/lift. Keep it on any new write to that table.
- **Tokens outlive the account, so every path that trusts a token re-checks
  the row** (`DynamoDBStore::is_account_live` / `get_user_by_id`):
  `agent::authenticate_human` / `authenticate_operator` (whole agent plane and
  Guardians), Apple/Patreon link (the Apple link with a token checks
  again after storing it), `/oauth/authorize` with `X-Auth-Token`, the code
  and refresh grants, `/oauth/userinfo`,
  `/device-check/attest`, `GET /age-range/challenge` and `POST /age-range`
  (before any write), `GET /facts/:facts_id` (the bundle's `sub`; a dead
  one is 404 and evicted, since the sweep cannot find bundles); and for agent tokens, which name the agent not the
  owner, `agent::active_delegation` and `GET /agents/:did/status` check the
  delegation's `root_user_id`. A new token-accepting path must do the same.
- **After `ACCOUNT_DELETION_GRACE_SECONDS` (60 s)**, `account::sweep` retires
  the handle, deletes device
  bindings, identity links (`clear_identity_links_of`: one scan for all
  three kinds of row below, as there is no `user_id` GSI; an
  Apple link holding a token is left for the last step) and the
  Patreon token row (Patreon has no revocation endpoint), revokes (never
  deletes) the passkey index rows (#104), retires (never deletes) the
  owner-KAS routes (#148), erases the moderator's alert phones from the
  one `moderator-push#devices` item (0.59.0; no `user_id` on it, so the
  link step can't), invalidates the
  Patreon cache, revokes agent delegations (all have the account as root,
  chained ones too; also done in the request itself) and Guardians and blanks their `name` / `delegator_username`;
  on the agents it also removes `swarm`, `evidence_ref` and
  `appraisal_evidence_ref`, and replaces `incident` and
  `last_cleared_incident`, only where present, with `ERASED_TEXT`
  (`erased`; owner decision 2026-12-26, #180): never removed, so a
  quarantined key keeps its latch, and the state is never touched
  (rows stay: a revoked or
  recovered key must never come back fresh). **Last**, it revokes the
  account's Sign in with Apple refresh tokens (the `token_*` attributes of
  its Apple `identity_links` rows, scan on `user_id`) at Apple's
  `/auth/revoke` and deletes each link on 200. A 4xx
  other than 429 (a configuration problem: key, client id, secret), a stored
  token that cannot be read, or stored tokens while revocation is
  unconfigured, keeps the rows and marks the deletion `failed` at once
  (`SweepError::is_permanent`; no schedule retries). A 429, 5xx, transport or
  KMS failure keeps the rows and retries; a DynamoDB error while scanning or
  deleting a row stops the step at once and retries. Retries
  `[30, 60, 120]` s, then `failed`; `resume_unfinished` restarts
  pending/failed sweeps at boot.
  `device_attest_keys` is not touched (no account link).
- **The market is told** (`schedule_market_signal`, owner decision
  2026-12-24), when `MARKET_DELETION_TOKEN` is set: `DELETE
  <MARKET_ISSUER>/subscriptions/<id>` (`market/deletion.rs`) so the market
  removes its Game Pass record for the account. First try
  `MARKET_DELETION_SIGNAL_DELAY_SECONDS` (20 min) after the deletion, so no
  agent token the account held (900 s at most) can create the record again;
  then a minute doubling to an hour; only `204` ends it. After
  `MARKET_DELETION_SIGNAL_GIVE_UP_SECONDS` (7 days) it stops with an error.
  The outcome is the tombstone's `market_signal` (`sent`|`abandoned`) and
  `market_signal_at`: no other store keeps the deleted account's id.
  Scheduled with the sweep (and by a retried `DELETE /account`), one per
  account per process (`SIGNALLING`); at startup `resume_market_signals`
  schedules every tombstone without the mark that is under 7 days old, and
  gives older ones (deleted before the signal existed) one call each, in
  turn: a failure every call would meet (down, `401`) leaves the rest for
  the next start, a `404` (that account's alone) is skipped and left too,
  and a `429` waits out its `Retry-After` and calls the same account again. Deletion
  never waits for the market, and the sweep's state ignores it.
- **The catalog node learns of a deletion by looking the account up**
  (owner decision 2026-12-24, #187: no API on either side). Its daily job
  does a `GetItem` by `user_id` projected to `user_id` and `deleted_at`,
  under a grant limited to those two. Contract:
  [docs/account-deletion-lookup.md](docs/account-deletion-lookup.md). So
  `user_id` (S) and `deleted_at` (N) keep their names and meaning, the
  tombstone is never deleted, no write sets `deleted_at` except the
  tombstone put, and no write removes it. Identity sends the node nothing.
- `GET /account/deletions/:id`: no token; the id is `<user_id>.<128-bit hex>`,
  compared constant-time. `pending | failed | completed`. Contract:
  [docs/account-deletion.md](docs/account-deletion.md).
