---
paths:
  - "src/db.rs"
  - "src/db/**/*.rs"
---

## DynamoDB Schema

### credentials table
- **Primary Key**: user_id (String/UUID)
- **Registration write (0.42.1)**: new passkey accounts are created atomically
  at `POST /register` via `create_user_with_credential` (`TransactWriteItems`
  putting the `credentials` row with the verified passkey and claiming the
  permanent `handles` row on `attribute_not_exists(handle)`). `start_register`
  never persists zero-credential rows. Legacy zero-credential rows use
  `add_credential_if_empty` (conditional on `credentials` absent or empty list;
  with `ALL_OLD` on a condition failure, a row already holding exactly this
  credential is the call's own write applied by an earlier SDK attempt and
  returns success, ArkavoKit#109: `UpdateItem` carries no idempotency token).
  `create_user_with_credential`'s `TransactWriteItems` does: the SDK fills
  `ClientRequestToken` once before serialization and every retry resends
  it, so a retry after a committed attempt succeeds, never a handle
  conflict.
- **Attributes**: username (String), handle (String, the permanent
  `<label>.arkavo.social` written by `create_user`; absent on rows from before
  0.27.1, which read it as `<username>.arkavo.social`), credentials (List of
  JSON strings), did (String),
  entitlements (List of String, attribute FQNs; never contains the derived
  creator-publishing FQN), webvh_log (String, optional)
- **publishing_suspension** (Map, optional; #91): present only while a
  moderator has suspended publishing. Keys: `reason` (String),
  `report_id` (String, optional), `suspended_by` (String, the service
  client's `client:<id>`), `suspended_at` (Number). The map is the audit
  record. Set by one conditional `UpdateItem` on `LIVE_ROW AND
  attribute_not_exists(publishing_suspension)` (a repeat keeps the first
  record); lifted by a `REMOVE` conditional on `LIVE_ROW` (returns the old
  map for the audit log). Read
  with `consistent_read(true)` on every mint whose membership qualifies.
- **app_store** (Map, optional): the account's App Store subscriptions, keyed
  by `original_transaction_id` (a numeric string, so addressed through an
  expression attribute name). Each value: `product_id` (String),
  `environment` (`Production`|`Sandbox`), `expires_at` (Number),
  `grace_expires_at` (Number, optional), `revoked_at` (Number, optional),
  `last_signed_at` (Number); all times unix seconds. `will_renew` (BOOL,
  optional, 0.54.0): Apple's `autoRenewStatus` from the last notification
  whose renewal info named it; only `SET`, never removed, so a write
  without renewal info (the app's post) keeps it. A display hint for
  `GET /creator-access/purchases`, never a grant: an unreadable one reads
  as unknown, not as a malformed record. Written by
  `put_app_store_state` in two conditional `UpdateItem`s (DynamoDB rejects
  overlapping paths in one expression): `SET app_store = :empty` on `LIVE_ROW
  AND attribute_not_exists(app_store)`, then `SET app_store.#otid = :rec` on
  `LIVE_ROW AND (attribute_not_exists(app_store.#otid) OR
  app_store.#otid.last_signed_at <= :signed)`. Order is by `last_signed_at`
  (Apple's `signedDate`) per otid, never by JWS bytes (an ECDSA signature is
  malleable); the JWS is not stored. A step refused with
  `TransactionConflictException` (a link bind's condition check on the same
  row, e.g. parallel restore posts) makes the whole write run once more
  after about 100 ms (`DynamoDBError::TransactionConflict`, 0.52.2). Read with the suspension in one
  `consistent_read(true)` `GetItem` (`get_publishing_state`). The entitlement
  derived from it is never stored. It also holds the account's creator
  subscriptions as a buyer (#189): records whose `product_id` is a creator
  product (`<prefix><creator uuid>`), never counted toward an entitlement,
  and never pruned (one per subscription; a viewer's row grows by about
  200 bytes per creator ever subscribed).
- **market_links** (String Set, optional; #141): the checkout session ids of
  the account's market.arkavo.com purchases (`cs_live_…` / `cs_test_…`),
  the account's side of the `market#` links below (`identity_links` has no
  `user_id` index, so a mint finds them here). Added by `ADD` under
  `LIVE_ROW` after the link row is written (`link_market_purchase`; its
  failure deletes the link). Read in `get_publishing_state`. Never removed
  by a request; the tombstone drops it. Each id is the purchase's bearer
  secret: never logged.
- **Tombstone** (#88): a deleted account's row is replaced, in one put on
  `attribute_exists(user_id) AND attribute_not_exists(deleted_at)`, by
  `user_id`, `deleted_at` (Number; its presence makes the row a tombstone),
  `deletion_id` (String, `<user_id>.<32 hex>`), `deletion_state`
  (`pending`|`failed`|`completed`), `deletion_attempts` (Number),
  `deletion_completed_at` (Number) and `deletion_handle` (String, removed when
  the sweep completes), and, once the market has been told of the deletion,
  `market_signal` (`sent`|`abandoned`) and `market_signal_at` (Number),
  written once on `attribute_exists(deleted_at) AND
  attribute_not_exists(market_signal)`. No `username`, so it is not in `username-index`.
  `get_user_by_id` / `get_user_by_name` read a tombstone as absent. **Every
  write to this table is conditional on `LIVE_ROW`** (same expression), so
  nothing lands on a tombstone or recreates a deleted row. **`user_id` and
  `deleted_at` are read outside identity** (the catalog node's deletion
  job, `GetItem` projected to those two;
  [docs/account-deletion-lookup.md](docs/account-deletion-lookup.md)): never
  rename or retype them, never delete a row of this table, never give it a
  TTL.
- **activity_secret** (Map, optional; 0.45.0, #172): the account's sealed
  activity-log secret: `wrapped_dek`, `nonce`, `ciphertext` (all Binary).
  Written once, on first use, under `LIVE_ROW AND
  attribute_not_exists(activity_secret)`; never replaced. The tombstone drops
  it, which is what erases the account's link to its log entries.
- **apple_unlinked_at** (Number, optional; 0.40.0): when the account last
  called `DELETE /oauth/apple/link` with an Apple link to remove. Set under
  `LIVE_ROW` before any link is deleted (`mark_apple_unlinked`). Read by
  nothing since 0.48.0 (the refresh grant refuses every Apple session); still
  written so a rollback to 0.47, whose refresh grant reads it, ends Apple
  sessions unlinked meanwhile. Never removed by a request; the tombstone
  drops it.
- **moderator** (Map, optional; 0.49.0, #182): the account's moderator
  role record: `reason`, `granted_by` (`client:<id>`), `granted_at` (N);
  a removal adds `removed_by`, `removed_at` (N), `removal_reason`. The role
  is held while the map is present, readable and has no `removed_at`
  (`UserCredentials::moderator`; malformed reads as not held). Granted by
  one conditional `UpdateItem` on `LIVE_ROW AND attribute_not_exists`, or,
  over a removed record, on that record's `granted_at` and `removed_at`,
  appending it to **moderator_history** (List of Map, oldest first) in the
  same write. Removed by `SET` of the removal fields on `LIVE_ROW AND
  attribute_exists AND attribute_not_exists(removed_at)`. Never deleted by
  a request; the tombstone drops both (`db/moderator.rs`).
- **publishing_approval** (Map, optional; 0.67.0): an operator's
  publishing approval: `handle`, `reason` (a ticket reference),
  `adult_confirmed` (BOOL, `true`), `granted_by` (`client:<id>`),
  `granted_at` (N), `expires_at` (N, optional; 0.70.0, the approval's end);
  a revocation adds `removed_by`, `removed_at` (N), `removal_reason`. Held
  while present, readable, `adult_confirmed` is `true`, there is no
  `removed_at`, and the mint's time is before `expires_at` when there is
  one (an unreadable `expires_at` is not held). Written like `moderator`:
  one conditional `UpdateItem` on `LIVE_ROW AND attribute_not_exists`, or
  over an existing record on the whole map and history as read
  (`#a = :cur`, `#h = :oh`), writing **publishing_approval_history** (List
  of Map, oldest first, the newest `APPROVAL_HISTORY_MAX` 100 kept) whole
  in the same write; revoked by `SET` of the removal fields on
  `LIVE_ROW AND attribute_exists AND attribute_not_exists(removed_at)`. An
  unreadable record is not an error for the view: a revocation moves it to
  the history as stored, with its fields, and `REMOVE`s it. Read in
  `get_publishing_state` (`PublishingState::approval`, asked through
  `approved_at(now)`). Never deleted by a request; the tombstone drops both
  (`db/publishing_approval.rs`).
- **apple_linked_at** (Number, unix **milliseconds**, optional; 0.42.0):
  present while the account may have an Apple link; every passkey auth
  token carries its presence as `arkavo_apple_linked`
  (`UserCredentials::apple_linked`). Set under `LIVE_ROW` by
  `mark_apple_linked` once a link request's id_token is verified, before
  any link is written, and again after the link is written; each mark
  adds 1 to **apple_link_generation** (Number, never removed). Removed by
  `clear_apple_linked` only when `DELETE /oauth/apple/link` leaves no
  Apple link, and only while the generation still equals the one the
  unlink read before its scan (`apple_link_mark`), so a link marked
  meanwhile keeps it. No clock comparison: hosts' clocks may differ. It
  errs toward present (a failed link leaves it; the unlink, 204 with
  nothing linked, clears it): a stale `false` would hide Creator's
  "Unlink Apple". Links from before 0.42.0 are marked, without a
  generation, by `scripts/backfill-apple-linked.sh`, run once on upgrade.
- **GSI**: username-index (partition key: username)

### handles table
- **Primary Key**: handle (String)
- **Attributes**: did (String), user_id (String/UUID, the owning account;
  `put_handle` is conditional on it), retired_at (Number, optional)
- **Format**: Handles are "{username}.arkavo.social" at registration
  (`db::handle_for_new_account`), then permanent: a later username change
  does not touch the row (#132)
- **Claimed, then retired** (account deletion). Before the tombstone,
  `claim_handle_row` (`SET user_id` on `attribute_not_exists(handle) OR
  user_id = :uid OR (attribute_not_exists(user_id) AND
  attribute_not_exists(retired_at) AND did = :did)`, the account's DID; a
  failure fails the request) makes sure the handle has a row, so no
  registrant is issued it once the tombstone frees the username.
  Then `retire_handle_if_owned` (request, best effort, and the sweep), one
  `UpdateItem` on `user_id = :uid OR attribute_exists(retired_at)`, sets
  `retired_at = if_not_exists(...)` and removes `did` and `user_id`. It never
  writes a missing row (that could be a handle a new account is being
  issued). The row is never deleted. With no `did` the resolveHandle Lambda
  (`ProjectionExpression='did'`) reads an empty or absent `Item` and answers
  404. `put_handle` refuses a retired row.
- **Issued once**: `start_register` refuses a new username (409) whose
  handle has a row of any kind (`handle_has_row`, consistent read).
- **Rows from before 0.6.0** hold only `handle` and `did` (no `user_id`).
  `get_handle_owner` never reads them as an account's. Deletion claims one
  only when its `did` is the account's (0.67.1), then retires it; before
  0.67.1 it kept its `did`, and the public `resolveHandle` Lambda (`did`
  alone) answered it. `scripts/backfill-handle-owners.py` records the owner
  on each whose one live account has that handle and that DID (dry run by
  default, counts only).

### device_bindings table
- **Primary Key**: device_id (String) - Key ID from App Attest
- **Written once per key** (#195): by `POST /device-check/attest`
  (`create_device_binding`, `attribute_not_exists(device_id)`, `ALL_OLD` for
  an SDK retry) and, since 0.57.0, by `create_user_with_credential` as the
  transaction's **third** item (after the handle and the credentials row,
  whose cancellation reasons stay at 0 and 1). A condition failure at index
  2 retries the transaction without the binding: a bound key never refuses
  a registration. Never rewritten; only the counter is updated.
- **Attributes**:
  - user_id (String/UUID) - Links to UserCredentials
  - public_key (Binary) - Attested public key from certificate
  - counter (Number) - Monotonic counter for replay protection
  - app_id (String) - rpIdHash for App ID validation
  - app_env (String, optional; #114) - `production` | `development`, from the
    attestation's aaguid. Absent on bindings written before #114; read as
    absent (never an error) when missing or unreadable, so the token carries
    no `app_env`
  - key_policy_verified (Boolean, optional; 0.58.0) - present, `true`, only
    when the key passed the Mac checks at attest (`app_attest_policy`).
    Anything else reads as unverified, never an error
  - validation_category (Number, optional; 0.58.0) - the attestation's
    `apple_validation_category_01`. Unreadable reads as absent
  - created_at (Number) - Unix timestamp
  - updated_at (Number) - Unix timestamp (updated on each assertion)

### identity_links table
- **Primary Key**: link_pk (String) - Format: `<provider>#<subject>` (e.g. `apple#001234.abc...`, `patreon#12345`)
- **Attributes**:
  - user_id (String/UUID) - The arkavo account bound to this third-party identity
  - provider (String) - IdP name (`apple`, `patreon`, future: `google`, etc.)
  - subject (String) - The IdP's stable subject identifier
  - linked_at (Number) - Unix timestamp
- **Read path**: `DynamoDBStore::get_identity_link(provider, subject)`. This is
  how *every* federated sign-in reaches an account — see `identity.rs`.
- **Cardinality**: one account may link several subjects of the same provider
  (work + personal Google). The reverse — one subject on two accounts — is
  refused.
- **Uniqueness**: Conditional put on `link_pk` enforces per-(provider, subject) uniqueness.
  Re-linking the same identity to the same user is idempotent; binding to a
  different user returns `DynamoDBError::LinkConflict` (HTTP 409 upstream).
- **Patreon link** (`patreon#<patreon_user_id>`): deleted on `user_id = :uid`
  by `DELETE /oauth/patreon/link` and by a relink to a different Patreon
  account (#97), each in one `TransactWriteItems` with the `patreon_tokens`
  row that points to it (`db/patreon_links.rs`): that row's
  `patreon_user_id` is the only pointer to it. Rows orphaned by relinks
  before #97 remain until the account is deleted.
- **Sign in with Apple token** (optional, Apple rows only; `db/apple_tokens.rs`):
  token_client_id (String, the bundle id / Service ID the token was issued
  to; revocation presents it), token_wrapped_dek (Binary, DEK wrapped by
  `PATREON_KMS_KEY_ID`), token_nonce (Binary, 12-byte GCM nonce), token_ct
  (Binary, AES-256-GCM ciphertext of Apple's refresh token), token_stored_at
  (Number). Present only when the link was made with revocation configured.
  - **Writes**: `POST /oauth/apple/link` writes the link and the token in one
    conditional `UpdateItem` (same condition as the link). A re-link replaces
    the token without revoking the old one (Apple's revoke is
    authorization-wide; the deletion-time revoke covers it). `link_identity`
    is an `UpdateItem` too, so a re-link without a token keeps a stored one.
  - **Deletion**: the sweep's link step deletes every link of the account
    *except* one holding any `token_*` attribute. Its last step revokes each
    token with Apple, then deletes that link, conditional on `user_id`. A link
    whose token Apple did not revoke stays (the deletion is `failed` or
    retried); sign-in through it fails closed, since the account is a
    tombstone, and it 409s a new account linking the same Apple ID until
    revoked. A row with some but not all `token_*` attributes is unreadable
    and keeps the deletion `failed` (permanent).
- **Apple link unlink** (0.40.0): `DELETE /oauth/apple/link` deletes every
  `apple#` row of the account: one holding no token on `user_id = :uid AND`
  no `token_*` attribute, one holding a token after Apple revoked it
  (`delete_apple_link`, on `user_id`). It finds them with the same scan as
  the sweep, at most 5 times a minute per account. This is the endpoint the
  `user_id-index` GSI below was earmarked for; the scan stays until the table
  is large enough to matter.
- **App Store subscription link** (`appstore#<original_transaction_id>`; no
  Apple token): attributes `user_id` and `created_at` (Number, unix seconds;
  kept on a re-bind). Written by `bind_app_store_link` as one `UpdateItem` on
  `attribute_not_exists(link_pk) OR user_id = :uid`, followed by an
  `is_account_live` re-check that deletes the link if the account died
  meanwhile. It holds no `token_*` attribute, so the sweep's
  `clear_identity_links_of` removes it. Read with `app_store_link_owner`
  (consistent). The state lives on the `credentials` row, not here.
- **market.arkavo.com purchase link** (#141; `db/market.rs`): `link_pk =
  market#<checkoutSessionId>`, `provider = market`, `user_id`, `created_at`
  (kept on a re-bind, restarted by a move). One account per purchase:
  written by one `UpdateItem` on `attribute_not_exists(link_pk) OR user_id =
  :uid`; a link naming a non-live account moves on `user_id = :from`. Then
  the id is added to the account's `market_links`. No `token_*` attribute, so
  the sweep's `clear_identity_links_of` removes it, which frees the purchase
  for another account. Nothing about the purchase is stored here: the
  market is asked at every mint. Read with `market_link_owner` (consistent).
- **Passkey index** (#104; `db/passkeys.rs`): `link_pk = passkey#<base64url
  credential id>`, `provider = passkey`, `subject` = the id, `user_id`,
  `linked_at` (first attestation), `revoked_at` (Number, optional). Written by
  `POST /passkeys/credential-attestation` on `attribute_not_exists(link_pk) OR
  (user_id = :uid AND attribute_not_exists(revoked_at))`. Never deleted: the
  deletion sweep's link step skips `provider = passkey`
  (`(attribute_not_exists(provider) OR provider <> :passkey)`, in the scan
  filter and the delete condition) and the same scan sets
  `revoked_at = if_not_exists(revoked_at, deleted_at)`. Read by
  `GET /passkeys/credentials/:id/status` (consistent), never by sign-in.
- **Passkey session** (#108; `db/session.rs`): `link_pk = session#<session
  id>`, `provider = session`, `subject` = the id, `user_id`, `public_key` (B,
  65-byte X9.63 device key), `assertion_at`, `created_at`, `last_renewed_at`,
  `generation` (N), `credential_hash` (B, SHA-256 of the current
  credential), `expires_at` (N, `assertion_at + SESSION_MAX_SECONDS`, for a
  TTL that is not enabled yet), `age_range_tdf` (B, optional: the ML-KEM-1024
  TDF-CBOR age range, never decrypted here; `db/age_range.rs`) and
  `age_range_rev` (N, optional, absent = 0). Written
  by `POST /session` on
  `attribute_not_exists(link_pk)`, then an `is_account_live` re-check that
  deletes it if the account died meanwhile. Renewal rotates it with one
  `UpdateItem` on `generation = :gen AND credential_hash = :old` and the
  `age_range_rev` it read (`attribute_not_exists` when 0); a renewal that
  lost only on `age_range_rev` re-mints once from the new row.
  `POST /age-range` sets `age_range_tdf` and `ADD age_range_rev 1` on
  `attribute_exists(link_pk) AND attribute_not_exists(ended_at) AND user_id =
  :uid`. Retiring removes both. **Retired**
  (`ended_at` set, key and credential removed), not deleted, on sign-out and
  on a refused renewal that ends it (expired, reused, account deleted), so
  the token that opened it cannot open it again. A put or a rotation whose
  condition fails on a row that already holds this call's own random
  credential hash is the SDK's retry after a lost reply: a success, not a
  conflict and never reuse. No `token_*` attribute and not `provider = passkey`, so
  the sweep's `clear_identity_links_of` removes it. Read consistently by
  `get_session`, never by sign-in.
- **Game session** (#151, 0.36.0; `db/game_session.rs`): `link_pk =
  game-session#<game session id>`, `provider = game-session`, `subject` =
  the id (UUID v8 derived from the passkey session id), `user_id`,
  `public_key` (B, the passkey session's device key), `assertion_at`,
  `created_at`, `expires_at` (N, `assertion_at + GAME_SESSION_SECONDS`, for
  a TTL that is not enabled yet). Written once by `POST /game/session` on
  `attribute_not_exists(link_pk)` and never updated; an open takes back
  only a row it wrote. Deleted by `POST /game/session/end`, by
  `POST /session/signout` and by the sweep's `clear_identity_links_of`. A
  row past its deadline stays, refused. Read consistently by
  `get_game_session`, only by the game-token mint and the two routes that
  end it.
- **Owner-KAS route** (#148; `db/owner_kas.rs`): `link_pk =
  owner-kas-route#<route_id>`, `provider = owner-kas-route`, `subject` = the
  route id. Attributes: `user_id` (the owner), `seq` (N), `bundle` (S, the
  passkey-signed bundle as put, JSON), `apns_token` and `apns_environment`
  (S, optional), `created_at` and `updated_at` (N), and `retired_at` (N,
  optional).
  - **Writes:** one conditional `UpdateItem`. A put is conditioned on
    `attribute_not_exists(link_pk) OR (user_id = :uid AND seq < :seq AND
    attribute_not_exists(retired_at))`. Push writes are conditioned on
    `user_id = :uid AND attribute_not_exists(retired_at)`. The relay's push
    removal is conditioned on `apns_token = :t`.
  - **Never deleted.** Turning sharing off and account deletion retire the
    row: `retired_at` is set (`if_not_exists`), `bundle` and the push token
    are removed, and `user_id` is kept, so a route id never passes to another
    account. The sweep's link step skips these rows (`NOT_KEPT_LINK`, like
    passkey rows) but retires them in the same scan.
  - **Reads:** `get_owner_kas_route`, consistent. No sign-in path reads it.
- **Moderators' alert phones** (0.59.0; `db/moderator_push.rs`): **one
  item**, `link_pk = moderator-push#devices`, `provider = moderator-push`,
  `devices` (List of Map `{user_id S, apns_token S, environment S,
  registered_at N}`, oldest first) and `rev` (N). Every write is a
  read-modify-write: one `UpdateItem` `SET provider, devices, rev = rev + 1`
  on `rev = :rev` (`attribute_not_exists(link_pk)` for the first), retried
  from a fresh read up to 5 times. Read with one consistent `GetItem`; an
  unreadable entry is left out and dropped by the next write. **No
  `user_id` attribute**, so the sweep's link step never matches it; the
  sweep calls `remove_moderator_push_of`. The item says only who
  registered: listing reads each account's role from `credentials`.
- **Patreon campaign owner** (#128; `db/patreon_campaigns.rs`): `link_pk =
  patreon-campaign#<campaign id>`, `provider = patreon-campaign`, `subject` =
  the campaign id, `user_id` (the owning account), `linked_at`. One account
  per campaign: written by a conditional `UpdateItem` on
  `attribute_not_exists(link_pk) OR user_id = :uid`, deleted on `user_id =
  :uid` when Patreon says the account no longer owns it, when a relink
  owns another campaign or none, and on unlink (#97). Read in batches of
  100 (`BatchGetItem`, eventually consistent) for patrons' `creator_sub`.
  The deletion sweep's `clear_identity_links_of` removes it. No sign-in
  path reads it.
- **PII**: Deliberately minimal. No email, display name, relay address, or
  `real_user_status` is stored here, even if the IdP returns them. A sealed
  Apple refresh token is not PII.
- **Future GSI** `user_id-index`: Add when an endpoint needs to enumerate
  "which providers has this user linked?". Account deletion (#88) finds a
  user's links with a paginated scan instead (deletions are rare); add the
  GSI if the table grows enough for that to matter.

### agent_delegations table
- **Primary Key**: agent_did (String) - `did:key:z6Mk…`
- **Attributes**: delegator_type (`human`|`agent`), delegator_id (String),
  delegator_username (String, optional), entitlements (List of String),
  name (String, a label), depth (Number), root_user_id (String/UUID), chain
  (List of String), created_at / expires_at / revoked_at (Number),
  short_lived (Boolean), swarm (String, absent while the agent has no kit —
  never an empty string), and the transient challenge triple `challenge`,
  `challenge_nonce`, `challenge_issued_at` (set by `/agents/challenge` only
  while the row is `eligible` with `appraised_until` in the future, unrevoked
  and unexpired; removed atomically by `/agents/token`)
- **Trust state** (contract v2; the row is the agent identity, one key):
  state (`unassessed`|`eligible`|`quarantined`; absent on a row written before
  v2, which reads as `unassessed`), state_version (Number, +1 on every change
  of `state`, a swarm change, a revocation, and an authorize over a revoked,
  expired or pre-v2 row, never on a renewal; absent = 0 on a pre-v2 row),
  appraised_until (Number),
  appraised_by (String, `owner:<uuid>` | `guardian:<id>`),
  appraisal_evidence_ref (String, the evidence an appraisal cited; removed
  by the next appraisal without one, an authorize and a recovery),
  incident / evidence_ref / quarantined_by
  (String, present only while quarantined), quarantined_at (Number, present
  only while quarantined), last_cleared_incident (String, the incident the
  most recent recovery cleared), recovered_at (Number, never removed: the
  owner may not appraise a recovered key), updated_at (Number). A pre-v2
  `workload_id` attribute is removed by the next authorize.
- **The key's agreement** (contract v3): proved_owner (String/UUID, the
  account the agent's key last agreed to act for; absent until it has). It
  counts only while it equals root_user_id, and no write removes it. A claim
  that waits for the key is `unassessed` **with** an appraised_until, the one
  combination no other write leaves; 0.60.0 reads it as `unassessed`.
- **Reads**: `get_agent_delegation` is `consistent_read(true)` (issuance and
  the status lease must see the latch).
- **Writes**: every trust-state change is one conditional `UpdateItem` —
  authorize on what it read: a create on no row at all; a renewal of the
  owner's own delegation on the `state_version` read (`attribute_not_exists`
  when 0), not quarantined, the same owner, not revoked and not expired; a
  new delegation over a revoked or expired one on the version read, not
  quarantined, its previous owner, and still revoked or expired; one over
  another owner's live delegation the key never agreed to on the version
  read, not quarantined, that owner, and `proved_owner` still not that owner;
  the key's agreement (`proved_owner`, and `eligible` with
  `state_version + 1` when the claim waited) on the owner and version read,
  not quarantined, not revoked and not expired; quarantine on
  the owner and version read, not quarantined and the incident not being
  the one last cleared; recover on quarantined, the latched incident and the
  version read; appraisal on the version read, not quarantined and a live
  delegation; revocation (`revoked_at`, `state_version + 1`) on the owner and
  version read. No `TransactWriteItems`.
- **GSI**: root_user_id-index (partition key: root_user_id) — list/count a
  user's agents, and find the children of a revoked agent (never a table
  scan: every delegation carries its root)

### guardians table
- **Primary Key**: guardian_id (String/UUID) - a UUID (version 8) derived
  from the enrolled key's SHA-256, so the same key always enrolls under the
  same id and an id is never caller-chosen
- **Attributes**: owner (String/UUID), public_key (Binary, 32-byte Ed25519),
  name (String), created_at (Number), last_signed_at (Number, optional — the
  `unix_ts` of the most recently accepted `X-Guardian-Signature`; advanced
  only strictly forward and only while unrevoked, enforcing both the replay
  window and revocation in one conditional update), revoked_at (Number,
  optional — set `if_not_exists` so the first revocation time sticks; the row
  is never deleted, so a revoked key's id can never be reused)
- **Writes**: enrollment is `attribute_not_exists(guardian_id)` (one key, one
  row, forever); revocation and the signature-clock advance are conditional
  updates keyed on `guardian_id` and (for revocation) `owner`.
- **Reads**: `get_guardian`; `list_guardians_of` (`GET /guardians`) scans, as
  the table has no `owner` index and holds a handful of rows. The deletion
  sweep has its own scan (`revoke_and_scrub_guardians_of`).

### patreon_tokens table
- **Primary Key**: user_id (String/UUID) - One row per arkavo user; re-link
  overwrites in place. Written by a link and deleted by
  `DELETE /oauth/patreon/link` (#97), each conditional on the
  `patreon_user_id` and `linked_at` it read and in one transaction with the
  `identity_links` rows it points to; also deleted by account deletion. A token rotation's whole-row put is conditional
  on the same `patreon_user_id` and `linked_at`, so it never recreates an
  unlinked row or overwrites a relink. A refused refresh (0.69.0) removes
  the token attributes (`access_token_*`, `refresh_token_*`, `wrapped_dek`,
  `token_expires_at`) and sets `relink_required_at`, in one `UpdateItem` on
  the same `patreon_user_id`, `linked_at` and `refresh_token_nonce`
  (`forget_patreon_tokens`); the row stays until a new link replaces it
  whole, or an unlink or deletion removes it.
- **Attributes**:
  - role (String) - `creator` or `consumer`: whether Patreon last reported
    an owned campaign (#99), never the client's word. Rewritten with
    `campaign_id` by materialization when the answer changes.
  - client_id (String) - The Patreon OAuth client that performed the code
    exchange; refresh must present the same client's secret. Empty on rows
    written before multi-client support (tolerated only while exactly one
    client is configured).
  - patreon_user_id (String) - Patreon's stable `data.id` from `/identity`;
    duplicated here so the materialization read path doesn't need a second
    lookup against `identity_links`
  - campaign_id (String, optional) - Creator only; the Patreon `campaign.id`
    the account owns, discovered at link time and re-read on every
    materialization when the link holds the `campaigns` scope
  - scopes (String) - Space-separated OAuth scopes granted on the token
  - access_token_ct (Binary) - AES-256-GCM ciphertext of the Patreon access
    token under the row's DEK
  - access_token_nonce (Binary) - 12-byte GCM nonce for access_token_ct
  - refresh_token_ct (Binary) - AES-256-GCM ciphertext of the Patreon
    refresh token under the same DEK
  - refresh_token_nonce (Binary) - 12-byte GCM nonce for refresh_token_ct
    (always distinct from access_token_nonce — never reuse key+nonce)
  - wrapped_dek (Binary) - KMS-wrapped 256-bit DEK; decrypt with
    `kms:Decrypt` on `PATREON_KMS_KEY_ID`
  - token_expires_at (Number) - Unix timestamp the Patreon access token
    expires at (per Patreon's `expires_in`)
  - linked_at (Number) - Unix timestamp of original link
  - relink_required_at (Number, optional; 0.69.0) - when Patreon refused the
    link's refresh token (`invalid_grant`) and its tokens were removed. The
    token attributes are then absent, and the link yields nothing until a new
    link. Never set by a whole-row put of a live link.
  - campaign_tier_ids / campaign_tier_slugs (List of String, optional;
    creator only, #99) - The owned campaign's tiers as last fetched from
    `GET /campaigns/<cid>?include=tiers` (ids; deduplicated title slugs).
    Written with `role` and `campaign_id` by one conditional `UpdateItem` on
    `attribute_exists(user_id) AND patreon_user_id = :pid AND linked_at =
    :la` (`put_patreon_ownership`) when the campaign or list changed; an
    account owning none gets all three removed and `role = consumer`.
    Carried forward by every whole-row put (token rotation). Absent or
    malformed reads as empty. A re-link writes them empty until the next
    fetch.
  - campaign_tiers (List of Map, optional; creator only; #128) - The owned
    campaign's tier ladder, as the token's `owned_campaign.tiers`: each
    `{id S, title S?, amount_cents N?, published BOOL?}`, in Patreon's order.
    campaign_name (String, optional; creator only) - the owned campaign's
    display name. Written and removed with the tier lists by
    `put_patreon_ownership` (a read without a name keeps the stored one; the
    name is removed only when none was ever read) and carried forward by a
    whole-row put. A row written before them reads as empty and is filled by
    the next successful materialization (its changed `owned_tiers` triggers
    the write).
- **Encryption**: Envelope. A DynamoDB-only compromise yields ciphertext
  blobs but no plaintext tokens — recovery additionally requires
  `kms:Decrypt` on the configured key.
- **No GSI**: per-Patreon-account uniqueness is enforced via the
  `identity_links` row (`patreon#<patreon_user_id>`), not via a secondary
  index here. The forward `user_id → patreon` lookup uses the table's
  primary key directly.

### device_attest_keys table
- **Primary Key**: key_id (String) - App Attest key identifier
- **Attributes**:
  - registrations (Number) - Lifetime count of registrations by this key
  - window_base (Number) - `registrations` when the current window opened
  - window_started_at (Number) - Unix timestamp the current window opened
  - first_seen_at (Number) - Unix timestamp of first attestation
  - last_reg_at (Number) - Unix timestamp of most recent registration
- **Purpose**: rate-limits registrations per attested `key_id`, and records
  the history that makes an abusive key visible.
- **Scope — bounds a key, not a device**: App Attest keys are free and carry
  no device identity, and `attestKey` is once-per-key, so a client mints a
  fresh `key_id` per attestation. An attacker generating keys in a loop never
  reaches these limits. Admission control is the attestation itself (genuine
  device, genuine app); this table is defence in depth plus an abuse signal.
- **Conditional updates**: slot reservation is conditional on the observed
  `registrations`, so concurrent attests cannot both take the last slot.
