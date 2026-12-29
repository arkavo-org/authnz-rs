---
paths:
  - "src/publishing.rs"
  - "src/patreon.rs"
  - "src/publishing_tests.rs"
  - "src/market.rs"
  - "src/market/**/*.rs"
  - "src/app_store.rs"
  - "src/app_store_tests.rs"
  - "src/entities.rs"
  - "src/entitlements.rs"
  - "src/constants.rs"
  - "src/moderator.rs"
  - "src/moderator_tests.rs"
  - "src/db/moderator.rs"
---

# Derived entitlements, the market and the entity view

## publishing.rs: Creator-publishing entitlement (#91)

- `https://patreon.arkavo.com/attr/arkavo-creator/value/publish` is **derived
  at mint, never stored**: `oidc::arkavo_user_claims` (the one builder behind
  the passkey auth CWT, the DeviceCheck CWT and OIDC access tokens on code
  exchange *and* refresh) appends it to `arkavo_entitlements` while the
  account's Patreon snapshot shows an `active_patron` membership of
  `PATREON_PUBLISHER_CAMPAIGN_ID` at a tier in `PATREON_PUBLISHER_TIER_IDS`,
  **or** the snapshot's owned campaign (Patreon's answer, or the owner
  fallback's stored one) *is* `PATREON_PUBLISHER_CAMPAIGN_ID` (Arkavo's own
  account: Patreon does not let a creator pledge to itself),
  **or** a bound App Store Creator Membership is active (`app_store.rs`: a
  non-revoked record of a product configured for publishing, in an
  environment its app accepts, unexpired
  counting any billing-retry grace), **or** a linked market.arkavo.com
  lifetime claim still verifies (`market.rs`), **or** an operator's
  approval holds (`publishing_approval.rs`, below), and the account has no
  publishing suspension. One `get_publishing_state` read (the `credentials`
  row, strongly consistent) yields the suspension, the App Store records,
  the market links and the approval, and happens only when a source can
  grant. Fails closed.
- Carried in `ArkavoUserClaims::derived_entitlements`, so
  `mint_registration_token` drops it (~99-year token), and
  `entitlements::validate_fqns` refuses to store it (never delegable to
  agents). `GET /entities/arkavo:<uuid>` shows it because it derives it the
  same way a mint does, never because it is stored.
- `PUT`/`DELETE`/`GET /admin/users/:id/publishing-suspension`: service CWT on
  `MODERATION_CLIENT_IDS`; the suspension (`suspended_by`, `suspended_at`,
  `reason`, `report_id`) is a map attribute on the `credentials` row and is
  the audit record. See [docs/creator-publishing-entitlement.md](docs/creator-publishing-entitlement.md).
- **Online play (the Game Pass)**: `https://arkavo.net/attr/network/value/online-play`
  (`constants::ENTITLEMENT_ONLINE_PLAY`) is derived at the same place, on
  **its own path**: an active App Store record of a product configured as
  online-play (`app_store::Grant::OnlinePlay`) grants it and nothing else,
  and no publish source grants it. A publishing suspension does not remove
  it, and neither does a market outage (`publishing::Derived` carries what
  was granted beside `market_unavailable`; a mint keeps the former). The
  whole `https://arkavo.net/attr/network/` attribute is derived-only: never
  stored, delegated to an agent or put in the registration token, and
  **never in a token that lives longer than an hour** (a lapsed pass must
  stop within the hour; so never in a peer certificate, #143). A game
  server reads it from its own token (`game.rs`).
- **The market's prepaid terms** (`market/subscription.rs`, #151) are the
  second online-play source. With `MARKET_LOOKUP_TOKEN` set, every human
  mint asks `GET <MARKET_ISSUER>/subscriptions/<account uuid>` (bearer
  token), unless it can decide nothing (an App Store pass grants online
  play and publishing is settled). A `200` whose claim
  verifies (the pinned claim keys, `iss`, `aud`, `sub` = the account asked
  about, `tier` `online-play`, accepted `livemode`) grants; `404` grants
  nothing; anything else is a failure and grants nothing. Since 0.71.0 the
  claim may carry `tier` `lifetime` (`Subscription::Lifetime`): a
  membership bought under the account's handle, which grants publishing
  (the market source, `publishing::publishing`) and online play, as a
  linked one does. So the lookup is also asked while publishing is open
  (`publish_open`), not only for online play, and only when the caller
  wants publishing (`load_sources`' `publishing_wanted`; a game token
  does not). A failed lookup is not `market_unavailable` (it is asked for
  every account), except `Subscription::Unconfirmed`: the market answered
  `409 {"error":"unconfirmed"}`, or the lookup failed for an account whose
  last stored answer in this process was `lifetime`
  (`SubscriptionLookup::lifetime`, set and cleared with the cache). That is
  `market_unavailable` (`GET /entities` 503), and grants nothing. The body's
  `until` is unsigned and never used. Rules:
  - An answer is cached 5 min, a failure 60 s, per account, in process.
  - **Circuit breaker:** after an **outage** (no response, a timeout, any
    status but 200, 404 or 409, a body that is not the answer) no account
    is asked for 60 s (`Subscription::Unavailable`, never cached as "none");
    then one mint probes. A `200` whose claim does not verify, and any
    `409`, is one account's failure: cached for that account, and the
    breaker stays closed, so one account's fault never stops everyone's
    lookups (with lifetime answers it would withhold their publishing). So an outage costs one deadline a minute, not one per sign-in.
    A cached "active" still grants while the breaker is open.
  - **An outage withholds the pass and a lifetime answer's publishing.**
    The mint succeeds, and so does `GET /entities` (200 without the
    values) for an account the market never said holds a lifetime
    membership; an `Unconfirmed` one answers 503, as a linked membership
    claim that cannot be checked does. No decision path reads the pass from
    `/entities`.
  - **A renewal rechecks a cached "none"** (`oidc::arkavo_user_claims_rechecking`:
    `POST /session/refresh`, a passkey sign-in, the OIDC refresh grant), at
    most `MARKET_SUBSCRIPTION_RECHECKS_PER_MINUTE` per account, so the
    refresh an app makes after a payment is not served the "none" cached
    before it. It never passes an open breaker.
  - A 401 means identity's token is wrong: logged as an error, treated as
    an outage.
  - The lookup runs beside the membership claim check and Patreon, inside
    the one mint deadline.
  - **A linked lifetime membership also grants online play**
    (`market::Tier::entitlements`), whatever the suspension.
  Contract: arkavo-com/market `docs/market-identity-interface.md`, "Account
  lookups (subscriptions)"; change it only with the market. `POST /app-store/transactions` answers the product's
  FQN as `entitlement`. See
  [docs/online-play-entitlement.md](docs/online-play-entitlement.md).
- **Patreon campaign entitlements** (`patreon::campaign_entitlements`, the
  same builder): for each `active_patron` membership with a numeric campaign
  id, `https://patreon.arkavo.com/attr/campaign/value/<campaign_id>` plus
  `.../attr/campaign-tier/value/<campaign_id>_<slug>` for every entitled tier,
  in **both** the title-slug form and the rename-proof `tier-<tier_id>` form
  (#42). A title slug shaped like the id form (`^tier-[0-9]+$`, e.g. a tier
  titled "Tier 10234567") is never emitted: it would unlock that other
  tier's id-tagged content. **Creator = owns a campaign, per Patreon** (#99):
  every materialization asks `/identity` for the owned `campaign` (when the
  link holds the `campaigns` scope) and derives `role` from the answer; the
  `role` a client sends to `/oauth/patreon/link` is ignored. An owner adds
  its campaign value and every tier of it, in both forms, so a creator can
  open their own gated content: the tiers come from
  `GET /campaigns/<cid>?include=tiers` and are saved on the `patreon_tokens`
  row (`campaign_tier_ids` / `campaign_tier_slugs`) so a failed fetch or the
  owner fallback keeps the last ones fetched.
  The only list anyone authorizes on: the platform and iroh grant from
  `arkavo_entitlements`; `arkavo_patreon` is for display (and iroh's
  publish check reads its `role` and `campaign_id`).
- **The token carries the subscription** (#128, owner decision
  2026-10-28): `arkavo_patreon` is never dropped. Each active membership
  adds `campaign_name` (Patreon `campaign.name`, ≤ 64 bytes) and
  `creator_sub` (the bare UUID of the account owning the campaign, from its
  `identity_links` row `patreon-campaign#<cid>`); a creator adds
  `owned_campaign {id, name?, tiers[{id, title?, amount_cents?,
  published?}]}` beside the unchanged top-level `campaign_id` (text) and
  `role`. A token carries at most `MAX_CLAIM_MEMBERSHIPS` (75) memberships,
  active only, Arkavo's publisher campaign first, and derives its campaign
  values from the same 75 (`patreon::claim_snapshot`, warn log when it
  drops any); the cached snapshot keeps them all. `owned_campaign.tiers`
  lists at most `MAX_CLAIM_OWNED_TIERS` (25; every owned tier still yields
  its entitlement values). A patron's CWT at the cap is about 44.8 KB, a
  creator's with 40 tiers about 56.9 KB, under the 128 KiB HTTP/2 header
  limit (`MAX_REQUEST_HEADER_LIST_BYTES`); the caps rise once the
  title-slug tier form is retired.
- **The whole `https://patreon.arkavo.com/` namespace is derived-only**
  (`constants::is_derived_only`): refused by `validate_fqns`, stripped from
  stored lists on read and from `effective_entitlements`, so none of it is
  ever stored or delegated to an agent. `GET /entities/arkavo:<uuid>` lists
  it only as the live, mint-time derivation (entities.rs), never from
  storage. So is the creator attribute below. The check ignores the host's letter case
  (`https://Patreon.arkavo.com/…` is derived-only too).
- **Creator attribute** (#117, `constants::creator_entitlement`):
  `https://arkavo.net/attr/creator/value/<uuid>`, the account's bare
  lowercase UUID (the catalog subject, never the `arkavo:` OIDC `sub`).
  `arkavo_user_claims` adds it to every account's own short-lived tokens,
  unconditionally, in `derived_entitlements` (so the registration token drops
  it); service accounts get none. App Store–only creators protect recordings
  and catalog metadata with it (tdf-iroh-s3#38). The platform defines it with
  no listed values, `anyOf` (opentdf-platform#64). No viewer is granted
  another creator's value yet.
- **Official attribute** (#191, `constants::OFFICIAL_ATTRIBUTE`):
  `https://arkavo.net/attr/official/value/<account id>` seals what an
  operator's own account publishes for every signed-in person. The
  platform grants it from its own fixed source (read to every person,
  publish to that account; owner decision 2026-12-07). Identity holds no
  "official" concept and never emits, stores or delegates it
  (`is_never_stored`): `validate_fqns` refuses it, `effective_entitlements`
  drops a stored copy, and the `credentials` read strips one
  (`db::strip_never_stored`) so no delegation can name it.

## creator_access.rs: Creator subscriptions (#189)

Contract: [docs/creator-access-purchase.md](docs/creator-access-purchase.md),
built against by the viewer app (arkavo-ios ADR-0084) and the platform's
lookup (opentdf-platform#80); identity owns it (decision log, Creator#182).

- A viewer subscribes to **one** creator's catalog: an auto-renewable
  subscription, **a group and product per creator** (owner decisions
  2026-12-06). Identity records the subscription and states it; the
  platform decides. Content is sealed to
  `https://arkavo.net/attr/purchase/value/<creator>`
  (`constants::PURCHASE_ATTRIBUTE`), which identity never emits, stores or
  delegates (`is_never_stored`). A buyer never gets the creator's own value.
- **The creator is the product id**, which Apple signs into every
  transaction: `<APP_STORE_<TAG>_CREATOR_ACCESS_PRODUCT_PREFIX><creator
  uuid>`, the uuid bare, lowercase and hyphenated, nothing else
  (`AppStoreApp::creator_of`, `grant_for`). A prefix that is not product-id
  characters, is over 64 bytes, starts a listed product of the app, or
  clashes with another app's products or prefix leaves the app(s) out, as
  a shared product id does. `appAccountToken` is the buyer's account id, as
  for the membership. Identity holds no per-creator config.
- **Recording is the membership's path, unchanged**: `decode_transaction`
  (Apple's `expiresDate`), the `appstore#` link, `put_app_store_state`
  into the buyer's `app_store` map, every notification type, grace,
  refund and revocation. `Grant::CreatorAccess` has no FQN, and
  `grant_of` returns it for a creator record, so `app_store_active` never
  counts one toward publish or online play. The post answers
  `{active, expires_at, environment, creator}` (grace included).
- **The move rule's (b) applies in Production to creator subscriptions**:
  a newer period whose `appAccountToken` names another live account moves
  the subscription there (two Arkavo accounts on one Apple Account; a
  resubscription keeps its `originalTransactionId`). Membership products
  keep the Sandbox-only rule.
- `GET /accounts/:buyer/purchases/:creator`: the `/entities` gate
  (`ENTITY_CLIENT_IDS`/`ADMIN_CLIENT_IDS`), never rate-limited. 200
  `{expires_at}` (latest end, grace included, over unrevoked records of
  that creator) is the only yes; 404 the only no (lapsed, refunded, a
  deleted buyer or creator, buyer = creator); 401 means re-mint the
  service token. Strongly consistent, no cache at identity.
- `GET /creator-access/purchases` (passkey CWT): per creator
  `{creator, expires_at, active, will_renew, creator_live}` (`will_renew`,
  0.54.0: Apple's `autoRenewStatus` from the last notification's renewal
  info, of the record giving `expires_at`; `null` until one arrives; stored
  as a Set-only key of the `app_store` record, so the app's post keeps it),
  listed until
  `CREATOR_ACCESS_LISTED_SECONDS` (90 d) after the access ended; all
  refunded ⇒ left out. `creator_live: false` tells the app to have the
  buyer cancel: Apple keeps billing a deleted creator's subscribers.

## publishing_approval.rs: The publishing approval (0.67.0)

Contract: [docs/creator-publishing-entitlement.md](docs/creator-publishing-entitlement.md),
"Publishing approval"; the command-line tool is `scripts/publishing-approval.py`.

- A fourth publishing source, the same FQN, never the source or reason in
  the token. Read as `PublishingState::approval` in the one
  `get_publishing_state` read (fail closed: absent, malformed, revoked or
  without `adult_confirmed: true` is not held), and asked only through
  `PublishingState::approved_at(now)`, which also applies the term: an
  approval with `expires_at` holds strictly before it (0.70.0). Never read
  the field without a time. Counts only while
  `PUBLISHING_APPROVAL_CLIENT_IDS` is non-empty (`publishing::approvals_on`),
  like a membership whose source is unconfigured; that also keeps a
  Patreon-only deployment's no-read path. A suspension withholds it.
- `PUT`/`DELETE`/`GET /admin/users/:id/publishing-approval` and
  `GET /admin/handles/:handle`: service CWT on
  `PUBLISHING_APPROVAL_CLIENT_IDS` only. It may list the moderation client
  (0.68.0, owner decision 2026-12-26): whoever can block publishing also
  grants it, and the suspension still wins. The `PUT` takes `{handle, reason,
  adult_confirmed}` and is refused (400) unless the handle resolves to the
  path's account (`owner_of`): approve by the permanent handle, never the
  username. A handles row's recorded owner is the only answer; a row from
  before handles recorded owners (0.6.0) resolves through the username
  lookup only when that account's own `UserCredentials::handle` is the
  handle and its `did` is the row's; a retired handle, or one with no row,
  names nobody. `reason` is a ticket reference (`ticket_reference`: 1 to
  `APPROVAL_REASON_MAX_LEN` (64) of `[A-Za-z0-9._:#/-]`), so no email or
  free text lands on the row. `adult_confirmed` must be `true` and is stored.
  `days` (`term_days`: 1 to `APPROVAL_MAX_DAYS`, 366) sets `expires_at` =
  `granted_at` + days × 86,400; absent is no end, as before 0.70.0, so an
  approval made without it never lapses. The body is `deny_unknown_fields`
  (422) and `days: null` is 400 (`present`), so only an absent `days` means
  no end. Over an approval in force that has an end, no `days` is 409
  `end_in_force` unless the body says `"no_end": true`
  (`ApprovalGrant::WouldRemoveEnd`): a caller unaware of terms never makes
  one endless by repeating itself; over an unreadable record likewise, 409
  `record_unreadable`. Every 409 is `{error, message}` (`changed_concurrently`
  for a race); the moderation caller in arkavo-rs treats any 409 as "look
  it up again". The PUT and DELETE take the body as
  `Result<Json<_>, JsonRejection>` and check the caller first, so a
  request without a token is 401, never a 422 naming fields.
- Storage follows the moderator role's (`db/publishing_approval.rs`): the
  current record, a revocation recorded on it, a re-approval moving the
  revoked, lapsed or replaced record to the history in the same conditional
  write (`archive_current`), conditional on the **whole stored map** and
  the **whole history** as read (`#a = :cur`, `#h = :oh` or absent): keyed
  on fields, approvals in one second with one term archived one record
  twice and lost another. The history is written whole: at
  `APPROVAL_HISTORY_MAX` (100) the oldest entries are dropped in the same
  write, never refused, each logged at **error** level as one
  `audit publishing_approval_history outcome=dropped` line with who, when,
  ticket and term (`dropped_line`, its only record from then on); a
  history that is not a list becomes its first entry. Approvals are
  limited per account (`APPROVALS_PER_ACCOUNT_PER_HOUR`, 10, `approval_grants`
  in `AppState`, 429 `rate_limited`), so a full turnover takes ten hours;
  revocations never are. **A revocation is one write no approval can block**
  (`attribute_type(#a, M) AND attribute_not_exists(#a.#ra)`, `ALL_NEW`; a
  stored value that is not a map fails it and is cleared, never a 500): it
  revokes whichever record is current, lapsed ones too; refused means none
  unrevoked was there at that moment, so `NotApproved`. A record that
  cannot be read never fails the read: the view says `record_unreadable`
  (`history_unreadable` counts the history's), it grants nothing, and a
  revocation (`UnreadableCleared`, the only path that retries,
  `REVOKE_ATTEMPTS`) or an approval moves it to the history as stored, the
  revocation's fields added (`with_revocation`; an earlier unreadable
  revocation kept under `prior_*`). Stress tests race each path, and
  `hooks::set_before_clear` (test only) makes the clearing lose its race
  on demand (`db/publishing_approval.rs`).
  A repeat with no end over a holding record with no end keeps it
  (`AlreadyApproved`, 200); any other approval over a holding record
  replaces it (`Replaced`, 201). **The row is
  the audit record**; the `audit publishing_approval` line (info, no ticket)
  appears only where info logging is on. The tombstone drops both.
- The view (`GET`, and the answer of `PUT` and `DELETE`) shows every
  source's state beside the approval (`patreon`/`market` `null` when they
  could not be asked), the suspension and what a mint now carries.
- `scripts/publishing-approval.py` checks the `PUT`'s answer: with `--days`
  it must be 201 with `expires_at` = `granted_at` + days × 86,400, else an
  error with the full quoted `revoke` command and exit 3 (an older server
  ignores `days`). A 5xx, no answer or a body that is not a view re-reads
  the account and finds its own record by comparing with the view read
  before the request (`new_ours`, never a clock); not found or not
  readable is exit 4, never "nothing changed". `revoke` acts on any unrevoked record, lapsed and
  unreadable included. Tested against a stub server by
  `scripts/test_publishing_approval.py` (CI). **A rollback past 0.70.0
  makes every dated approval endless and lapsed ones grant again**: revoke
  them first (the contract's Rollback paragraph has the read-only scan
  that finds them), or fix forward.

## moderator.rs: The moderator role (#182)

- Identity is the one source of who moderates. A person token whose
  account holds the role carries `moderator` in `arkavo_roles` after
  `user` (`oidc::person_roles`). Contract:
  [docs/moderator-role.md](docs/moderator-role.md), which arks builds
  against.
- **Added per mint site**, never inside `AuthenticatedUser::webauthn`, so
  a site that forgets fails safe: passkey sign-in, session renewal, the
  age-range re-mint, `/oauth/authorize` and `/entities` build their user
  with `AuthenticatedUser::person(&record)`. The code exchange and the refresh grant recompute it
  from the row they re-read. **Never** on DeviceCheck tokens
  (`device_check::device_token_user`), the registration token (no
  `with_moderator`, and `ArkavoUserClaims::stored_only` strips it), agent
  or purpose tokens. Revocation lag: one token lifetime, 1 h + 60 s.
- `PUT`/`DELETE`/`GET /admin/users/:id/moderator`: service CWT on
  `MODERATOR_ADMIN_CLIENT_IDS` only (an operator's client; startup fails
  if an id is also on `MODERATION_CLIENT_IDS`). `PUT` and `DELETE` require
  `{"reason"}`. A removal is recorded on the record, never deleted; a
  re-grant moves the removed record to `moderator_history`. **The row is
  the audit record** (owner decision 2026-12-06): an append-only history
  of every grant and removal. The `audit moderator_role` line (info, no
  reason) appears only where info logging is on.
- `UserCredentials::moderator` reads a malformed record as not held.

## moderator_push.rs: Moderators' alert phones (0.59.0)

Contract: [docs/moderator-push.md](docs/moderator-push.md), built against by
arks (the read and prune) and the Arkavo app (register, sign out).

- `PUT`/`DELETE /me/moderator-push` (passkey auth CWT, original or renewed,
  `agent::verify_passkey_auth_token`): `{apns_token (lowercase hex 64–200),
  environment: "production"}` / `{apns_token}`. The `PUT` reads the role
  from the row (`holds_moderator_role`, consistent), never from the token's
  claim: 403 `not_moderator`; a deleted account 401. The `DELETE` takes any
  live account. Checks run auth, body, then the store.
- `GET`/`DELETE /moderators/push`: service CWT on
  `MODERATOR_PUSH_CLIENT_IDS` (production `owner-kas-relay`, its own grant;
  `arks-media` is kept away from push tokens on purpose). The read lists
  the phones of accounts whose row holds the role **at that read** (one
  `holds_moderator_role` per registered account), `no-store`, no account
  ids, `[]` when none; a store fault is 500, never "none". The `DELETE`
  removes exactly that token wherever registered.
- `register`: a token moves to the account registering it (one token per
  install), at most `MAX_DEVICES_PER_ACCOUNT` (5, the oldest replaced),
  `MAX_DEVICES_TOTAL` (500, 503 `moderator_push_full`).
- The role's removal (`moderator::delete_moderator`, either outcome) erases
  the account's phones, best effort (`forget_on_role_removal`): the read
  never lists them anyway. The deletion sweep erases them as a step that
  stops the sweep on failure.
- An APNs token is never logged, only `token_ref` (a SHA-256 prefix).

## market.rs: market.arkavo.com lifetime membership (#141)

- Treated like Patreon (#91): identity stores only the link and asks the
  market at every mint (cached). It stores no purchase, price, refund or
  revocation, and the market pushes nothing. Contract: arkavo-com/market
  `docs/market-identity-interface.md`.
- `POST /market/link` (`X-Auth-Token` passkey CWT, live account), body
  `{"claim": "<jws>"}`: reads `jti` (`market#cs_live_…` / `market#cs_test_…`)
  from the pasted claim **unverified**, fetches the claim fresh and verifies
  that, then writes `identity_links` `market#<cs id>` → `user_id` (absent or
  already the caller's; a deleted owner's link moves) and `ADD`s the id to
  the `credentials` row's `market_links` set under `LIVE_ROW` (its failure
  deletes the link and answers 401). `identity_links` has no `user_id`
  index, so `market_links` is how a mint finds the links. 200 `{tier,
  entitlements, token_can_publish}`; 409 `already_linked` (another live
  account) or `revoked` (the market answers 410); 400 `invalid_claim` (404,
  no purchase id, a test-mode claim while test mode is off); 503
  `market_unavailable` (anything else, a fresh claim that does not verify
  included: that is an operator fault, not a bad paste; or unconfigured);
  429 `rate_limited` past `MARKET_LINK_FETCHES_PER_MINUTE` (5) link fetches
  per account (each link fetches fresh, and the market limits identity as
  one client).
- Claim checks (`verify_claim`): compact JWS, `alg` ES256, `typ` JWT, a
  pinned `kid`, the signature, `iss` = `MARKET_ISSUER`, `aud` =
  `OIDC_ISSUER`, `jti` = the link key, a known `tier` (`lifetime` ⇒ every
  paid entitlement: today the publish FQN and online play, each on its own
  path, so a publishing suspension leaves the second), `livemode` accepted and agreeing
  with the `jti` prefix. No `exp`: the claim is fetched fresh.
- At mint: each `market_links` id is fetched (`GET <issuer>/claim/<id>`,
  `Accept: application/json`, no credentials, redirects not followed,
  `MARKET_FETCH_DEADLINE_SECONDS`) **alongside** Patreon's materialization,
  not after it (`publishing::load_sources`). 200 and verified ⇒ grants; 410
  or 404 ⇒ nothing; anything else ⇒ nothing (fails closed, no last-good
  fallback, owner decision 2026-11-07). Outcomes are cached in process 5
  min, failures 60 s, a deadline miss included (a hung market must not make
  every mint wait); cached answers are read before any fetch. Asked while it can still decide publishing (no App Store membership grants it, not suspended) or online play (no App Store pass grants it): so a suspended account's links are fetched too, and `publishing::publishing` decides the suspension first, so that account's unreachable market is never a 503.
  `/entities` answers 503 `market_unavailable` when the market could not
  answer and no other source grants.
- A checkout session id is the purchase's bearer secret: never log it
  (`SessionId::log_ref`, a hash prefix, names it in logs).
- **`GET /market/accounts/:handle`** (0.71.0, `market/account.rs`): the
  market turns a handle a buyer typed into the account id before checkout.
  Its own bearer secret `MARKET_ACCOUNT_TOKEN` (digest, constant time;
  never another market secret's value), never a service client (a
  client-credentials token carries far more). `200 {account_id}` only for a
  live account (`publishing_approval::handle_owner`, the approval's
  resolution, then `is_account_live`); `404 not_found` for anything else,
  one body, never sooner than `MARKET_ACCOUNT_NOT_FOUND_MIN_MILLIS` (250);
  `MARKET_ACCOUNT_LOOKUPS_PER_MINUTE` (1,200) in all, counted after the
  secret (429 `Retry-After`), a circuit breaker only: the market's buyer
  checks take at most 300 of it, the rest is for its checks at Pay and
  when recording a payment. A path that is not UTF-8 is a 404 after the
  secret (`Result<Path, PathRejection>`). A storage fault is 503, never
  404. Logs neither the handle nor the id. Its state is printed at startup
  (`println!`), and a token set while the market is off is an error line.
- A membership claim with a `sub` never links (`ClaimError::NamesAccount`):
  an account lookup's answer is never a purchase for another account.
- Deletion: the sweep's link step removes `market#` rows (they carry
  `user_id`); the tombstone drops `market_links`. The purchase is then free
  for another account.
- **The deletion signal** (`market/deletion.rs`, owner decision
  2026-12-24): with `MARKET_DELETION_TOKEN` set, a deleted account is sent
  to the market as `DELETE <issuer>/subscriptions/<account uuid>`, no body,
  its own bearer secret (never the lookup token; equal values leave it
  off), 30 s timeout. `204` is the only final answer; `401` (wrong token)
  and `404` (the path is not a lowercase hyphenated UUID: the market answers
  `204` when it holds nothing) are logged as errors and tried again like
  any failure (`Signalled::NotAnAccount` lets the startup backlog skip a
  `404` instead of stopping at it).
- **Paced** (`deletion::Pace`, one per `MarketSource`): calls start at
  least `MARKET_DELETION_PACE_MILLIS` (250) apart, at most four a second
  (they may overlap while waiting for answers), because the
  market limits each client network (20 a second, bursts of 60) and the
  subscription lookups share that allowance. A `429` holds every later
  call for its `Retry-After` (seconds; default 5, at most 300) and is
  `Signalled::TooMany`, never a skip or the end of the backlog, unless
  `MARKET_DELETION_MAX_CONSECUTIVE_429` (10) come in a row for one account:
  then the backlog stops, left for the next start.
- **Order**: set `MARKET_DELETION_TOKEN` only once the market's `DELETE`
  route is live. Before, it answers 405, retried until abandoned. When and how often: `account.rs` (see
  `account-deletion.md`). Contract: arkavo-com/market
  `docs/market-identity-interface.md`.

## entities.rs: Service-gated entity lookup (spec §2.4)

- `GET /entities/:id`: Service-CWT gated; resolves entity by id namespace
- Id namespaces: `arkavo:<uuid>` (person), `did:key:…` (agent), `device:<key_id>` (device)
- Unknown namespace → HTTP 400 (BadId); missing entity → HTTP 404 (NotFound)
- Category mapping: Person → "subject"; Agent and Device → "environment" — with npe_type (None/"agent"/"device")
- Claims include authorization profile (entitlements, roles) and entity-specific metadata (device class, agent depth/chain)
- Gate: service CWT on `ENTITY_CLIENT_IDS` ∪ `ADMIN_CLIENT_IDS`
- **A person is the live view of a fresh mint** (0.26.0): its claims are
  what that account's own token would carry at that moment (any human
  token: roles `["user"]`, `sub` `arkavo:<uuid>`), from the same builder
  (`oidc::try_arkavo_user_claims_from`): `arkavo_entitlements` stored +
  derived (Patreon campaign/tier values, publish, creator) and
  `arkavo_patreon` as the token's map in JSON (#128's names, `creator_sub`
  and `owned_campaign` included). A service's escape hatch: no decision
  path calls it (the platform grants from the token; opentdf-platform#68
  closed unmerged). A Patreon-linked account for which nothing (cached, live or
  creator fallback) could be produced is 503 `{"error":"patreon_unavailable"}`,
  never a 200 without Patreon data: the resolver treats 503 as unavailable
  (keeps its last answer) and a 200 as a fresh negative. Likewise a failed
  publishing-state read is a 500 (`publishing::try_derived_entitlements`),
  never a 200 missing the publish value; a mint withholds it. So is a linked
  market purchase that could not be checked while no other source grants
  (#141): 503 `{"error":"market_unavailable"}`. Agents never get
  derived values. Contract agreed with the opentdf-platform session
  2026-10-27; change it only with them.
