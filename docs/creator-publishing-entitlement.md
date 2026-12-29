# Creator-publishing entitlement

Issue [#91](https://github.com/arkavo-org/authnz-rs/issues/91); the market source
[#141](https://github.com/arkavo-org/authnz-rs/issues/141). Code: `src/publishing.rs`,
`src/app_store.rs`, `src/db/app_store.rs`, `src/market.rs`, `src/db/market.rs`,
`src/db/publishing.rs`, `src/publishing_approval.rs`, `src/db/publishing_approval.rs`,
`oidc::arkavo_user_claims`, `patreon::materialize_from_link`.

## Behaviour

An account may publish while it holds any of three memberships, or it has
been approved:

- its linked Patreon identity is a paying patron of Arkavo's own campaign at a
  qualifying tier;
- it has an active App Store Creator Membership (the auto-renewable
  subscription, bought in Arkavo Creator and bound to the account through
  `POST /app-store/transactions`); or
- it holds a lifetime membership bought on market.arkavo.com that the
  market still vouches for: one linked to it (`POST /market/link`), or one
  bought for it under its handle (0.71.0), which the market reports for the
  account; or
- a moderator or an operator approved it
  (`PUT /admin/users/:id/publishing-approval`), and the approval has not been
  revoked.

authnz-rs proves this with the entitlement

```
https://patreon.arkavo.com/attr/arkavo-creator/value/publish
```

It is the same FQN whichever source grants it, and one FQN even when several do.
The entitlement is **computed when a token is minted, and never stored**.

- **Granted when all of these hold:**
  - at least one source qualifies:
    - **Patreon**: the feature is configured, and the account's Patreon
      snapshot either lists a membership whose `campaign_id` is
      `PATREON_PUBLISHER_CAMPAIGN_ID`, whose `patron_status` is
      `active_patron`, and whose currently entitled tier IDs include at least
      one ID from `PATREON_PUBLISHER_TIER_IDS`, or **owns**
      `PATREON_PUBLISHER_CAMPAIGN_ID` (below); or
    - **App Store**: the feature is configured (`APP_STORE_*`) and a
      subscription record bound to the account is active (below); or
    - **market.arkavo.com**: the feature is configured (`MARKET_*`) and a
      purchase linked to the account has a claim that verifies (below); or
    - **publishing approval**: the feature is configured
      (`PUBLISHING_APPROVAL_CLIENT_IDS`) and the account's approval holds
      (below);
  - the account has no publishing suspension.

  **The publisher campaign's owner qualifies** (0.21.1). That is Arkavo's own
  account, linked as the *creator* of the campaign: Patreon does not let a
  creator pledge to its own campaign, so no membership could ever qualify it.
  The owned campaign is the one Patreon reports (`campaign_id` on the
  snapshot, #99), or, while Patreon is unreachable, the one stored from its
  last answer (the 60 s owner fallback below). Owning any *other* campaign
  grants nothing, and a suspension withholds it as it does for a member.
  The sources are independent: an account with no Patreon link, or with
  Patreon not configured at all, still gets the entitlement from an active App
  Store membership, a market purchase or an operator's approval.
- **Link role does not matter.** Consumer and creator links qualify in the same
  way: every link fetches memberships with the same `/identity` call and the
  same refresh-on-401 path. A creator's `arkavo_patreon` claim keeps its owned
  `campaign_id` (and, since #128, `owned_campaign` beside it) and also lists
  its memberships. A token carries at most 75 active memberships, Arkavo's
  campaign always first, so the publish entitlement never drops. Since #99 the role is not the
  client's: it is `creator` when Patreon reports an owned campaign.
- **Where it appears:** it is appended to `arkavo_entitlements`, after the
  stored list, on:
  - the passkey auth CWT (`POST /authenticate`);
  - the DeviceCheck assertion CWT (`POST /device-check/assert`);
  - OIDC access tokens, on code exchange and on refresh.

  The OIDC `id_token` and `/oauth/userinfo` carry it too, so the three
  OIDC-facing views of `arkavo_entitlements` agree. `/oauth/userinfo` reads the
  claims of the access token it is given. The id_token is a 1-hour token minted
  in the same request from the same builder.
- **Where it never appears:**
  - the ~99-year registration token (`mint_registration_token` drops derived
    entitlements, including when an existing account adds a passkey);
  - `credentials.entitlements`. `PUT /admin/users/:id/entitlements` and
    `USER_DEFAULT_ENTITLEMENTS` refuse this FQN, so it cannot be delegated to
    agents. `GET /entities/arkavo:<uuid>` shows it only as the live
    derivation, the same one a mint makes. A copy already stored
    on a row from before this change is dropped whenever the list is read
    (tokens, agent delegation and re-mint, `/entities`), with a warning in
    the log; only the mint-time derivation can emit the FQN.
- **Fails closed.** Each source fails closed on its own. These withhold the
  **Patreon source** only; the other sources are unaffected:
  - Patreon is unreachable;
  - the 3 s materialization deadline passes;
  - the snapshot is stale.

  These withhold the **market source** only:
  - the market is unreachable, answers anything but `200`, `404` or `410`, or
    serves a claim that does not verify;
  - the 3 s market deadline passes.

  These withhold the entitlement whichever source would have granted it:
  - the read of the account's publishing state (suspension, App Store
    records, market links and approval) fails;
  - the suspension record is malformed.

  `GET /entities/arkavo:<uuid>` answers a 5xx instead of a `200` without the
  entitlement when it cannot tell: `500` when the publishing-state read fails,
  `503 {"error":"market_unavailable"}` when a linked market purchase could not
  be checked and no other source grants. A resolver keeps its last answer on
  a 5xx.

### App Store membership

A stored subscription record is **active** when all of these hold:

- its `product_id` is in `APP_STORE_PUBLISH_PRODUCT_IDS` (or a further app's
  `APP_STORE_<TAG>_PUBLISH_PRODUCT_IDS`). A product listed for online play
  ([online-play-entitlement.md](online-play-entitlement.md)) never grants
  publishing;
- its `environment` is one its app accepts (`APP_STORE_ENVIRONMENTS`);
- it has no `revoked_at`;
- now is before the later of its `expires_at` and its `grace_expires_at`.

One active record is enough. The record's state comes from the signed
transaction (`expiresDate`, `revocationDate`) and, for the grace period, the
renewal info of App Store Server Notifications V2 (`gracePeriodExpiresDate`);
an older notification never overwrites a newer one of the same period.

- **Order.** Snapshots apply in `signedDate` order, except a newer period
  (below). Two signed in the same second apply in arrival order, except that
  one without a `revocationDate` never replaces one that has it.
- **Past periods.** Each record keeps the `transactionId` of the billing
  period it describes. A snapshot of *another* transaction that ends before
  the stored one is a past period and never changes the record: it can't
  shorten `expires_at` and can't set `revoked_at`. Apple signs a
  notification when it sends it, so a `REFUND`, `CONSUMPTION_REQUEST`,
  `REFUND_DECLINED` or `REFUND_REVERSED` of last month's transaction is
  signed after this month's renewal; without this rule it would end the
  current period, and Creator's re-post of the current transaction would be
  stale. The notification is acknowledged (`200`, logged
  `outcome=ignored=past_period`); a client post of it answers with the
  stored record, as a stale post does.
- **Newer periods.** A snapshot of *another* transaction that ends later than
  the stored one is a newer period and applies whatever its `signedDate`:
  the stored snapshot may be a later-signed one of the previous period (a
  `REFUND_DECLINED` sent after the renewal), and the renewal must not wait
  for a later signature. Every later snapshot of that period carries its
  transaction, so it follows the order above and its own refund still
  revokes. A different transaction ending at the same time as the stored one
  and every snapshot of the stored transaction, a refund of it included,
  follow the order above. A record stored before transaction ids
  were kept follows the order alone. The rule is part of the write's
  DynamoDB condition, so it holds under concurrent deliveries.
- **Environment.** A snapshot never changes a record of the other
  environment, so a Sandbox snapshot can't flip a Production record. The
  notification is acknowledged (`outcome=ignored=environment`); a client post
  answers `422 invalid transaction`.

- **Lapse.** When a subscription is not renewed, the entitlement ends at the
  first mint after `expires_at`. No notification is needed, the stored date
  decides.
- **Grace (billing retry).** While Apple retries a failed renewal and reports
  a grace period, the entitlement continues until the grace period ends.
  Without a recorded grace period there is none. Only a notification's
  renewal info sets or clears it: a notification without renewal info, and a
  client post, leave it as it is.
- **Refund or revocation.** A `revocationDate` removes the entitlement at the
  very next mint, even if `expires_at` is still in the future. The read is
  strongly consistent, so no stale index is involved. Already-issued tokens
  keep it until they expire, at most 1 hour.
- **Suspension** withholds it exactly as for Patreon.
- **Sandbox.** Owner decision: Production and Sandbox are both accepted on
  production, because App Review buys in Sandbox. TestFlight testers can
  therefore get publishing for free; suspension and the content filter still
  apply. Every Sandbox grant is logged with `env=Sandbox`, so abuse is
  visible. Set `APP_STORE_ENVIRONMENTS=Production` to refuse Sandbox. `Xcode`
  and `LocalTesting` payloads are unsigned and always refused.
- **One subscription, one account.** The subscription
  (`original_transaction_id`) is bound to one account by an `appstore#<id>`
  identity link. Deleting the account removes the link (the account-deletion
  sweep), which frees the subscription for another account.
- **Resubscribing for another account.** A lapsed subscription resubscribed
  with the same Apple ID while signed in to another account keeps its
  `original_transaction_id`. The link moves to the new account (the caller
  of `POST /app-store/transactions`, or the live account a notification's
  `appAccountToken` names) only when either holds:
  - the linked account is not live (deleted but not yet swept); or
  - the transaction is Sandbox and its `appAccountToken` names the new
    account. App Review reuses Sandbox Apple IDs with fresh accounts.

  Otherwise the link stays: a second live account posting a Production
  subscription of another live account gets `409`, and notifications keep
  feeding the linked account. A purchase whose `appAccountToken` names a
  third account never moves it (`403` while that account is live). The move
  is conditional on the previous owner, and the new owner is checked again
  after it, as a bind is. The previous owner's record is not touched; a
  Sandbox one expires on its own (Sandbox renewals take minutes). In Sandbox,
  whichever account posts a transaction bought for it holds the link.
- **Setup.** Env vars are in the table below; the client posts the
  transaction after a purchase, and App Store Server Notifications keep the
  state current. See [Deploy](#deploy).

### market.arkavo.com lifetime membership

market.arkavo.com sells a lifetime creator membership through a Stripe Payment
Link. The buyer gets a signed **claim** at
`https://market.arkavo.com/claim/<checkoutSessionId>`. Identity treats the
market the way it treats Patreon: it stores only the link and asks the market
at every mint. It stores no purchase, price, refund or revocation, and the
market pushes nothing. Contract: arkavo-com/market
`docs/market-identity-interface.md`.

- **The claim** is a compact JWS. Identity accepts it only when all of these
  hold:
  - header `alg` is `ES256`, `typ` is `JWT`, and `kid` names a key pinned in
    `MARKET_CLAIM_KEYS_PATH`; the signature verifies under that key;
  - `iss` is `MARKET_ISSUER` and `aud` is this identity's `OIDC_ISSUER`;
  - `jti` is `market#<checkoutSessionId>`, the purchase the claim was fetched
    for;
  - it has no `sub` member at all, not even `null` (0.71.0): a claim that
    names an account is an account lookup's answer and never links. A
    purchase made for an account by its handle is reported through the
    account lookup, never through `/claim/<id>` with a `sub`;
  - `tier` is known. `lifetime` grants every paid entitlement, mapped at mint
    and never stored: today the publish FQN;
  - `livemode` is `true` (or `false` with `MARKET_ACCEPT_TEST_MODE=true`) and
    agrees with the id's prefix (`cs_live_` / `cs_test_`).

  There is no `exp`: identity fetches the claim fresh.
- **Linking.** `POST /market/link` with the passkey auth CWT in
  `X-Auth-Token` and the body `{"claim": "<jws>"}`. Identity reads the
  purchase id from the pasted claim's `jti` without verifying it (the pasted
  claim only shows that the caller holds the id, which is the bearer secret),
  fetches the claim fresh, verifies that one, and writes the link: the
  `identity_links` row `market#<id>` → the account, and the id in the
  account's `market_links`.

  | Outcome | Response |
  |---|---|
  | Linked, or already this account's | `200 {"tier","livemode","entitlements","token_can_publish"}` |
  | Another live account holds it | `409 {"error":"already_linked"}` |
  | The market answers `410` (refunded, or a dispute lost) | `409 {"error":"revoked"}` |
  | The market answers `404`; no purchase id in the body; a test-mode id while test mode is off | `400 {"error":"invalid_claim"}` |
  | Anything else from the market, including a claim that does not verify (fetched fresh, so an operator fault such as an unpinned key, not a bad paste); the feature is off | `503 {"error":"market_unavailable"}` |
  | More than 5 link fetches by the account in a minute (`MARKET_LINK_FETCHES_PER_MINUTE`) | `429 {"error":"rate_limited"}` with `Retry-After` |
  | No valid token, or the account was deleted | `401` |

  The link limit exists because every link fetches fresh, on an id the
  caller chose, and the market rate-limits identity as one client (20
  requests a second, bursts of 60): one account must not spend the budget
  other accounts' mints need. It is per instance.

  A purchase linked to a deleted account that the sweep has not reached yet
  moves to the caller. `entitlements` is what the tier grants; a suspension
  can still withhold it from the next token. `token_can_publish: false`
  tells the client to renew its token.
- **At mint.** For each linked purchase, identity sends
  `GET <MARKET_ISSUER>/claim/<id>` with `Accept: application/json` and no
  credentials, and follows no redirect. It runs alongside Patreon's
  materialization, within its own 3 s deadline
  (`MARKET_FETCH_DEADLINE_SECONDS`), so a mint waits for the slower of the
  two, never both in turn. A verified `200` grants; `410` and `404` grant
  nothing; anything else grants nothing too. Answers are cached in the
  process for 5 minutes (`MARKET_CACHE_TTL_SECONDS`), failures for 60 s
  (`MARKET_FAILURE_CACHE_TTL_SECONDS`), including a fetch that misses the
  deadline, so a hung market does not make every mint wait. Cached answers
  are read first: a purchase cached as valid grants without waiting on
  another that must be fetched. There is no last-good fallback (owner
  decision, 2026-11-07): availability is the market's job. From 0.33.0 a
  lifetime membership also grants online play
  ([online-play-entitlement.md](online-play-entitlement.md)), so the market
  is asked while the claim can still decide either entitlement: not only
  when publishing is open, but also for a suspended account or one whose
  App Store membership already grants publishing, unless an App Store pass
  already grants online play. A suspension still withholds publishing
  whatever the market answers.
- **A refund** removes the entitlement at the first mint after the cached
  answer expires: the market answers `410` once a purchase is fully refunded
  or a dispute over it is lost (with the offer's `checkRefunds` on).
- **Logs** never carry a checkout session id: anyone holding one can fetch
  the claim. They name a purchase by `market_ref`, the first 12 hex digits of
  the id's SHA-256 (`market link outcome=… market_ref=… status=…`).
- **Deleting the account** frees the purchase: the sweep's link step removes
  the `market#` row, and the tombstone drops `market_links`.

**Bought under a handle (0.71.0).** A buyer may instead type the handle of
an existing account before paying. The market resolves it, records the
purchase for that account, and reports it through the account lookup
([online-play-entitlement.md](online-play-entitlement.md), "The market
source"): a `200` whose verified claim names the account (`sub`) with
`tier` `lifetime` grants publishing and online play, exactly as a linked
membership does, and a suspension still withholds publishing. Nothing is
stored at identity: no link row, no `market_links` entry. After a refund
the market stops reporting it, and the entitlement goes at the first mint
after the cached answer expires (5 minutes). A lookup that fails grants
nothing. It makes `GET /entities` answer 503 (unknown, as a linked purchase
that could not be checked does) only for an account the market holds a
purchase for: one it answers `409 {"error":"unconfirmed"}` about (that
account's lifetime purchase cannot be confirmed right now; the market uses
that value for nothing else, and never once a refund is known: then it
answers `404`), or one whose last answer
in this identity process was `lifetime` (a restart forgets it). For every
other account a failed lookup is no unknown: the lookup is asked for every
account. The market answers one account's fault with that `409`, never a
5xx, which stops the lookups of every account for a minute.

The market resolves the handle with:

```
GET /market/accounts/<handle>
Authorization: Bearer <MARKET_ACCOUNT_TOKEN>
```

| Answer | When |
|---|---|
| `200 {"account_id": "<uuid>"}` | the handle names a live account. The handle is read as typed, trimmed and in any letter case; it must be the account's full handle, never a username. |
| `404 {"error": "not_found"}` | anything else: no such handle, a retired one, a deleted account, or text that is no handle (a path that is not UTF-8 included). The same body for each, and never sooner than 250 ms after the request arrived, so neither tells the cases apart. |
| `401`, no body | no `Authorization`, or another secret. Checked first. |
| `429 {"error": "rate_limited"}` with `Retry-After` | more than 1,200 answers in the minute, in all, counted after the secret. |
| `503 {"error": "unavailable"}` | `MARKET_ACCOUNT_TOKEN` is not set, or the store could not be read: never `404`, so a storage fault is never taken for "no such account" while a payment is recorded. Retry. |

- **The budget**, 1,200 answers a minute, is split by the market: at most
  300 for buyers' handle checks before checkout, the rest for its checks at
  Pay and when it records a payment, so a burst of handle checks never
  refuses a paid purchase its account. The count is per identity process.

- **The secret** is the market's own, for this route only: at least 32
  printable ASCII characters, no spaces, never the value of
  `MARKET_LOOKUP_TOKEN` or `MARKET_DELETION_TOKEN` (an equal value leaves
  the route off). It is compared as a digest in constant time and never
  logged.
- **A handle is permanent** and never issued twice: deletion retires it,
  and no other account can take it. So a handle names one account or
  nobody, ever. The lookup is asked by account id; the market also keeps
  the handle the buyer typed, with the purchase, in its own records only.
- **The account id is never shown** to the buyer or logged by identity: the
  answer is for the market alone. Identity logs neither the handle nor the
  id.

### Publishing approval

A moderator, or an operator, can approve an account to publish without a
membership: a person sends their handle to support, the approver checks the
request, and approves the account by its handle. Code:
`src/publishing_approval.rs`, `src/db/publishing_approval.rs`; the
command-line tool is `scripts/publishing-approval.py` (below).

- **The token says only that the account may publish.** The approval grants
  the same FQN as the memberships, and the token never says which source
  granted it or why. A reader checks for that exact FQN. The account's own
  `https://arkavo.net/attr/creator/value/<uuid>` is in every account's token
  and says nothing about publishing.
- **Who may approve.** Only a service CWT (`client_credentials`) of a client
  on `PUBLISHING_APPROVAL_CLIENT_IDS`. The list may name the moderation
  service, the client on `MODERATION_CLIENT_IDS` that suspends publishing:
  whoever can block publishing also grants it (0.68.0), and a suspension
  still withholds an approval. Identity sees only the service: the service
  decides which person may approve (a holder of the `moderator` role,
  `docs/moderator-role.md`) and keeps its own record of who did. Listing it
  means that service's secret can grant publishing as well as withhold it,
  resolve any handle to its account id (`GET /admin/handles/:handle`), and
  read through the view's `sources` whether an account pays through
  Patreon, the App Store or the market. An operator's own client may be
  listed too. Any other caller gets 401 (no
  or bad token) or 403.
- **Feature on and off.** An empty or unset list turns approvals off: the
  routes answer 403 and a recorded approval grants nothing, like a
  membership whose source is not configured. A recorded approval counts
  again once the list is set.
- **Precedence.** A publishing suspension withholds it, as it does every
  source. An approval and a membership are independent: revoking one leaves
  the other granting, and the token carries the FQN once.
- **A term (0.70.0).** An approval may be given for a number of days
  (`days`, 1 to 366), counted from the moment it is granted. Each mint
  compares the end with its own time, so the approval stops granting by
  itself at its end, with nothing to run: a lapsed approval grants nothing,
  like a revoked one, and is kept as it was. An approval given no term holds
  until it is revoked, as before 0.70.0. Approving again before the end
  replaces the term with a new one starting then; approving after it
  approves afresh. Either way the earlier record moves to `history`.
  Removing the end of an approval in force must be asked for
  (`"no_end": true`): a request that names neither is refused, so a caller
  that does not know about terms cannot make a dated approval endless by
  repeating its usual request.
- **Timing.** A mint reads the approval with the rest of the publishing
  state, with a strongly consistent read, so the next token minted after an
  approval carries the FQN, and the next one minted after a revocation does
  not. Tokens already issued keep it until they expire, at most 1 hour.
- **Never** in the registration token, never stored in
  `credentials.entitlements`, never delegated to an agent, like every source.
- **Deletion.** The tombstone drops the approval and its history with the
  rest of the row. A deleted account's handle is retired and never issued
  again, so an approval cannot pass to another person with the same name.

| Request | Body | Answers |
|---|---|---|
| `GET /admin/handles/:handle` | none | `200 {handle, user_id}`; `404` for a handle nobody holds, a retired one or one without an owner; `400` for a value that is not a handle |
| `PUT /admin/users/:id/publishing-approval` | `{"handle": "…", "reason": "…", "adult_confirmed": true, "days": 90}`; `days` optional, or `"no_end": true` in its place | `201` approved, also when it replaces an approval still in force (an extension, or a change to or from no end); `200` already approved with no end and no `days` given (the first record is kept and returned); `409` with a code, below (nothing is written) |
| `DELETE /admin/users/:id/publishing-approval` | `{"reason": "…"}` | `200`, whether or not the account was approved |
| `GET /admin/users/:id/publishing-approval` | none | `200` |

- `handle` is the account's full, permanent handle. The `PUT` is refused
  with `400` unless the handle is this account's, so an approval reaches the
  person who asked, never another account by a typo. A handle names the
  owner its handles-table row records. A row written before rows recorded
  their owner names the account found by the handle's name, and only when
  that account's own handle is the one given and its DID is the one the
  row holds. A retired handle, or one with no row, names nobody. The
  username is a changeable label and is never accepted.
- `reason` is a ticket reference: 1 to 64 ASCII letters, digits or
  `. _ : # / -`, otherwise `400`. No `@` or space passes, so no email address
  or sentence about the person is stored.
- `adult_confirmed` must be `true`, otherwise `400`: the approver confirms
  the person is 18 or older, and the confirmation is stored with the
  approval.
- `days`, when given, is a whole number from 1 to 366, otherwise `400`
  (`null` included). The record then carries `expires_at`, the Unix time
  `days` × 86,400 seconds after `granted_at`; it holds while now is before
  it. Absent: no end.
- `no_end`, when given, must be `true` and comes without `days`, otherwise
  `400`. It says that no end is meant; it is needed only over an approval in
  force that has one.
- Any other field, in the `PUT` or the `DELETE`, is refused with `422`: a
  misspelt `days` never stores an approval without an end. The caller is
  checked first: without a valid token the answer is `401`, whatever the
  body.
- An account that doesn't exist or was deleted is `404`.
- Each `409` writes nothing and says why in
  `{"error": "<code>", "message": "…"}`:

  | `error` | When | What to do |
  |---|---|---|
  | `end_in_force` | `PUT` with neither `days` nor `no_end` over an approval in force that has an end | send `days` for a new end, or `no_end: true` to remove it |
  | `record_unreadable` | `PUT` with neither `days` nor `no_end` over a stored record that cannot be read (it may have had an end) | the same |
  | `changed_concurrently` | the record changed while the request was being written | read the account again, then retry |

- The history keeps the newest 100 records. A change that would add one
  past that drops the oldest in the same write, so no approval or
  revocation is ever refused for it. **A dropped record is then only in
  the log**: one line per record at error level, which is written unless
  `RUST_LOG` hides errors:

  ```
  audit publishing_approval_history outcome=dropped user_id=<uuid> granted_by=client:<id> granted_at=<unix> expires_at=<unix or -> ticket=<ticket> removed_by=<… or -> removed_at=<unix or -> removal_ticket=<ticket or ->
  ```

  An entry that cannot be read is logged as `outcome=dropped_unreadable`
  with its stored value, escaped and cut.
- At most 10 approvals (`PUT`s that reach the store) per account per hour:
  past that `429 {"error": "rate_limited"}` with `Retry-After`, so a
  caller cannot push the history's records out quickly (a full turnover
  takes at least ten hours). Revocations are never limited. The count is
  kept in the server process: a restart starts it again, and each process
  of a deployment counts its own.

Each answer of the three account routes is the account's state, every
source beside the approval:

```json
{
  "user_id": "5c48ded9-…",
  "handle": "name.example",
  "approved": true,
  "record": {
    "handle": "name.example",
    "reason": "SUP-1234",
    "adult_confirmed": true,
    "granted_by": "client:<id>",
    "granted_at": 1796000000,
    "expires_at": 1803776000
  },
  "history": [],
  "sources": {"approval": true, "patreon": false, "app_store": false, "market": false},
  "suspended": false,
  "publishing": true
}
```

- `expires_at` is present only on an approval with a term (here 90 days).
- A revocation adds `removed_by`, `removed_at` and `removal_reason` to
  `record` and sets `approved` to `false`. A record past its `expires_at`
  has `approved` `false` too, with no removal fields: it lapsed. A
  `DELETE` revokes a lapsed record like one in force, so it shows who
  closed it. A revocation is one write that a concurrent approval cannot
  make fail: it revokes whichever record is current.
- An approval after a revocation or a lapse, or one that replaces a record
  still in force, moves that record to `history` (oldest first). Nothing is
  deleted except by account deletion and the 100-record bound.
- A stored record that cannot be read (a damaged row, or a stored value
  that is not a map) grants nothing. The answer then has no `record` and
  says `"record_unreadable": true`. A `DELETE` moves it to the history as
  stored, with the revocation's who, when and why added (a value that is
  not a map is kept under `stored`; an earlier revocation that cannot be
  read is kept under `prior_removed_by`, `prior_removed_at` and
  `prior_removal_reason`), and so does a new approval (which must send
  `days` or `no_end`). History entries that cannot be read, or a history that is
  not a list, are left out of `history` and counted in
  `history_unreadable`; they are kept. Both fields appear only when set.
- `sources`: whether each source grants now. `patreon` and `market` are
  `null` when Patreon or the market could not be asked. `publishing` is what
  a token minted now carries: `false` while suspended, `null` when no source
  grants and one could not be asked.
- **A suspended account** answers `"suspended": true` and `"publishing":
  false`, whatever the sources say. An approval that holds still shows
  `"approved": true` and `"sources": {"approval": true, …}`, so the approver
  sees both the approval and the suspension withholding it. Approving or
  revoking a suspended account succeeds as for any other (`201`/`200`) and
  leaves the suspension in place. Once it is lifted
  (`DELETE …/publishing-suspension`), the next token minted carries the
  entitlement again. The suspension's own record (reason, report, who) is
  read at `GET …/publishing-suspension`, not here.
- **The account row is the audit record**: every approval and revocation,
  each with who, when, the ticket and the confirmation. Each change is also
  an `audit publishing_approval` line at info level, without the ticket,
  written only where the operator turns on info logging.

**The command-line tool.** On the identity host, where the server's env
file is readable:

```bash
python3 scripts/publishing-approval.py show    <handle>
python3 scripts/publishing-approval.py approve <handle> --ticket <ticket> [--days 90]
python3 scripts/publishing-approval.py revoke  <handle> --ticket <ticket>
```

It signs in as the first client on `PUBLISHING_APPROVAL_CLIENT_IDS` (or
`--client`), resolves the handle, and shows the account id, the approval,
every source, the suspension and what a token minted now carries. `approve`
and `revoke` then ask, in the terminal, for the handle to be typed again, and
`approve` for the approver's confirmation that the person is 18 or older,
before they change anything. `--days` gives the approval its term; `show`
prints the end and about how many days are left, or that it has none.
After an approval the tool checks the answer: with `--days` it must be
`201` with `expires_at` exactly `days` × 86,400 seconds after `granted_at`.
Otherwise (a server from before 0.70.0 ignores `days` and stores an
approval with no end) it prints an error naming the `revoke` to run and
exits with status 3. The command it prints is the full one, with
`--client`, `--env-file` and `--base-url`, quoted for the shell. When the
answer is a server error, never comes or is not a view, the tool reads
the account again and looks for its own record: one that was not there
before the request, written by its client with its ticket, wherever it is
now (it never compares clocks). When it finds it, it checks the end as
above. When it does not, or cannot read the account, it never says that
nothing changed: the request may still be applied, so it says to run
`show` and exits with status 4. A revocation is checked the same way. Approving without `--days` over an approval in force
that has an end, or over an unreadable record, says so, then sends
`no_end`. `revoke` revokes any record not yet revoked: in force, lapsed or
unreadable. It never prints the client secret or the token.

### Lapse timing

When a membership lapses (cancelled, `declined_patron`, or moved to a tier
outside the set), the entitlement disappears at the first token mint after the
5-minute membership cache expires. Tokens already issued keep it until they
expire, which is at most 1 hour.

- There is no grace period for `declined_patron`.
- A suspension takes effect at the very next mint, because the suspension is
  read with a strongly consistent read. Already-issued tokens still keep the
  entitlement until they expire, up to 1 hour.
- An approval with a term stops granting at the first mint at or after its
  end, with no cache in between: the end is on the account row, read with a
  strongly consistent read. Already-issued tokens keep the entitlement until
  they expire, up to 1 hour.
- Content that is already published stays up until a moderator takes it down
  (tdf-iroh-s3#17).

### Creators that must re-link

The Patreon token needs the `identity.memberships` scope to return
memberships.

- A link whose stored `patreon_tokens.scopes` lacks that scope gets no
  memberships. An owner's snapshot still carries the owned campaign, so it
  qualifies only if that campaign is `PATREON_PUBLISHER_CAMPAIGN_ID`. The
  creator must re-link (`POST /oauth/patreon/link`), and
  the app must request `identity.memberships` in the authorize step.
- An empty `scopes` value (not recorded) is still queried.
- If the creator fetch fails, or misses the 3 s mint deadline, the creator
  keeps its campaign claim with no memberships (as before creator memberships
  were fetched). That fallback is cached for 60 s
  (`PATREON_FAILURE_CACHE_TTL_SECONDS`), so a creator with a slow or failing
  Patreon does not pay the Patreon round-trips on every mint.
  It has no memberships, so nothing membership-derived qualifies from it. A
  background fetch that later succeeds replaces it with the real snapshot.
- When a Patreon token refresh answers with an empty `scope`, or a strict
  subset of the stored scopes, the stored scopes are kept, so a creator does
  not silently stop being queried for memberships.
- When Patreon refuses the stored refresh token (`invalid_grant`), the link
  yields nothing, as any permanent refusal does: no claim, no campaign
  fallback, and `GET /entities` answers 503 for the account. Identity then
  removes the stored access and refresh tokens and stops asking Patreon for
  that link. The person links Patreon again (`POST /oauth/patreon/link`) to
  restore it. A timeout, a rate limit or a Patreon outage removes nothing.

## Configuration

Every setting is an environment variable. In production they go in
`production/start.sh`; never commit secrets.

| Variable | Purpose |
|---|---|
| `PATREON_PUBLISHER_CAMPAIGN_ID` | Arkavo's Patreon campaign id. |
| `PATREON_PUBLISHER_TIER_IDS` | Comma-separated Patreon **tier IDs** (not titles; titles are editable, see #42) that qualify. |
| `MODERATION_CLIENT_IDS` | Comma-separated OIDC client_ids whose service CWTs may use the suspension endpoints. Empty ⇒ 403. |
| `APP_STORE_BUNDLE_ID` | Bundle id the purchase must be signed for (`com.arkavo.ArkavoCreator`). |
| `APP_STORE_APP_APPLE_ID` | The app's numeric Apple ID (`6738845556`); Production notifications must carry it. |
| `APP_STORE_PUBLISH_PRODUCT_IDS` | Comma-separated product ids that grant publishing (`com.arkavo.ArkavoCreator.membership.monthly`). |
| `APP_STORE_ENVIRONMENTS` | Optional; default `Production,Sandbox`. |
| `APP_STORE_<TAG>_…`, `APP_STORE_ONLINE_PLAY_PRODUCT_IDS` | Further apps, and products that grant online play instead of publishing: [online-play-entitlement.md](online-play-entitlement.md). A product grants one entitlement; an online-play product never grants publishing. |
| `MARKET_ISSUER` | The market's issuer (`https://market.arkavo.com`): the claims' `iss` and the base of `<issuer>/claim/<id>`. |
| `MARKET_CLAIM_KEYS_PATH` | A JWK Set file of the **pinned** P-256 claim keys. Each `kid` must be the key's RFC 7638 thumbprint. |
| `MARKET_ACCEPT_TEST_MODE` | Optional; `true` accepts Stripe test-mode claims (`cs_test_`, `livemode: false`). Default off. |
| `MARKET_LOOKUP_TOKEN` | Optional; the secret identity sends on the account lookup (`GET <issuer>/subscriptions/<account>`), which answers a lifetime membership the market recorded for the account (and the Game Pass). Unset ⇒ no lookup. |
| `MARKET_ACCOUNT_TOKEN` | Optional; the market's secret for `GET /market/accounts/:handle`, never the value of `MARKET_LOOKUP_TOKEN` or `MARKET_DELETION_TOKEN`. Unset ⇒ the route answers 503. Needs `MARKET_ISSUER` and `MARKET_CLAIM_KEYS_PATH`; set without them is an error line at startup. |
| `PUBLISHING_APPROVAL_CLIENT_IDS` | Comma-separated OIDC client_ids whose service CWTs may approve, revoke and read publishing approvals and resolve handles: the moderation client, an operator's own client, or both. Empty ⇒ 403, and recorded approvals grant nothing. |

- If either `PATREON_PUBLISHER_*` variable is unset or empty, Patreon never
  grants the entitlement. If any of the first three `APP_STORE_*` variables is
  unset, the first app's products never grant it. The two `/app-store/*`
  routes answer 503 only when no app at all is configured (a tagged app
  alone keeps them on). If `MARKET_ISSUER` or `MARKET_CLAIM_KEYS_PATH` is unset, the market
  never grants it and `POST /market/link` answers 503; a value that is set
  but unusable (a key file that does not parse, a `kid` that is not the
  thumbprint) leaves it off with a warning. The sources are configured
  separately; with only Patreon configured (no App Store app, market or
  approvals) a mint makes no extra DynamoDB read for an account that does
  not qualify. With `PUBLISHING_APPROVAL_CLIENT_IDS` set, startup logs
  `Publishing approval ENABLED: <n> client(s)`.
- Startup logs the feature state once: `Creator publishing entitlement
  ENABLED: …` or `… DISABLED: …`. It warns when only one of the two variables
  is set.
- For the Patreon source, Patreon itself must also be configured
  (`PATREON_CLIENT_*` and `PATREON_KMS_KEY_ID`). Otherwise there is no
  snapshot and Patreon never grants it. The App Store source does not need
  Patreon.

## Suspension API

A staff operator can suspend publishing for an account whatever its
membership.

- The caller presents a service CWT in `X-Auth-Token`. This is a
  `client_credentials` access token whose client_id is on
  `MODERATION_CLIENT_IDS`. `ADMIN_CLIENT_IDS` does **not** grant access.
- `:id` is the Arkavo account UUID, which is the `arkavo_account_id` claim.

| Method | Effect | Responses |
|---|---|---|
| `PUT /admin/users/:id/publishing-suspension` | Suspend. Body `{"reason": "...", "reportId": "..."}`. `reportId` is optional. Limits: `reason` ≤ 1024 characters; `reportId` 1-128 characters of `[A-Za-z0-9._:-]` (it is written to audit log lines). | `201` with the new record. `200` with the **original** record if already suspended (a repeat never overwrites the audit record). `400` for a bad body, `401`/`403` for auth, `404` for an unknown account. |
| `DELETE /admin/users/:id/publishing-suspension` | Lift. Idempotent. A malformed stored record is still removed. | `204` (lifted, malformed record removed, or not suspended), or `404` for an unknown account. |
| `GET /admin/users/:id/publishing-suspension` | Read the suspension record. | `200` `{user_id, suspended, suspension?}`, or `404`. Returns nothing about Patreon membership: there is deliberately no Patreon status endpoint. |

The record is stored on the account's `credentials` row as the map
`publishing_suspension`, with fields `reason`, `report_id`, `suspended_by`
(`client:<id>`) and `suspended_at`. That record is the audit. Each change also
writes one log line:

```
audit publishing_suspension outcome=suspended user_id=<uuid> suspended_by=client:<id> report_id=<id|->
audit publishing_suspension outcome=already_suspended user_id=<uuid> requested_by=… suspended_by=… report_id=…
audit publishing_suspension outcome=lifted user_id=<uuid> lifted_by=… suspended_by=… suspended_at=… report_id=…
audit publishing_suspension outcome=lifted user_id=<uuid> lifted_by=… previous_record=malformed
audit publishing_suspension outcome=not_suspended user_id=<uuid> lifted_by=…
```

The free-text reason is kept in the record only. It is never written to the log.

### Example

```bash
# Service CWT for the moderation client: a client_credentials access token.
# MOD_ID / MOD_SECRET come from the env file on the identity host. The form
# goes on stdin (printf is a shell builtin), so the secret never reaches argv
# or shell history (see docs/pep-service-clients.md).
TOKEN=$(printf 'grant_type=client_credentials&client_id=%s&client_secret=%s' \
          "$MOD_ID" "$MOD_SECRET" \
        | curl -sS -X POST https://identity.arkavo.net/oauth/token --data @- \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

curl -sS -X PUT "https://identity.arkavo.net/admin/users/$ACCOUNT_ID/publishing-suspension" \
  -H "X-Auth-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"reason":"Upheld copyright report","reportId":"rpt-2026-0412"}'

curl -sS "https://identity.arkavo.net/admin/users/$ACCOUNT_ID/publishing-suspension" \
  -H "X-Auth-Token: $TOKEN"

curl -sS -X DELETE "https://identity.arkavo.net/admin/users/$ACCOUNT_ID/publishing-suspension" \
  -H "X-Auth-Token: $TOKEN"
```

## Deploy

1. **No table changes.** The suspension, the App Store records, the
   market links and the approval are attributes on the existing `credentials` table (DynamoDB
   is schemaless for non-key attributes), the App Store and market links are
   `appstore#<id>` and `market#<id>` rows of `identity_links`, and no new
   table, GSI or IAM grant is needed.
2. Register a moderation service client, if you don't have one:
   - `OIDC_CLIENT_<TAG>_ID`, `_SECRET` and a dummy `_REDIRECT_URIS`, as
     described in `docs/pep-service-clients.md`;
   - add its client_id to `MODERATION_CLIENT_IDS`.
3. In `production/start.sh`, set:
   - `PATREON_PUBLISHER_CAMPAIGN_ID=<Arkavo campaign id>`;
   - `PATREON_PUBLISHER_TIER_IDS=<tier id>[,<tier id>…]`, taken from Patreon
     (the tier's `id`, not its title);
   - `MODERATION_CLIENT_IDS=<moderation client id>`;
   - `APP_STORE_BUNDLE_ID=com.arkavo.ArkavoCreator`,
     `APP_STORE_APP_APPLE_ID=6738845556` and
     `APP_STORE_PUBLISH_PRODUCT_IDS=com.arkavo.ArkavoCreator.membership.monthly`
     (`APP_STORE_ENVIRONMENTS` is optional; the default is
     `Production,Sandbox`).

   For the market source:

   - **Before enabling it, confirm the offer's `checkRefunds` is on** on the
     market host (it defaults to off). With it off, a refunded purchase keeps
     answering `200` and keeps the entitlement. Turning it on first needs the
     market's Stripe restricted key to read PaymentIntents, Charges and
     Disputes; without that every claim fetch answers `503`;
   - fetch `https://market.arkavo.com/.well-known/jwks.json`, check the key
     with the market's operator out of band (it is a rotation channel, not a
     trust anchor), and save it as the file `MARKET_CLAIM_KEYS_PATH` names;
   - `MARKET_ISSUER=https://market.arkavo.com` and
     `MARKET_CLAIM_KEYS_PATH=<that file>`. `OIDC_ISSUER` must be
     `https://identity.arkavo.net`, the claims' `aud`;
   - `MARKET_ACCEPT_TEST_MODE` only if test-mode purchases should grant on
     this server (#141, still an owner decision).
   - **Key rotation:** pin the new key in the file first (both keys listed),
     restart, then let the market switch. Remove the old key once the market
     signs with the new one: identity verifies only claims it fetches.
4. Check that the Patreon apps' authorize URLs request `identity.memberships`
   for **creator** links as well as consumer links. Creators linked before that
   change must re-link.
5. Restart. Confirm that the startup log reports `Creator publishing
   entitlement ENABLED`, `App Store purchases ENABLED` and `market purchases
   ENABLED: issuer=… pinned_kids=…`.
6. Check that the notification route is live:

   ```bash
   curl -sS -o /dev/null -w '%{http_code}\n' -X POST \
     https://identity.arkavo.net/app-store/notifications \
     -H 'Content-Type: application/json' -d '{}'
   ```

   It must answer `400`. A `404` means the running binary has no such route;
   a `503` means no App Store app is configured (the `APP_STORE_*` variables
   are not all set).
7. In App Store Connect → App Information → App Store Server Notifications,
   select Version 2 and set both the **Production** and the **Sandbox**
   Server URL to `https://identity.arkavo.net/app-store/notifications`.
8. Turn **Streamlined Purchasing** off in App Store Connect before any real
   sale. Only a purchase that starts in Creator carries `appAccountToken`, and
   identity refuses a transaction without one (`422 invalid transaction`; a
   notification for it binds to no account). There is no fallback for a
   purchase that starts on the App Store.
9. First rollout only: run "Request a Test Notification" for Production
   (App Store Server API, `POST /inApps/v1/notifications/test`). The log must
   show `app_store notification type=TEST otid=- env=Production
   outcome=ignored=no_transaction`. A `400` means the TEST payload was
   refused, for example because it lacks `appAppleId`.
10. For approvals: set `PUBLISHING_APPROVAL_CLIENT_IDS` to the moderation
    client's id, or to an operator's own service client (`OIDC_CLIENT_<TAG>_ID`,
    `_SECRET`, a dummy `_REDIRECT_URIS`). After the restart the log reports
    `Publishing approval ENABLED: 1 client(s)`, and on the identity host
    `python3 scripts/publishing-approval.py show <a handle>` shows that
    account's sources.
11. Check end to end:
    - a qualifying account's passkey auth CWT lists the FQN in
      `arkavo_entitlements`;
    - after `PUT …/publishing-suspension`, the next auth CWT does not list it;
    - a Sandbox purchase in Creator answers `POST /app-store/transactions`
      with `"active":true`, logs `app_store transaction outcome=bound …
      env=Sandbox`, and the next auth CWT lists the FQN.

    - a market purchase linked with `POST /market/link` answers `200`, logs
      `market link outcome=linked market_ref=…`, and the next auth CWT lists
      the FQN.

**Rollback:** unset the two `PATREON_PUBLISHER_*` variables (Patreon), one
of the first three `APP_STORE_*` variables (App Store), `MARKET_ISSUER`
(market) or `PUBLISHING_APPROVAL_CLIENT_IDS` (approvals). No more tokens get
the entitlement from that source. Stored suspensions, links and approvals
are harmless and can stay. A binary from before the approval ignores the
approval attributes.

**Rolling back past 0.70.0 removes every term.** A binary from before 0.70.0
does not read `expires_at`: every approval with a term holds until revoked
again, and one that lapsed grants again. Before such a rollback, revoke
every unrevoked approval with a term, lapsed ones included, or fix forward
instead. No route lists them (`show` takes one handle). Stop approving
first (no approval with `days` between the scan and the rollback), then
find them in the `credentials` table, read-only:

```bash
aws dynamodb scan --table-name <credentials table> --consistent-read \
  --filter-expression 'attribute_exists(#a.#e) AND attribute_not_exists(#a.#r)' \
  --projection-expression 'user_id, #a.#h' \
  --expression-attribute-names '{"#a":"publishing_approval","#e":"expires_at","#r":"removed_at","#h":"handle"}'
```

then run `revoke` for each handle it prints (a record without a handle is
named by its `user_id`). After the rollback, an approval
given with `--days` gets no end: the tool says so and exits with status 3.
