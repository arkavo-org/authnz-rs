# Creator subscriptions (#189)

A viewer subscribes to **one** creator's catalog in a viewer app. Identity
records the subscription and states it. The OpenTDF platform decides access:
content a creator sells is sealed to

```
https://arkavo.net/attr/purchase/value/<creator account id>
```

The platform grants that value to a subscriber after asking identity (§4).
**Identity never emits, stores or delegates `https://arkavo.net/attr/purchase/`.**
No token carries it, an admin can't store it, and an agent can't be
delegated it.

A subscriber never receives the creator's own value
(`https://arkavo.net/attr/creator/value/<uuid>`). That value opens
everything the creator sealed for themselves.

Account ids here are bare, lowercase, hyphenated UUIDs: a passkey token's
`sub` and every person token's `arkavo_account_id`. OIDC tokens prefix `sub`
with `arkavo:`.

Identity owns this contract. The viewer app (arkavo-ios ADR-0084) and the
platform (opentdf-platform#78, #80) build against it. Decisions are logged
on Creator#182.

## Owner decisions (2026-12-06)

- **Auto-renewable.** Apple controls the end date, renewal and lapse.
  Identity computes no term and has no re-buy rule.
- **A subscription group and product per creator**, created by hand in App
  Store Connect at first. So a viewer can hold several creators at once.
  Apple allows one active subscription per group.
- One Arkavo-set price. Payouts are decided later.
- Apple In-App Purchase. A web checkout through market.arkavo.com is
  planned and not part of this contract yet.
- The platform asks identity at decision time, so no token claim.

## 1. The product

```
<prefix><creator account id>
```

- **Prefix:** set per app (`APP_STORE_<TAG>_CREATOR_ACCESS_PRODUCT_PREFIX`).
  For the Arkavo app it is `com.arkavo.Arkavo.creator.`
- **Creator id:** the creator's account id, bare, lowercase and hyphenated
  (36 characters). For example
  `com.arkavo.Arkavo.creator.0f8e2c1a-5b7d-4c3e-9a21-6d4f8b2e7c10`.
- **Exact form only.** An uppercase id, an id without hyphens, or anything
  after the id is not a creator product. Identity refuses it (`422`), and
  its notifications are acknowledged and ignored.
- **Apple's rules:** product ids may hold letters, digits, hyphens, periods
  and underscores, up to 100 characters. A product id can never be reused
  in the app, even after the product is deleted.
- **One subscription group per creator,** holding that one product. Identity
  doesn't read the group.
- **Family Sharing stays off.** Family-shared transactions are refused, as
  for the Creator membership.
- **Apple signs the product id into every transaction,** so the creator a
  subscription pays for is Apple-signed: on every renewal, lapse and refund.
- **Typos are harmless to others.** A product made with a typo names a
  UUID that is no account, so the lookup answers `404` for it. No other
  creator is affected.

The app finds a creator's product by building its id and asking StoreKit
for it. No product means the creator isn't for sale (yet).

## 2. The app's purchase and post

- **`appAccountToken`** is the buyer's account id, exactly as for the
  Creator membership. The app sets it from the signed-in account on every
  purchase.
- **The post** is the membership's route and body:

```
POST /app-store/transactions
X-Auth-Token: <the buyer's passkey auth CWT>
{"signed_transaction": "<JWS from StoreKit>"}
```

| Answer | Meaning |
|---|---|
| `200 {"active", "expires_at", "environment", "creator"}` | Recorded, or already recorded. `expires_at` is when this subscription's access ends: Apple's `expiresDate`, or a billing-retry grace identity recorded, whichever is later (unix seconds). |
| `422 invalid transaction` | Not verifiable, not a direct purchase, an environment the app doesn't accept, not a creator product, or no `appAccountToken`. |
| `403 transaction belongs to another account` | The `appAccountToken` names another live account. |
| `409 subscription belongs to another account` | The subscription is bound to another live account (§5). |
| `401` | No valid token, or the account was deleted. |
| `503` | App Store purchases are not configured. |
| `500` | A storage fault. Retry later; Apple's notifications still record the subscription. |

These are the Creator membership's codes, unchanged; only the `200` body
differs (`creator` instead of `entitlement` and `token_can_publish`).

## 3. Apple's notifications

- **Route:** `POST /app-store/notifications` (App Store Server Notifications
  V2). Every notification whose `signedTransactionInfo` is a creator
  product's applies as it does for the Creator membership.
- **Order:** snapshots of a subscription apply in the order Apple signed
  them (`signedDate`).
- **What they cover:** `SUBSCRIBED`, `DID_RENEW`, `DID_FAIL_TO_RENEW` (the
  billing-retry grace, from `signedRenewalInfo`), `GRACE_PERIOD_EXPIRED`,
  `EXPIRED`, `REFUND`, `REFUND_REVERSED`, `REVOKE` and the rest.
- **Without the app:** a notification alone records a subscription its
  `appAccountToken` names.
- **Refunds:** a refund or revocation ends the access at the next lookup.

**Both of the viewer app's App Store Server Notifications URLs (Sandbox and
Production) must point at identity.** Without them, renewals, lapses and
refunds never reach identity.

## 4. The platform's lookup

```
GET /accounts/<buyer>/purchases/<creator>
X-Auth-Token: <service CWT of a client on ENTITY_CLIENT_IDS or ADMIN_CLIENT_IDS>
```

| Answer | Meaning |
|---|---|
| `200 {"expires_at": <unix seconds>}` | **The only yes.** Both accounts are live, and the buyer's access to the creator lasts until `expires_at`, which is after now: the latest end, grace included, over the buyer's unrevoked subscriptions to that creator. It follows renewals. |
| `404` | **The only no.** No subscription, lapsed, refunded or revoked, either account deleted or unknown, or buyer = creator. |
| `401` | Missing, invalid or expired service token: mint a new one and retry once. |
| `403` | The client is not allowed: configuration; don't retry, fail closed. |
| `400` | An id that is not a UUID. |
| `503`, `500`, other | Not configured, or a storage fault: fail closed. |

- **Freshness:** every answer is read strongly consistent, and identity
  caches nothing.
- **`expires_at` is not a cache lifetime.** It is when the subscription's
  current period ends. A refund, revocation or deletion turns the answer to
  `404` before then. The owner decided that a change takes effect within
  seconds (Creator#182, decision 6), so a platform that caches answers
  caches a yes for seconds, not until `expires_at`.
- **Shape:** the 200 body keeps this shape. Fields may be added, never
  removed or renamed.

## 5. The buyer's own subscriptions

```
GET /creator-access/purchases
X-Auth-Token: <the buyer's passkey auth CWT>
```

`200 {"purchases": [{"creator", "expires_at", "active", "will_renew", "creator_live"}]}`:
one entry per creator the caller subscribes to, sorted by creator id.

- **`will_renew`** (0.54.0): whether the subscription renews at
  `expires_at`, from Apple's `autoRenewStatus` in the renewal info of the
  last App Store notification for it (`DID_CHANGE_RENEWAL_STATUS`,
  `SUBSCRIBED`, `DID_RENEW` and others carry it). `null` until such a
  notification has arrived: the app's own post carries no renewal info, so
  it needs the app's App Store Server Notifications URL pointing at
  identity. Taken from the record that gives `expires_at`. A notification
  whose transaction is signed before the stored one (the app posted a newer
  copy first) is ignored whole, as for the grace, until a newer one says.
  A value other than 0 or 1 reads as `null`. Suggested
  wording: `true` "Renews <date>", `false` "Ends <date>", `null` "Active
  until <date>". Don't read it from StoreKit: its status is the Apple
  Account's, not the Arkavo account's.

- **Lapsed subscriptions:** listed until 90 days after the access ended, so
  the app can offer to renew.
- **Refunds:** a creator whose subscriptions were all refunded or revoked is
  left out.
- **`creator_live: false`:** the creator's account was deleted. The platform
  grants nothing, and Apple keeps billing until the buyer cancels, so the
  app should tell the buyer.
- **Source of truth:** the app must decide what the signed-in Arkavo account
  holds from this read, not from StoreKit's status. StoreKit's status
  belongs to the Apple Account.

**Two Arkavo accounts on one Apple Account:**

- **While X's subscription to a creator is active,** Y can't buy it: Apple
  allows one active subscription per group. StoreKit says "subscribed",
  while this read for Y shows nothing. The app should say the Apple Account
  already subscribes for another Arkavo account.
- **Y posting X's transaction** gets `403`.
- **After X's subscription lapses,** Y can subscribe again. Apple keeps the
  subscription's `originalTransactionId`, and the new period names Y, so
  the subscription moves to Y. X's lapsed record stays lapsed.

## Deletion

- **Buyer deleted:** the tombstone drops the buyer's records and the sweep
  removes the subscription links. The lookup answers `404`. A later
  notification for such a subscription records nothing.
- **Creator deleted:** the lookup answers `404` for every subscriber. The
  own read shows `creator_live: false`. Identity can't cancel an Apple
  subscription, and refund policy is Apple's.

## Storage

- **No new table or attribute.** The subscription is the Creator
  membership's: an `appstore#<original_transaction_id>` link row, and a
  record in the buyer's `app_store` map. The record's `will_renew` (BOOL,
  0.54.0) is a key inside that map value.
- **Kept apart from entitlements.** A creator record never counts toward
  an entitlement. See `.claude/rules/dynamodb-schema.md`.

## Not decided; identity builds nothing for these yet

- **The web checkout:** market.arkavo.com with Stripe; the owning session
  and contract are open.
- **How the app learns a denied catalog can be bought.**
