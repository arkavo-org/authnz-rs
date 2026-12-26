# Account deletion

Issue [#88](https://github.com/arkavo-org/authnz-rs/issues/88) (App Store
guideline 5.1.1(v)). Code: `src/account.rs`, `src/db/account.rs`.

## Request

```
DELETE /account
X-Auth-Token: <passkey auth CWT>
```

- The token must be the CWT returned by `POST /authenticate`, minted **within
  the last 300 seconds**. The app runs a fresh passkey assertion immediately
  before asking. The long-lived registration token, OIDC access tokens and
  older auth tokens are refused.
- **202 Accepted** on success and on every retry:

  ```json
  {
    "deletion_id": "3f2c…-…-….9a1b4c…",
    "status": "pending",
    "requested_at": 1791200000,
    "completes_by": 1791200300
  }
  ```

  The 202 itself means the account is deleted: the app may show success
  then. Keeping `deletion_id` and polling the status are optional.
  A retry (network failure, double tap) with the same auth token, within its
  300 seconds, returns the same `deletion_id`. No new token can be had for
  the account once it is deleted: passkey sign-in no longer finds it.
- **401** `{"error": "unauthorized", …}`: no token, an invalid or stale one, or
  an account that does not exist. The app re-authenticates and retries; if the
  account was already deleted, sign-in fails and there is nothing left to
  delete.
- **409**: a concurrent change raced the deletion; retry.

## Status

```
GET /account/deletions/<deletion_id>
```

No token: the account's tokens no longer work. The `deletion_id` is the
credential (128 random bits), so keep it private.

- **200** `{deletion_id, status, requested_at, completes_by, completed_at?}`
  - `pending`: the account is deleted; the data bound to it is still being
    removed.
  - `completed`: everything is removed.
  - `failed`: the remaining cleanup stopped. Either it ran out of retries, or
    it hit a problem that retrying cannot fix. The permanent causes all concern
    the Sign in with Apple tokens, which are revoked last: Apple refused a
    revocation (a 4xx other than 429, which means a server configuration
    problem: key, client id or secret), the account has stored tokens but the
    server has no revocation configured, or a stored token is unreadable.
    In each case the account itself is deleted and stays deleted, and every
    other datum is already removed; only the Apple links holding the sealed
    tokens remain (no Apple sign-in reaches the deleted account through them,
    and they keep that Apple ID from being linked to another account until
    revoked). The
    server retries at its next restart, once an operator has fixed the problem,
    and logs the failure. Tell the person their account is deleted and the
    remaining cleanup is in progress.
- **404**: unknown id.

## What happens, and when

**Immediately** (before the 202 returns):

- The account record is deleted: passkeys, username, DID and DID log
  (`/dids/<username>/did.json` and `did.jsonl` return 404), entitlements,
  any publishing suspension, the moderator role and its history, any
  publishing approval and its history (with the ticket references), App Store
  subscription state, the list of market.arkavo.com purchases, and the
  secret behind the account's activity-log pseudonyms. Without that secret,
  the person's activity-log entries can no longer be tied to the account.
  (A deployment that backs up the account table keeps those backups at most
  35 days and deletes such accounts again after a restore:
  [activity pseudonyms](activity-pseudonyms.md).)
- The handle `<username>.arkavo.social` is retired. It stops resolving, and
  it is never issued to anyone again.
- **Identity refuses every token the account holds**, in every app,
  whatever its expiry: the long-lived registration token, auth tokens,
  session renewals, OIDC access and refresh tokens, and agent credentials.
  The account's agent delegations are revoked in the same request, and the
  agent status the platform checks (`GET /agents/:did/status`) refuses any
  agent whose owner is deleted, so an agent token minted before the
  deletion stops working too.
- No new token is issued for another service to check on its own: game,
  owner-KAS, activity-log and DeviceCheck tokens. A token the account held
  before the deletion may still work at a service that accepts identity's
  tokens without asking identity, until it expires, within an hour. What
  such a service already issued on it, such as a key to play media, lasts
  as long as that service's own lease for it. Such a service can check the
  account itself: `GET /entities/:id` answers 404 once it is deleted.
- The age range and location the platform reads by reference
  (`GET /facts/:facts_id`) are no longer served. Their encrypted copies
  expire with the sign-in token that named them, within an hour.
- The username cannot be registered again. A handle is permanent and is
  issued once, and a new account's handle is its username's, so registering
  the username answers 409 `Username is not available`. (Before 0.27.1 the
  username and handle were freed at once.)

**Within 5 minutes** (`completes_by`; normally about 1 minute):

- App Attest device bindings, and every Apple, Google and Patreon identity
  link, are deleted. Each of those identities can be linked to another
  account afterwards.
- Device sessions (`POST /session`), with any age range stored on them,
  and game sessions are deleted.
- App Store subscription links and market.arkavo.com purchase links are
  deleted, so each purchase can be restored to another account.
- The server-held Patreon access and refresh tokens are deleted with the key
  that encrypted them, and so are the records of which Patreon campaigns
  the account owns. Patreon has no token-revocation endpoint, so the
  authorization also remains listed on the person's Patreon account until
  they remove Arkavo under Patreon's connected apps.
- Owner-KAS sharing routes are retired: the bundle and push token are
  removed, and the route id is never given to anyone else.
- The passkey credentials' records are marked revoked as of the deletion
  (`GET /passkeys/credentials/:id/status` reports them revoked from the
  moment of deletion).
- The phones a moderator registered for report alerts
  ([moderator-push.md](moderator-push.md)) are erased. They stop being
  listed at once, with the deletion request.
- Guardians the account set up are revoked. The labels of its agents and
  Guardians, the agents' team labels, the evidence notes an owner or
  Guardian wrote about an agent, and the owner's username are erased; an
  incident note is replaced by `erased`, so a quarantined key stays
  quarantined (from 0.66.1; before it, the team labels and notes were
  kept). The revoked records stay (see **Kept**), so those keys can never
  be reused to impersonate a fresh identity.
- **Sign in with Apple** (last, after everything above), only where the
  operator has configured token revocation ([below](#sign-in-with-apple-links)):
  for every Apple ID the account linked with an authorization code, the
  server revokes the refresh token it holds at Apple, then deletes it with
  the link. Until then that link stays (all other identity links go
  earlier). Revocation removes the app from the person's Apple Account →
  Sign in with Apple list (TN3194). A link made without an authorization
  code (before the server held tokens, or on a server without revocation
  configured) is removed without a revocation: Arkavo stays in that list
  until the person removes it. The app should tell the person they can
  remove it in their Apple Account settings.

**After 20 minutes**, where the operator runs a market (`MARKET_ISSUER`
with `MARKET_DELETION_TOKEN`): the market is told the account is deleted and
removes what it holds for it, such as an open Game Pass request and its
payment link. Identity tries until the market confirms, for up to 7 days.
The status endpoint does not wait for it.

**At the catalog node's next daily run**: the node's deletion job finds
the account deleted and erases its published catalog and recordings. It
looks up the account's tombstone ([account-deletion-lookup.md](account-deletion-lookup.md));
identity sends nothing. The status endpoint does not report it.

**Kept, forever.** Apart from the retired handle's name, none of these
holds the username, an email address, other contact detail or text
anyone typed. Where one names the account, it is by its random account
id.

- A tombstone holding the account id, the deletion id, its status and
  timestamps, and whether the market was told. Until the cleanup completes
  it also holds the handle, so the cleanup can retire it; that is removed
  when it completes. The tombstone is what makes the account's old
  tokens fail, what the status endpoint reads and what the catalog node's
  deletion job looks up.
- The retired handle's name (`<username>.arkavo.social`), without the
  account id or DID, so it is never issued again.
- Revoked passkey credential records (credential id, account id, link and
  revocation times), so their status stays "revoked".
- Retired owner-KAS route records (route id, account id, times), so a route
  id never passes to another account.
- Revoked agent delegations and Guardians: the public key, the account id,
  the entitlements the agent held, its delegation chain if it had one, its
  trust state (an incident reads `erased`), and the times. A revoked key
  must never come back as a fresh identity.
- App Attest registration counters (keyed by device key, not by account),
  for abuse prevention.

**Expires rather than deleted.** An OIDC refresh token that another service
holds is refused at once; its server-side record, keyed by the token, stays
until it expires, within 30 days. Since 0.48.0 such a record holds no email
address or name (only a passkey signs in there). One written before 0.48.0
for an Apple sign-in may hold the email address that service received, until
it expires.

**Kept by another service.** Moderation reports the person sent stay with
the moderation service (arks): each keeps the reporter's account id, their
optional note and identity's signed statement of their account and handle,
until 365 days after the report is resolved (an open report does not
expire). Reports about the person's own content are kept the same way. A
report is a safety record about someone's content, and a moderator may
still need it after either person leaves, so deletion does not remove it
(owner decision 2026-12-26). The moderation service's suspension and
takedown records are separate and are never deleted.

**Not changed.** Deleting the account cancels no subscription and refunds
no purchase. An App Store subscription keeps billing through Apple until
the person cancels it in their Apple Account settings, and a Patreon
membership keeps billing through Patreon until they end it there, so the
app should say so before the person confirms (Apple's account-deletion
guidance).

## What an operator must turn on

Four of the steps above are true only where the operator has turned them
on. A privacy policy or app text built on this guide should promise each
one only where its deployment does.

| Step | True only where the operator has |
|---|---|
| Sign in with Apple revocation | configured `APPLE_TEAM_ID`, `APPLE_SIWA_KEY_ID`, the Sign in with Apple key and `PATREON_KMS_KEY_ID`, before the Apple IDs were linked |
| Telling the market | set `MARKET_DELETION_TOKEN` (with the market's deletion route live) |
| The catalog node's erase | deployed the catalog node's daily deletion job |
| Erasing agents' team labels and notes | deployed identity 0.66.1 or later |

## Sign in with Apple links

So that the server has an Apple token to revoke when the account is deleted,
an app that links Sign in with Apple sends the ceremony's authorization code
with the id_token:

```
POST /oauth/apple/link
X-Auth-Token: <Arkavo CWT>
{"id_token": "<Apple id_token>", "authorization_code": "<UTF-8 of credential.authorizationCode>"}
```

When the server has token revocation configured:

- **200**: linked, and the token is kept for revocation. Linking the same
  Apple ID again replaces the stored token and does not revoke the old one:
  Apple's revoke ends the whole authorization, and account deletion revokes
  it.
- **400** `authorization_code_required`: the code is missing or empty.
  Nothing is stored. The request used up the session nonce, so a retry is a
  new ceremony (`GET /oauth/apple/nonce`, then a new code). A build that does
  not send the code cannot link Apple.
- **401** `apple_token_binding_mismatch`: the id_token Apple returned for the
  code could not be verified as this Apple ID in this ceremony (another Apple
  ID, another ceremony, audience or signature). The token Apple issued is
  revoked, and nothing is stored.
- **401** `Invalid X-Auth-Token`: among the other auth failures, the Arkavo
  account does not exist, also when it was deleted while the link was in
  flight. A token already exchanged for the code is revoked, and the link
  goes with the account.
- **409**: that Apple ID is linked to another Arkavo account. Nothing is
  stored or revoked.
- **502** `apple_token_exchange_failed`: Apple did not take the code (codes
  are single-use and expire after 5 minutes) or could not be reached.
  Nothing is stored. Run the ceremony again (new nonce, new code).
- **502** `apple_token_store_failed`: the token could not be sealed.
  Nothing is written. If the Apple ID was linked to no account, the new token
  is revoked. On a re-link of an already linked Apple ID nothing is revoked,
  and the existing link stays, with its stored token if it has one (a link
  made before the server held tokens has none). Run the ceremony again.
- **502** when Apple's keys could not be fetched or read to check the
  returned id_token (a transient failure): nothing is stored or revoked. Run
  the ceremony again.
- **500** when the link and its token could not be written (one write): the new token is
  revoked and nothing is stored. Apple's revoke ends the whole
  authorization, so on a re-link this also ends the existing link's: Arkavo
  leaves the person's Sign in with Apple list until they link again. Run the
  ceremony again.

Without that configuration the code is ignored and the link behaves as
before.

## Other Arkavo apps

There is one Arkavo account per person, shared by the viewer and Creator
(Creator reads the same session from the keychain). **Deleting it from either
app deletes it for both.** The other app's stored token is refused (401) the
next time it is used; that app should then clear its keychain entry and show
signed-out state. The app that deletes should say so before the person
confirms, for example: "This deletes your Arkavo account in every Arkavo app."
