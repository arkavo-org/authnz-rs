/// Application constants for token lifetimes and session configuration
///
/// CWT registration token lifetime in weeks (~99 years)
///
/// SECURITY: Very long-lived tokens are intentional design choice.
/// Security model relies on WebAuthn passkey validation, not token expiration.
/// The passkey ceremony provides replay protection and strong authentication.
pub const REGISTRATION_TOKEN_WEEKS: i64 = 5148;

/// CWT authentication token lifetime in hours (Arkavo-issued auth + DeviceCheck assertion).
/// Also used for the OIDC access_token CWT lifetime.
pub const AUTH_TOKEN_HOURS: i64 = 1;

/// Lifetime of the passkey auth CWT (`POST /authenticate`) and of a renewed
/// one (`POST /session/refresh`), in seconds. Becomes 900 once clients renew
/// (#108 rollout order); DeviceCheck keeps [`AUTH_TOKEN_HOURS`].
pub const PASSKEY_SESSION_TOKEN_SECONDS: i64 = 3600;

/// A session ends this long after the passkey assertion that opened it, however
/// often it is renewed (#108; AAL2 overall reauthentication timeout).
pub const SESSION_MAX_SECONDS: i64 = 86_400;

/// A session ends when no renewal arrives for this long. Equal to
/// [`SESSION_MAX_SECONDS`]: **no idle limit** (owner decision 2026-12-06,
/// #183: a passkey sign-in once a day, a fresh one only for elevated actions).
/// A renewal is never earlier than the assertion, so the idle check cannot
/// end a session before its deadline. This leaves the NIST SP 800-63B-4 AAL2
/// inactivity timeout (1 h before 0.52.0) on purpose; the 24 h limit stays.
pub const SESSION_IDLE_SECONDS: i64 = SESSION_MAX_SECONDS;

/// How old the passkey assertion behind `POST /session`'s token may be.
pub const SESSION_OPEN_MAX_AUTH_AGE_SECONDS: i64 = 300;

/// How long past its last token's `exp` (plus [`crate::cwt::DEFAULT_SKEW_SECS`])
/// a session still accepts a renewal. A client renews on the 401 that expiry
/// brings, which arrives at or after `exp`.
pub const SESSION_RENEWAL_GRACE_SECONDS: i64 = 300;

/// The idle limit enforced: [`SESSION_IDLE_SECONDS`], but never before the
/// last token has expired and the skew and grace have passed. A renewal is
/// the server's only sign of activity, so a session must outlive its last
/// token. With no idle limit this is [`SESSION_MAX_SECONDS`].
pub const SESSION_IDLE_LIMIT_SECONDS: i64 = {
    let after_token = PASSKEY_SESSION_TOKEN_SECONDS
        + crate::cwt::DEFAULT_SKEW_SECS
        + SESSION_RENEWAL_GRACE_SECONDS;
    if after_token > SESSION_IDLE_SECONDS {
        after_token
    } else {
        SESSION_IDLE_SECONDS
    }
};

// A session that went idle before its last token expired (plus skew and
// grace) would refuse the renewal that expiry prompts.
const _: () = assert!(
    PASSKEY_SESSION_TOKEN_SECONDS + crate::cwt::DEFAULT_SKEW_SECS + SESSION_RENEWAL_GRACE_SECONDS
        <= SESSION_IDLE_LIMIT_SECONDS
);
const _: () = assert!(SESSION_IDLE_LIMIT_SECONDS <= SESSION_MAX_SECONDS);

/// `aud` of Arkavo-issued passkey auth and registration CWTs. Reserved: it
/// may not be an OIDC client_id or the platform audience, because an access
/// token carrying it would verify wherever a passkey CWT is expected.
pub const ARKAVO_CWT_AUDIENCE: &str = "arkavo";

/// Freshness window (seconds) for a device's last successful App Attest
/// assertion. Within this window since the last verified assertion, the
/// device is classed `attested`; once it expires the device is `managed`
/// (a binding exists but the hardware attestation is stale).
pub const DEVICE_ATTESTATION_TTL_SECONDS: i64 = 900;

/// Session inactivity timeout in seconds (10 minutes)
pub const SESSION_TIMEOUT_SECONDS: i64 = 600;

/// OIDC issuer URL (default; can be overridden via OIDC_ISSUER env var)
pub const DEFAULT_OIDC_ISSUER: &str = "https://identity.arkavo.net";

/// WebAuthn relying party id. Every passkey is scoped to it, and a passkey
/// credential attestation (#104) names it as `rpId`.
pub const WEBAUTHN_RP_ID: &str = "identity.arkavo.net";

/// The one origin WebAuthn ceremonies are accepted from.
pub const WEBAUTHN_RP_ORIGIN: &str = "https://identity.arkavo.net";

/// OIDC ID token lifetime in seconds (1 hour)
pub const ID_TOKEN_LIFETIME_SECONDS: i64 = 3600;

/// OIDC access token lifetime in seconds (1 hour)
pub const ACCESS_TOKEN_LIFETIME_SECONDS: i64 = 3600;

/// OIDC authorization code lifetime in seconds (10 minutes)
pub const AUTHORIZATION_CODE_LIFETIME_SECONDS: i64 = 600;

/// Apple JWKS cache TTL in seconds (1 hour). Apple rotates keys infrequently.
pub const APPLE_JWKS_CACHE_TTL_SECONDS: i64 = 3600;

/// Total HTTP timeout (seconds) for fetching Apple's JWKS. Bounds the
/// unauthenticated `/oauth/apple/*` paths so a stalled or
/// blackholed `appleid.apple.com` cannot hang inbound requests (a `kid`-miss
/// force-refresh makes the fetch attacker-triggerable). Override with the
/// `APPLE_JWKS_HTTP_TIMEOUT_SECS` env var.
pub const APPLE_JWKS_HTTP_TIMEOUT_SECS: u64 = 10;

/// Apple JWKS URL
pub const APPLE_JWKS_URL: &str = "https://appleid.apple.com/auth/keys";

/// Apple OIDC issuer (used to validate `iss` claim on Apple id_tokens)
pub const APPLE_ISSUER: &str = "https://appleid.apple.com";

/// Apple's token endpoint: exchanges a Sign in with Apple authorization code
/// for a refresh token (`apple_tokens.rs`). Fixed; tests use a stub.
pub const APPLE_TOKEN_URL: &str = "https://appleid.apple.com/auth/token";

/// Apple's token revocation endpoint (TN3194: revoke on account deletion).
pub const APPLE_REVOKE_URL: &str = "https://appleid.apple.com/auth/revoke";

/// `aud` of the client-secret JWT that Apple's token and revoke endpoints
/// accept.
pub const APPLE_CLIENT_SECRET_AUDIENCE: &str = "https://appleid.apple.com";

/// Lifetime of each client secret. Apple allows up to six months; one is
/// minted per call, so a short one leaves nothing worth stealing.
pub const APPLE_CLIENT_SECRET_LIFETIME_SECONDS: i64 = 300;

/// Bound on every call to Apple's token and revoke endpoints, so a stalled
/// Apple cannot hold a link request or a deletion sweep. A link does not
/// depend on it to finish inside `ACCOUNT_DELETION_GRACE_SECONDS`: after
/// storing the token it checks the account again, and if the account was
/// deleted meanwhile it revokes the token and deletes the link.
pub const APPLE_TOKEN_HTTP_TIMEOUT_SECS: u64 = 10;

/// OIDC refresh token lifetime in seconds (30 days)
pub const REFRESH_TOKEN_LIFETIME_SECONDS: i64 = 2592000;

/// How long an OIDC refresh session lasts from the code exchange that opened
/// it, however often its token is rotated (30 days). Then the person signs
/// in again.
pub const REFRESH_SESSION_MAX_SECONDS: i64 = 2592000;

/// How long after a refresh token was rotated a second use of it is taken
/// for the client's own (two processes sharing one token file, or a retry
/// after a lost reply): refused, and the session goes on. A later one ends
/// the session (RFC 9700 §4.14.2).
pub const REFRESH_REUSE_GRACE_SECONDS: i64 = 60;

/// Refresh sessions one account may open in an hour, over every client.
pub const REFRESH_SESSIONS_PER_HOUR: u32 = 10;

/// Patreon OAuth2 authorize endpoint.
///
/// Surfaced in documentation only — the Arkavo client opens this URL itself
/// during the consent step (authnz-rs only sees the resulting `code`).
#[allow(dead_code)]
pub const PATREON_AUTHORIZE_URL: &str = "https://www.patreon.com/oauth2/authorize";

/// Patreon OAuth2 token endpoint
pub const PATREON_TOKEN_URL: &str = "https://www.patreon.com/api/oauth2/token";

/// Patreon API v2 identity endpoint (used to discover the linked Patreon user's
/// id and — for creators — their owned campaign).
pub const PATREON_IDENTITY_URL: &str = "https://www.patreon.com/api/oauth2/v2/identity";

/// Patreon API v2 campaigns collection (base, without the campaign id). A
/// creator's own campaign is read at `<this>/<campaign_id>?include=tiers`
/// for its tier ladder (#99).
pub const PATREON_CAMPAIGNS_URL: &str = "https://www.patreon.com/api/oauth2/v2/campaigns";

/// Patreon API v2 campaign members endpoint (templated with `{campaign_id}`).
/// Used by membership materialization to read a creator's campaign roster
/// and resolve a consumer's `patron_status`/tiers.
pub const PATREON_CAMPAIGN_MEMBERS_URL_TEMPLATE: &str =
    "https://www.patreon.com/api/oauth2/v2/campaigns/{campaign_id}/members";

/// Patreon membership-materialization cache TTL in seconds (5 minutes).
///
/// Short enough that revocations propagate quickly, long enough that we don't
/// hammer Patreon on every token mint. The plan calls for ~5 min;
/// `verified_at`/`expires_at` are recorded in the cached materialization so a
/// stale cache after Patreon goes down can be detected and rejected.
pub const PATREON_CACHE_TTL_SECONDS: i64 = 300;

/// TTL for the "this user has no Patreon link" marker. Without it every token
/// mint for every unlinked user costs a DynamoDB GetItem on the login critical
/// path, and unlinked users are the overwhelming majority. Kept short (and
/// cleared by `MembershipCache::invalidate`, which the link handler calls) so a
/// freshly linked user isn't held at "no membership" for long.
pub const PATREON_UNLINKED_CACHE_TTL_SECONDS: i64 = 60;

/// Wall-clock budget for Patreon materialization on a token-mint path. The
/// underlying work can be a DynamoDB read + KMS decrypt + token refresh POST +
/// retry fetch, each with its own 10s HTTP timeout, so an unbounded wait lets a
/// degraded Patreon stall a WebAuthn login past the client's own timeout. Past
/// this deadline the mint proceeds without the `arkavo_patreon` claim
/// (fail-closed), while the materialization itself runs to completion in the
/// background and warms the cache for the next mint.
pub const PATREON_MATERIALIZE_DEADLINE_SECONDS: u64 = 3;

/// TTL of a creator's fallback snapshot (owned campaign, no memberships),
/// cached when its membership query fails or misses the mint deadline. Short,
/// so a recovered Patreon is picked up quickly, but long enough that a
/// creator with a dead refresh token does not pay the Patreon round-trips on
/// every mint. Holds no memberships, so nothing derived from it qualifies.
/// A patron has no fallback; that nothing could be produced is remembered
/// for as long, so its mints do not wait for the same failure one by one.
pub const PATREON_FAILURE_CACHE_TTL_SECONDS: i64 = 60;

// market.arkavo.com lifetime membership (#141)

/// How long a market claim answer (a verified `200`, a `410` or a `404`) is
/// cached, as [`PATREON_CACHE_TTL_SECONDS`]: a refund reaches tokens within
/// this, plus the lifetime of tokens already minted.
pub const MARKET_CACHE_TTL_SECONDS: i64 = 300;

/// How long a failed market claim fetch (unreachable, timed out, an
/// unexpected status, or a claim that does not verify) is cached, as
/// [`PATREON_FAILURE_CACHE_TTL_SECONDS`]. The source grants nothing meanwhile
/// (fail-closed, no last-good fallback).
pub const MARKET_FAILURE_CACHE_TTL_SECONDS: i64 = 60;

/// Wall-clock budget for the market check on a token mint, and the timeout
/// of each claim fetch, as [`PATREON_MATERIALIZE_DEADLINE_SECONDS`]. The check
/// runs alongside Patreon's, so a mint waits for the slower of the two.
pub const MARKET_FETCH_DEADLINE_SECONDS: u64 = 3;

/// Largest claim response body read. A claim is a few hundred bytes.
pub const MARKET_CLAIM_MAX_BYTES: usize = 16 * 1024;

// The market's account deletion signal (owner decision 2026-12-24)

/// How long after an account's deletion the market is first told: longer
/// than any token that can still create the market's record for the account
/// (an agent token lives at most 900 s), plus the market's request deadline
/// and clock difference.
pub const MARKET_DELETION_SIGNAL_DELAY_SECONDS: i64 = 20 * 60;

/// The longest gap between two tries, which start at a minute and double.
pub const MARKET_DELETION_SIGNAL_MAX_GAP_SECONDS: i64 = 3600;

/// How long after the deletion identity stops trying and logs an error, so
/// it never tries for ever.
pub const MARKET_DELETION_SIGNAL_GIVE_UP_SECONDS: i64 = 7 * 86400;

/// The timeout of one `DELETE`: the market expires checkout sessions and
/// turns off a payment link with Stripe before it answers.
pub const MARKET_DELETION_DEADLINE_SECONDS: u64 = 30;

/// The least time between two deletion signals from this process: at most
/// four a second, well inside the market's per-network allowance (20 a
/// second, bursts of 60), which identity's subscription lookups share.
pub const MARKET_DELETION_PACE_MILLIS: u64 = 250;

/// How long every deletion signal waits after a `429` whose `Retry-After`
/// is missing or not a number of seconds.
pub const MARKET_DELETION_RETRY_AFTER_DEFAULT_SECONDS: u64 = 5;

/// How many `429`s in a row the startup backlog takes for one account
/// before it stops, as for any failure every call would meet (a limit that
/// never lifts, such as a block in front of the market).
pub const MARKET_DELETION_MAX_CONSECUTIVE_429: u32 = 10;

/// The longest `Retry-After` the deletion signal honours.
pub const MARKET_DELETION_RETRY_AFTER_MAX_SECONDS: u64 = 300;

/// `POST /market/link` fetches the claim fresh, for an id the caller chose,
/// and the market rate-limits identity as one client (20 req/s, bursts of
/// 60). So each account may make at most this many link fetches a minute
/// (429 beyond it), and one account cannot spend the budget mints need.
pub const MARKET_LINK_FETCHES_PER_MINUTE: u32 = 5;
/// Answers `GET /market/accounts/:handle` gives in a minute, in all (0.71.0;
/// 429 beyond it, in process). A circuit breaker: the market, the only
/// caller, limits its own callers, and the secret is the control. The
/// market calls it for a buyer's handle check (its own cap: 300 a minute),
/// at Pay and when recording a payment: the rest of this budget is for those
/// two, so a burst of handle checks cannot refuse a paid purchase its
/// account.
pub const MARKET_ACCOUNT_LOOKUPS_PER_MINUTE: u32 = 1_200;
/// The soonest `GET /market/accounts/:handle` answers 404, after the request
/// arrived, so an unknown, a retired and a deleted account's handle take
/// the same time.
pub const MARKET_ACCOUNT_NOT_FOUND_MIN_MILLIS: u64 = 250;

/// How many times a minute a renewal may ask the market again about an
/// account whose cached subscription answer is "none" (#151). An app
/// refreshes its token right after a payment and keeps trying for about a
/// minute (Stripe's search lags a payment), so this allows a retry every ten
/// seconds; beyond it the cached answer is served.
pub const MARKET_SUBSCRIPTION_RECHECKS_PER_MINUTE: u32 = 6;

/// `POST /owner-kas/token` (#146): mints per account per minute (429 beyond
/// it, in process). The app mints only on Open and "Try again", never while
/// polling, so this is ample.
pub const OWNER_KAS_MINTS_PER_MINUTE: u32 = 30;

/// `DELETE /oauth/apple/link` calls per account per minute, in process. Each
/// one scans `identity_links` (no `user_id` index), so an account must not be
/// able to make identity scan without bound. A person unlinks once.
pub const APPLE_UNLINKS_PER_MINUTE: u32 = 5;

/// Patreon links per account per minute, per process. Each makes several
/// Patreon and KMS calls.
pub const PATREON_LINKS_PER_MINUTE: u32 = 5;

/// `POST /game/token` (#151): mints per account per minute (429 beyond it,
/// in process). A client mints when its token is about to expire and, after
/// a purchase, every 20 s for a minute and a half, on each of its devices.
pub const GAME_TOKEN_MINTS_PER_MINUTE: u32 = 30;

/// How far `issuedAt` in a `POST /game/token` request may be from identity's
/// clock. The same window a game server gives a request proof's `t`, so a
/// device that can mint can also call the server.
pub const GAME_TOKEN_PROOF_SKEW_SECONDS: i64 = 60;

/// How long after its passkey assertion a game session (`POST /game/session`)
/// can still mint game tokens: 30 days, with no idle limit. Counted from the
/// assertion, never from the open, so opening again cannot extend it.
///
/// This is outside the 24 h limit the passkey session keeps
/// ([`SESSION_MAX_SECONDS`]) by owner decision (2026-11-10): a game session
/// can only mint a game token, which carries online play and nothing else.
pub const GAME_SESSION_SECONDS: i64 = 30 * 86_400;

// Agent delegation (PE → agent NPE) constants

/// Lifetime of a delegation record in days. A delegation outlives any single
/// agent token; the agent re-proves key possession to mint a fresh token.
pub const AGENT_DELEGATION_DAYS: i64 = 30;

/// Maximum lifetime, in minutes, of an agent NPE CWT minted via
/// [`crate::cwt::ArkavoClaims::agent`]. Agent tokens are short-lived by
/// design — the agent re-proves key possession (via `/agents/token`) to
/// mint a fresh one rather than holding a long-lived bearer.
pub const AGENT_TOKEN_MINUTES_MAX: i64 = 15;

/// Agent challenge TTL in seconds. The challenge is stored on the delegation
/// row (not a cookie session) so headless CLIs can complete the two-step flow.
pub const AGENT_CHALLENGE_TTL_SECONDS: i64 = 60;

/// Maximum delegation depth (human -> agent1 -> agent2 -> ... -> agent5)
pub const MAX_DELEGATION_DEPTH: u8 = 5;

/// Maximum number of active agents delegated by a single root user
pub const MAX_AGENTS_PER_USER: u32 = 640;

/// Lifetime cap, in minutes, of an agent CWT whose delegation was authorized
/// with `short_lived` (the operator sets it for sealed-knowledge work). Five
/// minutes bounds how long a stolen token is useful even before the KAS's
/// status check sees a quarantine.
pub const AGENT_SHORT_LIVED_TOKEN_MINUTES: i64 = 5;

/// OAuth scope that lets an OIDC access token authorize agents at
/// `POST /agents/authorize`, so `arkavo agent authorize` can run on the
/// operator's `arkavo-identity` session instead of a raw passkey CWT.
pub const AGENTS_DELEGATE_SCOPE: &str = "agents:delegate";

/// Maximum age (seconds) of the WebAuthn assertion (`auth_time`) behind an
/// `agents:delegate` access token. Refresh carries `auth_time` forward
/// unchanged, so a refresh-token renewal can never satisfy this on its own.
pub const AGENTS_DELEGATE_MAX_AUTH_AGE_SECONDS: i64 = 3600;

/// Lease on an agent status answer: `valid_until = now + this` (earlier
/// when the appraisal ends first). The platform caches no longer, so a
/// quarantine reaches every rewrap within it.
pub const AGENT_STATUS_LEASE_SECONDS: i64 = 5;

/// Default lifetime (seconds) of the owner's appraisal: `POST /agents/authorize`
/// and an owner `POST /agents/{did}/appraisal` set `appraised_until` to the
/// passkey assertion time (`auth_time`) plus this. NIST SP 800-63B-4 §2.3.3
/// caps AAL3 reauthentication at 12 hours; the default takes that stricter
/// bound.
pub const OWNER_APPRAISAL_TTL_DEFAULT_SECONDS: i64 = 12 * 3600;

/// Ceiling on `AGENT_OWNER_APPRAISAL_TTL_SECONDS`. The owner appraises with a
/// passkey, and a synced passkey is AAL2 at most; AAL2 reauthentication
/// SHOULD be no more than 24 hours (SP 800-63B-4 §2.3.2).
pub const OWNER_APPRAISAL_TTL_MAX_SECONDS: i64 = 24 * 3600;

/// Default and ceiling (seconds) of a Guardian appraisal: the AAL3 inactivity
/// bound (§2.3.3) and the agent token's maximum lifetime, so every token is
/// covered by a current appraisal.
pub const GUARDIAN_APPRAISAL_MAX_SECONDS: i64 = 15 * 60;

/// Maximum age (seconds) of the passkey auth CWT that recovers a quarantined
/// agent identity. Lifting a quarantine needs a fresh assertion, not any
/// token that has not expired yet.
pub const RECOVERY_TOKEN_MAX_AGE_SECONDS: i64 = 300;

/// Allowed distance (seconds) between now and the time in a signature by which
/// an agent's key agrees to an owner or asks who claims it (`agent_owner`).
/// The agent signs right before it sends, so this only absorbs clocks.
pub const AGENT_OWNER_PROOF_MAX_AGE_SECONDS: u64 = 300;

/// Maximum age (seconds) of the passkey assertion that enrolls a Guardian,
/// which outlives the token that enrolled it.
pub const GUARDIAN_ENROLL_TOKEN_MAX_AGE_SECONDS: i64 = 300;

/// Allowed clock difference (seconds) on an `X-Guardian-Signature` timestamp.
pub const GUARDIAN_SIGNATURE_SKEW_SECONDS: u64 = 60;

/// Length limits (characters) on operator- and Guardian-supplied labels that
/// end up in storage and token claims.
pub const SWARM_ID_MAX_LEN: usize = 128;
pub const INCIDENT_MAX_LEN: usize = 256;
pub const EVIDENCE_REF_MAX_LEN: usize = 1024;
pub const GUARDIAN_NAME_MAX_LEN: usize = 64;
pub const AGENT_NAME_MAX_LEN: usize = 64;

/// Attribute FQN for the "create a TDF" entitlement.
pub const ENTITLEMENT_TDF_CREATE: &str = "https://arkavo.ai/attr/tdf/value/create";

/// Attribute FQN for the "decrypt a TDF" entitlement.
pub const ENTITLEMENT_TDF_DECRYPT: &str = "https://arkavo.ai/attr/tdf/value/decrypt";

/// Entitlements granted to a newly created user and used when a stored user
/// row predates the `entitlements` attribute. Attribute FQNs, never bare
/// strings — the OpenTDF platform's `arkavo` ERS mode emits these verbatim
/// as direct entitlements.
pub const DEFAULT_USER_ENTITLEMENTS: &[&str] = &[
    ENTITLEMENT_TDF_CREATE,
    ENTITLEMENT_TDF_DECRYPT,
    // Delegable to agents (the vocabulary arkavo-edge's --trust QR and the
    // app's canonicalizer request). Must be a superset of the QR default.
    "https://arkavo.ai/attr/action/value/read",
    "https://arkavo.ai/attr/action/value/write",
    "https://arkavo.ai/attr/action/value/execute",
    "https://arkavo.ai/attr/action/value/delegate",
];

/// ATProto-handle-safe username validation. The username becomes the leftmost
/// label of the `<username>.arkavo.social` handle and flows into the derived
/// did:web id, the `at://` URI, and the prod-handles key — so it must be a valid
/// ATProto handle label: 1–63 chars of **lowercase** ASCII alphanumerics and
/// internal hyphens, no leading/trailing hyphen. Lowercase-only matches ATProto
/// (handles are case-insensitive, normalized to lowercase) and removes the
/// `Alice` vs `alice` case-folding collision on the shared handle key. Blocks
/// `.`, `:`, `/`, `#`, whitespace, uppercase, control, and non-ASCII.
pub fn is_valid_username(username: &str) -> bool {
    let len = username.len();
    if len == 0 || len > 63 {
        return false;
    }
    let bytes = username.as_bytes();
    if bytes[0] == b'-' || bytes[len - 1] == b'-' {
        return false;
    }
    username
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Every handle is `<username>` followed by this suffix
/// (`db::handle_for_new_account`).
pub const HANDLE_SUFFIX: &str = ".arkavo.social";

/// Username prefixes reserved for IdP-provisioned account rows.
///
/// SECURITY (load-bearing): before link-only sign-in, Apple and Google
/// sign-in provisioned accounts as `apple-<sanitized_sub>` /
/// `google-<sanitized_sub>` with an EMPTY credential list, and such rows may
/// still exist. `authn::start_register` waives its `X-Auth-Token`
/// requirement for accounts that hold zero credentials (so an interrupted
/// first registration can be retried), which would otherwise let anyone who
/// knows the IdP `sub` — it is published as the OIDC `sub` in every
/// `id_token` — enroll their own passkey onto a federated account and
/// receive a registration token for it. These prefixes are therefore
/// rejected outright as registration usernames.
pub const RESERVED_USERNAME_PREFIXES: &[&str] = &["apple-", "google-"];

/// Maximum age (seconds) of the `X-Auth-Token` CWT accepted by
/// `authn::start_register` when adding a passkey to an account that already
/// has credentials.
///
/// SECURITY: enrollment is an account-takeover-grade operation, so it
/// requires *fresh* proof of control rather than any still-valid bearer
/// token — registration tokens live [`REGISTRATION_TOKEN_WEEKS`] (~99
/// years). A token minted moments ago by `POST /authenticate` (which needs a
/// WebAuthn ceremony against an existing passkey) passes; a long-lived
/// registration token captured at any point in the past does not.
pub const ENROLLMENT_TOKEN_MAX_AGE_SECONDS: i64 = 300;

/// `error_description` marker returned when a federated sign-in presents an
/// identity that is not linked to any Arkavo account.
///
/// The `error` code stays the standard OAuth2 `access_denied` so existing RP
/// error handling keeps working; this marker is what lets a client tell
/// "you have no account here, register a passkey and link" apart from "the
/// user cancelled". Every refusal surface uses this exact string.
pub const IDENTITY_NOT_LINKED: &str = "identity_not_linked";

/// Registrations one attested `key_id` may perform per rolling window.
///
/// Scope: this bounds a *key*, not a device. App Attest keys are free and
/// carry no device identity -- `generateKey()` may be called in a loop -- so
/// an attacker who mints a fresh key per attempt never meets this limit. It
/// is defence in depth against a client that reuses its key, not admission
/// control. The admission control is the attestation itself, which is what
/// defeats a software authenticator.
pub const ATTEST_REG_PER_WINDOW: u32 = 3;

/// Length of that rolling window, in seconds.
pub const ATTEST_REG_WINDOW_SECONDS: i64 = 86_400;

/// Absolute lifetime ceiling for one key, independent of the window.
///
/// Carries the same caveat as [`ATTEST_REG_PER_WINDOW`], and more sharply: a
/// farm does not even pay a reinstall to escape it, only another
/// `generateKey()`. Its value is as an abuse *signal* rather than a limit --
/// a key that reaches ten registrations has a history no real user produces,
/// which is worth alerting on even though nothing forces an attacker to
/// produce it.
pub const ATTEST_REG_LIFETIME_CAP: u32 = 10;

/// Attribute FQN of the creator-publishing entitlement (#91).
///
/// Derived, never stored: computed at token mint from the account's Patreon
/// membership of Arkavo's own campaign (`PATREON_PUBLISHER_CAMPAIGN_ID` /
/// `PATREON_PUBLISHER_TIER_IDS`) and appended to `arkavo_entitlements` on
/// short-lived tokens only. It must never be written to
/// `credentials.entitlements` (so it is not delegable to agents and is not
/// in `GET /entities`) and never put in the ~99-year registration token.
pub const ENTITLEMENT_CREATOR_PUBLISH: &str =
    "https://patreon.arkavo.com/attr/arkavo-creator/value/publish";

/// Attribute namespace of every Patreon-derived entitlement. The whole
/// namespace is derived at mint from the materialized snapshot and never
/// stored: a stored copy would outlive a lapsed membership and be delegable
/// to agents, and the platform's arkavo-mode ERS does not filter agents by
/// namespace — keeping these off agent tokens is authnz-rs's job.
pub const PATREON_ENTITLEMENT_NAMESPACE: &str = "https://patreon.arkavo.com/";

/// `<prefix><campaign_id>`: an active patron (or the owner) of the campaign.
pub const PATREON_CAMPAIGN_FQN_PREFIX: &str = "https://patreon.arkavo.com/attr/campaign/value/";

/// `<prefix><campaign_id>_<tier_slug>`: entitled to that tier of the campaign.
pub const PATREON_CAMPAIGN_TIER_FQN_PREFIX: &str =
    "https://patreon.arkavo.com/attr/campaign-tier/value/";

/// The per-creator attribute (#117): `<this>value/<account uuid>`.
///
/// Every account holds its own value, derived at mint, so a creator without
/// a Patreon campaign (App Store–only) can protect recordings and catalog
/// metadata to itself and still decrypt its own catalog. Never stored or
/// delegated: a stored or delegated copy would let another holder open that
/// creator's content.
///
/// `arkavo.net` is already a registered namespace in the platform's policy;
/// the attribute is defined there with no listed values and `anyOf`, like
/// the Patreon campaign attribute (opentdf-platform#64).
pub const CREATOR_ATTRIBUTE: &str = "https://arkavo.net/attr/creator/";

/// The account's own creator value, `<CREATOR_ATTRIBUTE>value/<uuid>`, with
/// the UUID lowercase and hyphenated: the catalog subject, never the
/// `arkavo:`-prefixed OIDC `sub`.
pub fn creator_entitlement(user_id: &uuid::Uuid) -> String {
    format!("{CREATOR_ATTRIBUTE}value/{}", user_id.hyphenated())
}

/// The network attribute: `<this>value/<what the account may use>`. Paid
/// access to the operator's network, derived at mint from a purchase and
/// never stored or delegated: a stored copy would outlive a lapsed pass.
pub const NETWORK_ATTRIBUTE: &str = "https://arkavo.net/attr/network/";

/// Attribute FQN of the online-play entitlement (the Game Pass): play over
/// the operator's network between players who are not together.
///
/// Derived at mint on its own path: only a source configured to grant it
/// does (today an App Store product listed as online-play), and nothing
/// that grants publishing grants it. It goes only in tokens that expire
/// within an hour, so a lapsed pass stops within the hour: never in the
/// registration token, an agent token or a peer certificate.
pub const ENTITLEMENT_ONLINE_PLAY: &str = "https://arkavo.net/attr/network/value/online-play";

/// The activity log's reader attribute (#172): `<this>value/<who may read>`.
/// `owner-<32 hex>` is an account's pseudonym for one month, derived from its
/// secret. Never stored or delegated: a stored copy would be a link between
/// the account and its log entries that account deletion does not erase.
pub const LOG_READER_ATTRIBUTE: &str = "https://arkavo.net/attr/log-reader/";

/// `POST /activity/tokens` (#172): requests per account per minute (429 beyond
/// it, in process). Each one costs a KMS call and up to 12 signatures.
pub const ACTIVITY_TOKEN_MINTS_PER_MINUTE: u32 = 30;

/// Longest a KAS may keep an activity-log pseudonym in memory (#172), and so
/// how long one can still be written after the account is deleted.
pub const ACTIVITY_OWNER_CACHE_SECONDS: i64 = 3600;

/// The purchase attribute (#189): `<this>value/<creator account id>`. Content
/// a creator sells is sealed to it, and the OpenTDF platform grants it to a
/// buyer after asking identity whether the buyer holds an unexpired purchase
/// of that creator (`GET /accounts/:buyer/purchases/:creator`). Identity
/// states the purchase and never emits, stores or delegates this attribute:
/// the platform decides.
pub const PURCHASE_ATTRIBUTE: &str = "https://arkavo.net/attr/purchase/";

/// The official attribute (#191): `<this>value/<account id>`. Content an
/// operator's own account publishes for every signed-in person is sealed to
/// it, and the OpenTDF platform grants it from its own fixed source (read to
/// every person, publish to that account). Identity never emits, stores or
/// delegates it: the platform decides.
pub const OFFICIAL_ATTRIBUTE: &str = "https://arkavo.net/attr/official/";

/// How long the buyer's own read (`GET /creator-access/purchases`, #189)
/// keeps listing a creator whose subscription lapsed, so the app can offer to
/// renew it.
pub const CREATOR_ACCESS_LISTED_SECONDS: i64 = 90 * 86_400;

/// The market attribute: `<this>value/<what an agent may do at the market>`.
/// Reserved: no value of it is ever stored on an account.
pub const MARKET_ATTRIBUTE: &str = "https://arkavo.net/attr/market/";

/// Attribute FQN of the market request entitlement: an agent holding it may
/// ask the market for a purchase on its owner's behalf (the owner still pays;
/// arkavo-com/market `docs/market-identity-interface.md`, "Requests").
///
/// **Every live account holds it without storing it**, so any account holder
/// can delegate it to an agent ([`is_held_by_every_account`]). It is never in
/// a human's token: the market takes a person's own app token as the
/// account, and the platform has no such attribute.
pub const ENTITLEMENT_MARKET_REQUEST: &str = "https://arkavo.net/attr/market/value/request";

/// Attribute FQN of the market pay entitlement: an agent holding it may
/// *attempt* a purchase at the market by itself, where
/// [`ENTITLEMENT_MARKET_REQUEST`] only lets it ask for a link a person pays.
/// Two names, so an agent that may ask cannot spend.
///
/// Held by every live account without a stored copy, like the request
/// entitlement. **Identity only entitles the attempt** (owner decision
/// 2026-11-10): what may be bought, for how much and how often is the
/// market's purchase authority. None of that is stored, signed into a token
/// or enforced by identity.
pub const ENTITLEMENT_MARKET_PAY: &str = "https://arkavo.net/attr/market/value/pay";

/// Whether every live account holds `fqn` without a stored copy, so its
/// owner may delegate it to an agent and an agent mint keeps it.
///
/// Exact match: the market compares the name byte for byte, so no other
/// spelling is worth delegating.
pub fn is_held_by_every_account(fqn: &str) -> bool {
    fqn == ENTITLEMENT_MARKET_REQUEST || fqn == ENTITLEMENT_MARKET_PAY
}

/// Normalize an attribute FQN URL for prefix classification so non-canonical
/// spellings (default `:443` port, trailing DNS dot, userinfo, percent-encoding)
/// can never slip past `is_derived_only` or `is_never_stored`.
fn normalize_fqn_for_check(fqn: &str) -> Option<String> {
    let parsed = url::Url::parse(fqn).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?.trim_end_matches('.');
    // Percent-decode path segments so `%63reator` normalizes to `creator`.
    let raw_path = parsed.path();
    let decoded_path = percent_decode_ascii(raw_path);
    Some(format!(
        "https://{}{}",
        host.to_ascii_lowercase(),
        decoded_path
    ))
}

fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn fqn_starts_with(fqn: &str, prefix: &str) -> bool {
    let raw_match = fqn
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix));
    if raw_match {
        return true;
    }
    normalize_fqn_for_check(fqn).is_some_and(|norm| {
        norm.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

/// Whether `fqn` is a value of an attribute no account may store although
/// it is not derived at mint ([`MARKET_ATTRIBUTE`], [`PURCHASE_ATTRIBUTE`],
/// [`OFFICIAL_ATTRIBUTE`]). ASCII case-insensitive and
/// URL-normalization-aware, like [`is_derived_only`].
pub fn is_never_stored(fqn: &str) -> bool {
    fqn_starts_with(fqn, MARKET_ATTRIBUTE)
        || fqn_starts_with(fqn, PURCHASE_ATTRIBUTE)
        || fqn_starts_with(fqn, OFFICIAL_ATTRIBUTE)
}

/// Whether `fqn` may only be derived at mint, never stored or delegated.
///
/// ASCII case-insensitive and URL-normalization-aware: non-canonical URLs
/// (explicit `:443`, trailing DNS dot, userinfo, `%`-encoding) cannot slip
/// past as storable values.
pub fn is_derived_only(fqn: &str) -> bool {
    fqn_starts_with(fqn, PATREON_ENTITLEMENT_NAMESPACE)
        || fqn_starts_with(fqn, CREATOR_ATTRIBUTE)
        || fqn_starts_with(fqn, NETWORK_ATTRIBUTE)
        || fqn_starts_with(fqn, LOG_READER_ATTRIBUTE)
}

/// Patreon OAuth scope a link must hold for its memberships to be readable.
/// A creator linked without it gets no memberships (and so never qualifies
/// for [`ENTITLEMENT_CREATOR_PUBLISH`]) until they re-link.
pub const PATREON_MEMBERSHIPS_SCOPE: &str = "identity.memberships";

/// Patreon OAuth scope a creator link must hold for its own campaign's tiers
/// to be readable. Without it the creator keeps the campaign value and any
/// tiers stored earlier, and gains new tiers only after re-linking.
pub const PATREON_CAMPAIGNS_SCOPE: &str = "campaigns";

/// Length limits (characters) on a publishing suspension's moderator-supplied
/// `reason` and `reportId`. `reportId` is also restricted to
/// `[A-Za-z0-9._:-]` because it is written into audit log lines.
pub const SUSPENSION_REASON_MAX_LEN: usize = 1024;

/// The role every person token carries in `arkavo_roles`, first.
pub const ROLE_USER: &str = "user";
/// The moderator role (#182), after [`ROLE_USER`] on a person token whose
/// account holds it. Only short-lived person tokens carry it; see
/// `docs/moderator-role.md`.
pub const ROLE_MODERATOR: &str = "moderator";
/// Bound on the operator's reason for a moderator grant or removal.
pub const MODERATOR_REASON_MAX_LEN: usize = 1024;
/// The longest `reason` of a publishing approval or its revocation: a
/// ticket reference, never free text (`publishing_approval::ticket_reference`).
pub const APPROVAL_REASON_MAX_LEN: usize = 64;
/// The longest term a publishing approval may be given, in days (0.70.0). An
/// approval given no term holds until revoked.
pub const APPROVAL_MAX_DAYS: i64 = 366;
/// The most records a publishing approval's history holds (0.70.0). A
/// change that would add one past it drops the oldest in the same write, so
/// no caller can grow the account row until its writes fail, and no
/// approval or revocation is refused for it.
pub const APPROVAL_HISTORY_MAX: usize = 100;
/// Approvals (`PUT /admin/users/:id/publishing-approval` requests that
/// reach the store) per account per hour, in process (0.70.0). Each can add
/// a history record, so this bounds how fast a caller can push records past
/// [`APPROVAL_HISTORY_MAX`]: a full turnover takes at least ten hours.
/// Revocations are never limited.
pub const APPROVALS_PER_ACCOUNT_PER_HOUR: u32 = 10;
pub const SUSPENSION_REPORT_ID_MAX_LEN: usize = 128;

/// Maximum age (seconds) of the passkey auth CWT that deletes an account
/// (#88): deletion needs a fresh assertion, as recovery does.
pub const ACCOUNT_DELETION_TOKEN_MAX_AGE_SECONDS: i64 = 300;

/// Seconds between accepting an account deletion and sweeping the data bound
/// to the account in other tables. A request that passed its account check
/// just before the deletion may still be writing; the grace lets it land
/// first, so the sweep removes it rather than racing it (#88).
pub const ACCOUNT_DELETION_GRACE_SECONDS: i64 = 60;

/// Delays (seconds) before each retry of a failed deletion sweep. After the
/// last one the deletion is reported `failed`; it is tried once more at the
/// next startup.
pub const ACCOUNT_DELETION_RETRY_SECONDS: [i64; 3] = [30, 60, 120];

/// The completion time the deletion endpoint promises (`completes_by`). It
/// covers the grace and every retry: 60 + 30 + 60 + 120 = 270 s.
pub const ACCOUNT_DELETION_COMPLETES_WITHIN_SECONDS: i64 = 300;

const _: () = {
    let mut total = ACCOUNT_DELETION_GRACE_SECONDS;
    let mut i = 0;
    while i < ACCOUNT_DELETION_RETRY_SECONDS.len() {
        total += ACCOUNT_DELETION_RETRY_SECONDS[i];
        i += 1;
    }
    assert!(total < ACCOUNT_DELETION_COMPLETES_WITHIN_SECONDS);
};
