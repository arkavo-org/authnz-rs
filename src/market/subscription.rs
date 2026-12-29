//! The market's account lookup (#151): whether an account holds a prepaid
//! term of the online-play subscription (the Game Pass) or, since 0.71.0, a
//! lifetime membership the market recorded for the account at purchase
//! (the buyer named the account by its handle, `market/account.rs`).
//!
//! `GET <issuer>/subscriptions/<account uuid>` with a shared bearer secret
//! ([`LookupToken`], `MARKET_LOOKUP_TOKEN`). A `200` carries a claim signed
//! with the same pinned keys as a membership claim; it grants only when it
//! verifies ([`verify_answer`]). `404` is "no term covers now". `409`
//! `{"error":"unconfirmed"}` is "this account's purchase cannot be confirmed
//! right now": this account's failure alone ([`Subscription::Unconfirmed`]).
//! Anything else is a failure: it grants nothing, and it is never taken for
//! "none".
//!
//! The lookup runs at every human mint, so three rules keep a market outage
//! from slowing sign-in or hiding a payment (contract: arkavo-com/market
//! `docs/market-identity-interface.md`, "Account lookups (subscriptions)"):
//!
//! - **Cache**, per account: an answer 5 min, a failure 60 s.
//! - **Circuit breaker**: after an outage (no usable response) no account is
//!   asked for 60 s; then one caller probes. A claim that does not verify,
//!   and any `409`, is one account's failure and leaves the breaker closed.
//!   Meanwhile the answer is unknown, never "none", and a cached "active"
//!   still grants.
//! - **Last lifetime answer**: an account whose last answer in this process
//!   was `lifetime` reads [`Subscription::Unconfirmed`] while the market
//!   cannot answer, so `GET /entities` answers 503 for it (a resolver keeps
//!   its last answer) where an account without a purchase reads "none
//!   granted". It grants nothing. A `404` or a term's answer ends it; a
//!   restart forgets it. At most one entry per lifetime holder asked about.
//! - **Recheck**: a renewal may skip a cached "none" (the app refreshes right
//!   after a payment), a few times a minute per account, never through an
//!   open breaker.
//!
//! The token is a secret: it is sent only in the `Authorization` header,
//! marked sensitive, and appears in no log line, error or `Debug` output.

use super::{ClaimError, MarketConfig, MarketSource, verified_payload};
use crate::constants::{
    MARKET_CACHE_TTL_SECONDS, MARKET_CLAIM_MAX_BYTES, MARKET_FAILURE_CACHE_TTL_SECONDS,
    MARKET_FETCH_DEADLINE_SECONDS, MARKET_SUBSCRIPTION_RECHECKS_PER_MINUTE,
};
use chrono::Utc;
use log::{error, warn};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

/// The claim's `tier` for a prepaid term of the subscription.
const TIER_TERM: &str = "online-play";
/// The claim's `tier` for a lifetime membership recorded for the account.
/// The same tier as a linked membership claim, which never answers a lookup
/// all the same: it names no account (`sub`).
const TIER_LIFETIME: &str = "lifetime";

/// Shortest token the market accepts.
const TOKEN_MIN_LEN: usize = 32;

/// The shared secret, ready to send. No `Debug` output shows it.
#[derive(Clone)]
pub struct LookupToken(HeaderValue);

impl std::fmt::Debug for LookupToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LookupToken(..)")
    }
}

impl LookupToken {
    /// Parse `MARKET_LOOKUP_TOKEN`. `Ok(None)`: unset or empty. `Err`: set
    /// but not at least 32 printable ASCII characters with no space. The
    /// error never carries the value.
    pub(crate) fn parse(raw: Option<&str>) -> Result<Option<Self>, &'static str> {
        Ok(bearer_secret(
            raw,
            "MARKET_LOOKUP_TOKEN must be at least 32 printable ASCII characters with no spaces",
        )?
        .map(Self))
    }
}

/// `Authorization: Bearer <raw>` for a secret the market shares with
/// identity, marked sensitive. `Ok(None)`: unset or empty. `Err(unusable)`:
/// set but not at least 32 printable ASCII characters with no space. The
/// error never carries the value.
pub(super) fn bearer_secret(
    raw: Option<&str>,
    unusable: &'static str,
) -> Result<Option<HeaderValue>, &'static str> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() < TOKEN_MIN_LEN || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(unusable);
    }
    let mut header = HeaderValue::from_str(&format!("Bearer {raw}")).map_err(|_| unusable)?;
    header.set_sensitive(true);
    Ok(Some(header))
}

/// What the market says about one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Subscription {
    /// A verified `200` for tier `online-play`: a paid term covers now. It
    /// grants online play only.
    Active,
    /// A verified `200` for tier `lifetime`: the market holds a lifetime
    /// membership for the account. It grants what a linked one grants
    /// ([`super::Tier::entitlements`]): creator publishing and online play.
    Lifetime,
    /// `404`: neither covers now. Also the answer when no lookup is
    /// configured: there is no such source.
    None,
    /// The market could not answer (or the breaker is open). Grants nothing,
    /// and is never "none".
    Unavailable,
    /// The account may hold a lifetime membership that cannot be confirmed
    /// now: the market answered `409` `{"error":"unconfirmed"}`, or it could
    /// not answer and its last answer for the account in this process was
    /// `lifetime`. Grants nothing, and whether the account may publish is
    /// unknown (`market_unavailable`).
    Unconfirmed,
}

impl Subscription {
    fn ttl(self) -> i64 {
        match self {
            Self::Active | Self::Lifetime | Self::None => MARKET_CACHE_TTL_SECONDS,
            Self::Unavailable | Self::Unconfirmed => MARKET_FAILURE_CACHE_TTL_SECONDS,
        }
    }

    /// The market gave no answer about the account.
    fn is_failure(self) -> bool {
        matches!(self, Self::Unavailable | Self::Unconfirmed)
    }
}

/// How one lookup ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fetched {
    /// The market answered: a verified `200`, or `404`.
    Answer(Subscription),
    /// A `200` whose claim does not verify, or a `409` whose readable body
    /// is not `unconfirmed`. A failure for this account only: the market is
    /// up, so the breaker stays closed.
    Unverified,
    /// `409` `{"error":"unconfirmed"}`: the market holds a purchase for this
    /// account it cannot confirm right now. This account's failure only.
    Unconfirmed,
    /// No usable response: unreachable, timed out, any other status, a body
    /// that is not the answer, or a `409` whose body cannot be read. Opens
    /// the breaker for every account.
    Outage,
}

impl Fetched {
    fn status(self) -> Subscription {
        match self {
            Self::Answer(status) => status,
            Self::Unverified | Self::Outage => Subscription::Unavailable,
            Self::Unconfirmed => Subscription::Unconfirmed,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    status: Subscription,
    expires_at: i64,
    /// Monotonic sequence assigned when the fetch that produced this entry
    /// started, so a slow earlier lookup never overwrites a fresher one.
    seq: u64,
}

/// The lookup's state: the token, the per-account answer cache, the breaker
/// and the recheck budget. All in process.
#[derive(Debug)]
pub struct SubscriptionLookup {
    token: LookupToken,
    cache: Mutex<HashMap<Uuid, Entry>>,
    /// Breaker state: `(until_unix_secs, last_settled_seq)`. `until == 0` means closed.
    breaker: Mutex<(i64, u64)>,
    /// Rechecks per account in the current minute: (window start, count).
    rechecks: Mutex<HashMap<Uuid, (i64, u32)>>,
    /// Monotonic sequence assigned before each outbound lookup.
    fetch_seq: AtomicU64,
    /// Accounts whose last answer stored in this process was `lifetime`
    /// (see the module comment): updated with the cache, under its lock.
    lifetime: Mutex<HashSet<Uuid>>,
}

impl SubscriptionLookup {
    pub(crate) fn new(token: LookupToken) -> Self {
        Self {
            token,
            cache: Mutex::new(HashMap::new()),
            breaker: Mutex::new((0, 0)),
            rechecks: Mutex::new(HashMap::new()),
            fetch_seq: AtomicU64::new(1),
            lifetime: Mutex::new(HashSet::new()),
        }
    }

    /// `status`, unless it is [`Subscription::Unavailable`] for an account
    /// whose last answer was `lifetime`: then [`Subscription::Unconfirmed`].
    fn unless_last_lifetime(&self, account: &Uuid, status: Subscription) -> Subscription {
        let last_lifetime = || {
            self.lifetime
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(account)
        };
        if status == Subscription::Unavailable && last_lifetime() {
            Subscription::Unconfirmed
        } else {
            status
        }
    }

    fn next_seq(&self) -> u64 {
        self.fetch_seq.fetch_add(1, Ordering::AcqRel)
    }

    fn cached(&self, account: &Uuid, now: i64) -> Option<Subscription> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(account)
            .filter(|e| e.expires_at > now)
            .map(|e| e.status)
    }

    /// Whether the breaker is currently blocking lookups (without admitting a
    /// probe). Checked before consuming a caller's recheck budget.
    fn breaker_is_open(&self, now: i64) -> bool {
        let state = self.breaker.lock().unwrap_or_else(|e| e.into_inner());
        state.0 != 0 && now < state.0
    }

    /// Cache `status`. A failure never replaces an unexpired answer, and an
    /// older fetch (`seq < existing.seq`) never replaces a newer unexpired
    /// entry: what a fresher concurrent lookup learned stands. An answer
    /// stored also sets whether the account's last answer was `lifetime`.
    fn record(&self, account: &Uuid, status: Subscription, now: i64, seq: u64) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|_, e| e.expires_at > now);
        if let Some(existing) = cache.get(account) {
            if existing.seq > seq {
                return;
            }
            if status.is_failure() && !existing.status.is_failure() {
                return;
            }
        }
        if !status.is_failure() {
            let mut lifetime = self.lifetime.lock().unwrap_or_else(|e| e.into_inner());
            if status == Subscription::Lifetime {
                lifetime.insert(*account);
            } else {
                lifetime.remove(account);
            }
        }
        cache.insert(
            *account,
            Entry {
                status,
                expires_at: now + status.ttl(),
                seq,
            },
        );
    }

    /// Whether a lookup may go out at `now`. While the breaker is open: no.
    /// When its time is up the first caller is let through as the probe, and
    /// the breaker stays shut behind it for one fetch deadline, so the other
    /// mints of that moment do not all wait on a market that is still down.
    fn admit(&self, now: i64) -> bool {
        let mut state = self.breaker.lock().unwrap_or_else(|e| e.into_inner());
        if state.0 == 0 {
            return true;
        }
        if now < state.0 {
            return false;
        }
        state.0 = now + MARKET_FETCH_DEADLINE_SECONDS as i64 + 1;
        true
    }

    /// Open the breaker for the failure window after an outage; close it
    /// after anything the market answered, a claim that does not verify
    /// included: that is one account's failure, and the market is up.
    /// An older fetch (`seq < last_settled_seq`) never reopens or overwrites
    /// what a fresher fetch already settled.
    fn settle(&self, fetched: Fetched, now: i64, seq: u64) {
        let mut state = self.breaker.lock().unwrap_or_else(|e| e.into_inner());
        if seq < state.1 {
            return;
        }
        state.1 = seq;
        state.0 = match fetched {
            Fetched::Answer(_) | Fetched::Unverified | Fetched::Unconfirmed => 0,
            Fetched::Outage => now + MARKET_FAILURE_CACHE_TTL_SECONDS,
        };
    }

    /// Admit one recheck of a cached "none" for `account`: at most
    /// [`MARKET_SUBSCRIPTION_RECHECKS_PER_MINUTE`] in a fixed 60 s window.
    fn admit_recheck(&self, account: &Uuid, now: i64) -> bool {
        const WINDOW: i64 = 60;
        let mut map = self.rechecks.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (start, _)| now - *start < WINDOW);
        let (_, count) = map.entry(*account).or_insert((now, 0));
        if *count >= MARKET_SUBSCRIPTION_RECHECKS_PER_MINUTE {
            return false;
        }
        *count += 1;
        true
    }
}

/// Verify the claim of a `200` for `account`: the signature, `alg`, `typ`,
/// `iss` and `aud` exactly as for a membership claim (the same pinned keys),
/// then `sub` equal to the account asked about, `tier` `online-play`
/// ([`Subscription::Active`]) or `lifetime` ([`Subscription::Lifetime`]),
/// and an accepted `livemode`. A claim for another account never verifies,
/// so a saved or replayed answer cannot grant the wrong account.
pub(crate) fn verify_answer(
    cfg: &MarketConfig,
    jws: &str,
    account: &Uuid,
) -> Result<Subscription, ClaimError> {
    let payload = verified_payload(cfg, jws)?;
    let text = |k: &str| payload.get(k).and_then(Value::as_str);
    // The account id is identity's lowercase hyphenated UUID, compared as
    // text: never the `arkavo:`-prefixed OIDC `sub`.
    if text("sub") != Some(account.hyphenated().to_string().as_str()) {
        return Err(ClaimError::WrongAccount);
    }
    let held = match text("tier") {
        Some(TIER_TERM) => Subscription::Active,
        Some(TIER_LIFETIME) => Subscription::Lifetime,
        _ => return Err(ClaimError::UnknownTier),
    };
    let livemode = payload
        .get("livemode")
        .and_then(Value::as_bool)
        .ok_or(ClaimError::Malformed)?;
    if !livemode && !cfg.accept_test_mode {
        return Err(ClaimError::TestMode);
    }
    Ok(held)
}

impl MarketSource {
    /// Whether `account` holds a prepaid term or a lifetime membership now.
    ///
    /// Order: the cache, then the breaker, then the market. `recheck` lets a
    /// cached "none" be asked again (a renewal right after a payment),
    /// within the per-account budget; it never bypasses a cached failure or
    /// an open breaker. A failure for an account whose last answer was
    /// `lifetime` reads [`Subscription::Unconfirmed`].
    pub(crate) async fn subscription(&self, account: &Uuid, recheck: bool) -> Subscription {
        let Some(lookup) = &self.subscriptions else {
            return Subscription::None;
        };
        let status = self.ask(lookup, account, recheck).await;
        lookup.unless_last_lifetime(account, status)
    }

    async fn ask(
        &self,
        lookup: &SubscriptionLookup,
        account: &Uuid,
        recheck: bool,
    ) -> Subscription {
        let now = Utc::now().timestamp();
        match lookup.cached(account, now) {
            Some(Subscription::None) if recheck => {
                // Check the breaker before burning a recheck quota slot.
                if lookup.breaker_is_open(now) {
                    return Subscription::Unavailable;
                }
                if !lookup.admit_recheck(account, now) {
                    return Subscription::None;
                }
            }
            Some(status) => return status,
            None => {}
        }
        if !lookup.admit(now) {
            return Subscription::Unavailable;
        }
        let seq = lookup.next_seq();
        let fetched = self.fetch_subscription(lookup, account).await;
        let now = Utc::now().timestamp();
        lookup.settle(fetched, now, seq);
        let status = fetched.status();
        lookup.record(account, status, now, seq);
        status
    }

    async fn fetch_subscription(&self, lookup: &SubscriptionLookup, account: &Uuid) -> Fetched {
        let url = format!(
            "{}/subscriptions/{}",
            self.config.issuer,
            account.hyphenated()
        );
        let response = match self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::AUTHORIZATION, lookup.token.0.clone())
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    "market subscription lookup for {account} failed: {}",
                    e.without_url()
                );
                return Fetched::Outage;
            }
        };
        match response.status().as_u16() {
            200 => {}
            404 => return Fetched::Answer(Subscription::None),
            409 => {
                // The market is up and speaks of this account alone.
                #[derive(Deserialize)]
                struct Refusal {
                    error: String,
                }
                // A body that cannot be read is no answer at all: an outage,
                // as for a 200, so the next accounts do not each wait for it.
                let Some(body) = read_body(response, account).await else {
                    return Fetched::Outage;
                };
                let unconfirmed = serde_json::from_slice::<Refusal>(&body)
                    .is_ok_and(|r| r.error == "unconfirmed");
                if unconfirmed {
                    warn!("market subscription lookup for {account}: purchase unconfirmed");
                    return Fetched::Unconfirmed;
                }
                warn!("market subscription lookup for {account} answered 409");
                return Fetched::Unverified;
            }
            401 => {
                // Identity's own fault, and every account's: alert on it.
                error!(
                    "market subscription lookup refused (401): MARKET_LOOKUP_TOKEN does not \
                     match the market's token; no subscription is granted until it does"
                );
                return Fetched::Outage;
            }
            other => {
                warn!("market subscription lookup for {account} answered {other}");
                return Fetched::Outage;
            }
        }
        let Some(body) = read_body(response, account).await else {
            return Fetched::Outage;
        };
        // `until` is not signed: nothing is granted from it, so it is not
        // read (a lifetime answer has none).
        #[derive(Deserialize)]
        struct Answer {
            claim: String,
        }
        let Ok(Answer { claim }) = serde_json::from_slice(&body) else {
            warn!("market subscription answer for {account} has no claim");
            return Fetched::Outage;
        };
        match verify_answer(&self.config, &claim, account) {
            Ok(held) => Fetched::Answer(held),
            // A 200 that does not verify is a failure, never "none": this
            // account's alone, since the market did answer.
            Err(e) => {
                warn!("market subscription claim for {account} does not verify: {e}");
                Fetched::Unverified
            }
        }
    }
}

/// The body of an answer, at most [`MARKET_CLAIM_MAX_BYTES`]; `None` (logged)
/// when it is larger or cannot be read.
async fn read_body(response: reqwest::Response, account: &Uuid) -> Option<bytes::Bytes> {
    if response
        .content_length()
        .is_some_and(|n| n > MARKET_CLAIM_MAX_BYTES as u64)
    {
        warn!("market subscription answer for {account} is too large");
        return None;
    }
    match response.bytes().await {
        Ok(b) if b.len() <= MARKET_CLAIM_MAX_BYTES => Some(b),
        Ok(_) => {
            warn!("market subscription answer for {account} is too large");
            None
        }
        Err(e) => {
            warn!(
                "market subscription read for {account} failed: {}",
                e.without_url()
            );
            None
        }
    }
}

#[cfg(test)]
#[path = "subscription_tests.rs"]
pub(crate) mod tests;
