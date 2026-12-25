//! The market's account deletion signal (owner decision 2026-12-24).
//!
//! When someone asks for a Game Pass, the market keeps a record for their
//! account (the last time it asked, an open request, maybe a payment link).
//! When the account is deleted, identity tells the market, which removes it:
//! `DELETE <issuer>/subscriptions/<account uuid>`, no body, with its own
//! bearer secret ([`DeletionToken`], `MARKET_DELETION_TOKEN`), never the
//! lookup token. Contract: arkavo-com/market
//! `docs/market-identity-interface.md`.
//!
//! - `204` is the only final answer: done, or nothing there. The call may be
//!   repeated.
//! - `401` is a wrong token (identity's fault and every account's), `404` an
//!   id that is not an account id, `503` not finished; each is tried again.
//! - **Paced** ([`Pace`]): calls start at least
//!   [`MARKET_DELETION_PACE_MILLIS`] apart per process (at most four a
//!   second; they may overlap while one waits for its answer), and a `429`
//!   holds every later call for its `Retry-After`. The market limits each client network, and
//!   identity's subscription lookups share that allowance.
//!
//! When the call is made, and how often, is `account.rs`'s
//! (`schedule_market_signal`). The token is a secret: it is sent only in the
//! `Authorization` header, marked sensitive, and appears in no log line,
//! error or `Debug` output.

use super::MarketSource;
use super::subscription::bearer_secret;
use crate::constants::{
    MARKET_DELETION_DEADLINE_SECONDS, MARKET_DELETION_PACE_MILLIS,
    MARKET_DELETION_RETRY_AFTER_DEFAULT_SECONDS, MARKET_DELETION_RETRY_AFTER_MAX_SECONDS,
};
use log::{error, warn};
use reqwest::header::HeaderValue;
use std::time::Duration;
use uuid::Uuid;

/// The deletion secret, ready to send. No `Debug` output shows it.
#[derive(Clone)]
pub struct DeletionToken(HeaderValue);

impl std::fmt::Debug for DeletionToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeletionToken(..)")
    }
}

impl DeletionToken {
    /// Parse `MARKET_DELETION_TOKEN`. `Ok(None)`: unset or empty. `Err`: set
    /// but not at least 32 printable ASCII characters with no space, or the
    /// same value as `lookup` (`MARKET_LOOKUP_TOKEN`): each token is good
    /// for its own method only, so a leaked lookup token cannot erase the
    /// market's records. The error never carries a value.
    pub(crate) fn parse(
        raw: Option<&str>,
        lookup: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        let token = bearer_secret(
            raw,
            "MARKET_DELETION_TOKEN must be at least 32 printable ASCII characters with no spaces",
        )?;
        fn trimmed(v: Option<&str>) -> Option<&str> {
            v.map(str::trim).filter(|s| !s.is_empty())
        }
        if token.is_some() && trimmed(raw) == trimmed(lookup) {
            return Err("MARKET_DELETION_TOKEN must differ from MARKET_LOOKUP_TOKEN");
        }
        Ok(token.map(Self))
    }
}

/// When the next deletion signal may be sent. Shared by every call of one
/// [`MarketSource`]; the lock is held while waiting for the turn (not
/// for the answer), so calls start in turn, a gap apart: the market's
/// limit counts starts.
#[derive(Debug)]
pub(crate) struct Pace {
    next: tokio::sync::Mutex<tokio::time::Instant>,
    gap: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            next: tokio::sync::Mutex::new(tokio::time::Instant::now()),
            gap: Duration::from_millis(MARKET_DELETION_PACE_MILLIS),
        }
    }
}

impl Pace {
    /// Wait for this call's turn.
    async fn turn(&self) {
        let mut next = self.next.lock().await;
        tokio::time::sleep_until(*next).await;
        *next = tokio::time::Instant::now() + self.gap;
    }

    /// Hold every later call for `wait` (a `429`'s `Retry-After`).
    async fn hold(&self, wait: Duration) {
        let mut next = self.next.lock().await;
        *next = (*next).max(tokio::time::Instant::now() + wait);
    }
}

/// A `429`'s wait: `Retry-After` in seconds, at most
/// [`MARKET_DELETION_RETRY_AFTER_MAX_SECONDS`]; missing or a date (the
/// market sends seconds) is [`MARKET_DELETION_RETRY_AFTER_DEFAULT_SECONDS`].
fn retry_after(value: Option<&HeaderValue>) -> Duration {
    let secs = value
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(MARKET_DELETION_RETRY_AFTER_DEFAULT_SECONDS);
    Duration::from_secs(secs.min(MARKET_DELETION_RETRY_AFTER_MAX_SECONDS))
}

/// How one call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signalled {
    /// `204`: the market holds nothing for the account any more.
    Done,
    /// `404`: the market says the id is no account's. A fault of this
    /// account's call alone; tried again like [`Signalled::NotYet`].
    NotAnAccount,
    /// `429`: the market's limit. Every later call already waits its
    /// `Retry-After`; this account's call is to be made again.
    TooMany,
    /// Any other answer, or none: the market is down, or refuses every
    /// call (`401`). Try again later.
    NotYet,
}

impl MarketSource {
    /// Whether the deletion signal is on (`MARKET_DELETION_TOKEN` is set).
    pub(crate) fn signals_deletions(&self) -> bool {
        self.deletions.is_some()
    }

    /// Tell the market that `account` is deleted. [`Signalled::NotYet`]
    /// when the signal is off.
    pub(crate) async fn signal_deletion(&self, account: &Uuid) -> Signalled {
        let Some(token) = &self.deletions else {
            return Signalled::NotYet;
        };
        let url = format!(
            "{}/subscriptions/{}",
            self.config.issuer,
            account.hyphenated()
        );
        self.deletion_pace.turn().await;
        let response = match self
            .http
            .delete(&url)
            .header(reqwest::header::AUTHORIZATION, token.0.clone())
            .timeout(Duration::from_secs(MARKET_DELETION_DEADLINE_SECONDS))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    "market deletion signal for {account} failed: {}",
                    e.without_url()
                );
                return Signalled::NotYet;
            }
        };
        match response.status().as_u16() {
            204 => Signalled::Done,
            401 => {
                error!(
                    "market deletion signal refused (401): MARKET_DELETION_TOKEN does not match \
                     the market's token; no deleted account's record is removed until it does"
                );
                Signalled::NotYet
            }
            404 => {
                error!(
                    "market deletion signal for {account}: the market says 404, not an account id"
                );
                Signalled::NotAnAccount
            }
            429 => {
                let wait = retry_after(response.headers().get(reqwest::header::RETRY_AFTER));
                warn!(
                    "market deletion signal: the market's limit (429); every signal waits {} s",
                    wait.as_secs()
                );
                self.deletion_pace.hold(wait).await;
                Signalled::TooMany
            }
            other => {
                warn!("market deletion signal for {account} answered {other}");
                Signalled::NotYet
            }
        }
    }

    /// Turn the deletion signal on, with its own secret.
    pub fn with_deletion_token(mut self, token: DeletionToken) -> Self {
        self.deletions = Some(token);
        self
    }
}

/// A stand-in market for the deletion signal's tests.
#[cfg(test)]
pub(crate) mod stand_in {
    use super::*;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Script {
        /// Statuses to answer, first first; then `then`.
        answers: Arc<Mutex<VecDeque<u16>>>,
        then: Arc<Mutex<u16>>,
        /// Each call: the account id and the `Authorization` header.
        calls: Arc<Mutex<Vec<(String, String)>>>,
    }

    pub(crate) struct Market {
        script: Script,
        pub(crate) base: String,
    }

    async fn delete_route(
        State(script): State<Script>,
        Path(id): Path<String>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        assert!(body.is_empty(), "the signal has no body");
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        script.calls.lock().unwrap().push((id, auth));
        let status = script
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(*script.then.lock().unwrap());
        let status = StatusCode::from_u16(status).unwrap();
        if status == StatusCode::TOO_MANY_REQUESTS {
            (status, [("retry-after", "1")]).into_response()
        } else {
            status.into_response()
        }
    }

    impl Market {
        /// A market that answers `status` to every call.
        pub(crate) async fn answering(status: u16) -> Self {
            let script = Script::default();
            *script.then.lock().unwrap() = status;
            let app = axum::Router::new()
                .route("/subscriptions/:id", axum::routing::delete(delete_route))
                .with_state(script.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self { script, base }
        }

        /// The next calls get these statuses, then the usual one.
        pub(crate) fn then_answer(&self, statuses: &[u16]) {
            self.script.answers.lock().unwrap().extend(statuses);
        }

        pub(crate) fn always_answer(&self, status: u16) {
            *self.script.then.lock().unwrap() = status;
        }

        /// The calls so far: account id and `Authorization` header.
        pub(crate) fn calls(&self) -> Vec<(String, String)> {
            self.script.calls.lock().unwrap().clone()
        }

        pub(crate) fn calls_for(&self, account: &Uuid) -> usize {
            let id = account.hyphenated().to_string();
            self.calls().iter().filter(|(c, _)| *c == id).count()
        }

        /// A source pointed at this market, sending `token` (none: the
        /// signal is off).
        pub(crate) fn source(&self, token: Option<&str>) -> MarketSource {
            use p256::elliptic_curve::Generate;
            let key = p256::ecdsa::SigningKey::generate();
            let source = MarketSource::new(super::super::MarketConfig::for_tests(
                &self.base,
                "https://identity.example",
                &key,
            ))
            .unwrap();
            match token {
                Some(t) => source
                    .with_deletion_token(DeletionToken::parse(Some(t), None).unwrap().unwrap()),
                None => source,
            }
        }
    }

    /// A token of the shape the market requires.
    pub(crate) fn token() -> String {
        format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
    }
}

#[cfg(test)]
mod tests {
    use super::stand_in::{Market, token};
    use super::*;

    #[test]
    fn a_429_waits_its_retry_after_within_bounds() {
        let h = |v: &'static str| HeaderValue::from_static(v);
        assert_eq!(retry_after(Some(&h("1"))), Duration::from_secs(1));
        assert_eq!(retry_after(Some(&h(" 7 "))), Duration::from_secs(7));
        assert_eq!(retry_after(Some(&h("0"))), Duration::ZERO);
        let default = Duration::from_secs(MARKET_DELETION_RETRY_AFTER_DEFAULT_SECONDS);
        assert_eq!(retry_after(None), default);
        assert_eq!(
            retry_after(Some(&h("Wed, 21 Oct 2026 07:28:00 GMT"))),
            default
        );
        assert_eq!(
            retry_after(Some(&h("100000"))),
            Duration::from_secs(MARKET_DELETION_RETRY_AFTER_MAX_SECONDS)
        );
    }

    #[tokio::test]
    async fn signals_go_one_at_a_time_at_the_pace_and_a_429_holds_them_all() {
        let market = Market::answering(204).await;
        let source = std::sync::Arc::new(market.source(Some(&token())));
        let started = std::time::Instant::now();
        let calls: Vec<_> = (0..5)
            .map(|_| {
                let source = source.clone();
                tokio::spawn(async move { source.signal_deletion(&Uuid::new_v4()).await })
            })
            .collect();
        for call in calls {
            assert_eq!(call.await.unwrap(), Signalled::Done);
        }
        // Five calls, four gaps.
        let pace = Duration::from_millis(MARKET_DELETION_PACE_MILLIS);
        assert!(started.elapsed() >= pace * 4, "{:?}", started.elapsed());

        // A 429 (Retry-After: 1) holds the next call, whoever's it is.
        market.then_answer(&[429]);
        let account = Uuid::new_v4();
        assert_eq!(source.signal_deletion(&account).await, Signalled::TooMany);
        let held = std::time::Instant::now();
        assert_eq!(
            source.signal_deletion(&Uuid::new_v4()).await,
            Signalled::Done
        );
        assert!(
            held.elapsed() >= Duration::from_millis(900),
            "{:?}",
            held.elapsed()
        );
    }

    #[tokio::test]
    async fn only_204_is_done_and_the_call_carries_its_own_token() {
        let market = Market::answering(204).await;
        let secret = token();
        let source = market.source(Some(&secret));
        assert!(source.signals_deletions());
        let account = Uuid::new_v4();
        assert_eq!(source.signal_deletion(&account).await, Signalled::Done);
        for status in [401, 500, 503, 200, 302] {
            market.then_answer(&[status]);
            assert_eq!(
                source.signal_deletion(&account).await,
                Signalled::NotYet,
                "{status}"
            );
        }
        market.then_answer(&[404]);
        assert_eq!(
            source.signal_deletion(&account).await,
            Signalled::NotAnAccount
        );
        let calls = market.calls();
        assert_eq!(calls.len(), 7);
        assert!(calls.iter().all(|(id, auth)| {
            *id == account.hyphenated().to_string() && *auth == format!("Bearer {secret}")
        }));

        // Unreachable: not yet.
        let gone = Market::answering(204).await.source(Some(&secret));
        let mut unreachable = gone;
        unreachable.config.issuer = "http://127.0.0.1:9".into();
        assert_eq!(
            unreachable.signal_deletion(&account).await,
            Signalled::NotYet
        );

        // Off: nothing is sent.
        let off = market.source(None);
        assert!(!off.signals_deletions());
        assert_eq!(off.signal_deletion(&account).await, Signalled::NotYet);
        assert_eq!(market.calls().len(), 7);
    }

    fn text() -> String {
        format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
    }

    #[test]
    fn the_token_is_its_own_and_never_shown() {
        let lookup = text();
        let own = text();
        assert!(DeletionToken::parse(None, Some(&lookup)).unwrap().is_none());
        assert!(
            DeletionToken::parse(Some("  "), Some(&lookup))
                .unwrap()
                .is_none()
        );
        let token = DeletionToken::parse(Some(&own), Some(&lookup))
            .unwrap()
            .unwrap();
        assert!(token.0.is_sensitive());
        assert_eq!(format!("{token:?}"), "DeletionToken(..)");
        // Without a lookup token it stands alone.
        assert!(DeletionToken::parse(Some(&own), None).unwrap().is_some());
        for bad in [
            lookup.clone(),
            format!(" {lookup} "),
            "short".into(),
            format!("{} x", own),
        ] {
            let err = DeletionToken::parse(Some(&bad), Some(&lookup)).unwrap_err();
            assert!(!err.contains(&lookup) && !err.contains(&own), "{err}");
        }
    }
}
