//! `GET /market/accounts/:handle` (0.71.0): the account a handle names, for
//! the market alone.
//!
//! A buyer of a lifetime membership types the handle of an existing account
//! before checkout. The market turns it into the account id with this route,
//! records the purchase for that account, and from then on answers the
//! account lookup (`subscription.rs`) with a `lifetime` claim. The id is
//! never shown to the buyer.
//!
//! - **Caller**: the market, with its own shared secret
//!   (`MARKET_ACCOUNT_TOKEN`) as `Authorization: Bearer`. Not a service
//!   client: a client-credentials token carries far more than this read
//!   needs. The secret is compared as a SHA-256 digest in constant time,
//!   and it differs from the lookup and deletion secrets, so none of the
//!   three can stand in for another.
//! - **Answer**: `200 {"account_id"}` only for a live account the handle
//!   names, resolved as the publishing approval resolves it
//!   ([`crate::publishing_approval::handle_owner`]); a handles row is
//!   written once a passkey is registered. `404 {"error":"not_found"}` for
//!   anything else (malformed, unknown, retired, a deleted account), with
//!   the same body and never sooner than
//!   [`MARKET_ACCOUNT_NOT_FOUND_MIN_MILLIS`] after the request arrived, so
//!   neither the body nor the time tells the cases apart. A path that is
//!   not a handle at all (not UTF-8) is one of those cases. `503
//!   {"error":"unavailable"}` when the store cannot be read, never `404`:
//!   the market must not take a storage fault for "no such account".
//! - **Limit**: at most [`MARKET_ACCOUNT_LOOKUPS_PER_MINUTE`] answers a
//!   minute in all (429 with `Retry-After`), counted after the secret is
//!   checked: a circuit breaker, since the market limits its own callers.
//! - **Logs**: neither the handle nor the account id, and never the secret.

use crate::AppState;
use crate::constants::{MARKET_ACCOUNT_LOOKUPS_PER_MINUTE, MARKET_ACCOUNT_NOT_FOUND_MIN_MILLIS};
use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Extension, Path};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use log::error;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

/// The market's secret for this route, held as its SHA-256 digest. No
/// `Debug` output shows it.
pub struct AccountToken([u8; 32]);

impl std::fmt::Debug for AccountToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountToken(..)")
    }
}

impl AccountToken {
    /// Parse `MARKET_ACCOUNT_TOKEN`. `Ok(None)`: unset or empty. `Err`: set
    /// but not at least 32 printable ASCII characters with no space, or the
    /// same value as `MARKET_LOOKUP_TOKEN` or `MARKET_DELETION_TOKEN`. The
    /// error never carries a value.
    pub(crate) fn parse(
        raw: Option<&str>,
        lookup: Option<&str>,
        deletion: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        let usable = super::subscription::bearer_secret(
            raw,
            "MARKET_ACCOUNT_TOKEN must be at least 32 printable ASCII characters with no spaces",
        )?;
        fn trimmed(v: Option<&str>) -> Option<&str> {
            v.map(str::trim).filter(|s| !s.is_empty())
        }
        let Some(secret) = trimmed(raw).filter(|_| usable.is_some()) else {
            return Ok(None);
        };
        if Some(secret) == trimmed(lookup) || Some(secret) == trimmed(deletion) {
            return Err(
                "MARKET_ACCOUNT_TOKEN must differ from MARKET_LOOKUP_TOKEN and MARKET_DELETION_TOKEN",
            );
        }
        Ok(Some(Self(Sha256::digest(secret.as_bytes()).into())))
    }

    /// Whether `headers` carry `Authorization: Bearer <the secret>`.
    fn admits(&self, headers: &HeaderMap) -> bool {
        let Some(presented) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return false;
        };
        let digest: [u8; 32] = Sha256::digest(presented.trim().as_bytes()).into();
        digest
            .iter()
            .zip(self.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

/// The route's state: the secret and the minute's count.
pub struct AccountLookups {
    token: AccountToken,
    /// Answers in the current minute: (window start, count).
    window: Mutex<(i64, u32)>,
}

impl AccountLookups {
    pub(crate) fn new(token: AccountToken) -> Self {
        Self {
            token,
            window: Mutex::new((0, 0)),
        }
    }

    /// Admit one answer: at most [`MARKET_ACCOUNT_LOOKUPS_PER_MINUTE`] in a
    /// fixed 60 s window. `Err(seconds)`: refused, retry after that many
    /// seconds. In process, so per instance.
    fn admit(&self, now: i64) -> Result<(), u64> {
        const WINDOW: i64 = 60;
        let mut w = self.window.lock().unwrap_or_else(|e| e.into_inner());
        if now - w.0 >= WINDOW {
            *w = (now, 0);
        }
        if w.1 >= MARKET_ACCOUNT_LOOKUPS_PER_MINUTE {
            return Err((w.0 + WINDOW - now).max(1) as u64);
        }
        w.1 += 1;
        Ok(())
    }
}

#[derive(Serialize)]
struct Found {
    account_id: Uuid,
}

fn refuse(status: StatusCode, error: &'static str) -> Response {
    (status, Json(serde_json::json!({ "error": error }))).into_response()
}

/// `GET /market/accounts/:handle`. Order: the route is configured (503
/// `unavailable`), the secret (401, no body), the minute's limit (429
/// `rate_limited`), then the answer: 200, 404 `not_found`, or 503
/// `unavailable` when the store could not be read.
pub(crate) async fn account_handler(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    handle: Result<Path<String>, PathRejection>,
) -> Response {
    let arrived = Instant::now();
    let Some(lookups) = app_state
        .market
        .as_ref()
        .as_ref()
        .and_then(|source| source.accounts.as_ref())
    else {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    };
    if !lookups.token.admits(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if let Err(retry_after) = lookups.admit(Utc::now().timestamp()) {
        let mut response = refuse(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        response
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, retry_after.into());
        return response;
    }
    // Checked only now, after the secret and the limit, and answered as any
    // other handle that names no account.
    let found = match handle {
        Ok(Path(handle)) => live_owner(&app_state, &handle).await,
        Err(_) => Ok(None),
    };
    match found {
        Ok(Some(account_id)) => Json(Found { account_id }).into_response(),
        Ok(None) => {
            tokio::time::sleep_until(
                arrived + Duration::from_millis(MARKET_ACCOUNT_NOT_FOUND_MIN_MILLIS),
            )
            .await;
            refuse(StatusCode::NOT_FOUND, "not_found")
        }
        Err(e) => {
            error!("market account lookup: storage failed: {e}");
            refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
        }
    }
}

/// The live account `raw` names, if any.
async fn live_owner(
    app_state: &AppState,
    raw: &str,
) -> Result<Option<Uuid>, crate::db::DynamoDBError> {
    let Some(handle) = crate::publishing_approval::normalize_handle(raw) else {
        return Ok(None);
    };
    let db = &app_state.db_store;
    let Some(owner) = crate::publishing_approval::handle_owner(db, &handle).await? else {
        return Ok(None);
    };
    Ok(db.is_account_live(&owner).await?.then_some(owner))
}

#[cfg(test)]
#[path = "account_tests.rs"]
mod tests;
