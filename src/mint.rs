//! The steps every purpose-token mint shares (#156): the per-account rate
//! limit, the live-account check, the signature, the audit line and the
//! `no-store` answers. A route keeps its own request, authentication and
//! answer. The token format is `authnz_rs::purpose_token`.

// The helpers return the refusal itself, a `Response`, as their error.
#![allow(clippy::result_large_err)]

use crate::AppState;
use crate::db::UserCredentials;
use authnz_rs::purpose_token::{self, Claims, Profile};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use log::{error, info, warn};
use std::collections::HashMap;
use std::sync::Mutex;
use uuid::Uuid;

const ERR_UNAUTHORIZED: &str = "unauthorized";
const ERR_RATE_LIMITED: &str = "rate_limited";
const ERR_SERVER: &str = "server_error";

/// Mints per account in the current minute, in process: (window start, count).
pub(crate) type MintWindows = HashMap<Uuid, (i64, u32)>;

/// Count a mint for `user_id` at `now`, or the seconds until it may mint
/// again.
pub(crate) fn admit(
    windows: &Mutex<MintWindows>,
    per_minute: u32,
    user_id: &Uuid,
    now: i64,
) -> Result<(), u64> {
    const WINDOW: i64 = 60;
    let mut map = windows.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, (start, _)| now - *start < WINDOW);
    let (start, count) = map.entry(*user_id).or_insert((now, 0));
    if *count >= per_minute {
        return Err((*start + WINDOW - now).max(1) as u64);
    }
    *count += 1;
    Ok(())
}

pub(crate) fn answer(status: StatusCode, body: serde_json::Value) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(body),
    )
        .into_response()
}

pub(crate) fn refuse(status: StatusCode, error: &str) -> Response {
    answer(status, serde_json::json!({ "error": error }))
}

pub(crate) fn rate_limited(retry_after: u64) -> Response {
    let mut response = refuse(StatusCode::TOO_MANY_REQUESTS, ERR_RATE_LIMITED);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, retry_after.into());
    response
}

/// The account a token is for, once `admitted` by its rate limit. Tokens and
/// sessions outlive the account (#88): the row is the authority, and it holds
/// the handle. `caller` names who asked in the audit line.
pub(crate) async fn live_account(
    app_state: &AppState,
    profile: &Profile,
    user_id: &Uuid,
    admitted: Result<(), u64>,
    caller: &str,
) -> Result<UserCredentials, Response> {
    let name = profile.name;
    if let Err(retry_after) = admitted {
        warn!("audit {name} outcome=rate_limited user_id={user_id}");
        return Err(rate_limited(retry_after));
    }
    match app_state.db_store.get_user_by_id(user_id).await {
        Ok(Some(user)) => Ok(user),
        Ok(None) => {
            warn!("audit {name} outcome=unauthorized reason=account_gone {caller}");
            Err(refuse(StatusCode::UNAUTHORIZED, ERR_UNAUTHORIZED))
        }
        Err(e) => {
            error!("{name}: account lookup failed for {user_id}: {e}");
            Err(refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER))
        }
    }
}

/// Sign `claims`: the token's text. The audit line has the account and
/// `detail`, never the token.
pub(crate) fn issue(
    app_state: &AppState,
    profile: &Profile,
    user_id: &Uuid,
    claims: &Claims,
    detail: &str,
) -> Result<String, Response> {
    let name = profile.name;
    match purpose_token::mint(
        profile,
        claims,
        &app_state.cwt_signing_key,
        &app_state.cwt_kid,
    ) {
        Ok(bytes) => {
            info!("audit {name} outcome=issued user_id={user_id} {detail}");
            Ok(authnz_rs::cwt::encode_for_header(&bytes))
        }
        Err(e) => {
            error!("{name}: signing failed: {e}");
            Err(refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER))
        }
    }
}
