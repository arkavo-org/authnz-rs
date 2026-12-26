//! The steps every purpose-token mint shares (#156): the per-account rate
//! limit, the live-account check, the signature, the audit line and the
//! `no-store` answers; and the startup check of every configured audience. A
//! route keeps its own request, authentication and answer. The token format
//! is `authnz_rs::purpose_token`.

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

/// How the audiences of other kinds of token start.
const TAKEN_PREFIXES: [&str; 2] = ["arkavo:", authnz_rs::owner_kas_token::AUDIENCE_PREFIX];

/// The audiences listed in the setting `name`. One that is not shaped like an
/// audience, or that another kind of token carries (`taken`), is an error, and
/// startup fails: some verifiers check the audience and not the content type.
/// OIDC client ids are checked once they are known ([`refuse_client_ids`]).
pub(crate) fn parse_audiences(
    name: &str,
    list: Option<&str>,
    taken: &[&str],
) -> Result<Vec<String>, String> {
    let audiences: Vec<String> = list
        .unwrap_or_default()
        .split(',')
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect();
    for aud in &audiences {
        if !purpose_token::is_audience(aud) {
            return Err(format!(
                "{name} lists \"{aud}\": an audience is 1 to {} printable ASCII characters \
                 with no space",
                purpose_token::MAX_AUDIENCE_LEN
            ));
        }
        let lower = aud.to_ascii_lowercase();
        if TAKEN_PREFIXES.iter().any(|p| lower.starts_with(p)) {
            return Err(format!(
                "{name} lists \"{aud}\": that prefix belongs to another kind of token"
            ));
        }
        if conflicts(aud, taken.iter().copied()) {
            return Err(format!(
                "{name} lists \"{aud}\", an audience another token carries"
            ));
        }
    }
    Ok(audiences)
}

/// Refuse an audience that is an OIDC client id: every access token for that
/// client carries it.
pub(crate) fn refuse_client_ids<'a>(
    name: &str,
    audiences: &[String],
    client_ids: impl Iterator<Item = &'a str> + Clone,
) -> Result<(), String> {
    match audiences
        .iter()
        .find(|aud| conflicts(aud, client_ids.clone()))
    {
        Some(aud) => Err(format!("{name} lists \"{aud}\", an OIDC client id")),
        None => Ok(()),
    }
}

/// Whether `aud` is one of `others`, compared the way a verifier might match
/// it: letter case and a trailing slash do not make another audience.
fn conflicts<'a>(aud: &str, mut others: impl Iterator<Item = &'a str>) -> bool {
    let normal = |s: &str| s.trim().trim_end_matches('/').to_ascii_lowercase();
    let aud = normal(aud);
    others.any(|other| normal(other) == aud)
}

/// Requests per key in the current minute, in process: (window start, count).
pub(crate) type Windows<K> = HashMap<K, (i64, u32)>;

/// Mints per account in the current minute.
pub(crate) type MintWindows = Windows<Uuid>;

/// Count a request for `key` (an account, a service client) at `now`, or the
/// seconds until it may make one again.
pub(crate) fn admit<K: Eq + std::hash::Hash + Clone>(
    windows: &Mutex<Windows<K>>,
    per_minute: u32,
    key: &K,
    now: i64,
) -> Result<(), u64> {
    const WINDOW: i64 = 60;
    let mut map = windows.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, (start, _)| now - *start < WINDOW);
    let (start, count) = map.entry(key.clone()).or_insert((now, 0));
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
    match app_state.db_store.get_user_for_mint(user_id).await {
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

/// Sign `claims` for `user_id`'s account: the token's text.
pub(crate) async fn sign(
    app_state: &AppState,
    profile: &Profile,
    claims: &Claims,
    user_id: &Uuid,
) -> Result<String, Response> {
    app_state
        .token_signers
        .mint_purpose(profile, claims, user_id)
        .await
        .map(|bytes| authnz_rs::cwt::encode_for_header(&bytes))
        .map_err(|e| {
            error!("{}: signing failed: {e}", profile.name);
            match e {
                authnz_rs::cwt::CwtError::SignerUnavailable => crate::edge::signer_unavailable(
                    refuse(StatusCode::SERVICE_UNAVAILABLE, "signing_unavailable"),
                ),
                _ => refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER),
            }
        })
}

/// The one audit line of an answered request: the account and `detail`, never
/// a token.
pub(crate) fn audit_issued(profile: &Profile, user_id: &Uuid, detail: &str) {
    info!(
        "audit {} outcome=issued user_id={user_id} {detail}",
        profile.name
    );
}
