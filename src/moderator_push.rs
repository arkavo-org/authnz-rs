//! Moderators' phones for report alerts (0.59.0). Contract:
//! `docs/moderator-push.md`.
//!
//! The Arkavo app registers a moderator's APNs token here
//! (`PUT /me/moderator-push`, passkey session token) and removes it on
//! sign-out. When a viewer reports a recording, arks reads every moderator's
//! phones (`GET /moderators/push`, service client on
//! `MODERATOR_PUSH_CLIENT_IDS`) and sends each a neutral push. Identity owns
//! the role and account deletion, so the registrations live here: a phone is
//! listed only while its account holds the role, read from the account's row
//! at each read, and the role's removal and the deletion sweep erase it.

use crate::AppState;
use crate::db::ModeratorPushDevice;
use crate::entitlements::{EntitlementError, require_service_cwt_for};
use crate::mint::{answer, refuse};
use axum::Extension;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use log::{error, info, warn};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Phones one account may register; a further one replaces its oldest.
pub const MAX_DEVICES_PER_ACCOUNT: usize = 5;
/// Phones in all, so the one item stays far below DynamoDB's 400 KB.
pub const MAX_DEVICES_TOTAL: usize = 500;

/// The only APNs environment accepted, as for the owner-KAS push token.
const APNS_ENVIRONMENT: &str = "production";

const ERR_UNAUTHORIZED: &str = "unauthorized";
const ERR_FORBIDDEN: &str = "forbidden";
const ERR_NOT_MODERATOR: &str = "not_moderator";
const ERR_INVALID_REQUEST: &str = "invalid_request";
const ERR_INVALID_PUSH: &str = "invalid_push";
const ERR_FULL: &str = "moderator_push_full";
const ERR_SERVER: &str = "server_error";

fn is_apns_token(t: &str) -> bool {
    (64..=200).contains(&t.len()) && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A token's name in logs: never the token itself.
fn token_ref(token: &str) -> String {
    hex::encode(&Sha256::digest(token.as_bytes())[..6])
}

fn server_error(what: &str, e: impl std::fmt::Display) -> Response {
    error!("moderator push: {what} failed: {e}");
    refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER)
}

fn no_content() -> Response {
    (StatusCode::NO_CONTENT, [(header::CACHE_CONTROL, "no-store")]).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    apns_token: String,
    environment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Removal {
    apns_token: String,
}

/// The registrations are full: no phone was added.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Full;

/// Register `token` for `user_id`. A token registered before, by any
/// account, moves here (a phone has one token per install, so the latest
/// account to register it holds it). Past [`MAX_DEVICES_PER_ACCOUNT`] the
/// account's oldest phone goes; past [`MAX_DEVICES_TOTAL`] nothing is added.
pub(crate) fn register(
    devices: &mut Vec<ModeratorPushDevice>,
    user_id: Uuid,
    token: &str,
    now: i64,
) -> Result<(), Full> {
    devices.retain(|d| d.apns_token != token);
    let own: Vec<usize> = (0..devices.len())
        .filter(|&i| devices[i].user_id == user_id)
        .collect();
    if own.len() >= MAX_DEVICES_PER_ACCOUNT {
        // Stored oldest first: the first of the account's is its oldest.
        devices.remove(own[0]);
    }
    if devices.len() >= MAX_DEVICES_TOTAL {
        return Err(Full);
    }
    devices.push(ModeratorPushDevice {
        user_id,
        apns_token: token.to_string(),
        environment: APNS_ENVIRONMENT.to_string(),
        registered_at: now,
    });
    Ok(())
}

/// The person: a passkey auth CWT (original or renewed).
fn person(app_state: &AppState, headers: &HeaderMap) -> Result<Uuid, Response> {
    crate::agent::verify_passkey_auth_token(app_state, headers)
        .map(|(user_id, _)| user_id)
        .map_err(|e| {
            warn!("audit moderator_push outcome=unauthorized reason={e}");
            refuse(StatusCode::UNAUTHORIZED, ERR_UNAUTHORIZED)
        })
}

fn service(app_state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    match require_service_cwt_for(app_state, headers, &app_state.moderator_push_client_ids) {
        Ok(claims) => Ok(claims.sub),
        Err(EntitlementError::MissingToken | EntitlementError::InvalidToken) => {
            Err(refuse(StatusCode::UNAUTHORIZED, ERR_UNAUTHORIZED))
        }
        Err(_) => Err(refuse(StatusCode::FORBIDDEN, ERR_FORBIDDEN)),
    }
}

/// `PUT /me/moderator-push` `{apns_token, environment}`: register this
/// phone. Only while the account holds the role, read from its row. 204;
/// 400 `invalid_request` / `invalid_push`; 401; 403 `not_moderator`; 503
/// `moderator_push_full`.
pub(crate) async fn put_own(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let user_id = match person(&app_state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Ok(reg) = serde_json::from_slice::<Registration>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST);
    };
    if !is_apns_token(&reg.apns_token) || reg.environment != APNS_ENVIRONMENT {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_PUSH);
    }
    let db = &app_state.db_store;
    match db.holds_moderator_role(&user_id).await {
        Ok(true) => {}
        // Tokens outlive the account (#88): a deleted one is 401.
        Ok(false) => {
            return match db.is_account_live(&user_id).await {
                Ok(true) => refuse(StatusCode::FORBIDDEN, ERR_NOT_MODERATOR),
                Ok(false) => refuse(StatusCode::UNAUTHORIZED, ERR_UNAUTHORIZED),
                Err(e) => server_error("account lookup", e),
            };
        }
        Err(e) => return server_error("role lookup", e),
    }
    let now = Utc::now().timestamp();
    match db
        .update_moderator_push(|devices| {
            let before = devices.clone();
            let r = register(devices, user_id, &reg.apns_token, now);
            let changed = *devices != before;
            (r, changed)
        })
        .await
    {
        Ok(Ok(())) => {
            info!(
                "audit moderator_push outcome=registered user_id={user_id} token={}",
                token_ref(&reg.apns_token)
            );
            no_content()
        }
        Ok(Err(Full)) => {
            error!("moderator push: {MAX_DEVICES_TOTAL} phones registered, {user_id}'s refused");
            refuse(StatusCode::SERVICE_UNAVAILABLE, ERR_FULL)
        }
        Err(e) => server_error("registration write", e),
    }
}

/// `DELETE /me/moderator-push` `{apns_token}`: this phone stops getting
/// alerts (sign-out). Any live account, with or without the role. 204
/// whether or not it was registered; 400; 401.
pub(crate) async fn delete_own(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let user_id = match person(&app_state, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Ok(removal) = serde_json::from_slice::<Removal>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST);
    };
    if !is_apns_token(&removal.apns_token) {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_PUSH);
    }
    let db = &app_state.db_store;
    match db.is_account_live(&user_id).await {
        Ok(true) => {}
        Ok(false) => return refuse(StatusCode::UNAUTHORIZED, ERR_UNAUTHORIZED),
        Err(e) => return server_error("account lookup", e),
    }
    let token = removal.apns_token;
    match db
        .update_moderator_push(|devices| {
            let before = devices.len();
            devices.retain(|d| !(d.user_id == user_id && d.apns_token == token));
            let removed = before != devices.len();
            (removed, removed)
        })
        .await
    {
        Ok(removed) => {
            info!(
                "audit moderator_push outcome=signed_out removed={removed} user_id={user_id} token={}",
                token_ref(&token)
            );
            no_content()
        }
        Err(e) => server_error("registration removal", e),
    }
}

/// `GET /moderators/push` (service client): every phone of every account
/// that holds the role now and is live. 200 `{devices: [{apns_token,
/// environment}]}`, an empty list when there are none; no account ids. A
/// store fault is 500: the caller reads it as unavailable, never as "none".
pub(crate) async fn list(Extension(app_state): Extension<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = service(&app_state, &headers) {
        return r;
    }
    let db = &app_state.db_store;
    let devices = match db.read_moderator_push().await {
        Ok((_, devices)) => devices,
        Err(e) => return server_error("registrations read", e),
    };
    let mut accounts: Vec<Uuid> = devices.iter().map(|d| d.user_id).collect();
    accounts.sort();
    accounts.dedup();
    let mut moderators = Vec::new();
    for user_id in accounts {
        match db.holds_moderator_role(&user_id).await {
            Ok(true) => moderators.push(user_id),
            Ok(false) => {}
            Err(e) => return server_error("role lookup", e),
        }
    }
    let listed: Vec<serde_json::Value> = devices
        .iter()
        .filter(|d| moderators.contains(&d.user_id) && d.environment == APNS_ENVIRONMENT)
        .map(|d| serde_json::json!({ "apns_token": d.apns_token, "environment": d.environment }))
        .collect();
    answer(StatusCode::OK, serde_json::json!({ "devices": listed }))
}

/// `DELETE /moderators/push` `{apns_token}` (service client): APNs reported
/// the token unregistered. Removes exactly that token, wherever registered,
/// so a newer token of the same phone stays. 204 whether or not it was.
pub(crate) async fn unregister(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let client = match service(&app_state, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(removal) = serde_json::from_slice::<Removal>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST);
    };
    if !is_apns_token(&removal.apns_token) {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_PUSH);
    }
    let token = removal.apns_token;
    match app_state
        .db_store
        .update_moderator_push(|devices| {
            let before = devices.len();
            devices.retain(|d| d.apns_token != token);
            let removed = before != devices.len();
            (removed, removed)
        })
        .await
    {
        Ok(removed) => {
            info!(
                "audit moderator_push outcome=unregistered removed={removed} by={client} token={}",
                token_ref(&token)
            );
            no_content()
        }
        Err(e) => server_error("token removal", e),
    }
}

/// After the role's removal: the account's phones go (best effort; the
/// list never shows them anyway, since it reads the role).
pub(crate) async fn forget_on_role_removal(app_state: &AppState, user_id: &Uuid) {
    match app_state.db_store.remove_moderator_push_of(user_id).await {
        Ok(n) => info!("audit moderator_push outcome=role_removed removed={n} user_id={user_id}"),
        Err(e) => warn!("moderator push: removing {user_id}'s phones after the role's removal failed: {e}"),
    }
}

#[cfg(test)]
#[path = "moderator_push_tests.rs"]
mod tests;
