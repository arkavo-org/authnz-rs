//! Monthly pseudonyms for the activity log (#172).
//!
//! Log entries are permanent, and anyone holding one can read its policy, so
//! the policy names a pseudonym that changes every calendar month (UTC), never
//! the account. Each account has one random secret and its pseudonym for a
//! month is an HMAC of that month. Deleting the secret deletes the link to
//! every entry. Contract: `docs/activity-pseudonyms.md`.
//!
//! **Never log a pseudonym or the secret**: a log holding a pseudonym beside
//! an account is the link that account deletion must erase.

use crate::AppState;
use crate::db::{ActivitySecret, DynamoDBError, DynamoDBStore};
use crate::owner_kas::refuse;
use crate::patreon::{PatreonError, PatreonState, TokenSealer};
use authnz_rs::constants::{ACTIVITY_OWNER_CACHE_SECONDS, LOG_READER_ATTRIBUTE};
use axum::Extension;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use hmac::{Hmac, Mac};
use log::{error, info};
use serde::Deserialize;
use sha2::Sha384;
use thiserror::Error;
use uuid::Uuid;

const ERR_UNAUTHORIZED: &str = "unauthorized";
const ERR_FORBIDDEN: &str = "forbidden";
const ERR_INVALID_REQUEST: &str = "invalid_request";
const ERR_UNKNOWN_ACCOUNT: &str = "unknown_account";
const ERR_UNAVAILABLE: &str = "activity_unavailable";
const ERR_SERVER: &str = "server_error";

/// First line of the HMAC message. A new derivation needs a new one.
const CONTEXT: &str = "arkavo-log-reader-v1";
const SECRET_LEN: usize = 32;
const PSEUDONYM_LEN: usize = 16;

#[derive(Debug, Error)]
enum SecretError {
    #[error(transparent)]
    Database(#[from] DynamoDBError),
    #[error("sealing: {0}")]
    Seal(#[from] PatreonError),
    #[error("no randomness: {0}")]
    Random(getrandom::Error),
    #[error("a secret that was just set or found is missing")]
    Vanished,
}

/// The attribute value naming the owner of `secret` in `month` (`YYYY-MM`).
fn owner_value(secret: &[u8], month: &str) -> String {
    let mut mac = Hmac::<Sha384>::new_from_slice(secret).expect("HMAC accepts a key of any length");
    mac.update(format!("{CONTEXT}\n{month}").as_bytes());
    let tag = mac.finalize().into_bytes();
    format!(
        "{LOG_READER_ATTRIBUTE}value/owner-{}",
        hex::encode(&tag[..PSEUDONYM_LEN])
    )
}

/// `now`'s calendar month, and when an answer about it must be dropped.
fn month_and_expiry(now: DateTime<Utc>) -> (String, i64) {
    let (year, month) = match now.month() {
        12 => (now.year() + 1, 1),
        m => (now.year(), m + 1),
    };
    let next_month = NaiveDate::from_ymd_opt(year, month, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .expect("the first of a month is a date")
        .and_utc()
        .timestamp();
    let expires_at = (now.timestamp() + ACTIVITY_OWNER_CACHE_SECONDS).min(next_month);
    (now.format("%Y-%m").to_string(), expires_at)
}

/// The account's secret, created the first time anything needs it. `None`:
/// no live account.
async fn account_secret(
    db: &DynamoDBStore,
    sealer: &TokenSealer,
    user_id: &Uuid,
) -> Result<Option<Vec<u8>>, SecretError> {
    let uid = user_id.to_string();
    let aad = format!("activity_secret:v1:{uid}");
    let context = [("purpose", "activity_secret"), ("user_id", uid.as_str())];

    let mut stored = db.get_activity_secret(user_id).await?;
    if let ActivitySecret::Unset = stored {
        let mut secret = [0u8; SECRET_LEN];
        getrandom::getrandom(&mut secret).map_err(SecretError::Random)?;
        let sealed = sealer
            .seal_with_context(&secret, aad.as_bytes(), &context)
            .await?;
        if db.set_activity_secret(user_id, &sealed).await? {
            return Ok(Some(secret.to_vec()));
        }
        // Another request set it first, or the account was just deleted.
        stored = db.get_activity_secret(user_id).await?;
    }
    match stored {
        ActivitySecret::NoAccount => Ok(None),
        ActivitySecret::Unset => Err(SecretError::Vanished),
        ActivitySecret::Sealed(sealed) => Ok(Some(
            sealer
                .open_with_context(&sealed, aad.as_bytes(), &context)
                .await?,
        )),
    }
}

/// A KAS: a service CWT whose client is on `ACTIVITY_OWNER_CLIENT_IDS`.
fn kas(app_state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    use crate::entitlements::EntitlementError as E;
    match crate::entitlements::require_service_cwt_for(
        app_state,
        headers,
        &app_state.activity_owner_client_ids,
    ) {
        Ok(claims) => Ok(claims.sub),
        Err(E::MissingToken | E::InvalidToken) => {
            Err(refuse(StatusCode::UNAUTHORIZED, ERR_UNAUTHORIZED))
        }
        Err(_) => Err(refuse(StatusCode::FORBIDDEN, ERR_FORBIDDEN)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerRequest {
    account: Uuid,
}

/// `POST /activity/owner` `{account}`: the pseudonym a KAS names in the log
/// entry for a key release, for the current month only, so a leaked service
/// credential cannot recover past ones.
pub(crate) async fn owner_handler(
    Extension(app_state): Extension<AppState>,
    Extension(patreon): Extension<PatreonState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let client = match kas(&app_state, &headers) {
        Ok(client) => client,
        Err(response) => return response,
    };
    let Ok(OwnerRequest { account }) = serde_json::from_slice(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST);
    };
    let Some(sealer) = &patreon.sealer else {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, ERR_UNAVAILABLE);
    };
    let secret = match account_secret(&app_state.db_store, sealer, &account).await {
        Ok(Some(secret)) => secret,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, ERR_UNKNOWN_ACCOUNT),
        Err(e) => {
            error!("activity owner lookup failed: {e}");
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER);
        }
    };
    info!("audit activity_owner outcome=ok client={client}");
    let (month, expires_at) = month_and_expiry(Utc::now());
    (
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(serde_json::json!({
            "owner": owner_value(&secret, &month),
            "month": month,
            "expires_at": expires_at,
        })),
    )
        .into_response()
}

#[cfg(test)]
#[path = "activity_tests.rs"]
mod tests;
