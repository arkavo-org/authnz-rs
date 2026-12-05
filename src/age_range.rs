//! App Attest–bound Declared Age Range assertions.
//!
//! - `GET /age-range/challenge`: authenticated with a passkey auth CWT in
//!   `X-Auth-Token`; returns a single-use random challenge (300 s TTL).
//! - `POST /age-range`: authenticated with a passkey auth CWT in
//!   `X-Auth-Token`; verifies an Apple App Attest assertion from one of the
//!   account's bound devices whose `clientDataHash` commits to the challenge,
//!   the target `sessionId`, and the exact age-range fields, encrypts the
//!   facts as an ML-KEM-1024 TDF-CBOR envelope to `opentdf-platform`'s KAS key,
//!   stores the TDF bytes on that device-bound passkey session (`session#<id>`),
//!   and returns a fresh passkey auth CWT carrying `arkavo_facts_id`.
//!
//! Identity stores and emits encrypted TDF-CBOR facts only — never plaintext
//! in DynamoDB or in the CWT — and never logs the age answer or location.
//! Contract: [docs/age-range-and-location.md](../docs/age-range-and-location.md).

use crate::AppState;
use crate::constants::{SESSION_IDLE_LIMIT_SECONDS, SESSION_MAX_SECONDS};
use crate::db::DynamoDBError;
use crate::device_check::{DeviceCheckError, verify_assertion};
use crate::ephemeral::DEVICE_CHECK_CHALLENGE_TTL_SECONDS;
use crate::facts::store_facts_bundle;
use authnz_rs::cwt::ArkavoAgeRange;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::Utc;
use log::{error, info, warn};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use uuid::Uuid;

/// First line of the canonical message hashed into App Attest `clientDataHash`.
pub(crate) const AGE_RANGE_CONTEXT: &str = "arkavo-age-range-v1";
/// EphemeralStore namespace for single-use age-range assertion challenges.
pub(crate) const EPH_NS_AGE_RANGE_CHALLENGE: &str = "age_range_challenge";
/// Upper sanity bound for reported age years.
const MAX_AGE_YEARS: u8 = 150;

/// Recognized `DeclaredAgeRange` declaration sources (Apple `AgeRangeDeclaration`).
const ALLOWED_DECLARATIONS: &[&str] = &[
    "self_declared",
    "guardian_declared",
    "confirmed",
    "checked_by_other_method",
    "guardian_checked_by_other_method",
    "government_id_checked",
    "payment_checked",
    "unknown",
];

/// Canonical newline-delimited payload committed into App Attest
/// `clientDataHash = SHA256(age_range_message(...))`.
///
/// Format:
/// ```text
/// arkavo-age-range-v1
/// <challenge>
/// <sessionId>
/// <lowerBound or empty>
/// <upperBound or empty>
/// <declaration or empty>
/// ```
pub fn age_range_message(
    challenge: &str,
    session_id: &Uuid,
    lower_bound: Option<u8>,
    upper_bound: Option<u8>,
    declaration: Option<&str>,
) -> String {
    let lo = lower_bound.map(|n| n.to_string()).unwrap_or_default();
    let hi = upper_bound.map(|n| n.to_string()).unwrap_or_default();
    let decl = declaration.unwrap_or_default();
    format!("{AGE_RANGE_CONTEXT}\n{challenge}\n{session_id}\n{lo}\n{hi}\n{decl}")
}

/// Validate raw age-range fields and construct an [`ArkavoAgeRange`] with a
/// server-computed canonical bracket.
pub fn validate_age_range(
    lower_bound: Option<u8>,
    upper_bound: Option<u8>,
    declaration: Option<&str>,
    verified_at: i64,
) -> Result<ArkavoAgeRange, &'static str> {
    if lower_bound.is_none() && upper_bound.is_none() {
        return Err("at least one of lowerBound or upperBound is required");
    }
    if lower_bound.is_some_and(|n| n > MAX_AGE_YEARS)
        || upper_bound.is_some_and(|n| n > MAX_AGE_YEARS)
    {
        return Err("age bounds must be between 0 and 150");
    }
    let Some(bracket) = ArkavoAgeRange::canonical_bracket(lower_bound, upper_bound) else {
        return Err("lowerBound must not exceed upperBound");
    };
    let declaration = match declaration {
        None => None,
        Some(raw) => {
            if !ALLOWED_DECLARATIONS.contains(&raw) {
                return Err("unsupported declaration value");
            }
            Some(raw.to_string())
        }
    };
    Ok(ArkavoAgeRange {
        bracket,
        lower_bound,
        upper_bound,
        declaration,
        verified_at,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum AgeRangeError {
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    ServiceUnavailable(String),
    #[error("internal error")]
    Internal,
}

impl IntoResponse for AgeRangeError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            Self::ServiceUnavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "service_unavailable"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
        };
        let body = serde_json::json!({
            "error": code,
            "error_description": self.to_string(),
        });
        (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
    }
}

impl From<DynamoDBError> for AgeRangeError {
    fn from(e: DynamoDBError) -> Self {
        error!("Age-range storage error: {e}");
        Self::Internal
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeResponse {
    pub challenge: String,
    pub expires_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubmitAgeRangeRequest {
    pub session_id: Uuid,
    pub challenge: String,
    pub key_id: String,
    pub assertion: String,
    #[serde(default)]
    pub lower_bound: Option<u8>,
    #[serde(default)]
    pub upper_bound: Option<u8>,
    #[serde(default)]
    pub declaration: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgeRangeView {
    pub bracket: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lower_bound: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upper_bound: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration: Option<String>,
    pub verified_at: i64,
}

impl From<&ArkavoAgeRange> for AgeRangeView {
    fn from(a: &ArkavoAgeRange) -> Self {
        Self {
            bracket: a.bracket.clone(),
            lower_bound: a.lower_bound,
            upper_bound: a.upper_bound,
            declaration: a.declaration.clone(),
            verified_at: a.verified_at,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitAgeRangeResponse {
    pub token: String,
    pub expires_at: i64,
    pub age_range: AgeRangeView,
}

/// `GET /age-range/challenge`: issue a single-use challenge bound to the
/// authenticated account for an App Attest age-range assertion.
pub async fn issue_challenge(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
) -> Result<Response, AgeRangeError> {
    let (user_id, _) = crate::agent::verify_passkey_auth_claims(&app_state, &headers)
        .map_err(|_| AgeRangeError::Unauthorized("valid passkey auth CWT required".into()))?;
    if !app_state.db_store.is_account_live(&user_id).await? {
        return Err(AgeRangeError::Unauthorized("account does not exist".into()));
    }
    let now = Utc::now().timestamp();
    let challenge = app_state
        .ephemeral_store
        .insert(
            EPH_NS_AGE_RANGE_CHALLENGE,
            &user_id,
            DEVICE_CHECK_CHALLENGE_TTL_SECONDS,
        )
        .await
        .map_err(|e| {
            error!("Failed to store age-range challenge: {e}");
            AgeRangeError::Internal
        })?;
    let resp = ChallengeResponse {
        challenge,
        expires_at: now + DEVICE_CHECK_CHALLENGE_TTL_SECONDS,
    };
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(resp),
    )
        .into_response())
}

/// `POST /age-range`: verify an App Attest–bound age-range assertion, attach
/// the plain facts to the caller's live device session, and return a fresh
/// passkey auth CWT carrying `arkavo_age_range` (and current `arkavo_location`).
pub async fn submit_age_range(
    Extension(app_state): Extension<AppState>,
    Extension(patreon): Extension<crate::patreon::PatreonState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<SubmitAgeRangeRequest>,
) -> Result<Response, AgeRangeError> {
    let (user_id, caller_claims) =
        crate::agent::verify_passkey_auth_claims(&app_state, &headers)
            .map_err(|_| AgeRangeError::Unauthorized("valid passkey auth CWT required".into()))?;

    let Some(sealer) = app_state.facts_sealer.as_ref().as_ref() else {
        return Err(AgeRangeError::ServiceUnavailable(
            "facts TDF encryption is not configured".into(),
        ));
    };

    let now = Utc::now().timestamp();
    let age_range = validate_age_range(
        req.lower_bound,
        req.upper_bound,
        req.declaration.as_deref(),
        now,
    )
    .map_err(|msg| AgeRangeError::BadRequest(msg.into()))?;

    if req.challenge.trim().is_empty()
        || req.key_id.trim().is_empty()
        || req.assertion.trim().is_empty()
    {
        return Err(AgeRangeError::BadRequest(
            "challenge, keyId and assertion are required".into(),
        ));
    }

    // Consume challenge atomically so it cannot be replayed.
    let expected_user_id: Uuid = app_state
        .ephemeral_store
        .take(EPH_NS_AGE_RANGE_CHALLENGE, &req.challenge)
        .await
        .map_err(|e| {
            error!("Failed to consume age-range challenge: {e}");
            AgeRangeError::Internal
        })?
        .ok_or_else(|| {
            AgeRangeError::BadRequest("challenge is invalid, expired, or already used".into())
        })?;
    if expected_user_id != user_id {
        warn!(
            "Age-range challenge issued for {} presented by {}",
            expected_user_id, user_id
        );
        return Err(AgeRangeError::Forbidden(
            "challenge belongs to another account".into(),
        ));
    }

    // Confirm the target session exists, belongs to this account, and is still live.
    let Some(session) = app_state.db_store.get_session(&req.session_id).await? else {
        return Err(AgeRangeError::Forbidden("session not found".into()));
    };
    if session.user_id != user_id {
        warn!(
            "Age-range session {} belongs to {} but caller is {}",
            req.session_id, session.user_id, user_id
        );
        return Err(AgeRangeError::Forbidden("session not found".into()));
    }
    let session_deadline = session.assertion_at + SESSION_MAX_SECONDS;
    if now >= session_deadline || now >= session.last_renewed_at + SESSION_IDLE_LIMIT_SECONDS {
        return Err(AgeRangeError::Unauthorized("session has expired".into()));
    }

    // Look up the bound App Attest key and verify ownership.
    let binding = app_state
        .db_store
        .get_device_binding(&req.key_id)
        .await?
        .ok_or_else(|| AgeRangeError::Forbidden("attested device not found".into()))?;
    if binding.user_id != user_id {
        warn!(
            "Age-range assertion key_id {} is bound to {} but caller is {}",
            req.key_id, binding.user_id, user_id
        );
        return Err(AgeRangeError::Forbidden("attested device not found".into()));
    }
    if !app_state.app_attest_app_id.is_empty()
        && !app_state.app_attest_app_id.contains(&binding.app_id)
    {
        warn!(
            "Age-range assertion binding app_id {} is not in APP_ATTEST_APP_ID",
            binding.app_id
        );
        return Err(AgeRangeError::Forbidden("app id not permitted".into()));
    }

    // Commit challenge, session id and age-range fields into clientDataHash
    // and verify the hardware-backed App Attest assertion.
    let message = age_range_message(
        &req.challenge,
        &req.session_id,
        req.lower_bound,
        req.upper_bound,
        req.declaration.as_deref(),
    );
    let client_data_hash = Sha256::digest(message.as_bytes());
    let auth_data = verify_assertion(
        &req.assertion,
        &client_data_hash,
        &binding.public_key,
        &binding.app_id,
    )
    .map_err(|e| match e {
        DeviceCheckError::AppIdMismatch => {
            AgeRangeError::Forbidden("assertion app id mismatch".into())
        }
        DeviceCheckError::InvalidAssertion(_) | DeviceCheckError::InvalidAuthenticatorData(_) => {
            AgeRangeError::Unauthorized("invalid App Attest assertion".into())
        }
        other => {
            error!("Unexpected App Attest verification error: {other}");
            AgeRangeError::Internal
        }
    })?;

    if auth_data.counter <= binding.counter {
        return Err(AgeRangeError::BadRequest(
            "assertion counter must increment".into(),
        ));
    }
    app_state
        .db_store
        .update_device_counter(&req.key_id, auth_data.counter, binding.counter)
        .await?;

    let age_range_tdf = sealer
        .seal_age_range(&user_id, &req.session_id, session_deadline, &age_range)
        .map_err(|e| {
            error!("Failed to seal age_range TDF-CBOR for {user_id}: {e}");
            AgeRangeError::Internal
        })?;

    let attached = app_state
        .db_store
        .set_session_age_range_tdf(&req.session_id, &user_id, &age_range_tdf)
        .await?;
    if !attached {
        return Err(AgeRangeError::Forbidden("session not found".into()));
    }

    let Some(record) = app_state.db_store.get_user_by_id(&user_id).await? else {
        return Err(AgeRangeError::Unauthorized("account does not exist".into()));
    };

    let user = crate::oidc::AuthenticatedUser::webauthn(record.user_id, record.entitlements);
    let arkavo_user = crate::oidc::arkavo_user_claims_rechecking(&app_state, &patreon, &user).await;
    let location = app_state.lookup_location(peer.map(|ConnectInfo(a)| a));
    let asserted_at = authnz_rs::cwt::passkey_assertion_time(&caller_claims);

    let mut claims =
        crate::authn::passkey_auth_claims(&app_state, &record.user_id, record.apple_linked)
            .with_arkavo_user(&arkavo_user)
            .with_auth_time(asserted_at);
    // Never extend token lifetime past the caller's existing token or session
    // deadline: session renewal (`POST /session/refresh`) is the only path
    // that extends expiry.
    let cap = caller_claims.exp.min(session_deadline);
    if claims.iat >= cap {
        return Err(AgeRangeError::Unauthorized("token has expired".into()));
    }
    claims.exp = claims.exp.min(cap);

    let facts_id = store_facts_bundle(
        &app_state,
        &record.user_id,
        claims.exp,
        Some(&age_range_tdf),
        location.as_ref(),
    )
    .await
    .map_err(|e| {
        error!("Failed to store facts bundle for {user_id}: {e}");
        AgeRangeError::Internal
    })?;
    if let Some(id) = facts_id {
        claims = claims
            .with_arkavo_facts_id(&id)
            .with_arkavo_age_shared(true);
    }

    let token_bytes = authnz_rs::cwt::mint(&claims, &app_state.cwt_signing_key, &app_state.cwt_kid)
        .map_err(|e| {
            error!("Failed to mint passkey CWT after age-range update for {user_id}: {e}");
            AgeRangeError::Internal
        })?;

    // Privacy: never log the age answer, bracket, declaration, or region.
    info!(
        "Age range attached to session {} for user {}",
        req.session_id, user_id
    );

    let resp = SubmitAgeRangeResponse {
        token: authnz_rs::cwt::encode_for_header(&token_bytes),
        expires_at: claims.exp,
        age_range: AgeRangeView::from(&age_range),
    };
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(resp),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_message_is_unambiguous() {
        let sid = Uuid::parse_str("0f0e0d0c-0b0a-8908-8706-050403020100").unwrap();
        assert_eq!(
            age_range_message("ch-1", &sid, Some(18), None, Some("self_declared")),
            "arkavo-age-range-v1\nch-1\n0f0e0d0c-0b0a-8908-8706-050403020100\n18\n\nself_declared"
        );
        assert_eq!(
            age_range_message("ch-1", &sid, None, Some(18), Some("confirmed")),
            "arkavo-age-range-v1\nch-1\n0f0e0d0c-0b0a-8908-8706-050403020100\n\n18\nconfirmed"
        );
        assert_eq!(
            age_range_message("ch-1", &sid, Some(13), Some(15), None),
            "arkavo-age-range-v1\nch-1\n0f0e0d0c-0b0a-8908-8706-050403020100\n13\n15\n"
        );
    }

    #[test]
    fn validate_age_range_accepts_valid_shapes() {
        let a = validate_age_range(Some(18), None, Some("self_declared"), 1_790_000_000).unwrap();
        assert_eq!(a.bracket, "18+");
        assert_eq!(a.lower_bound, Some(18));
        assert_eq!(a.upper_bound, None);
        assert_eq!(a.declaration.as_deref(), Some("self_declared"));

        let b = validate_age_range(Some(13), Some(15), Some("guardian_declared"), 1_790_000_000)
            .unwrap();
        assert_eq!(b.bracket, "13-15");

        let c = validate_age_range(None, Some(12), Some("confirmed"), 1_790_000_000).unwrap();
        assert_eq!(c.bracket, "0-12");
        assert_eq!(c.declaration.as_deref(), Some("confirmed"));
    }

    #[test]
    fn validate_age_range_rejects_invalid_inputs() {
        assert!(validate_age_range(None, None, None, 1).is_err());
        assert!(validate_age_range(Some(18), Some(15), None, 1).is_err());
        assert!(validate_age_range(Some(151), None, None, 1).is_err());
        assert!(validate_age_range(None, Some(200), None, 1).is_err());
        assert!(validate_age_range(Some(18), None, Some("bogus"), 1).is_err());
        assert!(validate_age_range(Some(18), None, Some(""), 1).is_err());
    }
}
