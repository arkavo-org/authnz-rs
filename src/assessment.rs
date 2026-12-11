//! Assessment-record tokens (#195): identity verifies Creator's App Attest
//! assertion over one record and mints a 5-minute token naming that record,
//! for arks.
//!
//! - `POST /device-check/assessment-challenge` `{keyId}`: a single-use,
//!   300-second challenge for one record, bound to the account and the key.
//!   Held in Redis alone: during a Redis outage both routes answer 503, and
//!   nothing else is affected.
//! - `POST /device-check/assessment-token` `{keyId, challenge, recordDigest,
//!   assertion}`: the assertion signs [`assessment_token::client_data_hash`]
//!   (the context line, the challenge and the digest). The challenge is taken
//!   by any request that reaches it, the counter must rise, and the answer is
//!   the token.
//!
//! Both take a passkey auth CWT (original or renewed, at most an hour long)
//! in `X-Auth-Token`, for a live account. Identity stores no record and arks
//! stores no token. Contract: `docs/assessment-record-token.md`.

use crate::AppState;
use crate::db::DynamoDBError;
use crate::device_check::{DeviceBinding, DeviceCheckError, app_id_is_accepted, verify_assertion};
use crate::mint::{self, MintWindows, refuse};
use authnz_rs::assessment_token::{self, AssessmentToken};
use authnz_rs::constants::{ASSESSMENT_CHALLENGES_PER_MINUTE, ASSESSMENT_TOKENS_PER_MINUTE};
use axum::Extension;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use log::{error, info, warn};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use uuid::Uuid;

const ERR_UNAVAILABLE: &str = "assessment_tokens_unavailable";
const ERR_UNAUTHORIZED: &str = "unauthorized";
const ERR_INVALID_REQUEST: &str = "invalid_request";
const ERR_DEVICE_NOT_BOUND: &str = "device_not_bound";
const ERR_CHALLENGE_INVALID: &str = "challenge_invalid";
const ERR_ASSERTION_INVALID: &str = "assertion_invalid";
const ERR_COUNTER_STALE: &str = "counter_stale";
const ERR_SERVER: &str = "server_error";

/// The setting that names the audience.
const SETTING: &str = "ASSESSMENT_TOKEN_AUDIENCE";

/// Redis namespace of the challenges. Never in the in-memory fallback.
pub(crate) const EPH_NS_ASSESSMENT_CHALLENGE: &str = "assessment_challenge";

/// How long a challenge may be redeemed.
pub(crate) const CHALLENGE_TTL_SECONDS: i64 = 300;

/// The assessment-record token's audience (`ASSESSMENT_TOKEN_AUDIENCE`) and
/// the per-account counts of both routes.
#[derive(Debug, Default)]
pub struct AssessmentTokens {
    /// The one audience. `None`: the feature is off.
    pub audience: Option<String>,
    challenges: Mutex<MintWindows>,
    mints: Mutex<MintWindows>,
}

impl AssessmentTokens {
    /// Parse the setting. More than one audience, a value not shaped like
    /// one, or one another kind of token carries (`taken`) is an error, and
    /// startup fails. OIDC client ids are checked once they are known
    /// ([`Self::refuse_client_ids`]).
    pub fn parse(value: Option<&str>, taken: &[&str]) -> Result<Self, String> {
        let mut audiences = mint::parse_audiences(SETTING, value, taken)?;
        if audiences.len() > 1 {
            return Err(format!(
                "{SETTING} names one audience, got {}",
                audiences.len()
            ));
        }
        Ok(Self {
            audience: audiences.pop(),
            ..Self::default()
        })
    }

    /// Refuse an audience that is an OIDC client id: every access token for
    /// that client carries it.
    pub fn refuse_client_ids<'a>(
        &self,
        client_ids: impl Iterator<Item = &'a str> + Clone,
    ) -> Result<(), String> {
        mint::refuse_client_ids(SETTING, self.audience.as_slice(), client_ids)
    }

    /// The audiences, for the next setting's `taken`.
    pub fn audiences(&self) -> &[String] {
        self.audience.as_slice()
    }

    /// Log, once, which state the feature is in. `apps` is whether
    /// `APP_ATTEST_APP_ID` names any app: without one, both routes answer
    /// 503 ([`configured`]).
    pub fn log_state(&self, apps: bool) {
        match (&self.audience, apps) {
            (None, _) => info!("Assessment-record tokens DISABLED: {SETTING} unset"),
            (Some(_), false) => {
                warn!(
                    "Assessment-record tokens DISABLED: {SETTING} set but APP_ATTEST_APP_ID unset"
                )
            }
            (Some(aud), true) => info!("Assessment-record tokens ENABLED: aud={aud}"),
        }
    }
}

/// What a challenge is for, as stored under it.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PendingChallenge {
    user_id: Uuid,
    key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChallengeRequest {
    key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TokenRequest {
    key_id: String,
    challenge: String,
    record_digest: String,
    assertion: String,
}

/// Whether `key_id` is shaped like an App Attest key id: the padded standard
/// base64 of 32 bytes (a SHA-256), which is all `POST /device-check/attest`
/// ever binds.
fn is_key_id(key_id: &str) -> bool {
    STANDARD
        .decode(key_id)
        .is_ok_and(|b| b.len() == 32 && STANDARD.encode(&b) == key_id)
}

/// 32 bytes in unpadded base64url, and nothing else.
fn bytes32(s: &str) -> Option<[u8; 32]> {
    URL_SAFE_NO_PAD.decode(s).ok()?.try_into().ok()
}

/// The account a passkey auth CWT names: original or renewed, an hour long at
/// most, never a registration, DeviceCheck or OIDC token.
fn caller(app_state: &AppState, headers: &HeaderMap) -> Result<Uuid, Response> {
    crate::agent::verify_passkey_auth_claims(app_state, headers)
        .map(|(user_id, _)| user_id)
        .map_err(|_| refuse(StatusCode::UNAUTHORIZED, ERR_UNAUTHORIZED))
}

/// 503 unless the feature is on: an audience, and the apps whose keys may
/// vouch for a record. With no app set, any app under any team could bind a
/// key and sign records.
fn configured(app_state: &AppState) -> Result<String, Response> {
    match &app_state.assessment.audience {
        Some(aud) if !app_state.app_attest_app_id.is_empty() => Ok(aud.clone()),
        _ => Err(refuse(StatusCode::SERVICE_UNAVAILABLE, ERR_UNAVAILABLE)),
    }
}

/// The key's binding, if the caller may use it for a record: bound to this
/// account, with the environment it was attested in (bindings from before
/// 0.25.0 have none), for an app the server accepts.
async fn usable_binding(
    app_state: &AppState,
    user_id: &Uuid,
    key_id: &str,
) -> Result<DeviceBinding, Response> {
    let binding = match app_state.db_store.get_device_binding(key_id).await {
        Ok(Some(binding)) => binding,
        Ok(None) => return Err(refuse(StatusCode::FORBIDDEN, ERR_DEVICE_NOT_BOUND)),
        Err(e) => {
            error!("assessment: binding read failed: {e}");
            return Err(refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER));
        }
    };
    if binding.user_id != *user_id {
        warn!(
            "audit assessment_token outcome=device_not_bound reason=other_account user_id={user_id}"
        );
        return Err(refuse(StatusCode::FORBIDDEN, ERR_DEVICE_NOT_BOUND));
    }
    if binding.app_env.is_none()
        || !app_id_is_accepted(&binding.app_id, &app_state.app_attest_app_id)
    {
        warn!(
            "audit assessment_token outcome=device_not_bound reason=binding_unusable user_id={user_id}"
        );
        return Err(refuse(StatusCode::FORBIDDEN, ERR_DEVICE_NOT_BOUND));
    }
    Ok(binding)
}

/// `POST /device-check/assessment-challenge`.
pub(crate) async fn challenge_handler(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let profile = &assessment_token::PROFILE;
    if let Err(response) = configured(&app_state) {
        return response;
    }
    let user_id = match caller(&app_state, &headers) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    let Ok(request) = serde_json::from_slice::<ChallengeRequest>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST);
    };
    if !is_key_id(&request.key_id) {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST);
    }
    let now = Utc::now().timestamp();
    let admitted = mint::admit(
        &app_state.assessment.challenges,
        ASSESSMENT_CHALLENGES_PER_MINUTE,
        &user_id,
        now,
    );
    let caller_named = format!("user_id={user_id}");
    if let Err(response) =
        mint::live_account(&app_state, profile, &user_id, admitted, &caller_named).await
    {
        return response;
    }
    // Refused before a challenge exists, so no assertion is spent on a key
    // the token route could only refuse.
    if let Err(response) = usable_binding(&app_state, &user_id, &request.key_id).await {
        return response;
    }

    let mut challenge = [0u8; 32];
    if let Err(e) = getrandom::getrandom(&mut challenge) {
        error!("assessment: RNG failure: {e}");
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER);
    }
    let challenge = URL_SAFE_NO_PAD.encode(challenge);
    let pending = PendingChallenge {
        user_id,
        key_id: request.key_id,
    };
    match app_state
        .ephemeral_store
        .put_new_redis_only(
            EPH_NS_ASSESSMENT_CHALLENGE,
            &challenge,
            &pending,
            CHALLENGE_TTL_SECONDS,
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            // 256 random bits already in use: the RNG is broken.
            error!("assessment: a fresh challenge was already stored");
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER);
        }
        Err(e) => {
            warn!("assessment: challenge not stored, Redis refused: {e}");
            return refuse(StatusCode::SERVICE_UNAVAILABLE, ERR_UNAVAILABLE);
        }
    }
    mint::answer(
        StatusCode::OK,
        serde_json::json!({
            "challenge": challenge,
            "expiresAt": now + CHALLENGE_TTL_SECONDS,
        }),
    )
}

/// `POST /device-check/assessment-token`.
pub(crate) async fn token_handler(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let profile = &assessment_token::PROFILE;
    let audience = match configured(&app_state) {
        Ok(audience) => audience,
        Err(response) => return response,
    };
    let user_id = match caller(&app_state, &headers) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    // Every check that needs no state comes before the challenge is taken,
    // so a malformed body or a 429 never spends it.
    let Ok(request) = serde_json::from_slice::<TokenRequest>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST);
    };
    let (Some(challenge), Some(record)) =
        (bytes32(&request.challenge), bytes32(&request.record_digest))
    else {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST);
    };
    if !is_key_id(&request.key_id) || request.assertion.is_empty() {
        return refuse(StatusCode::BAD_REQUEST, ERR_INVALID_REQUEST);
    }
    let now = Utc::now().timestamp();
    let admitted = mint::admit(
        &app_state.assessment.mints,
        ASSESSMENT_TOKENS_PER_MINUTE,
        &user_id,
        now,
    );
    let caller_named = format!("user_id={user_id}");
    if let Err(response) =
        mint::live_account(&app_state, profile, &user_id, admitted, &caller_named).await
    {
        return response;
    }

    // Taken by any request that reaches here, whatever follows.
    let pending = match app_state
        .ephemeral_store
        .take_redis_only::<PendingChallenge>(EPH_NS_ASSESSMENT_CHALLENGE, &request.challenge)
        .await
    {
        Ok(Some(pending)) => pending,
        Ok(None) => return refuse(StatusCode::BAD_REQUEST, ERR_CHALLENGE_INVALID),
        Err(e) => {
            warn!("assessment: challenge not read, Redis refused: {e}");
            return refuse(StatusCode::SERVICE_UNAVAILABLE, ERR_UNAVAILABLE);
        }
    };
    if pending.user_id != user_id || pending.key_id != request.key_id {
        warn!(
            "audit assessment_token outcome=challenge_invalid reason=not_issued_for {caller_named}"
        );
        return refuse(StatusCode::BAD_REQUEST, ERR_CHALLENGE_INVALID);
    }

    let binding = match usable_binding(&app_state, &user_id, &request.key_id).await {
        Ok(binding) => binding,
        Err(response) => return response,
    };
    let client_data_hash = assessment_token::client_data_hash(&challenge, &record);
    let auth_data = match verify_assertion(
        &request.assertion,
        &client_data_hash,
        &binding.public_key,
        &binding.app_id,
    ) {
        Ok(auth_data) => auth_data,
        Err(
            DeviceCheckError::InvalidAssertion(_)
            | DeviceCheckError::InvalidAuthenticatorData(_)
            | DeviceCheckError::AppIdMismatch,
        ) => {
            warn!("audit assessment_token outcome=assertion_invalid {caller_named}");
            return refuse(StatusCode::BAD_REQUEST, ERR_ASSERTION_INVALID);
        }
        Err(e) => {
            error!("assessment: binding for {user_id} could not be used: {e}");
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER);
        }
    };

    // The challenge already stops replay. The counter is Apple's sign of a
    // cloned or rolled-back key, so it must still rise, and only one
    // assertion of a key may advance it from a given value.
    if auth_data.counter <= binding.counter {
        warn!("audit assessment_token outcome=counter_stale {caller_named}");
        return refuse(StatusCode::CONFLICT, ERR_COUNTER_STALE);
    }
    match app_state
        .db_store
        .update_device_counter(&binding.device_id, auth_data.counter, binding.counter)
        .await
    {
        Ok(()) => {}
        Err(DynamoDBError::ConditionalConflict) => {
            warn!("audit assessment_token outcome=counter_stale reason=concurrent {caller_named}");
            return refuse(StatusCode::CONFLICT, ERR_COUNTER_STALE);
        }
        Err(e) => {
            error!("assessment: counter update failed: {e}");
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER);
        }
    }

    let Some(app_env) = binding.app_env else {
        // `usable_binding` refused a binding without one.
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, ERR_SERVER);
    };
    let token = AssessmentToken {
        iss: app_state.issuer.to_string(),
        // Exactly the passkey auth CWT's `sub`.
        sub: user_id.to_string(),
        aud: audience,
        iat: now,
        exp: now + assessment_token::LIFETIME_SECONDS,
        cti: *Uuid::new_v4().as_bytes(),
        record,
        device_id: binding.device_id.clone(),
        app_id_hash: binding.app_id.to_ascii_lowercase(),
        app_env: app_env.as_str().into(),
    };
    let text = match mint::sign(&app_state, profile, &token.claims()) {
        Ok(text) => text,
        Err(response) => return response,
    };
    mint::audit_issued(profile, &user_id, &format!("aud={}", token.aud));
    mint::answer(
        StatusCode::OK,
        serde_json::json!({ "token": text, "expiresAt": token.exp }),
    )
}

#[cfg(test)]
#[path = "assessment_tests.rs"]
mod tests;
