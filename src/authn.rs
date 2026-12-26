use crate::AppState;
use crate::authn::WebauthnError::{
    CorruptSession, InvalidSessionState, Unknown, UserHasNoCredentials, UserNotFound,
};
use crate::constants::{
    ENROLLMENT_TOKEN_MAX_AGE_SECONDS, PASSKEY_SESSION_TOKEN_SECONDS, REGISTRATION_TOKEN_WEEKS,
    RESERVED_USERNAME_PREFIXES, is_valid_username,
};
use crate::db::DynamoDBError;
use axum::extract::{ConnectInfo, Query};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use axum::{
    extract::{Extension, Json, Path},
    http::StatusCode,
    response::IntoResponse,
};
use ecdsa::Signature;
use ecdsa::signature::Signer;
use log::{debug, error, info, warn};
use p256::NistP256;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tower_sessions::Session;
use uuid::Uuid;
use webauthn_rs::prelude::*;

const SESSION_REG_STATE_KEY: &str = "reg_state";

/// Session key of the open sign-in ceremony, a [`PendingAuthentication`].
const SESSION_AUTH_STATE_KEY: &str = "auth_state";

const EPH_NS_REG_STATE: &str = "webauthn_reg";
const EPH_NS_AUTH_STATE: &str = "webauthn_auth";

/// Registration markers ([`RegistrationMarker`]), keyed by the hex SHA-256 of
/// the credential id.
const EPH_NS_REG_PENDING: &str = "webauthn_reg_pending";

/// How long a pending-registration marker outlives its put: past the router's
/// deadline for the `POST /register` that put it (the handler is dropped
/// there), plus time for a DynamoDB write it already sent to land.
pub(crate) const REGISTRATION_SETTLE_SECONDS: i64 = 90;
const _: () = assert!(
    REGISTRATION_SETTLE_SECONDS as u64 >= crate::edge::REQUEST_TIMEOUT.as_secs() + 30,
    "a pending-registration marker must outlive the request that put it"
);

/// Bounds of the `Retry-After` of every 503 `registration_pending`, integer
/// seconds. A client takes a later 404 `Unknown Passkey` as final only after
/// it, so it covers the time a write that may land still needs, capped at the
/// settle time; each further 503 renews it.
pub(crate) const REGISTRATION_PENDING_MIN_RETRY_SECONDS: i64 = 5;
pub(crate) const REGISTRATION_PENDING_MAX_RETRY_SECONDS: i64 = REGISTRATION_SETTLE_SECONDS;

/// `Retry-After` of a 503 `registration_pending` when a mark could not be
/// read: how long a write may still need is unknown, so the longest.
const PENDING_UNREADABLE_RETRY_SECONDS: i64 = REGISTRATION_PENDING_MAX_RETRY_SECONDS;

/// The `Retry-After` for a write that can land until `until` (unix seconds).
fn retry_after_until(until: i64, now: i64) -> i64 {
    until.saturating_sub(now).clamp(
        REGISTRATION_PENDING_MIN_RETRY_SECONDS,
        REGISTRATION_PENDING_MAX_RETRY_SECONDS,
    )
}

/// Open registrations, keyed by the user id `GET /register` issued: the user
/// handle every passkey created from that ceremony carries. Put before the
/// options are returned, so before any such passkey exists.
const EPH_NS_REG_OPEN: &str = "webauthn_reg_open";

/// How long an open-registration mark lasts: the ceremony's lifetime, then
/// the settle time of a `POST /register` that took it at the last moment
/// (that finish puts its own marker before this one lapses).
pub(crate) const REGISTRATION_OPEN_SECONDS: i64 =
    crate::ephemeral::WEBAUTHN_CEREMONY_TTL_SECONDS + REGISTRATION_SETTLE_SECONDS;
const _: () = assert!(
    REGISTRATION_OPEN_SECONDS as u64
        >= crate::ephemeral::WEBAUTHN_CEREMONY_TTL_SECONDS as u64
            + crate::edge::REQUEST_TIMEOUT.as_secs()
            + 30,
    "an open-registration mark must outlive any finish of its ceremony"
);

/// An open-registration mark.
#[derive(Serialize, Deserialize)]
struct OpenRegistration {
    /// When the mark lapses, unix seconds.
    lapses_at: i64,
}

/// What a `POST /register` did with this passkey, for lost-reply recovery
/// (ArkavoKit#109). While it says writing, a name-free sign-in with the passkey
/// answers 503 `registration_pending`, never 404; a repeated delivery of the
/// same `POST /register` answers from it instead of `Corrupt Session`.
#[derive(Serialize, Deserialize)]
struct RegistrationMarker {
    /// Writing: when a write that registration sent can no longer land.
    /// Stored: when the marker lapses. Unix seconds.
    settles_at: i64,
    /// The account write succeeded.
    #[serde(default)]
    stored: bool,
}

/// A registration marker, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistrationMark {
    /// The passkey may still be written, within `retry_after` seconds.
    Writing { retry_after: i64 },
    /// The passkey was written in the last [`REGISTRATION_SETTLE_SECONDS`].
    Stored,
}

fn pending_registration_id(cred_id: &[u8]) -> String {
    hex::encode(Sha256::digest(cred_id))
}

/// Put the marker. Called before anything that can stall, and removed only on
/// exits that wrote nothing or once the write is known: a dropped handler
/// leaves it to lapse after [`REGISTRATION_SETTLE_SECONDS`].
pub(crate) async fn mark_registration_pending(
    app_state: &AppState,
    cred_id: &[u8],
) -> Result<(), WebauthnError> {
    let marker = RegistrationMarker {
        settles_at: chrono::Utc::now().timestamp() + REGISTRATION_SETTLE_SECONDS,
        stored: false,
    };
    app_state
        .ephemeral_store
        .put_keyed(
            EPH_NS_REG_PENDING,
            &pending_registration_id(cred_id),
            &marker,
            REGISTRATION_SETTLE_SECONDS,
        )
        .await
        .map_err(WebauthnError::SessionError)
}

/// The finish ended without writing: the passkey is never stored.
async fn clear_registration_pending(app_state: &AppState, cred_id: &[u8]) {
    app_state
        .ephemeral_store
        .delete(EPH_NS_REG_PENDING, &pending_registration_id(cred_id))
        .await;
}

/// The account write succeeded. Kept for [`REGISTRATION_SETTLE_SECONDS`] so a
/// repeated delivery of the same `POST /register` answers `registered`. Best
/// effort: if the put fails, the writing marker stands until it lapses, and
/// a sign-in finds the passkey anyway.
async fn mark_registration_stored(app_state: &AppState, cred_id: &[u8]) {
    let marker = RegistrationMarker {
        settles_at: chrono::Utc::now().timestamp() + REGISTRATION_SETTLE_SECONDS,
        stored: true,
    };
    if let Err(e) = app_state
        .ephemeral_store
        .put_keyed(
            EPH_NS_REG_PENDING,
            &pending_registration_id(cred_id),
            &marker,
            REGISTRATION_SETTLE_SECONDS,
        )
        .await
    {
        warn!("Registration marker not set to stored: {}", e);
    }
}

/// What the marker of `cred_id` says, or `None` when there is none.
pub(crate) async fn registration_mark(
    app_state: &AppState,
    cred_id: &[u8],
) -> Result<Option<RegistrationMark>, String> {
    let marker: Option<RegistrationMarker> = app_state
        .ephemeral_store
        .peek_either(EPH_NS_REG_PENDING, &pending_registration_id(cred_id))
        .await?;
    let now = chrono::Utc::now().timestamp();
    Ok(marker.map(|m| {
        if m.stored {
            RegistrationMark::Stored
        } else {
            RegistrationMark::Writing {
                retry_after: retry_after_until(m.settles_at, now),
            }
        }
    }))
}

/// Mark a registration ceremony for `user_id` open, before its options go out.
/// It lapses after [`REGISTRATION_OPEN_SECONDS`]. Only the finish that took a
/// new account's ceremony removes it, once it wrote the account or was
/// definitely refused ([`registration_refused`]): that user id was issued to
/// its ceremony alone. Never after an ambiguous write. An enrollment's mark is
/// never removed early: another ceremony may be open for the account.
async fn mark_registration_open(app_state: &AppState, user_id: &Uuid) -> Result<(), WebauthnError> {
    let mark = OpenRegistration {
        lapses_at: chrono::Utc::now().timestamp() + REGISTRATION_OPEN_SECONDS,
    };
    app_state
        .ephemeral_store
        .put_keyed(
            EPH_NS_REG_OPEN,
            &user_id.simple().to_string(),
            &mark,
            REGISTRATION_OPEN_SECONDS,
        )
        .await
        .map_err(WebauthnError::SessionError)
}

/// The new account `user_id` is written: no other ceremony holds its user id.
async fn clear_registration_open(app_state: &AppState, user_id: &Uuid) {
    app_state
        .ephemeral_store
        .delete(EPH_NS_REG_OPEN, &user_id.simple().to_string())
        .await;
}

/// A finish that took a ceremony ends refused, with the account write never
/// sent or refused outright, so nothing was written. A store fault before
/// the write (the marker put, the budget charge) counts: the ceremony is
/// taken and the write never sent. Moving the write earlier, or the take
/// later, must revisit those. For a new account
/// (`new_account`, the user id issued to that ceremony alone) no passkey of
/// it can be stored any more, and a sign-in with one is a true 404: its
/// open-registration mark goes. An enrollment's stays, since another
/// ceremony may be open for the account. Never after an ambiguous write.
async fn registration_refused(app_state: &AppState, new_account: Option<&Uuid>) {
    if let Some(user_id) = new_account {
        clear_registration_open(app_state, user_id).await;
    }
}

/// [`registration_refused`], after the passkey's marker was put: it goes too.
async fn nothing_written(app_state: &AppState, cred_id: &[u8], new_account: Option<&Uuid>) {
    clear_registration_pending(app_state, cred_id).await;
    registration_refused(app_state, new_account).await;
}

/// Whether a registration ceremony for `user_id` opened in the last
/// [`REGISTRATION_OPEN_SECONDS`], so a passkey it created may still be
/// written: `Some(retry_after)`, the time until the mark lapses within the
/// `Retry-After` bounds, or `None`.
pub(crate) async fn registration_open(
    app_state: &AppState,
    user_id: &Uuid,
) -> Result<Option<i64>, String> {
    let mark: Option<OpenRegistration> = app_state
        .ephemeral_store
        .peek_either(EPH_NS_REG_OPEN, &user_id.simple().to_string())
        .await?;
    let now = chrono::Utc::now().timestamp();
    Ok(mark.map(|m| retry_after_until(m.lapses_at, now)))
}

/// `POST /register` found no open ceremony: none was started, it lapsed, or
/// another delivery of the same request took it (ArkavoKit#109). The marker of the
/// passkey in the body tells the last apart. The body's credential id is not
/// verified here; it only selects which marker answers.
async fn consumed_ceremony(app_state: &AppState, cred_id: &[u8]) -> WebauthnError {
    match registration_mark(app_state, cred_id).await {
        Ok(None) => CorruptSession,
        Ok(Some(RegistrationMark::Stored)) => WebauthnError::Registered,
        Ok(Some(RegistrationMark::Writing { retry_after })) => {
            WebauthnError::RegistrationPending { retry_after }
        }
        Err(e) => {
            error!("Registration marker unreadable: {}", e);
            WebauthnError::RegistrationPending {
                retry_after: PENDING_UNREADABLE_RETRY_SECONDS,
            }
        }
    }
}

/// Whether `record` is a live account holding the credential `cred_id`.
fn holds_passkey(record: Option<&crate::db::UserCredentials>, cred_id: &[u8]) -> bool {
    record.is_some_and(|r| {
        r.credentials
            .iter()
            .any(|c| c.cred_id().as_ref() == cred_id)
    })
}

/// State carried across `GET /register/:username` → `POST /register`.
#[derive(Serialize, Deserialize)]
enum PendingRegistration {
    /// Brand-new account: no DynamoDB row exists yet; `finish_register`
    /// atomically claims `handles` and inserts `credentials` with the first
    /// passkey in a single transaction.
    NewAccount {
        username: String,
        user_id: Uuid,
        did: String,
        reg_state: PasskeyRegistration,
    },
    /// Adding a passkey to an already-existing account row.
    /// `authenticated == false` is only reachable for legacy zero-credential
    /// rows and enforces `size(credentials) = 0` at `finish_register`.
    Enroll {
        username: String,
        user_id: Uuid,
        authenticated: bool,
        reg_state: PasskeyRegistration,
    },
}

/// `idp` claim value for every WebAuthn-minted CWT. Matches
/// `oidc::idp_from_subject` for an `arkavo:<uuid>` subject.
const IDP_WEBAUTHN: &str = "webauthn";

#[derive(Deserialize)]
pub struct RegisterParams {
    pub handle: String,
    pub did: String,
}

/// Is this username in the namespace reserved for IdP-provisioned rows?
///
/// See [`RESERVED_USERNAME_PREFIXES`] — those rows carry zero WebAuthn
/// credentials, which would otherwise satisfy `start_register`'s
/// zero-credential exemption.
fn is_reserved_username(username: &str) -> bool {
    RESERVED_USERNAME_PREFIXES
        .iter()
        .any(|prefix| username.starts_with(prefix))
}

/// Was the presented account token minted recently enough to authorize adding
/// a passkey to an account that already has one?
///
/// `iat` in the future beyond the CWT skew allowance is treated as stale
/// rather than fresh — `cwt::verify` already enforces the skew, so anything
/// left over is not a clock difference we should extend trust to.
fn is_fresh_enough_to_enroll(iat: i64, now: i64) -> bool {
    let age = now - iat;
    (-crate::cwt::DEFAULT_SKEW_SECS..=ENROLLMENT_TOKEN_MAX_AGE_SECONDS).contains(&age)
}

/// Enrollment freshness is only meaningful if it is stricter than the auth
/// token's own lifetime — otherwise "freshly minted" and "not yet expired"
/// would be the same test.
const _: () = assert!(ENROLLMENT_TOKEN_MAX_AGE_SECONDS < PASSKEY_SESSION_TOKEN_SECONDS);

/// Peek and validate the session's App Attest registration ticket without
/// consuming it (`start_register`).
pub(crate) async fn require_registration_ticket(
    app_state: &AppState,
    session: &Session,
) -> Result<crate::device_check::RegistrationTicket, WebauthnError> {
    let ticket_id: String = session
        .get(crate::device_check::SESSION_REG_TICKET_KEY)
        .await
        .map_err(WebauthnError::InvalidSessionState)?
        .ok_or(WebauthnError::AttestationRequired(TicketRefusal::Missing))?;

    let ticket: crate::device_check::RegistrationTicket = app_state
        .ephemeral_store
        .peek(crate::device_check::EPH_NS_REG_TICKET, &ticket_id)
        .await
        .map_err(WebauthnError::SessionError)?
        .ok_or(WebauthnError::AttestationRequired(TicketRefusal::Expired))?;

    if !crate::device_check::ticket_is_valid(&ticket, chrono::Utc::now().timestamp()) {
        warn!(
            "Registration ticket for key {} expired at {}",
            ticket.key_id, ticket.expires_at
        );
        return Err(WebauthnError::AttestationRequired(TicketRefusal::Expired));
    }
    Ok(ticket)
}

/// Atomically consume and validate the session's App Attest registration
/// ticket (`finish_register`). Exactly one concurrent request can claim it,
/// and no concurrent session write can resurrect it.
async fn take_registration_ticket(
    app_state: &AppState,
    session: &Session,
) -> Result<crate::device_check::RegistrationTicket, WebauthnError> {
    let ticket_id: String = session
        .get(crate::device_check::SESSION_REG_TICKET_KEY)
        .await
        .map_err(WebauthnError::InvalidSessionState)?
        .ok_or(WebauthnError::AttestationRequired(TicketRefusal::Missing))?;

    let ticket: crate::device_check::RegistrationTicket = app_state
        .ephemeral_store
        .take(crate::device_check::EPH_NS_REG_TICKET, &ticket_id)
        .await
        .map_err(WebauthnError::SessionError)?
        .ok_or(WebauthnError::AttestationRequired(TicketRefusal::Expired))?;

    let _ = session
        .remove_value(crate::device_check::SESSION_REG_TICKET_KEY)
        .await;

    if !crate::device_check::ticket_is_valid(&ticket, chrono::Utc::now().timestamp()) {
        warn!(
            "Registration ticket for key {} expired at {}",
            ticket.key_id, ticket.expires_at
        );
        return Err(WebauthnError::AttestationRequired(TicketRefusal::Expired));
    }
    Ok(ticket)
}

/// Put a ticket `finish_register` took back in the session, when the
/// registration failed before anything was written for the account (#193):
/// the retry, within the ticket's own lifetime, needs no new attestation and
/// so no new device key. Best effort: a failure costs the client a preflight.
async fn give_back_ticket(
    app_state: &AppState,
    session: &Session,
    ticket: &crate::device_check::RegistrationTicket,
) {
    if !crate::device_check::ticket_is_valid(ticket, chrono::Utc::now().timestamp()) {
        return;
    }
    if let Err(e) = crate::device_check::store_registration_ticket(app_state, session, ticket).await
    {
        warn!(
            "Could not give back the registration ticket for key {}: {e}",
            ticket.key_id
        );
    }
}

/// Give back the registration slot charged for `ticket`'s key and the
/// ticket itself: the account was not written, so the retry charges again.
async fn refund_registration(
    app_state: &AppState,
    session: &Session,
    ticket: &crate::device_check::RegistrationTicket,
    charged: &crate::db::AttestKeyRecord,
) {
    if let Err(e) = app_state
        .db_store
        .release_attest_registration(charged)
        .await
    {
        warn!(
            "Could not release the registration slot of key {}: {e}",
            ticket.key_id
        );
    }
    give_back_ticket(app_state, session, ticket).await;
}

/// What a registration start does with a username, decided before the App
/// Attest ticket (#193): `GET /register/available/:username` and
/// [`start_register`] both read it, so the availability answer predicts the
/// start's.
pub(crate) enum NameStatus {
    /// Not 1-63 of `[a-z0-9-]` with no edge hyphen (400).
    Invalid,
    /// The `apple-` / `google-` namespace (403).
    Reserved,
    /// A name the operator reserves (`RESERVED_USERNAME_WORDS`,
    /// `RESERVED_USERNAME_SUBSTRINGS`) that no account with a passkey holds
    /// (403).
    ReservedByOperator,
    /// A live account with a passkey holds it: adding a passkey needs that
    /// account's fresh token; without one the start answers 409.
    Held(Box<crate::db::UserCredentials>),
    /// No live account, but its handle was issued before (#132): retired by
    /// a deletion, or another account's or a legacy seed (409).
    HandleIssued { retired: bool },
    /// A legacy account row with no passkey: a start enrolls into it.
    Empty(Box<crate::db::UserCredentials>),
    /// Nothing holds it: a start creates an account.
    Free,
}

/// Read the account a username names, retrying a failed read up to three
/// times (500 ms apart, growing).
async fn user_by_name_with_retry(
    app_state: &AppState,
    username: &str,
) -> Result<Option<crate::db::UserCredentials>, WebauthnError> {
    let mut retry_count = 0;
    let max_retries = 3;
    loop {
        match app_state.db_store.get_user_by_name(username).await {
            Ok(found) => return Ok(found),
            Err(err) => {
                error!(
                    "Database error for {} (attempt {}): {:?}",
                    username,
                    retry_count + 1,
                    err
                );
                if retry_count < max_retries {
                    retry_count += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(
                        500 * (retry_count as u64),
                    ))
                    .await;
                    continue;
                }
                return Err(WebauthnError::DynamoDBOperationError(Box::new(err)));
            }
        }
    }
}

/// Decide [`NameStatus`] for `username`.
pub(crate) async fn name_status(
    app_state: &AppState,
    username: &str,
) -> Result<NameStatus, WebauthnError> {
    if !is_valid_username(username) {
        return Ok(NameStatus::Invalid);
    }
    if is_reserved_username(username) {
        return Ok(NameStatus::Reserved);
    }
    // An account with a passkey keeps its name, reserved or not; a legacy
    // row without one is a new claim, so the reservation applies to it.
    let reserved = app_state.reserved_names.reserves(username);
    if let Some(user) = user_by_name_with_retry(app_state, username).await? {
        return Ok(if !user.credentials.is_empty() {
            NameStatus::Held(Box::new(user))
        } else if reserved {
            NameStatus::ReservedByOperator
        } else {
            NameStatus::Empty(Box::new(user))
        });
    }
    if reserved {
        return Ok(NameStatus::ReservedByOperator);
    }
    // A handle is issued once (#132). `finish_register` re-enforces it
    // atomically via `TransactWriteItems` on `handles`.
    let handle = crate::db::handle_for_new_account(username);
    match app_state.db_store.handle_row_state(&handle).await {
        Ok(crate::db::HandleRowState::Absent) => Ok(NameStatus::Free),
        Ok(crate::db::HandleRowState::Retired) => Ok(NameStatus::HandleIssued { retired: true }),
        Ok(crate::db::HandleRowState::Issued) => Ok(NameStatus::HandleIssued { retired: false }),
        Err(err) => {
            error!("Handle lookup for {} failed: {:?}", username, err);
            Err(WebauthnError::DynamoDBOperationError(Box::new(err)))
        }
    }
}

/// `GET /register/available/:username` answer (#193).
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Availability {
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

impl Availability {
    fn of(status: &NameStatus) -> Self {
        let reason = match status {
            NameStatus::Free | NameStatus::Empty(_) => None,
            NameStatus::Invalid => Some("invalid"),
            NameStatus::Reserved | NameStatus::ReservedByOperator => Some("reserved"),
            NameStatus::Held(_) | NameStatus::HandleIssued { retired: false } => Some("taken"),
            NameStatus::HandleIssued { retired: true } => Some("retired"),
        };
        Availability {
            available: reason.is_none(),
            reason,
        }
    }
}

/// `GET /register/available/:username`: whether a registration could take
/// `username`, without a ticket, token or cookie (#193, owner decision
/// 2026-12-07). It reverses the rule that an unattested caller learns nothing
/// about which names exist: a handle's public `did.json` already answers
/// that, and a taken name otherwise costs an attestation, which raises the
/// device's attested-key count. Advisory: the start decides again.
pub async fn username_availability(
    Extension(app_state): Extension<AppState>,
    Path(username): Path<String>,
) -> Response {
    match name_status(&app_state, &username).await {
        Ok(status) => Json(Availability::of(&status)).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "unavailable" })),
        )
            .into_response(),
    }
}

pub async fn start_register(
    Extension(app_state): Extension<AppState>,
    session: Session,
    Path(username): Path<String>,
    Query(params): Query<RegisterParams>, // Add query params
    headers: HeaderMap,
) -> Result<impl IntoResponse, WebauthnError> {
    // Hardening: constrain the username to an ATProto-handle-safe DNS label
    // before it flows into the derived did:web id, `at://` handle, and the
    // prod-handles key.
    if !is_valid_username(&username) {
        return Err(WebauthnError::InvalidUsername(
            "must be 1-63 chars of [a-z0-9-] (lowercase) with no leading/trailing hyphen"
                .to_string(),
        ));
    }
    info!("Start register for user: {}", username);

    // SECURITY: the `apple-` / `google-` namespace belongs to IdP-provisioned
    // rows, which exist with zero WebAuthn credentials. Registering into it
    // would hit the zero-credential exemption below and graft a passkey onto a
    // federated account, so refuse before any lookup happens.
    if is_reserved_username(&username) {
        warn!(
            "Rejected registration for reserved IdP username namespace: {}",
            username
        );
        return Err(WebauthnError::ReservedUsername);
    }

    // The name is decided before the ticket (#193): a taken name must not
    // cost an attestation. `GET /register/available/:username` reads the
    // same decision.
    let (user_id, exclude_credentials, is_new_account, authenticated_enrollment) =
        match name_status(&app_state, &username).await? {
            NameStatus::Invalid => {
                return Err(WebauthnError::InvalidUsername(
                    "must be 1-63 chars of [a-z0-9-] (lowercase) with no leading/trailing hyphen"
                        .to_string(),
                ));
            }
            NameStatus::Reserved => return Err(WebauthnError::ReservedUsername),
            NameStatus::ReservedByOperator => {
                warn!("Refused registration of {username}: the operator reserves the name");
                return Err(WebauthnError::ReservedName);
            }
            NameStatus::HandleIssued { .. } => {
                warn!("Refused registration of {username}: its handle was issued");
                return Err(WebauthnError::UsernameUnavailable);
            }
            NameStatus::Held(user) => {
                info!("Found existing user: {}", username);
                // No token: the name is simply someone's (409). A token is a
                // claim to be this account, checked as before (401).
                let Some(token_header) = headers.get("X-Auth-Token") else {
                    return Err(WebauthnError::UsernameUnavailable);
                };
                let token_str = token_header
                    .to_str()
                    .map_err(|_| WebauthnError::AccountExistsAuthRequired)?;
                let claims = verify_inbound_account_token(&app_state, token_str)?;
                let tid = Uuid::parse_str(&claims.sub)
                    .map_err(|_| WebauthnError::AccountExistsAuthRequired)?;
                if tid != user.user_id {
                    return Err(WebauthnError::AccountExistsAuthRequired);
                }
                // A renewed token's assertion is its `auth_time`, not its `iat` (#108).
                let asserted_at = crate::cwt::passkey_assertion_time(&claims);
                if !is_fresh_enough_to_enroll(asserted_at, chrono::Utc::now().timestamp()) {
                    warn!(
                        "Rejected passkey enrollment for {}: assertion at {} is older than {}s",
                        username, asserted_at, ENROLLMENT_TOKEN_MAX_AGE_SECONDS
                    );
                    return Err(WebauthnError::StaleAuthentication);
                }
                let exclude = user
                    .credentials
                    .iter()
                    .map(|c| c.cred_id().clone())
                    .collect();
                (user.user_id, Some(exclude), false, true)
            }
            NameStatus::Empty(user) => {
                info!("Found existing user: {}", username);
                (user.user_id, None, false, false)
            }
            // Defer credentials + handles writes to `finish_register`: no
            // zero-credential row is ever persisted before WebAuthn succeeds.
            NameStatus::Free => (Uuid::new_v4(), None, true, false),
        };

    // ADMISSION CONTROL: registration requires a verified App Attest ticket.
    //
    // This is the change that closes open registration. A software WebAuthn
    // authenticator (soft-webauthn, Chrome's virtual authenticator) produces a
    // ceremony indistinguishable from a real one, so nothing downstream can
    // tell it apart — the only thing that can is hardware attestation, which
    // happened before this request.
    let ticket = require_registration_ticket(&app_state, &session).await?;
    debug!(
        "Registration admitted for attested key {} (ticket expires {})",
        ticket.key_id, ticket.expires_at
    );

    // Validate DID format
    if !params.did.starts_with("did:key:") {
        return Err(WebauthnError::InvalidDID(
            "DID must start with 'did:key:'".to_string(),
        ));
    }
    // Validate username starts with handle
    if !params.handle.starts_with(&username) {
        return Err(WebauthnError::InvalidHandle);
    }

    // Clean up any prior pending registration in the ephemeral store.
    if let Ok(Some(old_id)) = session.get::<String>(SESSION_REG_STATE_KEY).await {
        app_state
            .ephemeral_store
            .delete(EPH_NS_REG_STATE, &old_id)
            .await;
    }
    if let Err(err) = session.remove_value(SESSION_REG_STATE_KEY).await {
        error!("Failed to remove old registration state: {:?}", err);
        return Err(WebauthnError::InvalidSessionState(err));
    }

    match app_state.webauthn.start_passkey_registration(
        user_id,
        &username,
        &username,
        exclude_credentials,
    ) {
        Ok((ccr, reg_state)) => {
            let pending = if is_new_account {
                PendingRegistration::NewAccount {
                    username: username.clone(),
                    user_id,
                    did: params.did,
                    reg_state,
                }
            } else {
                PendingRegistration::Enroll {
                    username: username.clone(),
                    user_id,
                    authenticated: authenticated_enrollment,
                    reg_state,
                }
            };
            // Before the ceremony exists, so no passkey it creates is ever
            // without the mark.
            mark_registration_open(&app_state, &user_id).await?;
            let state_id = app_state
                .ephemeral_store
                .insert(
                    EPH_NS_REG_STATE,
                    &pending,
                    crate::ephemeral::WEBAUTHN_CEREMONY_TTL_SECONDS,
                )
                .await
                .map_err(WebauthnError::SessionError)?;
            if let Err(err) = session.insert(SESSION_REG_STATE_KEY, state_id).await {
                error!("Failed to save registration state: {:?}", err);
                return Err(WebauthnError::InvalidSessionState(err));
            }
            info!("Registration started successfully for: {}", username);
            Ok(Json(ccr))
        }
        Err(err) => {
            error!("WebAuthn registration failed for {}: {:?}", username, err);
            Err(WebauthnError::Unknown)
        }
    }
}

pub async fn finish_register(
    Extension(app_state): Extension<AppState>,
    Extension(patreon): Extension<crate::patreon::PatreonState>,
    session: Session,
    Json(registration_credential): Json<RegisterPublicKeyCredential>,
) -> Result<impl IntoResponse, WebauthnError> {
    let raw_id = registration_credential.raw_id.clone();
    let Some(state_id) = session.get::<String>(SESSION_REG_STATE_KEY).await? else {
        error!("No registration state found in session");
        return Err(consumed_ceremony(&app_state, raw_id.as_ref()).await);
    };

    // Clean up session key and atomically consume the pending ceremony from
    // `ephemeral_store` so concurrent requests or 5xx responses cannot replay it.
    let _ = session.remove_value(SESSION_REG_STATE_KEY).await;
    let Some(pending) = app_state
        .ephemeral_store
        .take::<PendingRegistration>(EPH_NS_REG_STATE, &state_id)
        .await
        .map_err(WebauthnError::SessionError)?
    else {
        error!(
            "Registration state {} already consumed or expired",
            state_id
        );
        return Err(consumed_ceremony(&app_state, raw_id.as_ref()).await);
    };

    let (username, user_id, reg_state, new_account_did, authenticated_enrollment) = match pending {
        PendingRegistration::NewAccount {
            username,
            user_id,
            did,
            reg_state,
        } => (username, user_id, reg_state, Some(did), false),
        PendingRegistration::Enroll {
            username,
            user_id,
            authenticated,
            reg_state,
        } => (username, user_id, reg_state, None, authenticated),
    };
    // A new account's user id was issued to this ceremony alone, which this
    // finish now holds: a definite refusal below ends every passkey of it.
    let new_account = new_account_did.is_some().then_some(user_id);

    info!(
        "Finishing registration for user: {} ({})",
        username, user_id
    );

    // Finish WebAuthn registration
    match app_state
        .webauthn
        .finish_passkey_registration(&registration_credential, &reg_state)
    {
        Ok(passkey) => {
            info!(
                "WebAuthn registration successful for user: {}. Persisting credential...",
                username
            );

            // The algorithms registration stores are one explicit list
            // (`credential_key::REGISTRATION_ACCEPTS`), never whatever the
            // `cnf` below happens to encode. Refused as an unbindable key
            // always was: nothing stored, the ticket kept.
            let algorithm = crate::credential_key::CredentialKey::of(&passkey).algorithm();
            if !crate::credential_key::registration_accepts(algorithm) {
                warn!(
                    "Refused registration for {}: credential algorithm {} is not accepted",
                    username,
                    algorithm.label()
                );
                registration_refused(&app_state, new_account.as_ref()).await;
                return Err(crate::cwt::CwtError::UnsupportedKeyType.into());
            }

            // What the token needs from the passkey is computed before
            // anything is written or spent (ArkavoKit#109): a passkey whose key cannot
            // be a `cnf` is refused with nothing stored and the ticket kept.
            let cnf = match crate::cwt::cnf_from_passkey(&passkey) {
                Ok(cnf) => cnf,
                Err(e) => {
                    registration_refused(&app_state, new_account.as_ref()).await;
                    return Err(e.into());
                }
            };
            let cred_id = passkey.cred_id().to_vec();

            // Lost-reply recovery (ArkavoKit#109): until this finish's outcome is known,
            // a name-free sign-in with this passkey answers 503
            // `registration_pending`, never 404. Put before the ticket and the
            // budget charge, which can stall. Removed below only on exits that
            // wrote nothing and once the write succeeded; never after an
            // ambiguous write error, and never when the handler is dropped.
            if let Err(e) = mark_registration_pending(&app_state, &cred_id).await {
                registration_refused(&app_state, new_account.as_ref()).await;
                return Err(e);
            }

            // Atomically consume and re-validate the registration ticket: one
            // ticket buys one account, and concurrent finish_register calls or
            // concurrent start_register session writes cannot resurrect it.
            let ticket = match take_registration_ticket(&app_state, &session).await {
                Ok(ticket) => ticket,
                Err(refusal) => {
                    nothing_written(&app_state, &cred_id, new_account.as_ref()).await;
                    return Err(refusal);
                }
            };

            // Charge the registration budget here, not at attest time. A
            // refusal or a failure here wrote nothing for the account, so the
            // ticket goes back (#193), except past the key's lifetime cap.
            let charged = match app_state
                .db_store
                .reserve_attest_registration(&ticket.key_id)
                .await
            {
                Ok(charged) => charged,
                Err(DynamoDBError::AttestLifetimeCapExceeded) => {
                    warn!(
                        "Registration cap reached for key {} between attest and finish",
                        ticket.key_id
                    );
                    nothing_written(&app_state, &cred_id, new_account.as_ref()).await;
                    return Err(WebauthnError::AttestationRequired(
                        TicketRefusal::RegistrationCap,
                    ));
                }
                Err(DynamoDBError::RateLimited { retry_after }) => {
                    warn!(
                        "Registration budget exhausted for key {} between attest and finish",
                        ticket.key_id
                    );
                    give_back_ticket(&app_state, &session, &ticket).await;
                    nothing_written(&app_state, &cred_id, new_account.as_ref()).await;
                    return Err(WebauthnError::AttestationRequired(
                        TicketRefusal::RateLimited { retry_after },
                    ));
                }
                Err(other) => {
                    give_back_ticket(&app_state, &session, &ticket).await;
                    nothing_written(&app_state, &cred_id, new_account.as_ref()).await;
                    return Err(WebauthnError::DynamoDBOperationError(Box::new(other)));
                }
            };

            // Persist the account/credential atomically in DynamoDB, with the
            // ticket's App Attest key bound to the new account (#195).
            if let Some(did) = new_account_did {
                let binding = ticket.device_binding(user_id, chrono::Utc::now().timestamp());
                match app_state
                    .db_store
                    .create_user_with_credential(
                        user_id,
                        &username,
                        &did,
                        passkey.clone(),
                        binding.as_ref(),
                    )
                    .await
                {
                    Ok(_) => {
                        info!(
                            "Successfully created account and stored credential for user: {}",
                            username
                        );
                        clear_registration_open(&app_state, &user_id).await;
                    }
                    Err(DynamoDBError::LinkConflict) => {
                        // The handle's conditional write refused the whole
                        // transaction: nothing was written.
                        warn!("Registration race lost for handle of {}", username);
                        refund_registration(&app_state, &session, &ticket, &charged).await;
                        nothing_written(&app_state, &cred_id, new_account.as_ref()).await;
                        return Err(WebauthnError::UsernameUnavailable);
                    }
                    Err(e) => {
                        // Ambiguous: the write may still land. The marker
                        // stays until it lapses.
                        error!("Failed to create account with credential: {}", e);
                        return Err(WebauthnError::DynamoDBOperationError(Box::new(e)));
                    }
                }
            } else if authenticated_enrollment {
                match app_state
                    .db_store
                    .add_credential(user_id, passkey.clone())
                    .await
                {
                    Ok(_) => {
                        info!("Successfully stored credential for user: {}", username);
                    }
                    Err(e) => {
                        // Ambiguous: the marker stays until it lapses.
                        error!("Failed to store credential: {}", e);
                        return Err(WebauthnError::DynamoDBOperationError(Box::new(e)));
                    }
                }
            } else {
                // Unauthenticated enrollment into a legacy zero-credential row:
                // enforce `size(credentials) = 0` conditionally in DynamoDB.
                match app_state
                    .db_store
                    .add_credential_if_empty(user_id, passkey.clone())
                    .await
                {
                    Ok(_) => {
                        info!(
                            "Successfully stored initial credential for legacy empty user: {}",
                            username
                        );
                    }
                    Err(DynamoDBError::ConditionalConflict) => {
                        warn!(
                            "Refused unauthenticated passkey append to non-empty account {}",
                            user_id
                        );
                        refund_registration(&app_state, &session, &ticket, &charged).await;
                        nothing_written(&app_state, &cred_id, new_account.as_ref()).await;
                        return Err(WebauthnError::AccountExistsAuthRequired);
                    }
                    Err(e) => {
                        // Ambiguous: the marker stays until it lapses.
                        error!("Failed to store initial credential: {}", e);
                        return Err(WebauthnError::DynamoDBOperationError(Box::new(e)));
                    }
                }
            }

            // The passkey is stored. A name-free sign-in now finds it, and a
            // repeated delivery of this request answers `registered`.
            mark_registration_stored(&app_state, &cred_id).await;

            // From here on the account exists, so no failure may answer as a
            // refusal: it answers 500 `registered` and the client signs in.
            //
            // Generate account token (CWT, ~99-year registration token)
            // SECURITY: Long-lived registration token (~99 years) is intentional.
            // Security relies on WebAuthn passkey validation, not token expiration.
            // The passkey ceremony provides replay protection and strong authentication.

            // Create envelope (signs over a minimal payload for legacy native clients)
            let credential_id = Base64UrlSafeData::from(passkey.cred_id().to_vec());
            let envelope_payload = EnvelopePayload {
                user_unique_id: user_id,
                credential_id,
            };
            let envelope = match AttestationEnvelope::new(envelope_payload, &app_state).await {
                Ok(envelope) => envelope,
                Err(e) => {
                    error!("Registration envelope could not be signed: {e}");
                    return Err(WebauthnError::Registered);
                }
            };

            // The account token carries the same Arkavo custom claims as the
            // auth token: a just-registered client holds only this token and
            // has no reason to call `POST /authenticate`, so without them
            // every KAS rewrap fails with `missing authn idP clientID`.
            //
            // Unlike `finish_authentication` this does NOT fail closed. The
            // credential is already stored, so a hard failure here would hand
            // back no token at all — and `start_register` then demands an
            // `X-Auth-Token` for the now-non-empty credential list, locking
            // the user out. A claims-less account token still works for
            // `POST /authenticate`, which mints a fully-claimed auth token.
            let (arkavo_user, handle, apple_linked) = match app_state
                .db_store
                .get_user_by_id(&user_id)
                .await
            {
                Ok(Some(record)) => {
                    // No `with_moderator`: these claims go only into the
                    // ~99-year registration token (#182), which also strips
                    // the role in `stored_only`.
                    let user = crate::oidc::AuthenticatedUser::webauthn(
                        record.user_id,
                        record.entitlements,
                    );
                    (
                        Some(
                            crate::oidc::registration_user_claims(&app_state, &patreon, &user)
                                .await,
                        ),
                        Some(record.handle),
                        Some(record.apple_linked),
                    )
                }
                Ok(None) => {
                    error!(
                        "User row for {} vanished after credential write; minting account token \
                         without arkavo claims",
                        user_id
                    );
                    (None, None, None)
                }
                Err(e) => {
                    error!(
                        "Failed to read user row for {} after credential write: {}; minting \
                         account token without arkavo claims",
                        user_id, e
                    );
                    (None, None, None)
                }
            };
            // The handle `create_user` stored. Unreadable, it is the one a
            // registration issues, which is what was stored.
            let handle = handle.unwrap_or_else(|| crate::db::handle_for_new_account(&username));

            let token = mint_registration_token(
                &app_state,
                &user_id,
                arkavo_user.as_ref(),
                apple_linked,
                cnf,
            )
            .await
            .map_err(|e| {
                error!(
                    "Registration token for {} not minted after the account write: {}",
                    user_id, e
                );
                WebauthnError::Registered
            })?;

            // did:webvh passport: build (and, with the `webvh` feature + a KMS
            // signer, sign + persist) the DID log for this passkey. Non-fatal —
            // a webvh failure must never break WebAuthn registration.
            crate::webvh::on_passkey_registered(&app_state, &user_id, &username, &handle, &passkey)
                .await;

            // Create response with token in header
            let mut response = Json(envelope).into_response();
            match HeaderValue::from_str(&token) {
                Ok(header_value) => {
                    response.headers_mut().insert("X-Auth-Token", header_value);
                    Ok(response)
                }
                Err(e) => {
                    error!("Failed to create header value from token: {}", e);
                    Err(WebauthnError::Registered)
                }
            }
        }
        Err(error) => {
            error!("WebAuthn registration failed for {}: {:?}", username, error);
            registration_refused(&app_state, new_account.as_ref()).await;
            Err(WebauthnError::WebAuthnError(error.to_string()))
        }
    }
}

/// Query of `GET /authenticate`.
#[derive(Deserialize)]
pub struct AuthenticateQuery {
    /// Limits the ceremony to this account's passkeys. Absent, the ceremony
    /// is name-free: the passkey the person picks names the account.
    pub account: Option<Uuid>,
}

/// The sign-in ceremony a session has open, under [`SESSION_AUTH_STATE_KEY`].
#[derive(Serialize, Deserialize)]
pub(crate) enum PendingAuthentication {
    /// Name-free: the account is unknown until the passkey's user handle
    /// names it at the finish.
    Discoverable {
        state: DiscoverableAuthentication,
        /// The `sub` of a valid `X-Auth-Token` the start carried. The finish
        /// refuses a passkey of any other account.
        inbound_user_id: Option<Uuid>,
    },
    /// Limited to one account's passkeys.
    Account {
        user_id: Uuid,
        state: PasskeyAuthentication,
    },
}

/// Drop the session's open sign-in ceremony, if any.
async fn remove_auth_state(app_state: &AppState, session: &Session) -> Result<(), WebauthnError> {
    if let Ok(Some(id)) = session.get::<String>(SESSION_AUTH_STATE_KEY).await {
        app_state
            .ephemeral_store
            .delete(EPH_NS_AUTH_STATE, &id)
            .await;
    }
    if let Err(err) = session.remove_value(SESSION_AUTH_STATE_KEY).await {
        error!("Failed to remove auth_state from session: {:?}", err);
        return Err(WebauthnError::InvalidSessionState(err));
    }
    Ok(())
}

/// Atomically consume the session's open sign-in ceremony by handle.
async fn take_auth_state(
    app_state: &AppState,
    session: &Session,
    auth_id: &str,
) -> Result<PendingAuthentication, WebauthnError> {
    let _ = session.remove_value(SESSION_AUTH_STATE_KEY).await;
    app_state
        .ephemeral_store
        .take(EPH_NS_AUTH_STATE, auth_id)
        .await
        .map_err(WebauthnError::SessionError)?
        .ok_or(CorruptSession)
}

/// The account named by a sign-in start's optional `X-Auth-Token`.
///
/// Absent, `None`. Present, it must verify: an invalid token refuses the
/// start rather than being ignored, and a legacy JWT is rejected with a CWT
/// error.
fn inbound_account(
    app_state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<Uuid>, WebauthnError> {
    let Some(token_header) = headers.get("X-Auth-Token") else {
        return Ok(None);
    };
    let token_str = token_header
        .to_str()
        .map_err(|_| WebauthnError::InvalidToken)?;
    let claims = verify_inbound_account_token(app_state, token_str)?;
    Ok(Some(
        Uuid::parse_str(&claims.sub).map_err(|_| WebauthnError::UserNotFound)?,
    ))
}

/// `GET /authenticate[?account=<uuid>]`: start a sign-in ceremony.
///
/// Without `account` the ceremony is name-free. The options list no
/// credentials, so the system sheet offers every passkey the device holds for
/// this relying party, and the finish learns the account from the one picked.
///
/// With `account` the ceremony is limited to that account's passkeys, for a
/// client that already knows the account and re-authenticates it. A missing or
/// deleted account answers `UserNotFound`.
pub async fn start_authentication(
    Extension(app_state): Extension<AppState>,
    session: Session,
    Query(query): Query<AuthenticateQuery>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, WebauthnError> {
    info!("Start Authentication");

    remove_auth_state(&app_state, &session).await?;

    let inbound_user_id = inbound_account(&app_state, &headers)?;

    let (rcr, pending) = match query.account {
        None => start_discoverable(&app_state, inbound_user_id)?,
        Some(account) => start_account(&app_state, account, inbound_user_id).await?,
    };
    let auth_id = app_state
        .ephemeral_store
        .insert(
            EPH_NS_AUTH_STATE,
            &pending,
            crate::ephemeral::WEBAUTHN_CEREMONY_TTL_SECONDS,
        )
        .await
        .map_err(WebauthnError::SessionError)?;
    if let Err(err) = session.insert(SESSION_AUTH_STATE_KEY, auth_id).await {
        error!("Failed to insert auth_state into session: {:?}", err);
        return Err(WebauthnError::InvalidSessionState(err));
    }
    Ok(Json(rcr))
}

/// Start a name-free ceremony.
fn start_discoverable(
    app_state: &AppState,
    inbound_user_id: Option<Uuid>,
) -> Result<(RequestChallengeResponse, PendingAuthentication), WebauthnError> {
    match app_state.webauthn.start_discoverable_authentication() {
        Ok((rcr, state)) => Ok((
            rcr,
            PendingAuthentication::Discoverable {
                state,
                inbound_user_id,
            },
        )),
        Err(e) => {
            error!("start_discoverable_authentication -> {:?}", e);
            Err(Unknown)
        }
    }
}

/// Start a ceremony limited to the passkeys of `account`.
async fn start_account(
    app_state: &AppState,
    account: Uuid,
    inbound_user_id: Option<Uuid>,
) -> Result<(RequestChallengeResponse, PendingAuthentication), WebauthnError> {
    // The database is the authority for both the account and its credentials.
    let record = app_state
        .db_store
        .get_user_by_id(&account)
        .await
        .map_err(|e| WebauthnError::DynamoDBOperationError(Box::new(e)))?
        .ok_or(UserNotFound)?;

    // If a token was provided, ensure it belongs to this account.
    if let Some(tid) = inbound_user_id
        && tid != record.user_id
    {
        return Err(UserNotFound);
    }

    if record.credentials.is_empty() {
        return Err(UserHasNoCredentials);
    }

    match app_state
        .webauthn
        .start_passkey_authentication(&record.credentials)
    {
        Ok((rcr, state)) => Ok((
            rcr,
            PendingAuthentication::Account {
                user_id: record.user_id,
                state,
            },
        )),
        Err(e) => {
            error!("start_passkey_authentication -> {:?}", e);
            Err(Unknown)
        }
    }
}

/// `POST /authenticate`: finish the session's sign-in ceremony and mint the
/// auth token.
///
/// The auth token carries the same Arkavo custom claims as the OIDC access
/// token, derived from the same user record by the same helper
/// (`oidc::arkavo_user_claims`) — the OpenTDF platform resolves the caller
/// from `arkavo_account_id` / `arkavo_roles` and refuses a token without them
/// at KAS rewrap. A row that vanished fails closed rather than minting a
/// claims-less token.
///
/// Both arms read the record BEFORE consuming `auth_state`: a transient
/// DynamoDB error must not turn a successful WebAuthn ceremony into a failed
/// login that forces the client through the whole ceremony again. With the
/// state still in the session the client can simply retry this POST. The
/// state is still consumed exactly once per completed ceremony.
pub async fn finish_authentication(
    Extension(app_state): Extension<AppState>,
    Extension(patreon): Extension<crate::patreon::PatreonState>,
    peer: Option<ConnectInfo<std::net::SocketAddr>>,
    session: Session,
    Json(auth): Json<PublicKeyCredential>,
) -> Result<impl IntoResponse, WebauthnError> {
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let auth_id: String = session
        .get(SESSION_AUTH_STATE_KEY)
        .await?
        .ok_or(CorruptSession)?;
    let pending: PendingAuthentication = app_state
        .ephemeral_store
        .peek(EPH_NS_AUTH_STATE, &auth_id)
        .await
        .map_err(WebauthnError::SessionError)?
        .ok_or(CorruptSession)?;

    match pending {
        PendingAuthentication::Discoverable {
            inbound_user_id, ..
        } => {
            finish_discoverable_authentication(
                &app_state,
                &patreon,
                peer_addr,
                &session,
                &auth_id,
                &auth,
                inbound_user_id,
            )
            .await
        }
        PendingAuthentication::Account { user_id, .. } => {
            finish_account_authentication(
                &app_state, &patreon, peer_addr, &session, &auth_id, &auth, user_id,
            )
            .await
        }
    }
}

/// Finish a name-free ceremony. The passkey's user handle names the account.
async fn finish_discoverable_authentication(
    app_state: &AppState,
    patreon: &crate::patreon::PatreonState,
    peer: Option<std::net::SocketAddr>,
    session: &Session,
    auth_id: &str,
    auth: &PublicKeyCredential,
    inbound_user_id: Option<Uuid>,
) -> Result<(StatusCode, Json<AuthResponse>), WebauthnError> {
    let (user_id, cred_id) = match app_state
        .webauthn
        .identify_discoverable_authentication(auth)
    {
        Ok(identified) => identified,
        Err(e) => {
            error!("identify_discoverable_authentication -> {:?}", e);
            let _ = take_auth_state(app_state, session, auth_id).await;
            return Ok(ceremony_failed());
        }
    };

    // The named start refused a token for another account. A name-free start
    // cannot know the account, so the same check happens here.
    if let Some(tid) = inbound_user_id
        && tid != user_id
    {
        warn!(
            "Passkey of {} answered a start authenticated as {}",
            user_id, tid
        );
        let _ = take_auth_state(app_state, session, auth_id).await;
        return Err(WebauthnError::PasskeyAccountMismatch);
    }

    let record = app_state
        .db_store
        .get_user_for_mint(&user_id)
        .await
        .map_err(|e| WebauthnError::DynamoDBOperationError(Box::new(e)))?;

    // Lost-reply recovery (ArkavoKit#109): a passkey not stored yet may be one a
    // registration can still write. Then 503 with the ceremony left open, so
    // the client may post the same assertion again. Otherwise the account is
    // read again: a registration that wrote and removed its marker after the
    // read above is seen now, so the 404 below is final.
    let record = if holds_passkey(record.as_ref(), cred_id) {
        record
    } else {
        match registration_mark(app_state, cred_id).await {
            Ok(Some(RegistrationMark::Writing { retry_after })) => {
                warn!(
                    "Passkey of {} is not stored yet; its registration may still write it",
                    user_id
                );
                return Err(WebauthnError::RegistrationPending { retry_after });
            }
            Err(e) => {
                error!("Pending-registration check for {} failed: {}", user_id, e);
                return Err(WebauthnError::RegistrationPending {
                    retry_after: PENDING_UNREADABLE_RETRY_SECONDS,
                });
            }
            Ok(Some(RegistrationMark::Stored) | None) => {
                let record = app_state
                    .db_store
                    .get_user_for_mint(&user_id)
                    .await
                    .map_err(|e| WebauthnError::DynamoDBOperationError(Box::new(e)))?;
                // A finish that has not put its marker yet (its request still
                // arriving, or not sent) is seen only through the ceremony
                // that issued this user handle.
                if !holds_passkey(record.as_ref(), cred_id) {
                    match registration_open(app_state, &user_id).await {
                        Ok(None) => {}
                        Ok(Some(retry_after)) => {
                            warn!(
                                "Passkey of {} is not stored; a registration for it is open",
                                user_id
                            );
                            return Err(WebauthnError::RegistrationPending { retry_after });
                        }
                        Err(e) => {
                            error!("Open-registration check for {} failed: {}", user_id, e);
                            return Err(WebauthnError::RegistrationPending {
                                retry_after: PENDING_UNREADABLE_RETRY_SECONDS,
                            });
                        }
                    }
                }
                record
            }
        }
    };

    // Atomically consume the ceremony now that DB lookup succeeded; a
    // concurrent POST sharing the same session cookie will see CorruptSession.
    let PendingAuthentication::Discoverable { state, .. } =
        take_auth_state(app_state, session, auth_id).await?
    else {
        return Err(CorruptSession);
    };

    // A passkey can outlive its account (deletion leaves it on the device),
    // and nothing but the record ties a user handle to a credential.
    let Some(record) = record else {
        warn!("Passkey user handle {} names no live account", user_id);
        return Err(WebauthnError::UnknownPasskey);
    };
    if !record
        .credentials
        .iter()
        .any(|c| c.cred_id().as_ref() == cred_id)
    {
        warn!("Passkey is not among the credentials of {}", user_id);
        return Err(WebauthnError::UnknownPasskey);
    }

    let keys: Vec<DiscoverableKey> = record
        .credentials
        .iter()
        .map(DiscoverableKey::from)
        .collect();
    match app_state
        .webauthn
        .finish_discoverable_authentication(auth, state, &keys)
    {
        Ok(auth_result) => {
            log::debug!("Authentication result: {:?}", auth_result);
            signed_in(app_state, patreon, peer, record).await
        }
        Err(e) => {
            error!("finish_discoverable_authentication -> {:?}", e);
            Ok(ceremony_failed())
        }
    }
}

/// Finish a ceremony limited to `user_id`'s passkeys.
///
/// The user handle is optional here, because the start named the account.
/// One that is present must be that account's UUID (WebAuthn §7.2).
/// webauthn-rs checks only the credential id against the start's list, and
/// the user handle is not signed, so this check is the server's own.
async fn finish_account_authentication(
    app_state: &AppState,
    patreon: &crate::patreon::PatreonState,
    peer: Option<std::net::SocketAddr>,
    session: &Session,
    auth_id: &str,
    auth: &PublicKeyCredential,
    user_id: Uuid,
) -> Result<(StatusCode, Json<AuthResponse>), WebauthnError> {
    let record = app_state
        .db_store
        .get_user_for_mint(&user_id)
        .await
        .map_err(|e| WebauthnError::DynamoDBOperationError(Box::new(e)))?;

    let PendingAuthentication::Account { state, .. } =
        take_auth_state(app_state, session, auth_id).await?
    else {
        return Err(CorruptSession);
    };

    let record = record.ok_or(UserNotFound)?;

    if auth
        .get_user_unique_id()
        .is_some_and(|handle| handle != user_id.as_bytes())
    {
        warn!(
            "Assertion for an account-scoped start of {} carries another user handle",
            user_id
        );
        return Ok(ceremony_failed());
    }

    match app_state
        .webauthn
        .finish_passkey_authentication(auth, &state)
    {
        Ok(auth_result) => {
            log::debug!("Authentication result: {:?}", auth_result);
            signed_in(app_state, patreon, peer, record).await
        }
        Err(e) => {
            error!("finish_authentication -> {:?}", e);
            Ok(ceremony_failed())
        }
    }
}

/// Mint the auth token for `record`'s verified ceremony, and reply with it
/// and the account's alias.
async fn signed_in(
    app_state: &AppState,
    patreon: &crate::patreon::PatreonState,
    peer: Option<std::net::SocketAddr>,
    record: crate::db::UserCredentials,
) -> Result<(StatusCode, Json<AuthResponse>), WebauthnError> {
    crate::webvh::refresh_handle_binding(app_state, &record.user_id, &record.handle).await;
    let user = crate::oidc::AuthenticatedUser::person(&record);
    let arkavo_user = crate::oidc::arkavo_user_claims_rechecking(app_state, patreon, &user).await;
    let location = app_state.lookup_location(peer);
    let mut claims = passkey_auth_claims(app_state, &record.user_id, record.apple_linked)
        .with_arkavo_user(&arkavo_user);
    if let Some(loc) = location.as_ref() {
        match crate::facts::store_facts_bundle(
            app_state,
            &record.user_id,
            claims.exp,
            None,
            Some(loc),
        )
        .await
        {
            Ok(Some(facts_id)) => claims = claims.with_arkavo_facts_id(&facts_id),
            Ok(None) => {}
            Err(e) => {
                error!(
                    "Failed to seal location TDF bundle for {}: {e}",
                    record.user_id
                );
                return Err(Unknown);
            }
        }
    }
    // Generate CWT auth token (1-hour, no cnf binding at this point;
    // cnf binding is added in Task 15 once the passkey is retrieved from DB).
    // Age-range facts are per device session and are attached via POST /age-range.
    let bytes = app_state.token_signers.mint_cwt(&claims).await?;
    let token = crate::cwt::encode_for_header(&bytes);
    info!("Authentication successful for user: {}", record.user_id);

    Ok((
        StatusCode::OK,
        Json(AuthResponse {
            token,
            handle: record.username,
        }),
    ))
}

/// The reply to an assertion that fails verification: 400 `{"token": ""}`.
fn ceremony_failed() -> (StatusCode, Json<AuthResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(AuthResponse {
            token: String::new(),
            handle: String::new(),
        }),
    )
}

#[derive(Serialize)]
struct AuthResponse {
    /// Arkavo-issued CWT (base64url-encoded COSE_Sign1 wrapped in CBOR tag 61).
    /// Field name is format-agnostic so clients don't conflate it with a JWT.
    token: String,
    /// The signed-in account's alias. The client cannot learn it from the
    /// token, which carries only the account UUID. Empty, and so left out,
    /// on a failed ceremony. Despite the name this is the **username**, a
    /// changeable label, not the permanent handle (#132); changing the field
    /// or its value needs ArkavoKit, which stores it.
    #[serde(skip_serializing_if = "String::is_empty")]
    handle: String,
}

/// Minimal envelope payload — identifies the user and registered credential
/// but does NOT embed the full Passkey (DB is authoritative for credentials).
#[derive(Serialize, Deserialize, Clone, Debug)]
struct EnvelopePayload {
    user_unique_id: Uuid,
    credential_id: Base64UrlSafeData,
}

#[derive(Serialize, Deserialize)]
struct AttestationEnvelope {
    payload: EnvelopePayload,
    signature: Base64UrlSafeData,
}

impl AttestationEnvelope {
    /// `pem` mode: an ECDSA P-256 signature (DER) over the SHA-256 of the
    /// payload's JSON, by `SIGN_KEY_PATH`'s key. `TOKEN_SIGNER=kms`: the KMS
    /// key's ML-DSA-87 signature (4,627 bytes) over
    /// [`authnz_rs::token_signer::ENVELOPE_CONTEXT`] then that JSON. No key
    /// is published for either, and no client verifies it.
    async fn new(
        entity: EnvelopePayload,
        app_state: &AppState,
    ) -> Result<Self, crate::cwt::CwtError> {
        // EnvelopePayload is `{ user_id: Uuid, public_key: Base64UrlSafeData }`,
        // both of which serialize to JSON unconditionally — this only fails on
        // OOM, which is unrecoverable anyway.
        let payload_bytes =
            serde_json::to_vec(&entity).expect("EnvelopePayload always serializes to JSON");
        let signature = match &app_state.signing_key {
            Some(key) => {
                let message = Sha256::digest(&payload_bytes);
                let signature: Signature<NistP256> = key.sign(&message);
                signature.to_der().as_bytes().to_vec()
            }
            None => {
                app_state
                    .token_signers
                    .sign_envelope(&payload_bytes)
                    .await?
            }
        };
        Ok(Self {
            payload: entity,
            signature: Base64UrlSafeData::from(signature),
        })
    }
}

/// Mint the WebAuthn auth CWT ([`PASSKEY_SESSION_TOKEN_SECONDS`]) for `user_id`.
///
/// `apple_linked` is the account's `UserCredentials::apple_linked`, carried
/// as `arkavo_apple_linked` (see [`passkey_auth_claims`]).
///
/// `arkavo_user` carries the per-user Arkavo custom claims
/// (`arkavo_account_id`, `arkavo_roles`, `arkavo_entitlements`,
/// `arkavo_patreon`) as derived by `oidc::arkavo_user_claims`, the same
/// helper the OIDC access token uses. `POST /authenticate` always passes
/// them; `None` (tests, callers with no record) mints a token with only the
/// registered claims, which the OpenTDF platform will refuse at KAS rewrap.
#[cfg(test)]
pub async fn mint_auth_token(
    app_state: &AppState,
    user_id: &Uuid,
    apple_linked: bool,
    arkavo_user: Option<&crate::cwt::ArkavoUserClaims>,
    cnf: Option<crate::cwt::Cnf>,
) -> Result<String, WebauthnError> {
    mint_auth_token_with_facts_id(app_state, user_id, apple_linked, arkavo_user, cnf, None).await
}

/// Like [`mint_auth_token`], attaching an optional opaque `arkavo_facts_id`
/// referencing an ML-KEM-1024 TDF-CBOR facts bundle. Passkey auth CWTs only.
#[cfg(test)]
pub async fn mint_auth_token_with_facts_id(
    app_state: &AppState,
    user_id: &Uuid,
    apple_linked: bool,
    arkavo_user: Option<&crate::cwt::ArkavoUserClaims>,
    cnf: Option<crate::cwt::Cnf>,
    facts_id: Option<&str>,
) -> Result<String, WebauthnError> {
    let mut claims = passkey_auth_claims(app_state, user_id, apple_linked);
    if let Some(u) = arkavo_user {
        claims = claims.with_arkavo_user(u);
    }
    if let Some(c) = cnf {
        claims = claims.with_cnf(c);
    }
    if let Some(id) = facts_id {
        claims = claims.with_arkavo_facts_id(id);
    }
    let bytes = app_state.token_signers.mint_cwt(&claims).await?;
    Ok(crate::cwt::encode_for_header(&bytes))
}

/// The registered claims of a passkey auth CWT minted now, shared by
/// [`mint_auth_token`] and the session renewal (#108) so the two stay one
/// shape. Every passkey auth CWT carries `arkavo_apple_linked`, `true` or
/// `false`, never omitted: Creator decides from it whether to offer
/// "Unlink Apple" on a Mac other than the one that linked.
pub(crate) fn passkey_auth_claims(
    app_state: &AppState,
    user_id: &Uuid,
    apple_linked: bool,
) -> crate::cwt::ArkavoClaims {
    let mut claims = crate::cwt::ArkavoClaims::auth(
        &app_state.issuer,
        &user_id.to_string(),
        1,
        app_state.platform_audience.as_deref(),
    )
    // This token is only ever minted by the WebAuthn ceremony, so the idp is
    // fixed. Set it for parity with the OIDC access token, which always
    // carries `idp` — a verifier keying on it must see the same shape from
    // either token.
    .with_idp(IDP_WEBAUTHN)
    .with_arkavo_apple_linked(apple_linked);
    claims.exp = claims.iat + PASSKEY_SESSION_TOKEN_SECONDS;
    claims
}

/// Mint the ~99-year WebAuthn account CWT for `user_id`.
///
/// `arkavo_user` carries the same per-user Arkavo custom claims as
/// [`mint_auth_token`]. A just-registered client holds *only* this token and
/// has no reason to run `POST /authenticate`, so omitting the claims here
/// would make every KAS rewrap fail with `missing authn idP clientID` until
/// the user happened to re-authenticate. `POST /register` always passes them;
/// `None` (tests) mints registered-claims-only.
///
/// Derived entitlements (the creator-publishing entitlement, #91) are
/// dropped here, whatever the caller passes: they are granted only while a
/// membership holds, and this token lives ~99 years. `finish_register` also
/// runs when an existing account adds a passkey, so a qualifying user does
/// reach this function.
///
/// `apple_linked` (the account's `UserCredentials::apple_linked`, read with
/// the claims) is carried as `arkavo_apple_linked`, as on the auth token: a
/// passkey added on another Mac yields this token. It holds at mint; a
/// client takes the current value from its latest auth token. `None` only
/// where `arkavo_user` is `None` too (the row could not be read).
pub async fn mint_registration_token(
    app_state: &AppState,
    user_id: &Uuid,
    arkavo_user: Option<&crate::cwt::ArkavoUserClaims>,
    apple_linked: Option<bool>,
    cnf: crate::cwt::Cnf,
) -> Result<String, WebauthnError> {
    let mut claims = crate::cwt::ArkavoClaims::registration(
        &app_state.issuer,
        &user_id.to_string(),
        REGISTRATION_TOKEN_WEEKS,
    )
    .with_idp(IDP_WEBAUTHN)
    .with_cnf(cnf);
    if let Some(u) = arkavo_user {
        claims = claims.with_arkavo_user(&u.stored_only());
    }
    if let Some(linked) = apple_linked {
        claims = claims.with_arkavo_apple_linked(linked);
    }
    let bytes = app_state.token_signers.mint_cwt(&claims).await?;
    Ok(crate::cwt::encode_for_header(&bytes))
}

/// The caller of an `X-Auth-Token` request, once its account is known to
/// exist.
pub(crate) struct AuthenticatedAccount {
    pub user_id: Uuid,
    /// Whether the presented token itself carries
    /// [`crate::constants::ENTITLEMENT_CREATOR_PUBLISH`]. A token minted
    /// before a purchase does not, which tells a client to sign in again.
    pub token_can_publish: bool,
}

/// Authenticate a request by its passkey auth CWT in `X-Auth-Token` (never
/// the registration CWT, [`verify_passkey_sign_in`]) and check the account
/// behind it still exists: the CWT outlives a deleted account (#88). Any
/// token failure (missing, unreadable, expired or forged, or a `sub` that is
/// not a UUID) and a deleted account are a 401, which tells a client to sign
/// in again. A failed account lookup is a 500 (logged): the caller's sign-in
/// is not at fault, and it never gets in on an unchecked account.
pub(crate) async fn authenticated_live_account(
    app_state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedAccount, StatusCode> {
    let token = headers
        .get("X-Auth-Token")
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let claims = verify_passkey_sign_in(app_state, token).map_err(|e| {
        warn!("X-Auth-Token rejected: {e}");
        StatusCode::UNAUTHORIZED
    })?;
    let user_id = Uuid::parse_str(&claims.sub).map_err(|_| StatusCode::UNAUTHORIZED)?;
    match app_state.db_store.is_account_live(&user_id).await {
        Ok(true) => {}
        Ok(false) => return Err(StatusCode::UNAUTHORIZED),
        Err(e) => {
            error!("Account lookup for an authenticated request failed: {e}");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    let token_can_publish = claims
        .custom
        .arkavo_entitlements
        .as_ref()
        .is_some_and(|ents| {
            ents.iter()
                .any(|e| e == crate::constants::ENTITLEMENT_CREATOR_PUBLISH)
        });
    Ok(AuthenticatedAccount {
        user_id,
        token_can_publish,
    })
}

/// [`verify_inbound_account_token`] for a route that needs a signed-in
/// person: only the CWT of `POST /authenticate` or `POST /session/refresh`
/// passes. The registration CWT has the same audience and lasts ~99 years, so
/// a leaked one would be a sign-in for life; it opens a session within 300 s
/// of the registration (`session::open_session`), and nothing else.
pub(crate) fn verify_passkey_sign_in(
    app_state: &AppState,
    token: &str,
) -> Result<crate::cwt::ArkavoClaims, WebauthnError> {
    let claims = verify_inbound_account_token(app_state, token)?;
    if crate::oidc::webauthn_auth_time(&claims).is_none() {
        return Err(WebauthnError::InvalidToken);
    }
    Ok(claims)
}

/// An `aud` `arkavo` CWT of this server: a passkey auth CWT **or** the
/// ~99-year registration CWT. A route that acts for a signed-in person uses
/// [`verify_passkey_sign_in`].
pub fn verify_inbound_account_token(
    app_state: &AppState,
    token: &str,
) -> Result<crate::cwt::ArkavoClaims, WebauthnError> {
    let bytes = crate::cwt::decode_from_header(token)?;
    let opts = crate::cwt::VerifyOptions {
        expected_iss: Some(&app_state.issuer),
        expected_aud: Some("arkavo"),
        now: chrono::Utc::now().timestamp(),
        skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
    };
    Ok(crate::cwt::verify(&bytes, &app_state.cwt_keys, &opts)?)
}

#[derive(Error, Debug)]
pub enum WebauthnError {
    #[error("unknown webauthn error")]
    Unknown,
    #[error("Corrupt Session")]
    CorruptSession,
    #[error("User Not Found")]
    UserNotFound,
    #[error("User Has No Credentials")]
    UserHasNoCredentials,
    #[error("Deserializing Session failed: {0}")]
    InvalidSessionState(#[from] tower_sessions::session::Error),
    #[error("Invalid token")]
    InvalidToken,
    #[error("DynamoDB operation failed: {0}")]
    DynamoDBOperationError(#[from] Box<crate::db::DynamoDBError>),
    #[error("Invalid username format")]
    InvalidHandle,
    #[allow(dead_code)]
    #[error("Failed to create user: {0}")]
    UserCreationFailed(String),
    #[error("WebAuthn operation failed: {0}")]
    WebAuthnError(String),
    #[error("Session operation failed: {0}")]
    SessionError(String),
    #[error("Invalid DID format: {0}")]
    InvalidDID(String),
    #[error("CWT error: {0}")]
    Cwt(#[from] crate::cwt::CwtError),
    #[error("account exists; adding a passkey requires authentication")]
    AccountExistsAuthRequired,
    #[error("invalid username: {0}")]
    InvalidUsername(String),
    #[error("username is reserved for federated identities")]
    ReservedUsername,
    /// The operator reserves the name (`reserved_names`): 403, a body
    /// containing "reserved", which clients show as an unavailable name.
    #[error("username is reserved")]
    ReservedName,
    /// The username's handle was issued before (#132): to a deleted
    /// account, whose handle is retired, to another account, or as a legacy
    /// seed. A handle is never issued twice, and a new account's handle is
    /// its username's.
    #[error("username is not available")]
    UsernameUnavailable,
    #[error("authentication is too old; re-authenticate to add a passkey")]
    StaleAuthentication,
    /// No spendable App Attest registration ticket (403, JSON with a code;
    /// #193). Its [`TicketRefusal`] tells the client whether to run the
    /// preflight again, wait, or make a new key.
    #[error("device attestation required before registration")]
    AttestationRequired(TicketRefusal),
    /// A name-free sign-in's passkey names no live account (a deleted
    /// account's passkey stays on the device), or the account it names does
    /// not hold that credential.
    #[error("Unknown Passkey")]
    UnknownPasskey,
    /// A name-free sign-in started with a valid `X-Auth-Token` was answered
    /// by a passkey of another account.
    #[error("Passkey belongs to another account")]
    PasskeyAccountMismatch,
    /// A name-free sign-in's passkey is not stored, and a registration of it
    /// may still write it (ArkavoKit#109): 503 JSON with `Retry-After`. The ceremony
    /// stays open. Never a 404, on which clients remove the passkey.
    #[error("a registration of this passkey may still complete")]
    RegistrationPending { retry_after: i64 },
    /// `POST /register` stored the passkey, then could not answer with the
    /// account token (ArkavoKit#109): 500 JSON `registered`. The client signs in.
    #[error("account created; sign in")]
    Registered,
}

/// The `message` of a 503 `registration_pending`.
const REGISTRATION_PENDING_MESSAGE: &str = "A registration of this passkey may still complete; \
     post the same assertion again, or sign in again, after Retry-After seconds";

/// 503: the outcome is not known yet, and will be within `retry_after`.
/// Every such answer is built here, so each carries `Retry-After` as integer
/// seconds within the bounds.
fn registration_pending_response(retry_after: i64) -> Response {
    let body = serde_json::json!({
        "error": "registration_pending",
        "message": REGISTRATION_PENDING_MESSAGE,
    });
    let mut response = (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response();
    let retry_after = retry_after.clamp(
        REGISTRATION_PENDING_MIN_RETRY_SECONDS,
        REGISTRATION_PENDING_MAX_RETRY_SECONDS,
    );
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from(retry_after),
    );
    response
}

/// 500, but the account exists: the only `POST /register` failure after the
/// write that identity answers itself.
fn registered_response() -> Response {
    let body = serde_json::json!({
        "error": "registered",
        "message": "Account created; sign in",
    });
    (StatusCode::INTERNAL_SERVER_ERROR, Json(body)).into_response()
}

/// Why a registration found no spendable App Attest ticket (#193).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketRefusal {
    /// The session names no ticket: no preflight, a lost cookie, or a
    /// restart (the cookie session store is in memory).
    Missing,
    /// The session's ticket has lapsed or was spent.
    Expired,
    /// The attested key reached its lifetime registration cap. Permanent for
    /// that key: no delay helps, so no `Retry-After`.
    RegistrationCap,
    /// The attested key's registrations for the window are used.
    RateLimited { retry_after: i64 },
}

impl TicketRefusal {
    /// The `error` code of the 403 body. None contains "reserved": clients
    /// read a 403 naming it as a reserved username.
    pub fn code(self) -> &'static str {
        match self {
            TicketRefusal::Missing => "ticket_missing",
            TicketRefusal::Expired => "ticket_expired",
            TicketRefusal::RegistrationCap => "attest_registration_cap",
            TicketRefusal::RateLimited { .. } => "attest_rate_limited",
        }
    }
}

/// The text of every [`WebauthnError::AttestationRequired`] body's `message`.
const ATTESTATION_REQUIRED_MESSAGE: &str = "Device attestation required: call GET \
     /device-check/register-challenge then POST /device-check/register-attest before registering";

/// 403, not 401: no credential the caller could present on this request
/// would change the answer. The remedy is the preflight (or, past the cap, a
/// new key), not a token.
fn attestation_required_response(refusal: TicketRefusal) -> Response {
    let body = serde_json::json!({
        "error": refusal.code(),
        "message": ATTESTATION_REQUIRED_MESSAGE,
    });
    let mut response = (StatusCode::FORBIDDEN, Json(body)).into_response();
    if let TicketRefusal::RateLimited { retry_after } = refusal
        && let Ok(value) = HeaderValue::from_str(&retry_after.max(1).to_string())
    {
        response
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, value);
    }
    response
}

impl IntoResponse for WebauthnError {
    fn into_response(self) -> Response {
        if matches!(
            self,
            WebauthnError::Cwt(crate::cwt::CwtError::SignerUnavailable)
        ) {
            return crate::edge::signer_unavailable(Json(serde_json::json!({
                "error": "signing_unavailable",
                "message": "The token could not be signed; try again shortly",
            })));
        }
        let (status, body) = match self {
            CorruptSession => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Corrupt Session".to_string(),
            ),
            UserNotFound => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "User Not Found".to_string(),
            ),
            Unknown => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unknown Error".to_string(),
            ),
            UserHasNoCredentials => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "User Has No Credentials".to_string(),
            ),
            InvalidSessionState(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Deserializing Session failed".to_string(),
            ),
            WebauthnError::InvalidToken => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Invalid token".to_string(),
            ),
            WebauthnError::DynamoDBOperationError(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                match *err {
                    DynamoDBError::TableNotExists(table) => {
                        format!("Service setup incomplete: {} table not configured", table)
                    }
                    // The details are for the log, never for the caller.
                    err => {
                        error!("Database operation failed: {err}");
                        "Database operation failed".to_string()
                    }
                },
            ),
            // A client fault (#193): 400, the text unchanged.
            WebauthnError::InvalidHandle => (
                StatusCode::BAD_REQUEST,
                "Handle must start with the username".to_string(),
            ),
            WebauthnError::UserCreationFailed(reason) => (StatusCode::INTERNAL_SERVER_ERROR, {
                error!("Failed to create user: {reason}");
                "Failed to create user".to_string()
            }),
            WebauthnError::WebAuthnError(err) => (
                StatusCode::BAD_REQUEST,
                format!("WebAuthn operation failed: {}", err),
            ),
            WebauthnError::SessionError(err) => (StatusCode::INTERNAL_SERVER_ERROR, {
                error!("Session operation failed: {err}");
                "Session operation failed".to_string()
            }),
            // A client fault (#193): 400, the text unchanged.
            WebauthnError::InvalidDID(err) => (
                StatusCode::BAD_REQUEST,
                format!("Invalid DID format: {}", err),
            ),
            WebauthnError::Cwt(err) => (StatusCode::UNAUTHORIZED, format!("CWT error: {}", err)),
            WebauthnError::AccountExistsAuthRequired => (
                StatusCode::UNAUTHORIZED,
                "Account exists; authenticate (X-Auth-Token) to add a passkey".to_string(),
            ),
            WebauthnError::InvalidUsername(msg) => (
                StatusCode::BAD_REQUEST,
                format!("Invalid username: {}", msg),
            ),
            WebauthnError::ReservedUsername => (
                StatusCode::FORBIDDEN,
                "Username is reserved for federated identities".to_string(),
            ),
            WebauthnError::ReservedName => {
                (StatusCode::FORBIDDEN, "Username is reserved".to_string())
            }
            // 409, not 403: the attestation 403s must stay distinguishable,
            // and nothing the caller presents changes this answer.
            WebauthnError::UsernameUnavailable => (
                StatusCode::CONFLICT,
                "Username is not available".to_string(),
            ),
            WebauthnError::StaleAuthentication => (
                StatusCode::UNAUTHORIZED,
                "Authentication is too old; re-authenticate (POST /authenticate) to add a passkey"
                    .to_string(),
            ),
            WebauthnError::AttestationRequired(refusal) => {
                return attestation_required_response(refusal);
            }
            WebauthnError::RegistrationPending { retry_after } => {
                return registration_pending_response(retry_after);
            }
            WebauthnError::Registered => return registered_response(),
            // 404, distinct from a failed ceremony's 400, so the client can
            // tell the system to drop the passkey. It carries no account data.
            WebauthnError::UnknownPasskey => (StatusCode::NOT_FOUND, "Unknown Passkey".to_string()),
            WebauthnError::PasskeyAccountMismatch => (
                StatusCode::FORBIDDEN,
                "Passkey belongs to another account".to_string(),
            ),
        };
        (status, body).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_charset_allow_list() {
        // Valid ATProto-handle-safe labels
        assert!(is_valid_username("alice"));
        assert!(is_valid_username("alice-bob"));
        assert!(is_valid_username("a1b2c3"));
        assert!(is_valid_username("apple-001234"));
        // Rejects injection / structural hazards that would corrupt the
        // derived did:web id, at:// URI, or handle key
        assert!(!is_valid_username(""));
        assert!(!is_valid_username("-alice"));
        assert!(!is_valid_username("alice-"));
        assert!(!is_valid_username("alice.bob")); // '.' label separator
        assert!(!is_valid_username("a/b")); // path separator
        assert!(!is_valid_username("a:b")); // did method separator
        assert!(!is_valid_username("a#b"));
        assert!(!is_valid_username("alice bob")); // whitespace
        assert!(!is_valid_username("älice")); // non-ascii
        assert!(!is_valid_username("Alice")); // uppercase (ATProto handles are lowercase)
        assert!(!is_valid_username("aliceBob")); // uppercase
        assert!(!is_valid_username(&"a".repeat(64))); // too long
    }

    #[test]
    fn test_reserved_username_namespace_is_rejected() {
        // IdP-provisioned rows (`apple-<sub>` / `google-<sub>`) carry zero
        // WebAuthn credentials, so registering into their namespace would hit
        // the zero-credential exemption in `start_register` and graft a passkey
        // onto a federated account.
        assert!(is_reserved_username("google-110248495921238986420"));
        assert!(is_reserved_username("apple-000123"));
        assert!(is_reserved_username("google-"));

        // Google subs are all-digits, so they clear the DNS-label validator —
        // which is exactly why the prefix check has to exist.
        assert!(is_valid_username("google-110248495921238986420"));

        // Ordinary usernames are untouched, including ones that merely
        // contain (but do not start with) a reserved word.
        assert!(!is_reserved_username("alice"));
        assert!(!is_reserved_username("googler"));
        assert!(!is_reserved_username("not-google-me"));
        assert!(!is_reserved_username("apple"));
    }

    #[test]
    fn test_enrollment_requires_a_freshly_minted_token() {
        let now = 1_700_000_000i64;

        // Just minted, and anywhere inside the window.
        assert!(is_fresh_enough_to_enroll(now, now));
        assert!(is_fresh_enough_to_enroll(
            now - ENROLLMENT_TOKEN_MAX_AGE_SECONDS,
            now
        ));

        // One second past the window, and the case that motivates the check:
        // a ~99-year registration token issued long ago is still *valid* but
        // is not proof of current control.
        assert!(!is_fresh_enough_to_enroll(
            now - ENROLLMENT_TOKEN_MAX_AGE_SECONDS - 1,
            now
        ));
        assert!(!is_fresh_enough_to_enroll(now - 86_400, now));

        // Clock skew is tolerated to the same bound `cwt::verify` uses; a
        // token dated further into the future is not treated as fresh.
        assert!(is_fresh_enough_to_enroll(
            now + crate::cwt::DEFAULT_SKEW_SECS,
            now
        ));
        assert!(!is_fresh_enough_to_enroll(
            now + crate::cwt::DEFAULT_SKEW_SECS + 1,
            now
        ));
    }

    #[test]
    fn test_stale_authentication_error_is_unauthorized() {
        let response = WebauthnError::StaleAuthentication.into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_reserved_username_error_is_forbidden() {
        let response = WebauthnError::ReservedUsername.into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn an_issued_handle_is_a_conflict() {
        let response = WebauthnError::UsernameUnavailable.into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn test_did_validation_logic() {
        // Valid DID formats
        assert!("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".starts_with("did:key:"));
        assert!("did:key:abc123".starts_with("did:key:"));

        // Invalid DID formats
        assert!(!"did:web:example.com".starts_with("did:key:"));
        assert!(!"key:z6Mk...".starts_with("did:key:"));
        assert!(!"did:".starts_with("did:key:"));
        assert!(!"".starts_with("did:key:"));
    }

    #[test]
    fn test_handle_username_validation() {
        let username = "alice";
        let valid_handle = "alice.arkavo.social";
        let invalid_handle = "bob.arkavo.social";

        assert!(valid_handle.starts_with(username));
        assert!(!invalid_handle.starts_with(username));
    }

    #[test]
    fn test_token_expiration_constants() {
        use crate::constants::{
            AUTH_TOKEN_HOURS, ENROLLMENT_TOKEN_MAX_AGE_SECONDS, REGISTRATION_TOKEN_WEEKS,
        };

        // Verify registration token is long-lived (~99 years = ~5148 weeks)
        assert_eq!(REGISTRATION_TOKEN_WEEKS, 5148);

        // Verify auth token is short-lived (1 hour)
        assert_eq!(AUTH_TOKEN_HOURS, 1);

        // Enrollment freshness must stay well under the auth token lifetime,
        // otherwise a token that merely hasn't expired would pass for fresh
        // proof of control.
        // The stricter-than-auth-lifetime relationship is asserted at compile
        // time next to `is_fresh_enough_to_enroll`.
        assert_eq!(ENROLLMENT_TOKEN_MAX_AGE_SECONDS, 300);
    }

    #[test]
    fn test_webauthn_error_responses() {
        let errors = vec![
            WebauthnError::CorruptSession,
            WebauthnError::UserNotFound,
            WebauthnError::UserHasNoCredentials,
            WebauthnError::InvalidToken,
        ];

        for error in errors {
            let response = error.into_response();
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        // Client faults (#193): 400, the text unchanged.
        for error in [
            WebauthnError::InvalidHandle,
            WebauthnError::InvalidDID("test".to_string()),
        ] {
            assert_eq!(error.into_response().status(), StatusCode::BAD_REQUEST);
        }
    }

    /// ArkavoKit#109: the lost-reply answers are JSON with a code, the 503 carries
    /// `Retry-After`, and neither is the 404 on which clients remove a
    /// passkey.
    #[tokio::test]
    async fn lost_reply_answers_are_json_with_a_code() {
        let json = |response: Response| async move {
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        };
        let pending = WebauthnError::RegistrationPending { retry_after: 42 }.into_response();
        assert_eq!(pending.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(pending.headers()[axum::http::header::RETRY_AFTER], "42");
        assert_eq!(json(pending).await["error"], "registration_pending");

        let registered = WebauthnError::Registered.into_response();
        assert_eq!(registered.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            json(registered).await,
            serde_json::json!({"error": "registered", "message": "Account created; sign in"})
        );
    }

    /// Clients read `Retry-After` as integer seconds only (a date or a
    /// missing header is a fixed default), and take a later 404 as final
    /// after it: every 503 `registration_pending` carries one, 5 to 90.
    #[test]
    fn every_registration_pending_answer_carries_integer_seconds_in_bounds() {
        for asked in [i64::MIN, -1, 0, 1, 4, 5, 42, 90, 91, 690, i64::MAX] {
            let response =
                WebauthnError::RegistrationPending { retry_after: asked }.into_response();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let header = response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .unwrap_or_else(|| panic!("no Retry-After for {asked}"))
                .to_str()
                .unwrap();
            assert!(header.bytes().all(|b| b.is_ascii_digit()), "{header}");
            let seconds: i64 = header.parse().unwrap();
            assert!(
                (REGISTRATION_PENDING_MIN_RETRY_SECONDS..=REGISTRATION_PENDING_MAX_RETRY_SECONDS)
                    .contains(&seconds),
                "{asked} gave {seconds}"
            );
        }
    }

    /// The time left until a write can no longer land, at least 5 s and at
    /// most the settle time.
    #[test]
    fn retry_after_is_the_time_left_within_bounds() {
        let now = 1_800_000_000;
        assert_eq!(retry_after_until(now + REGISTRATION_OPEN_SECONDS, now), 90);
        assert_eq!(retry_after_until(now + 90, now), 90);
        assert_eq!(retry_after_until(now + 20, now), 20);
        assert_eq!(retry_after_until(now + 2, now), 5);
        assert_eq!(retry_after_until(now - 10, now), 5);
    }

    /// An open-registration mark answers the time until it lapses, capped at
    /// the settle time, until the new account's write removes it.
    #[tokio::test]
    async fn an_open_registration_mark_answers_its_time_left() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "fake_access_key");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake_secret_key");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let (user, other) = (Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(registration_open(&app_state, &user).await, Ok(None));
        mark_registration_open(&app_state, &user).await.unwrap();
        assert_eq!(
            registration_open(&app_state, &user).await,
            Ok(Some(REGISTRATION_PENDING_MAX_RETRY_SECONDS))
        );
        assert_eq!(registration_open(&app_state, &other).await, Ok(None));
        clear_registration_open(&app_state, &user).await;
        assert_eq!(registration_open(&app_state, &user).await, Ok(None));
    }

    /// The marker answers until cleared, with a `Retry-After` within the
    /// settle time; keyed by the credential, so another passkey has none.
    #[tokio::test]
    async fn a_pending_registration_marker_is_per_credential() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "fake_access_key");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake_secret_key");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let (cred, other) = (b"credential-one".as_slice(), b"credential-two".as_slice());
        assert_eq!(registration_mark(&app_state, cred).await, Ok(None));
        mark_registration_pending(&app_state, cred).await.unwrap();
        let Ok(Some(RegistrationMark::Writing { retry_after })) =
            registration_mark(&app_state, cred).await
        else {
            panic!("marked as writing");
        };
        assert!(
            (REGISTRATION_PENDING_MIN_RETRY_SECONDS..=REGISTRATION_PENDING_MAX_RETRY_SECONDS)
                .contains(&retry_after)
        );
        assert_eq!(registration_mark(&app_state, other).await, Ok(None));
        mark_registration_stored(&app_state, cred).await;
        assert_eq!(
            registration_mark(&app_state, cred).await,
            Ok(Some(RegistrationMark::Stored))
        );
        clear_registration_pending(&app_state, cred).await;
        assert_eq!(registration_mark(&app_state, cred).await, Ok(None));
    }

    #[tokio::test]
    async fn auth_token_is_cose_sign1() {
        use coset::CborSerializable;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "fake_access_key");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake_secret_key");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let user_id = uuid::Uuid::new_v4();
        let token = mint_auth_token(&app_state, &user_id, false, None, None)
            .await
            .expect("mint");
        let raw = crate::cwt::decode_from_header(&token).expect("decode header");
        let inner = crate::cwt::strip_cwt_tag(&raw).expect("CWT tag");
        let sign1 = coset::CoseSign1::from_slice(inner).expect("parse COSE_Sign1");
        assert_eq!(
            sign1.protected.header.alg,
            Some(coset::Algorithm::Assigned(coset::iana::Algorithm::ES256))
        );
    }

    /// The algorithms the registration options offer, in order. The list is
    /// the WebAuthn library's default, not ours, and it is wider than what
    /// `finish_register` stores (`credential_key::REGISTRATION_ACCEPTS`,
    /// ES256): an authenticator that picks RS256 makes a passkey the finish
    /// then refuses. A library upgrade that changes the list fails here.
    /// 0.6 puts ES384 first, which an authenticator that supports it would
    /// pick, and every such registration would be refused.
    #[test]
    fn the_registration_options_offer_es256_then_rs256() {
        let webauthn = webauthn_rs::WebauthnBuilder::new(
            crate::constants::WEBAUTHN_RP_ID,
            &url::Url::parse(crate::constants::WEBAUTHN_RP_ORIGIN).unwrap(),
        )
        .unwrap()
        .build()
        .unwrap();
        let (options, _state) = webauthn
            .start_passkey_registration(uuid::Uuid::new_v4(), "name", "name", None)
            .expect("start");
        let options = serde_json::to_value(&options).unwrap();
        let offered: Vec<i64> = options["publicKey"]["pubKeyCredParams"]
            .as_array()
            .expect("pubKeyCredParams")
            .iter()
            .map(|p| p["alg"].as_i64().expect("alg"))
            .collect();
        assert_eq!(offered, vec![-7, -257]);
    }

    #[tokio::test]
    async fn registration_token_is_cose_sign1_with_cnf() {
        use coset::CborSerializable;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }

        let app_state = crate::test_helpers::build_test_app_state().await;
        let user_id = uuid::Uuid::new_v4();

        // Build a sample Cnf (cose_key + kid)
        let scalar = p256::FieldBytes::from([0x77u8; 32]);
        let secret = p256::SecretKey::from_bytes(&scalar).expect("scalar");
        let vk: p256::ecdsa::VerifyingKey = *p256::ecdsa::SigningKey::from(&secret).verifying_key();
        let cose_key = crate::cwt::cose_key_from_p256_verifying_key(&vk, b"cred-1");
        let cnf = crate::cwt::Cnf {
            cose_key,
            kid: b"cred-1".to_vec(),
        };

        let token = mint_registration_token(&app_state, &user_id, None, None, cnf)
            .await
            .expect("mint");
        let raw = crate::cwt::decode_from_header(&token).unwrap();
        let inner = crate::cwt::strip_cwt_tag(&raw).expect("CWT tag");
        let sign1 = coset::CoseSign1::from_slice(inner).unwrap();
        let payload = sign1.payload.unwrap();
        let claims = crate::cwt::claims_from_cbor(&payload).unwrap();
        assert!(claims.cnf.is_some());

        // Registration tokens have very long exp (~99 years).
        let now = chrono::Utc::now().timestamp();
        let years_50 = 50 * 365 * 24 * 3600;
        assert!(claims.exp - now > years_50);
    }

    #[tokio::test]
    async fn inbound_legacy_jwt_rejected_in_start_authentication_decode() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }

        let app_state = crate::test_helpers::build_test_app_state().await;

        // Construct a legacy JWT (will be rejected since we now require CWT).
        let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        #[derive(serde::Serialize)]
        struct LegacyClaims {
            sub: String,
            exp: usize,
        }
        let claims = LegacyClaims {
            sub: uuid::Uuid::new_v4().to_string(),
            exp: (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp() as usize,
        };
        let jwt = jsonwebtoken::encode(&header, &claims, &app_state.encoding_key).unwrap();

        // The inbound parser should reject JWT-format tokens (not valid base64url COSE_Sign1).
        let result = verify_inbound_account_token(&app_state, &jwt);
        assert!(
            matches!(result, Err(WebauthnError::Cwt(_))),
            "got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn inbound_cwt_accepted_in_start_authentication_decode() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }

        let app_state = crate::test_helpers::build_test_app_state().await;
        let user_id = uuid::Uuid::new_v4();
        let token = mint_auth_token(&app_state, &user_id, false, None, None)
            .await
            .expect("mint");
        let claims = verify_inbound_account_token(&app_state, &token).expect("verify");
        assert_eq!(claims.sub, user_id.to_string());
    }

    fn decode_claims(token: &str) -> crate::cwt::ArkavoClaims {
        use coset::CborSerializable;
        let raw = crate::cwt::decode_from_header(token).expect("decode header");
        let inner = crate::cwt::strip_cwt_tag(&raw).expect("CWT tag");
        let sign1 = coset::CoseSign1::from_slice(inner).expect("parse COSE_Sign1");
        crate::cwt::claims_from_cbor(sign1.payload.as_ref().expect("payload")).expect("claims")
    }

    fn sample_patreon() -> crate::cwt::ArkavoPatreon {
        crate::cwt::ArkavoPatreon {
            role: "consumer".into(),
            patreon_user_id: "patreon-user-42".into(),
            campaign_id: None,
            memberships: vec![crate::cwt::ArkavoPatreonMembership {
                creator_sub: None,
                campaign_name: None,
                campaign_id: "camp-1".into(),
                patron_status: Some("active_patron".into()),
                tier_ids: vec!["tier-gold".into()],
                tier_slugs: vec!["gold".into()],
            }],
            owned_tiers: Default::default(),
            verified_at: 1_700_000_000,
            cache_expires_at: 1_700_000_300,
        }
    }

    /// The WebAuthn auth CWT must carry the same Arkavo custom claims as the
    /// OIDC access token for the same user record. The OpenTDF platform is
    /// configured with `client_id_claim: arkavo_account_id` and
    /// `groups_claim: arkavo_roles`, and its Patreon entity resolver reads
    /// `arkavo_patreon`; a token without them is rejected at every KAS rewrap
    /// ("missing authn idP clientID").
    #[tokio::test]
    async fn auth_token_carries_arkavo_custom_claims_like_the_access_token() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let user_id = uuid::Uuid::new_v4();
        let user = crate::cwt::ArkavoUserClaims {
            account_id: user_id.to_string(),
            roles: vec!["user".into()],
            entitlements: vec![
                "https://arkavo.ai/attr/tdf/value/create".into(),
                "https://arkavo.ai/attr/tdf/value/decrypt".into(),
            ],
            derived_entitlements: vec![
                crate::constants::creator_entitlement(&user_id),
                crate::constants::ENTITLEMENT_CREATOR_PUBLISH.into(),
            ],
            patreon: Some(sample_patreon()),
        };

        let auth = decode_claims(
            &mint_auth_token(&app_state, &user_id, false, Some(&user), None)
                .await
                .expect("mint auth"),
        );
        let access = decode_claims(
            &crate::oidc::mint_access_token(
                &app_state,
                &format!("arkavo:{}", user_id),
                "opentdf",
                Some(crate::oidc::AccessTokenExtras {
                    idp: "webauthn".into(),
                    arkavo_user: Some(user.clone()),
                    ..Default::default()
                }),
                None,
            )
            .await
            .expect("mint access"),
        );

        assert_eq!(auth.sub, user_id.to_string());
        assert_eq!(
            auth.custom.arkavo_account_id.as_deref(),
            Some(user_id.to_string().as_str())
        );
        assert!(auth.custom.arkavo_roles.is_some());
        assert!(auth.custom.arkavo_entitlements.is_some());
        // #117: the auth CWT and the access token both carry the account's
        // own creator value.
        let own = crate::constants::creator_entitlement(&user_id);
        for token in [&auth, &access] {
            let ents = token.custom.arkavo_entitlements.as_ref().unwrap();
            assert_eq!(ents.iter().filter(|e| **e == own).count(), 1);
        }
        assert!(auth.custom.arkavo_patreon.is_some());
        assert_eq!(
            auth.custom.arkavo_account_id,
            access.custom.arkavo_account_id
        );
        assert_eq!(auth.custom.arkavo_roles, access.custom.arkavo_roles);
        assert_eq!(
            auth.custom.arkavo_entitlements,
            access.custom.arkavo_entitlements
        );
        assert_eq!(auth.custom.arkavo_patreon, access.custom.arkavo_patreon);
        // The derived creator-publishing entitlement (#91) rides both
        // short-lived tokens, after the stored list.
        assert_eq!(
            auth.custom
                .arkavo_entitlements
                .as_ref()
                .and_then(|e| e.last()),
            Some(&crate::constants::ENTITLEMENT_CREATOR_PUBLISH.to_string())
        );
        // `idp` too — the access token always carries it, so a verifier that
        // keys on it must see the same value from the auth token.
        assert_eq!(auth.custom.idp.as_deref(), Some(IDP_WEBAUTHN));
        assert_eq!(auth.custom.idp, access.custom.idp);

        // Registered claims are untouched: still the 1-hour "arkavo" auth token.
        assert_eq!(auth.aud, crate::cwt::Audience::Single("arkavo".into()));
        assert_eq!(auth.exp - auth.iat, PASSKEY_SESSION_TOKEN_SECONDS);
        assert!(auth.cnf.is_none());
    }

    /// The ~99-year account token minted by `POST /register` must carry the
    /// same claims. A just-registered client holds only this token and has no
    /// reason to call `POST /authenticate`, so without them every KAS rewrap
    /// fails with "missing authn idP clientID".
    #[tokio::test]
    async fn registration_token_carries_arkavo_custom_claims() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let user_id = uuid::Uuid::new_v4();
        let cnf = crate::cwt::cnf_from_ed25519(&[9u8; 32], b"kid");
        let user = crate::cwt::ArkavoUserClaims {
            account_id: user_id.to_string(),
            // A moderator adding a passkey: the ~99-year token never carries
            // the role (#182).
            roles: vec!["user".into(), crate::constants::ROLE_MODERATOR.into()],
            entitlements: vec!["https://arkavo.ai/attr/tdf/value/decrypt".into()],
            // A qualifying user adding a passkey reaches this mint with the
            // derived publishing entitlement and its own creator value
            // (#117); the ~99-year token must drop both.
            derived_entitlements: vec![
                crate::constants::ENTITLEMENT_CREATOR_PUBLISH.into(),
                crate::constants::creator_entitlement(&user_id),
            ],
            patreon: Some(sample_patreon()),
        };

        let claims = decode_claims(
            &mint_registration_token(&app_state, &user_id, Some(&user), None, cnf)
                .await
                .expect("mint"),
        );
        assert_eq!(
            claims.custom.arkavo_account_id.as_deref(),
            Some(user_id.to_string().as_str())
        );
        assert_eq!(claims.custom.arkavo_roles, Some(vec!["user".to_string()]));
        assert_eq!(
            claims.custom.arkavo_entitlements,
            Some(vec!["https://arkavo.ai/attr/tdf/value/decrypt".to_string()])
        );
        assert_eq!(claims.custom.arkavo_patreon, Some(sample_patreon()));
        assert_eq!(claims.custom.idp.as_deref(), Some(IDP_WEBAUTHN));

        // Registered claims are untouched: still the long-lived "arkavo" token.
        assert_eq!(claims.aud, crate::cwt::Audience::Single("arkavo".into()));
        assert!(claims.cnf.is_some());
        let years_50 = 50 * 365 * 24 * 3600;
        assert!(claims.exp - chrono::Utc::now().timestamp() > years_50);
    }

    /// Callers without a user record (tests, diagnostics) still get the bare
    /// token, so the Arkavo custom claims are simply absent.
    #[tokio::test]
    async fn auth_token_without_user_record_omits_arkavo_custom_claims() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let user_id = uuid::Uuid::new_v4();
        let claims = decode_claims(
            &mint_auth_token(&app_state, &user_id, false, None, None)
                .await
                .expect("mint"),
        );
        assert!(claims.custom.arkavo_account_id.is_none());
        assert!(claims.custom.arkavo_roles.is_none());
        assert!(claims.custom.arkavo_entitlements.is_none());
        assert!(claims.custom.arkavo_patreon.is_none());
    }

    /// Creator reads `arkavo_apple_linked` from the raw CBOR map: a
    /// top-level text key holding a CBOR boolean, on every passkey auth
    /// token, `false` included.
    #[tokio::test]
    async fn every_auth_token_carries_arkavo_apple_linked_as_a_cbor_bool() {
        use ciborium::value::Value;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let user_id = uuid::Uuid::new_v4();
        for linked in [true, false] {
            let token = mint_auth_token(&app_state, &user_id, linked, None, None)
                .await
                .unwrap();
            assert_eq!(
                crate::test_helpers::raw_claim(&token, "arkavo_apple_linked"),
                Some(Value::Bool(linked))
            );
            assert_eq!(
                decode_claims(&token).custom.arkavo_apple_linked,
                Some(linked)
            );
        }

        let cnf = || crate::cwt::cnf_from_ed25519(&[9u8; 32], b"kid");
        let registration = mint_registration_token(&app_state, &user_id, None, Some(true), cnf())
            .await
            .unwrap();
        assert_eq!(
            crate::test_helpers::raw_claim(&registration, "arkavo_apple_linked"),
            Some(Value::Bool(true))
        );
        // Unread row: no Arkavo claims at all, this one included.
        let bare = mint_registration_token(&app_state, &user_id, None, None, cnf())
            .await
            .unwrap();
        assert_eq!(
            crate::test_helpers::raw_claim(&bare, "arkavo_apple_linked"),
            None
        );
    }

    /// A detached session backed by an empty in-memory store.
    fn empty_session() -> tower_sessions::Session {
        tower_sessions::Session::new(
            None,
            std::sync::Arc::new(tower_sessions::MemoryStore::default()),
            None,
        )
    }

    const ALL_TICKET_REFUSALS: [TicketRefusal; 4] = [
        TicketRefusal::Missing,
        TicketRefusal::Expired,
        TicketRefusal::RegistrationCap,
        TicketRefusal::RateLimited { retry_after: 42 },
    ];

    async fn body_text(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn attestation_required_is_a_forbidden_json_body_with_a_code() {
        // 403, not 401: no token the caller could attach would change this.
        // The code says whether to run the preflight, wait, or make a key.
        for (refusal, code) in ALL_TICKET_REFUSALS.into_iter().zip([
            "ticket_missing",
            "ticket_expired",
            "attest_registration_cap",
            "attest_rate_limited",
        ]) {
            let response = WebauthnError::AttestationRequired(refusal).into_response();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let retry_after = response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .cloned();
            let body: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
            assert_eq!(body["error"], code);
            assert_eq!(body["message"], ATTESTATION_REQUIRED_MESSAGE);
            match refusal {
                TicketRefusal::RateLimited { .. } => {
                    assert_eq!(retry_after.unwrap(), "42");
                }
                // Past the cap no delay helps, so no Retry-After.
                _ => assert!(retry_after.is_none(), "{code}"),
            }
        }
    }

    #[tokio::test]
    async fn only_a_reserved_username_answers_a_403_naming_reserved() {
        // ArkavoKit reads a 403 whose body contains "reserved" as a reserved
        // username, so no ticket refusal may contain the word.
        let reserved = WebauthnError::ReservedUsername.into_response();
        assert_eq!(reserved.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            body_text(reserved).await,
            "Username is reserved for federated identities"
        );
        // A name the operator reserves gets the same reading.
        let by_operator = WebauthnError::ReservedName.into_response();
        assert_eq!(by_operator.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_text(by_operator).await, "Username is reserved");
        for refusal in ALL_TICKET_REFUSALS {
            let body = body_text(WebauthnError::AttestationRequired(refusal).into_response()).await;
            assert!(!body.to_lowercase().contains("reserved"), "{body}");
        }
    }

    #[test]
    fn availability_predicts_the_start() {
        // `name_status` decides Held (a passkey) from Empty (none); the
        // answer depends only on the variant.
        let user = || {
            Box::new(crate::db::UserCredentials {
                user_id: Uuid::new_v4(),
                username: "someone".into(),
                handle: "someone.arkavo.social".into(),
                credentials: vec![],
                did: "did:key:z6Mk".into(),
                entitlements: vec![],
                apple_linked: false,
                moderator: false,
                publishing: None,
            })
        };
        let held = NameStatus::Held(user());
        let cases = [
            (
                NameStatus::Free,
                Availability {
                    available: true,
                    reason: None,
                },
            ),
            (
                NameStatus::Empty(user()),
                Availability {
                    available: true,
                    reason: None,
                },
            ),
            (
                held,
                Availability {
                    available: false,
                    reason: Some("taken"),
                },
            ),
            (
                NameStatus::HandleIssued { retired: false },
                Availability {
                    available: false,
                    reason: Some("taken"),
                },
            ),
            (
                NameStatus::HandleIssued { retired: true },
                Availability {
                    available: false,
                    reason: Some("retired"),
                },
            ),
            (
                NameStatus::Invalid,
                Availability {
                    available: false,
                    reason: Some("invalid"),
                },
            ),
            (
                NameStatus::ReservedByOperator,
                Availability {
                    available: false,
                    reason: Some("reserved"),
                },
            ),
            (
                NameStatus::Reserved,
                Availability {
                    available: false,
                    reason: Some("reserved"),
                },
            ),
        ];
        for (status, expected) in cases {
            assert_eq!(Availability::of(&status), expected);
        }
        assert_eq!(
            serde_json::to_value(Availability {
                available: true,
                reason: None
            })
            .unwrap(),
            serde_json::json!({ "available": true })
        );
    }

    #[test]
    fn an_expired_ticket_does_not_admit() {
        use crate::device_check::{RegistrationTicket, ticket_is_valid};
        let now = 1_800_000_000i64;
        let stale = RegistrationTicket {
            key_id: "k".into(),
            issued_at: now - 600,
            expires_at: now - 300,
            binding: None,
        };
        assert!(!ticket_is_valid(&stale, now));
    }

    #[tokio::test]
    async fn a_session_with_no_ticket_is_refused() {
        let app_state = crate::test_helpers::build_test_app_state().await;
        let session = empty_session();

        let err = require_registration_ticket(&app_state, &session)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            WebauthnError::AttestationRequired(TicketRefusal::Missing)
        ));
    }

    #[tokio::test]
    async fn a_session_holding_an_expired_ticket_is_refused() {
        use crate::device_check::{
            EPH_NS_REG_TICKET, RegistrationTicket, SESSION_REG_TICKET_KEY,
        };
        let app_state = crate::test_helpers::build_test_app_state().await;
        let session = empty_session();

        let now = chrono::Utc::now().timestamp();
        let ticket_id = "expired-ticket-id";
        app_state
            .ephemeral_store
            .put_keyed(
                EPH_NS_REG_TICKET,
                ticket_id,
                &RegistrationTicket {
                    key_id: "spent".into(),
                    issued_at: now - 3600,
                    expires_at: now - 1,
                    binding: None,
                },
                60,
            )
            .await
            .unwrap();
        session
            .insert(SESSION_REG_TICKET_KEY, ticket_id.to_string())
            .await
            .unwrap();

        let err = require_registration_ticket(&app_state, &session)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                WebauthnError::AttestationRequired(TicketRefusal::Expired)
            ),
            "a ceremony must not outlive its ticket"
        );
    }

    #[tokio::test]
    async fn a_valid_ticket_is_returned() {
        use crate::device_check::{
            EPH_NS_REG_TICKET, RegistrationTicket, SESSION_REG_TICKET_KEY,
        };
        let app_state = crate::test_helpers::build_test_app_state().await;
        let session = empty_session();

        let now = chrono::Utc::now().timestamp();
        let ticket_id = "live-ticket-id";
        app_state
            .ephemeral_store
            .put_keyed(
                EPH_NS_REG_TICKET,
                ticket_id,
                &RegistrationTicket {
                    key_id: "live".into(),
                    issued_at: now,
                    expires_at: now + 300,
                    binding: None,
                },
                300,
            )
            .await
            .unwrap();
        session
            .insert(SESSION_REG_TICKET_KEY, ticket_id.to_string())
            .await
            .unwrap();

        let ticket = require_registration_ticket(&app_state, &session)
            .await
            .unwrap();
        assert_eq!(ticket.key_id, "live");
    }
}
