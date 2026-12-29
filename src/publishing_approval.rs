//! The publishing approval: `PUT`/`DELETE`/`GET
//! /admin/users/:id/publishing-approval` and `GET /admin/handles/:handle`.
//!
//! A moderator (or an operator) approves an account to publish without a
//! purchase or a Patreon membership. The approval is a fourth source of the
//! derived creator-publishing entitlement ([`crate::publishing`]): the token
//! carries the same value, never the source or the reason, and a publishing
//! suspension withholds it like any other source. Contract:
//! `docs/creator-publishing-entitlement.md`, "Publishing approval".
//!
//! Only a service CWT of a client on `PUBLISHING_APPROVAL_CLIENT_IDS` may
//! call these routes. The list may name the moderation client, the one that
//! suspends publishing: whoever can block publishing also grants it (owner
//! decision 2026-12-26), and a suspension still withholds an approval. An
//! empty list turns the feature off: the routes answer 403 and recorded
//! approvals grant nothing until it is set again.
//!
//! The `PUT` names the account twice, by its id in the path and by its
//! handle in the body, and is refused unless the handles table says the
//! handle is that account's: the approver approves the person who asked, by
//! the permanent handle, never by the changeable username. `reason` is a
//! ticket reference, never free text, so no personal data lands on the row.
//! The approver confirms the person is 18 or older (`adult_confirmed`), which
//! is stored with the approval. `days` (0.70.0), 1 to
//! [`APPROVAL_MAX_DAYS`](crate::constants::APPROVAL_MAX_DAYS), gives the
//! approval an end that many days after it is granted; every mint compares
//! the end with its own time, so the approval lapses by itself. Without
//! `days` it holds until revoked. Over an approval in force that has an
//! end, an approval without one must say so (`"no_end": true`), so a caller
//! that does not know about ends cannot remove one by repeating its usual
//! request.
//!
//! Every approval and revocation is recorded on the `credentials` row
//! (`db/publishing_approval.rs`: who, when, why; a revocation is kept). That
//! row is the audit record; the `audit publishing_approval` line is info
//! level. A revocation reaches a verifier when the last token minted before
//! it expires: at most an hour plus clock skew.

use crate::AppState;
use crate::app_store::{Grant, app_store_active};
use crate::constants::{APPROVAL_MAX_DAYS, APPROVAL_REASON_MAX_LEN};
use crate::db::{
    ApprovalGrant, ApprovalRecord, ApprovalRevocation, ApprovalState, DynamoDBError, DynamoDBStore,
    HandleRowState,
};
use crate::entitlements::{EntitlementError, require_service_cwt_for};
use crate::market::MarketGrant;
use crate::market::subscription::Subscription;
use crate::patreon::{Materialized, PatreonState};
use axum::{
    Json,
    extract::{Extension, Path, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use log::{error, info};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The longest handle accepted (a DNS name).
const MAX_HANDLE_LEN: usize = 253;

/// `PUBLISHING_APPROVAL_CLIENT_IDS`. A moderation client may be on it
/// (0.68.0): the service that suspends publishing also approves it.
pub(crate) fn approval_client_ids(raw: Option<String>) -> Vec<String> {
    let ids = crate::parse_id_list(raw);
    if ids.is_empty() {
        log::info!(
            "Publishing approval DISABLED: PUBLISHING_APPROVAL_CLIENT_IDS unset \
             (/admin/users/:id/publishing-approval will 403)"
        );
    } else {
        log::info!("Publishing approval ENABLED: {} client(s)", ids.len());
    }
    ids
}

/// Body of `PUT`. Each field is optional here so a missing one is a 400
/// naming it, not the extractor's 422. An unknown field is refused (the
/// extractor's 422), so a misspelt `days` never stores an approval without
/// an end.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    pub handle: Option<String>,
    pub reason: Option<String>,
    pub adult_confirmed: Option<bool>,
    /// The approval's term in days from now. Absent: no end. Present, it
    /// must be a number in range; `null` is refused.
    #[serde(default, deserialize_with = "present")]
    pub days: Option<serde_json::Value>,
    /// `true`: no end is meant, also over an approval in force that has one.
    #[serde(default, deserialize_with = "present")]
    pub no_end: Option<serde_json::Value>,
}

/// A field that is present, whatever its value: `null` included, so only an
/// absent field reads as `None`.
fn present<'de, D>(d: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(d).map(Some)
}

/// Body of `DELETE`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationRequest {
    pub reason: Option<String>,
}

/// Which sources grant publishing now. `None`: the source could not be
/// checked (Patreon or the market did not answer).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Sources {
    pub approval: bool,
    pub patreon: Option<bool>,
    pub app_store: bool,
    pub market: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct ApprovalView {
    pub user_id: Uuid,
    /// The account's permanent handle.
    pub handle: String,
    pub approved: bool,
    /// The current record: the approval, with its revocation once revoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<ApprovalRecord>,
    /// Earlier records, oldest first.
    pub history: Vec<ApprovalRecord>,
    /// A current record is stored but cannot be read; it grants nothing. A
    /// new approval or a revocation moves it to the history.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub record_unreadable: bool,
    /// History records that cannot be read, left out of `history`.
    #[serde(skip_serializing_if = "is_zero")]
    pub history_unreadable: usize,
    pub sources: Sources,
    pub suspended: bool,
    /// What a token minted now carries: `true` or `false`, or `null` when no
    /// source grants and one could not be checked.
    pub publishing: Option<bool>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Serialize)]
pub struct HandleOwner {
    pub handle: String,
    pub user_id: Uuid,
}

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error(transparent)]
    Auth(#[from] EntitlementError),
    #[error("{0}")]
    BadRequest(String),
    #[error("User not found")]
    UserNotFound,
    #[error("Handle not found")]
    HandleNotFound,
    #[error("Publishing approval changed concurrently; retry")]
    Conflict,
    #[error(
        "The approval in force has an end date: send days to give it a new end, \
         or no_end: true to remove its end"
    )]
    WouldRemoveEnd,
    #[error(
        "The stored approval cannot be read: send days to approve with an end, \
         or no_end: true to approve without one"
    )]
    RecordUnreadable,
    #[error("Too many approvals for this account; retry later")]
    RateLimited(u64),
    /// The body did not parse, after the caller was checked.
    #[error("{0}")]
    Body(JsonRejection),
    #[error("Database error: {0}")]
    Database(Box<DynamoDBError>),
}

impl From<DynamoDBError> for ApprovalError {
    fn from(e: DynamoDBError) -> Self {
        match e {
            DynamoDBError::ConditionalConflict => ApprovalError::Conflict,
            other => ApprovalError::Database(Box::new(other)),
        }
    }
}

impl IntoResponse for ApprovalError {
    fn into_response(self) -> Response {
        match self {
            ApprovalError::Auth(e) => e.into_response(),
            ApprovalError::BadRequest(m) => (StatusCode::BAD_REQUEST, m).into_response(),
            ApprovalError::UserNotFound | ApprovalError::HandleNotFound => {
                (StatusCode::NOT_FOUND, self.to_string()).into_response()
            }
            // Each 409 names its case, so a caller can tell a retry from a
            // request it must change.
            ApprovalError::Conflict
            | ApprovalError::WouldRemoveEnd
            | ApprovalError::RecordUnreadable => {
                let code = match self {
                    ApprovalError::Conflict => "changed_concurrently",
                    ApprovalError::WouldRemoveEnd => "end_in_force",
                    _ => "record_unreadable",
                };
                let body = serde_json::json!({"error": code, "message": self.to_string()});
                (StatusCode::CONFLICT, Json(body)).into_response()
            }
            ApprovalError::Body(rejection) => rejection.into_response(),
            ApprovalError::RateLimited(retry_after) => {
                let body =
                    serde_json::json!({"error": "rate_limited", "message": self.to_string()});
                let mut resp = (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
                resp.headers_mut().insert(
                    axum::http::header::RETRY_AFTER,
                    axum::http::HeaderValue::from(retry_after),
                );
                resp
            }
            ApprovalError::Database(e) => match *e {
                DynamoDBError::TableNotExists(table) => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("Service setup incomplete: {} table not configured", table),
                )
                    .into_response(),
                other => {
                    error!("publishing approval: database error: {}", other);
                    (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response()
                }
            },
        }
    }
}

fn require_approver(
    app_state: &AppState,
    headers: &HeaderMap,
) -> Result<crate::cwt::ArkavoClaims, ApprovalError> {
    Ok(require_service_cwt_for(
        app_state,
        headers,
        &app_state.publishing_approval_client_ids,
    )?)
}

/// A ticket reference: 1 to [`APPROVAL_REASON_MAX_LEN`] ASCII letters,
/// digits and `. _ : # / -`. No `@` or space can pass, so no email address
/// or sentence about the person is ever stored.
pub(crate) fn ticket_reference(raw: Option<String>) -> Result<String, ApprovalError> {
    let reason = raw.unwrap_or_default().trim().to_string();
    let ok = !reason.is_empty()
        && reason.len() <= APPROVAL_REASON_MAX_LEN
        && reason.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'#' | b'/' | b'-')
        });
    if ok {
        Ok(reason)
    } else {
        Err(ApprovalError::BadRequest(format!(
            "reason must be a ticket reference: 1 to {APPROVAL_REASON_MAX_LEN} letters, \
             digits or . _ : # / -"
        )))
    }
}

/// The approval's term: `None` for no end (the field absent), otherwise a
/// whole number of days from 1 to [`APPROVAL_MAX_DAYS`]. `null` is refused.
pub(crate) fn term_days(raw: Option<&serde_json::Value>) -> Result<Option<i64>, ApprovalError> {
    let Some(v) = raw else {
        return Ok(None);
    };
    match v.as_i64() {
        Some(d) if (1..=APPROVAL_MAX_DAYS).contains(&d) => Ok(Some(d)),
        _ => Err(ApprovalError::BadRequest(format!(
            "days must be a whole number from 1 to {APPROVAL_MAX_DAYS}, or absent for no end"
        ))),
    }
}

/// A handle as the handles table keys it: lowercase letters, digits, `.`
/// and `-`, at most [`MAX_HANDLE_LEN`]. `None`: no handle could be that.
/// The market's account lookup (`market/account.rs`) reads it the same way.
pub(crate) fn normalize_handle(raw: &str) -> Option<String> {
    let handle = raw.trim().to_ascii_lowercase();
    let ok = !handle.is_empty()
        && handle.len() <= MAX_HANDLE_LEN
        && handle
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'));
    ok.then_some(handle)
}

fn handle_of(raw: &str) -> Result<String, ApprovalError> {
    normalize_handle(raw)
        .ok_or_else(|| ApprovalError::BadRequest("handle must be the account's full handle".into()))
}

/// The account whose permanent handle `handle` is. A retired handle, or
/// one with no row, names nobody. A handles row that records an owner names
/// that account and no other. A row from before handles recorded their
/// owner (0.6.0) holds the DID it was written for: it names the account
/// whose own handle (`UserCredentials::handle`) it is and whose DID it
/// holds, found through the username the handle was made from
/// (`<username>` + [`HANDLE_SUFFIX`](crate::constants::HANDLE_SUFFIX)), and
/// nobody when that account is not the one. It does not say whether that
/// account is live. The market's account lookup resolves a handle with it
/// too, so both routes name the same account.
pub(crate) async fn handle_owner(
    db: &DynamoDBStore,
    handle: &str,
) -> Result<Option<Uuid>, DynamoDBError> {
    match db.handle_row_owner(handle).await? {
        (HandleRowState::Retired | HandleRowState::Absent, ..) => Ok(None),
        (_, Some(owner), _) => Ok(Some(owner)),
        (HandleRowState::Issued, None, Some(did)) => {
            let Some(name) = handle.strip_suffix(crate::constants::HANDLE_SUFFIX) else {
                return Ok(None);
            };
            Ok(db
                .get_user_by_name(name)
                .await?
                .filter(|u| u.handle.eq_ignore_ascii_case(handle) && u.did == did)
                .map(|u| u.user_id))
        }
        (HandleRowState::Issued, None, None) => Ok(None),
    }
}

async fn owner_of(app_state: &AppState, handle: &str) -> Result<Option<Uuid>, ApprovalError> {
    Ok(handle_owner(&app_state.db_store, handle).await?)
}

/// The account's approval state beside every other source, as a mint would
/// decide now.
async fn view(
    app_state: &AppState,
    patreon: &PatreonState,
    user_id: Uuid,
) -> Result<ApprovalView, ApprovalError> {
    let db = &app_state.db_store;
    let approval: ApprovalState = db
        .get_publishing_approval(&user_id)
        .await?
        .ok_or(ApprovalError::UserNotFound)?;
    let account = db
        .get_user_for_mint(&user_id)
        .await?
        .ok_or(ApprovalError::UserNotFound)?;
    let state = match account.publishing {
        Some(state) => state,
        None => db
            .get_publishing_state(&user_id)
            .await?
            .ok_or(ApprovalError::UserNotFound)?,
    };
    let now = Utc::now().timestamp();
    let patreon_ok =
        match crate::patreon::materialize_for_user_resolved(app_state, patreon, user_id).await {
            Materialized::Unavailable => None,
            outcome => Some(
                match (app_state.publisher.as_ref().as_ref(), outcome.snapshot()) {
                    (Some(cfg), Some(snap)) => crate::publishing::qualifies(cfg, &snap, now),
                    _ => false,
                },
            ),
        };
    let app_store_ok = app_state
        .app_store
        .as_ref()
        .as_ref()
        .is_some_and(|cfg| app_store_active(cfg, Grant::Publish, &state.app_store, now));
    // The market grants publishing through a linked lifetime membership or
    // one the account lookup answers; either is enough, and while neither
    // grants, one that could not be asked leaves it unknown.
    let market_ok = match app_state.market.as_ref().as_ref() {
        Some(source) => {
            let linked = async {
                if state.market_links.is_empty() {
                    return MarketGrant::NotGranted;
                }
                source.grant(&state.market_links).await
            };
            let (linked, answered) = tokio::join!(linked, source.subscription(&user_id, false));
            market_view(&linked, answered)
        }
        None => Some(false),
    };
    let sources = Sources {
        approval: crate::publishing::approvals_on(app_state) && state.approved_at(now),
        patreon: patreon_ok,
        app_store: app_store_ok,
        market: market_ok,
    };
    let suspended = state.suspension.is_some();
    let any = sources.approval
        || sources.app_store
        || sources.patreon == Some(true)
        || sources.market == Some(true);
    let unknown = sources.patreon.is_none() || sources.market.is_none();
    let publishing = if suspended {
        Some(false)
    } else if any {
        Some(true)
    } else if unknown {
        None
    } else {
        Some(false)
    };
    Ok(ApprovalView {
        user_id,
        handle: account.handle,
        approved: approval.is_approved_at(now),
        record: approval.current,
        history: approval.history,
        record_unreadable: approval.current_unreadable,
        history_unreadable: approval.history_unreadable,
        sources,
        suspended,
        publishing,
    })
}

/// `PUT /admin/users/:id/publishing-approval` `{"handle", "reason",
/// "adult_confirmed": true, "days"?, "no_end"?}`: approve, until revoked or
/// for `days` from now. 201 with the new record, also when it replaces one
/// still in force (an extension, or a change to or from no end); 200 with
/// the first record when the account is already approved with no end and no
/// `days` is given (that record is kept); 400 for a handle that is not this
/// account's, a reason that is not a ticket reference, no confirmation, a
/// `days` out of range or `null`, or a `no_end` that is not `true`; 429
/// `rate_limited` past [`APPROVALS_PER_ACCOUNT_PER_HOUR`](crate::constants::APPROVALS_PER_ACCOUNT_PER_HOUR) for the account; 409
/// `end_in_force` when the approval in force has an end and neither `days`
/// nor `no_end` is sent, `record_unreadable` when the stored record cannot
/// be read and neither is sent, `changed_concurrently` on a race; 422 for an
/// unknown field (after the caller is checked); 404 for no live account.
pub async fn put_publishing_approval(
    Extension(app_state): Extension<AppState>,
    Extension(patreon): Extension<PatreonState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    body: Result<Json<ApprovalRequest>, JsonRejection>,
) -> Result<Response, ApprovalError> {
    let claims = require_approver(&app_state, &headers)?;
    let Json(req) = body.map_err(ApprovalError::Body)?;
    let reason = ticket_reference(req.reason)?;
    let days = term_days(req.days.as_ref())?;
    let remove_end = match &req.no_end {
        None => false,
        Some(serde_json::Value::Bool(true)) if days.is_none() => true,
        Some(serde_json::Value::Bool(true)) => {
            return Err(ApprovalError::BadRequest(
                "send either days or no_end, not both".into(),
            ));
        }
        Some(_) => {
            return Err(ApprovalError::BadRequest(
                "no_end must be true, or absent".into(),
            ));
        }
    };
    if req.adult_confirmed != Some(true) {
        return Err(ApprovalError::BadRequest(
            "adult_confirmed must be true: the approver confirms the person is 18 or older".into(),
        ));
    }
    let handle = handle_of(req.handle.as_deref().unwrap_or_default())?;
    if owner_of(&app_state, &handle).await? != Some(user_id) {
        return Err(ApprovalError::BadRequest(
            "handle is not this account's".into(),
        ));
    }
    let granted_at = Utc::now().timestamp();
    // Each approval can add a history record: bound how fast a caller can
    // push records past the history's bound. Revocations are not limited.
    if let Err(retry_after) = app_state.approval_grants.admit(&user_id, granted_at) {
        return Err(ApprovalError::RateLimited(retry_after));
    }
    let grant = ApprovalRecord {
        handle,
        reason,
        adult_confirmed: true,
        granted_by: claims.sub.clone(),
        granted_at,
        expires_at: days.map(|d| granted_at + d * 86_400),
        removed_by: None,
        removed_at: None,
        removal_reason: None,
    };
    let status = match app_state
        .db_store
        .grant_publishing_approval(&user_id, &grant, remove_end)
        .await?
    {
        outcome @ (ApprovalGrant::Granted(_) | ApprovalGrant::Replaced(_)) => {
            info!(
                "audit publishing_approval outcome={} user_id={} granted_by={} expires_at={}",
                if matches!(outcome, ApprovalGrant::Replaced(_)) {
                    "replaced"
                } else {
                    "approved"
                },
                user_id,
                grant.granted_by,
                grant
                    .expires_at
                    .map_or_else(|| "none".to_string(), |t| t.to_string())
            );
            StatusCode::CREATED
        }
        ApprovalGrant::AlreadyApproved(existing) => {
            info!(
                "audit publishing_approval outcome=already_approved user_id={} requested_by={} granted_by={}",
                user_id, claims.sub, existing.granted_by
            );
            StatusCode::OK
        }
        ApprovalGrant::WouldRemoveEnd(_) => return Err(ApprovalError::WouldRemoveEnd),
        ApprovalGrant::RecordUnreadable => return Err(ApprovalError::RecordUnreadable),
        ApprovalGrant::UserNotFound => return Err(ApprovalError::UserNotFound),
    };
    Ok((status, Json(view(&app_state, &patreon, user_id).await?)).into_response())
}

/// `DELETE /admin/users/:id/publishing-approval` `{"reason"}`: revoke. The
/// record stays, with who revoked it, when and why. 200 with the account's
/// state whether or not it was approved; 404 for no live account.
pub async fn delete_publishing_approval(
    Extension(app_state): Extension<AppState>,
    Extension(patreon): Extension<PatreonState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    body: Result<Json<RevocationRequest>, JsonRejection>,
) -> Result<Json<ApprovalView>, ApprovalError> {
    let claims = require_approver(&app_state, &headers)?;
    let Json(req) = body.map_err(ApprovalError::Body)?;
    let reason = ticket_reference(req.reason)?;
    match app_state
        .db_store
        .revoke_publishing_approval(&user_id, &claims.sub, Utc::now().timestamp(), &reason)
        .await?
    {
        ApprovalRevocation::Revoked(record) => info!(
            "audit publishing_approval outcome=revoked user_id={} removed_by={} granted_by={} granted_at={}",
            user_id, claims.sub, record.granted_by, record.granted_at
        ),
        ApprovalRevocation::UnreadableCleared => info!(
            "audit publishing_approval outcome=unreadable_cleared user_id={} removed_by={}",
            user_id, claims.sub
        ),
        ApprovalRevocation::NotApproved => info!(
            "audit publishing_approval outcome=not_approved user_id={} removed_by={}",
            user_id, claims.sub
        ),
        ApprovalRevocation::UserNotFound => return Err(ApprovalError::UserNotFound),
    }
    Ok(Json(view(&app_state, &patreon, user_id).await?))
}

/// The view's `market` source: whether a linked membership or the lookup's
/// answer grants publishing. Either is enough (`Some(true)`); while neither
/// does, one that could not be asked leaves it unknown (`None`). A prepaid
/// term grants online play only.
fn market_view(linked: &MarketGrant, answered: Subscription) -> Option<bool> {
    let linked = match linked {
        MarketGrant::Granted(fqns) => Some(
            fqns.iter()
                .any(|e| e == crate::constants::ENTITLEMENT_CREATOR_PUBLISH),
        ),
        MarketGrant::NotGranted => Some(false),
        MarketGrant::Unavailable => None,
    };
    let answered = match answered {
        Subscription::Lifetime => Some(true),
        Subscription::Active | Subscription::None => Some(false),
        Subscription::Unavailable | Subscription::Unconfirmed => None,
    };
    match (linked, answered) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

/// `GET /admin/users/:id/publishing-approval`: the approval, its history,
/// each source's state, the suspension and what a token minted now carries.
pub async fn get_publishing_approval(
    Extension(app_state): Extension<AppState>,
    Extension(patreon): Extension<PatreonState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<ApprovalView>, ApprovalError> {
    require_approver(&app_state, &headers)?;
    Ok(Json(view(&app_state, &patreon, user_id).await?))
}

/// `GET /admin/handles/:handle`: the account a handle names, for the
/// approver. 404 for no handle, a retired one or one without an
/// owner.
pub async fn get_handle_owner(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    Path(handle): Path<String>,
) -> Result<Json<HandleOwner>, ApprovalError> {
    require_approver(&app_state, &headers)?;
    let handle = handle_of(&handle)?;
    let user_id = owner_of(&app_state, &handle)
        .await?
        .ok_or(ApprovalError::HandleNotFound)?;
    Ok(Json(HandleOwner { handle, user_id }))
}

#[cfg(test)]
#[path = "publishing_approval_tests.rs"]
mod tests;
