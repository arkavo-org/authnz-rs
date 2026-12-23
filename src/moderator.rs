//! The moderator role (#182): `PUT`/`DELETE`/`GET /admin/users/:id/moderator`.
//!
//! Identity is the one source of who moderates. A person token whose account
//! holds the role carries `moderator` in `arkavo_roles` after `user`; arks
//! trusts that claim. Granting and removing it is an operator action: only a
//! service CWT of a client on `MODERATOR_ADMIN_CLIENT_IDS` may, and no
//! client on `MODERATION_CLIENT_IDS` (arks) may be on that list, so
//! moderating never grants moderators. Contract: `docs/moderator-role.md`.
//!
//! Every grant and removal is recorded on the `credentials` row
//! (`db/moderator.rs`: who, when, why; a removal is kept, never deleted).
//! That row is the audit record. The `audit moderator_role` line is
//! info level, written only where info logging is on. A removal reaches arks
//! when the last token minted before it expires: at most an hour plus
//! clock skew, since every renewal and refresh re-reads the row.

use crate::AppState;
use crate::constants::MODERATOR_REASON_MAX_LEN;
use crate::db::{DynamoDBError, ModeratorGrant, ModeratorRecord, ModeratorRemoval, ModeratorState};
use crate::entitlements::{EntitlementError, require_service_cwt_for};
use axum::{
    Json,
    extract::{Extension, Path},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use log::{error, info};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// `MODERATOR_ADMIN_CLIENT_IDS`, refusing any id that is also a moderation
/// client: arks moderates, and must not be able to make moderators (owner
/// decision 2026-12-06).
pub(crate) fn admin_client_ids(
    raw: Option<String>,
    moderation_client_ids: &[String],
) -> Result<Vec<String>, String> {
    let ids = crate::parse_id_list(raw);
    if let Some(both) = ids.iter().find(|id| moderation_client_ids.contains(id)) {
        return Err(format!(
            "MODERATOR_ADMIN_CLIENT_IDS: {both:?} is also on MODERATION_CLIENT_IDS; \
             a moderation client must not grant the moderator role"
        ));
    }
    if ids.is_empty() {
        log::warn!("MODERATOR_ADMIN_CLIENT_IDS is empty: /admin/users/:id/moderator will 403");
    }
    Ok(ids)
}

/// Body of `PUT` and `DELETE`: why the role is granted or removed.
#[derive(Debug, Deserialize)]
pub struct ModeratorChange {
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ModeratorView {
    pub user_id: Uuid,
    pub moderator: bool,
    /// The current record: the grant, with its removal once removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<ModeratorRecord>,
    /// Earlier records, oldest first.
    pub history: Vec<ModeratorRecord>,
}

impl ModeratorView {
    fn of(user_id: Uuid, state: ModeratorState) -> Self {
        Self {
            user_id,
            moderator: state.is_moderator(),
            record: state.current,
            history: state.history,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ModeratorError {
    #[error(transparent)]
    Auth(#[from] EntitlementError),
    #[error("{0}")]
    BadRequest(String),
    #[error("User not found")]
    UserNotFound,
    #[error("Moderator role changed concurrently; retry")]
    Conflict,
    #[error("Database error: {0}")]
    Database(Box<DynamoDBError>),
}

impl From<DynamoDBError> for ModeratorError {
    fn from(e: DynamoDBError) -> Self {
        match e {
            DynamoDBError::ConditionalConflict => ModeratorError::Conflict,
            other => ModeratorError::Database(Box::new(other)),
        }
    }
}

impl IntoResponse for ModeratorError {
    fn into_response(self) -> Response {
        match self {
            ModeratorError::Auth(e) => e.into_response(),
            ModeratorError::BadRequest(m) => (StatusCode::BAD_REQUEST, m).into_response(),
            ModeratorError::UserNotFound => {
                (StatusCode::NOT_FOUND, "User not found").into_response()
            }
            ModeratorError::Conflict => (StatusCode::CONFLICT, self.to_string()).into_response(),
            ModeratorError::Database(e) => match *e {
                DynamoDBError::TableNotExists(table) => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("Service setup incomplete: {} table not configured", table),
                )
                    .into_response(),
                other => {
                    error!("moderator role: database error: {}", other);
                    (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response()
                }
            },
        }
    }
}

fn reason_of(req: ModeratorChange) -> Result<String, ModeratorError> {
    let reason = req.reason.trim().to_string();
    if reason.is_empty() {
        return Err(ModeratorError::BadRequest("reason is required".into()));
    }
    if reason.chars().count() > MODERATOR_REASON_MAX_LEN {
        return Err(ModeratorError::BadRequest(format!(
            "reason exceeds {MODERATOR_REASON_MAX_LEN} characters"
        )));
    }
    Ok(reason)
}

/// `PUT /admin/users/:id/moderator` `{"reason"}`: grant the role. 201 with
/// the new record; 200 with the first record when the account already holds
/// it (that record is kept); 404 for no live account.
pub async fn put_moderator(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(req): Json<ModeratorChange>,
) -> Result<Response, ModeratorError> {
    let claims =
        require_service_cwt_for(&app_state, &headers, &app_state.moderator_admin_client_ids)?;
    let grant = ModeratorRecord {
        reason: reason_of(req)?,
        granted_by: claims.sub.clone(),
        granted_at: Utc::now().timestamp(),
        removed_by: None,
        removed_at: None,
        removal_reason: None,
    };
    let (status, outcome) = match app_state.db_store.grant_moderator(&user_id, &grant).await? {
        ModeratorGrant::Granted(_) => (StatusCode::CREATED, "granted"),
        ModeratorGrant::AlreadyModerator(existing) => {
            info!(
                "audit moderator_role outcome=already_granted user_id={} requested_by={} granted_by={}",
                user_id, claims.sub, existing.granted_by
            );
            (StatusCode::OK, "")
        }
        ModeratorGrant::UserNotFound => return Err(ModeratorError::UserNotFound),
    };
    if !outcome.is_empty() {
        info!(
            "audit moderator_role outcome={} user_id={} granted_by={}",
            outcome, user_id, grant.granted_by
        );
    }
    let state = app_state
        .db_store
        .get_moderator(&user_id)
        .await?
        .ok_or(ModeratorError::UserNotFound)?;
    Ok((status, Json(ModeratorView::of(user_id, state))).into_response())
}

/// `DELETE /admin/users/:id/moderator` `{"reason"}`: remove the role. The
/// record stays, with who removed it, when and why. 200 with the account's
/// state whether or not it held the role; 404 for no live account.
pub async fn delete_moderator(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(req): Json<ModeratorChange>,
) -> Result<Json<ModeratorView>, ModeratorError> {
    let claims =
        require_service_cwt_for(&app_state, &headers, &app_state.moderator_admin_client_ids)?;
    let reason = reason_of(req)?;
    match app_state
        .db_store
        .remove_moderator(&user_id, &claims.sub, Utc::now().timestamp(), &reason)
        .await?
    {
        ModeratorRemoval::Removed(record) => info!(
            "audit moderator_role outcome=removed user_id={} removed_by={} granted_by={} granted_at={}",
            user_id, claims.sub, record.granted_by, record.granted_at
        ),
        ModeratorRemoval::NotModerator => info!(
            "audit moderator_role outcome=not_moderator user_id={} removed_by={}",
            user_id, claims.sub
        ),
        ModeratorRemoval::UserNotFound => return Err(ModeratorError::UserNotFound),
    }
    // The phones registered for report alerts go with the role.
    crate::moderator_push::forget_on_role_removal(&app_state, &user_id).await;
    let state = app_state
        .db_store
        .get_moderator(&user_id)
        .await?
        .ok_or(ModeratorError::UserNotFound)?;
    Ok(Json(ModeratorView::of(user_id, state)))
}

/// `GET /admin/users/:id/moderator`: whether the account holds the role,
/// its current record and every earlier one.
pub async fn get_moderator(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<ModeratorView>, ModeratorError> {
    require_service_cwt_for(&app_state, &headers, &app_state.moderator_admin_client_ids)?;
    let state = app_state
        .db_store
        .get_moderator(&user_id)
        .await?
        .ok_or(ModeratorError::UserNotFound)?;
    Ok(Json(ModeratorView::of(user_id, state)))
}

#[cfg(test)]
#[path = "moderator_tests.rs"]
mod tests;
