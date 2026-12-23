//! Account deletion (#88, App Store guideline 5.1.1(v)).
//!
//! `DELETE /account` deletes the signed-in account. It needs a passkey auth
//! CWT minted within [`ACCOUNT_DELETION_TOKEN_MAX_AGE_SECONDS`] (fresh proof
//! of control, as agent recovery requires), and works in two steps:
//!
//! 1. **At once:** the account's `credentials` row is replaced by a tombstone
//!    (`db::account`). Passkeys, username, DID and DID log, entitlements and
//!    any publishing suspension go with it. From then on every token the
//!    account still holds is refused, however long it has left: the
//!    ~99-year registration token, auth CWTs, OIDC codes, access and refresh
//!    tokens, and the agent plane. The handle is retired (its row stays,
//!    naming no DID or account), so it, and the username it was issued
//!    from, is never issued again (#132).
//! 2. **After [`ACCOUNT_DELETION_GRACE_SECONDS`]:** [`sweep`] retires the
//!    handle again and removes what is bound to the account in other tables:
//!    App Attest device
//!    bindings, every Apple/Google/Patreon identity link except an Apple link
//!    holding a token (passkey index rows are kept and marked revoked, #104),
//!    the Patreon token row (sealed tokens and wrapped key;
//!    Patreon has no revocation endpoint) and its cache, and it revokes the
//!    account's agent delegations and Guardians, stripping their labels.
//!    Last, it revokes the account's Sign in with Apple refresh tokens with
//!    Apple (TN3194) and deletes the links that held them. Three causes
//!    retrying cannot fix mark the deletion `failed` at once: Apple refused a
//!    revocation (a 4xx other than 429, a configuration problem), stored
//!    tokens exist but revocation is not configured, or a stored token is
//!    unreadable. By then everything else is removed, and
//!    the startup resume tries again once the problem is fixed. The grace lets
//!    a request that passed its account check just before the deletion finish
//!    its write, so the sweep removes that write instead of racing it.
//!
//! The response carries a `deletion_id`; `GET /account/deletions/:id` reports
//! `pending`, `failed` or `completed`. That endpoint takes no token (the
//! account's tokens no longer work); the id is unguessable. A retried
//! `DELETE /account` returns the same id.
//!
//! The sweep is idempotent. A failed one is retried
//! ([`ACCOUNT_DELETION_RETRY_SECONDS`]), and every unfinished deletion is
//! resumed at startup. An accepted deletion runs in its own task, so a client
//! that disconnects never leaves one without its sweep; a repeated request
//! for a pending deletion schedules the sweep if this process has none.

use crate::AppState;
use crate::apple_tokens::{AppleTokenError, AppleTokens};
use crate::constants::{
    ACCOUNT_DELETION_COMPLETES_WITHIN_SECONDS, ACCOUNT_DELETION_GRACE_SECONDS,
    ACCOUNT_DELETION_RETRY_SECONDS, ACCOUNT_DELETION_TOKEN_MAX_AGE_SECONDS,
};
use crate::db::{AccountDeletion, DeletionState, DynamoDBError, DynamoDBStore, Tombstoned};
use crate::patreon::PatreonState;
use axum::{
    extract::{Extension, Json, Path},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use log::{error, info, warn};
use serde::Serialize;
use std::sync::Arc;
use uuid::Uuid;

/// `<user_id>.<128 random bits, hex>`. The user id locates the tombstone; the
/// random part is what makes the id a secret worth checking.
fn new_deletion_id(user_id: &Uuid) -> Result<String, getrandom::Error> {
    let mut r = [0u8; 16];
    getrandom::getrandom(&mut r)?;
    Ok(format!("{}.{}", user_id, hex::encode(r)))
}

fn user_id_of(deletion_id: &str) -> Option<Uuid> {
    let (uid, secret) = deletion_id.split_once('.')?;
    (secret.len() == 32 && secret.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| Uuid::parse_str(uid).ok())
        .flatten()
}

#[derive(Debug, Serialize)]
pub struct DeletionStatus {
    pub deletion_id: String,
    pub status: DeletionState,
    /// When the deletion was accepted (the account stopped existing).
    pub requested_at: i64,
    /// When the sweep is promised to be done by.
    pub completes_by: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<i64>,
}

impl From<&AccountDeletion> for DeletionStatus {
    fn from(d: &AccountDeletion) -> Self {
        Self {
            deletion_id: d.deletion_id.clone(),
            status: d.state,
            requested_at: d.deleted_at,
            completes_by: d.deleted_at + ACCOUNT_DELETION_COMPLETES_WITHIN_SECONDS,
            completed_at: d.completed_at,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error("{0}")]
    Unauthorized(String),
    #[error("not found")]
    NotFound,
    #[error("conflicting concurrent change; retry")]
    Conflict,
    #[error("internal error")]
    Internal,
}

impl IntoResponse for AccountError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::Conflict => (StatusCode::CONFLICT, "conflict"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
        };
        (
            status,
            Json(serde_json::json!({ "error": code, "error_description": self.to_string() })),
        )
            .into_response()
    }
}

impl From<DynamoDBError> for AccountError {
    fn from(e: DynamoDBError) -> Self {
        match e {
            DynamoDBError::ConditionalConflict => Self::Conflict,
            other => {
                error!("Account deletion storage failure: {other}");
                Self::Internal
            }
        }
    }
}

/// Why a sweep attempt stopped.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SweepError {
    #[error(transparent)]
    Db(#[from] DynamoDBError),
    #[error("Apple token revocation: {0}")]
    Apple(#[from] AppleTokenError),
    /// Stored Apple token rows of the account could not be read, so their
    /// tokens cannot be revoked. The count only: a link key holds the Apple
    /// `sub`.
    #[error("{0} stored Apple token row(s) are unreadable")]
    UnreadableAppleTokens(usize),
}

impl SweepError {
    /// Retrying on the schedule cannot fix it: Apple refused a revocation (a
    /// configuration problem: key, client id or secret), tokens are stored
    /// while revocation is not configured, or a stored row is unreadable. The
    /// deletion is marked `failed` at once; the startup resume tries again
    /// once the configuration is fixed.
    pub(crate) fn is_permanent(&self) -> bool {
        match self {
            Self::Db(_) => false,
            Self::Apple(e) => e.is_permanent(),
            Self::UnreadableAppleTokens(_) => true,
        }
    }
}

/// `DELETE /account`: delete the account named by the passkey auth CWT in
/// `X-Auth-Token`. 202 with the deletion's status, on the first request and
/// on every retry; 401 for a missing, invalid or stale token, or an account
/// that never existed.
pub async fn delete_account(
    Extension(app_state): Extension<AppState>,
    Extension(patreon): Extension<PatreonState>,
    Extension(apple): Extension<AppleTokens>,
    headers: HeaderMap,
) -> Result<Response, AccountError> {
    let now = Utc::now().timestamp();
    let (user_id, issued_at) = crate::agent::verify_passkey_auth_token(&app_state, &headers)
        .map_err(|e| AccountError::Unauthorized(e.to_string()))?;
    if !crate::oidc::within_age(issued_at, now, ACCOUNT_DELETION_TOKEN_MAX_AGE_SECONDS) {
        return Err(AccountError::Unauthorized(format!(
            "deleting an account requires a passkey sign-in within the last {} seconds",
            ACCOUNT_DELETION_TOKEN_MAX_AGE_SECONDS
        )));
    }

    let db = &app_state.db_store;
    // A retry after the deletion was accepted: report it, unchanged. Make
    // sure its sweep is on its way too: the process that accepted it may
    // have stopped before the sweep ran, and only a restart resumes it there.
    if let Some(existing) = db.get_account_deletion(&user_id).await? {
        if existing.state == DeletionState::Pending {
            ensure_sweep(&app_state, &patreon, &apple, &existing, now);
        }
        return Ok(accepted(&existing));
    }
    let Some(user) = db.get_user_by_id(&user_id).await? else {
        return Err(AccountError::Unauthorized("account does not exist".into()));
    };
    // Its own task: from the tombstone on, the deletion must run to its end
    // whether or not the client is still there. A handler is dropped when its
    // client disconnects, which would leave the account deleted and nothing
    // scheduled to remove what it held.
    let deletion = tokio::spawn(accept_deletion(
        app_state,
        patreon,
        apple,
        user_id,
        user.handle,
        now,
    ))
    .await
    .map_err(|e| {
        error!("Account deletion task for {user_id} failed: {e}");
        AccountError::Internal
    })??;
    Ok(accepted(&deletion))
}

/// Tombstone the account, schedule its sweep and do at once what must not
/// wait for it. Never cancelled by the client (see [`delete_account`]).
async fn accept_deletion(
    app_state: AppState,
    patreon: PatreonState,
    apple: AppleTokens,
    user_id: Uuid,
    handle: String,
    now: i64,
) -> Result<AccountDeletion, AccountError> {
    let db = &app_state.db_store;
    let deletion_id = new_deletion_id(&user_id).map_err(|e| {
        error!("No randomness for a deletion id: {e}");
        AccountError::Internal
    })?;
    // Before the tombstone frees the username: from here the handle has a
    // row, so no registrant is issued it before it is retired (#132). Not
    // best effort; without the row the window lasts until the sweep.
    db.claim_handle_row(&handle, &user_id).await?;

    let deletion = match db
        .tombstone_account(&user_id, &deletion_id, Some(&handle), now)
        .await?
    {
        Tombstoned::Created(d) => d,
        // This call's own write, applied by an SDK attempt whose reply was
        // lost: the retry saw the tombstone it had just written.
        Tombstoned::AlreadyDeleted(d) if d.deletion_id == deletion_id => d,
        // Lost a race with a concurrent request for the same account, which
        // schedules the sweep.
        Tombstoned::AlreadyDeleted(d) => return Ok(d),
        Tombstoned::NotFound => {
            return Err(AccountError::Unauthorized("account does not exist".into()));
        }
    };
    // First, so that nothing below can keep it from being scheduled.
    ensure_sweep(&app_state, &patreon, &apple, &deletion, now);
    // The deletion id is a bearer secret for the status endpoint: not logged.
    info!("audit account_deletion outcome=accepted user_id={user_id}");

    // Retire the handle at once, so it stops resolving and is never issued
    // again (#132), and drop the cached Patreon snapshot. Best effort: the
    // sweep does both again.
    if let Err(e) = db.retire_handle_if_owned(&handle, &user_id, now).await {
        warn!("Retiring the handle of deleted account {user_id} failed (sweep retries): {e}");
    }
    patreon.cache.invalidate(user_id).await;
    // Revoke the account's agents now, not after the grace: the status
    // endpoint the platform checks also refuses them by the tombstone, so a
    // failure here is logged and left to the sweep.
    if let Err(e) = db.revoke_and_scrub_delegations_of(&user_id, now).await {
        warn!("Revoking the agents of deleted account {user_id} failed (sweep retries): {e}");
    }
    Ok(deletion)
}

/// Accounts whose sweep this process has scheduled and not finished, so a
/// repeated request never starts a second one.
static SWEEPING: std::sync::Mutex<std::collections::BTreeSet<Uuid>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// A place in [`SWEEPING`], given up when the sweep's task ends however it
/// ends.
struct Sweeping(Uuid);

impl Sweeping {
    /// `None` when this process already has a sweep for the account.
    fn claim(user_id: Uuid) -> Option<Self> {
        let first = SWEEPING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(user_id);
        // Built only for the first claim, with the lock released: dropping a
        // `Sweeping` takes the lock and gives the claim up.
        first.then(|| Self(user_id))
    }
}

impl Drop for Sweeping {
    fn drop(&mut self) {
        SWEEPING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// Whether this process has a sweep scheduled for the account.
#[cfg(test)]
pub(crate) fn sweep_is_scheduled(user_id: &Uuid) -> bool {
    SWEEPING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(user_id)
}

/// Schedule the sweep of `deletion` for the end of its grace, unless this
/// process already has. Another instance may run one too: a sweep is
/// idempotent.
fn ensure_sweep(
    app_state: &AppState,
    patreon: &PatreonState,
    apple: &AppleTokens,
    deletion: &AccountDeletion,
    now: i64,
) {
    let delay = deletion.deleted_at + ACCOUNT_DELETION_GRACE_SECONDS - now;
    schedule_sweep(
        app_state.db_store.clone(),
        patreon.clone(),
        apple.clone(),
        deletion.user_id,
        delay,
    );
}

fn accepted(d: &AccountDeletion) -> Response {
    (StatusCode::ACCEPTED, Json(DeletionStatus::from(d))).into_response()
}

/// `GET /account/deletions/:id`: the status of a deletion. No token: the
/// unguessable id is the credential. 404 for an unknown id.
pub async fn get_deletion_status(
    Extension(app_state): Extension<AppState>,
    Path(deletion_id): Path<String>,
) -> Result<Response, AccountError> {
    let user_id = user_id_of(&deletion_id).ok_or(AccountError::NotFound)?;
    match app_state.db_store.get_account_deletion(&user_id).await? {
        Some(d) if crate::oidc::constant_time_eq(&d.deletion_id, &deletion_id) => Ok((
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(DeletionStatus::from(&d)),
        )
            .into_response()),
        _ => Err(AccountError::NotFound),
    }
}

/// Remove everything bound to a deleted account outside its own row. Each
/// step is idempotent. A failure stops the sweep and is returned, so the steps
/// after it do not run. The one step that does not stop at its first failure
/// is the last: [`revoke_apple_tokens`] tries every readable token row before
/// it reports what Apple refused or could not take. A DynamoDB error there
/// still stops it at once.
pub(crate) async fn sweep(
    db: &DynamoDBStore,
    patreon: &PatreonState,
    apple: &AppleTokens,
    deletion: &AccountDeletion,
    now: i64,
) -> Result<(), SweepError> {
    let uid = &deletion.user_id;
    if let Some(handle) = &deletion.handle {
        db.retire_handle_if_owned(handle, uid, deletion.deleted_at)
            .await?;
    }
    db.delete_patreon_link(uid).await?;
    patreon.cache.invalidate(*uid).await;
    // Passkey index rows are kept, revoked as of the deletion: the status
    // route already reports them revoked from the tombstone on, with this
    // same time (#104). Owner-KAS routes are kept and retired (#148).
    let links = db.clear_identity_links_of(uid, deletion.deleted_at).await?;
    let devices = db.delete_device_bindings_of(uid).await?;
    // Not found by the link step: the registrations item names no account.
    let moderator_phones = db.remove_moderator_push_of(uid).await?;
    let agents = db.revoke_and_scrub_delegations_of(uid, now).await?;
    let guardians = db.revoke_and_scrub_guardians_of(uid, now).await?;
    // Last: a deletion that stops here holds nothing but the sealed tokens
    // it still has to revoke.
    let apple_tokens = revoke_apple_tokens(db, apple, uid).await?;
    info!(
        "audit account_deletion outcome=swept user_id={uid} identity_links={} \
         passkeys={} owner_kas_routes={} device_bindings={devices} \
         moderator_phones={moderator_phones} agents={agents} guardians={guardians} \
         apple_tokens={apple_tokens}",
        links.deleted, links.passkeys, links.owner_kas_routes
    );
    Ok(())
}

/// Revoke every stored Sign in with Apple token of the account at Apple,
/// deleting each Apple link that holds one once its token is revoked (the
/// link step left those in place). Apple's answer is per row: every readable
/// row is attempted, and one Apple refused or could not take stays. A
/// DynamoDB error while scanning or deleting a row aborts the sweep (the `?`):
/// it is transient and retried on the schedule. After the rows are attempted,
/// rows that matched the account but could not be read fail the sweep
/// permanently. A permanent failure (a refusal or unreadable rows) is
/// reported ahead of a transient one, since retrying cannot fix it.
async fn revoke_apple_tokens(
    db: &DynamoDBStore,
    apple: &AppleTokens,
    uid: &Uuid,
) -> Result<u32, SweepError> {
    let found = db.apple_tokens_of(uid).await?;
    let mut revoked = 0;
    let mut permanent = None;
    let mut transient = None;
    for row in &found.rows {
        match apple.revoke_stored(row).await {
            Ok(()) => {
                db.delete_apple_link(&row.link_key, uid).await?;
                revoked += 1;
            }
            Err(e) => {
                // Status and Apple's error code only (AppleTokenError's Display).
                error!("audit account_deletion apple_token=revoke_failed user_id={uid}: {e}");
                let first = if e.is_permanent() {
                    &mut permanent
                } else {
                    &mut transient
                };
                if first.is_none() {
                    *first = Some(e);
                }
            }
        }
    }
    if let Some(e) = permanent {
        return Err(e.into());
    }
    if !found.unreadable.is_empty() {
        // The count only: the link keys contain the Apple sub.
        let count = found.unreadable.len();
        error!(
            "audit account_deletion apple_token=unreadable user_id={uid} count={count}: \
             rows kept"
        );
        return Err(SweepError::UnreadableAppleTokens(count));
    }
    match transient {
        Some(e) => Err(e.into()),
        None => Ok(revoked),
    }
}

/// Run the sweep for `user_id` after `delay` seconds, in the background,
/// retrying a transient failure on [`ACCOUNT_DELETION_RETRY_SECONDS`]. A
/// permanent failure ([`SweepError::is_permanent`]) is not retried here.
/// Does nothing when this process already has a sweep for the account.
pub(crate) fn schedule_sweep(
    db: Arc<DynamoDBStore>,
    patreon: PatreonState,
    apple: AppleTokens,
    user_id: Uuid,
    delay: i64,
) -> tokio::task::JoinHandle<()> {
    let claimed = Sweeping::claim(user_id);
    tokio::spawn(async move {
        let Some(_claimed) = claimed else { return };
        let mut wait = delay.max(0);
        let mut retries = ACCOUNT_DELETION_RETRY_SECONDS.iter();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(wait as u64)).await;
            match run_once(&db, &patreon, &apple, &user_id).await {
                Ok(()) => return,
                // `run_once` marked it failed; the startup resume retries it.
                Err(e) if e.is_permanent() => return,
                Err(e) => {
                    warn!("Account deletion sweep for {user_id} failed: {e}");
                    // Track per-run retry budget independently of persisted
                    // cumulative `deletion_attempts` so `resume_unfinished`
                    // gets its full retry schedule after a restart.
                    match retries.next() {
                        Some(&next) => {
                            if let Err(err) = db.record_deletion_failure(&user_id, u32::MAX).await {
                                warn!("Recording the failed sweep for {user_id} failed: {err}");
                            }
                            wait = next;
                        }
                        None => {
                            // Exhausted per-run retries: persist `failed` state,
                            // retrying the status update itself on transient DB
                            // errors so the row does not remain `pending`.
                            let mut marked = db.record_deletion_failure(&user_id, 1).await.is_ok();
                            if !marked {
                                for backoff in [15u64, 30, 60] {
                                    tokio::time::sleep(std::time::Duration::from_secs(backoff))
                                        .await;
                                    match db.mark_deletion_failed(&user_id).await {
                                        Ok(()) => {
                                            marked = true;
                                            break;
                                        }
                                        Err(err) => {
                                            warn!(
                                                "Marking failed sweep for {user_id} failed: {err}"
                                            );
                                        }
                                    }
                                }
                            }
                            if marked {
                                error!(
                                    "audit account_deletion outcome=failed user_id={user_id}: \
                                     retries exhausted; resumes at next startup"
                                );
                            } else {
                                error!(
                                    "audit account_deletion outcome=failed_unmarked user_id={user_id}: \
                                     could not persist failed state after retries"
                                );
                            }
                            return;
                        }
                    }
                }
            }
        }
    })
}

/// One sweep attempt: re-read the tombstone (another instance may have
/// finished it), sweep, mark it complete. A permanent failure marks the
/// deletion `failed` before it is returned.
pub(crate) async fn run_once(
    db: &DynamoDBStore,
    patreon: &PatreonState,
    apple: &AppleTokens,
    user_id: &Uuid,
) -> Result<(), SweepError> {
    let Some(deletion) = db.get_account_deletion(user_id).await? else {
        warn!("Account deletion sweep for {user_id}: no tombstone; nothing to do");
        return Ok(());
    };
    if deletion.state == DeletionState::Completed {
        return Ok(());
    }
    let now = Utc::now().timestamp();
    if let Err(e) = sweep(db, patreon, apple, &deletion, now).await {
        if e.is_permanent() {
            error!(
                "audit account_deletion outcome=failed user_id={user_id}: {e}; \
                 not retried before the next startup"
            );
            if let Err(m) = db.mark_deletion_failed(user_id).await {
                warn!("Marking the deletion of {user_id} failed did not stick: {m}");
            }
        }
        return Err(e);
    }
    db.complete_account_deletion(user_id, now).await?;
    info!("audit account_deletion outcome=completed user_id={user_id}");
    Ok(())
}

/// At startup: resume every deletion whose sweep never completed: the
/// process stopped during the grace or the retries, the retries ran out, or
/// the sweep hit a permanent cause (Apple refused a revocation, stored tokens
/// exist while revocation is not configured, or a stored token row is
/// unreadable) and marked the deletion `failed`.
pub(crate) async fn resume_unfinished(
    db: Arc<DynamoDBStore>,
    patreon: PatreonState,
    apple: AppleTokens,
) {
    let unfinished = match db.list_unfinished_deletions().await {
        Ok(v) => v,
        Err(e) => {
            error!("Listing unfinished account deletions failed: {e}");
            return;
        }
    };
    if !unfinished.is_empty() {
        info!(
            "Resuming {} unfinished account deletion(s)",
            unfinished.len()
        );
    }
    let now = Utc::now().timestamp();
    for d in unfinished {
        let delay = d.deleted_at + ACCOUNT_DELETION_GRACE_SECONDS - now;
        schedule_sweep(db.clone(), patreon.clone(), apple.clone(), d.user_id, delay);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_ids_carry_the_user_and_128_random_bits() {
        let uid = Uuid::new_v4();
        let a = new_deletion_id(&uid).unwrap();
        let b = new_deletion_id(&uid).unwrap();
        assert_ne!(a, b);
        assert_eq!(user_id_of(&a), Some(uid));
        assert_eq!(a.len(), 36 + 1 + 32);
    }

    #[test]
    fn malformed_deletion_ids_are_refused() {
        let uid = Uuid::new_v4();
        for bad in [
            String::new(),
            uid.to_string(),
            format!("{uid}."),
            format!("{uid}.{}", "a".repeat(31)),
            format!("{uid}.{}", "g".repeat(32)),
            format!("not-a-uuid.{}", "a".repeat(32)),
        ] {
            assert_eq!(user_id_of(&bad), None, "{bad}");
        }
    }
}
