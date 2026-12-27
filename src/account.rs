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
//! **The market is told** ([`schedule_market_signal`], owner decision
//! 2026-12-24): [`MARKET_DELETION_SIGNAL_DELAY_SECONDS`] after the deletion,
//! once no token the account held can still create the market's record,
//! identity sends `DELETE /subscriptions/<id>` (`market::deletion`) and
//! tries again with growing gaps until the market answers `204`, giving up
//! with an error after [`MARKET_DELETION_SIGNAL_GIVE_UP_SECONDS`]. The
//! outcome is a mark on the tombstone, which already keeps the account id;
//! no other store holds it. Deletion never waits for the market.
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
    MARKET_DELETION_MAX_CONSECUTIVE_429, MARKET_DELETION_SIGNAL_DELAY_SECONDS,
    MARKET_DELETION_SIGNAL_GIVE_UP_SECONDS, MARKET_DELETION_SIGNAL_MAX_GAP_SECONDS,
};
use crate::db::{
    AccountDeletion, DeletionState, DynamoDBError, DynamoDBStore, MarketSignal, Tombstoned,
};
use crate::market::MarketSource;
use crate::market::deletion::Signalled;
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
        schedule_market_signal(
            app_state.db_store.clone(),
            app_state.market.clone(),
            &existing,
            MARKET_SIGNAL_TIMING,
        );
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
        user.did,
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
    did: String,
    now: i64,
) -> Result<AccountDeletion, AccountError> {
    let db = &app_state.db_store;
    let deletion_id = new_deletion_id(&user_id).map_err(|e| {
        error!("No randomness for a deletion id: {e}");
        AccountError::Internal
    })?;
    // Before the tombstone frees the username: from here the handle has a
    // row, so no registrant is issued it before it is retired (#132). Not
    // best effort; without the row the window lasts until the sweep. A row
    // from before 0.6.0 that holds the account's DID becomes the account's
    // here, so the retirement below removes that DID.
    db.claim_handle_row(&handle, &user_id, &did).await?;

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
    // First, so that nothing below can keep them from being scheduled.
    ensure_sweep(&app_state, &patreon, &apple, &deletion, now);
    schedule_market_signal(
        app_state.db_store.clone(),
        app_state.market.clone(),
        &deletion,
        MARKET_SIGNAL_TIMING,
    );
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

type Accounts = std::sync::Mutex<std::collections::BTreeSet<Uuid>>;

/// Accounts whose sweep this process has scheduled and not finished, so a
/// repeated request never starts a second one.
static SWEEPING: Accounts = std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Accounts this process is telling the market of, likewise.
static SIGNALLING: Accounts = std::sync::Mutex::new(std::collections::BTreeSet::new());

/// A place in one of those sets, given up when its task ends however it
/// ends.
struct InFlight(&'static Accounts, Uuid);

impl InFlight {
    /// `None` when this process already has a task for the account.
    fn claim(set: &'static Accounts, user_id: Uuid) -> Option<Self> {
        let first = set
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(user_id);
        // Built only for the first claim, with the lock released: dropping
        // an `InFlight` takes the lock and gives the claim up.
        first.then(|| Self(set, user_id))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.1);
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

/// Whether this process is telling the market of the account's deletion.
#[cfg(test)]
pub(crate) fn market_signal_is_scheduled(user_id: &Uuid) -> bool {
    SIGNALLING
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
    let claimed = InFlight::claim(&SWEEPING, user_id);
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

/// When the market is told of a deletion, and how its tries are spaced.
#[derive(Clone, Copy)]
pub(crate) struct SignalTiming {
    /// Seconds after the deletion before the first try.
    pub delay: i64,
    /// The wait after failed try `n` (from 0).
    pub gap: fn(u32) -> std::time::Duration,
    /// Seconds after the deletion when identity gives up.
    pub give_up: i64,
}

/// Production's timing: 20 minutes, then a minute doubling to an hour, for
/// 7 days.
pub(crate) const MARKET_SIGNAL_TIMING: SignalTiming = SignalTiming {
    delay: MARKET_DELETION_SIGNAL_DELAY_SECONDS,
    gap: market_signal_gap,
    give_up: MARKET_DELETION_SIGNAL_GIVE_UP_SECONDS,
};

/// A minute after the first failed try, doubling, at most an hour.
fn market_signal_gap(n: u32) -> std::time::Duration {
    let secs = (60i64 << n.min(6)).min(MARKET_DELETION_SIGNAL_MAX_GAP_SECONDS);
    std::time::Duration::from_secs(secs as u64)
}

fn market_signalling(market: &Option<MarketSource>) -> Option<&MarketSource> {
    market.as_ref().filter(|m| m.signals_deletions())
}

/// Record how telling the market ended; a storage failure is logged, and
/// the next startup tells it again (the call is repeatable).
async fn record_market_signal(db: &DynamoDBStore, user_id: &Uuid, signal: MarketSignal) {
    let now = Utc::now().timestamp();
    if let Err(e) = db.record_market_signal(user_id, signal, now).await {
        warn!(
            "Recording the market deletion signal of {user_id} failed (sent again at startup): {e}"
        );
    }
}

/// Tell the market of `deletion` in the background, unless the signal is
/// off, the market has been told, or this process is already telling it.
/// The first try is `timing.delay` after the deletion; each failure waits
/// `timing.gap` longer, until `timing.give_up` after the deletion, when it
/// is recorded as abandoned with an error.
pub(crate) fn schedule_market_signal(
    db: Arc<DynamoDBStore>,
    market: Arc<Option<MarketSource>>,
    deletion: &AccountDeletion,
    timing: SignalTiming,
) -> Option<tokio::task::JoinHandle<()>> {
    if market_signalling(&market).is_none() || deletion.market_signal.is_some() {
        return None;
    }
    let (user_id, deleted_at) = (deletion.user_id, deletion.deleted_at);
    let claimed = InFlight::claim(&SIGNALLING, user_id)?;
    Some(tokio::spawn(async move {
        let _claimed = claimed;
        let Some(market) = market_signalling(&market) else {
            return;
        };
        let first = deleted_at + timing.delay - Utc::now().timestamp();
        tokio::time::sleep(std::time::Duration::from_secs(first.max(0) as u64)).await;
        let mut failures = 0u32;
        loop {
            if market.signal_deletion(&user_id).await == Signalled::Done {
                record_market_signal(&db, &user_id, MarketSignal::Sent).await;
                info!("audit account_deletion market_signal=sent user_id={user_id}");
                return;
            }
            if Utc::now().timestamp() >= deleted_at + timing.give_up {
                record_market_signal(&db, &user_id, MarketSignal::Abandoned).await;
                error!(
                    "audit account_deletion market_signal=abandoned user_id={user_id}: the market \
                     did not answer 204 within {} days; its record for the account may remain",
                    timing.give_up / 86400
                );
                return;
            }
            tokio::time::sleep((timing.gap)(failures)).await;
            failures = failures.saturating_add(1);
        }
    }))
}

/// At startup: tell the market of every deletion it has not been told of.
/// One deleted within `timing.give_up` is scheduled as at its deletion. An
/// older one (deleted before the signal existed) gets one call, one at a
/// time ([`signal_earlier`]), so a market outage at go-live abandons none.
pub(crate) async fn resume_market_signals(
    db: Arc<DynamoDBStore>,
    market: Arc<Option<MarketSource>>,
    timing: SignalTiming,
) {
    if market_signalling(&market).is_none() {
        return;
    }
    let due = match db.list_unsignalled_deletions().await {
        Ok(v) => v,
        Err(e) => {
            error!("Listing deletions the market has not been told of failed: {e}");
            return;
        }
    };
    if due.is_empty() {
        return;
    }
    info!("Telling the market of {} account deletion(s)", due.len());
    let (recent, earlier) = split_due(due, Utc::now().timestamp(), timing);
    for d in &recent {
        schedule_market_signal(db.clone(), market.clone(), d, timing);
    }
    if let Some(source) = market_signalling(&market) {
        signal_earlier(&db, source, &earlier).await;
    }
}

/// Deletions still within `timing.give_up` (scheduled as usual), and older
/// ones (one call each).
fn split_due(
    due: Vec<AccountDeletion>,
    now: i64,
    timing: SignalTiming,
) -> (Vec<AccountDeletion>, Vec<AccountDeletion>) {
    due.into_iter()
        .partition(|d| now < d.deleted_at + timing.give_up)
}

/// One call each, in turn, paced (`market::deletion::Pace`). A
/// failure every call would meet (the market down, or refusing identity's
/// token) stops the rest until the next startup; a `404`, this account's
/// alone, is skipped and left for the next startup, so one never holds back
/// the others; a `429` waits out its `Retry-After` and calls again, at
/// most [`MARKET_DELETION_MAX_CONSECUTIVE_429`] times in a row.
pub(crate) async fn signal_earlier(
    db: &DynamoDBStore,
    source: &MarketSource,
    earlier: &[AccountDeletion],
) {
    for (i, d) in earlier.iter().enumerate() {
        let Some(_claimed) = InFlight::claim(&SIGNALLING, d.user_id) else {
            continue;
        };
        // A `429` is the market's limit, not a failure: the pace already
        // holds every call for its `Retry-After`, then the same account goes
        // again, neither skipped nor ending the pass, unless the limit never
        // lifts (`MARKET_DELETION_MAX_CONSECUTIVE_429` in a row).
        let mut answer = Signalled::TooMany;
        for _ in 0..MARKET_DELETION_MAX_CONSECUTIVE_429 {
            answer = source.signal_deletion(&d.user_id).await;
            if answer != Signalled::TooMany {
                break;
            }
        }
        match answer {
            Signalled::Done => {}
            Signalled::NotAnAccount => continue,
            Signalled::NotYet | Signalled::TooMany => {
                error!(
                    "market deletion signal: {} earlier deletion(s) left for the next start",
                    earlier.len() - i
                );
                return;
            }
        }
        record_market_signal(db, &d.user_id, MarketSignal::Sent).await;
        info!(
            "audit account_deletion market_signal=sent user_id={}",
            d.user_id
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletions_older_than_the_give_up_get_one_call() {
        let at = |deleted_at: i64| AccountDeletion {
            user_id: Uuid::new_v4(),
            deletion_id: String::new(),
            state: DeletionState::Completed,
            deleted_at,
            completed_at: None,
            attempts: 0,
            handle: None,
            market_signal: None,
        };
        let now = 10 * 86400;
        let week = MARKET_SIGNAL_TIMING.give_up;
        let (fresh, edge, old) = (at(now - 60), at(now - week + 1), at(now - week));
        let (recent, earlier) = split_due(
            vec![fresh.clone(), edge.clone(), old.clone()],
            now,
            MARKET_SIGNAL_TIMING,
        );
        assert_eq!(recent, [fresh, edge]);
        assert_eq!(earlier, [old]);
    }

    #[test]
    fn the_market_is_retried_after_a_minute_doubling_to_an_hour() {
        let secs: Vec<u64> = (0..9).map(|n| market_signal_gap(n).as_secs()).collect();
        assert_eq!(secs, [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
        assert_eq!(market_signal_gap(u32::MAX).as_secs(), 3600);
        assert_eq!(MARKET_SIGNAL_TIMING.delay, 1200);
        assert_eq!(MARKET_SIGNAL_TIMING.give_up, 7 * 86400);
    }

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
