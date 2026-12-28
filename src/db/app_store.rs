//! App Store membership storage, on existing tables (no new table, no new IAM
//! grant).
//!
//! - **The link**: an `identity_links` item `appstore#<original_transaction_id>`
//!   with `user_id` and `created_at`. It binds a subscription to one account
//!   and holds no token, so the deletion sweep's link step removes it.
//! - **The state**: a map attribute `app_store` on the account's `credentials`
//!   row, keyed by original transaction id. Each value is
//!   `{transaction_id?, product_id, environment, expires_at,
//!   grace_expires_at?, revoked_at?, last_signed_at}`, all times unix
//!   seconds. `transaction_id` names the billing period the entry describes.
//!
//! Ordering is by the transaction's `last_signed_at` (Apple's `signedDate`)
//! and the `original_transaction_id`, never by the bytes of a JWS: an ECDSA
//! signature is malleable, so two different byte strings verify for one
//! payload. The JWS itself is not stored. A snapshot of an earlier billing
//! period (another `transaction_id`, ending before the stored one) never
//! changes an entry, however late it was signed; a snapshot of a later period
//! (another `transaction_id`, ending after it) applies, however early it was
//! signed.

use super::agent_state::{classify, n, s};
use super::publishing::{self, PublishingSuspension};
use super::{DynamoDBError, DynamoDBStore, account};
use crate::app_store::Environment;
use aws_sdk_dynamodb::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError;
use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::types::{
    AttributeValue, ConditionCheck, ReturnValuesOnConditionCheckFailure, TransactWriteItem, Update,
};
use log::warn;
use std::collections::HashMap;
use uuid::Uuid;

const ATTR: &str = "app_store";
const LINK_PREFIX: &str = "appstore#";

fn link_pk(otid: &str) -> String {
    format!("{LINK_PREFIX}{otid}")
}

/// One subscription's stored state. The key in the map is
/// `original_transaction_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppStoreRecord {
    pub original_transaction_id: String,
    /// The `transactionId` of the snapshot: which billing period it
    /// describes. `None` on an entry stored before it was kept (unknown).
    pub transaction_id: Option<String>,
    pub product_id: String,
    pub environment: Environment,
    /// Apple's `purchaseDate` (unix seconds) for monotonic billing-period
    /// ordering across plan duration changes (e.g. annual -> monthly).
    pub purchase_at: Option<i64>,
    pub expires_at: i64,
    pub grace_expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub last_signed_at: i64,
    /// Apple's `autoRenewStatus` from the last renewal info a notification
    /// carried with this subscription's transaction: whether it renews at
    /// `expires_at`. `None` until one has. Only renewal info speaks about
    /// it, so a write with `None` (the app's post, a notification without
    /// renewal info) leaves the stored value alone; it is never removed.
    pub will_renew: Option<bool>,
}

/// Outcome of [`DynamoDBStore::bind_app_store_link`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkOutcome {
    /// The subscription is now bound to this account.
    Bound,
    /// It was already bound to this account.
    AlreadyYours,
    /// It is bound to another account; nothing was written.
    BoundElsewhere,
}

/// Outcome of [`DynamoDBStore::put_app_store_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateOutcome {
    /// The record was written.
    Applied,
    /// A record with a later `last_signed_at` is stored; nothing changed.
    Stale,
    /// The snapshot is of an earlier billing period: another transaction
    /// that ends before the stored one. Nothing changed.
    PastPeriod,
    /// The snapshot is of another environment than the stored entry (a
    /// Sandbox snapshot of a Production record). Nothing changed.
    OtherEnvironment,
    /// The account has no live row (unknown or deleted); nothing was written.
    AccountGone,
}

/// What a state write does to the stored `grace_expires_at`. Only renewal
/// info knows the grace period, and only notifications carry it, so a
/// client's post, and a notification without renewal info, is `Keep` and
/// never changes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraceUpdate {
    /// Leave a stored grace as it is; a new entry gets none. The record's own
    /// `grace_expires_at` is ignored.
    Keep,
    /// Store this grace (or clear it with `None`), whatever the record says.
    Set(Option<i64>),
}

/// What one consistent read of the `credentials` row yields for a mint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishingState {
    pub suspension: Option<PublishingSuspension>,
    pub app_store: Vec<AppStoreRecord>,
    /// The account's market.arkavo.com purchases (checkout session ids,
    /// sorted), from `market_links` (#141).
    pub market_links: Vec<String>,
    /// An operator's unrevoked publishing approval, with its end
    /// (`publishing_approval`, read fail closed: absent, malformed or
    /// revoked is `None`). Whether it holds depends on the time: read it
    /// through [`PublishingState::approved_at`].
    pub approval: Option<super::publishing_approval::Approval>,
}

impl PublishingState {
    /// Whether an approval holds at `now`: unrevoked, and before its end if
    /// it has one.
    pub fn approved_at(&self, now: i64) -> bool {
        self.approval.is_some_and(|a| a.holds_at(now))
    }
}

fn environment_str(e: Environment) -> &'static str {
    match e {
        Environment::Production => "Production",
        Environment::Sandbox => "Sandbox",
    }
}

fn parse_environment(v: &str) -> Option<Environment> {
    match v {
        "Production" => Some(Environment::Production),
        "Sandbox" => Some(Environment::Sandbox),
        _ => None,
    }
}

fn to_attr(rec: &AppStoreRecord) -> AttributeValue {
    let mut m = HashMap::new();
    if let Some(tid) = &rec.transaction_id {
        m.insert("transaction_id".to_string(), s(tid));
    }
    m.insert("product_id".to_string(), s(&rec.product_id));
    m.insert(
        "environment".to_string(),
        s(environment_str(rec.environment)),
    );
    if let Some(p) = rec.purchase_at {
        m.insert("purchase_at".to_string(), n(p));
    }
    m.insert("expires_at".to_string(), n(rec.expires_at));
    if let Some(g) = rec.grace_expires_at {
        m.insert("grace_expires_at".to_string(), n(g));
    }
    if let Some(r) = rec.revoked_at {
        m.insert("revoked_at".to_string(), n(r));
    }
    m.insert("last_signed_at".to_string(), n(rec.last_signed_at));
    if let Some(w) = rec.will_renew {
        m.insert("will_renew".to_string(), AttributeValue::Bool(w));
    }
    AttributeValue::M(m)
}

/// Parse one stored record. `None` for a malformed one.
fn from_attr(otid: &str, v: &AttributeValue) -> Option<AppStoreRecord> {
    let m = v.as_m().ok()?;
    let text = |k: &str| m.get(k).and_then(|v| v.as_s().ok()).cloned();
    let num = |k: &str| {
        m.get(k)
            .and_then(|v| v.as_n().ok())
            .and_then(|v| v.parse::<i64>().ok())
    };
    // An optional field that is present but unreadable makes the record
    // malformed: dropping a `revoked_at` would grant what a refund removed.
    let optional = |k: &str| match m.get(k) {
        None => Some(None),
        Some(_) => num(k).map(Some),
    };
    let transaction_id = match m.get("transaction_id") {
        None => None,
        Some(v) => Some(v.as_s().ok()?.clone()),
    };
    Some(AppStoreRecord {
        original_transaction_id: otid.to_string(),
        transaction_id,
        product_id: text("product_id")?,
        environment: parse_environment(&text("environment")?)?,
        purchase_at: optional("purchase_at")?,
        expires_at: num("expires_at")?,
        grace_expires_at: optional("grace_expires_at")?,
        revoked_at: optional("revoked_at")?,
        last_signed_at: num("last_signed_at")?,
        // A display hint, never a grant: an unreadable one is unknown rather
        // than a malformed record, which would grant nothing.
        will_renew: m.get("will_renew").and_then(|v| v.as_bool().ok()).copied(),
    })
}

/// Whether `incoming` is from an earlier billing period than `stored`.
/// Uses monotonic `purchase_at` when both carry it (with `expires_at` as
/// tie-breaker), falling back to `expires_at` for legacy records.
pub(crate) fn app_store_is_past_period(stored: &AppStoreRecord, incoming: &AppStoreRecord) -> bool {
    let different_tid = matches!(
        (&stored.transaction_id, &incoming.transaction_id),
        (Some(stored_tid), Some(tid)) if stored_tid != tid
    );
    if !different_tid {
        return false;
    }
    match (stored.purchase_at, incoming.purchase_at) {
        (Some(sp), Some(ip)) => sp > ip || (sp == ip && stored.expires_at > incoming.expires_at),
        _ => stored.expires_at > incoming.expires_at,
    }
}

/// Whether `incoming` is from a strictly newer billing period than `stored`.
pub(crate) fn app_store_is_newer_period(
    stored: &AppStoreRecord,
    incoming: &AppStoreRecord,
) -> bool {
    let different_tid = matches!(
        (&stored.transaction_id, &incoming.transaction_id),
        (Some(stored_tid), Some(tid)) if stored_tid != tid
    );
    if !different_tid {
        return false;
    }
    match (stored.purchase_at, incoming.purchase_at) {
        (Some(sp), Some(ip)) => sp < ip || (sp == ip && stored.expires_at < incoming.expires_at),
        _ => stored.expires_at < incoming.expires_at,
    }
}

/// What a field-level update of an entry came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryUpdate {
    /// Applied, or refused for the reason given.
    Done(StateOutcome),
    /// The row is live but holds no entry for the subscription yet.
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeriodMatch {
    Any,
    SameOrLegacy,
    Different,
}

/// Why the update's condition refused `rec`, given the row it was checked
/// against. The checks mirror the condition's clauses in order. Only the
/// tombstone marker and the subscription's own entry are read from the row
/// (which is the whole `credentials` item, so it is never logged).
fn refusal(row: Option<&HashMap<String, AttributeValue>>, rec: &AppStoreRecord) -> EntryUpdate {
    let Some(row) = row.filter(|r| !account::is_tombstone(r)) else {
        return EntryUpdate::Done(StateOutcome::AccountGone);
    };
    let otid = &rec.original_transaction_id;
    let Some(entry) = row
        .get(ATTR)
        .and_then(|m| m.as_m().ok())
        .and_then(|m| m.get(otid))
    else {
        return EntryUpdate::Absent;
    };
    // An unreadable entry refuses every update (it grants nothing).
    let Some(stored) = from_attr(otid, entry) else {
        return EntryUpdate::Done(StateOutcome::Stale);
    };
    if stored.environment != rec.environment {
        return EntryUpdate::Done(StateOutcome::OtherEnvironment);
    }
    EntryUpdate::Done(if app_store_is_past_period(&stored, rec) {
        StateOutcome::PastPeriod
    } else {
        StateOutcome::Stale
    })
}

fn is_different_period_on_row(
    row: Option<&HashMap<String, AttributeValue>>,
    rec: &AppStoreRecord,
) -> bool {
    let Some(tid) = rec.transaction_id.as_deref() else {
        return false;
    };
    let Some(row) = row.filter(|r| !account::is_tombstone(r)) else {
        return false;
    };
    let Some(entry) = row
        .get(ATTR)
        .and_then(|m| m.as_m().ok())
        .and_then(|m| m.get(&rec.original_transaction_id))
    else {
        return false;
    };
    let Some(stored) = from_attr(&rec.original_transaction_id, entry) else {
        return false;
    };
    stored.environment == rec.environment
        && stored.transaction_id.as_deref().is_some_and(|s| s != tid)
}

/// The pause before the one retry of an App Store state write that met a
/// transaction in flight on the buyer's row. A `TransactWriteItems` holds
/// its items for tens of milliseconds.
const STATE_WRITE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(100);

/// DynamoDB's code for a write refused because the item is part of a
/// transaction in flight.
fn is_transaction_conflict_code(code: Option<&str>) -> bool {
    code == Some("TransactionConflictException")
}

/// [`classify`] for the App Store entry writes, which tell a transaction in
/// flight on the row apart ([`DynamoDBError::TransactionConflict`], not
/// logged here: [`DynamoDBStore::put_app_store_state`] retries it, and its
/// caller logs a second failure).
fn classify_entry_write<E, R>(err: SdkError<E, R>, table: &str) -> DynamoDBError
where
    E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
    R: std::fmt::Debug,
{
    let code = err.as_service_error().and_then(|e| e.code());
    if is_transaction_conflict_code(code) {
        return DynamoDBError::TransactionConflict;
    }
    classify(err, table)
}

/// Run `attempt`, and once more after `delay` (plus up to 50 ms of jitter, so
/// parallel posts do not meet again) if it reported a transaction in flight.
async fn retry_once_on_transaction_conflict<T, F, Fut>(
    delay: std::time::Duration,
    mut attempt: F,
) -> Result<T, DynamoDBError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, DynamoDBError>>,
{
    match attempt().await {
        Err(DynamoDBError::TransactionConflict) => {
            let jitter_ms = u64::from(chrono::Utc::now().timestamp_subsec_nanos() % 50);
            let jitter = std::time::Duration::from_millis(jitter_ms);
            tokio::time::sleep(
                delay
                    + if delay.is_zero() {
                        std::time::Duration::ZERO
                    } else {
                        jitter
                    },
            )
            .await;
            attempt().await
        }
        other => other,
    }
}

impl DynamoDBStore {
    fn live_account_check(&self, user_id: &Uuid) -> Result<ConditionCheck, DynamoDBError> {
        ConditionCheck::builder()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .condition_expression(account::LIVE_ROW)
            .build()
            .map_err(|e| DynamoDBError::Internal(format!("build live account check failed: {e}")))
    }

    /// Atomically bind `appstore#<otid>` to `user_id` while verifying
    /// `credentials[user_id]` satisfies `LIVE_ROW` via `TransactWriteItems`.
    /// Because both checks run in one transaction, a bind for a dead account
    /// or during a transient failure never writes an orphaned link or disturbs
    /// an existing binding.
    pub async fn bind_app_store_link(
        &self,
        otid: &str,
        user_id: &Uuid,
    ) -> Result<LinkOutcome, DynamoDBError> {
        let now = chrono::Utc::now().timestamp();
        let live_check = self.live_account_check(user_id)?;

        for _ in 0..3 {
            // Attempt 1: brand-new binding (`attribute_not_exists(link_pk)`).
            let create_link = Update::builder()
                .table_name(&self.identity_links_table)
                .key("link_pk", s(&link_pk(otid)))
                .update_expression("SET user_id = :uid, created_at = :now")
                .condition_expression("attribute_not_exists(link_pk)")
                .expression_attribute_values(":uid", s(&user_id.to_string()))
                .expression_attribute_values(":now", n(now))
                .build()
                .map_err(|e| {
                    DynamoDBError::Internal(format!("build app store link create failed: {e}"))
                })?;
            match self
                .client
                .transact_write_items()
                .transact_items(TransactWriteItem::builder().update(create_link).build())
                .transact_items(
                    TransactWriteItem::builder()
                        .condition_check(live_check.clone())
                        .build(),
                )
                .send()
                .await
            {
                Ok(_) => return Ok(LinkOutcome::Bound),
                Err(e) => {
                    if let SdkError::ServiceError(ref se) = e
                        && let TransactWriteItemsError::TransactionCanceledException(canceled) =
                            se.err()
                    {
                        let reasons = canceled.cancellation_reasons();
                        if reasons.get(1).and_then(|r| r.code()) == Some("ConditionalCheckFailed") {
                            return Err(DynamoDBError::AccountGone);
                        }
                        if reasons
                            .iter()
                            .any(|r| r.code() == Some("TransactionConflict"))
                        {
                            continue;
                        }
                        if reasons.first().and_then(|r| r.code()) != Some("ConditionalCheckFailed")
                        {
                            return Err(classify(e, &self.identity_links_table));
                        }
                    } else {
                        return Err(classify(e, &self.identity_links_table));
                    }
                }
            }

            // Attempt 2: already bound to `user_id` (preserves `created_at`).
            let rebind_link = Update::builder()
                .table_name(&self.identity_links_table)
                .key("link_pk", s(&link_pk(otid)))
                .update_expression(
                    "SET user_id = :uid, created_at = if_not_exists(created_at, :now)",
                )
                .condition_expression("user_id = :uid")
                .expression_attribute_values(":uid", s(&user_id.to_string()))
                .expression_attribute_values(":now", n(now))
                .build()
                .map_err(|e| {
                    DynamoDBError::Internal(format!("build app store rebind failed: {e}"))
                })?;
            match self
                .client
                .transact_write_items()
                .transact_items(TransactWriteItem::builder().update(rebind_link).build())
                .transact_items(
                    TransactWriteItem::builder()
                        .condition_check(live_check.clone())
                        .build(),
                )
                .send()
                .await
            {
                Ok(_) => return Ok(LinkOutcome::AlreadyYours),
                Err(e) => {
                    if let SdkError::ServiceError(ref se) = e
                        && let TransactWriteItemsError::TransactionCanceledException(canceled) =
                            se.err()
                    {
                        let reasons = canceled.cancellation_reasons();
                        if reasons.get(1).and_then(|r| r.code()) == Some("ConditionalCheckFailed") {
                            return Err(DynamoDBError::AccountGone);
                        }
                        if reasons
                            .iter()
                            .any(|r| r.code() == Some("TransactionConflict"))
                        {
                            continue;
                        }
                        if reasons.first().and_then(|r| r.code()) == Some("ConditionalCheckFailed")
                        {
                            return Ok(LinkOutcome::BoundElsewhere);
                        }
                    }
                    return Err(classify(e, &self.identity_links_table));
                }
            }
        }
        Err(DynamoDBError::Internal(
            "app store link transaction conflicted on every attempt".into(),
        ))
    }

    /// Atomically move `appstore#<otid>` from `from` to `to` while verifying
    /// `credentials[to]` satisfies `LIVE_ROW` via `TransactWriteItems`. If
    /// `to` is dead or storage errors, `from`'s existing link is never deleted
    /// or modified.
    pub async fn move_app_store_link(
        &self,
        otid: &str,
        from: &Uuid,
        to: &Uuid,
    ) -> Result<bool, DynamoDBError> {
        let now = chrono::Utc::now().timestamp();
        let move_link = Update::builder()
            .table_name(&self.identity_links_table)
            .key("link_pk", s(&link_pk(otid)))
            .update_expression("SET user_id = :to, created_at = :now")
            .condition_expression("user_id = :from")
            .expression_attribute_values(":from", s(&from.to_string()))
            .expression_attribute_values(":to", s(&to.to_string()))
            .expression_attribute_values(":now", n(now))
            .build()
            .map_err(|e| DynamoDBError::Internal(format!("build app store move failed: {e}")))?;
        let live_check = self.live_account_check(to)?;

        match self
            .client
            .transact_write_items()
            .transact_items(TransactWriteItem::builder().update(move_link).build())
            .transact_items(
                TransactWriteItem::builder()
                    .condition_check(live_check)
                    .build(),
            )
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(e) => {
                if let SdkError::ServiceError(ref se) = e
                    && let TransactWriteItemsError::TransactionCanceledException(canceled) =
                        se.err()
                {
                    let reasons = canceled.cancellation_reasons();
                    if reasons.get(1).and_then(|r| r.code()) == Some("ConditionalCheckFailed") {
                        return Err(DynamoDBError::AccountGone);
                    }
                    if reasons.first().and_then(|r| r.code()) == Some("ConditionalCheckFailed")
                        || reasons
                            .iter()
                            .any(|r| r.code() == Some("TransactionConflict"))
                    {
                        return Ok(false);
                    }
                }
                Err(classify(e, &self.identity_links_table))
            }
        }
    }

    /// The account a subscription is bound to. A consistent read.
    pub async fn app_store_link_owner(&self, otid: &str) -> Result<Option<Uuid>, DynamoDBError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.identity_links_table)
            .key("link_pk", s(&link_pk(otid)))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| self.map_get_item_err(&self.identity_links_table, e))?;
        let Some(item) = out.item else {
            return Ok(None);
        };
        let user_id = item
            .get("user_id")
            .and_then(|v| v.as_s().ok())
            .ok_or_else(|| DynamoDBError::Internal("app store link has no user_id".into()))?;
        Ok(Some(Uuid::parse_str(user_id)?))
    }

    /// Store a subscription's state on the account's `credentials` row.
    ///
    /// Every write is conditional on `LIVE_ROW`, and an update of an existing
    /// entry on these rules besides:
    ///
    /// - **Environment.** A snapshot of another environment never changes an
    ///   entry, so a Sandbox snapshot cannot flip a Production record.
    /// - **Past period.** A snapshot of another transaction that ends before
    ///   the stored one describes an earlier billing period (a REFUND of last
    ///   month, signed when it is sent) and never changes the entry. A stored
    ///   entry without a `transaction_id` is unknown and skips this rule.
    /// - **Newer period.** A snapshot of another transaction that ends
    ///   later than the stored one applies whatever its `last_signed_at`.
    ///   Any later snapshot of that period carries its id, so it falls under
    ///   the signed order and its own refund still revokes.
    /// - **Signed order.** Except for a newer period, the incoming
    ///   `last_signed_at` must be later than the stored one, or equal to it unless that would replace a stored
    ///   `revoked_at` with a snapshot that has none (two snapshots signed in
    ///   the same second apply in arrival order, but a refund is never undone
    ///   by a tie).
    ///
    /// An existing entry is updated field by field, so a field the write does
    /// not own (`grace_expires_at` under [`GraceUpdate::Keep`]) is left
    /// alone; the whole entry is written only when it is new. DynamoDB
    /// rejects overlapping document paths in one expression and cannot create
    /// a map and a key in it at once, so the attempts are conditional
    /// updates, each atomic: update the existing entry; else ensure the map
    /// and insert the entry if absent; else (a concurrent insert won) update
    /// once more. A refused update reports why from the row its condition was
    /// checked against (returned with the refusal, so no second read): the
    /// account is gone, the snapshot is of another environment or of a past
    /// period, or it is stale.
    ///
    /// A write that meets a transaction in flight on the row is tried once
    /// more after a short pause (#193's purchase-sync retry): binding a
    /// subscription's link holds a condition check on the buyer's row for
    /// one `TransactWriteItems`, so a parallel post for the same account can
    /// meet it. Every step is conditional on `last_signed_at`, so running
    /// the sequence again after a partial attempt applies the same snapshot.
    pub async fn put_app_store_state(
        &self,
        user_id: &Uuid,
        rec: &AppStoreRecord,
        grace: GraceUpdate,
    ) -> Result<StateOutcome, DynamoDBError> {
        retry_once_on_transaction_conflict(STATE_WRITE_RETRY_DELAY, || {
            self.put_app_store_state_once(user_id, rec, grace)
        })
        .await
    }

    async fn put_app_store_state_once(
        &self,
        user_id: &Uuid,
        rec: &AppStoreRecord,
        grace: GraceUpdate,
    ) -> Result<StateOutcome, DynamoDBError> {
        if let EntryUpdate::Done(outcome) = self.update_app_store_entry(user_id, rec, grace).await?
        {
            return Ok(outcome);
        }
        if self.insert_app_store_entry(user_id, rec, grace).await? {
            return Ok(StateOutcome::Applied);
        }
        // A concurrent insert won, or the row is no longer live.
        match self.update_app_store_entry(user_id, rec, grace).await? {
            EntryUpdate::Done(outcome) => Ok(outcome),
            // Nothing removes an entry from a live row.
            EntryUpdate::Absent => Err(DynamoDBError::Internal(
                "app store entry neither insertable nor present".into(),
            )),
        }
    }

    /// Update the fields of an existing entry. When `grace` is
    /// [`GraceUpdate::Keep`] and `rec` carries a `transaction_id`, keep
    /// `#grace` on same/legacy periods but clear `#grace` when advancing to a
    /// different billing period so an earlier period's grace cannot bleed into
    /// a newer period.
    async fn update_app_store_entry(
        &self,
        user_id: &Uuid,
        rec: &AppStoreRecord,
        grace: GraceUpdate,
    ) -> Result<EntryUpdate, DynamoDBError> {
        if grace == GraceUpdate::Keep && rec.transaction_id.is_some() {
            match self
                .update_app_store_entry_once(
                    user_id,
                    rec,
                    GraceUpdate::Keep,
                    PeriodMatch::SameOrLegacy,
                )
                .await?
            {
                Ok(outcome) => return Ok(EntryUpdate::Done(outcome)),
                Err(refused_row) => {
                    if is_different_period_on_row(refused_row.as_ref(), rec) {
                        return match self
                            .update_app_store_entry_once(
                                user_id,
                                rec,
                                GraceUpdate::Set(None),
                                PeriodMatch::Different,
                            )
                            .await?
                        {
                            Ok(outcome) => Ok(EntryUpdate::Done(outcome)),
                            Err(row2) => Ok(refusal(row2.as_ref(), rec)),
                        };
                    }
                    return Ok(refusal(refused_row.as_ref(), rec));
                }
            }
        }
        match self
            .update_app_store_entry_once(user_id, rec, grace, PeriodMatch::Any)
            .await?
        {
            Ok(outcome) => Ok(EntryUpdate::Done(outcome)),
            Err(refused_row) => Ok(refusal(refused_row.as_ref(), rec)),
        }
    }

    async fn update_app_store_entry_once(
        &self,
        user_id: &Uuid,
        rec: &AppStoreRecord,
        grace: GraceUpdate,
        period_match: PeriodMatch,
    ) -> Result<Result<StateOutcome, Option<HashMap<String, AttributeValue>>>, DynamoDBError> {
        let table = &self.credentials_table;
        let entry = "#as.#otid";
        // The environment is never changed: the condition requires it equal.
        let mut sets = vec![
            format!("{entry}.#pid = :pid"),
            format!("{entry}.#exp = :exp"),
            format!("{entry}.#signed = :signed"),
        ];
        let mut removes = Vec::new();
        match rec.transaction_id {
            Some(_) => sets.push(format!("{entry}.#tid = :tid")),
            None => removes.push(format!("{entry}.#tid")),
        }
        match rec.purchase_at {
            Some(_) => sets.push(format!("{entry}.#pur = :pur")),
            None => removes.push(format!("{entry}.#pur")),
        }
        match rec.revoked_at {
            Some(_) => sets.push(format!("{entry}.#rev = :rev")),
            None => removes.push(format!("{entry}.#rev")),
        }
        // Set only: `None` keeps what renewal info last said.
        if rec.will_renew.is_some() {
            sets.push(format!("{entry}.#wr = :wr"));
        }
        match grace {
            GraceUpdate::Keep => {}
            GraceUpdate::Set(Some(_)) => sets.push(format!("{entry}.#grace = :grace")),
            GraceUpdate::Set(None) => removes.push(format!("{entry}.#grace")),
        }
        let mut expression = format!("SET {}", sets.join(", "));
        if !removes.is_empty() {
            expression.push_str(&format!(" REMOVE {}", removes.join(", ")));
        }
        // Another transaction from an earlier billing period is refused. Uses
        // monotonic `purchase_at` when both carry it (with `expires_at` as
        // tie-breaker), falling back to `expires_at` for legacy records.
        let period = if rec.transaction_id.is_some() {
            if rec.purchase_at.is_some() {
                format!(
                    " AND (attribute_not_exists({entry}.#tid) OR {entry}.#tid = :tid OR \
                     (attribute_exists({entry}.#pur) AND ({entry}.#pur < :pur OR ({entry}.#pur = :pur AND {entry}.#exp <= :exp))) OR \
                     (attribute_not_exists({entry}.#pur) AND {entry}.#exp <= :exp))"
                )
            } else {
                format!(
                    " AND (attribute_not_exists({entry}.#tid) OR {entry}.#tid = :tid OR \
                     {entry}.#exp <= :exp)"
                )
            }
        } else {
            String::new()
        };
        let period_guard = match period_match {
            PeriodMatch::Any => String::new(),
            PeriodMatch::SameOrLegacy => {
                format!(" AND (attribute_not_exists({entry}.#tid) OR {entry}.#tid = :tid)")
            }
            PeriodMatch::Different => {
                format!(" AND attribute_exists({entry}.#tid) AND {entry}.#tid <> :tid")
            }
        };
        // A tie replaces a stored snapshot unless that drops its revocation.
        let signed_order = if rec.revoked_at.is_some() {
            format!("{entry}.#signed <= :signed")
        } else {
            format!(
                "({entry}.#signed < :signed OR \
                 ({entry}.#signed = :signed AND attribute_not_exists({entry}.#rev)))"
            )
        };
        // A strictly newer billing period applies whatever its signing time.
        let ordering = if rec.transaction_id.is_some() {
            if rec.purchase_at.is_some() {
                format!(
                    "((attribute_exists({entry}.#tid) AND {entry}.#tid <> :tid AND \
                     ((attribute_exists({entry}.#pur) AND ({entry}.#pur < :pur OR ({entry}.#pur = :pur AND {entry}.#exp < :exp))) OR \
                      (attribute_not_exists({entry}.#pur) AND {entry}.#exp < :exp))) OR {signed_order})"
                )
            } else {
                format!(
                    "((attribute_exists({entry}.#tid) AND {entry}.#tid <> :tid AND \
                     {entry}.#exp < :exp) OR {signed_order})"
                )
            }
        } else {
            signed_order
        };
        let mut update = self
            .client
            .update_item()
            .table_name(table)
            .key("user_id", s(&user_id.to_string()))
            .update_expression(expression)
            .condition_expression(format!(
                "{} AND attribute_exists({entry}) AND {entry}.#env = :env{period}{period_guard} AND {ordering}",
                account::LIVE_ROW
            ))
            .return_values_on_condition_check_failure(ReturnValuesOnConditionCheckFailure::AllOld)
            .expression_attribute_names("#as", ATTR)
            .expression_attribute_names("#otid", &rec.original_transaction_id)
            .expression_attribute_names("#pid", "product_id")
            .expression_attribute_names("#env", "environment")
            .expression_attribute_names("#pur", "purchase_at")
            .expression_attribute_names("#exp", "expires_at")
            .expression_attribute_names("#signed", "last_signed_at")
            .expression_attribute_names("#tid", "transaction_id")
            .expression_attribute_values(":pid", s(&rec.product_id))
            .expression_attribute_values(":env", s(environment_str(rec.environment)))
            .expression_attribute_values(":exp", n(rec.expires_at))
            .expression_attribute_values(":signed", n(rec.last_signed_at));
        if let Some(tid) = &rec.transaction_id {
            update = update.expression_attribute_values(":tid", s(tid));
        }
        if let Some(pur) = rec.purchase_at {
            update = update.expression_attribute_values(":pur", n(pur));
        }
        if let Some(revoked) = rec.revoked_at {
            update = update
                .expression_attribute_names("#rev", "revoked_at")
                .expression_attribute_values(":rev", n(revoked));
        } else {
            update = update.expression_attribute_names("#rev", "revoked_at");
        }
        match grace {
            GraceUpdate::Set(Some(g)) => {
                update = update
                    .expression_attribute_names("#grace", "grace_expires_at")
                    .expression_attribute_values(":grace", n(g));
            }
            GraceUpdate::Set(None) => {
                update = update.expression_attribute_names("#grace", "grace_expires_at");
            }
            GraceUpdate::Keep => {}
        }
        if let Some(w) = rec.will_renew {
            update = update
                .expression_attribute_names("#wr", "will_renew")
                .expression_attribute_values(":wr", AttributeValue::Bool(w));
        }
        match update.send().await {
            Ok(_) => Ok(Ok(StateOutcome::Applied)),
            Err(e) => {
                if let Some(UpdateItemError::ConditionalCheckFailedException(refused)) =
                    e.as_service_error()
                {
                    return Ok(Err(refused.item().cloned()));
                }
                Err(classify_entry_write(e, table))
            }
        }
    }

    /// Ensure the `app_store` map exists, then write the whole entry if it is
    /// absent. `false`: the entry exists already or the row is not live.
    async fn insert_app_store_entry(
        &self,
        user_id: &Uuid,
        rec: &AppStoreRecord,
        grace: GraceUpdate,
    ) -> Result<bool, DynamoDBError> {
        let table = &self.credentials_table;
        let key = s(&user_id.to_string());

        let ensure = self
            .client
            .update_item()
            .table_name(table)
            .key("user_id", key.clone())
            .update_expression("SET #as = :empty")
            .condition_expression(format!(
                "{} AND attribute_not_exists(#as)",
                account::LIVE_ROW
            ))
            .expression_attribute_names("#as", ATTR)
            .expression_attribute_values(":empty", AttributeValue::M(HashMap::new()))
            .send()
            .await;
        if let Err(e) = ensure {
            // Already there (or no live row, which the insert reports).
            match classify_entry_write(e, table) {
                DynamoDBError::ConditionalConflict => {}
                other => return Err(other),
            }
        }

        let entry = AppStoreRecord {
            grace_expires_at: match grace {
                GraceUpdate::Keep => None,
                GraceUpdate::Set(g) => g,
            },
            ..rec.clone()
        };
        let set = self
            .client
            .update_item()
            .table_name(table)
            .key("user_id", key)
            .update_expression("SET #as.#otid = :rec")
            .condition_expression(format!(
                "{} AND attribute_exists(#as) AND attribute_not_exists(#as.#otid)",
                account::LIVE_ROW
            ))
            .expression_attribute_names("#as", ATTR)
            .expression_attribute_names("#otid", &rec.original_transaction_id)
            .expression_attribute_values(":rec", to_attr(&entry))
            .send()
            .await;
        match set {
            Ok(_) => Ok(true),
            Err(e) => match classify_entry_write(e, table) {
                DynamoDBError::ConditionalConflict => Ok(false),
                other => Err(other),
            },
        }
    }

    /// The suspension, the App Store records, the market links and the
    /// publishing approval of an account, from one
    /// consistent read of its `credentials` row. `Ok(None)` when there is no
    /// live row. A record that cannot be read is left out (it grants nothing)
    /// and logged by transaction id; the others and the suspension still
    /// count. A suspension or an `app_store` attribute of the wrong type is
    /// an error, so the caller fails closed.
    pub async fn get_publishing_state(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<PublishingState>, DynamoDBError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .projection_expression("user_id, #ps, #as, #ml, #pa, deleted_at")
            .expression_attribute_names("#ps", publishing::ATTR)
            .expression_attribute_names("#as", ATTR)
            .expression_attribute_names("#ml", super::market::ATTR)
            .expression_attribute_names("#pa", super::publishing_approval::ATTR)
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table))?;
        out.item
            .filter(|i| !account::is_tombstone(i))
            .map(|item| PublishingState::from_item(&item))
            .transpose()
    }
}

impl PublishingState {
    /// Read from a `credentials` item that holds the row's `publishing`,
    /// `app_store` and `market_links` attributes, if it has them.
    pub(super) fn from_item(item: &super::agent_state::Item) -> Result<Self, DynamoDBError> {
        let suspension = match item.get(publishing::ATTR) {
            Some(v) => Some(publishing::from_attr(v)?),
            None => None,
        };
        let mut app_store = Vec::new();
        if let Some(v) = item.get(ATTR) {
            let map = v
                .as_m()
                .map_err(|_| DynamoDBError::Internal(format!("{ATTR} is not a map")))?;
            for (otid, v) in map {
                match from_attr(otid, v) {
                    Some(rec) => app_store.push(rec),
                    None => warn!("unreadable app store record original_transaction_id={otid}"),
                }
            }
        }
        // Stable order for callers and tests.
        app_store.sort_by(|a, b| a.original_transaction_id.cmp(&b.original_transaction_id));
        Ok(Self {
            suspension,
            app_store,
            market_links: super::market::links_from_item(item)?,
            approval: super::publishing_approval::approval_of_item(item),
        })
    }
}

impl DynamoDBStore {
    /// This store with another `credentials` table name. Tests point it at a
    /// table that does not exist to make account lookups fail.
    #[cfg(test)]
    pub(crate) fn with_credentials_table(&self, table: String) -> DynamoDBStore {
        DynamoDBStore::with_client(
            self.client.clone(),
            table,
            self.handles_table.clone(),
            self.device_bindings_table.clone(),
            self.identity_links_table.clone(),
            self.patreon_tokens_table.clone(),
            self.agent_delegations_table.clone(),
            self.device_attest_keys_table.clone(),
            self.guardians_table.clone(),
            self.default_entitlements.clone(),
        )
    }
}

/// Counts the `GetItem` requests a client sends.
#[cfg(test)]
#[derive(Debug)]
struct CountGetItems(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(test)]
impl aws_sdk_dynamodb::config::Intercept for CountGetItems {
    fn name(&self) -> &'static str {
        "CountGetItems"
    }

    fn read_before_transmit(
        &self,
        context: &aws_sdk_dynamodb::config::interceptors::BeforeTransmitInterceptorContextRef<'_>,
        _: &aws_sdk_dynamodb::config::RuntimeComponents,
        _: &mut aws_sdk_dynamodb::config::ConfigBag,
    ) -> Result<(), aws_sdk_dynamodb::error::BoxError> {
        let target = context.request().headers().get("x-amz-target");
        if target.is_some_and(|t| t.ends_with(".GetItem")) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }
}

#[cfg(test)]
impl DynamoDBStore {
    /// This store, with every `GetItem` it sends counted in `counter`.
    pub(crate) fn counting_get_items(
        &self,
        counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> DynamoDBStore {
        let conf = self
            .client
            .config()
            .to_builder()
            .interceptor(CountGetItems(counter))
            .build();
        DynamoDBStore::with_client(
            aws_sdk_dynamodb::Client::from_conf(conf),
            self.credentials_table.clone(),
            self.handles_table.clone(),
            self.device_bindings_table.clone(),
            self.identity_links_table.clone(),
            self.patreon_tokens_table.clone(),
            self.agent_delegations_table.clone(),
            self.device_attest_keys_table.clone(),
            self.guardians_table.clone(),
            self.default_entitlements.clone(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::local_store;

    #[test]
    fn only_dynamodb_s_transaction_conflict_code_is_a_transaction_conflict() {
        assert!(is_transaction_conflict_code(Some(
            "TransactionConflictException"
        )));
        for other in [
            None,
            Some("ConditionalCheckFailedException"),
            Some("TransactionCanceledException"),
            Some("ProvisionedThroughputExceededException"),
            Some("TransactionConflict"),
        ] {
            assert!(!is_transaction_conflict_code(other), "{other:?}");
        }
    }

    /// Runs `retry_once_on_transaction_conflict` over `outcomes`, one per
    /// attempt, and reports the result and how many attempts it made.
    async fn run_retry(
        outcomes: Vec<Result<u8, DynamoDBError>>,
    ) -> (Result<u8, DynamoDBError>, usize) {
        let outcomes = std::sync::Mutex::new(outcomes.into_iter());
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let result = retry_once_on_transaction_conflict(std::time::Duration::ZERO, || {
            attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let next = outcomes
                .lock()
                .unwrap()
                .next()
                .expect("an outcome per attempt");
            async move { next }
        })
        .await;
        (result, attempts.into_inner())
    }

    #[tokio::test]
    async fn a_transaction_conflict_is_retried_once() {
        let (result, attempts) =
            run_retry(vec![Err(DynamoDBError::TransactionConflict), Ok(7)]).await;
        assert_eq!(result.unwrap(), 7);
        assert_eq!(attempts, 2);
    }

    #[tokio::test]
    async fn a_second_transaction_conflict_is_reported() {
        let (result, attempts) = run_retry(vec![
            Err(DynamoDBError::TransactionConflict),
            Err(DynamoDBError::TransactionConflict),
        ])
        .await;
        assert!(matches!(result, Err(DynamoDBError::TransactionConflict)));
        assert_eq!(attempts, 2);
    }

    #[tokio::test]
    async fn other_outcomes_are_not_retried() {
        let (result, attempts) = run_retry(vec![Ok(1)]).await;
        assert_eq!(result.unwrap(), 1);
        assert_eq!(attempts, 1);
        for err in [
            DynamoDBError::ConditionalConflict,
            DynamoDBError::AccountGone,
            DynamoDBError::SdkError("service error".into()),
        ] {
            let (result, attempts) = run_retry(vec![Err(err)]).await;
            assert!(result.is_err());
            assert_eq!(attempts, 1);
        }
    }

    fn otid() -> String {
        // Numeric, as Apple's are; unique per test run.
        Uuid::new_v4().as_u128().to_string()
    }

    fn rec(otid: &str, signed: i64) -> AppStoreRecord {
        AppStoreRecord {
            original_transaction_id: otid.to_string(),
            // The first transaction's id is the original transaction id.
            transaction_id: Some(otid.to_string()),
            product_id: "com.arkavo.ArkavoCreator.membership.monthly".into(),
            environment: Environment::Production,
            purchase_at: None,
            expires_at: signed + 2_592_000,
            grace_expires_at: None,
            revoked_at: None,
            last_signed_at: signed,
            will_renew: None,
        }
    }

    /// Store `rec` as a notification would: its own grace, set or cleared.
    fn set(rec: &AppStoreRecord) -> GraceUpdate {
        GraceUpdate::Set(rec.grace_expires_at)
    }

    async fn user(store: &DynamoDBStore, tag: &str) -> Uuid {
        store
            .create_user(
                &format!("{tag}-{}", Uuid::new_v4().simple()),
                "did:key:z6MkAppStoreTest",
            )
            .await
            .expect("create user")
            .user_id
    }

    async fn tombstone(store: &DynamoDBStore, id: &Uuid) {
        store
            .tombstone_account(id, &format!("{id}.test"), None, 1_700_000_000)
            .await
            .expect("tombstone");
    }

    async fn state_of(store: &DynamoDBStore, id: &Uuid) -> Vec<AppStoreRecord> {
        store
            .get_publishing_state(id)
            .await
            .unwrap()
            .expect("live row")
            .app_store
    }

    #[test]
    fn record_attr_roundtrip_with_and_without_optionals() {
        let plain = rec("111", 1_700_000_000);
        assert_eq!(from_attr("111", &to_attr(&plain)), Some(plain));
        let full = AppStoreRecord {
            grace_expires_at: Some(1_800_000_000),
            revoked_at: Some(1_750_000_000),
            environment: Environment::Sandbox,
            ..rec("222", 1_700_000_000)
        };
        assert_eq!(from_attr("222", &to_attr(&full)), Some(full));
    }

    #[test]
    fn a_record_without_a_transaction_id_roundtrips() {
        let unknown = AppStoreRecord {
            transaction_id: None,
            ..rec("333", 1_700_000_000)
        };
        assert_eq!(from_attr("333", &to_attr(&unknown)), Some(unknown));
    }

    #[test]
    fn malformed_record_is_none_not_a_default() {
        assert_eq!(from_attr("1", &AttributeValue::S("x".into())), None);
        assert_eq!(from_attr("1", &AttributeValue::M(HashMap::new())), None);
        // A present but unreadable revoked_at must not read as "not revoked".
        let AttributeValue::M(mut m) = to_attr(&rec("1", 10)) else {
            unreachable!()
        };
        m.insert("revoked_at".into(), s("soon"));
        assert_eq!(from_attr("1", &AttributeValue::M(m)), None);
    }

    #[tokio::test]
    async fn bind_link_new_then_already_yours_then_elsewhere() {
        let Some(store) = local_store() else { return };
        let (a, b) = (user(&store, "asb-a").await, user(&store, "asb-b").await);
        let t = otid();

        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), None);
        assert_eq!(
            store.bind_app_store_link(&t, &a).await.unwrap(),
            LinkOutcome::Bound
        );
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), Some(a));
        let created = |item: HashMap<String, AttributeValue>| item["created_at"].clone();
        let first = created(link_item(&store, &t).await);

        assert_eq!(
            store.bind_app_store_link(&t, &a).await.unwrap(),
            LinkOutcome::AlreadyYours
        );
        // A re-bind keeps the original created_at.
        assert_eq!(created(link_item(&store, &t).await), first);

        assert_eq!(
            store.bind_app_store_link(&t, &b).await.unwrap(),
            LinkOutcome::BoundElsewhere
        );
        // The refused bind wrote nothing.
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), Some(a));
    }

    /// A store whose `credentials` table does not exist, so the liveness
    /// re-check after a link write errors while the link write itself works.
    fn store_with_unreadable_accounts(store: &DynamoDBStore) -> DynamoDBStore {
        store.with_credentials_table(format!("missing-credentials-{}", Uuid::new_v4().simple()))
    }

    /// Fails every `DeleteItem` before it is sent.
    #[derive(Debug)]
    struct RefuseDeletes;

    impl aws_sdk_dynamodb::config::Intercept for RefuseDeletes {
        fn name(&self) -> &'static str {
            "RefuseDeletes"
        }

        fn read_before_transmit(
            &self,
            context: &aws_sdk_dynamodb::config::interceptors::BeforeTransmitInterceptorContextRef<
                '_,
            >,
            _: &aws_sdk_dynamodb::config::RuntimeComponents,
            _: &mut aws_sdk_dynamodb::config::ConfigBag,
        ) -> Result<(), aws_sdk_dynamodb::error::BoxError> {
            let target = context.request().headers().get("x-amz-target");
            if target.is_some_and(|t| t.ends_with(".DeleteItem")) {
                return Err("delete refused by the test".into());
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_dead_account_is_gone_even_when_the_take_back_fails() {
        let Some(store) = local_store() else { return };
        let config = store
            .client
            .config()
            .to_builder()
            .interceptor(RefuseDeletes)
            .build();
        let no_deletes = DynamoDBStore::with_client(
            aws_sdk_dynamodb::Client::from_conf(config),
            store.credentials_table.clone(),
            store.handles_table.clone(),
            store.device_bindings_table.clone(),
            store.identity_links_table.clone(),
            store.patreon_tokens_table.clone(),
            store.agent_delegations_table.clone(),
            store.device_attest_keys_table.clone(),
            store.guardians_table.clone(),
            vec![],
        );
        let gone = user(&store, "asb-nodelete").await;
        tombstone(&store, &gone).await;
        let t = otid();

        // The transactional bind refuses a dead account without writing any link.
        let err = no_deletes.bind_app_store_link(&t, &gone).await.unwrap_err();
        assert!(matches!(err, DynamoDBError::AccountGone), "{err:?}");
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_failed_liveness_recheck_takes_back_the_link_it_wrote() {
        let Some(store) = local_store() else { return };
        let blind = store_with_unreadable_accounts(&store);
        let id = user(&store, "asb-recheck").await;
        let t = otid();

        let err = blind.bind_app_store_link(&t, &id).await.unwrap_err();
        assert!(!matches!(err, DynamoDBError::AccountGone), "{err:?}");
        // The failed bind left nothing behind.
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), None);

        // A link an earlier, checked bind made is not this call's to remove.
        assert_eq!(
            store.bind_app_store_link(&t, &id).await.unwrap(),
            LinkOutcome::Bound
        );
        let err = blind.bind_app_store_link(&t, &id).await.unwrap_err();
        assert!(!matches!(err, DynamoDBError::AccountGone), "{err:?}");
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), Some(id));
    }

    #[tokio::test]
    async fn move_link_only_from_its_current_owner() {
        let Some(store) = local_store() else { return };
        let (a, b, c) = (
            user(&store, "asm-a").await,
            user(&store, "asm-b").await,
            user(&store, "asm-c").await,
        );
        let t = otid();
        store.bind_app_store_link(&t, &a).await.unwrap();

        assert!(store.move_app_store_link(&t, &a, &b).await.unwrap());
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), Some(b));
        // Conditional on the old owner: a move from A no longer applies.
        assert!(!store.move_app_store_link(&t, &a, &c).await.unwrap());
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), Some(b));
        // Nor does a move of a link that does not exist, which creates none.
        let absent = otid();
        assert!(!store.move_app_store_link(&absent, &a, &c).await.unwrap());
        assert_eq!(store.app_store_link_owner(&absent).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_move_to_a_dead_account_is_taken_back() {
        let Some(store) = local_store() else { return };
        let a = user(&store, "asm-from").await;
        let gone = user(&store, "asm-gone").await;
        tombstone(&store, &gone).await;
        let t = otid();
        store.bind_app_store_link(&t, &a).await.unwrap();

        let err = store.move_app_store_link(&t, &a, &gone).await.unwrap_err();
        assert!(matches!(err, DynamoDBError::AccountGone), "{err:?}");
        // Transaction aborted: the existing owner's link stays intact.
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), Some(a));
    }

    #[tokio::test]
    async fn a_move_whose_recheck_fails_is_taken_back() {
        let Some(store) = local_store() else { return };
        let blind = store_with_unreadable_accounts(&store);
        let (a, b) = (user(&store, "asm-ra").await, user(&store, "asm-rb").await);
        let t = otid();
        store.bind_app_store_link(&t, &a).await.unwrap();

        let err = blind.move_app_store_link(&t, &a, &b).await.unwrap_err();
        assert!(!matches!(err, DynamoDBError::AccountGone), "{err:?}");
        // Transaction aborted: the existing owner's link stays intact.
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), Some(a));
    }

    async fn link_item(store: &DynamoDBStore, t: &str) -> HashMap<String, AttributeValue> {
        store
            .client
            .get_item()
            .table_name(&store.identity_links_table)
            .key("link_pk", s(&link_pk(t)))
            .consistent_read(true)
            .send()
            .await
            .unwrap()
            .item
            .expect("link row")
    }

    #[tokio::test]
    async fn bind_link_for_tombstoned_account_is_removed() {
        let Some(store) = local_store() else { return };
        let gone = user(&store, "asb-gone").await;
        tombstone(&store, &gone).await;
        let t = otid();

        let err = store.bind_app_store_link(&t, &gone).await.unwrap_err();
        assert!(matches!(err, DynamoDBError::AccountGone), "{err:?}");
        // The link written before the re-check was taken back.
        assert_eq!(store.app_store_link_owner(&t).await.unwrap(), None);

        // The subscription is free for a live account.
        let live = user(&store, "asb-live").await;
        assert_eq!(
            store.bind_app_store_link(&t, &live).await.unwrap(),
            LinkOutcome::Bound
        );
    }

    #[tokio::test]
    async fn state_put_creates_map_then_applies() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-new").await;
        assert!(state_of(&store, &id).await.is_empty());

        let (t1, t2) = (otid(), otid());
        let first = rec(&t1, 1_700_000_000);
        assert_eq!(
            store
                .put_app_store_state(&id, &first, set(&first))
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        assert_eq!(state_of(&store, &id).await, vec![first.clone()]);

        // A second subscription shares the map; the first is untouched.
        let second = AppStoreRecord {
            grace_expires_at: Some(1_800_000_000),
            revoked_at: Some(1_790_000_000),
            environment: Environment::Sandbox,
            ..rec(&t2, 1_700_000_100)
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &second, set(&second))
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        let mut want = vec![first.clone(), second];
        want.sort_by(|a, b| a.original_transaction_id.cmp(&b.original_transaction_id));
        assert_eq!(state_of(&store, &id).await, want);

        // A newer snapshot of the first replaces it; an equal one applies too.
        let renewed = rec(&t1, 1_700_001_000);
        assert_eq!(
            store
                .put_app_store_state(&id, &renewed, set(&renewed))
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        let same_time = AppStoreRecord {
            revoked_at: Some(1_700_001_500),
            ..renewed
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &same_time, set(&same_time))
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        let got = state_of(&store, &id).await;
        assert_eq!(
            got.iter().find(|r| r.original_transaction_id == t1),
            Some(&same_time)
        );
    }

    #[tokio::test]
    async fn state_put_older_signed_is_stale() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-stale").await;
        let t = otid();
        let newer = rec(&t, 1_700_002_000);
        assert_eq!(
            store
                .put_app_store_state(&id, &newer, set(&newer))
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        // An older EXPIRED arriving late must not replace the newer renewal.
        let older = AppStoreRecord {
            expires_at: 1_700_000_500,
            ..rec(&t, 1_700_001_000)
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &older, set(&older))
                .await
                .unwrap(),
            StateOutcome::Stale
        );
        assert_eq!(state_of(&store, &id).await, vec![newer]);
    }

    #[tokio::test]
    async fn state_put_on_tombstone_is_account_gone() {
        let Some(store) = local_store() else { return };
        let gone = user(&store, "ass-gone").await;
        tombstone(&store, &gone).await;
        assert_eq!(
            store
                .put_app_store_state(&gone, &rec(&otid(), 1_700_000_000), GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::AccountGone
        );
        // Nothing landed on the tombstone.
        let raw = store.raw_credentials_item(&gone).await.unwrap();
        assert!(!raw.contains_key(ATTR));
        assert_eq!(store.get_publishing_state(&gone).await.unwrap(), None);

        // An unknown account is gone too, and no row is created.
        let unknown = Uuid::new_v4();
        assert_eq!(
            store
                .put_app_store_state(&unknown, &rec(&otid(), 1_700_000_000), GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::AccountGone
        );
        assert!(store.raw_credentials_item(&unknown).await.is_none());
    }

    #[tokio::test]
    async fn publishing_state_returns_suspension_and_records_in_one_read() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "aps").await;
        assert_eq!(
            store.get_publishing_state(&id).await.unwrap(),
            Some(PublishingState {
                suspension: None,
                app_store: vec![],
                market_links: vec![],
                approval: None,
            })
        );

        let r = rec(&otid(), 1_700_000_000);
        store.put_app_store_state(&id, &r, set(&r)).await.unwrap();
        let sus = PublishingSuspension {
            reason: "report upheld".into(),
            report_id: Some("rpt-9".into()),
            suspended_by: "client:ops".into(),
            suspended_at: 1_700_000_100,
        };
        store.set_publishing_suspension(&id, &sus).await.unwrap();

        assert_eq!(
            store.get_publishing_state(&id).await.unwrap(),
            Some(PublishingState {
                suspension: Some(sus),
                app_store: vec![r],
                market_links: vec![],
                approval: None,
            })
        );
        assert_eq!(
            store.get_publishing_state(&Uuid::new_v4()).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn an_unreadable_record_is_left_out_not_fatal() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "aps-bad").await;
        let (good, bad) = (otid(), otid());
        let r = rec(&good, 1_700_000_000);
        store.put_app_store_state(&id, &r, set(&r)).await.unwrap();
        store
            .client
            .update_item()
            .table_name(&store.credentials_table)
            .key("user_id", s(&id.to_string()))
            .update_expression("SET #as.#o = :bad")
            .expression_attribute_names("#as", ATTR)
            .expression_attribute_names("#o", &bad)
            .expression_attribute_values(":bad", s("garbage"))
            .send()
            .await
            .unwrap();
        assert_eq!(state_of(&store, &id).await, vec![r]);
    }

    #[tokio::test]
    async fn clear_identity_links_of_removes_appstore_links() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "asd").await;
        let other = user(&store, "asd-other").await;
        let (t1, t2, t3) = (otid(), otid(), otid());
        for t in [&t1, &t2] {
            store.bind_app_store_link(t, &id).await.unwrap();
        }
        store.bind_app_store_link(&t3, &other).await.unwrap();

        assert_eq!(
            store.clear_identity_links_of(&id, 1).await.unwrap().deleted,
            2
        );
        assert_eq!(store.app_store_link_owner(&t1).await.unwrap(), None);
        assert_eq!(store.app_store_link_owner(&t2).await.unwrap(), None);
        // Another account's link stays.
        assert_eq!(store.app_store_link_owner(&t3).await.unwrap(), Some(other));
    }

    #[tokio::test]
    async fn keep_leaves_a_stored_grace_and_set_replaces_or_clears_it() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-grace").await;
        let t = otid();
        let with_grace = AppStoreRecord {
            grace_expires_at: Some(1_800_000_000),
            ..rec(&t, 1_700_000_000)
        };
        store
            .put_app_store_state(&id, &with_grace, set(&with_grace))
            .await
            .unwrap();

        // A client post: newer, a new term, no say over the grace.
        let renewed = AppStoreRecord {
            expires_at: 1_900_000_000,
            grace_expires_at: Some(42),
            ..rec(&t, 1_700_000_100)
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &renewed, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        let got = state_of(&store, &id).await;
        assert_eq!(
            got,
            vec![AppStoreRecord {
                grace_expires_at: Some(1_800_000_000),
                ..renewed.clone()
            }]
        );

        // A notification sets another grace, then clears it.
        let later = AppStoreRecord {
            grace_expires_at: Some(1_850_000_000),
            ..rec(&t, 1_700_000_200)
        };
        store
            .put_app_store_state(&id, &later, set(&later))
            .await
            .unwrap();
        assert_eq!(state_of(&store, &id).await, vec![later.clone()]);

        let cleared = AppStoreRecord {
            grace_expires_at: Some(7),
            ..rec(&t, 1_700_000_300)
        };
        store
            .put_app_store_state(&id, &cleared, GraceUpdate::Set(None))
            .await
            .unwrap();
        assert_eq!(
            state_of(&store, &id).await,
            vec![AppStoreRecord {
                grace_expires_at: None,
                ..cleared
            }]
        );
    }

    #[tokio::test]
    async fn keep_on_a_new_entry_stores_no_grace() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-keepnew").await;
        let r = AppStoreRecord {
            grace_expires_at: Some(1_800_000_000),
            ..rec(&otid(), 1_700_000_000)
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &r, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        assert_eq!(
            state_of(&store, &id).await,
            vec![AppStoreRecord {
                grace_expires_at: None,
                ..r
            }]
        );
    }

    #[tokio::test]
    async fn a_stale_write_leaves_the_grace_alone_too() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-stalegrace").await;
        let t = otid();
        let newer = AppStoreRecord {
            grace_expires_at: Some(1_800_000_000),
            ..rec(&t, 1_700_002_000)
        };
        store
            .put_app_store_state(&id, &newer, set(&newer))
            .await
            .unwrap();
        let older = rec(&t, 1_700_001_000);
        for grace in [GraceUpdate::Keep, GraceUpdate::Set(None)] {
            assert_eq!(
                store.put_app_store_state(&id, &older, grace).await.unwrap(),
                StateOutcome::Stale
            );
        }
        assert_eq!(state_of(&store, &id).await, vec![newer]);
    }

    /// Same-second snapshots apply in arrival order, except that a snapshot
    /// without `revoked_at` never replaces one that has it.
    #[tokio::test]
    async fn a_tie_never_undoes_a_revocation() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-tie").await;
        let t = otid();
        let signed = 1_700_000_000;
        let refunded = AppStoreRecord {
            revoked_at: Some(signed - 5),
            ..rec(&t, signed)
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &refunded, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );

        // The same second, no revocation: refused, on either grace mode.
        let live_again = rec(&t, signed);
        for grace in [GraceUpdate::Keep, set(&live_again)] {
            assert_eq!(
                store
                    .put_app_store_state(&id, &live_again, grace)
                    .await
                    .unwrap(),
                StateOutcome::Stale
            );
        }
        assert_eq!(state_of(&store, &id).await, vec![refunded.clone()]);

        // A strictly later snapshot is allowed to lift it.
        let later = rec(&t, signed + 1);
        assert_eq!(
            store
                .put_app_store_state(&id, &later, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        assert_eq!(state_of(&store, &id).await, vec![later.clone()]);

        // A tie that adds a revocation applies, and ties between plain
        // snapshots apply in arrival order.
        let revoked_now = AppStoreRecord {
            revoked_at: Some(signed + 1),
            ..rec(&t, signed + 1)
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &revoked_now, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        let t2 = otid();
        let (first, second) = (
            rec(&t2, signed),
            AppStoreRecord {
                expires_at: signed + 99,
                ..rec(&t2, signed)
            },
        );
        for r in [&first, &second] {
            assert_eq!(
                store
                    .put_app_store_state(&id, r, GraceUpdate::Keep)
                    .await
                    .unwrap(),
                StateOutcome::Applied
            );
        }
        let got = state_of(&store, &id).await;
        assert!(
            got.contains(&revoked_now) && got.contains(&second),
            "{got:?}"
        );
    }

    /// A billing period of `t`: transaction `tid`, signed `signed`, ending
    /// `expires`.
    fn period(t: &str, tid: &str, signed: i64, expires: i64) -> AppStoreRecord {
        AppStoreRecord {
            transaction_id: Some(tid.to_string()),
            expires_at: expires,
            ..rec(t, signed)
        }
    }

    /// A later-signed snapshot of an earlier transaction (a REFUND of last
    /// month) neither shortens nor revokes the current period.
    #[tokio::test]
    async fn a_past_period_never_changes_the_entry() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-past").await;
        let t = otid();
        let current = AppStoreRecord {
            grace_expires_at: Some(1_705_000_000),
            ..period(&t, "t2", 1_700_000_000, 1_702_600_000)
        };
        store
            .put_app_store_state(&id, &current, set(&current))
            .await
            .unwrap();

        let refund_of_last_month = AppStoreRecord {
            revoked_at: Some(1_700_000_400),
            ..period(&t, "t1", 1_700_000_500, 1_700_000_000)
        };
        for grace in [
            GraceUpdate::Keep,
            GraceUpdate::Set(None),
            set(&refund_of_last_month),
        ] {
            assert_eq!(
                store
                    .put_app_store_state(&id, &refund_of_last_month, grace)
                    .await
                    .unwrap(),
                StateOutcome::PastPeriod
            );
        }
        assert_eq!(state_of(&store, &id).await, vec![current]);
    }

    /// The same transaction keeps the signed order and the revocation rule: a
    /// refund of the current period revokes it.
    #[tokio::test]
    async fn a_refund_of_the_current_transaction_revokes() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-refund").await;
        let t = otid();
        let current = period(&t, "t2", 1_700_000_000, 1_702_600_000);
        store
            .put_app_store_state(&id, &current, GraceUpdate::Keep)
            .await
            .unwrap();
        let refund = AppStoreRecord {
            revoked_at: Some(1_700_000_400),
            ..period(&t, "t2", 1_700_000_500, 1_702_600_000)
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &refund, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        assert_eq!(state_of(&store, &id).await, vec![refund]);
    }

    /// A new transaction that ends at the same time (a same-length upgrade)
    /// applies under the signed order; one that ends later (a renewal) applies
    /// whatever its signing time. Either becomes the stored one.
    #[tokio::test]
    async fn a_renewal_by_another_transaction_applies() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-renew").await;
        let t = otid();
        let first = period(&t, "t1", 1_700_000_000, 1_702_600_000);
        store
            .put_app_store_state(&id, &first, GraceUpdate::Keep)
            .await
            .unwrap();

        let same_end = period(&t, "t2", 1_700_000_100, 1_702_600_000);
        assert_eq!(
            store
                .put_app_store_state(&id, &same_end, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        let renewed = period(&t, "t3", 1_702_600_000, 1_705_200_000);
        assert_eq!(
            store
                .put_app_store_state(&id, &renewed, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        assert_eq!(state_of(&store, &id).await, vec![renewed.clone()]);

        // A different transaction that ends at the same time as the stored
        // one is no newer period, so the signed order still decides.
        let same_end_early = period(&t, "t5", 1_702_599_000, 1_705_200_000);
        assert_eq!(
            store
                .put_app_store_state(&id, &same_end_early, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Stale
        );
        assert_eq!(state_of(&store, &id).await, vec![renewed]);

        // A renewal that ends later is a newer period: it applies although
        // it was signed before the stored snapshot.
        let late = period(&t, "t4", 1_702_599_000, 1_707_800_000);
        assert_eq!(
            store
                .put_app_store_state(&id, &late, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        assert_eq!(state_of(&store, &id).await, vec![late]);
    }

    /// A snapshot of last month (a REFUND_DECLINED) stored first, signed
    /// after this month's renewal: the renewal still applies, whatever its
    /// signing time, and a later refund of it revokes.
    #[tokio::test]
    async fn a_newer_period_applies_whatever_its_signing_time() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-newer").await;
        let t = otid();
        let (e1, e2) = (1_702_600_000, 1_705_200_000);
        let declined = period(&t, "t1", 1_700_000_100, e1);
        store
            .put_app_store_state(&id, &declined, GraceUpdate::Keep)
            .await
            .unwrap();

        let renewal = AppStoreRecord {
            grace_expires_at: Some(1_705_300_000),
            ..period(&t, "t2", 1_700_000_050, e2)
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &renewal, set(&renewal))
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        let stored = state_of(&store, &id).await;
        assert_eq!(stored, vec![renewal.clone()]);
        assert_eq!(stored[0].transaction_id.as_deref(), Some("t2"));
        assert_eq!(stored[0].expires_at, e2);

        // The same snapshot of last month, delivered again, is a past period.
        assert_eq!(
            store
                .put_app_store_state(&id, &declined, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::PastPeriod
        );
        // A refund of the new period follows the signed order and revokes.
        let refund = AppStoreRecord {
            revoked_at: Some(1_700_000_060),
            ..period(&t, "t2", 1_700_000_070, e2)
        };
        assert_eq!(
            store
                .put_app_store_state(&id, &refund, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        // An earlier-signed snapshot of the same transaction stays stale.
        assert_eq!(
            store
                .put_app_store_state(&id, &renewal, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Stale
        );
        assert_eq!(
            state_of(&store, &id).await[0].revoked_at,
            Some(1_700_000_060)
        );
    }

    /// An entry stored before transaction ids were kept has an unknown one,
    /// so the signed order alone decides, and the write records the id.
    #[tokio::test]
    async fn an_entry_without_a_transaction_id_follows_the_signed_order() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-noid").await;
        let t = otid();
        let legacy = AppStoreRecord {
            transaction_id: None,
            ..period(&t, "-", 1_700_000_000, 1_702_600_000)
        };
        store
            .put_app_store_state(&id, &legacy, GraceUpdate::Keep)
            .await
            .unwrap();
        assert_eq!(state_of(&store, &id).await, vec![legacy]);

        let earlier_period = period(&t, "t1", 1_700_000_500, 1_700_000_000);
        assert_eq!(
            store
                .put_app_store_state(&id, &earlier_period, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        assert_eq!(state_of(&store, &id).await, vec![earlier_period]);
    }

    /// A stored entry without a transaction id is unknown, so a later-ending
    /// snapshot signed earlier is no provable newer period: the signed order
    /// decides and it is stale.
    #[tokio::test]
    async fn a_legacy_entry_does_not_yield_to_an_earlier_signed_later_period() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-legacy-newer").await;
        let t = otid();
        let legacy = AppStoreRecord {
            transaction_id: None,
            ..period(&t, "-", 1_700_000_100, 1_702_600_000)
        };
        store
            .put_app_store_state(&id, &legacy, GraceUpdate::Keep)
            .await
            .unwrap();
        let later_end_signed_earlier = period(&t, "t1", 1_700_000_050, 1_705_200_000);
        assert_eq!(
            store
                .put_app_store_state(&id, &later_end_signed_earlier, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Stale
        );
        assert_eq!(state_of(&store, &id).await, vec![legacy]);
    }

    /// A refund of last month, signed after this month's renewal and stored
    /// first, leaves the entry revoked; the renewal signed before it still
    /// replaces it and clears the revocation.
    #[tokio::test]
    async fn a_renewal_replaces_a_stored_refund_of_the_previous_period() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-refund-first").await;
        let t = otid();
        let (e1, e2) = (1_702_600_000, 1_705_200_000);
        let refund = AppStoreRecord {
            revoked_at: Some(1_700_000_090),
            ..period(&t, "t1", 1_700_000_100, e1)
        };
        store
            .put_app_store_state(&id, &refund, GraceUpdate::Keep)
            .await
            .unwrap();
        assert_eq!(
            state_of(&store, &id).await[0].revoked_at,
            Some(1_700_000_090)
        );

        let renewal = period(&t, "t2", 1_700_000_050, e2);
        assert_eq!(
            store
                .put_app_store_state(&id, &renewal, GraceUpdate::Keep)
                .await
                .unwrap(),
            StateOutcome::Applied
        );
        let stored = state_of(&store, &id).await;
        assert_eq!(stored, vec![renewal]);
        assert_eq!(stored[0].expires_at, e2);
        assert_eq!(stored[0].revoked_at, None);
    }

    /// A snapshot of another environment never changes an entry, so a
    /// Sandbox snapshot cannot flip a Production record.
    #[tokio::test]
    async fn another_environment_never_changes_the_entry() {
        let Some(store) = local_store() else { return };
        let id = user(&store, "ass-env").await;
        let t = otid();
        let production = rec(&t, 1_700_000_000);
        store
            .put_app_store_state(&id, &production, GraceUpdate::Keep)
            .await
            .unwrap();
        let sandbox = AppStoreRecord {
            environment: Environment::Sandbox,
            revoked_at: Some(1_700_000_050),
            ..rec(&t, 1_700_000_100)
        };
        for grace in [GraceUpdate::Keep, GraceUpdate::Set(Some(1_800_000_000))] {
            assert_eq!(
                store
                    .put_app_store_state(&id, &sandbox, grace)
                    .await
                    .unwrap(),
                StateOutcome::OtherEnvironment
            );
        }
        assert_eq!(state_of(&store, &id).await, vec![production]);
    }

    #[test]
    fn purchase_at_orders_periods_across_plan_duration_changes() {
        let annual = AppStoreRecord {
            transaction_id: Some("annual-1".into()),
            purchase_at: Some(1_700_000_000),
            expires_at: 1_731_536_000, // +1 year
            revoked_at: Some(1_700_100_000),
            ..rec("otid-1", 1_700_100_000)
        };
        let monthly = AppStoreRecord {
            transaction_id: Some("monthly-2".into()),
            purchase_at: Some(1_700_200_000),
            expires_at: 1_702_792_000, // +1 month (ends BEFORE annual.expires_at!)
            ..rec("otid-1", 1_700_200_000)
        };
        // Resubscribing on a shorter plan after an annual refund is a NEWER period.
        assert!(app_store_is_newer_period(&annual, &monthly));
        assert!(!app_store_is_past_period(&annual, &monthly));
        // Replaying the older unrevoked annual JWS after monthly resubscription is a PAST period.
        assert!(app_store_is_past_period(&monthly, &annual));
        assert!(!app_store_is_newer_period(&monthly, &annual));
    }
}
