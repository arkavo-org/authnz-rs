//! The operator's publishing approval: a fourth source of the derived
//! creator-publishing entitlement, granted and revoked only by an operator's
//! service client (`PUBLISHING_APPROVAL_CLIENT_IDS`), stored on the
//! account's `credentials` row and read with the rest of the publishing
//! state at every mint. The layout follows the moderator role's
//! (`db/moderator.rs`).
//!
//! - `publishing_approval` (Map): the current record. `handle`, `reason`
//!   (a ticket reference), `adult_confirmed` (BOOL, always `true`),
//!   `granted_by`, `granted_at`, and `expires_at` (0.70.0) when the approval
//!   has an end; a revocation adds `removed_by`, `removed_at`,
//!   `removal_reason`. The approval holds while the map is present, readable
//!   and has no `removed_at`, and until its `expires_at` if it has one.
//! - `publishing_approval_history` (List of Map): the newest
//!   [`APPROVAL_HISTORY_MAX`] earlier records, oldest first. A new approval
//!   over a revoked, lapsed or replaced record appends that record here in
//!   the same conditional write, so none is lost to a race. Past the bound
//!   the oldest are dropped in that write, each logged at error level as an
//!   `audit publishing_approval_history outcome=dropped` line, which is then
//!   its only record. A record replaced while it still held keeps its fields
//!   as they were: it is history because a newer record took its place. The
//!   tombstone drops both.

use super::agent_state::{classify, n, s};
use super::{DynamoDBError, DynamoDBStore};
use crate::constants::APPROVAL_HISTORY_MAX;
use crate::edge::loggable;
use aws_sdk_dynamodb::types::{AttributeValue, ReturnValue};
use std::collections::HashMap;
use uuid::Uuid;

pub(super) const ATTR: &str = "publishing_approval";
pub(super) const HISTORY_ATTR: &str = "publishing_approval_history";

/// One approval, with its revocation once revoked.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ApprovalRecord {
    /// The handle the operator approved, as the handles table resolved it.
    pub handle: String,
    /// The operator's ticket reference for the approval.
    pub reason: String,
    /// The approver confirmed the person is 18 or older. Always `true`: an
    /// approval without it is refused.
    pub adult_confirmed: bool,
    /// The service client that approved (`client:<id>`).
    pub granted_by: String,
    /// Unix time of the approval.
    pub granted_at: i64,
    /// Unix time the approval ends, if it has an end (0.70.0). It holds
    /// while now is before it. `None`: until revoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removal_reason: Option<String>,
}

impl ApprovalRecord {
    /// Whether this record approves at `now`: not revoked, and before its
    /// end if it has one.
    pub fn is_active_at(&self, now: i64) -> bool {
        self.removed_at.is_none() && Approval::ends(self.expires_at).holds_at(now)
    }
}

/// An unrevoked approval as a mint reads it: only its end matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    /// Unix time the approval ends; `None` for no end.
    pub expires_at: Option<i64>,
}

impl Approval {
    fn ends(expires_at: Option<i64>) -> Self {
        Self { expires_at }
    }

    /// Whether it holds at `now`: always without an end, otherwise only
    /// strictly before it.
    pub fn holds_at(&self, now: i64) -> bool {
        self.expires_at.is_none_or(|end| now < end)
    }
}

/// The account's approval state, as `GET` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApprovalState {
    pub current: Option<ApprovalRecord>,
    pub history: Vec<ApprovalRecord>,
    /// A current record is stored but cannot be read (`current` is `None`).
    /// It grants nothing. A new approval, or a revocation, moves it to the
    /// history as stored.
    pub current_unreadable: bool,
    /// History records that cannot be read, left out of `history`.
    pub history_unreadable: usize,
}

impl ApprovalState {
    pub fn is_approved_at(&self, now: i64) -> bool {
        self.current.as_ref().is_some_and(|r| r.is_active_at(now))
    }
}

/// Outcome of [`DynamoDBStore::grant_publishing_approval`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalGrant {
    /// The approval was written; the account had none in force.
    Granted(ApprovalRecord),
    /// The approval was written in place of one still in force with
    /// another end (an extension, or a change to or from no end); that
    /// record is now the newest in the history.
    Replaced(ApprovalRecord),
    /// The account is already approved with no end and this approval has
    /// none either; the stored record is kept unchanged and returned.
    AlreadyApproved(ApprovalRecord),
    /// Nothing was written: the approval in force has an end, and this
    /// one has none without saying so (`remove_end`), which would make it
    /// endless. The record in force is returned.
    WouldRemoveEnd(ApprovalRecord),
    /// Nothing was written: the stored record cannot be read, so whether
    /// it has an end is unknown, and this approval has none without saying
    /// so (`remove_end`).
    RecordUnreadable,
    /// No live `credentials` row for this user.
    UserNotFound,
}

/// Outcome of [`DynamoDBStore::revoke_publishing_approval`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRevocation {
    /// Revoked; this is the record with its revocation. A record that had
    /// lapsed is revoked too, so it shows who closed it.
    Revoked(ApprovalRecord),
    /// The stored record could not be read; it moved to the history as
    /// stored, with this revocation's who, when and why on it, and the
    /// account has no current record.
    UnreadableCleared,
    /// The account was not approved (nothing changed).
    NotApproved,
    /// No live `credentials` row for this user.
    UserNotFound,
}

fn to_attr(r: &ApprovalRecord) -> AttributeValue {
    let mut m = HashMap::new();
    m.insert("handle".to_string(), s(&r.handle));
    m.insert("reason".to_string(), s(&r.reason));
    m.insert(
        "adult_confirmed".to_string(),
        AttributeValue::Bool(r.adult_confirmed),
    );
    m.insert("granted_by".to_string(), s(&r.granted_by));
    m.insert("granted_at".to_string(), n(r.granted_at));
    if let Some(v) = r.expires_at {
        m.insert("expires_at".to_string(), n(v));
    }
    if let Some(v) = &r.removed_by {
        m.insert("removed_by".to_string(), s(v));
    }
    if let Some(v) = r.removed_at {
        m.insert("removed_at".to_string(), n(v));
    }
    if let Some(v) = &r.removal_reason {
        m.insert("removal_reason".to_string(), s(v));
    }
    AttributeValue::M(m)
}

/// Parse a stored record. A malformed one is an error: the approval grants
/// a privilege, so every reader treats it as not held.
pub(super) fn from_attr(v: &AttributeValue) -> Result<ApprovalRecord, DynamoDBError> {
    let m = v
        .as_m()
        .map_err(|_| DynamoDBError::Internal(format!("{ATTR} is not a map")))?;
    let text = |k: &str| m.get(k).and_then(|v| v.as_s().ok()).cloned();
    let num = |k: &str| {
        m.get(k)
            .and_then(|v| v.as_n().ok())
            .and_then(|v| v.parse::<i64>().ok())
    };
    let missing = |k: &str| DynamoDBError::Internal(format!("{ATTR} missing {k}"));
    // A present but unreadable `removed_at` must not read as "not revoked",
    // nor an unreadable `expires_at` as "no end".
    for k in ["removed_at", "expires_at"] {
        if m.contains_key(k) && num(k).is_none() {
            return Err(DynamoDBError::Internal(format!(
                "{ATTR} has an unreadable {k}"
            )));
        }
    }
    // An approval stands only with the approver's confirmation on it.
    if m.get("adult_confirmed").and_then(|v| v.as_bool().ok()) != Some(&true) {
        return Err(missing("adult_confirmed"));
    }
    Ok(ApprovalRecord {
        handle: text("handle").ok_or_else(|| missing("handle"))?,
        reason: text("reason").unwrap_or_default(),
        adult_confirmed: true,
        granted_by: text("granted_by").ok_or_else(|| missing("granted_by"))?,
        granted_at: num("granted_at").ok_or_else(|| missing("granted_at"))?,
        expires_at: num("expires_at"),
        removed_by: text("removed_by"),
        removed_at: num("removed_at"),
        removal_reason: text("removal_reason"),
    })
}

/// A `credentials` item's unrevoked approval, with its end. Fails closed:
/// an absent, malformed or revoked record is `None`. Whether it holds is
/// [`Approval::holds_at`] the mint's time.
pub(super) fn approval_of_item(item: &HashMap<String, AttributeValue>) -> Option<Approval> {
    match item.get(ATTR).map(from_attr) {
        None => None,
        Some(Ok(r)) if r.removed_at.is_none() => Some(Approval::ends(r.expires_at)),
        Some(Ok(_)) => None,
        Some(Err(e)) => {
            let id = item
                .get("user_id")
                .and_then(|v| v.as_s().ok())
                .map_or("?", String::as_str);
            log::warn!("publishing approval of {id} is unreadable, read as not held: {e}");
            None
        }
    }
}

/// The approval state of an item. A record that cannot be read never fails
/// the read: it is left out and counted, so the routes can still show the
/// account and repair it. A history that is not a list counts as one
/// unreadable record.
fn state_from_item(item: &HashMap<String, AttributeValue>) -> ApprovalState {
    let (current, current_unreadable) = match item.get(ATTR).map(from_attr) {
        None => (None, false),
        Some(Ok(r)) => (Some(r), false),
        Some(Err(_)) => (None, true),
    };
    let (mut history, mut history_unreadable) = (Vec::new(), 0);
    match item.get(HISTORY_ATTR) {
        None => {}
        Some(AttributeValue::L(list)) => {
            for entry in list {
                match from_attr(entry) {
                    Ok(r) => history.push(r),
                    Err(_) => history_unreadable += 1,
                }
            }
        }
        Some(_) => history_unreadable = 1,
    }
    ApprovalState {
        current,
        history,
        current_unreadable,
        history_unreadable,
    }
}

/// The history after archiving `old`: the stored list (a stored value that
/// is not a list becomes its first entry, so nothing is lost), then `old`,
/// with the oldest entries dropped past [`APPROVAL_HISTORY_MAX`]. Returns
/// the list and the dropped entries, oldest first.
fn archived(
    history: Option<&AttributeValue>,
    old: AttributeValue,
) -> (Vec<AttributeValue>, Vec<AttributeValue>) {
    let mut list = match history {
        None => Vec::new(),
        Some(AttributeValue::L(l)) => l.clone(),
        Some(other) => vec![other.clone()],
    };
    list.push(old);
    let over = list.len().saturating_sub(APPROVAL_HISTORY_MAX);
    let dropped = list.drain(..over).collect();
    (list, dropped)
}

/// The audit line for a history entry dropped past the bound: its only
/// record from then on, so it is logged at error level, written unless
/// `RUST_LOG` hides errors. The caller-chosen text goes through
/// [`loggable`].
fn dropped_line(user_id: &Uuid, entry: &AttributeValue) -> String {
    match from_attr(entry) {
        Ok(r) => {
            let num = |v: Option<i64>| v.map_or("-".to_string(), |v| v.to_string());
            let text = |v: Option<&str>| v.map_or("-".to_string(), loggable);
            format!(
                "audit publishing_approval_history outcome=dropped user_id={user_id} \
                 granted_by={} granted_at={} expires_at={} ticket={} removed_by={} \
                 removed_at={} removal_ticket={}",
                loggable(&r.granted_by),
                r.granted_at,
                num(r.expires_at),
                loggable(&r.reason),
                text(r.removed_by.as_deref()),
                num(r.removed_at),
                text(r.removal_reason.as_deref()),
            )
        }
        Err(_) => format!(
            "audit publishing_approval_history outcome=dropped_unreadable user_id={user_id} \
             stored={}",
            loggable(&format!("{entry:?}"))
        ),
    }
}

/// A stored record about to be archived because it cannot be read, with
/// this revocation's fields unless it already carries a readable one. An
/// earlier revocation that cannot be read is kept as stored, under
/// `prior_removed_by`, `prior_removed_at` and `prior_removal_reason`. A
/// stored value that is not a map is kept under `stored`.
fn with_revocation(
    stored: AttributeValue,
    removed_by: &str,
    removed_at: i64,
    removal_reason: &str,
) -> AttributeValue {
    let mut m = match stored {
        AttributeValue::M(m) => m,
        other => HashMap::from([("stored".to_string(), other)]),
    };
    let revoked = m
        .get("removed_at")
        .and_then(|v| v.as_n().ok())
        .is_some_and(|v| v.parse::<i64>().is_ok());
    if !revoked {
        for (k, v) in [
            ("removed_by", s(removed_by)),
            ("removed_at", n(removed_at)),
            ("removal_reason", s(removal_reason)),
        ] {
            if let Some(earlier) = m.insert(k.to_string(), v) {
                m.insert(format!("prior_{k}"), earlier);
            }
        }
    }
    AttributeValue::M(m)
}

/// The live row's approval attributes as stored, beside their reading.
struct Raw {
    current: Option<AttributeValue>,
    history: Option<AttributeValue>,
    state: ApprovalState,
}

/// How many times a revocation tries before it reports a conflict. Only the
/// clearing of an unreadable record can lose a race (to an approval that
/// archives it first); the next try then revokes that approval in one write
/// no approval can block.
const REVOKE_ATTEMPTS: usize = 5;

impl DynamoDBStore {
    async fn read_publishing_approval(&self, user_id: &Uuid) -> Result<Option<Raw>, DynamoDBError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .projection_expression("user_id, deleted_at, #a, #h")
            .expression_attribute_names("#a", ATTR)
            .expression_attribute_names("#h", HISTORY_ATTR)
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table))?;
        // A deleted account's tombstone is not an account (#88).
        let Some(item) = out.item.filter(|i| !super::account::is_tombstone(i)) else {
            return Ok(None);
        };
        Ok(Some(Raw {
            current: item.get(ATTR).cloned(),
            history: item.get(HISTORY_ATTR).cloned(),
            state: state_from_item(&item),
        }))
    }

    /// The account's approval state. `Ok(None)` when there is no live row.
    /// Strongly consistent.
    pub async fn get_publishing_approval(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<ApprovalState>, DynamoDBError> {
        Ok(self
            .read_publishing_approval(user_id)
            .await?
            .map(|r| r.state))
    }

    /// One write that moves `old`, the current record as read, to the
    /// history and sets the current record to `new` (or removes it),
    /// conditional on both being as read, so no record is archived twice
    /// or lost. A full history drops its oldest entries in the same write.
    async fn archive_current(
        &self,
        user_id: &Uuid,
        raw: &Raw,
        archived_old: AttributeValue,
        new: Option<AttributeValue>,
    ) -> Result<(), DynamoDBError> {
        let Some(old) = raw.current.clone() else {
            return Err(DynamoDBError::Internal(format!("{ATTR} absent as read")));
        };
        let (list, dropped) = archived(raw.history.as_ref(), archived_old);
        let mut cond = format!("{} AND #a = :cur", super::account::LIVE_ROW);
        let mut req = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .expression_attribute_names("#a", ATTR)
            .expression_attribute_names("#h", HISTORY_ATTR)
            .expression_attribute_values(":cur", old)
            .expression_attribute_values(":h", AttributeValue::L(list));
        req = match &raw.history {
            None => {
                cond.push_str(" AND attribute_not_exists(#h)");
                req
            }
            Some(h) => {
                cond.push_str(" AND #h = :oh");
                req.expression_attribute_values(":oh", h.clone())
            }
        };
        req = match new {
            Some(v) => req
                .update_expression("SET #a = :new, #h = :h")
                .expression_attribute_values(":new", v),
            None => req.update_expression("SET #h = :h REMOVE #a"),
        };
        req.condition_expression(cond)
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table))?;
        for entry in &dropped {
            log::error!("{}", dropped_line(user_id, entry));
        }
        Ok(())
    }

    /// Approve, as of `grant.granted_at`. A repeat with no end while an
    /// approval with no end holds keeps the first record. An approval with
    /// no end over one in force that has an end, or over a record that
    /// cannot be read, is written only with `remove_end`. Any other approval
    /// is written: over a revoked, lapsed, unreadable or still-holding
    /// record, which moves to the history as stored in the same write,
    /// conditional on the whole record and the history being as read, so
    /// two approvals cannot both archive it and none is lost.
    pub async fn grant_publishing_approval(
        &self,
        user_id: &Uuid,
        grant: &ApprovalRecord,
        remove_end: bool,
    ) -> Result<ApprovalGrant, DynamoDBError> {
        let Some(raw) = self.read_publishing_approval(user_id).await? else {
            return Ok(ApprovalGrant::UserNotFound);
        };
        if raw.state.current_unreadable && grant.expires_at.is_none() && !remove_end {
            return Ok(ApprovalGrant::RecordUnreadable);
        }
        let now = grant.granted_at;
        let replacing = match raw.state.current.clone().filter(|r| r.is_active_at(now)) {
            Some(cur) if cur.expires_at.is_none() && grant.expires_at.is_none() => {
                return Ok(ApprovalGrant::AlreadyApproved(cur));
            }
            Some(cur) if grant.expires_at.is_none() && !remove_end => {
                return Ok(ApprovalGrant::WouldRemoveEnd(cur));
            }
            held => held.is_some(),
        };
        let written = match raw.current.clone() {
            None => self
                .client
                .update_item()
                .table_name(&self.credentials_table)
                .key("user_id", s(&user_id.to_string()))
                .update_expression("SET #a = :new")
                .condition_expression(format!(
                    "{} AND attribute_not_exists(#a)",
                    super::account::LIVE_ROW
                ))
                .expression_attribute_names("#a", ATTR)
                .expression_attribute_values(":new", to_attr(grant))
                .send()
                .await
                .map(|_| ())
                .map_err(|e| classify(e, &self.credentials_table)),
            Some(old) => {
                self.archive_current(user_id, &raw, old, Some(to_attr(grant)))
                    .await
            }
        };
        match written {
            Ok(()) if replacing => Ok(ApprovalGrant::Replaced(grant.clone())),
            Ok(()) => Ok(ApprovalGrant::Granted(grant.clone())),
            // Deleted, or the record changed since the read.
            Err(DynamoDBError::ConditionalConflict) => {
                match self.read_publishing_approval(user_id).await? {
                    None => Ok(ApprovalGrant::UserNotFound),
                    Some(_) => Err(DynamoDBError::ConditionalConflict),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Revoke: the record gains who revoked it, when and why, and stays. A
    /// record that lapsed is revoked too. The revocation is one write on
    /// "a record without a revocation is there", so a concurrent approval
    /// cannot make it fail: it revokes whichever record is current. A
    /// record that cannot be read moves to the history as stored, with the
    /// revocation's fields on it, leaving no current record. Idempotent: an
    /// account without an unrevoked record is `NotApproved`.
    pub async fn revoke_publishing_approval(
        &self,
        user_id: &Uuid,
        removed_by: &str,
        removed_at: i64,
        removal_reason: &str,
    ) -> Result<ApprovalRevocation, DynamoDBError> {
        for _ in 0..REVOKE_ATTEMPTS {
            let result = self
                .client
                .update_item()
                .table_name(&self.credentials_table)
                .key("user_id", s(&user_id.to_string()))
                .update_expression("SET #a.#rb = :rb, #a.#ra = :ra, #a.#rr = :rr")
                // Only a map takes the fields: any other stored value fails
                // the condition and is cleared below, never a 500.
                .condition_expression(format!(
                    "{} AND attribute_type(#a, :m) AND attribute_not_exists(#a.#ra)",
                    super::account::LIVE_ROW
                ))
                .expression_attribute_names("#a", ATTR)
                .expression_attribute_values(":m", s("M"))
                .expression_attribute_names("#rb", "removed_by")
                .expression_attribute_names("#ra", "removed_at")
                .expression_attribute_names("#rr", "removal_reason")
                .expression_attribute_values(":rb", s(removed_by))
                .expression_attribute_values(":ra", n(removed_at))
                .expression_attribute_values(":rr", s(removal_reason))
                .return_values(ReturnValue::AllNew)
                .send()
                .await;
            match result {
                Ok(out) => {
                    let stored = out.attributes.as_ref().and_then(|a| a.get(ATTR));
                    match stored.map(from_attr) {
                        Some(Ok(r)) => return Ok(ApprovalRevocation::Revoked(r)),
                        // Revoked but unreadable: cleared below.
                        Some(Err(_)) => {}
                        None => {
                            return Err(DynamoDBError::Internal(format!(
                                "{ATTR} missing after its revocation was recorded"
                            )));
                        }
                    }
                }
                Err(e) => match classify(e, &self.credentials_table) {
                    DynamoDBError::ConditionalConflict => {}
                    other => return Err(other),
                },
            }
            let Some(raw) = self.read_publishing_approval(user_id).await? else {
                return Ok(ApprovalRevocation::UserNotFound);
            };
            let Some(stored) = raw.current.clone() else {
                return Ok(ApprovalRevocation::NotApproved);
            };
            // The write was refused because no unrevoked record was there
            // at that moment: an approval made since stands, as it would
            // after a revocation.
            if !raw.state.current_unreadable {
                return Ok(ApprovalRevocation::NotApproved);
            }
            let archived = with_revocation(stored, removed_by, removed_at, removal_reason);
            #[cfg(test)]
            hooks::before_clear(user_id).await;
            match self.archive_current(user_id, &raw, archived, None).await {
                Ok(()) => return Ok(ApprovalRevocation::UnreadableCleared),
                Err(DynamoDBError::ConditionalConflict) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(DynamoDBError::ConditionalConflict)
    }
}

/// Test hooks: a step a test runs at a fixed point of a write, to make a
/// race happen every time.
#[cfg(test)]
pub(crate) mod hooks {
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use uuid::Uuid;

    pub(crate) type Hook = Box<dyn FnMut() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

    static BEFORE_CLEAR: Mutex<Option<HashMap<Uuid, Hook>>> = Mutex::new(None);

    /// Run `hook` each time a revocation of `user_id` is about to clear an
    /// unreadable record, until [`clear`].
    pub(crate) fn set_before_clear(user_id: Uuid, hook: Hook) {
        let mut map = BEFORE_CLEAR.lock().unwrap();
        map.get_or_insert_with(HashMap::new).insert(user_id, hook);
    }

    pub(crate) fn clear(user_id: &Uuid) {
        if let Some(map) = BEFORE_CLEAR.lock().unwrap().as_mut() {
            map.remove(user_id);
        }
    }

    pub(super) async fn before_clear(user_id: &Uuid) {
        let hook = BEFORE_CLEAR
            .lock()
            .unwrap()
            .as_mut()
            .and_then(|m| m.remove(user_id));
        if let Some(mut hook) = hook {
            hook().await;
            let mut map = BEFORE_CLEAR.lock().unwrap();
            map.get_or_insert_with(HashMap::new)
                .entry(*user_id)
                .or_insert(hook);
        }
    }
}

#[cfg(test)]
impl DynamoDBStore {
    /// Make the account's current approval's `expires_at` unreadable (a
    /// string), as a damaged row would be.
    pub(crate) async fn damage_publishing_approval_end(&self, user_id: &Uuid) {
        self.client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .update_expression("SET #a.#ea = :bad")
            .condition_expression("attribute_exists(#a)")
            .expression_attribute_names("#a", ATTR)
            .expression_attribute_names("#ea", "expires_at")
            .expression_attribute_values(":bad", s("not-a-number"))
            .send()
            .await
            .expect("damage the approval");
    }

    /// Store `value` as the account's current approval, as it is.
    pub(crate) async fn set_publishing_approval_current(
        &self,
        user_id: &Uuid,
        value: AttributeValue,
    ) {
        self.client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .update_expression("SET #a = :v")
            .expression_attribute_names("#a", ATTR)
            .expression_attribute_values(":v", value)
            .send()
            .await
            .expect("set the approval");
    }

    /// Store `history` as the account's approval history, as it is.
    pub(crate) async fn set_publishing_approval_history(
        &self,
        user_id: &Uuid,
        history: AttributeValue,
    ) {
        self.client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .update_expression("SET #h = :h")
            .expression_attribute_names("#h", HISTORY_ATTR)
            .expression_attribute_values(":h", history)
            .send()
            .await
            .expect("set the history");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::local_store;

    fn approval(by: &str, at: i64) -> ApprovalRecord {
        ApprovalRecord {
            handle: "a.example".into(),
            reason: "TICKET-1".into(),
            adult_confirmed: true,
            granted_by: by.into(),
            granted_at: at,
            expires_at: None,
            removed_by: None,
            removed_at: None,
            removal_reason: None,
        }
    }

    async fn approved(store: &DynamoDBStore, id: &Uuid) -> bool {
        store
            .get_publishing_state(id)
            .await
            .unwrap()
            .unwrap()
            .approved_at(chrono::Utc::now().timestamp())
    }

    #[test]
    fn attr_roundtrip_active_and_revoked() {
        let a = approval("client:ops", 1_700_000_000);
        assert_eq!(from_attr(&to_attr(&a)).unwrap(), a);
        assert!(a.is_active_at(1_700_000_000));
        let r = ApprovalRecord {
            removed_by: Some("client:ops".into()),
            removed_at: Some(1_700_000_100),
            removal_reason: Some("TICKET-2".into()),
            ..a
        };
        assert_eq!(from_attr(&to_attr(&r)).unwrap(), r);
        assert!(!r.is_active_at(1_700_000_000));
    }

    #[test]
    fn an_end_holds_until_its_second_and_not_at_it() {
        let end = 1_700_000_000 + 90 * 86_400;
        let a = ApprovalRecord {
            expires_at: Some(end),
            ..approval("client:ops", 1_700_000_000)
        };
        assert_eq!(from_attr(&to_attr(&a)).unwrap(), a);
        assert!(a.is_active_at(end - 1));
        assert!(!a.is_active_at(end));
        assert!(!a.is_active_at(end + 1));
        // No end: it holds whenever it is not revoked.
        assert!(approval("client:ops", 1).is_active_at(i64::MAX));
        assert!(Approval { expires_at: None }.holds_at(i64::MAX));
        assert!(
            !Approval {
                expires_at: Some(5)
            }
            .holds_at(5)
        );
    }

    #[test]
    fn a_malformed_record_is_not_an_approval() {
        let item = |v: AttributeValue| HashMap::from([(ATTR.to_string(), v)]);
        let held = |i: &HashMap<String, AttributeValue>| approval_of_item(i).is_some();
        assert!(!held(&HashMap::new()));
        assert!(!held(&item(AttributeValue::S("x".into()))));
        assert!(!held(&item(AttributeValue::M(HashMap::new()))));
        let good = match to_attr(&approval("client:ops", 1)) {
            AttributeValue::M(m) => m,
            _ => unreachable!(),
        };
        assert_eq!(
            approval_of_item(&item(AttributeValue::M(good.clone()))),
            Some(Approval { expires_at: None })
        );
        // An unreadable revocation must not read as "never revoked", nor an
        // unreadable end as "no end".
        for k in ["removed_at", "expires_at"] {
            let mut m = good.clone();
            m.insert(k.into(), AttributeValue::S("soon".into()));
            assert!(!held(&item(AttributeValue::M(m))), "{k}");
        }
        let mut m = good.clone();
        m.insert("expires_at".into(), n(9));
        assert_eq!(
            approval_of_item(&item(AttributeValue::M(m))),
            Some(Approval {
                expires_at: Some(9)
            })
        );
        // Without the approver's confirmation it is no approval.
        for confirmed in [None, Some(AttributeValue::Bool(false))] {
            let mut m = good.clone();
            m.remove("adult_confirmed");
            if let Some(v) = confirmed {
                m.insert("adult_confirmed".into(), v);
            }
            assert!(!held(&item(AttributeValue::M(m))));
        }
    }

    #[tokio::test]
    async fn approve_revoke_and_reapprove_keep_every_record() {
        let Some(store) = local_store() else {
            return;
        };
        let id = store
            .create_user(
                &format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6MkPublishingApprovalTest",
            )
            .await
            .expect("create user")
            .user_id;
        assert_eq!(
            store.get_publishing_approval(&id).await.unwrap(),
            Some(ApprovalState::default())
        );
        assert!(!approved(&store, &id).await);
        assert_eq!(
            store
                .revoke_publishing_approval(&id, "client:ops", 5, "T-0")
                .await
                .unwrap(),
            ApprovalRevocation::NotApproved
        );

        let first = approval("client:ops", 1_700_000_000);
        assert_eq!(
            store
                .grant_publishing_approval(&id, &first, false)
                .await
                .unwrap(),
            ApprovalGrant::Granted(first.clone())
        );
        assert!(approved(&store, &id).await);
        assert_eq!(
            store
                .grant_publishing_approval(&id, &approval("client:other", 1_700_000_050), false)
                .await
                .unwrap(),
            ApprovalGrant::AlreadyApproved(first.clone())
        );

        let revoked = match store
            .revoke_publishing_approval(&id, "client:ops", 1_700_000_100, "T-2")
            .await
            .unwrap()
        {
            ApprovalRevocation::Revoked(r) => r,
            other => panic!("{other:?}"),
        };
        assert_eq!(revoked.removed_at, Some(1_700_000_100));
        assert_eq!(revoked.removal_reason.as_deref(), Some("T-2"));
        assert!(!approved(&store, &id).await);

        let second = approval("client:ops", 1_700_000_300);
        assert_eq!(
            store
                .grant_publishing_approval(&id, &second, false)
                .await
                .unwrap(),
            ApprovalGrant::Granted(second.clone())
        );
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(st.current, Some(second));
        assert_eq!(st.history, vec![revoked]);
        assert!(st.is_approved_at(1_700_000_300));
        assert!(approved(&store, &id).await);
    }

    #[tokio::test]
    async fn an_end_is_extended_replaced_and_followed_after_it_lapses() {
        let Some(store) = local_store() else {
            return;
        };
        let user = || async {
            store
                .create_user(
                    &format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    "did:key:z6MkPublishingApprovalTest",
                )
                .await
                .expect("create user")
                .user_id
        };
        let now = chrono::Utc::now().timestamp();
        let ends = |at: i64, end: Option<i64>| ApprovalRecord {
            expires_at: end,
            ..approval("client:ops", at)
        };

        // Extension before it lapses: the new record replaces the old one,
        // which moves to the history unchanged.
        let id = user().await;
        let first = ends(now - 100, Some(now + 1_000));
        assert_eq!(
            store
                .grant_publishing_approval(&id, &first, false)
                .await
                .unwrap(),
            ApprovalGrant::Granted(first.clone())
        );
        assert!(approved(&store, &id).await);
        let longer = ends(now, Some(now + 90 * 86_400));
        assert_eq!(
            store
                .grant_publishing_approval(&id, &longer, false)
                .await
                .unwrap(),
            ApprovalGrant::Replaced(longer.clone())
        );
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(st.current, Some(longer.clone()));
        assert_eq!(st.history, vec![first]);
        assert!(approved(&store, &id).await);

        // No end over an end is refused unless it says so, then replaces it;
        // a second "no end" is the same approval and keeps the record.
        let open = ends(now + 1, None);
        assert_eq!(
            store
                .grant_publishing_approval(&id, &open, false)
                .await
                .unwrap(),
            ApprovalGrant::WouldRemoveEnd(longer.clone()),
            "no end over an end must say so"
        );
        assert_eq!(
            store
                .get_publishing_approval(&id)
                .await
                .unwrap()
                .unwrap()
                .current,
            Some(longer.clone())
        );
        assert_eq!(
            store
                .grant_publishing_approval(&id, &open, true)
                .await
                .unwrap(),
            ApprovalGrant::Replaced(open.clone())
        );
        assert_eq!(
            store
                .grant_publishing_approval(&id, &ends(now + 2, None), false)
                .await
                .unwrap(),
            ApprovalGrant::AlreadyApproved(open.clone())
        );
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(st.history.len(), 2);
        assert_eq!(st.history[1], longer);

        // A lapsed approval grants nothing, and a new one follows it as a
        // fresh approval with the lapsed record in the history.
        let id = user().await;
        let lapsed = ends(now - 200, Some(now - 100));
        assert_eq!(
            store
                .grant_publishing_approval(&id, &lapsed, false)
                .await
                .unwrap(),
            ApprovalGrant::Granted(lapsed.clone())
        );
        assert!(!approved(&store, &id).await);
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert!(!st.is_approved_at(now));
        assert!(st.is_approved_at(now - 150));
        let again = ends(now, Some(now + 90 * 86_400));
        assert_eq!(
            store
                .grant_publishing_approval(&id, &again, false)
                .await
                .unwrap(),
            ApprovalGrant::Granted(again.clone())
        );
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(st.current, Some(again));
        assert_eq!(st.history, vec![lapsed]);
        assert!(approved(&store, &id).await);
    }

    async fn new_user(store: &DynamoDBStore) -> Uuid {
        store
            .create_user(
                &format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6MkPublishingApprovalTest",
            )
            .await
            .expect("create user")
            .user_id
    }

    /// Approvals racing within one second, with the same term: each one
    /// written is kept, as the current record or in the history, exactly
    /// once. The write is conditional on the whole record read, not on
    /// its time alone.
    #[tokio::test]
    async fn racing_approvals_in_one_second_lose_no_record() {
        let Some(store) = local_store() else {
            return;
        };
        let store = std::sync::Arc::new(store);
        let id = new_user(&store).await;
        let at = chrono::Utc::now().timestamp();
        let mut written = Vec::new();
        for round in 0..20 {
            let tasks: Vec<_> = (0..3)
                .map(|k| {
                    let store = store.clone();
                    let grant = ApprovalRecord {
                        expires_at: Some(at + 86_400),
                        ..approval(&format!("client:r{round}-{k}"), at)
                    };
                    tokio::spawn(async move {
                        match store.grant_publishing_approval(&id, &grant, false).await {
                            Ok(ApprovalGrant::Granted(r) | ApprovalGrant::Replaced(r)) => Some(r),
                            Ok(other) => panic!("{other:?}"),
                            Err(DynamoDBError::ConditionalConflict) => None,
                            Err(e) => panic!("{e}"),
                        }
                    })
                })
                .collect();
            for t in tasks {
                written.extend(t.await.unwrap());
            }
        }
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        let mut kept: Vec<_> = st.history.clone();
        kept.extend(st.current.clone());
        assert!(written.len() >= 20, "one write a round at least");
        assert_eq!(
            kept.len(),
            written.len(),
            "no record lost or archived twice"
        );
        for r in &written {
            assert_eq!(kept.iter().filter(|k| *k == r).count(), 1, "{r:?}");
        }
    }

    /// The record's identity, whatever revocation it carries.
    fn key(r: &ApprovalRecord) -> (String, i64) {
        (r.granted_by.clone(), r.granted_at)
    }

    /// Revocations racing approvals: no revocation gives up or is lost, and
    /// no approval is lost. Each approval written is kept exactly once, and
    /// each revocation reported is on the record it names.
    #[tokio::test]
    async fn revocations_racing_approvals_never_give_up_or_lose_a_record() {
        let Some(store) = local_store() else {
            return;
        };
        let store = std::sync::Arc::new(store);
        let id = new_user(&store).await;
        let at = chrono::Utc::now().timestamp();
        // Three approvers and three revokers, each in a loop, all at once.
        let grants: Vec<_> = (0..3)
            .map(|t| {
                let store = store.clone();
                tokio::spawn(async move {
                    let mut written = Vec::new();
                    for k in 0..12 {
                        let grant = ApprovalRecord {
                            expires_at: Some(at + 86_400),
                            ..approval(&format!("client:g{t}-{k}"), at)
                        };
                        match store.grant_publishing_approval(&id, &grant, false).await {
                            Ok(ApprovalGrant::Granted(r) | ApprovalGrant::Replaced(r)) => {
                                written.push(r)
                            }
                            Ok(other) => panic!("{other:?}"),
                            Err(DynamoDBError::ConditionalConflict) => {}
                            Err(e) => panic!("{e}"),
                        }
                    }
                    written
                })
            })
            .collect();
        let revokes: Vec<_> = (0..3)
            .map(|t| {
                let store = store.clone();
                tokio::spawn(async move {
                    let mut revoked = Vec::new();
                    for k in 0..20 {
                        match store
                            .revoke_publishing_approval(
                                &id,
                                "client:mod",
                                at + 1,
                                &format!("T-{t}-{k}"),
                            )
                            .await
                            .expect("a revocation never gives up")
                        {
                            ApprovalRevocation::Revoked(r) => revoked.push(r),
                            ApprovalRevocation::NotApproved => {}
                            other => panic!("{other:?}"),
                        }
                        tokio::task::yield_now().await;
                    }
                    revoked
                })
            })
            .collect();
        let mut written = Vec::new();
        for t in grants {
            written.extend(t.await.unwrap());
        }
        let mut revoked = Vec::new();
        for t in revokes {
            revoked.extend(t.await.unwrap());
        }
        assert!(!revoked.is_empty() && !written.is_empty());
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        let mut kept: Vec<_> = st.history.clone();
        kept.extend(st.current.clone());
        assert_eq!(
            kept.len(),
            written.len(),
            "no approval lost or archived twice"
        );
        for r in &written {
            assert_eq!(kept.iter().filter(|k| key(k) == key(r)).count(), 1, "{r:?}");
        }
        for r in &revoked {
            let stored = kept
                .iter()
                .find(|k| key(k) == key(r))
                .expect("revoked record kept");
            assert_eq!(stored, r, "the revocation reported is the one stored");
        }
        // Once the approvals stop, a revocation always ends the current one.
        store
            .revoke_publishing_approval(&id, "client:mod", at + 2, "T-end")
            .await
            .unwrap();
        assert!(!approved(&store, &id).await);
    }

    /// A lapsed approval is revoked like one in force: the record shows who
    /// closed it.
    #[tokio::test]
    async fn a_lapsed_approval_is_revoked() {
        let Some(store) = local_store() else {
            return;
        };
        let id = new_user(&store).await;
        let now = chrono::Utc::now().timestamp();
        let lapsed = ApprovalRecord {
            expires_at: Some(now - 10),
            ..approval("client:ops", now - 100)
        };
        store
            .grant_publishing_approval(&id, &lapsed, false)
            .await
            .unwrap();
        match store
            .revoke_publishing_approval(&id, "client:ops", now, "T-7")
            .await
            .unwrap()
        {
            ApprovalRevocation::Revoked(r) => {
                assert_eq!(r.removed_at, Some(now));
                assert_eq!(r.removal_reason.as_deref(), Some("T-7"));
                assert_eq!(r.expires_at, Some(now - 10));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            store
                .revoke_publishing_approval(&id, "client:ops", now + 1, "T-8")
                .await
                .unwrap(),
            ApprovalRevocation::NotApproved
        );
    }

    /// The history holds at most `APPROVAL_HISTORY_MAX` records, unreadable
    /// ones counted: a change that would add one past it drops the oldest
    /// in the same write, and nothing is refused.
    #[tokio::test]
    async fn a_full_history_drops_its_oldest_record() {
        let Some(store) = local_store() else {
            return;
        };
        let id = new_user(&store).await;
        let at = chrono::Utc::now().timestamp();
        let dated = |k: i64| ApprovalRecord {
            expires_at: Some(at + 86_400 + k),
            ..approval("client:ops", at + k)
        };
        // A full history whose oldest entries cannot be read.
        let mut entries = vec![AttributeValue::S("damaged".into()); 3];
        entries.extend((0..APPROVAL_HISTORY_MAX as i64 - 3).map(|k| to_attr(&dated(k))));
        store
            .grant_publishing_approval(&id, &dated(500), false)
            .await
            .unwrap();
        store
            .set_publishing_approval_history(&id, AttributeValue::L(entries))
            .await;
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(
            (st.history.len(), st.history_unreadable),
            (APPROVAL_HISTORY_MAX - 3, 3)
        );

        let next = dated(600);
        assert_eq!(
            store
                .grant_publishing_approval(&id, &next, false)
                .await
                .unwrap(),
            ApprovalGrant::Replaced(next.clone())
        );
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(st.current, Some(next));
        assert_eq!(
            (st.history.len(), st.history_unreadable),
            (APPROVAL_HISTORY_MAX - 2, 2),
            "the oldest, unreadable, entry made room"
        );
        assert_eq!(st.history.last(), Some(&dated(500)));

        // Clearing an unreadable record at the cap makes room the same way,
        // and keeps who cleared it and why.
        store.damage_publishing_approval_end(&id).await;
        assert_eq!(
            store
                .revoke_publishing_approval(&id, "client:ops", at + 700, "T-9")
                .await
                .unwrap(),
            ApprovalRevocation::UnreadableCleared
        );
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(st.current, None);
        assert_eq!(
            (st.history.len(), st.history_unreadable),
            (APPROVAL_HISTORY_MAX - 2, 2)
        );
        assert!(approval_can_be_given_after(&store, &id, at + 800).await);
    }

    async fn approval_can_be_given_after(store: &DynamoDBStore, id: &Uuid, at: i64) -> bool {
        let again = approval("client:ops", at);
        store
            .grant_publishing_approval(id, &again, false)
            .await
            .unwrap()
            == ApprovalGrant::Granted(again)
    }

    /// A record whose end cannot be read grants nothing and does not stop
    /// the account's approval from being read, revoked or replaced: a
    /// revocation moves it to the history as stored with who revoked it and
    /// why, and so does an approval that says whether it has an end.
    #[tokio::test]
    async fn an_unreadable_record_is_repaired_through_the_routes_calls() {
        let Some(store) = local_store() else {
            return;
        };
        let at = chrono::Utc::now().timestamp();
        let dated = ApprovalRecord {
            expires_at: Some(at + 86_400),
            ..approval("client:ops", at)
        };

        // Revoked: it leaves the current record, with the revocation on it.
        let id = new_user(&store).await;
        store
            .grant_publishing_approval(&id, &dated, false)
            .await
            .unwrap();
        store.damage_publishing_approval_end(&id).await;
        assert!(!approved(&store, &id).await, "unreadable grants nothing");
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!((st.current, st.current_unreadable), (None, true));
        assert_eq!(
            store
                .revoke_publishing_approval(&id, "client:mod", at + 1, "T-3")
                .await
                .unwrap(),
            ApprovalRevocation::UnreadableCleared
        );
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(
            (st.current, st.current_unreadable, st.history_unreadable),
            (None, false, 1)
        );
        let raw = store.read_publishing_approval(&id).await.unwrap().unwrap();
        let Some(AttributeValue::L(list)) = raw.history else {
            panic!("history is a list");
        };
        let m = list[0].as_m().unwrap();
        assert_eq!(m.get("removed_by"), Some(&s("client:mod")));
        assert_eq!(m.get("removal_reason"), Some(&s("T-3")));
        assert_eq!(m.get("removed_at"), Some(&n(at + 1)));
        assert_eq!(
            m.get("expires_at"),
            Some(&s("not-a-number")),
            "kept as stored"
        );
        assert_eq!(
            store
                .revoke_publishing_approval(&id, "client:ops", at + 2, "T-3")
                .await
                .unwrap(),
            ApprovalRevocation::NotApproved
        );
        assert!(approval_can_be_given_after(&store, &id, at + 3).await);
        assert!(approved(&store, &id).await);

        // An approval over it must say whether it has an end: the stored
        // one may have had one.
        let id = new_user(&store).await;
        store
            .grant_publishing_approval(&id, &dated, false)
            .await
            .unwrap();
        store.damage_publishing_approval_end(&id).await;
        let again = approval("client:ops", at + 3);
        assert_eq!(
            store
                .grant_publishing_approval(&id, &again, false)
                .await
                .unwrap(),
            ApprovalGrant::RecordUnreadable
        );
        assert_eq!(
            store
                .grant_publishing_approval(&id, &again, true)
                .await
                .unwrap(),
            ApprovalGrant::Granted(again.clone())
        );
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(st.current, Some(again));
        assert_eq!((st.history.len(), st.history_unreadable), (0, 1));
        let id2 = new_user(&store).await;
        store
            .grant_publishing_approval(&id2, &dated, false)
            .await
            .unwrap();
        store.damage_publishing_approval_end(&id2).await;
        let with_end = ApprovalRecord {
            expires_at: Some(at + 3 + 86_400),
            ..approval("client:ops", at + 3)
        };
        assert_eq!(
            store
                .grant_publishing_approval(&id2, &with_end, false)
                .await
                .unwrap(),
            ApprovalGrant::Granted(with_end)
        );
    }

    /// Revocations and approvals racing over unreadable records: each
    /// unreadable record is archived exactly once, and no approval is lost.
    #[tokio::test]
    async fn clearing_an_unreadable_record_races_an_approval_safely() {
        let Some(store) = local_store() else {
            return;
        };
        let store = std::sync::Arc::new(store);
        let id = new_user(&store).await;
        let at = chrono::Utc::now().timestamp();
        let mut written = Vec::new();
        for round in 0..15 {
            let dated = ApprovalRecord {
                expires_at: Some(at + 86_400),
                ..approval(&format!("client:d{round}"), at)
            };
            // A fresh record to damage: revoke whatever is current, then
            // approve.
            store
                .revoke_publishing_approval(&id, "client:ops", at, "T-0")
                .await
                .unwrap();
            if let ApprovalGrant::Granted(r) | ApprovalGrant::Replaced(r) = store
                .grant_publishing_approval(&id, &dated, false)
                .await
                .unwrap()
            {
                written.push(r);
            }
            store.damage_publishing_approval_end(&id).await;
            let grant = ApprovalRecord {
                expires_at: Some(at + 86_400),
                ..approval(&format!("client:n{round}"), at)
            };
            let g = {
                let store = store.clone();
                tokio::spawn(async move {
                    match store.grant_publishing_approval(&id, &grant, false).await {
                        Ok(ApprovalGrant::Granted(r) | ApprovalGrant::Replaced(r)) => Some(r),
                        Ok(other) => panic!("{other:?}"),
                        Err(DynamoDBError::ConditionalConflict) => None,
                        Err(e) => panic!("{e}"),
                    }
                })
            };
            let r = {
                let store = store.clone();
                tokio::spawn(async move {
                    store
                        .revoke_publishing_approval(&id, "client:mod", at, "T-r")
                        .await
                        .expect("a revocation never gives up")
                })
            };
            written.extend(g.await.unwrap());
            r.await.unwrap();
        }
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(
            st.history_unreadable, 15,
            "each damaged record archived once"
        );
        let mut kept: Vec<_> = st.history.clone();
        kept.extend(st.current.clone());
        let damaged: Vec<_> = (0..15).map(|r| format!("client:d{r}")).collect();
        for r in written.iter().filter(|r| !damaged.contains(&r.granted_by)) {
            assert_eq!(kept.iter().filter(|k| key(k) == key(r)).count(), 1, "{r:?}");
        }
    }

    /// A history that is not a list does not stop the routes: it reads as
    /// one unreadable record, a revocation works, and an approval keeps the
    /// stored value as the history's first entry.
    #[tokio::test]
    async fn a_history_that_is_not_a_list_is_kept_and_does_not_block() {
        let Some(store) = local_store() else {
            return;
        };
        let id = new_user(&store).await;
        let at = chrono::Utc::now().timestamp();
        store
            .grant_publishing_approval(&id, &approval("client:ops", at), false)
            .await
            .unwrap();
        store
            .set_publishing_approval_history(&id, s("damaged"))
            .await;
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!((st.history.len(), st.history_unreadable), (0, 1));
        assert!(matches!(
            store
                .revoke_publishing_approval(&id, "client:ops", at + 1, "T-1")
                .await
                .unwrap(),
            ApprovalRevocation::Revoked(_)
        ));
        assert!(approval_can_be_given_after(&store, &id, at + 2).await);
        let raw = store.read_publishing_approval(&id).await.unwrap().unwrap();
        let Some(AttributeValue::L(list)) = raw.history else {
            panic!("the history is a list again");
        };
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], s("damaged"));
    }

    /// An approval that archives the unreadable record first makes the
    /// clearing fail; the revocation tries again and revokes that approval.
    #[tokio::test]
    async fn a_revocation_retries_when_an_approval_archives_the_record_first() {
        let Some(store) = local_store() else {
            return;
        };
        let id = new_user(&store).await;
        let at = chrono::Utc::now().timestamp();
        store
            .grant_publishing_approval(&id, &approval("client:ops", at), false)
            .await
            .unwrap();
        store.damage_publishing_approval_end(&id).await;
        let newer = ApprovalRecord {
            expires_at: Some(at + 86_400),
            ..approval("client:other", at + 1)
        };
        let mut once = Some((local_store().unwrap(), newer.clone()));
        hooks::set_before_clear(
            id,
            Box::new(move || {
                let step = once.take();
                Box::pin(async move {
                    if let Some((other, grant)) = step {
                        let r = other.grant_publishing_approval(&id, &grant, false).await;
                        assert!(matches!(r, Ok(ApprovalGrant::Granted(_))), "{r:?}");
                    }
                })
            }),
        );
        let result = store
            .revoke_publishing_approval(&id, "client:mod", at + 2, "T-5")
            .await;
        hooks::clear(&id);
        match result.expect("a revocation retries") {
            ApprovalRevocation::Revoked(r) => {
                assert_eq!(key(&r), key(&newer));
                assert_eq!(r.removal_reason.as_deref(), Some("T-5"));
            }
            other => panic!("{other:?}"),
        }
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(st.history_unreadable, 1, "archived once, by the approval");
        assert!(!approved(&store, &id).await);
    }

    /// When every try loses, the revocation reports the conflict, never
    /// "not approved", and stops.
    #[tokio::test]
    async fn a_revocation_that_keeps_losing_reports_a_conflict() {
        let Some(store) = local_store() else {
            return;
        };
        let id = new_user(&store).await;
        let at = chrono::Utc::now().timestamp();
        store
            .grant_publishing_approval(&id, &approval("client:ops", at), false)
            .await
            .unwrap();
        store
            .set_publishing_approval_current(&id, s("damaged-0"))
            .await;
        let other = std::sync::Arc::new(local_store().unwrap());
        let tries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = tries.clone();
        hooks::set_before_clear(
            id,
            Box::new(move || {
                let other = other.clone();
                let k = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                Box::pin(async move {
                    other
                        .set_publishing_approval_current(&id, s(&format!("damaged-{k}")))
                        .await;
                })
            }),
        );
        let result = store
            .revoke_publishing_approval(&id, "client:mod", at + 1, "T-6")
            .await;
        hooks::clear(&id);
        assert!(
            matches!(result, Err(DynamoDBError::ConditionalConflict)),
            "{result:?}"
        );
        assert_eq!(
            tries.load(std::sync::atomic::Ordering::SeqCst),
            REVOKE_ATTEMPTS
        );
    }

    /// A stored approval that is not a map (a string, a list, null) is
    /// cleared by a revocation, never a 500, and the archived entry keeps
    /// it with who revoked it, when and why.
    #[tokio::test]
    async fn a_stored_value_that_is_not_a_map_is_cleared() {
        let Some(store) = local_store() else {
            return;
        };
        let at = chrono::Utc::now().timestamp();
        for shape in [
            s("damaged"),
            AttributeValue::L(vec![s("a")]),
            AttributeValue::Null(true),
        ] {
            let id = new_user(&store).await;
            store
                .grant_publishing_approval(&id, &approval("client:ops", at), false)
                .await
                .unwrap();
            store
                .set_publishing_approval_current(&id, shape.clone())
                .await;
            let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
            assert!(st.current_unreadable, "{shape:?}");
            assert_eq!(
                store
                    .revoke_publishing_approval(&id, "client:mod", at + 1, "T-4")
                    .await
                    .unwrap(),
                ApprovalRevocation::UnreadableCleared,
                "{shape:?}"
            );
            let raw = store.read_publishing_approval(&id).await.unwrap().unwrap();
            assert_eq!(raw.current, None);
            let Some(AttributeValue::L(list)) = raw.history else {
                panic!("history is a list");
            };
            let m = list.last().unwrap().as_m().unwrap();
            assert_eq!(m.get("stored"), Some(&shape));
            assert_eq!(m.get("removed_by"), Some(&s("client:mod")));
            assert_eq!(m.get("removal_reason"), Some(&s("T-4")));
            assert_eq!(m.get("removed_at"), Some(&n(at + 1)));
            assert!(approval_can_be_given_after(&store, &id, at + 2).await);
        }
    }

    /// Clearing keeps an earlier revocation: a readable one as it is, one
    /// that cannot be read under `prior_*`, as stored.
    #[tokio::test]
    async fn clearing_keeps_an_earlier_revocation() {
        let Some(store) = local_store() else {
            return;
        };
        let at = chrono::Utc::now().timestamp();
        let revoked = |removed_at: AttributeValue| {
            let mut m = to_attr(&approval("client:ops", at)).as_m().unwrap().clone();
            m.insert("expires_at".into(), s("bad"));
            m.insert("removed_by".into(), s("client:first"));
            m.insert("removed_at".into(), removed_at);
            m.insert("removal_reason".into(), s("T-first"));
            AttributeValue::M(m)
        };
        async fn archived_after(
            store: &DynamoDBStore,
            id: Uuid,
            at: i64,
        ) -> HashMap<String, AttributeValue> {
            assert_eq!(
                store
                    .revoke_publishing_approval(&id, "client:mod", at + 5, "T-now")
                    .await
                    .unwrap(),
                ApprovalRevocation::UnreadableCleared
            );
            let raw = store.read_publishing_approval(&id).await.unwrap().unwrap();
            let Some(AttributeValue::L(list)) = raw.history else {
                panic!("history is a list");
            };
            list.last().unwrap().as_m().unwrap().clone()
        }

        // A readable earlier revocation stays as it was.
        let id = new_user(&store).await;
        store
            .set_publishing_approval_current(&id, revoked(n(at + 1)))
            .await;
        let m = archived_after(&store, id, at).await;
        assert_eq!(m.get("removed_by"), Some(&s("client:first")));
        assert_eq!(m.get("removal_reason"), Some(&s("T-first")));
        assert_eq!(m.get("removed_at"), Some(&n(at + 1)));
        assert!(!m.contains_key("prior_removed_by"));

        // One that cannot be read is kept under prior_*.
        let id = new_user(&store).await;
        store
            .set_publishing_approval_current(&id, revoked(s("garbled")))
            .await;
        let m = archived_after(&store, id, at).await;
        assert_eq!(m.get("removed_by"), Some(&s("client:mod")));
        assert_eq!(m.get("removal_reason"), Some(&s("T-now")));
        assert_eq!(m.get("removed_at"), Some(&n(at + 5)));
        assert_eq!(m.get("prior_removed_by"), Some(&s("client:first")));
        assert_eq!(m.get("prior_removal_reason"), Some(&s("T-first")));
        assert_eq!(m.get("prior_removed_at"), Some(&s("garbled")));
    }

    #[test]
    fn a_dropped_entry_is_logged_whole() {
        let id = Uuid::nil();
        let r = ApprovalRecord {
            expires_at: Some(5),
            removed_by: Some("client:mod".into()),
            removed_at: Some(7),
            removal_reason: Some("T-2".into()),
            ..approval("client:ops", 3)
        };
        let line = dropped_line(&id, &to_attr(&r));
        assert_eq!(
            line,
            format!(
                "audit publishing_approval_history outcome=dropped user_id={id} \
                 granted_by=client:ops granted_at=3 expires_at=5 ticket=TICKET-1 \
                 removed_by=client:mod removed_at=7 removal_ticket=T-2"
            )
        );
        let open = dropped_line(&id, &to_attr(&approval("client:ops", 3)));
        assert!(open.contains("expires_at=- ticket=TICKET-1 removed_by=- removed_at=-"));
        let bad = dropped_line(&id, &s("x\ny"));
        assert!(bad.starts_with("audit publishing_approval_history outcome=dropped_unreadable"));
        assert!(!bad.contains('\n'), "{bad}");
    }

    #[tokio::test]
    async fn deletion_drops_the_approval_and_its_history() {
        let Some(store) = local_store() else {
            return;
        };
        let missing = Uuid::new_v4();
        assert_eq!(
            store
                .grant_publishing_approval(&missing, &approval("client:ops", 1), false)
                .await
                .unwrap(),
            ApprovalGrant::UserNotFound
        );
        let id = store
            .create_user(
                &format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6MkPublishingApprovalTest",
            )
            .await
            .expect("create user")
            .user_id;
        store
            .grant_publishing_approval(&id, &approval("client:ops", 1), false)
            .await
            .unwrap();
        store
            .revoke_publishing_approval(&id, "client:ops", 2, "T-1")
            .await
            .unwrap();
        store
            .grant_publishing_approval(&id, &approval("client:ops", 3), false)
            .await
            .unwrap();
        store
            .tombstone_account(&id, &format!("{id}.test"), None, 1_700_000_000)
            .await
            .expect("tombstone");
        assert_eq!(store.get_publishing_approval(&id).await.unwrap(), None);
        assert_eq!(store.get_publishing_state(&id).await.unwrap(), None);
        // Neither attribute is left on the tombstone.
        let item = store
            .client
            .get_item()
            .table_name(&store.credentials_table)
            .key("user_id", s(&id.to_string()))
            .consistent_read(true)
            .send()
            .await
            .unwrap()
            .item
            .unwrap();
        assert!(!item.contains_key(ATTR) && !item.contains_key(HISTORY_ATTR));
        assert_eq!(
            store
                .grant_publishing_approval(&id, &approval("client:ops", 4), false)
                .await
                .unwrap(),
            ApprovalGrant::UserNotFound
        );
        assert_eq!(
            store
                .revoke_publishing_approval(&id, "client:ops", 5, "T-3")
                .await
                .unwrap(),
            ApprovalRevocation::UserNotFound
        );
    }
}
