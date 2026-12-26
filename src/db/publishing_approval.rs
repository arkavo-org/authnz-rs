//! The operator's publishing approval: a fourth source of the derived
//! creator-publishing entitlement, granted and revoked only by an operator's
//! service client (`PUBLISHING_APPROVAL_CLIENT_IDS`), stored on the
//! account's `credentials` row and read with the rest of the publishing
//! state at every mint. The layout follows the moderator role's
//! (`db/moderator.rs`).
//!
//! - `publishing_approval` (Map): the current record. `handle`, `reason`
//!   (a ticket reference), `adult_confirmed` (BOOL, always `true`),
//!   `granted_by`, `granted_at`; a revocation adds `removed_by`,
//!   `removed_at`, `removal_reason`. The approval holds while the map is
//!   present, readable and has no `removed_at`.
//! - `publishing_approval_history` (List of Map): every earlier record,
//!   oldest first. An approval over a revoked record appends that record
//!   here in the same conditional write, so a revocation is never lost. The
//!   tombstone drops both.

use super::agent_state::{classify, n, s};
use super::{DynamoDBError, DynamoDBStore};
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removal_reason: Option<String>,
}

impl ApprovalRecord {
    /// Whether this record approves now.
    pub fn is_active(&self) -> bool {
        self.removed_at.is_none()
    }
}

/// The account's approval state, as `GET` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApprovalState {
    pub current: Option<ApprovalRecord>,
    pub history: Vec<ApprovalRecord>,
}

impl ApprovalState {
    pub fn is_approved(&self) -> bool {
        self.current.as_ref().is_some_and(ApprovalRecord::is_active)
    }
}

/// Outcome of [`DynamoDBStore::grant_publishing_approval`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalGrant {
    /// The approval was written.
    Granted(ApprovalRecord),
    /// The account is already approved; the stored record is kept unchanged
    /// and returned.
    AlreadyApproved(ApprovalRecord),
    /// No live `credentials` row for this user.
    UserNotFound,
}

/// Outcome of [`DynamoDBStore::revoke_publishing_approval`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRevocation {
    /// Revoked; this is the record with its revocation.
    Revoked(ApprovalRecord),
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
    // A present but unreadable `removed_at` must not read as "not revoked".
    if m.contains_key("removed_at") && num("removed_at").is_none() {
        return Err(DynamoDBError::Internal(format!(
            "{ATTR} has an unreadable removed_at"
        )));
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
        removed_by: text("removed_by"),
        removed_at: num("removed_at"),
        removal_reason: text("removal_reason"),
    })
}

/// Whether a `credentials` item holds an approval now. Fails closed: an
/// absent, malformed or revoked record is not an approval.
pub(super) fn is_approved_item(item: &HashMap<String, AttributeValue>) -> bool {
    match item.get(ATTR).map(from_attr) {
        None => false,
        Some(Ok(r)) => r.is_active(),
        Some(Err(e)) => {
            let id = item
                .get("user_id")
                .and_then(|v| v.as_s().ok())
                .map_or("?", String::as_str);
            log::warn!("publishing approval of {id} is unreadable, read as not held: {e}");
            false
        }
    }
}

fn state_from_item(item: &HashMap<String, AttributeValue>) -> Result<ApprovalState, DynamoDBError> {
    let current = item.get(ATTR).map(from_attr).transpose()?;
    let history = match item.get(HISTORY_ATTR) {
        None => Vec::new(),
        Some(v) => v
            .as_l()
            .map_err(|_| DynamoDBError::Internal(format!("{HISTORY_ATTR} is not a list")))?
            .iter()
            .map(from_attr)
            .collect::<Result<_, _>>()?,
    };
    Ok(ApprovalState { current, history })
}

/// The live row's record as stored, or `None` for no live row.
type RawState = Option<(Option<AttributeValue>, ApprovalState)>;

impl DynamoDBStore {
    async fn read_publishing_approval(&self, user_id: &Uuid) -> Result<RawState, DynamoDBError> {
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
        Ok(Some((item.get(ATTR).cloned(), state_from_item(&item)?)))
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
            .map(|(_, st)| st))
    }

    /// Approve. A repeat while approved keeps the first record. An approval
    /// over a revoked record moves that record to the history in the same
    /// write, conditional on the record still being the one read, so two
    /// approvals cannot both archive it.
    pub async fn grant_publishing_approval(
        &self,
        user_id: &Uuid,
        grant: &ApprovalRecord,
    ) -> Result<ApprovalGrant, DynamoDBError> {
        let Some((raw, state)) = self.read_publishing_approval(user_id).await? else {
            return Ok(ApprovalGrant::UserNotFound);
        };
        if let Some(cur) = state.current.filter(ApprovalRecord::is_active) {
            return Ok(ApprovalGrant::AlreadyApproved(cur));
        }
        let req = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .expression_attribute_names("#a", ATTR)
            .expression_attribute_values(":new", to_attr(grant));
        let req = match raw {
            None => req
                .update_expression("SET #a = :new")
                .condition_expression(format!(
                    "{} AND attribute_not_exists(#a)",
                    super::account::LIVE_ROW
                )),
            // `from_attr` read it as revoked, so `granted_at` and `removed_at`
            // are both there: they name this record.
            Some(old) => {
                let ApprovalRecord {
                    granted_at,
                    removed_at,
                    ..
                } = from_attr(&old)?;
                req.update_expression(
                    "SET #a = :new, #h = list_append(if_not_exists(#h, :empty), :old)",
                )
                .condition_expression(format!(
                    "{} AND #a.#ga = :ga AND #a.#ra = :ra",
                    super::account::LIVE_ROW
                ))
                .expression_attribute_names("#h", HISTORY_ATTR)
                .expression_attribute_names("#ga", "granted_at")
                .expression_attribute_names("#ra", "removed_at")
                .expression_attribute_values(":empty", AttributeValue::L(Vec::new()))
                .expression_attribute_values(":old", AttributeValue::L(vec![old]))
                .expression_attribute_values(":ga", n(granted_at))
                .expression_attribute_values(
                    ":ra",
                    n(removed_at.expect("a record that is not active has removed_at")),
                )
            }
        };
        match req.send().await {
            Ok(_) => Ok(ApprovalGrant::Granted(grant.clone())),
            Err(e) => match classify(e, &self.credentials_table) {
                // Deleted, or the record changed since the read.
                DynamoDBError::ConditionalConflict => {
                    match self.read_publishing_approval(user_id).await? {
                        None => Ok(ApprovalGrant::UserNotFound),
                        Some(_) => Err(DynamoDBError::ConditionalConflict),
                    }
                }
                other => Err(other),
            },
        }
    }

    /// Revoke: the record gains who revoked it, when and why, and stays.
    /// Idempotent: an account without an approval is `NotApproved`.
    pub async fn revoke_publishing_approval(
        &self,
        user_id: &Uuid,
        removed_by: &str,
        removed_at: i64,
        removal_reason: &str,
    ) -> Result<ApprovalRevocation, DynamoDBError> {
        let result = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .update_expression("SET #a.#rb = :rb, #a.#ra = :ra, #a.#rr = :rr")
            .condition_expression(format!(
                "{} AND attribute_exists(#a) AND attribute_not_exists(#a.#ra)",
                super::account::LIVE_ROW
            ))
            .expression_attribute_names("#a", ATTR)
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
            Ok(out) => match out.attributes.as_ref().and_then(|a| a.get(ATTR)) {
                Some(v) => Ok(ApprovalRevocation::Revoked(from_attr(v)?)),
                None => Err(DynamoDBError::Internal(format!(
                    "{ATTR} missing after its revocation was recorded"
                ))),
            },
            Err(e) => match classify(e, &self.credentials_table) {
                DynamoDBError::ConditionalConflict => {
                    match self.read_publishing_approval(user_id).await? {
                        None => Ok(ApprovalRevocation::UserNotFound),
                        Some(_) => Ok(ApprovalRevocation::NotApproved),
                    }
                }
                other => Err(other),
            },
        }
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
            .approved
    }

    #[test]
    fn attr_roundtrip_active_and_revoked() {
        let a = approval("client:ops", 1_700_000_000);
        assert_eq!(from_attr(&to_attr(&a)).unwrap(), a);
        assert!(a.is_active());
        let r = ApprovalRecord {
            removed_by: Some("client:ops".into()),
            removed_at: Some(1_700_000_100),
            removal_reason: Some("TICKET-2".into()),
            ..a
        };
        assert_eq!(from_attr(&to_attr(&r)).unwrap(), r);
        assert!(!r.is_active());
    }

    #[test]
    fn a_malformed_record_is_not_an_approval() {
        let item = |v: AttributeValue| HashMap::from([(ATTR.to_string(), v)]);
        assert!(!is_approved_item(&HashMap::new()));
        assert!(!is_approved_item(&item(AttributeValue::S("x".into()))));
        assert!(!is_approved_item(&item(AttributeValue::M(HashMap::new()))));
        let good = match to_attr(&approval("client:ops", 1)) {
            AttributeValue::M(m) => m,
            _ => unreachable!(),
        };
        assert!(is_approved_item(&item(AttributeValue::M(good.clone()))));
        // An unreadable revocation must not read as "never revoked".
        let mut m = good.clone();
        m.insert("removed_at".into(), AttributeValue::S("soon".into()));
        assert!(!is_approved_item(&item(AttributeValue::M(m))));
        // Without the approver's confirmation it is no approval.
        for confirmed in [None, Some(AttributeValue::Bool(false))] {
            let mut m = good.clone();
            m.remove("adult_confirmed");
            if let Some(v) = confirmed {
                m.insert("adult_confirmed".into(), v);
            }
            assert!(!is_approved_item(&item(AttributeValue::M(m))));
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
            store.grant_publishing_approval(&id, &first).await.unwrap(),
            ApprovalGrant::Granted(first.clone())
        );
        assert!(approved(&store, &id).await);
        assert_eq!(
            store
                .grant_publishing_approval(&id, &approval("client:other", 1_700_000_050))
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
            store.grant_publishing_approval(&id, &second).await.unwrap(),
            ApprovalGrant::Granted(second.clone())
        );
        let st = store.get_publishing_approval(&id).await.unwrap().unwrap();
        assert_eq!(st.current, Some(second));
        assert_eq!(st.history, vec![revoked]);
        assert!(st.is_approved());
        assert!(approved(&store, &id).await);
    }

    #[tokio::test]
    async fn deletion_drops_the_approval_and_its_history() {
        let Some(store) = local_store() else {
            return;
        };
        let missing = Uuid::new_v4();
        assert_eq!(
            store
                .grant_publishing_approval(&missing, &approval("client:ops", 1))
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
            .grant_publishing_approval(&id, &approval("client:ops", 1))
            .await
            .unwrap();
        store
            .revoke_publishing_approval(&id, "client:ops", 2, "T-1")
            .await
            .unwrap();
        store
            .grant_publishing_approval(&id, &approval("client:ops", 3))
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
                .grant_publishing_approval(&id, &approval("client:ops", 4))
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
