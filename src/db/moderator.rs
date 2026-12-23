//! The `moderator` role (#182): granted and removed only by an operator's
//! service client (`MODERATOR_ADMIN_CLIENT_IDS`), stored on the account's
//! `credentials` row and read at every mint of a person token.
//!
//! - `moderator` (Map): the current record. `granted_by`, `granted_at`,
//!   `reason`; a removal adds `removed_by`, `removed_at`, `removal_reason`.
//!   The role is held while the map is present, well formed and has no
//!   `removed_at`.
//! - `moderator_history` (List of Map): every earlier record, oldest first.
//!   A grant over a removed record appends that record here in the same
//!   conditional write, so a removal is never lost (it is recorded, never
//!   deleted). The tombstone drops both.

use super::agent_state::{classify, n, s};
use super::{DynamoDBError, DynamoDBStore};
use aws_sdk_dynamodb::types::{AttributeValue, ReturnValue};
use std::collections::HashMap;
use uuid::Uuid;

pub(super) const ATTR: &str = "moderator";
pub(super) const HISTORY_ATTR: &str = "moderator_history";

/// One grant of the role, with its removal once removed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ModeratorRecord {
    /// Operator-supplied reason for the grant.
    pub reason: String,
    /// The service client that granted it (`client:<id>`).
    pub granted_by: String,
    /// Unix time of the grant.
    pub granted_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removal_reason: Option<String>,
}

impl ModeratorRecord {
    /// Whether this record grants the role now.
    pub fn is_active(&self) -> bool {
        self.removed_at.is_none()
    }
}

/// The account's role state, as `GET /admin/users/:id/moderator` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModeratorState {
    pub current: Option<ModeratorRecord>,
    pub history: Vec<ModeratorRecord>,
}

impl ModeratorState {
    pub fn is_moderator(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(ModeratorRecord::is_active)
    }
}

/// Outcome of [`DynamoDBStore::grant_moderator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeratorGrant {
    /// The grant was written.
    Granted(ModeratorRecord),
    /// The account already holds the role; the stored record (the first
    /// grant's audit) is kept unchanged and returned.
    AlreadyModerator(ModeratorRecord),
    /// No live `credentials` row for this user.
    UserNotFound,
}

/// Outcome of [`DynamoDBStore::remove_moderator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeratorRemoval {
    /// The role was removed; this is the record with its removal.
    Removed(ModeratorRecord),
    /// The account did not hold the role (nothing changed).
    NotModerator,
    /// No live `credentials` row for this user.
    UserNotFound,
}

fn to_attr(r: &ModeratorRecord) -> AttributeValue {
    let mut m = HashMap::new();
    m.insert("reason".to_string(), s(&r.reason));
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

/// Parse a stored record. A malformed one is an error: the role is a
/// privilege, so every reader treats it as not held.
pub(super) fn from_attr(v: &AttributeValue) -> Result<ModeratorRecord, DynamoDBError> {
    let m = v
        .as_m()
        .map_err(|_| DynamoDBError::Internal(format!("{ATTR} is not a map")))?;
    let text = |k: &str| m.get(k).and_then(|v| v.as_s().ok()).cloned();
    let num = |k: &str| {
        m.get(k)
            .and_then(|v| v.as_n().ok())
            .and_then(|v| v.parse::<i64>().ok())
    };
    // A present but unreadable `removed_at` must not read as "not removed".
    if m.contains_key("removed_at") && num("removed_at").is_none() {
        return Err(DynamoDBError::Internal(format!(
            "{ATTR} has an unreadable removed_at"
        )));
    }
    Ok(ModeratorRecord {
        reason: text("reason").unwrap_or_default(),
        granted_by: text("granted_by")
            .ok_or_else(|| DynamoDBError::Internal(format!("{ATTR} missing granted_by")))?,
        granted_at: num("granted_at")
            .ok_or_else(|| DynamoDBError::Internal(format!("{ATTR} missing granted_at")))?,
        removed_by: text("removed_by"),
        removed_at: num("removed_at"),
        removal_reason: text("removal_reason"),
    })
}

/// Whether a `credentials` item holds the role. Fails closed: an absent,
/// malformed or removed record is not a moderator.
pub(super) fn is_moderator_item(item: &HashMap<String, AttributeValue>, user_id: &Uuid) -> bool {
    match item.get(ATTR).map(from_attr) {
        None => false,
        Some(Ok(r)) => r.is_active(),
        Some(Err(e)) => {
            log::warn!("moderator record of {user_id} is unreadable, read as not held: {e}");
            false
        }
    }
}

fn state_from_item(
    item: &HashMap<String, AttributeValue>,
) -> Result<ModeratorState, DynamoDBError> {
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
    Ok(ModeratorState { current, history })
}

/// The live row's `moderator` attribute as stored, or `None` for no live row.
type RawState = Option<(Option<AttributeValue>, ModeratorState)>;

impl DynamoDBStore {
    async fn read_moderator(&self, user_id: &Uuid) -> Result<RawState, DynamoDBError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .projection_expression("user_id, deleted_at, #m, #h")
            .expression_attribute_names("#m", ATTR)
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

    /// Whether the account holds the role now: a live row whose record is
    /// readable and not removed. Strongly consistent; fails closed.
    pub async fn holds_moderator_role(&self, user_id: &Uuid) -> Result<bool, DynamoDBError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .projection_expression("user_id, deleted_at, #m")
            .expression_attribute_names("#m", ATTR)
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table))?;
        Ok(out
            .item
            .filter(|i| !super::account::is_tombstone(i))
            .is_some_and(|i| is_moderator_item(&i, user_id)))
    }

    /// The account's role state. `Ok(None)` when there is no live row.
    /// Strongly consistent.
    pub async fn get_moderator(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<ModeratorState>, DynamoDBError> {
        Ok(self.read_moderator(user_id).await?.map(|(_, st)| st))
    }

    /// Grant the role. A repeat while it is held keeps the first record.
    /// A grant over a removed record moves that record to
    /// `moderator_history` in the same write, conditional on the record
    /// still being the one read, so two grants cannot both archive it.
    pub async fn grant_moderator(
        &self,
        user_id: &Uuid,
        grant: &ModeratorRecord,
    ) -> Result<ModeratorGrant, DynamoDBError> {
        let Some((raw, state)) = self.read_moderator(user_id).await? else {
            return Ok(ModeratorGrant::UserNotFound);
        };
        if let Some(cur) = state.current.filter(ModeratorRecord::is_active) {
            return Ok(ModeratorGrant::AlreadyModerator(cur));
        }
        let req = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .expression_attribute_names("#m", ATTR)
            .expression_attribute_values(":new", to_attr(grant));
        let req = match raw {
            None => req
                .update_expression("SET #m = :new")
                .condition_expression(format!(
                    "{} AND attribute_not_exists(#m)",
                    super::account::LIVE_ROW
                )),
            // `from_attr` read it as removed, so `granted_at` and `removed_at`
            // are both there: they name this record.
            Some(old) => {
                let ModeratorRecord {
                    granted_at,
                    removed_at,
                    ..
                } = from_attr(&old)?;
                req.update_expression(
                    "SET #m = :new, #h = list_append(if_not_exists(#h, :empty), :old)",
                )
                .condition_expression(format!(
                    "{} AND #m.#ga = :ga AND #m.#ra = :ra",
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
            Ok(_) => Ok(ModeratorGrant::Granted(grant.clone())),
            Err(e) => match classify(e, &self.credentials_table) {
                // Deleted, or the record changed since the read: the caller
                // reports a conflict unless the row is gone.
                DynamoDBError::ConditionalConflict => match self.read_moderator(user_id).await? {
                    None => Ok(ModeratorGrant::UserNotFound),
                    Some(_) => Err(DynamoDBError::ConditionalConflict),
                },
                other => Err(other),
            },
        }
    }

    /// Remove the role: the record gains who removed it, when and why, and
    /// stays. Idempotent: an account without the role is `NotModerator`.
    pub async fn remove_moderator(
        &self,
        user_id: &Uuid,
        removed_by: &str,
        removed_at: i64,
        removal_reason: &str,
    ) -> Result<ModeratorRemoval, DynamoDBError> {
        let result = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .update_expression("SET #m.#rb = :rb, #m.#ra = :ra, #m.#rr = :rr")
            .condition_expression(format!(
                "{} AND attribute_exists(#m) AND attribute_not_exists(#m.#ra)",
                super::account::LIVE_ROW
            ))
            .expression_attribute_names("#m", ATTR)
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
                Some(v) => Ok(ModeratorRemoval::Removed(from_attr(v)?)),
                None => Err(DynamoDBError::Internal(format!(
                    "{ATTR} missing after its removal was recorded"
                ))),
            },
            Err(e) => match classify(e, &self.credentials_table) {
                DynamoDBError::ConditionalConflict => match self.read_moderator(user_id).await? {
                    None => Ok(ModeratorRemoval::UserNotFound),
                    Some(_) => Ok(ModeratorRemoval::NotModerator),
                },
                other => Err(other),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::local_store;

    fn grant(by: &str, at: i64) -> ModeratorRecord {
        ModeratorRecord {
            reason: "community moderator".into(),
            granted_by: by.into(),
            granted_at: at,
            removed_by: None,
            removed_at: None,
            removal_reason: None,
        }
    }

    async fn holds(store: &DynamoDBStore, id: &Uuid) -> bool {
        store.get_user_by_id(id).await.unwrap().unwrap().moderator
    }

    #[test]
    fn attr_roundtrip_active_and_removed() {
        let a = grant("client:ops", 1_700_000_000);
        assert_eq!(from_attr(&to_attr(&a)).unwrap(), a);
        assert!(a.is_active());
        let r = ModeratorRecord {
            removed_by: Some("client:ops".into()),
            removed_at: Some(1_700_000_100),
            removal_reason: Some("stepped down".into()),
            ..a
        };
        assert_eq!(from_attr(&to_attr(&r)).unwrap(), r);
        assert!(!r.is_active());
    }

    #[test]
    fn a_malformed_record_is_not_a_moderator() {
        let id = Uuid::new_v4();
        let item = |v: AttributeValue| HashMap::from([(ATTR.to_string(), v)]);
        assert!(!is_moderator_item(&HashMap::new(), &id));
        assert!(!is_moderator_item(
            &item(AttributeValue::S("x".into())),
            &id
        ));
        assert!(!is_moderator_item(
            &item(AttributeValue::M(HashMap::new())),
            &id
        ));
        // An unreadable removal must not read as "never removed".
        let mut m = match to_attr(&grant("client:ops", 1)) {
            AttributeValue::M(m) => m,
            _ => unreachable!(),
        };
        assert!(is_moderator_item(&item(AttributeValue::M(m.clone())), &id));
        m.insert("removed_at".into(), AttributeValue::S("soon".into()));
        assert!(!is_moderator_item(&item(AttributeValue::M(m)), &id));
    }

    #[tokio::test]
    async fn grant_remove_and_regrant_keep_every_record() {
        let Some(store) = local_store() else {
            return;
        };
        let id = store
            .create_user(
                &format!("mod-{}", Uuid::new_v4().simple()),
                "did:key:z6MkModeratorRoleTest",
            )
            .await
            .expect("create user")
            .user_id;
        assert_eq!(
            store.get_moderator(&id).await.unwrap(),
            Some(ModeratorState::default())
        );
        assert!(!holds(&store, &id).await);
        assert_eq!(
            store
                .remove_moderator(&id, "client:ops", 5, "none")
                .await
                .unwrap(),
            ModeratorRemoval::NotModerator
        );

        let first = grant("client:ops", 1_700_000_000);
        assert_eq!(
            store.grant_moderator(&id, &first).await.unwrap(),
            ModeratorGrant::Granted(first.clone())
        );
        assert!(holds(&store, &id).await);
        // A repeat keeps the first record.
        assert_eq!(
            store
                .grant_moderator(&id, &grant("client:other", 1_700_000_050))
                .await
                .unwrap(),
            ModeratorGrant::AlreadyModerator(first.clone())
        );

        let removed = match store
            .remove_moderator(&id, "client:ops", 1_700_000_100, "stepped down")
            .await
            .unwrap()
        {
            ModeratorRemoval::Removed(r) => r,
            other => panic!("{other:?}"),
        };
        assert_eq!(removed.granted_by, "client:ops");
        assert_eq!(removed.removed_at, Some(1_700_000_100));
        assert_eq!(removed.removal_reason.as_deref(), Some("stepped down"));
        assert!(!holds(&store, &id).await);
        assert_eq!(
            store
                .remove_moderator(&id, "client:ops", 1_700_000_200, "again")
                .await
                .unwrap(),
            ModeratorRemoval::NotModerator
        );

        // A new grant archives the removed record; nothing is lost.
        let second = grant("client:ops", 1_700_000_300);
        assert_eq!(
            store.grant_moderator(&id, &second).await.unwrap(),
            ModeratorGrant::Granted(second.clone())
        );
        let st = store.get_moderator(&id).await.unwrap().unwrap();
        assert_eq!(st.current, Some(second));
        assert_eq!(st.history, vec![removed]);
        assert!(st.is_moderator());
        assert!(holds(&store, &id).await);
    }

    #[tokio::test]
    async fn a_deleted_account_cannot_be_granted_or_read() {
        let Some(store) = local_store() else {
            return;
        };
        let missing = Uuid::new_v4();
        assert_eq!(
            store
                .grant_moderator(&missing, &grant("client:ops", 1))
                .await
                .unwrap(),
            ModeratorGrant::UserNotFound
        );
        assert_eq!(
            store
                .remove_moderator(&missing, "client:ops", 2, "x")
                .await
                .unwrap(),
            ModeratorRemoval::UserNotFound
        );
        let id = store
            .create_user(
                &format!("mod-{}", Uuid::new_v4().simple()),
                "did:key:z6MkModeratorRoleTest",
            )
            .await
            .expect("create user")
            .user_id;
        store
            .grant_moderator(&id, &grant("client:ops", 1))
            .await
            .unwrap();
        store
            .tombstone_account(&id, &format!("{id}.test"), None, 1_700_000_000)
            .await
            .expect("tombstone");
        assert_eq!(store.get_moderator(&id).await.unwrap(), None);
        assert_eq!(
            store
                .grant_moderator(&id, &grant("client:ops", 3))
                .await
                .unwrap(),
            ModeratorGrant::UserNotFound
        );
        assert_eq!(
            store
                .remove_moderator(&id, "client:ops", 4, "x")
                .await
                .unwrap(),
            ModeratorRemoval::UserNotFound
        );
    }
}
