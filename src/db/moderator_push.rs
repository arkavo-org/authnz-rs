//! Moderators' push devices (0.59.0): the phones that get report alerts.
//!
//! One `identity_links` item, `link_pk = moderator-push#devices`, holds every
//! registration in `devices` (a List of Map: `user_id`, `apns_token`,
//! `environment`, `registered_at`), oldest first, with a revision `rev` that
//! every write is conditional on. Moderators are few and register rarely, so
//! one item read consistently is the cheap way to list them all; a scan of
//! `credentials` is not. The item has no `user_id` attribute, so the deletion
//! sweep's link step never touches it: the sweep removes an account's
//! devices with [`DynamoDBStore::remove_moderator_push_of`].
//!
//! The item only says which phones registered. Whether an account's phones
//! are listed is decided at each read from its `credentials` row
//! ([`DynamoDBStore::holds_moderator_role`]): a removed role or a deleted
//! account is never listed, whatever this item still holds.

use super::agent_state::{classify, n, s};
use super::{DynamoDBError, DynamoDBStore};
use aws_sdk_dynamodb::types::AttributeValue;
use std::collections::HashMap;
use uuid::Uuid;

const PROVIDER: &str = "moderator-push";
const LINK_PK: &str = "moderator-push#devices";
const DEVICES: &str = "devices";
const REV: &str = "rev";

/// Read-modify-write attempts before a write gives up as a conflict.
const WRITE_ATTEMPTS: usize = 5;

/// One registered phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeratorPushDevice {
    pub user_id: Uuid,
    pub apns_token: String,
    pub environment: String,
    pub registered_at: i64,
}

fn to_attr(d: &ModeratorPushDevice) -> AttributeValue {
    AttributeValue::M(HashMap::from([
        ("user_id".to_string(), s(&d.user_id.to_string())),
        ("apns_token".to_string(), s(&d.apns_token)),
        ("environment".to_string(), s(&d.environment)),
        ("registered_at".to_string(), n(d.registered_at)),
    ]))
}

fn from_attr(v: &AttributeValue) -> Option<ModeratorPushDevice> {
    let m = v.as_m().ok()?;
    let text = |k: &str| m.get(k).and_then(|v| v.as_s().ok()).cloned();
    Some(ModeratorPushDevice {
        user_id: text("user_id")?.parse().ok()?,
        apns_token: text("apns_token")?,
        environment: text("environment")?,
        registered_at: m.get("registered_at")?.as_n().ok()?.parse().ok()?,
    })
}

impl DynamoDBStore {
    /// The registrations and the revision they were read at (0 when the item
    /// does not exist). Strongly consistent. An unreadable entry is left out
    /// (logged), and the next write drops it.
    pub async fn read_moderator_push(
        &self,
    ) -> Result<(u64, Vec<ModeratorPushDevice>), DynamoDBError> {
        let table = &self.identity_links_table;
        let out = self
            .client
            .get_item()
            .table_name(table)
            .key("link_pk", s(LINK_PK))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| classify(e, table))?;
        let Some(item) = out.item else {
            return Ok((0, Vec::new()));
        };
        let rev = item
            .get(REV)
            .and_then(|v| v.as_n().ok())
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| DynamoDBError::Internal(format!("{LINK_PK} has no readable {REV}")))?;
        let devices = match item.get(DEVICES).map(|v| v.as_l()) {
            None => Vec::new(),
            Some(Ok(list)) => list
                .iter()
                .filter_map(|v| {
                    let d = from_attr(v);
                    if d.is_none() {
                        log::warn!("{LINK_PK}: an unreadable registration is left out");
                    }
                    d
                })
                .collect(),
            Some(Err(_)) => {
                return Err(DynamoDBError::Internal(format!("{LINK_PK} {DEVICES} is not a list")));
            }
        };
        Ok((rev, devices))
    }

    /// Change the registrations with `change`, which returns its result and
    /// whether it changed anything. Read, change, then one `UpdateItem`
    /// conditional on the revision read; a write that lost to another is
    /// retried from a fresh read, up to [`WRITE_ATTEMPTS`] times
    /// (`ConditionalConflict` after that). Nothing is written when nothing
    /// changed.
    pub async fn update_moderator_push<R>(
        &self,
        mut change: impl FnMut(&mut Vec<ModeratorPushDevice>) -> (R, bool),
    ) -> Result<R, DynamoDBError> {
        let table = &self.identity_links_table;
        for _ in 0..WRITE_ATTEMPTS {
            let (rev, mut devices) = self.read_moderator_push().await?;
            let (result, changed) = change(&mut devices);
            if !changed {
                return Ok(result);
            }
            let condition = if rev == 0 {
                "attribute_not_exists(link_pk)"
            } else {
                "#rev = :rev"
            };
            let mut req = self
                .client
                .update_item()
                .table_name(table)
                .key("link_pk", s(LINK_PK))
                .update_expression("SET #p = :p, #d = :d, #rev = :next")
                .condition_expression(condition)
                .expression_attribute_names("#p", "provider")
                .expression_attribute_names("#d", DEVICES)
                .expression_attribute_names("#rev", REV)
                .expression_attribute_values(":p", s(PROVIDER))
                .expression_attribute_values(
                    ":d",
                    AttributeValue::L(devices.iter().map(to_attr).collect()),
                )
                .expression_attribute_values(":next", n(rev + 1));
            if rev != 0 {
                req = req.expression_attribute_values(":rev", n(rev));
            }
            match req.send().await {
                Ok(_) => return Ok(result),
                Err(e) => match classify(e, table) {
                    DynamoDBError::ConditionalConflict => continue,
                    other => return Err(other),
                },
            }
        }
        Err(DynamoDBError::ConditionalConflict)
    }

    /// Remove every registration of the account (role removed, account
    /// deleted). Returns how many were removed.
    pub async fn remove_moderator_push_of(&self, user_id: &Uuid) -> Result<usize, DynamoDBError> {
        self.update_moderator_push(|devices| {
            let before = devices.len();
            devices.retain(|d| d.user_id != *user_id);
            let removed = before - devices.len();
            (removed, removed > 0)
        })
        .await
    }
}
