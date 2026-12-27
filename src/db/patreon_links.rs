//! Removing a Patreon link (#97): `DELETE /oauth/patreon/link`, and the rows
//! a relink to a different Patreon account leaves behind.
//!
//! `identity_links` has no `user_id` index, so the `patreon_tokens` row is
//! the only record of which `patreon#<sub>` and `patreon-campaign#<cid>`
//! rows an account holds. A link, a relink and an unlink each change that
//! row and the rows it points to in one transaction. Done one by one, an
//! interruption in between freed the `patreon#<sub>` row while the token row
//! still materialized, so one Patreon membership counted for two accounts.

use super::agent_state::{classify, n, s};
use super::patreon_campaigns::campaign_link_pk;
use super::{DynamoDBError, DynamoDBStore};
use aws_sdk_dynamodb::error::SdkError;
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError;
use aws_sdk_dynamodb::primitives::Blob;
use aws_sdk_dynamodb::types::{AttributeValue, Delete, Put, TransactWriteItem, Update};
use uuid::Uuid;

/// `provider` of a Patreon account link (`patreon#<patreon_user_id>`).
pub(crate) const PATREON_PROVIDER: &str = "patreon";

/// Transactions a link or an unlink tries before it gives up: a relink can
/// land between the read and the write, and a row it points to can turn out
/// to be another account's.
const ATTEMPTS: usize = 5;

/// The outcome of [`DynamoDBStore::write_patreon_link`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatreonLinkWrite {
    Linked,
    /// The Patreon account is linked to another account. Nothing changed.
    HeldElsewhere,
    /// The account's link is no longer the one read. Nothing changed.
    Superseded,
}

/// Why a transaction changed nothing.
enum Refused {
    /// The indexes of the items whose condition failed.
    Conditions(Vec<usize>),
    /// Another write to one of the rows was under way; try again.
    Busy,
}

/// What a `patreon_tokens` row says about the rows beside it. Read without
/// the sealed tokens, so a row whose tokens do not parse can still be
/// unlinked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatreonLinkRef {
    pub patreon_user_id: String,
    /// The campaign the link was last seen to own (creators only).
    pub campaign_id: Option<String>,
    pub role: String,
    pub linked_at: i64,
}

impl DynamoDBStore {
    /// The account's `patreon_tokens` row, read consistently: a link written
    /// a moment ago must not read as absent to the unlink that follows it.
    pub async fn get_patreon_link_ref(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<PatreonLinkRef>, DynamoDBError> {
        let table = &self.patreon_tokens_table;
        let out = self
            .client
            .get_item()
            .table_name(table)
            .key("user_id", s(&user_id.to_string()))
            .consistent_read(true)
            .projection_expression("patreon_user_id, campaign_id, #role, linked_at")
            .expression_attribute_names("#role", "role")
            .send()
            .await
            .map_err(|e| classify(e, table))?;
        let Some(item) = out.item else {
            return Ok(None);
        };
        let text = |key: &str| {
            item.get(key)
                .and_then(|v| v.as_s().ok())
                .filter(|v| !v.is_empty())
                .cloned()
        };
        let patreon_user_id = text("patreon_user_id").ok_or_else(|| {
            DynamoDBError::Internal("patreon_tokens row has no patreon_user_id".into())
        })?;
        let linked_at = item
            .get("linked_at")
            .and_then(|v| v.as_n().ok())
            .and_then(|v| v.parse::<i64>().ok())
            .ok_or_else(|| DynamoDBError::Internal("patreon_tokens row has no linked_at".into()))?;
        Ok(Some(PatreonLinkRef {
            campaign_id: text("campaign_id"),
            role: text("role").unwrap_or_default(),
            patreon_user_id,
            linked_at,
        }))
    }

    /// Remove a refused link's sealed tokens and token expiry, and mark it as
    /// needing a new link (`relink_required_at`), in one conditional
    /// `UpdateItem`: only while the row is the same link and still holds the
    /// refresh token Patreon refused (its `refresh_token_nonce`). A rotation,
    /// relink or unlink meanwhile fails the condition: `Ok(false)`, nothing
    /// removed. The rest of the row (role, campaign, tiers, scopes) and the
    /// `identity_links` rows stay, so who holds the Patreon account does not
    /// change, and a rotation's put (conditional on the nonce) cannot bring
    /// the tokens back.
    pub async fn forget_patreon_tokens(
        &self,
        user_id: &Uuid,
        patreon_user_id: &str,
        linked_at: i64,
        refresh_token_nonce: &[u8],
        now: i64,
    ) -> Result<bool, DynamoDBError> {
        if refresh_token_nonce.is_empty() {
            return Ok(false);
        }
        let table = &self.patreon_tokens_table;
        let result = self
            .client
            .update_item()
            .table_name(table)
            .key("user_id", s(&user_id.to_string()))
            .condition_expression(
                "attribute_exists(user_id) AND patreon_user_id = :pid AND linked_at = :la \
                 AND refresh_token_nonce = :rn",
            )
            .update_expression(
                "SET #relink = :now REMOVE access_token_ct, access_token_nonce, \
                 refresh_token_ct, refresh_token_nonce, wrapped_dek, token_expires_at",
            )
            .expression_attribute_names("#relink", super::RELINK_REQUIRED_AT)
            .expression_attribute_values(":pid", s(patreon_user_id))
            .expression_attribute_values(":la", n(linked_at))
            .expression_attribute_values(
                ":rn",
                AttributeValue::B(Blob::new(refresh_token_nonce.to_vec())),
            )
            .expression_attribute_values(":now", n(now))
            .send()
            .await;
        match result {
            Ok(_) => Ok(true),
            Err(e) => match classify(e, table) {
                DynamoDBError::ConditionalConflict => Ok(false),
                other => Err(other),
            },
        }
    }

    /// Delete an `identity_links` row, unless it is another account's (the
    /// item's condition fails then). A missing row is not a failure.
    fn delete_own_link_item(
        &self,
        link_pk: String,
        user_id: &Uuid,
    ) -> Result<TransactWriteItem, DynamoDBError> {
        let delete = Delete::builder()
            .table_name(&self.identity_links_table)
            .key("link_pk", s(&link_pk))
            .condition_expression("attribute_not_exists(link_pk) OR user_id = :uid")
            .expression_attribute_values(":uid", s(&user_id.to_string()))
            .build()
            .map_err(|e| DynamoDBError::Internal(e.to_string()))?;
        Ok(TransactWriteItem::builder().delete(delete).build())
    }

    async fn transact(
        &self,
        items: Vec<TransactWriteItem>,
    ) -> Result<Result<(), Refused>, DynamoDBError> {
        // The SDK gives each call one client token, so a retry after a lost
        // reply is not a second write.
        let result = self
            .client
            .transact_write_items()
            .set_transact_items(Some(items))
            .send()
            .await;
        let Err(err) = result else { return Ok(Ok(())) };
        if let SdkError::ServiceError(service) = &err {
            match service.err() {
                TransactWriteItemsError::TransactionCanceledException(canceled) => {
                    let codes = canceled.cancellation_reasons();
                    let having = |code: &str| {
                        codes
                            .iter()
                            .enumerate()
                            .filter(|(_, r)| r.code() == Some(code))
                            .map(|(i, _)| i)
                            .collect::<Vec<_>>()
                    };
                    let failed = having("ConditionalCheckFailed");
                    if !failed.is_empty() {
                        return Ok(Err(Refused::Conditions(failed)));
                    }
                    if !having("TransactionConflict").is_empty() {
                        return Ok(Err(Refused::Busy));
                    }
                }
                TransactWriteItemsError::TransactionInProgressException(_) => {
                    return Ok(Err(Refused::Busy));
                }
                _ => {}
            }
        }
        Err(classify(err, &self.patreon_tokens_table))
    }

    /// The `identity_links` rows `held` that are the account's to delete,
    /// for a transaction whose first `fixed` items are its own: `failed`
    /// names those that turned out to be another account's.
    fn drop_foreign(held: &mut Vec<String>, failed: &[usize], fixed: usize) {
        let mut i = fixed;
        held.retain(|_| {
            i += 1;
            !failed.contains(&(i - 1))
        });
    }

    /// Remove the account's Patreon link (#97), all or nothing: the
    /// `patreon_tokens` row, the `patreon#<sub>` row and a creator's
    /// `patreon-campaign#<cid>` row. A row that is another account's stays.
    /// Returns the link removed, `None` when there was none. A relink that
    /// lands meanwhile is removed too, up to [`ATTEMPTS`] tries; past that,
    /// `ConditionalConflict`.
    pub async fn unlink_patreon(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<PatreonLinkRef>, DynamoDBError> {
        let mut last_seen = None;
        let mut foreign: Vec<String> = Vec::new();
        for _ in 0..ATTEMPTS {
            let Some(link) = self.get_patreon_link_ref(user_id).await? else {
                return Ok(last_seen);
            };
            // What was another account's may have come with a relink.
            if last_seen.as_ref() != Some(&link) {
                foreign.clear();
            }
            let mut held = link.link_pks();
            held.retain(|pk| !foreign.contains(pk));
            let row = Delete::builder()
                .table_name(&self.patreon_tokens_table)
                .key("user_id", s(&user_id.to_string()))
                .condition_expression("patreon_user_id = :pid AND linked_at = :la")
                .expression_attribute_values(":pid", s(&link.patreon_user_id))
                .expression_attribute_values(":la", n(link.linked_at))
                .build()
                .map_err(|e| DynamoDBError::Internal(e.to_string()))?;
            let mut items = vec![TransactWriteItem::builder().delete(row).build()];
            for pk in &held {
                items.push(self.delete_own_link_item(pk.clone(), user_id)?);
            }
            match self.transact(items).await? {
                Ok(()) => return Ok(Some(link)),
                Err(Refused::Busy) => {}
                Err(Refused::Conditions(failed)) => {
                    let before = held.clone();
                    Self::drop_foreign(&mut held, &failed, 1);
                    foreign.extend(before.into_iter().filter(|pk| !held.contains(pk)));
                }
            }
            last_seen = Some(link);
        }
        Err(DynamoDBError::ConditionalConflict)
    }

    /// Write the account's Patreon link, all or nothing: claim
    /// `patreon#<sub>` (one account per Patreon account), put the
    /// `patreon_tokens` row in place of `previous` (the row as the caller
    /// read it), and give up what that one pointed to and this one does not
    /// (#97): otherwise the old Patreon account would 409 on every other
    /// account.
    pub async fn write_patreon_link(
        &self,
        link: &crate::patreon::PatreonLink,
        previous: Option<&PatreonLinkRef>,
    ) -> Result<PatreonLinkWrite, DynamoDBError> {
        let uid = s(&link.user_id.to_string());
        let mut put = Put::builder()
            .table_name(&self.patreon_tokens_table)
            .set_item(self.patreon_link_put(link).get_item().clone());
        put = match previous {
            None => put.condition_expression("attribute_not_exists(user_id)"),
            Some(previous) => put
                .condition_expression("patreon_user_id = :pid AND linked_at = :la")
                .expression_attribute_values(":pid", s(&previous.patreon_user_id))
                .expression_attribute_values(":la", n(previous.linked_at)),
        };
        let put = put
            .build()
            .map_err(|e| DynamoDBError::Internal(e.to_string()))?;
        let claim = Update::builder()
            .table_name(&self.identity_links_table)
            .key("link_pk", s(&patreon_link_pk(&link.patreon_user_id)))
            .update_expression(
                "SET user_id = :uid, provider = :provider, subject = :subject, linked_at = :now",
            )
            .condition_expression("attribute_not_exists(link_pk) OR user_id = :uid")
            .expression_attribute_values(":uid", uid)
            .expression_attribute_values(":provider", s(PATREON_PROVIDER))
            .expression_attribute_values(":subject", s(&link.patreon_user_id))
            .expression_attribute_values(":now", n(link.linked_at))
            .build()
            .map_err(|e| DynamoDBError::Internal(e.to_string()))?;

        let kept = PatreonLinkRef {
            patreon_user_id: link.patreon_user_id.clone(),
            campaign_id: link.campaign_id.clone(),
            role: link.role.clone(),
            linked_at: link.linked_at,
        }
        .link_pks();
        let mut released = previous.map(PatreonLinkRef::link_pks).unwrap_or_default();
        released.retain(|pk| !kept.contains(pk));

        for _ in 0..ATTEMPTS {
            let mut items = vec![
                TransactWriteItem::builder().put(put.clone()).build(),
                TransactWriteItem::builder().update(claim.clone()).build(),
            ];
            for pk in &released {
                items.push(self.delete_own_link_item(pk.clone(), &link.user_id)?);
            }
            match self.transact(items).await? {
                Ok(()) => return Ok(PatreonLinkWrite::Linked),
                Err(Refused::Busy) => {}
                Err(Refused::Conditions(failed)) if failed.contains(&1) => {
                    return Ok(PatreonLinkWrite::HeldElsewhere);
                }
                Err(Refused::Conditions(failed)) if failed.contains(&0) => {
                    // An earlier try may have been carried out after it was
                    // reported as still in progress: then this is that link.
                    let stored = self.get_patreon_link_ref(&link.user_id).await?;
                    let ours = stored.is_some_and(|s| {
                        s.patreon_user_id == link.patreon_user_id && s.linked_at == link.linked_at
                    });
                    return Ok(if ours {
                        PatreonLinkWrite::Linked
                    } else {
                        PatreonLinkWrite::Superseded
                    });
                }
                Err(Refused::Conditions(failed)) => {
                    Self::drop_foreign(&mut released, &failed, 2);
                }
            }
        }
        Err(DynamoDBError::ConditionalConflict)
    }
}

fn patreon_link_pk(patreon_user_id: &str) -> String {
    format!("{PATREON_PROVIDER}#{patreon_user_id}")
}

impl PatreonLinkRef {
    /// The keys of the `identity_links` rows this link points to.
    fn link_pks(&self) -> Vec<String> {
        std::iter::once(patreon_link_pk(&self.patreon_user_id))
            .chain(self.campaign_id.as_deref().map(campaign_link_pk))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::local_store;
    use super::*;
    use crate::cwt::OwnedCampaignTiers;
    use crate::patreon::PatreonLink;

    fn link(user_id: Uuid, patreon_user_id: &str, campaign_id: Option<&str>) -> PatreonLink {
        PatreonLink {
            user_id,
            role: if campaign_id.is_some() {
                "creator"
            } else {
                "consumer"
            }
            .into(),
            client_id: "client".into(),
            patreon_user_id: patreon_user_id.into(),
            campaign_id: campaign_id.map(str::to_string),
            scopes: "identity".into(),
            access_token_ct: vec![1],
            access_token_nonce: vec![2; 12],
            refresh_token_ct: vec![3],
            refresh_token_nonce: vec![4; 12],
            wrapped_dek: vec![5],
            token_expires_at: 2,
            linked_at: 1,
            last_verified_at: None,
            owned_tiers: OwnedCampaignTiers::default(),
            relink_required_at: None,
        }
    }

    fn unique(prefix: char) -> String {
        format!("{prefix}{}", &Uuid::new_v4().as_u128().to_string()[..9])
    }

    async fn owner_of(store: &DynamoDBStore, cid: &str) -> Option<Uuid> {
        store
            .patreon_campaign_owners(&[cid.to_string()])
            .await
            .unwrap()
            .get(cid)
            .copied()
    }

    /// Unlink removes the token row, the account link and the campaign row,
    /// leaves another account's rows alone, and is idempotent.
    #[tokio::test]
    async fn unlink_removes_the_link_and_what_it_points_to() {
        let Some(store) = local_store() else {
            return;
        };
        let (me, other) = (Uuid::new_v4(), Uuid::new_v4());
        let (pid, cid) = (unique('7'), unique('9'));
        store
            .link_identity(me, PATREON_PROVIDER, &pid)
            .await
            .unwrap();
        assert!(
            store
                .put_patreon_campaign_owner(&cid, &me, 1)
                .await
                .unwrap()
        );
        store
            .put_patreon_link(&link(me, &pid, Some(&cid)))
            .await
            .unwrap();
        // Another account's link to a different Patreon account stays.
        let other_pid = unique('6');
        store
            .link_identity(other, PATREON_PROVIDER, &other_pid)
            .await
            .unwrap();

        let removed = store.unlink_patreon(&me).await.unwrap().unwrap();
        assert_eq!(removed.patreon_user_id, pid);
        assert_eq!(removed.campaign_id.as_deref(), Some(cid.as_str()));
        assert_eq!(removed.role, "creator");
        assert!(store.get_patreon_link_ref(&me).await.unwrap().is_none());
        assert!(store.get_patreon_link(me).await.unwrap().is_none());
        assert_eq!(
            store
                .get_identity_link(PATREON_PROVIDER, &pid)
                .await
                .unwrap(),
            None
        );
        assert_eq!(owner_of(&store, &cid).await, None);
        assert_eq!(
            store
                .get_identity_link(PATREON_PROVIDER, &other_pid)
                .await
                .unwrap(),
            Some(other)
        );

        // Nothing left: a repeat is a no-op.
        assert_eq!(store.unlink_patreon(&me).await.unwrap(), None);
        // The Patreon account is free for another Arkavo account.
        store
            .link_identity(other, PATREON_PROVIDER, &pid)
            .await
            .unwrap();
    }

    /// A link whose account row is gone already (left by an interrupted
    /// unlink of an older version) can still be unlinked.
    #[tokio::test]
    async fn unlink_finishes_after_a_partial_removal() {
        let Some(store) = local_store() else {
            return;
        };
        let me = Uuid::new_v4();
        let pid = unique('7');
        // The account link is already gone, as after a failed first try.
        store.put_patreon_link(&link(me, &pid, None)).await.unwrap();
        assert!(store.unlink_patreon(&me).await.unwrap().is_some());
        assert!(store.get_patreon_link_ref(&me).await.unwrap().is_none());
    }

    /// A rotation of a link that was unlinked or replaced is dropped, never
    /// written back.
    #[tokio::test]
    async fn a_rotation_never_recreates_or_overwrites_a_link() {
        let Some(store) = local_store() else {
            return;
        };
        let me = Uuid::new_v4();
        let old = link(me, &unique('7'), None);

        // Unlinked: no row comes back.
        assert!(!store.put_rotated_patreon_link(&old, None).await.unwrap());
        assert!(store.get_patreon_link_ref(&me).await.unwrap().is_none());

        // Current: written.
        store.put_patreon_link(&old).await.unwrap();
        let mut rotated = old.clone();
        rotated.token_expires_at = 99;
        assert!(
            store
                .put_rotated_patreon_link(&rotated, None)
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .get_patreon_link(me)
                .await
                .unwrap()
                .unwrap()
                .token_expires_at,
            99
        );

        // Relinked to another Patreon account: the new link stays.
        let new = link(me, &unique('8'), None);
        store.put_patreon_link(&new).await.unwrap();
        assert!(
            !store
                .put_rotated_patreon_link(&rotated, None)
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .get_patreon_link_ref(&me)
                .await
                .unwrap()
                .unwrap()
                .patreon_user_id,
            new.patreon_user_id
        );
    }

    async fn account_of(store: &DynamoDBStore, pid: &str) -> Option<Uuid> {
        store
            .get_identity_link(PATREON_PROVIDER, pid)
            .await
            .unwrap()
    }

    /// A relink of the same account keeps its rows; one to another Patreon
    /// account gives up the old account link and the campaign it owned.
    #[tokio::test]
    async fn a_relink_releases_what_the_replaced_link_held() {
        let Some(store) = local_store() else {
            return;
        };
        let me = Uuid::new_v4();
        let (old_pid, new_pid, old_cid) = (unique('7'), unique('8'), unique('9'));
        let first = link(me, &old_pid, Some(&old_cid));
        assert_eq!(
            store.write_patreon_link(&first, None).await.unwrap(),
            PatreonLinkWrite::Linked
        );
        store
            .put_patreon_campaign_owner(&old_cid, &me, 1)
            .await
            .unwrap();
        let previous = store.get_patreon_link_ref(&me).await.unwrap().unwrap();

        let mut again = first.clone();
        again.linked_at = 2;
        assert_eq!(
            store
                .write_patreon_link(&again, Some(&previous))
                .await
                .unwrap(),
            PatreonLinkWrite::Linked
        );
        assert_eq!(account_of(&store, &old_pid).await, Some(me));
        assert_eq!(owner_of(&store, &old_cid).await, Some(me));

        let previous = store.get_patreon_link_ref(&me).await.unwrap().unwrap();
        let mut other = link(me, &new_pid, None);
        other.linked_at = 3;
        assert_eq!(
            store
                .write_patreon_link(&other, Some(&previous))
                .await
                .unwrap(),
            PatreonLinkWrite::Linked
        );
        assert_eq!(account_of(&store, &old_pid).await, None);
        assert_eq!(account_of(&store, &new_pid).await, Some(me));
        assert_eq!(owner_of(&store, &old_cid).await, None);
    }

    /// A link that is refused changes nothing: not when the Patreon account
    /// is another account's, nor when the link it replaces has changed.
    #[tokio::test]
    async fn a_refused_link_changes_nothing() {
        let Some(store) = local_store() else {
            return;
        };
        let (me, other) = (Uuid::new_v4(), Uuid::new_v4());
        let (mine, theirs, free) = (unique('7'), unique('8'), unique('6'));
        for (user, pid) in [(me, &mine), (other, &theirs)] {
            store
                .write_patreon_link(&link(user, pid, None), None)
                .await
                .unwrap();
        }
        let current = store.get_patreon_link_ref(&me).await.unwrap().unwrap();
        let mut stale = current.clone();
        stale.linked_at = 99;

        for (pid, previous, expected) in [
            (&theirs, Some(&current), PatreonLinkWrite::HeldElsewhere),
            (&free, Some(&stale), PatreonLinkWrite::Superseded),
            (&free, None, PatreonLinkWrite::Superseded),
        ] {
            let mut new = link(me, pid, None);
            new.linked_at = 5;
            assert_eq!(
                store.write_patreon_link(&new, previous).await.unwrap(),
                expected
            );
            assert_eq!(
                store.get_patreon_link_ref(&me).await.unwrap().as_ref(),
                Some(&current)
            );
            assert_eq!(account_of(&store, &mine).await, Some(me));
            assert_eq!(account_of(&store, &theirs).await, Some(other));
            assert_eq!(account_of(&store, &free).await, None);
        }
    }

    /// A row the link points to that is another account's (left by the
    /// step-by-step unlink of older versions) neither blocks an unlink or a
    /// relink nor goes with it.
    #[tokio::test]
    async fn another_accounts_row_neither_blocks_nor_goes() {
        let Some(store) = local_store() else {
            return;
        };
        let (me, other) = (Uuid::new_v4(), Uuid::new_v4());
        let (pid, cid, new_pid) = (unique('7'), unique('9'), unique('8'));
        store
            .link_identity(other, PATREON_PROVIDER, &pid)
            .await
            .unwrap();
        store
            .put_patreon_campaign_owner(&cid, &other, 1)
            .await
            .unwrap();
        let broken = link(me, &pid, Some(&cid));

        store.put_patreon_link(&broken).await.unwrap();
        assert!(store.unlink_patreon(&me).await.unwrap().is_some());
        assert_eq!(store.get_patreon_link_ref(&me).await.unwrap(), None);

        store.put_patreon_link(&broken).await.unwrap();
        let previous = store.get_patreon_link_ref(&me).await.unwrap().unwrap();
        assert_eq!(
            store
                .write_patreon_link(&link(me, &new_pid, None), Some(&previous))
                .await
                .unwrap(),
            PatreonLinkWrite::Linked
        );
        assert_eq!(account_of(&store, &new_pid).await, Some(me));

        assert_eq!(account_of(&store, &pid).await, Some(other));
        assert_eq!(owner_of(&store, &cid).await, Some(other));
    }

    /// A refused link written as a live one, and its tokens removed.
    async fn refused(store: &DynamoDBStore, link: &PatreonLink) {
        store.write_patreon_link(link, None).await.unwrap();
        assert!(
            store
                .forget_patreon_tokens(
                    &link.user_id,
                    &link.patreon_user_id,
                    link.linked_at,
                    &link.refresh_token_nonce,
                    50,
                )
                .await
                .unwrap()
        );
    }

    /// The removal takes only the tokens of the link Patreon refused, while
    /// the row still holds the refresh token it refused, and keeps the rest
    /// of the row and the account link.
    #[tokio::test]
    async fn forgetting_refused_tokens_removes_only_the_tokens_of_that_link() {
        let Some(store) = local_store() else {
            return;
        };
        let me = Uuid::new_v4();
        let (pid, cid) = (unique('7'), unique('9'));
        let mut mine = link(me, &pid, Some(&cid));
        mine.owned_tiers.ids = vec!["11".into()];
        mine.owned_tiers.slugs = vec!["gold".into()];
        store.write_patreon_link(&mine, None).await.unwrap();
        let forget = |pid: &str, linked_at: i64, nonce: &[u8]| {
            let (store, pid, nonce) = (&store, pid.to_string(), nonce.to_vec());
            async move {
                store
                    .forget_patreon_tokens(&me, &pid, linked_at, &nonce, 50)
                    .await
                    .unwrap()
            }
        };

        // Another refresh token, another link or another Patreon account:
        // nothing is removed.
        assert!(!forget(&pid, 1, &[9; 12]).await);
        assert!(!forget(&pid, 2, &mine.refresh_token_nonce).await);
        assert!(!forget(&unique('8'), 1, &mine.refresh_token_nonce).await);
        assert!(!forget(&pid, 1, &[]).await);
        let kept = store.get_patreon_link(me).await.unwrap().unwrap();
        assert_eq!(kept.relink_required_at, None);
        assert_eq!(kept.refresh_token_nonce, mine.refresh_token_nonce);

        assert!(forget(&pid, 1, &mine.refresh_token_nonce).await);
        let gone = store.get_patreon_link(me).await.unwrap().unwrap();
        assert_eq!(gone.relink_required_at, Some(50));
        for token in [
            &gone.access_token_ct,
            &gone.access_token_nonce,
            &gone.refresh_token_ct,
            &gone.refresh_token_nonce,
            &gone.wrapped_dek,
        ] {
            assert!(token.is_empty());
        }
        assert_eq!(gone.token_expires_at, 0);
        // What the link is and owned is kept, and so is the account link.
        assert_eq!(gone.patreon_user_id, pid);
        assert_eq!(gone.campaign_id.as_deref(), Some(cid.as_str()));
        assert_eq!(gone.role, "creator");
        assert_eq!(gone.scopes, mine.scopes);
        assert_eq!(gone.linked_at, 1);
        assert_eq!(gone.owned_tiers.ids, mine.owned_tiers.ids);
        assert_eq!(gone.owned_tiers.slugs, mine.owned_tiers.slugs);
        assert_eq!(account_of(&store, &pid).await, Some(me));
        let reference = store.get_patreon_link_ref(&me).await.unwrap().unwrap();
        assert_eq!(
            (reference.patreon_user_id, reference.linked_at),
            (pid.clone(), 1)
        );
        // Once removed, a repeat removes nothing.
        assert!(!forget(&pid, 1, &mine.refresh_token_nonce).await);
    }

    /// A rotation in flight when the tokens were removed cannot bring them
    /// back: its put is conditional on the refresh token it replaced.
    #[tokio::test]
    async fn a_rotation_cannot_bring_back_refused_tokens() {
        let Some(store) = local_store() else {
            return;
        };
        let mine = link(Uuid::new_v4(), &unique('7'), None);
        refused(&store, &mine).await;
        let mut rotated = mine.clone();
        rotated.refresh_token_nonce = vec![8; 12];
        assert!(
            !store
                .put_rotated_patreon_link(&rotated, Some(&mine.refresh_token_nonce))
                .await
                .unwrap()
        );
        let row = store.get_patreon_link(mine.user_id).await.unwrap().unwrap();
        assert!(row.relink_required_at.is_some());
        assert!(row.refresh_token_ct.is_empty());
    }

    /// A new link replaces a refused one whole: its tokens, and no marker.
    #[tokio::test]
    async fn a_new_link_clears_a_refusal() {
        let Some(store) = local_store() else {
            return;
        };
        let mine = link(Uuid::new_v4(), &unique('7'), None);
        refused(&store, &mine).await;
        let previous = store
            .get_patreon_link_ref(&mine.user_id)
            .await
            .unwrap()
            .unwrap();
        let mut again = mine.clone();
        again.linked_at = 2;
        assert_eq!(
            store
                .write_patreon_link(&again, Some(&previous))
                .await
                .unwrap(),
            PatreonLinkWrite::Linked
        );
        let row = store.get_patreon_link(mine.user_id).await.unwrap().unwrap();
        assert_eq!(row.relink_required_at, None);
        assert_eq!(row.refresh_token_ct, mine.refresh_token_ct);
        assert_eq!(row.linked_at, 2);
    }

    /// A refused link unlinks like any other, account link included.
    #[tokio::test]
    async fn a_refused_link_unlinks() {
        let Some(store) = local_store() else {
            return;
        };
        let pid = unique('7');
        let mine = link(Uuid::new_v4(), &pid, None);
        refused(&store, &mine).await;
        assert!(store.unlink_patreon(&mine.user_id).await.unwrap().is_some());
        assert!(
            store
                .get_patreon_link(mine.user_id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(account_of(&store, &pid).await, None);
    }
}
