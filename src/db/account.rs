//! Account deletion (#88). The account's `credentials` row is replaced, in
//! one conditional put, by a tombstone that carries no username, passkey,
//! DID, DID log or entitlement: from that write on, the account no longer
//! exists for any read path ([`DynamoDBStore::get_user_by_id`] reports a
//! tombstone as absent, and without `username` the row drops out of the
//! `username-index` GSI, freeing the name). The tombstone keeps only the
//! `user_id`, the deletion's id and its progress, which the status endpoint
//! reports and which refuses the account's still-unexpired tokens.
//!
//! Everything else bound to the account lives in other tables and is removed
//! by the sweep (`account::sweep`) through the methods below. Each is
//! idempotent, so a sweep that fails part-way is simply run again.

use super::agent_state::{classify, n, s};
use super::{DynamoDBError, DynamoDBStore};
use aws_sdk_dynamodb::types::AttributeValue;
use std::collections::HashMap;
use uuid::Uuid;

/// Present only on a tombstone; its presence is what makes a row one.
pub(crate) const DELETED_AT: &str = "deleted_at";
/// What account deletion leaves in place of an incident typed about one of
/// the account's agents: a quarantined key stays quarantined, and recovery,
/// which cites the incident, is the deleted owner's alone.
pub(crate) const ERASED_TEXT: &str = "erased";
/// The condition every write to a live account's row carries, so nothing
/// written after the tombstone can land on it (or recreate the row).
pub(crate) const LIVE_ROW: &str = "attribute_exists(user_id) AND attribute_not_exists(deleted_at)";

/// Progress of a deletion, as stored and as the status endpoint reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeletionState {
    /// The account is gone; the sweep of the data bound to it is still to
    /// run (or running, or being retried).
    Pending,
    /// The sweep stopped: it ran out of retries, or it hit one of three
    /// causes retrying cannot fix, all in the last step (Sign in with Apple
    /// revocation): Apple refused a revocation (a 4xx other than 429, a
    /// configuration problem), stored tokens exist but revocation is not
    /// configured, or a stored token row is unreadable. In those cases only
    /// the sealed tokens remain. The account itself stays deleted; an operator
    /// must look at the logs (the sweep also resumes at startup).
    Failed,
    /// Everything bound to the account has been removed.
    Completed,
}

impl DeletionState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Failed => "failed",
            Self::Completed => "completed",
        }
    }

    fn parse(v: &str) -> Option<Self> {
        match v {
            "pending" => Some(Self::Pending),
            "failed" => Some(Self::Failed),
            "completed" => Some(Self::Completed),
            _ => None,
        }
    }
}

/// Whether the market has been told of a deletion (`market_signal` on the
/// tombstone; absent while it is still to be told).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarketSignal {
    /// The market answered `204`.
    Sent,
    /// Identity stopped trying, `MARKET_DELETION_SIGNAL_GIVE_UP_SECONDS`
    /// after the deletion, and logged an error. A `404` never ends it early.
    Abandoned,
}

impl MarketSignal {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Abandoned => "abandoned",
        }
    }

    fn parse(v: &str) -> Option<Self> {
        match v {
            "sent" => Some(Self::Sent),
            "abandoned" => Some(Self::Abandoned),
            _ => None,
        }
    }
}

/// A tombstone, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDeletion {
    pub user_id: Uuid,
    pub deletion_id: String,
    pub state: DeletionState,
    pub deleted_at: i64,
    pub completed_at: Option<i64>,
    pub attempts: u32,
    /// The handle to retire (`<label>.arkavo.social`). Held only until
    /// the sweep completes, since it names the deleted username.
    pub handle: Option<String>,
    /// Whether the market has been told; `None` while it is still to be.
    /// An unreadable value reads as `None`: telling it again is harmless.
    pub market_signal: Option<MarketSignal>,
}

/// What [`DynamoDBStore::clear_identity_links_of`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClearedLinks {
    /// Rows deleted.
    pub deleted: u32,
    /// Passkey index rows marked revoked.
    pub passkeys: u32,
    /// Owner-KAS routes newly retired.
    pub owner_kas_routes: u32,
}

/// Outcome of [`DynamoDBStore::tombstone_account`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tombstoned {
    /// This call deleted the account.
    Created(AccountDeletion),
    /// The account had already been deleted; this is that deletion.
    AlreadyDeleted(AccountDeletion),
    /// No row for this user at all.
    NotFound,
}

fn parse_tombstone(item: &HashMap<String, AttributeValue>) -> Option<AccountDeletion> {
    let text = |k: &str| item.get(k).and_then(|v| v.as_s().ok()).cloned();
    let num = |k: &str| {
        item.get(k)
            .and_then(|v| v.as_n().ok())
            .and_then(|v| v.parse::<i64>().ok())
    };
    Some(AccountDeletion {
        user_id: Uuid::parse_str(&text("user_id")?).ok()?,
        deletion_id: text("deletion_id")?,
        // An unreadable state reads as pending: the sweep runs again rather
        // than the deletion being reported done.
        state: text("deletion_state")
            .and_then(|v| DeletionState::parse(&v))
            .unwrap_or(DeletionState::Pending),
        deleted_at: num(DELETED_AT)?,
        completed_at: num("deletion_completed_at"),
        attempts: num("deletion_attempts").unwrap_or(0).max(0) as u32,
        handle: text("deletion_handle"),
        market_signal: text(MARKET_SIGNAL).and_then(|v| MarketSignal::parse(&v)),
    })
}

/// The tombstone attribute recording [`MarketSignal`].
const MARKET_SIGNAL: &str = "market_signal";

/// Is this credentials item a tombstone?
pub(crate) fn is_tombstone(item: &HashMap<String, AttributeValue>) -> bool {
    item.contains_key(DELETED_AT)
}

impl DynamoDBStore {
    /// Does this account exist (and is it not deleted)? Every path that acts
    /// on a token alone checks this: the account's tokens outlive it.
    pub async fn is_account_live(&self, user_id: &Uuid) -> Result<bool, DynamoDBError> {
        // Consistent, as in `get_user_by_id`; two attributes instead of the
        // whole row with its passkeys and DID log.
        let out = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .projection_expression("user_id, deleted_at")
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| self.map_get_item_err(&self.credentials_table, e))?;
        Ok(out.item.is_some_and(|item| !is_tombstone(&item)))
    }

    /// Delete the account: replace its row with a tombstone, conditional on
    /// the row existing and not being one already. A repeat returns the
    /// first deletion, so a retried request reports the same `deletion_id`.
    pub async fn tombstone_account(
        &self,
        user_id: &Uuid,
        deletion_id: &str,
        handle: Option<&str>,
        now: i64,
    ) -> Result<Tombstoned, DynamoDBError> {
        let mut put = self
            .client
            .put_item()
            .table_name(&self.credentials_table)
            .item("user_id", s(&user_id.to_string()))
            .item(DELETED_AT, n(now))
            .item("deletion_id", s(deletion_id))
            .item("deletion_state", s(DeletionState::Pending.as_str()))
            .item("deletion_attempts", n(0))
            .condition_expression(LIVE_ROW);
        if let Some(h) = handle {
            put = put.item("deletion_handle", s(h));
        }
        match put.send().await {
            Ok(_) => Ok(Tombstoned::Created(AccountDeletion {
                user_id: *user_id,
                deletion_id: deletion_id.to_string(),
                state: DeletionState::Pending,
                deleted_at: now,
                completed_at: None,
                attempts: 0,
                handle: handle.map(str::to_string),
                market_signal: None,
            })),
            Err(e) => match classify(e, &self.credentials_table) {
                DynamoDBError::ConditionalConflict => {
                    match self.get_account_deletion(user_id).await? {
                        Some(d) => Ok(Tombstoned::AlreadyDeleted(d)),
                        None if self.get_user_by_id(user_id).await?.is_none() => {
                            Ok(Tombstoned::NotFound)
                        }
                        // The row is live, so the condition failed for a
                        // reason that has since gone away. Report the race.
                        None => Err(DynamoDBError::ConditionalConflict),
                    }
                }
                // The write may have been applied and only its reply lost.
                // Then the account is deleted, and the caller must know, or
                // nothing schedules its sweep.
                other => match self.get_account_deletion(user_id).await {
                    Ok(Some(d)) if d.deletion_id == deletion_id => {
                        Ok(Tombstoned::AlreadyDeleted(d))
                    }
                    _ => Err(other),
                },
            },
        }
    }

    /// The account's deletion, if it has been deleted. Strongly consistent.
    pub async fn get_account_deletion(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<AccountDeletion>, DynamoDBError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table))?;
        Ok(out
            .item
            .filter(is_tombstone)
            .and_then(|i| parse_tombstone(&i)))
    }

    /// Every deletion whose sweep has not completed (pending or failed), for
    /// resuming at startup. A paginated scan of `credentials`; deletions are
    /// rare and the table is small.
    pub async fn list_unfinished_deletions(&self) -> Result<Vec<AccountDeletion>, DynamoDBError> {
        let mut out = Vec::new();
        let mut start = None;
        loop {
            let page = self
                .client
                .scan()
                .table_name(&self.credentials_table)
                .filter_expression("attribute_exists(#d) AND deletion_state <> :done")
                .expression_attribute_names("#d", DELETED_AT)
                .expression_attribute_values(":done", s(DeletionState::Completed.as_str()))
                .set_exclusive_start_key(start)
                .send()
                .await
                .map_err(|e| classify(e, &self.credentials_table))?;
            out.extend(page.items().iter().filter_map(parse_tombstone));
            match page.last_evaluated_key {
                Some(k) => start = Some(k),
                None => break,
            }
        }
        Ok(out)
    }

    /// Every deletion the market has not been told of yet, for resuming at
    /// startup. A paginated scan of `credentials`, as
    /// [`Self::list_unfinished_deletions`].
    pub async fn list_unsignalled_deletions(&self) -> Result<Vec<AccountDeletion>, DynamoDBError> {
        let mut out = Vec::new();
        let mut start = None;
        loop {
            let page = self
                .client
                .scan()
                .table_name(&self.credentials_table)
                .filter_expression("attribute_exists(#d) AND attribute_not_exists(#m)")
                .expression_attribute_names("#d", DELETED_AT)
                .expression_attribute_names("#m", MARKET_SIGNAL)
                .set_exclusive_start_key(start)
                .send()
                .await
                .map_err(|e| classify(e, &self.credentials_table))?;
            out.extend(page.items().iter().filter_map(parse_tombstone));
            match page.last_evaluated_key {
                Some(k) => start = Some(k),
                None => break,
            }
        }
        Ok(out)
    }

    /// Record that the market was told of the deletion (or that identity
    /// gave up), with the time. The first record stays: a second one, from
    /// another instance, is a success that changes nothing.
    pub async fn record_market_signal(
        &self,
        user_id: &Uuid,
        signal: MarketSignal,
        now: i64,
    ) -> Result<(), DynamoDBError> {
        let result = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .condition_expression("attribute_exists(#d) AND attribute_not_exists(#m)")
            .update_expression("SET #m = :signal, market_signal_at = :now")
            .expression_attribute_names("#d", DELETED_AT)
            .expression_attribute_names("#m", MARKET_SIGNAL)
            .expression_attribute_values(":signal", s(signal.as_str()))
            .expression_attribute_values(":now", n(now))
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table));
        match result {
            Ok(_) | Err(DynamoDBError::ConditionalConflict) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Record a sweep that finished: the deletion is complete and the
    /// remembered handle (the deleted username) is dropped.
    pub async fn complete_account_deletion(
        &self,
        user_id: &Uuid,
        now: i64,
    ) -> Result<(), DynamoDBError> {
        self.client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .condition_expression("attribute_exists(#d)")
            .update_expression(
                "SET deletion_state = :done, deletion_completed_at = :now REMOVE deletion_handle",
            )
            .expression_attribute_names("#d", DELETED_AT)
            .expression_attribute_values(":done", s(DeletionState::Completed.as_str()))
            .expression_attribute_values(":now", n(now))
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table))?;
        Ok(())
    }

    /// Record a sweep that failed: one more attempt, and `failed` once
    /// `give_up` is reached. Returns the new attempt count.
    pub async fn record_deletion_failure(
        &self,
        user_id: &Uuid,
        give_up: u32,
    ) -> Result<u32, DynamoDBError> {
        let out = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .condition_expression("attribute_exists(#d) AND deletion_state <> :done")
            .update_expression(
                "SET deletion_attempts = if_not_exists(deletion_attempts, :zero) + :one",
            )
            .expression_attribute_names("#d", DELETED_AT)
            .expression_attribute_values(":done", s(DeletionState::Completed.as_str()))
            .expression_attribute_values(":zero", n(0))
            .expression_attribute_values(":one", n(1))
            .return_values(aws_sdk_dynamodb::types::ReturnValue::UpdatedNew)
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table))?;
        let attempts = out
            .attributes()
            .and_then(|a| a.get("deletion_attempts"))
            .and_then(|v| v.as_n().ok())
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(give_up);
        if attempts >= give_up {
            self.mark_deletion_failed(user_id).await?;
        }
        Ok(attempts)
    }

    /// Mark the deletion `failed` (unless it completed meanwhile). The startup
    /// resume (`account::resume_unfinished`) picks it up again.
    pub async fn mark_deletion_failed(&self, user_id: &Uuid) -> Result<(), DynamoDBError> {
        self.client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .condition_expression("attribute_exists(#d) AND deletion_state <> :done")
            .update_expression("SET deletion_state = :failed")
            .expression_attribute_names("#d", DELETED_AT)
            .expression_attribute_values(":done", s(DeletionState::Completed.as_str()))
            .expression_attribute_values(":failed", s(DeletionState::Failed.as_str()))
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table))?;
        Ok(())
    }

    /// Remove the account's Patreon link row: the sealed access and refresh
    /// tokens and the KMS-wrapped key that seals them. Patreon offers no
    /// token revocation, so this is the server's whole copy.
    pub async fn delete_patreon_link(&self, user_id: &Uuid) -> Result<(), DynamoDBError> {
        self.client
            .delete_item()
            .table_name(&self.patreon_tokens_table)
            .key("user_id", s(&user_id.to_string()))
            .send()
            .await
            .map_err(|e| classify(e, &self.patreon_tokens_table))?;
        Ok(())
    }

    /// Make sure the account's handle has a row naming it before its
    /// tombstone takes the username out of `username-index` (#132).
    /// Registration refuses a handle with any row, so from here until the
    /// row is retired no registrant can be issued the handle. Writes a row
    /// with only `user_id` when there was none (an account registered without
    /// a did:webvh signer); the resolveHandle Lambda reads no `did` from it
    /// and answers 404, and the account's own `put_handle` may still fill it.
    /// A row written before handles recorded their owner (0.6.0) is claimed
    /// when the DID it holds is the account's (`did`): it was written for
    /// this account, and claiming it lets the retirement remove that DID.
    /// A row that is another account's, retired, or holds another DID with
    /// no `user_id` is left as it is: it already keeps the handle from being
    /// issued.
    pub async fn claim_handle_row(
        &self,
        handle: &str,
        user_id: &Uuid,
        did: &str,
    ) -> Result<(), DynamoDBError> {
        let result = self
            .client
            .update_item()
            .table_name(&self.handles_table)
            .key("handle", s(&handle.to_lowercase()))
            .update_expression("SET #uid = :uid")
            .condition_expression(
                "attribute_not_exists(handle) OR #uid = :uid OR (attribute_not_exists(#uid) \
                 AND attribute_not_exists(retired_at) AND #did = :did)",
            )
            .expression_attribute_names("#uid", "user_id")
            .expression_attribute_names("#did", "did")
            .expression_attribute_values(":uid", s(&user_id.to_string()))
            .expression_attribute_values(":did", s(did))
            .send()
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(e) => match classify(e, &self.handles_table) {
                DynamoDBError::ConditionalConflict => Ok(()),
                other => Err(other),
            },
        }
    }

    /// Retire the deleted account's handle (#132): remove the row's `did` and
    /// `user_id` and set `retired_at`, so the resolveHandle Lambda answers 404
    /// and the row keeps the handle from ever being issued again. Only a row
    /// the account holds ([`Self::claim_handle_row`] made sure there is one)
    /// or one already retired: never a missing row, which could be a handle a
    /// new account is being issued. Idempotent; the first `retired_at`
    /// sticks.
    pub async fn retire_handle_if_owned(
        &self,
        handle: &str,
        user_id: &Uuid,
        retired_at: i64,
    ) -> Result<(), DynamoDBError> {
        let result = self
            .client
            .update_item()
            .table_name(&self.handles_table)
            .key("handle", s(&handle.to_lowercase()))
            .update_expression("SET retired_at = if_not_exists(retired_at, :t) REMOVE #did, #uid")
            .condition_expression("#uid = :uid OR attribute_exists(retired_at)")
            .expression_attribute_names("#did", "did")
            .expression_attribute_names("#uid", "user_id")
            .expression_attribute_values(":uid", s(&user_id.to_string()))
            .expression_attribute_values(":t", n(retired_at))
            .send()
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(e) => match classify(e, &self.handles_table) {
                // Absent, someone else's, or a legacy seed the claim did not
                // take (another DID): not ours to retire.
                DynamoDBError::ConditionalConflict => Ok(()),
                other => Err(other),
            },
        }
    }

    /// Remove every App Attest device binding of the account.
    /// `device_bindings` has no index on `user_id`, so this is a paginated
    /// scan; each delete is conditional on the row still naming the account.
    pub async fn delete_device_bindings_of(&self, user_id: &Uuid) -> Result<u32, DynamoDBError> {
        let table = &self.device_bindings_table;
        let uid = s(&user_id.to_string());
        let mut removed = 0;
        let mut start = None;
        loop {
            let page = self
                .client
                .scan()
                .table_name(table)
                .consistent_read(true)
                .filter_expression("user_id = :uid")
                .projection_expression("device_id")
                .expression_attribute_values(":uid", uid.clone())
                .set_exclusive_start_key(start)
                .send()
                .await
                .map_err(|e| classify(e, table))?;
            for item in page.items() {
                let Some(k) = item.get("device_id") else {
                    continue;
                };
                let result = self
                    .client
                    .delete_item()
                    .table_name(table)
                    .key("device_id", k.clone())
                    .condition_expression("user_id = :uid")
                    .expression_attribute_values(":uid", uid.clone())
                    .send()
                    .await;
                match result {
                    Ok(_) => removed += 1,
                    Err(e) => match classify(e, table) {
                        DynamoDBError::ConditionalConflict => {}
                        other => return Err(other),
                    },
                }
            }
            match page.last_evaluated_key {
                Some(k) => start = Some(k),
                None => break,
            }
        }
        Ok(removed)
    }

    /// Clear the account's `identity_links` rows in **one** paginated,
    /// consistent scan (the table has no `user_id` index):
    ///
    /// - a passkey index row (`db::passkeys`) is kept and marked revoked as
    ///   of `at`, the deletion time;
    /// - an owner-KAS route is kept and retired as of `at` (#148): a freed
    ///   route id could be claimed by a recipient of the owner's files;
    /// - an Apple link that holds a token (`db::apple_tokens`) stays until
    ///   Apple has revoked the token: the sweep's last step deletes it;
    /// - every other row (Apple, Google, Patreon, App Store, market and
    ///   session rows) is deleted.
    ///
    /// Each write is conditional on the row still naming the account and
    /// still being of its kind, so a stale page never touches another
    /// account's row. Idempotent.
    pub async fn clear_identity_links_of(
        &self,
        user_id: &Uuid,
        at: i64,
    ) -> Result<ClearedLinks, DynamoDBError> {
        let table = &self.identity_links_table;
        let uid = s(&user_id.to_string());
        let mut cleared = ClearedLinks::default();
        let mut start = None;
        loop {
            let page = self
                .client
                .scan()
                .table_name(table)
                .consistent_read(true)
                .filter_expression("user_id = :uid")
                .projection_expression("link_pk, provider, subject")
                .expression_attribute_values(":uid", uid.clone())
                .set_exclusive_start_key(start)
                .send()
                .await
                .map_err(|e| classify(e, table))?;
            for item in page.items() {
                let Some(pk) = item.get("link_pk") else {
                    continue;
                };
                let text = |k: &str| item.get(k).and_then(|v| v.as_s().ok());
                match text("provider").map(String::as_str) {
                    Some(super::passkeys::PASSKEY_PROVIDER) => {
                        if self.revoke_passkey_link(pk, user_id, at).await? {
                            cleared.passkeys += 1;
                        }
                    }
                    Some(super::owner_kas::ROUTE_PROVIDER) => {
                        let Some(route_id) = text("subject") else {
                            continue;
                        };
                        if self.retire_owner_kas_route(user_id, route_id, at).await?
                            == super::owner_kas::RouteWrite::Done
                        {
                            cleared.owner_kas_routes += 1;
                        }
                    }
                    _ => {
                        if self.delete_plain_link(pk, &uid).await? {
                            cleared.deleted += 1;
                        }
                    }
                }
            }
            match page.last_evaluated_key {
                Some(k) => start = Some(k),
                None => break,
            }
        }
        Ok(cleared)
    }

    /// Delete one link row of the account, unless it is one deletion keeps
    /// or one that holds an Apple token. `false`: left alone.
    async fn delete_plain_link(
        &self,
        pk: &AttributeValue,
        uid: &AttributeValue,
    ) -> Result<bool, DynamoDBError> {
        let table = &self.identity_links_table;
        let mut delete = self
            .client
            .delete_item()
            .table_name(table)
            .key("link_pk", pk.clone())
            .condition_expression(format!(
                "user_id = :uid AND {} AND {}",
                super::passkeys::NOT_KEPT_LINK,
                super::apple_tokens::HOLDS_NO_TOKEN,
            ))
            .expression_attribute_values(":uid", uid.clone());
        for (name, v) in super::passkeys::not_kept_link_values() {
            delete = delete.expression_attribute_values(name, v);
        }
        match delete.send().await {
            Ok(_) => Ok(true),
            Err(e) => match classify(e, table) {
                DynamoDBError::ConditionalConflict => Ok(false),
                other => Err(other),
            },
        }
    }

    /// Revoke every agent delegation rooted at the account (one chained under
    /// another has the same root), and strip what names the person or was
    /// typed about the agent: the owner's username, the agent's label, its
    /// team label (`swarm`) and the evidence notes; an incident is replaced
    /// by [`ERASED_TEXT`] (owner decision 2026-12-26, #180). The rows stay,
    /// revoked, because a row is the agent key's identity — deleting it
    /// would let a quarantined or recovered key be authorized afresh, and the
    /// marker keeps a quarantined key's latch: its state is untouched.
    pub async fn revoke_and_scrub_delegations_of(
        &self,
        user_id: &Uuid,
        now: i64,
    ) -> Result<u32, DynamoDBError> {
        let table = &self.agent_delegations_table;
        let mut dids = Vec::new();
        let mut start = None;
        loop {
            let page = self
                .client
                .query()
                .table_name(table)
                .index_name("root_user_id-index")
                .key_condition_expression("root_user_id = :uid")
                .expression_attribute_values(":uid", s(&user_id.to_string()))
                .set_exclusive_start_key(start)
                .send()
                .await
                .map_err(|e| classify(e, table))?;
            dids.extend(
                page.items()
                    .iter()
                    .filter_map(|i| i.get("agent_did").and_then(|v| v.as_s().ok()).cloned()),
            );
            match page.last_evaluated_key {
                Some(k) => start = Some(k),
                None => break,
            }
        }
        let uid_av = s(&user_id.to_string());
        let mut owned_dids = std::collections::HashSet::new();
        for did in &dids {
            // A newly revoked row moves `state_version`, as every revocation
            // does; an already revoked one keeps it (a repeated sweep is not
            // a state change). Conditioned on `root_user_id = :uid` so a stale
            // GSI read can never revoke another account's re-authorized DID.
            let revoke = self
                .client
                .update_item()
                .table_name(table)
                .key("agent_did", s(did))
                .condition_expression(
                    "attribute_exists(agent_did) AND root_user_id = :uid AND attribute_not_exists(revoked_at)",
                )
                .update_expression(
                    "SET revoked_at = :now, \
                     state_version = if_not_exists(state_version, :zero) + :one",
                )
                .expression_attribute_values(":uid", uid_av.clone())
                .expression_attribute_values(":now", n(now))
                .expression_attribute_values(":zero", n(0))
                .expression_attribute_values(":one", n(1))
                .send()
                .await;
            match revoke {
                Ok(_) => {}
                Err(e) => match classify(e, table) {
                    DynamoDBError::ConditionalConflict => {}
                    other => return Err(other),
                },
            }
            let scrub = self
                .client
                .update_item()
                .table_name(table)
                .key("agent_did", s(did))
                .condition_expression("attribute_exists(agent_did) AND root_user_id = :uid")
                .update_expression(
                    "SET #nm = :empty \
                     REMOVE delegator_username, challenge, challenge_nonce, challenge_issued_at, \
                     swarm, evidence_ref, appraisal_evidence_ref",
                )
                .expression_attribute_names("#nm", "name")
                .expression_attribute_values(":uid", uid_av.clone())
                .expression_attribute_values(":empty", s(""))
                .send()
                .await;
            match scrub {
                Ok(_) => {
                    owned_dids.insert(did.clone());
                }
                Err(e) => match classify(e, table) {
                    // Row was taken over by another owner or removed since the GSI read:
                    // skip it and do NOT cascade revocation to the new owner's children.
                    DynamoDBError::ConditionalConflict => continue,
                    other => return Err(other),
                },
            }
            // An incident is replaced, never removed or added: one write per
            // attribute, each only where it is present. No `state_version`
            // move: the row is revoked, so no token or status reads it.
            for attribute in ["incident", "last_cleared_incident"] {
                let marked = self
                    .client
                    .update_item()
                    .table_name(table)
                    .key("agent_did", s(did))
                    .condition_expression("attribute_exists(#a) AND root_user_id = :uid")
                    .update_expression("SET #a = :erased")
                    .expression_attribute_names("#a", attribute)
                    .expression_attribute_values(":uid", uid_av.clone())
                    .expression_attribute_values(":erased", s(ERASED_TEXT))
                    .send()
                    .await;
                match marked {
                    Ok(_) => {}
                    Err(e) => match classify(e, table) {
                        DynamoDBError::ConditionalConflict => {}
                        other => return Err(other),
                    },
                }
            }
        }
        Ok(owned_dids.len() as u32)
    }

    /// Revoke every Guardian the account enrolled and clear its label. The
    /// rows stay (revocation is a marker, never a delete), so a Guardian key
    /// can still never re-enroll.
    pub async fn revoke_and_scrub_guardians_of(
        &self,
        user_id: &Uuid,
        now: i64,
    ) -> Result<u32, DynamoDBError> {
        let table = &self.guardians_table;
        let owner = s(&user_id.to_string());
        let mut ids = Vec::new();
        let mut start = None;
        loop {
            let page = self
                .client
                .scan()
                .table_name(table)
                .filter_expression("#o = :owner")
                .projection_expression("guardian_id")
                .expression_attribute_names("#o", "owner")
                .expression_attribute_values(":owner", owner.clone())
                .set_exclusive_start_key(start)
                .send()
                .await
                .map_err(|e| classify(e, table))?;
            ids.extend(
                page.items()
                    .iter()
                    .filter_map(|i| i.get("guardian_id").and_then(|v| v.as_s().ok()).cloned()),
            );
            match page.last_evaluated_key {
                Some(k) => start = Some(k),
                None => break,
            }
        }
        for id in &ids {
            self.client
                .update_item()
                .table_name(table)
                .key("guardian_id", s(id))
                .condition_expression("attribute_exists(guardian_id) AND #o = :owner")
                .update_expression("SET revoked_at = if_not_exists(revoked_at, :now), #nm = :empty")
                .expression_attribute_names("#o", "owner")
                .expression_attribute_names("#nm", "name")
                .expression_attribute_values(":owner", owner.clone())
                .expression_attribute_values(":now", n(now))
                .expression_attribute_values(":empty", s(""))
                .send()
                .await
                .map_err(|e| classify(e, table))?;
        }
        Ok(ids.len() as u32)
    }
}

#[cfg(test)]
impl DynamoDBStore {
    /// The raw handle row, if it exists.
    pub(crate) async fn raw_handle_item(
        &self,
        handle: &str,
    ) -> Option<HashMap<String, AttributeValue>> {
        self.client
            .get_item()
            .table_name(&self.handles_table)
            .key("handle", s(&handle.to_lowercase()))
            .consistent_read(true)
            .send()
            .await
            .unwrap()
            .item
    }

    /// The `user_id` a handle row names, if the row exists.
    pub(crate) async fn handle_owner(&self, handle: &str) -> Option<String> {
        self.client
            .get_item()
            .table_name(&self.handles_table)
            .key("handle", s(&handle.to_lowercase()))
            .consistent_read(true)
            .send()
            .await
            .unwrap()
            .item?
            .get("user_id")?
            .as_s()
            .ok()
            .cloned()
    }

    /// The catalog node's deletion-job lookup, as
    /// docs/account-deletion-lookup.md specifies it: one eventually
    /// consistent `GetItem` projected to `user_id` and `deleted_at`.
    pub(crate) async fn deletion_job_lookup(
        &self,
        user_id: &Uuid,
    ) -> Option<HashMap<String, AttributeValue>> {
        self.client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .projection_expression("user_id, deleted_at")
            .send()
            .await
            .unwrap()
            .item
    }

    /// The raw `credentials` item, tombstone or not.
    pub(crate) async fn raw_credentials_item(
        &self,
        user_id: &Uuid,
    ) -> Option<HashMap<String, AttributeValue>> {
        self.client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .consistent_read(true)
            .send()
            .await
            .unwrap()
            .item
    }
}

#[cfg(test)]
mod scrub_tests {
    use super::*;
    use crate::db::agent_state::AgentState;
    use crate::db::agent_state::tests::{delegation, unique_did};
    use crate::db::tests::local_store;

    async fn row(store: &DynamoDBStore, did: &str) -> HashMap<String, AttributeValue> {
        store
            .client
            .get_item()
            .table_name(&store.agent_delegations_table)
            .key("agent_did", s(did))
            .consistent_read(true)
            .send()
            .await
            .unwrap()
            .item
            .unwrap()
    }

    #[tokio::test]
    async fn deletion_erases_what_was_typed_about_the_agents() {
        let Some(store) = local_store() else { return };
        let owner = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();
        // A quarantined agent with a team label and every kind of note.
        let quarantined = unique_did("Q");
        let mut d = delegation(&quarantined, owner);
        d.delegator_username = Some("owner-name".into());
        d.swarm = "red-team".into();
        d.trust.state = AgentState::Quarantined;
        d.trust.state_version = 3;
        d.trust.incident = Some("lost-laptop-at-the-station".into());
        d.trust.evidence_ref = Some("ticket-4711".into());
        d.trust.quarantined_by = Some(format!("owner:{owner}"));
        d.trust.quarantined_at = Some(now);
        d.trust.last_cleared_incident = Some("an-earlier-incident".into());
        store.put_agent_row(&d).await.unwrap();
        // Only an appraisal writes its evidence.
        store
            .client
            .update_item()
            .table_name(&store.agent_delegations_table)
            .key("agent_did", s(&quarantined))
            .update_expression("SET appraisal_evidence_ref = :e")
            .expression_attribute_values(":e", s("appraised-at-the-desk"))
            .send()
            .await
            .unwrap();
        // An agent nothing was ever noted about.
        let plain = unique_did("P");
        store.put_agent_row(&delegation(&plain, owner)).await.unwrap();

        for _ in 0..2 {
            // A second sweep finds nothing more to change.
            assert_eq!(
                store.revoke_and_scrub_delegations_of(&owner, now).await.unwrap(),
                2
            );
            let r = row(&store, &quarantined).await;
            assert_eq!(r["incident"].as_s().unwrap(), ERASED_TEXT);
            assert_eq!(r["last_cleared_incident"].as_s().unwrap(), ERASED_TEXT);
            assert_eq!(r["name"].as_s().unwrap(), "");
            for gone in [
                "swarm",
                "evidence_ref",
                "appraisal_evidence_ref",
                "delegator_username",
            ] {
                assert!(!r.contains_key(gone), "{gone} kept");
            }
            let kept = store.get_agent_delegation(&quarantined).await.unwrap().unwrap();
            assert_eq!(kept.trust.state, AgentState::Quarantined, "the latch holds");
            assert_eq!(kept.trust.state_version, 4, "one move, for the revocation");
            assert!(kept.revoked_at.is_some());
            assert_eq!(kept.root_user_id, owner);

            let r = row(&store, &plain).await;
            for absent in ["incident", "last_cleared_incident", "swarm"] {
                assert!(!r.contains_key(absent), "{absent} written onto a row without it");
            }
        }
    }
}
