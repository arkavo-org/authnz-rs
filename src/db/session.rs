//! Passkey sessions (#108): one `identity_links` row per session,
//! `link_pk = session#<session id>`, `provider = session`. A session belongs
//! to an account, not to an identity, but its rows follow the `passkey#` and
//! `appstore#` precedent (no new table), and the account-deletion sweep's
//! link step deletes them with the account's other link rows. No sign-in
//! path reads them: `identity::resolve_linked_account` is only called with
//! the literal provider `apple`.
//!
//! `expires_at` (= `assertion_at + SESSION_MAX_SECONDS`) is written so that
//! enabling a DynamoDB TTL on the table later needs no code change. An ended
//! session is retired (`ended_at`), not deleted: the token that opened it
//! must not open it again.
//!
//! The SDK retries a write whose reply it lost, and the retry then fails the
//! write's own condition. The credential hash is random per call, so a row
//! that already holds it is this call's own write, not another caller's:
//! read as a conflict, it would end the session of an honest client.

use super::age_range;
use super::agent_state::{classify, n, s};
use super::{DynamoDBError, DynamoDBStore};
use aws_sdk_dynamodb::error::SdkError;
use aws_sdk_dynamodb::operation::put_item::PutItemError;
use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::primitives::Blob;
use aws_sdk_dynamodb::types::{AttributeValue, ReturnValuesOnConditionCheckFailure};
use std::collections::HashMap;
use uuid::Uuid;

/// `provider` of a session row.
pub(crate) const SESSION_PROVIDER: &str = "session";

pub(super) fn link_pk(session_id: &Uuid) -> String {
    format!("{SESSION_PROVIDER}#{session_id}")
}

/// A stored session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub session_id: Uuid,
    pub user_id: Uuid,
    /// The device key: a 65-byte uncompressed X9.63 P-256 point.
    pub public_key: Vec<u8>,
    /// When the passkey assertion that opened the session happened.
    pub assertion_at: i64,
    pub last_renewed_at: i64,
    /// The generation of the current credential; +1 on every renewal.
    pub generation: u64,
    /// SHA-256 of the current credential string.
    pub credential_hash: Vec<u8>,
    /// Optional ML-KEM-1024 TDF-CBOR bytes sealing this device session's
    /// verified Declared Age Range for `opentdf-platform`. Never decrypted by
    /// `authnz-rs`; copied verbatim into `FactsBundle` on renewal.
    pub age_range_tdf: Option<Vec<u8>>,
    /// How many times an age range was written to the row (0 = never). The
    /// rotation is conditional on it, so a renewal never mints from a row
    /// read before an age range was attached.
    pub age_range_rev: u64,
}

/// Outcome of [`DynamoDBStore::open_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOpened {
    Opened,
    /// A row with this id exists: the token already opened a session.
    Exists,
}

fn num(item: &HashMap<String, AttributeValue>, k: &str) -> Result<i64, DynamoDBError> {
    item.get(k)
        .and_then(|v| v.as_n().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| DynamoDBError::Internal(format!("session row has no {k}")))
}

fn bytes(item: &HashMap<String, AttributeValue>, k: &str) -> Result<Vec<u8>, DynamoDBError> {
    item.get(k)
        .and_then(|v| v.as_b().ok())
        .map(|b| b.as_ref().to_vec())
        .ok_or_else(|| DynamoDBError::Internal(format!("session row has no {k}")))
}

/// Whether the row a condition refused is live and already holds the
/// credential this call was writing.
fn holds_credential(
    item: Option<&HashMap<String, AttributeValue>>,
    generation: u64,
    hash: &[u8],
) -> bool {
    item.is_some_and(|item| {
        !item.contains_key("ended_at")
            && num(item, "generation").ok() == i64::try_from(generation).ok()
            && bytes(item, "credential_hash").is_ok_and(|stored| stored == hash)
    })
}

impl DynamoDBStore {
    /// Write a new session row. Never overwrites one.
    pub async fn open_session(
        &self,
        session: &Session,
        now: i64,
    ) -> Result<SessionOpened, DynamoDBError> {
        let table = &self.identity_links_table;
        let result = self
            .client
            .put_item()
            .table_name(table)
            .item("link_pk", s(&link_pk(&session.session_id)))
            .item("provider", s(SESSION_PROVIDER))
            .item("subject", s(&session.session_id.to_string()))
            .item("user_id", s(&session.user_id.to_string()))
            .item(
                "public_key",
                AttributeValue::B(Blob::new(session.public_key.clone())),
            )
            .item("assertion_at", n(session.assertion_at))
            .item("created_at", n(now))
            .item("last_renewed_at", n(session.last_renewed_at))
            .item("generation", n(session.generation))
            .item(
                "credential_hash",
                AttributeValue::B(Blob::new(session.credential_hash.clone())),
            )
            .item(
                "expires_at",
                n(session.assertion_at + crate::constants::SESSION_MAX_SECONDS),
            )
            .condition_expression("attribute_not_exists(link_pk)")
            .return_values_on_condition_check_failure(ReturnValuesOnConditionCheckFailure::AllOld)
            .send()
            .await;
        match result {
            Ok(_) => Ok(SessionOpened::Opened),
            Err(SdkError::ServiceError(e))
                if matches!(e.err(), PutItemError::ConditionalCheckFailedException(refused)
                    if holds_credential(refused.item(), session.generation, &session.credential_hash)) =>
            {
                Ok(SessionOpened::Opened)
            }
            Err(e) => match classify(e, table) {
                DynamoDBError::ConditionalConflict => Ok(SessionOpened::Exists),
                other => Err(other),
            },
        }
    }

    /// A session by id. Strongly consistent.
    pub async fn get_session(&self, session_id: &Uuid) -> Result<Option<Session>, DynamoDBError> {
        let table = &self.identity_links_table;
        let item = self
            .client
            .get_item()
            .table_name(table)
            .key("link_pk", s(&link_pk(session_id)))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| self.map_get_item_err(table, e))?
            .item;
        let Some(item) = item else { return Ok(None) };
        if item.contains_key("ended_at") {
            return Ok(None);
        }
        let user_id = item
            .get("user_id")
            .and_then(|v| v.as_s().ok())
            .ok_or_else(|| DynamoDBError::Internal("session row has no user_id".into()))?;
        Ok(Some(Session {
            session_id: *session_id,
            user_id: Uuid::parse_str(user_id)?,
            public_key: bytes(&item, "public_key")?,
            assertion_at: num(&item, "assertion_at")?,
            last_renewed_at: num(&item, "last_renewed_at")?,
            generation: u64::try_from(num(&item, "generation")?)
                .map_err(|_| DynamoDBError::Internal("negative session generation".into()))?,
            credential_hash: bytes(&item, "credential_hash")?,
            age_range_tdf: age_range::parse_age_range_tdf(&item, session_id),
            age_range_rev: age_range::parse_age_range_rev(&item)?,
        }))
    }

    /// Rotate the credential: one conditional write on the generation and
    /// hash the caller presented, and on the `age_range_rev` it read. `false`
    /// when the condition failed (the session was renewed, ended, or given an
    /// age range meanwhile); the caller re-reads.
    pub async fn rotate_session(
        &self,
        session_id: &Uuid,
        from_generation: u64,
        from_hash: &[u8],
        new_hash: &[u8],
        age_range_rev: u64,
        now: i64,
    ) -> Result<bool, DynamoDBError> {
        let table = &self.identity_links_table;
        let age_range_unchanged = if age_range_rev == 0 {
            "attribute_not_exists(age_range_rev)"
        } else {
            "age_range_rev = :rev"
        };
        let mut update = self
            .client
            .update_item()
            .table_name(table)
            .key("link_pk", s(&link_pk(session_id)))
            .update_expression(
                "SET generation = :next, credential_hash = :new, last_renewed_at = :now",
            )
            .condition_expression(format!(
                "attribute_exists(link_pk) AND attribute_not_exists(ended_at) AND generation = :gen AND credential_hash = :old AND {age_range_unchanged}"
            ))
            .expression_attribute_values(":gen", n(from_generation))
            .expression_attribute_values(":next", n(from_generation + 1))
            .expression_attribute_values(":old", AttributeValue::B(Blob::new(from_hash.to_vec())))
            .expression_attribute_values(":new", AttributeValue::B(Blob::new(new_hash.to_vec())))
            .expression_attribute_values(":now", n(now))
            .return_values_on_condition_check_failure(ReturnValuesOnConditionCheckFailure::AllOld);
        if age_range_rev != 0 {
            update = update.expression_attribute_values(":rev", n(age_range_rev));
        }
        let result = update.send().await;
        match result {
            Ok(_) => Ok(true),
            Err(SdkError::ServiceError(e))
                if matches!(e.err(), UpdateItemError::ConditionalCheckFailedException(refused)
                    if holds_credential(refused.item(), from_generation + 1, new_hash)) =>
            {
                Ok(true)
            }
            Err(e) => match classify(e, table) {
                DynamoDBError::ConditionalConflict => Ok(false),
                // The write may have been applied and only its reply lost.
                // An error would leave the client with a spent credential,
                // and its retry would end the session as reuse.
                other => match self.get_session(session_id).await {
                    Ok(Some(now))
                        if now.generation == from_generation + 1
                            && now.credential_hash == new_hash =>
                    {
                        Ok(true)
                    }
                    _ => Err(other),
                },
            },
        }
    }

    /// Tombstone/retire an ended session until its `expires_at` TTL so the
    /// opening auth CWT cannot reopen `session#<id>` with a fresh device key.
    /// Idempotent: a missing or already-retired row is a no-op.
    pub async fn retire_session(
        &self,
        session_id: &Uuid,
        ended_at: i64,
        reason: &str,
    ) -> Result<(), DynamoDBError> {
        let table = &self.identity_links_table;
        let result = self
            .client
            .update_item()
            .table_name(table)
            .key("link_pk", s(&link_pk(session_id)))
            .update_expression(
                "SET ended_at = if_not_exists(ended_at, :t), ended_reason = if_not_exists(ended_reason, :r) REMOVE credential_hash, public_key, age_range_tdf, age_range_rev",
            )
            .condition_expression("attribute_exists(link_pk)")
            .expression_attribute_values(":t", n(ended_at))
            .expression_attribute_values(":r", s(reason))
            .send()
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(e) => match classify(e, table) {
                DynamoDBError::ConditionalConflict => Ok(()),
                other => Err(other),
            },
        }
    }

    /// Hard-delete a session row (rollback on failed open / tests). Idempotent.
    pub async fn delete_session(&self, session_id: &Uuid) -> Result<(), DynamoDBError> {
        let table = &self.identity_links_table;
        self.client
            .delete_item()
            .table_name(table)
            .key("link_pk", s(&link_pk(session_id)))
            .send()
            .await
            .map(|_| ())
            .map_err(|e| classify(e, table))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Tombstoned;
    use super::super::tests::{local_store, local_store_losing_write_replies};
    use super::*;

    /// A write whose every reply was lost is read back: a renewal that took
    /// effect, and a deletion, are reported as done.
    #[tokio::test]
    async fn a_write_whose_reply_never_comes_is_read_back() {
        let (Some(store), Some(lossy)) = (local_store(), local_store_losing_write_replies().await)
        else {
            return;
        };
        let now = chrono::Utc::now().timestamp();
        let session = Session {
            session_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            public_key: vec![4; 65],
            assertion_at: now,
            last_renewed_at: now,
            generation: 1,
            credential_hash: vec![1; 32],
            age_range_tdf: None,
            age_range_rev: 0,
        };
        store.open_session(&session, now).await.unwrap();
        let id = session.session_id;
        assert!(
            lossy
                .rotate_session(&id, 1, &[1; 32], &[2; 32], 0, now)
                .await
                .unwrap()
        );
        // Not this caller's credential: still an error, never a success.
        lossy
            .rotate_session(&id, 1, &[1; 32], &[3; 32], 0, now)
            .await
            .unwrap_err();

        let name = format!("lr-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let user = store
            .create_user(&name, "did:key:z6Mklr")
            .await
            .unwrap()
            .user_id;
        let mine = format!("{user}.mine");
        match lossy.tombstone_account(&user, &mine, None, now).await {
            Ok(Tombstoned::AlreadyDeleted(d)) => assert_eq!(d.deletion_id, mine),
            other => panic!("{other:?}"),
        }
        let other = format!("{user}.other");
        assert!(
            lossy
                .tombstone_account(&user, &other, None, now)
                .await
                .is_err()
        );
    }

    /// The same write twice is what the SDK sends when the first reply is
    /// lost: it succeeded. Another caller's write is a conflict.
    #[tokio::test]
    async fn a_write_retried_after_a_lost_reply_is_not_a_conflict() {
        let Some(store) = local_store() else {
            return;
        };
        let now = chrono::Utc::now().timestamp();
        let session = Session {
            session_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            public_key: vec![4; 65],
            assertion_at: now,
            last_renewed_at: now,
            generation: 1,
            credential_hash: vec![1; 32],
            age_range_tdf: None,
            age_range_rev: 0,
        };
        let id = session.session_id;
        for _ in 0..2 {
            assert_eq!(
                store.open_session(&session, now).await.unwrap(),
                SessionOpened::Opened
            );
        }
        let another = Session {
            credential_hash: vec![9; 32],
            ..session.clone()
        };
        assert_eq!(
            store.open_session(&another, now).await.unwrap(),
            SessionOpened::Exists
        );

        let store = &store;
        let rotate = |new: [u8; 32]| async move {
            store
                .rotate_session(&id, 1, &[1; 32], &new, 0, now)
                .await
                .unwrap()
        };
        assert!(rotate([2; 32]).await);
        assert!(rotate([2; 32]).await);
        assert!(!rotate([3; 32]).await);
        let stored = store.get_session(&id).await.unwrap().unwrap();
        assert_eq!(
            (stored.generation, stored.credential_hash),
            (2, vec![2; 32])
        );

        // An ended session stays ended.
        store.retire_session(&id, now, "test").await.unwrap();
        assert!(!rotate([2; 32]).await);
        assert_eq!(
            store.open_session(&session, now).await.unwrap(),
            SessionOpened::Exists
        );
    }
}
