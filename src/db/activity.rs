//! The account's activity-log secret (#172): the sealed `activity_secret`
//! map on its `credentials` row. Its pseudonyms are computed from it
//! (`crate::activity`), so it is the only link between the account and its
//! log entries. The deletion tombstone replaces the whole row, which deletes
//! it at once.

use super::agent_state::{classify, s};
use super::{DynamoDBError, DynamoDBStore, account};
use crate::patreon::SealedToken;
use aws_sdk_dynamodb::primitives::Blob;
use aws_sdk_dynamodb::types::AttributeValue;
use std::collections::HashMap;
use uuid::Uuid;

const ATTR: &str = "activity_secret";
const WRAPPED_DEK: &str = "wrapped_dek";
const NONCE: &str = "nonce";
const CIPHERTEXT: &str = "ciphertext";

fn to_attr(sealed: &SealedToken) -> AttributeValue {
    let b = |v: &[u8]| AttributeValue::B(Blob::new(v));
    AttributeValue::M(HashMap::from([
        (WRAPPED_DEK.to_string(), b(&sealed.wrapped_dek)),
        (NONCE.to_string(), b(&sealed.nonce)),
        (CIPHERTEXT.to_string(), b(&sealed.ciphertext)),
    ]))
}

fn from_attr(value: &AttributeValue) -> Result<SealedToken, DynamoDBError> {
    let bytes = |name: &str| {
        value
            .as_m()
            .ok()
            .and_then(|m| m.get(name)?.as_b().ok())
            .map(|b| b.as_ref().to_vec())
            .ok_or_else(|| DynamoDBError::Internal(format!("{ATTR} has no readable {name}")))
    };
    Ok(SealedToken {
        wrapped_dek: bytes(WRAPPED_DEK)?,
        nonce: bytes(NONCE)?,
        ciphertext: bytes(CIPHERTEXT)?,
    })
}

/// What a live account's row holds.
#[derive(Debug)]
pub enum ActivitySecret {
    /// No such account, or it is deleted.
    NoAccount,
    /// Nothing has needed the account's pseudonym yet.
    Unset,
    Sealed(SealedToken),
}

impl DynamoDBStore {
    /// The account's sealed secret. Strongly consistent, so a deletion takes
    /// effect at once.
    pub async fn get_activity_secret(
        &self,
        user_id: &Uuid,
    ) -> Result<ActivitySecret, DynamoDBError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .projection_expression("user_id, deleted_at, #as")
            .expression_attribute_names("#as", ATTR)
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| classify(e, &self.credentials_table))?;
        let Some(item) = out.item.filter(|i| !account::is_tombstone(i)) else {
            return Ok(ActivitySecret::NoAccount);
        };
        match item.get(ATTR) {
            Some(value) => Ok(ActivitySecret::Sealed(from_attr(value)?)),
            None => Ok(ActivitySecret::Unset),
        }
    }

    /// Store `sealed` unless the live account already has a secret. `false`
    /// when it has one or is gone: read again to learn which. A secret is
    /// never replaced, because that would orphan the account's entries.
    pub async fn set_activity_secret(
        &self,
        user_id: &Uuid,
        sealed: &SealedToken,
    ) -> Result<bool, DynamoDBError> {
        let result = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", s(&user_id.to_string()))
            .update_expression("SET #as = :sealed")
            .condition_expression(format!(
                "{} AND attribute_not_exists(#as)",
                account::LIVE_ROW
            ))
            .expression_attribute_names("#as", ATTR)
            .expression_attribute_values(":sealed", to_attr(sealed))
            .send()
            .await;
        match result {
            Ok(_) => Ok(true),
            Err(e) => match classify(e, &self.credentials_table) {
                DynamoDBError::ConditionalConflict => Ok(false),
                other => Err(other),
            },
        }
    }
}
