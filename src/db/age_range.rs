//! ML-KEM-1024 TDF-CBOR age-range ciphertext stored on the device-bound
//! passkey session row (`identity_links`, `session#<id>`).
//!
//! `authnz-rs` never stores plaintext age ranges and never decrypts this
//! ciphertext: it writes the TDF-CBOR bytes sealed to `opentdf-platform`'s
//! ML-KEM-1024 KAS public key and copies them verbatim into `FactsBundle` on
//! session renewal. Retiring or deleting the session removes the attribute.

use super::agent_state::{classify, n, s};
use super::session::link_pk;
use super::{DynamoDBError, DynamoDBStore};
use aws_sdk_dynamodb::primitives::Blob;
use aws_sdk_dynamodb::types::AttributeValue;
use log::warn;
use std::collections::HashMap;
use uuid::Uuid;

pub(super) const AGE_RANGE_TDF_ATTR: &str = "age_range_tdf";
/// Number of age-range writes to the session row; absent = 0.
pub(super) const AGE_RANGE_REV_ATTR: &str = "age_range_rev";

/// `age_range_rev` of a session row: 0 when absent.
pub(super) fn parse_age_range_rev(
    item: &HashMap<String, AttributeValue>,
) -> Result<u64, DynamoDBError> {
    match item.get(AGE_RANGE_REV_ATTR) {
        None => Ok(0),
        Some(v) => v
            .as_n()
            .ok()
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| {
                DynamoDBError::Internal("session row has a malformed age_range_rev".into())
            }),
    }
}

/// Read the opaque TDF-CBOR bytes from a session row, ignoring empty or
/// non-binary attributes.
pub(super) fn parse_age_range_tdf(
    item: &HashMap<String, AttributeValue>,
    session_id: &Uuid,
) -> Option<Vec<u8>> {
    let raw = item.get(AGE_RANGE_TDF_ATTR)?;
    match raw.as_b() {
        Ok(blob) if !blob.as_ref().is_empty() => Some(blob.as_ref().to_vec()),
        _ => {
            warn!("Malformed {AGE_RANGE_TDF_ATTR} attribute on session {session_id}; ignoring");
            None
        }
    }
}

impl DynamoDBStore {
    /// Attach an ML-KEM-1024 TDF-CBOR age-range envelope to a live session
    /// owned by `user_id`. Returns `Ok(false)` when the session does not
    /// exist, has ended, or belongs to another account.
    pub async fn set_session_age_range_tdf(
        &self,
        session_id: &Uuid,
        user_id: &Uuid,
        age_range_tdf: &[u8],
    ) -> Result<bool, DynamoDBError> {
        let table = &self.identity_links_table;
        let result = self
            .client
            .update_item()
            .table_name(table)
            .key("link_pk", s(&link_pk(session_id)))
            // `age_range_rev` lets a renewal that read the row before this
            // write notice it (`rotate_session`), rather than mint without it.
            .update_expression("SET age_range_tdf = :tdf ADD age_range_rev :one")
            .condition_expression(
                "attribute_exists(link_pk) AND attribute_not_exists(ended_at) AND user_id = :uid",
            )
            .expression_attribute_values(":uid", s(&user_id.to_string()))
            .expression_attribute_values(
                ":tdf",
                AttributeValue::B(Blob::new(age_range_tdf.to_vec())),
            )
            .expression_attribute_values(":one", n(1))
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_tdf_attribute_round_trips_and_rejects_empty_or_wrong_type() {
        let sid = Uuid::new_v4();
        let mut item = HashMap::new();
        item.insert(
            AGE_RANGE_TDF_ATTR.to_string(),
            AttributeValue::B(Blob::new(vec![0xD9, 0xD9, 0xF7, 0xA5])),
        );
        assert_eq!(
            parse_age_range_tdf(&item, &sid),
            Some(vec![0xD9, 0xD9, 0xF7, 0xA5])
        );

        item.insert(
            AGE_RANGE_TDF_ATTR.to_string(),
            AttributeValue::B(Blob::new(Vec::new())),
        );
        assert_eq!(parse_age_range_tdf(&item, &sid), None);

        item.insert(
            AGE_RANGE_TDF_ATTR.to_string(),
            AttributeValue::S("not-binary".into()),
        );
        assert_eq!(parse_age_range_tdf(&item, &sid), None);
    }
}
