//! Verified age-range facts stored on the device-bound passkey session row
//! (`identity_links`, `session#<id>`).
//!
//! Apple's `DeclaredAgeRange` answers for the person signed in to iCloud on
//! that device, so age facts belong to the device session (max 24h), never to
//! the account globally. Retiring or deleting the session removes `age_range`.

use super::agent_state::{classify, n, s};
use super::session::link_pk;
use super::{DynamoDBError, DynamoDBStore};
use authnz_rs::cwt::ArkavoAgeRange;
use aws_sdk_dynamodb::types::AttributeValue;
use log::warn;
use std::collections::HashMap;
use uuid::Uuid;

pub(super) const AGE_RANGE_ATTR: &str = "age_range";

pub(super) fn to_attribute_value(age: &ArkavoAgeRange) -> AttributeValue {
    let mut map = HashMap::new();
    map.insert("bracket".to_string(), s(&age.bracket));
    if let Some(lo) = age.lower_bound {
        map.insert("lower_bound".to_string(), n(lo));
    }
    if let Some(hi) = age.upper_bound {
        map.insert("upper_bound".to_string(), n(hi));
    }
    if let Some(decl) = &age.declaration {
        map.insert("declaration".to_string(), s(decl));
    }
    map.insert("verified_at".to_string(), n(age.verified_at));
    AttributeValue::M(map)
}

/// Parse `age_range` from a session row. A malformed map is logged (without
/// echoing values) and treated as absent so it never breaks renewal or emits
/// an unvalidated claim.
pub(super) fn parse_age_range(
    item: &HashMap<String, AttributeValue>,
    session_id: &Uuid,
) -> Option<ArkavoAgeRange> {
    let raw = item.get(AGE_RANGE_ATTR)?;
    let Ok(map) = raw.as_m() else {
        warn!("Malformed non-map {AGE_RANGE_ATTR} attribute on session {session_id}; ignoring");
        return None;
    };
    let bracket = map.get("bracket").and_then(|v| v.as_s().ok())?.clone();
    let lower_bound = match map.get("lower_bound") {
        Some(v) => match v.as_n().ok().and_then(|n| n.parse::<u8>().ok()) {
            Some(b) => Some(b),
            None => {
                warn!("Malformed {AGE_RANGE_ATTR}.lower_bound on session {session_id}; ignoring");
                return None;
            }
        },
        None => None,
    };
    let upper_bound = match map.get("upper_bound") {
        Some(v) => match v.as_n().ok().and_then(|n| n.parse::<u8>().ok()) {
            Some(b) => Some(b),
            None => {
                warn!("Malformed {AGE_RANGE_ATTR}.upper_bound on session {session_id}; ignoring");
                return None;
            }
        },
        None => None,
    };
    let declaration = match map.get("declaration") {
        Some(v) => match v.as_s().ok() {
            Some(d) if !d.is_empty() => Some(d.clone()),
            _ => {
                warn!("Malformed {AGE_RANGE_ATTR}.declaration on session {session_id}; ignoring");
                return None;
            }
        },
        None => None,
    };
    let verified_at = match map
        .get("verified_at")
        .and_then(|v| v.as_n().ok())
        .and_then(|n| n.parse::<i64>().ok())
    {
        Some(t) => t,
        None => {
            warn!("Malformed {AGE_RANGE_ATTR}.verified_at on session {session_id}; ignoring");
            return None;
        }
    };
    if ArkavoAgeRange::canonical_bracket(lower_bound, upper_bound).as_deref()
        != Some(bracket.as_str())
    {
        warn!("Non-canonical {AGE_RANGE_ATTR}.bracket on session {session_id}; ignoring");
        return None;
    }
    Some(ArkavoAgeRange {
        bracket,
        lower_bound,
        upper_bound,
        declaration,
        verified_at,
    })
}

impl DynamoDBStore {
    /// Attach verified age-range facts to a live session owned by `user_id`.
    /// Returns `Ok(false)` when the session does not exist, has ended, or
    /// belongs to another account.
    pub async fn set_session_age_range(
        &self,
        session_id: &Uuid,
        user_id: &Uuid,
        age_range: &ArkavoAgeRange,
    ) -> Result<bool, DynamoDBError> {
        let table = &self.identity_links_table;
        let result = self
            .client
            .update_item()
            .table_name(table)
            .key("link_pk", s(&link_pk(session_id)))
            .update_expression("SET age_range = :age_range")
            .condition_expression(
                "attribute_exists(link_pk) AND attribute_not_exists(ended_at) AND user_id = :uid",
            )
            .expression_attribute_values(":uid", s(&user_id.to_string()))
            .expression_attribute_values(":age_range", to_attribute_value(age_range))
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
    fn attribute_value_round_trips() {
        let sid = Uuid::new_v4();
        let age = ArkavoAgeRange {
            bracket: "18+".into(),
            lower_bound: Some(18),
            upper_bound: None,
            declaration: Some("self_declared".into()),
            verified_at: 1_790_000_000,
        };
        let mut item = HashMap::new();
        item.insert(AGE_RANGE_ATTR.to_string(), to_attribute_value(&age));
        assert_eq!(parse_age_range(&item, &sid), Some(age));
    }

    #[test]
    fn non_canonical_bracket_is_ignored() {
        let sid = Uuid::new_v4();
        let mut bad = ArkavoAgeRange {
            bracket: "21+".into(),
            lower_bound: Some(13),
            upper_bound: Some(15),
            declaration: None,
            verified_at: 1_790_000_000,
        };
        let mut item = HashMap::new();
        item.insert(AGE_RANGE_ATTR.to_string(), to_attribute_value(&bad));
        assert_eq!(parse_age_range(&item, &sid), None);

        bad.bracket = "13-15".into();
        item.insert(AGE_RANGE_ATTR.to_string(), to_attribute_value(&bad));
        assert_eq!(parse_age_range(&item, &sid), Some(bad));
    }
}
