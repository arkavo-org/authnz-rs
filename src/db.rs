use aws_sdk_dynamodb::Client;
use aws_sdk_dynamodb::error::SdkError;
use aws_sdk_dynamodb::types::AttributeValue;
use log::{error, info, warn};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use webauthn_rs::prelude::*;

mod account;
mod activity;
mod age_range;
mod agent_state;
mod app_store;
mod apple_tokens;
mod game_session;
mod guardians;
mod market;
mod moderator;
mod moderator_push;
mod owner_kas;
mod passkeys;
mod patreon_campaigns;
mod patreon_links;
mod publishing;
mod publishing_approval;
mod session;
pub use account::{AccountDeletion, DeletionState, MarketSignal, Tombstoned};
pub use activity::ActivitySecret;
#[cfg(test)]
pub(crate) use agent_state::tests as agent_state_test_support;
pub use agent_state::{
    AgentState, AgentTrust, AuthorizeOver, AuthorizeWrite, EffectiveState, QuarantineOutcome,
    SwarmWrite,
};
pub(crate) use app_store::{app_store_is_newer_period, app_store_is_past_period};
pub use app_store::{AppStoreRecord, GraceUpdate, LinkOutcome, PublishingState, StateOutcome};
pub use game_session::GameSession;
pub use guardians::Guardian;
pub use market::MarketLinkOutcome;
pub use moderator::{ModeratorGrant, ModeratorRecord, ModeratorRemoval, ModeratorState};
pub use moderator_push::ModeratorPushDevice;
pub use owner_kas::{OwnerKasRoute, RouteWrite};
pub use passkeys::PasskeyLinked;
#[cfg(test)]
pub(crate) use patreon_links::PATREON_PROVIDER;
pub use patreon_links::PatreonLinkWrite;
pub use publishing::{PublishingSuspension, SuspensionLift, SuspensionSet};
pub use publishing_approval::{ApprovalGrant, ApprovalRecord, ApprovalRevocation, ApprovalState};
pub use session::{Session, SessionOpened};

/// The handle a new account with `username` is issued:
/// `<username>.arkavo.social`, lowercased. Only for issuing one at
/// registration and reading a row from before the `handle` attribute; every
/// other path reads [`UserCredentials::handle`], because the username is a
/// changeable label and the handle is permanent (#132).
/// What [`DynamoDBStore::handle_row_state`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleRowState {
    /// No row: the handle was never issued.
    Absent,
    /// Retired by an account deletion: never issued again.
    Retired,
    /// An account's, or a legacy seed.
    Issued,
}

/// A `device_bindings` item: every attribute of `binding`, `app_env` and
/// `validation_category` only when known, `key_policy_verified` only when
/// true.
fn device_binding_item(
    binding: &crate::device_check::DeviceBinding,
) -> std::collections::HashMap<String, AttributeValue> {
    let mut item = std::collections::HashMap::from([
        (
            "device_id".to_string(),
            AttributeValue::S(binding.device_id.clone()),
        ),
        (
            "user_id".to_string(),
            AttributeValue::S(binding.user_id.to_string()),
        ),
        (
            "public_key".to_string(),
            AttributeValue::B(aws_sdk_dynamodb::primitives::Blob::new(
                binding.public_key.clone(),
            )),
        ),
        (
            "counter".to_string(),
            AttributeValue::N(binding.counter.to_string()),
        ),
        (
            "app_id".to_string(),
            AttributeValue::S(binding.app_id.clone()),
        ),
        (
            "created_at".to_string(),
            AttributeValue::N(binding.created_at.to_string()),
        ),
        (
            "updated_at".to_string(),
            AttributeValue::N(binding.updated_at.to_string()),
        ),
    ]);
    if let Some(env) = binding.app_env {
        item.insert(
            "app_env".to_string(),
            AttributeValue::S(env.as_str().to_string()),
        );
    }
    if binding.key_policy_verified {
        item.insert("key_policy_verified".to_string(), AttributeValue::Bool(true));
    }
    if let Some(category) = binding.validation_category {
        item.insert(
            "validation_category".to_string(),
            AttributeValue::N(category.to_string()),
        );
    }
    item
}

pub fn handle_for_new_account(username: &str) -> String {
    format!(
        "{}{}",
        username.to_lowercase(),
        crate::constants::HANDLE_SUFFIX
    )
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UserCredentials {
    pub user_id: Uuid,
    pub username: String,
    /// The account's permanent handle (`<label>.arkavo.social`), stored at
    /// registration. A row from before the attribute reads as the handle its
    /// username was issued, which is the same thing while no rename exists.
    pub handle: String,
    pub credentials: Vec<Passkey>,
    pub did: String,
    /// Attribute FQNs the user holds. Populated from the `entitlements`
    /// list attribute; rows written before the attribute existed get
    /// [`crate::constants::DEFAULT_USER_ENTITLEMENTS`].
    pub entitlements: Vec<String>,
    /// Whether the account may have a linked Apple ID: the `apple_linked_at`
    /// attribute is present (`db/apple_tokens.rs`). A passkey token carries
    /// it as `arkavo_apple_linked`.
    #[serde(default)]
    pub apple_linked: bool,
    /// Whether the account holds the `moderator` role now (#182): its
    /// `moderator` record is present, readable and not removed
    /// (`db/moderator.rs`). A person token minted from this row carries
    /// the role; a registration, DeviceCheck or agent token never does.
    #[serde(default)]
    pub moderator: bool,
    /// What the derived entitlements are decided from, when the row was read
    /// for a mint ([`DynamoDBStore::get_user_for_mint`]); `None` otherwise,
    /// and when it could not be read, so the mint reads it itself and fails
    /// closed. Never serialized.
    #[serde(skip)]
    pub publishing: Option<PublishingState>,
}

/// Delegation of a human (PE) or agent to an agent NPE identified by did:key.
///
/// One row per agent DID. A pending challenge for the token flow is stored on
/// the same row (`challenge`, `challenge_nonce`, `challenge_issued_at`) and
/// removed atomically when taken, so no cookie session is involved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentDelegation {
    /// Agent's DID (did:key:z6Mk...)
    pub agent_did: String,
    /// Type of delegator: "human" or "agent"
    pub delegator_type: String,
    /// Delegator's identifier (user UUID for human, DID for agent)
    pub delegator_id: String,
    /// Delegator's username (if human)
    pub delegator_username: Option<String>,
    /// Entitlements granted to the agent (attribute FQNs)
    pub entitlements: Vec<String>,
    /// Human-readable name for the agent
    pub name: String,
    /// Delegation depth (0 = direct from human)
    pub depth: u8,
    /// Original human's UUID (root of delegation chain)
    pub root_user_id: Uuid,
    /// DID chain from root to immediate delegator (empty for depth 0)
    pub chain: Vec<String>,
    /// Creation timestamp (Unix epoch)
    pub created_at: i64,
    /// Expiration timestamp (Unix epoch)
    pub expires_at: Option<i64>,
    /// Revocation timestamp (Unix epoch)
    pub revoked_at: Option<i64>,
    /// Tokens minted under this delegation live at most
    /// [`crate::constants::AGENT_SHORT_LIVED_TOKEN_MINUTES`].
    pub short_lived: bool,
    /// SwarmKit `kit_id`; empty while the agent has no kit (the attribute
    /// is then absent, never an empty string).
    pub swarm: String,
    /// The identity's trust state (`state`, `state_version`, appraisal,
    /// quarantine latch, recovery).
    pub trust: AgentTrust,
}

/// A challenge taken from a delegation row by [`DynamoDBStore::take_agent_challenge`].
#[derive(Debug, Clone)]
pub struct TakenChallenge {
    pub issued_at: i64,
}

/// Registration-rate-limiting state for one App Attest key (`key_id`).
///
/// Bounds a key, not a device: see [`crate::constants::ATTEST_REG_PER_WINDOW`]
/// for why those are not the same thing and what this is therefore worth.
///
/// `registrations` is a lifetime total, never reset. The rolling window is
/// expressed relative to it via `window_base` (the lifetime total when the
/// current window opened) rather than as its own counter, so a window
/// rollover is a cheap re-baseline instead of a second read-modify-write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestKeyRecord {
    pub key_id: String,
    pub registrations: u32,
    pub window_base: u32,
    pub window_started_at: i64,
    pub first_seen_at: i64,
    pub last_reg_at: i64,
}

/// Pure policy: may `record` take one more registration slot at `now`?
///
/// Kept free of I/O so the window-rollover and lifetime-cap rules are
/// testable without DynamoDB Local.
pub fn attest_slot_available(record: &AttestKeyRecord, now: i64) -> bool {
    use crate::constants::{
        ATTEST_REG_LIFETIME_CAP, ATTEST_REG_PER_WINDOW, ATTEST_REG_WINDOW_SECONDS,
    };

    if record.registrations >= ATTEST_REG_LIFETIME_CAP {
        return false;
    }
    if now - record.window_started_at >= ATTEST_REG_WINDOW_SECONDS {
        // The window has aged out; a fresh one starts at the next
        // successful reservation, so this key is unconditionally eligible.
        return true;
    }
    // The write paths keep window_base <= registrations, but the row comes from
    // DynamoDB. A malformed one has no meaningful in-window count, and this is
    // admission control, so fail closed rather than wrap (or saturate to zero
    // used, which would fail *open* and hand a corrupt row a fresh budget).
    match record.registrations.checked_sub(record.window_base) {
        Some(used) => used < ATTEST_REG_PER_WINDOW,
        None => false,
    }
}

/// Pure policy: which error should a reservation attempt on `record` return,
/// given [`attest_slot_available`] already refused it at `now`?
///
/// Split out from [`DynamoDBStore::reserve_attest_registration`] so the
/// window-vs-lifetime distinction — the difference between "retry later"
/// and "this key_id is permanently spent" — is unit-testable without
/// DynamoDB Local. Kept in lockstep with `attest_slot_available`'s own
/// lifetime-cap check.
pub fn attest_refusal_error(record: &AttestKeyRecord, now: i64) -> DynamoDBError {
    use crate::constants::{ATTEST_REG_LIFETIME_CAP, ATTEST_REG_WINDOW_SECONDS};

    if record.registrations >= ATTEST_REG_LIFETIME_CAP {
        return DynamoDBError::AttestLifetimeCapExceeded;
    }
    let retry_after = (record.window_started_at + ATTEST_REG_WINDOW_SECONDS - now).max(0);
    DynamoDBError::RateLimited { retry_after }
}

#[derive(Error, Debug)]
pub enum DynamoDBError {
    #[error("AWS SDK error: {0}")]
    AwsSdkError(Box<aws_sdk_dynamodb::Error>),

    #[error("Serde JSON error: {0}")]
    SerdeJsonError(#[from] serde_json::Error),

    #[error("UUID parsing error: {0}")]
    UuidError(#[from] uuid::Error),

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Amazon SdkError: {0}")]
    SdkError(String),

    #[error("Table does not exist: {0}")]
    TableNotExists(String),

    #[error("User not found: {0}")]
    CredentialError(String),

    #[error("Invalid DID format: {0}")]
    InvalidDID(String),

    #[error("Identity already linked to a different user")]
    LinkConflict,
    /// The App Attest key already has a binding, to any account (#195).
    #[error("App Attest key is already bound")]
    DeviceBindingConflict,

    /// The account has no live `credentials` row (unknown or deleted). The
    /// caller answers 401: the token outlived the account.
    #[error("account is not live")]
    AccountGone,

    /// A DynamoDB condition expression rejected the write (lost a race, or
    /// the row is in a state the caller may not overwrite).
    #[error("conditional write rejected")]
    ConditionalConflict,

    /// The item is part of a DynamoDB transaction still in flight
    /// (`TransactionConflictException`), so nothing was written. Transient:
    /// the write may be tried again once that transaction ends. Reported
    /// only by the App Store state write, which retries it once.
    #[error("item is part of an ongoing transaction")]
    TransactionConflict,

    /// The attested key has exhausted its rolling-window registration
    /// budget ([`crate::constants::ATTEST_REG_PER_WINDOW`]). Transient: the
    /// window rolls over, so `retry_after` (seconds) is a meaningful
    /// instruction to try again later.
    #[error("Rate limited; retry after {retry_after}s")]
    RateLimited { retry_after: i64 },

    /// The attested key has reached its absolute lifetime registration cap
    /// ([`crate::constants::ATTEST_REG_LIFETIME_CAP`]). Unlike
    /// `RateLimited`, this never clears for this `key_id` — `registrations`
    /// only ever increases — so there is deliberately no `retry_after`
    /// here: a caller must not attach one (e.g. a `Retry-After` header) to
    /// this refusal, since no delay makes it succeed.
    #[error("Attested key has reached its lifetime registration cap")]
    AttestLifetimeCapExceeded,
}

impl From<aws_sdk_dynamodb::Error> for DynamoDBError {
    fn from(err: aws_sdk_dynamodb::Error) -> Self {
        DynamoDBError::AwsSdkError(Box::new(err))
    }
}

impl<T> From<SdkError<T>> for DynamoDBError
where
    T: std::error::Error + Send + Sync + 'static,
{
    fn from(err: SdkError<T>) -> Self {
        DynamoDBError::SdkError(err.to_string())
    }
}

pub struct DynamoDBStore {
    client: Client,
    credentials_table: String,
    handles_table: String,
    device_bindings_table: String,
    identity_links_table: String,
    patreon_tokens_table: String,
    agent_delegations_table: String,
    device_attest_keys_table: String,
    guardians_table: String,
    default_entitlements: Vec<String>,
}

/// The AWS settings of every client: the ambient environment, with a deadline
/// the SDK does not set for an answer (it bounds only the connect). Without
/// one, a DynamoDB or KMS that accepts a request and never answers holds the
/// caller to its own 60 s deadline.
pub(crate) async fn aws_config() -> aws_config::SdkConfig {
    aws_config::defaults(aws_config::BehaviorVersion::latest())
        .timeout_config(
            aws_config::timeout::TimeoutConfig::builder()
                .operation_attempt_timeout(std::time::Duration::from_secs(5))
                .operation_timeout(std::time::Duration::from_secs(20))
                .build(),
        )
        .load()
        .await
}

impl DynamoDBStore {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        credentials_table: String,
        handles_table: String,
        device_bindings_table: String,
        identity_links_table: String,
        patreon_tokens_table: String,
        agent_delegations_table: String,
        device_attest_keys_table: String,
        guardians_table: String,
        default_entitlements: Vec<String>,
    ) -> Result<Self, DynamoDBError> {
        let config = aws_config().await;
        Ok(Self::with_client(
            Client::new(&config),
            credentials_table,
            handles_table,
            device_bindings_table,
            identity_links_table,
            patreon_tokens_table,
            agent_delegations_table,
            device_attest_keys_table,
            guardians_table,
            default_entitlements,
        ))
    }

    /// Build a store around an already-configured client.
    ///
    /// [`Self::new`] resolves its client from the ambient environment, which
    /// tests cannot rely on: the suite runs in one process and several tests
    /// mutate `AWS_ACCESS_KEY_ID` / `AWS_REGION`, and DynamoDB Local
    /// partitions tables by credentials + region — so an env-derived client
    /// sees a different, empty table namespace depending on test ordering.
    #[allow(clippy::too_many_arguments)]
    pub fn with_client(
        client: Client,
        credentials_table: String,
        handles_table: String,
        device_bindings_table: String,
        identity_links_table: String,
        patreon_tokens_table: String,
        agent_delegations_table: String,
        device_attest_keys_table: String,
        guardians_table: String,
        default_entitlements: Vec<String>,
    ) -> Self {
        Self {
            client,
            credentials_table,
            handles_table,
            device_bindings_table,
            identity_links_table,
            patreon_tokens_table,
            agent_delegations_table,
            device_attest_keys_table,
            guardians_table,
            default_entitlements,
        }
    }

    fn map_get_item_err(
        &self,
        table: &str,
        err: SdkError<aws_sdk_dynamodb::operation::get_item::GetItemError>,
    ) -> DynamoDBError {
        if let SdkError::ServiceError(ref se) = err
            && se.err().meta().code() == Some("ResourceNotFoundException")
        {
            return DynamoDBError::TableNotExists(table.to_string());
        }
        DynamoDBError::SdkError(err.to_string())
    }

    /// Persist (or replace) the Patreon token bundle for a user unconditionally.
    #[cfg(test)]
    pub async fn put_patreon_link(
        &self,
        link: &crate::patreon::PatreonLink,
    ) -> Result<(), DynamoDBError> {
        info!(
            "Persisting Patreon link. Table: {}, user_id: {}, role: {}",
            self.patreon_tokens_table, link.user_id, link.role
        );

        match self.patreon_link_put(link).send().await {
            Ok(_) => Ok(()),
            Err(err) => match err {
                SdkError::ServiceError(ref service_error) => {
                    if service_error.err().meta().code() == Some("ResourceNotFoundException") {
                        error!(
                            "patreon_tokens table {} does not exist",
                            self.patreon_tokens_table
                        );
                        return Err(DynamoDBError::TableNotExists(
                            self.patreon_tokens_table.clone(),
                        ));
                    }
                    error!("Failed to write to patreon_tokens table: {:?}", err);
                    Err(DynamoDBError::SdkError(err.to_string()))
                }
                _ => {
                    error!("Unknown error writing to patreon_tokens table: {:?}", err);
                    Err(DynamoDBError::SdkError(err.to_string()))
                }
            },
        }
    }

    /// Persist a token rotation of `link`, conditioned on the row still being
    /// the same link (`patreon_user_id`, `linked_at`) AND — when
    /// `expected_refresh_nonce` is provided — still holding the exact prior
    /// `refresh_token_nonce` so a slower concurrent refresh cannot overwrite a
    /// newer refresh token with a spent one.
    pub async fn put_rotated_patreon_link(
        &self,
        link: &crate::patreon::PatreonLink,
        expected_refresh_nonce: Option<&[u8]>,
    ) -> Result<bool, DynamoDBError> {
        let mut req = self
            .patreon_link_put(link)
            .expression_attribute_values(":pid", AttributeValue::S(link.patreon_user_id.clone()))
            .expression_attribute_values(":la", AttributeValue::N(link.linked_at.to_string()));
        if let Some(old_nonce) = expected_refresh_nonce {
            req = req
                .condition_expression(
                    "attribute_exists(user_id) AND patreon_user_id = :pid AND linked_at = :la AND refresh_token_nonce = :old_rn",
                )
                .expression_attribute_values(
                    ":old_rn",
                    AttributeValue::B(aws_sdk_dynamodb::primitives::Blob::new(old_nonce.to_vec())),
                );
        } else {
            req = req.condition_expression(
                "attribute_exists(user_id) AND patreon_user_id = :pid AND linked_at = :la",
            );
        }
        match req.send().await {
            Ok(_) => Ok(true),
            Err(e) => match agent_state::classify(e, &self.patreon_tokens_table) {
                DynamoDBError::ConditionalConflict => Ok(false),
                other => Err(other),
            },
        }
    }

    /// The whole-row put of a Patreon link, without a condition.
    fn patreon_link_put(
        &self,
        link: &crate::patreon::PatreonLink,
    ) -> aws_sdk_dynamodb::operation::put_item::builders::PutItemFluentBuilder {
        let mut item_builder = self
            .client
            .put_item()
            .table_name(&self.patreon_tokens_table)
            .item("user_id", AttributeValue::S(link.user_id.to_string()))
            .item("role", AttributeValue::S(link.role.clone()))
            .item("client_id", AttributeValue::S(link.client_id.clone()))
            .item(
                "patreon_user_id",
                AttributeValue::S(link.patreon_user_id.clone()),
            )
            .item("scopes", AttributeValue::S(link.scopes.clone()))
            .item(
                "access_token_ct",
                AttributeValue::B(aws_sdk_dynamodb::primitives::Blob::new(
                    link.access_token_ct.clone(),
                )),
            )
            .item(
                "access_token_nonce",
                AttributeValue::B(aws_sdk_dynamodb::primitives::Blob::new(
                    link.access_token_nonce.clone(),
                )),
            )
            .item(
                "refresh_token_ct",
                AttributeValue::B(aws_sdk_dynamodb::primitives::Blob::new(
                    link.refresh_token_ct.clone(),
                )),
            )
            .item(
                "refresh_token_nonce",
                AttributeValue::B(aws_sdk_dynamodb::primitives::Blob::new(
                    link.refresh_token_nonce.clone(),
                )),
            )
            .item(
                "wrapped_dek",
                AttributeValue::B(aws_sdk_dynamodb::primitives::Blob::new(
                    link.wrapped_dek.clone(),
                )),
            )
            .item(
                "token_expires_at",
                AttributeValue::N(link.token_expires_at.to_string()),
            )
            .item("linked_at", AttributeValue::N(link.linked_at.to_string()));
        if let Some(verified_at) = link.last_verified_at {
            item_builder = item_builder.item(
                "last_verified_at",
                AttributeValue::N(verified_at.to_string()),
            );
        }
        if let Some(cid) = &link.campaign_id {
            item_builder = item_builder.item("campaign_id", AttributeValue::S(cid.clone()));
        }
        // A token rotation rewrites the whole row, so it must carry the
        // stored owned tiers forward or the creator fallback loses them.
        if !link.owned_tiers.ids.is_empty() || !link.owned_tiers.slugs.is_empty() {
            item_builder = item_builder
                .item(OWNED_TIER_IDS, string_list(&link.owned_tiers.ids))
                .item(OWNED_TIER_SLUGS, string_list(&link.owned_tiers.slugs));
        }
        if !link.owned_tiers.ladder.is_empty() {
            item_builder =
                item_builder.item(OWNED_TIER_LADDER, ladder_list(&link.owned_tiers.ladder));
        }
        if let Some(name) = &link.owned_tiers.name {
            item_builder = item_builder.item(OWNED_CAMPAIGN_NAME, AttributeValue::S(name.clone()));
        }
        if let Some(at) = link.relink_required_at {
            item_builder = item_builder.item(RELINK_REQUIRED_AT, AttributeValue::N(at.to_string()));
        }
        item_builder
    }

    /// Record what Patreon says a link owns (#99): its campaign and that
    /// campaign's tiers, and the role that follows (`creator` with a
    /// campaign, `consumer` without, which removes all three). One
    /// conditional `UpdateItem` on the row still being the same link (same
    /// Patreon user, same `linked_at`), so a re-link or unlink in the
    /// meantime is never overwritten. `Ok(false)` when that condition fails.
    pub async fn put_patreon_ownership(
        &self,
        user_id: Uuid,
        patreon_user_id: &str,
        linked_at: i64,
        campaign_id: Option<&str>,
        tiers: &crate::cwt::OwnedCampaignTiers,
        verified_at: Option<i64>,
    ) -> Result<bool, DynamoDBError> {
        let mut update = self
            .client
            .update_item()
            .table_name(&self.patreon_tokens_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .condition_expression(
                "attribute_exists(user_id) AND patreon_user_id = :pid AND linked_at = :la",
            )
            .expression_attribute_names("#role", "role")
            .expression_attribute_names("#cid", "campaign_id")
            .expression_attribute_names("#ids", OWNED_TIER_IDS)
            .expression_attribute_names("#slugs", OWNED_TIER_SLUGS)
            .expression_attribute_names("#ladder", OWNED_TIER_LADDER)
            .expression_attribute_names("#cname", OWNED_CAMPAIGN_NAME)
            .expression_attribute_values(":pid", AttributeValue::S(patreon_user_id.to_string()))
            .expression_attribute_values(":la", AttributeValue::N(linked_at.to_string()));
        let verified_clause = if let Some(vt) = verified_at {
            update = update.expression_attribute_values(":lva", AttributeValue::N(vt.to_string()));
            ", last_verified_at = :lva"
        } else {
            ""
        };
        const SET_OWNED: &str =
            "SET #role = :role, #cid = :cid, #ids = :ids, #slugs = :slugs, #ladder = :ladder";
        update = match campaign_id {
            Some(cid) => {
                let update = update
                    .expression_attribute_values(":role", AttributeValue::S("creator".into()))
                    .expression_attribute_values(":cid", AttributeValue::S(cid.to_string()))
                    .expression_attribute_values(":ids", string_list(&tiers.ids))
                    .expression_attribute_values(":slugs", string_list(&tiers.slugs))
                    .expression_attribute_values(":ladder", ladder_list(&tiers.ladder));
                match &tiers.name {
                    Some(name) => update
                        .update_expression(format!(
                            "{SET_OWNED}, #cname = :cname{verified_clause}"
                        ))
                        .expression_attribute_values(":cname", AttributeValue::S(name.clone())),
                    None => update
                        .update_expression(format!("{SET_OWNED}{verified_clause} REMOVE #cname")),
                }
            }
            None => update
                .update_expression(format!(
                    "SET #role = :role{verified_clause} REMOVE #cid, #ids, #slugs, #ladder, #cname"
                ))
                .expression_attribute_values(":role", AttributeValue::S("consumer".into())),
        };
        match update.send().await {
            Ok(_) => Ok(true),
            Err(e) => match agent_state::classify(e, &self.patreon_tokens_table) {
                DynamoDBError::ConditionalConflict => Ok(false),
                other => Err(other),
            },
        }
    }

    /// Read the Patreon token bundle for a user, if any. Strongly consistent
    /// so an unlink or relink is visible immediately and never re-cached stale.
    pub async fn get_patreon_link(
        &self,
        user_id: Uuid,
    ) -> Result<Option<crate::patreon::PatreonLink>, DynamoDBError> {
        let result = self
            .client
            .get_item()
            .table_name(&self.patreon_tokens_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(|err| {
                error!("Failed to read patreon_tokens for {}: {:?}", user_id, err);
                DynamoDBError::SdkError(err.to_string())
            })?;

        let Some(item) = result.item else {
            return Ok(None);
        };
        item_to_patreon_link(&item).map(Some)
    }

    /// Write a `handle -> did` row into the shared `handles` (prod-handles)
    /// store. Used by webvh provisioning to publish the canonical `did:webvh`.
    /// The handle is lowercased to match ATProto normalisation and the
    /// resolveHandle Lambda's lowercased read key.
    ///
    /// SECURITY: the write is conditional on handle ownership — a row may only be
    /// created when the handle is unclaimed, or rewritten by its owning
    /// `user_id`. Defense-in-depth against handle/identity takeover (the shared
    /// store the resolveHandle Lambda serves). Pre-existing rows that lack a
    /// `user_id` (legacy did:plc/did:key seeds) are intentionally NOT claimable
    /// here — they require an explicit operator migration (stamp the owning
    /// `user_id`, or delete) rather than being silently overwritten by the first
    /// registrant. A conflicting attempt returns [`DynamoDBError::LinkConflict`].
    pub async fn put_handle(
        &self,
        handle: &str,
        did: &str,
        user_id: &Uuid,
    ) -> Result<(), DynamoDBError> {
        let result = self
            .client
            .put_item()
            .table_name(&self.handles_table)
            .item("handle", AttributeValue::S(handle.to_lowercase()))
            .item("did", AttributeValue::S(did.to_string()))
            .item("user_id", AttributeValue::S(user_id.to_string()))
            // A retired handle has no `user_id`, so it already fails the
            // ownership test; the explicit clause keeps that true should a
            // retired row ever keep one.
            .condition_expression(
                "attribute_not_exists(handle) OR (user_id = :uid AND attribute_not_exists(retired_at))",
            )
            .expression_attribute_values(":uid", AttributeValue::S(user_id.to_string()))
            .send()
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(err) => {
                if let SdkError::ServiceError(ref se) = err
                    && se.err().meta().code() == Some("ConditionalCheckFailedException")
                {
                    warn!(
                        "put_handle: {} owned by another user or retired — write refused",
                        handle
                    );
                    return Err(DynamoDBError::LinkConflict);
                }
                Err(DynamoDBError::SdkError(err.to_string()))
            }
        }
    }

    /// Public resolution uses only an owned, active mapping. Legacy seeds and
    /// retired reservations never identify an account.
    pub async fn get_handle_owner(
        &self,
        handle: &str,
    ) -> Result<Option<(Uuid, String)>, DynamoDBError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.handles_table)
            .key("handle", AttributeValue::S(handle.to_lowercase()))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| DynamoDBError::SdkError(e.to_string()))?;
        let Some(item) = out.item else {
            return Ok(None);
        };
        if item.contains_key("retired_at") {
            return Ok(None);
        }
        let uid = item
            .get("user_id")
            .and_then(|v| v.as_s().ok())
            .and_then(|s| Uuid::parse_str(s).ok());
        let did = item.get("did").and_then(|v| v.as_s().ok());
        Ok(uid.zip(did.cloned()))
    }

    /// Compare-and-swap the entire append-only log. Concurrent initial mints
    /// and updates must not replace a published DID or lose a signed entry.
    #[cfg(feature = "webvh")]
    pub async fn compare_and_swap_webvh_log(
        &self,
        user_id: &Uuid,
        previous: Option<&str>,
        log: &str,
    ) -> Result<(), DynamoDBError> {
        let mut request = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .update_expression("SET webvh_log = :log")
            .expression_attribute_values(":log", AttributeValue::S(log.to_string()));
        request = if let Some(previous) = previous {
            request
                .condition_expression(format!("{} AND webvh_log = :previous", account::LIVE_ROW))
                .expression_attribute_values(":previous", AttributeValue::S(previous.to_string()))
        } else {
            request.condition_expression(format!(
                "{} AND attribute_not_exists(webvh_log)",
                account::LIVE_ROW
            ))
        };
        request
            .send()
            .await
            .map_err(|e| agent_state::classify(e, &self.credentials_table))?;
        Ok(())
    }

    /// Whether `handle` has a row in the handles table, of any kind: an
    /// account's, one retired by a deletion, or a legacy seed. A handle is
    /// issued once (#132), so registration refuses a new account whose handle
    /// has one. Strongly consistent, so a retirement is seen at once.
    pub async fn handle_has_row(&self, handle: &str) -> Result<bool, DynamoDBError> {
        let result = self
            .client
            .get_item()
            .table_name(&self.handles_table)
            .key("handle", AttributeValue::S(handle.to_lowercase()))
            .projection_expression("handle")
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| self.map_get_item_err(&self.handles_table, e))?;
        Ok(result.item.is_some())
    }

    /// The kind of row `handle` has in the handles table (#193's name
    /// check): none, one retired by a deletion, or another (an account's or
    /// a legacy seed). Strongly consistent, like [`Self::handle_has_row`].
    pub async fn handle_row_state(&self, handle: &str) -> Result<HandleRowState, DynamoDBError> {
        let result = self
            .client
            .get_item()
            .table_name(&self.handles_table)
            .key("handle", AttributeValue::S(handle.to_lowercase()))
            .projection_expression("handle, retired_at")
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| self.map_get_item_err(&self.handles_table, e))?;
        Ok(match result.item {
            None => HandleRowState::Absent,
            Some(item) if item.contains_key("retired_at") => HandleRowState::Retired,
            Some(_) => HandleRowState::Issued,
        })
    }

    /// The kind of row `handle` has, the owner it records and its DID, if
    /// any. A row written before handles recorded their owner (0.6.0) has
    /// no owner. Unlike [`Self::get_handle_owner`], an owner without a `did`
    /// counts. Strongly consistent.
    pub async fn handle_row_owner(
        &self,
        handle: &str,
    ) -> Result<(HandleRowState, Option<Uuid>, Option<String>), DynamoDBError> {
        let result = self
            .client
            .get_item()
            .table_name(&self.handles_table)
            .key("handle", AttributeValue::S(handle.to_lowercase()))
            .projection_expression("handle, retired_at, user_id, did")
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| self.map_get_item_err(&self.handles_table, e))?;
        Ok(match result.item {
            None => (HandleRowState::Absent, None, None),
            Some(item) if item.contains_key("retired_at") => (HandleRowState::Retired, None, None),
            Some(item) => (
                HandleRowState::Issued,
                item.get("user_id")
                    .and_then(|v| v.as_s().ok())
                    .and_then(|s| Uuid::parse_str(s).ok()),
                item.get("did").and_then(|v| v.as_s().ok()).cloned(),
            ),
        })
    }

    /// A handles row as written before handles recorded their owner: the
    /// handle and a DID, no `user_id`.
    #[cfg(test)]
    pub(crate) async fn put_legacy_handle_row(&self, handle: &str, did: &str) {
        self.client
            .put_item()
            .table_name(&self.handles_table)
            .item("handle", AttributeValue::S(handle.to_lowercase()))
            .item("did", AttributeValue::S(did.to_string()))
            .send()
            .await
            .unwrap();
    }

    /// Point identity links at another table, to make their writes fail.
    #[cfg(test)]
    pub(crate) fn with_identity_links_table(mut self, table: String) -> Self {
        self.identity_links_table = table;
        self
    }

    /// Link a third-party identity (e.g. Apple `sub`) to an existing user.
    ///
    /// Idempotent on (provider, subject): re-linking the same identity to the
    /// same user succeeds silently; linking to a different user returns
    /// [`DynamoDBError::LinkConflict`] (HTTP 409 upstream).
    ///
    /// Minimum-PII: only the join key is persisted. No email, display name,
    /// relay address, or other identity metadata is stored here.
    /// Resolve a third-party identity to the Arkavo account it is linked to.
    ///
    /// This is the read side of [`Self::link_identity`] and the only way a
    /// federated sign-in reaches an account: identities are linked to accounts
    /// that already exist, never used to provision new ones.
    pub async fn get_identity_link(
        &self,
        provider: &str,
        subject: &str,
    ) -> Result<Option<Uuid>, DynamoDBError> {
        let link_pk = format!("{}#{}", provider, subject);

        // Consistent: a sign-in or refresh just after an unlink must not see
        // the deleted row.
        let result = self
            .client
            .get_item()
            .table_name(&self.identity_links_table)
            .key("link_pk", AttributeValue::S(link_pk))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| self.map_get_item_err(&self.identity_links_table, e))?;

        let Some(item) = result.item else {
            return Ok(None);
        };
        let user_id = item
            .get("user_id")
            .ok_or_else(|| DynamoDBError::Internal("identity link has no user_id".into()))?
            .as_s()
            .map_err(|_| DynamoDBError::Internal("identity link user_id is not a string".into()))?;
        Ok(Some(Uuid::parse_str(user_id)?))
    }

    /// Link a third-party identity (e.g. Apple `sub`) to an existing user.
    /// An update, not a put: a re-link keeps the other attributes of the row,
    /// such as a stored Sign in with Apple token (`db::apple_tokens`), which
    /// account deletion still has to revoke.
    pub async fn link_identity(
        &self,
        user_id: Uuid,
        provider: &str,
        subject: &str,
    ) -> Result<(), DynamoDBError> {
        let link_pk = format!("{}#{}", provider, subject);
        let now = chrono::Utc::now().timestamp();

        // Privacy: never log the full link_pk (it contains the pseudonymous
        // IdP subject). The handler in apple_signin.rs deliberately logs only
        // the first 8 chars of subject; mirror that here so the handler →
        // db.rs log chain can still be correlated without disclosing the
        // full sub.
        let subject_log = log_subject_prefix(subject);

        info!(
            "Linking identity. Table: {}, provider: {}, subject_prefix: {}, user_id: {}",
            self.identity_links_table, provider, subject_log, user_id
        );

        let result = self
            .client
            .update_item()
            .table_name(&self.identity_links_table)
            .key("link_pk", AttributeValue::S(link_pk.clone()))
            .update_expression(
                "SET user_id = :uid, provider = :provider, subject = :subject, linked_at = :now",
            )
            // Allow idempotent re-link (same user) but reject linking to a
            // different user — that's the cross-account hijack case.
            .condition_expression("attribute_not_exists(link_pk) OR user_id = :uid")
            .expression_attribute_values(":uid", AttributeValue::S(user_id.to_string()))
            .expression_attribute_values(":provider", AttributeValue::S(provider.to_string()))
            .expression_attribute_values(":subject", AttributeValue::S(subject.to_string()))
            .expression_attribute_values(":now", AttributeValue::N(now.to_string()))
            .send()
            .await;

        match result {
            Ok(_) => {
                info!(
                    "Linked identity provider={} subject_prefix={} to user {}",
                    provider, subject_log, user_id
                );
                Ok(())
            }
            Err(err) => match err {
                SdkError::ServiceError(ref service_error) => {
                    let code = service_error.err().meta().code();
                    if code == Some("ConditionalCheckFailedException") {
                        warn!(
                            "Identity provider={} subject_prefix={} already linked to a different user",
                            provider, subject_log
                        );
                        return Err(DynamoDBError::LinkConflict);
                    }
                    if code == Some("ResourceNotFoundException") {
                        error!(
                            "identity_links table {} does not exist",
                            self.identity_links_table
                        );
                        return Err(DynamoDBError::TableNotExists(
                            self.identity_links_table.clone(),
                        ));
                    }
                    error!(
                        "Failed to write identity link provider={} subject_prefix={}: {:?}",
                        provider, subject_log, err
                    );
                    Err(DynamoDBError::SdkError(err.to_string()))
                }
                _ => {
                    error!(
                        "Unknown error writing identity link provider={} subject_prefix={}: {:?}",
                        provider, subject_log, err
                    );
                    Err(DynamoDBError::SdkError(err.to_string()))
                }
            },
        }
    }

    /// Delete an `identity_links` row (`<provider>#<subject>`) only if it still
    /// points at `user_id`. Used for post-write rollback when a link races
    /// account deletion. Idempotent.
    pub async fn delete_identity_link(
        &self,
        provider: &str,
        subject: &str,
        user_id: &Uuid,
    ) -> Result<(), DynamoDBError> {
        let link_pk = format!("{provider}#{subject}");
        let result = self
            .client
            .delete_item()
            .table_name(&self.identity_links_table)
            .key("link_pk", AttributeValue::S(link_pk))
            .condition_expression("user_id = :uid")
            .expression_attribute_values(":uid", AttributeValue::S(user_id.to_string()))
            .send()
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(e) => match agent_state::classify(e, &self.identity_links_table) {
                DynamoDBError::ConditionalConflict => Ok(()),
                other => Err(other),
            },
        }
    }

    pub async fn create_user(
        &self,
        username: &str,
        did: &str,
    ) -> Result<UserCredentials, DynamoDBError> {
        info!(
            "Creating new user in DynamoDB. Table: {}, Username: {}, DID: {}",
            self.credentials_table, username, did
        );

        // Validate inputs
        if username.is_empty() {
            return Err(DynamoDBError::Internal("Username cannot be empty".into()));
        }

        if !did.starts_with("did:key:") {
            return Err(DynamoDBError::InvalidDID(
                "DID must start with 'did:key:'".to_string(),
            ));
        }

        let user = UserCredentials {
            user_id: Uuid::new_v4(),
            username: username.to_string(),
            handle: handle_for_new_account(username),
            credentials: Vec::new(),
            did: did.to_string(),
            entitlements: self.default_entitlements.clone(),
            apple_linked: false,
            moderator: false,
            publishing: None,
        };

        // Try to create user record first
        match self
            .client
            .put_item()
            .table_name(&self.credentials_table)
            .item("user_id", AttributeValue::S(user.user_id.to_string()))
            .item("username", AttributeValue::S(username.to_string()))
            .item("handle", AttributeValue::S(user.handle.clone()))
            .item("credentials", AttributeValue::L(vec![]))
            .item("did", AttributeValue::S(user.did.clone()))
            .item(
                "entitlements",
                AttributeValue::L(
                    self.default_entitlements
                        .iter()
                        .map(|s| AttributeValue::S(s.clone()))
                        .collect(),
                ),
            )
            .send()
            .await
        {
            Ok(_) => {
                info!("Created user record in credentials table");
            }
            Err(err) => match err {
                SdkError::ServiceError(ref service_error) => {
                    if service_error.err().meta().code() == Some("ResourceNotFoundException") {
                        error!("Credentials table does not exist");
                        return Err(DynamoDBError::TableNotExists("credentials".to_string()));
                    }
                    error!("Failed to write to credentials table: {:?}", err);
                    return Err(DynamoDBError::SdkError(err.to_string()));
                }
                _ => {
                    error!("Unknown error writing to credentials table: {:?}", err);
                    return Err(DynamoDBError::SdkError(err.to_string()));
                }
            },
        }

        // NOTE: the handle record is intentionally NOT written here anymore.
        // It used to write `{username}.arkavo.social -> did:key:...`, which is
        // invalid for ATProto consumption and polluted the shared `handles`
        // (prod-handles) store the resolveHandle Lambda serves. The handle is
        // now written as `<handle> -> did:webvh:...` (lowercased) by the webvh
        // provisioning at registration. See [`put_handle`] and src/webvh.rs
        // (`on_passkey_registered`).

        Ok(user)
    }

    /// Atomically reserve the permanent handle in `handles` and create the
    /// `credentials` row with the registrant's initial passkey in a single
    /// DynamoDB transaction.
    ///
    /// Eliminates both:
    /// 1. The zero-credential registration race / pre-registration ambush
    ///    (no `credentials` row exists until WebAuthn completes).
    /// 2. The duplicate handle TOCTOU race (`attribute_not_exists(handle)` in
    ///    `handles` guarantees at most one account ever receives `<handle>`).
    ///
    /// `binding`, the App Attest key the registration ticket attested, goes
    /// into the same transaction (#195), conditional on its key having none.
    /// A key already bound is never a refusal of the registration: the
    /// account is created without it (a warning), since Apple attests a key
    /// once and a registration ticket's key is bound nowhere else.
    ///
    /// Returns [`DynamoDBError::LinkConflict`] when the handle already exists
    /// in `handles`.
    pub async fn create_user_with_credential(
        &self,
        user_id: Uuid,
        username: &str,
        did: &str,
        credential: Passkey,
        binding: Option<&crate::device_check::DeviceBinding>,
    ) -> Result<UserCredentials, DynamoDBError> {
        use aws_sdk_dynamodb::types::{Put, TransactWriteItem};

        if username.is_empty() {
            return Err(DynamoDBError::Internal("Username cannot be empty".into()));
        }
        if !did.starts_with("did:key:") {
            return Err(DynamoDBError::InvalidDID(
                "DID must start with 'did:key:'".to_string(),
            ));
        }

        let handle = handle_for_new_account(username);
        let serialized = AttributeValue::S(serde_json::to_string(&credential).map_err(|e| {
            error!("Failed to serialize credential: {}", e);
            DynamoDBError::SerdeJsonError(e)
        })?);

        let put_handle = Put::builder()
            .table_name(&self.handles_table)
            .item("handle", AttributeValue::S(handle.to_lowercase()))
            .item("user_id", AttributeValue::S(user_id.to_string()))
            .condition_expression("attribute_not_exists(handle)")
            .build()
            .map_err(|e| DynamoDBError::Internal(format!("build handle Put failed: {e}")))?;

        let put_credentials = Put::builder()
            .table_name(&self.credentials_table)
            .item("user_id", AttributeValue::S(user_id.to_string()))
            .item("username", AttributeValue::S(username.to_string()))
            .item("handle", AttributeValue::S(handle.clone()))
            .item("credentials", AttributeValue::L(vec![serialized]))
            .item("did", AttributeValue::S(did.to_string()))
            .item(
                "entitlements",
                AttributeValue::L(
                    self.default_entitlements
                        .iter()
                        .map(|s| AttributeValue::S(s.clone()))
                        .collect(),
                ),
            )
            .condition_expression("attribute_not_exists(user_id)")
            .build()
            .map_err(|e| DynamoDBError::Internal(format!("build credentials Put failed: {e}")))?;

        let mut put_binding = binding
            .map(|binding| {
                Put::builder()
                    .table_name(&self.device_bindings_table)
                    .set_item(Some(device_binding_item(binding)))
                    .condition_expression("attribute_not_exists(device_id)")
                    .build()
                    .map_err(|e| DynamoDBError::Internal(format!("build binding Put failed: {e}")))
            })
            .transpose()?;

        let mut attempt = 0;
        loop {
            // The binding goes last, so the reasons at 0 and 1 stay the
            // handle's and the credentials row's.
            let mut transaction = self
                .client
                .transact_write_items()
                .transact_items(TransactWriteItem::builder().put(put_handle.clone()).build())
                .transact_items(
                    TransactWriteItem::builder()
                        .put(put_credentials.clone())
                        .build(),
                );
            if let Some(put) = &put_binding {
                transaction = transaction
                    .transact_items(TransactWriteItem::builder().put(put.clone()).build());
            }
            let result = transaction.send().await;

            match result {
                Ok(_) => {
                    info!(
                        "Atomically claimed handle {} and created credentials row for {}",
                        handle, user_id
                    );
                    return Ok(UserCredentials {
                        user_id,
                        username: username.to_string(),
                        handle,
                        credentials: vec![credential],
                        did: did.to_string(),
                        entitlements: self.default_entitlements.clone(),
                        apple_linked: false,
                        moderator: false,
                        publishing: None,
                    });
                }
                Err(err) => {
                    if let SdkError::ServiceError(ref service_error) = err {
                        if let aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(canceled) =
                            service_error.err()
                        {
                            let reasons = canceled.cancellation_reasons();
                            if reasons.first().and_then(|r| r.code())
                                == Some("ConditionalCheckFailed")
                            {
                                warn!(
                                    "create_user_with_credential: handle {} already claimed",
                                    handle
                                );
                                return Err(DynamoDBError::LinkConflict);
                            }
                            if reasons.get(1).and_then(|r| r.code())
                                == Some("ConditionalCheckFailed")
                            {
                                return Err(DynamoDBError::ConditionalConflict);
                            }
                            // Nothing was written: the key is bound already.
                            // The account is created without it.
                            if put_binding.is_some()
                                && reasons.get(2).and_then(|r| r.code())
                                    == Some("ConditionalCheckFailed")
                            {
                                warn!(
                                    "create_user_with_credential: the registration key of {} is already bound; creating the account without it",
                                    user_id
                                );
                                put_binding = None;
                                continue;
                            }
                            if reasons
                                .iter()
                                .any(|r| r.code() == Some("TransactionConflict"))
                                && attempt < 2
                            {
                                attempt += 1;
                                continue;
                            }
                        }
                        if service_error.err().meta().code() == Some("ResourceNotFoundException") {
                            return Err(DynamoDBError::TableNotExists("credentials".to_string()));
                        }
                    }
                    error!(
                        "Failed transactional user+handle creation for {}: {:?}",
                        username, err
                    );
                    return Err(DynamoDBError::SdkError(err.to_string()));
                }
            }
        }
    }

    pub async fn get_user_by_name(
        &self,
        username: &str,
    ) -> Result<Option<UserCredentials>, DynamoDBError> {
        info!(
            "Querying for user. Table: {}, Username: {}",
            self.credentials_table, username
        );

        let mut last_key = None;
        loop {
            let mut req = self
                .client
                .query()
                .table_name(&self.credentials_table)
                .index_name("username-index")
                .key_condition_expression("#username = :username")
                .expression_attribute_names("#username", "username")
                .expression_attribute_values(":username", AttributeValue::S(username.to_string()));
            if let Some(key) = last_key {
                req = req.set_exclusive_start_key(Some(key));
            }
            let result = match req.send().await {
                Ok(result) => result,
                Err(err) => {
                    error!("Failed to query user {}: {:?}", username, err);
                    return Err(DynamoDBError::from(err));
                }
            };

            if let Some(items) = result.items
                && let Some(item) = items.iter().find(|i| !account::is_tombstone(i))
            {
                return match self.item_to_user_credentials(item) {
                    Ok(user) => {
                        info!("Found user: {}", username);
                        Ok(Some(user))
                    }
                    Err(err) => {
                        error!("Failed to parse user data for {}: {:?}", username, err);
                        Err(err)
                    }
                };
            }

            if result.last_evaluated_key.is_none() {
                info!("No user found: {}", username);
                return Ok(None);
            }
            last_key = result.last_evaluated_key;
        }
    }

    /// Fetch a user by primary key (`user_id`). General accessor; intended for
    /// webvh backfill-on-login (provisioning a did:webvh for users who
    /// registered before it existed) — a tracked follow-up.
    pub async fn get_user_by_id(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<UserCredentials>, DynamoDBError> {
        self.live_row(user_id)
            .await?
            .map(|item| self.item_to_user_credentials(&item))
            .transpose()
    }

    /// [`Self::get_user_by_id`] for a token mint: with the state its derived
    /// entitlements need, so the mint does not read the same row again.
    pub async fn get_user_for_mint(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<UserCredentials>, DynamoDBError> {
        let Some(item) = self.live_row(user_id).await? else {
            return Ok(None);
        };
        let mut user = self.item_to_user_credentials(&item)?;
        user.publishing = PublishingState::from_item(&item).ok();
        Ok(Some(user))
    }

    /// The whole `credentials` row of a live account.
    async fn live_row(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<std::collections::HashMap<String, AttributeValue>>, DynamoDBError> {
        let result = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            // Strongly consistent: this is the check that a deleted account's
            // tokens fail, and must not see the row as it was a moment before
            // the tombstone (#88).
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| self.map_get_item_err(&self.credentials_table, e))?;
        // A deleted account's tombstone is not an account (#88).
        Ok(result.item.filter(|item| !account::is_tombstone(item)))
    }

    /// Entitlements for a user. A missing user row yields an empty list
    /// (fail-closed: no entitlements to grant). A missing `entitlements`
    /// attribute on a legacy row uses the store's default list.
    pub async fn get_user_entitlements(
        &self,
        user_id: &Uuid,
    ) -> Result<Vec<String>, DynamoDBError> {
        Ok(self
            .get_user_by_id(user_id)
            .await?
            .map(|u| u.entitlements)
            .unwrap_or_default())
    }

    /// Replace a user's entitlement list. Fails if the user does not exist.
    pub async fn put_user_entitlements(
        &self,
        user_id: &Uuid,
        entitlements: &[String],
    ) -> Result<Vec<String>, DynamoDBError> {
        let replaced = self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .condition_expression(account::LIVE_ROW)
            .update_expression("SET entitlements = :e")
            .return_values(aws_sdk_dynamodb::types::ReturnValue::UpdatedOld)
            .expression_attribute_values(
                ":e",
                AttributeValue::L(
                    entitlements
                        .iter()
                        .map(|s| AttributeValue::S(s.clone()))
                        .collect(),
                ),
            )
            .send()
            .await
            .map_err(|err| {
                // The condition failing means there is no live account: the
                // handler's 404.
                if let SdkError::ServiceError(ref se) = err
                    && se.err().meta().code() == Some("ConditionalCheckFailedException")
                {
                    return DynamoDBError::ConditionalConflict;
                }
                error!("Failed to put entitlements for {}: {:?}", user_id, err);
                DynamoDBError::SdkError(err.to_string())
            })?;
        let before = replaced
            .attributes
            .and_then(|mut a| a.remove("entitlements"));
        let before = before.as_ref().and_then(|v| v.as_l().ok());
        Ok(before
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_s().ok().cloned())
            .collect())
    }

    /// Append a passkey to a user's credential list.
    ///
    /// SECURITY: this is a single atomic `list_append`, not a
    /// read-modify-write. Two registrations completing concurrently used to
    /// race — each read the same list, appended its own credential, and the
    /// later write dropped the earlier one. A lost passkey is a lockout for
    /// whoever enrolled it, and the rewrite also silently dropped any stored
    /// credential that failed to deserialize.
    ///
    /// `attribute_exists(user_id)` keeps the "user is gone" case reporting as
    /// [`DynamoDBError::Internal`], exactly as the previous read-first
    /// implementation did.
    /// Append a passkey to a legacy zero-credential user row only while
    /// `credentials` is still absent or an empty list. Uses two conditional
    /// `UpdateItem`s so DynamoDB never evaluates `size(credentials)` on a
    /// missing attribute (DynamoDB does not short-circuit `OR`).
    pub async fn add_credential_if_empty(
        &self,
        user_id: Uuid,
        credential: Passkey,
    ) -> Result<(), DynamoDBError> {
        let serialized = AttributeValue::S(serde_json::to_string(&credential).map_err(|e| {
            error!("Failed to serialize credential: {}", e);
            DynamoDBError::SerdeJsonError(e)
        })?);

        let absent_condition = format!(
            "{} AND attribute_not_exists(credentials)",
            account::LIVE_ROW
        );
        // An `UpdateItem` carries no idempotency token: when the SDK retries
        // one whose first attempt was applied, the retry's condition fails on
        // the write it made. A row already holding exactly this credential is
        // therefore this call's own write, not a refusal (ArkavoKit#109): a refusal
        // here answers 401 and gives the ticket back.
        let wrote_it = |item: Option<&std::collections::HashMap<String, AttributeValue>>| {
            item.and_then(|item| item.get("credentials"))
                .and_then(|list| list.as_l().ok())
                .is_some_and(|list| list.contains(&serialized))
        };

        match self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .update_expression("SET credentials = :new")
            .condition_expression(absent_condition)
            .return_values_on_condition_check_failure(
                aws_sdk_dynamodb::types::ReturnValuesOnConditionCheckFailure::AllOld,
            )
            .expression_attribute_values(":new", AttributeValue::L(vec![serialized.clone()]))
            .send()
            .await
        {
            Ok(_) => {
                info!(
                    "Successfully added initial credential to empty row for user {}",
                    user_id
                );
                return Ok(());
            }
            Err(SdkError::ServiceError(ref service_error))
                if service_error.err().meta().code() == Some("ConditionalCheckFailedException") =>
            {
                if let aws_sdk_dynamodb::operation::update_item::UpdateItemError::ConditionalCheckFailedException(refused) =
                    service_error.err()
                    && wrote_it(refused.item())
                {
                    info!("Initial credential of {} was already written by this call", user_id);
                    return Ok(());
                }
                // Fall through: `credentials` may exist as an empty list `[]`.
            }
            Err(e) => {
                error!("Failed to set initial credential: {:?}", e);
                return Err(DynamoDBError::SdkError(e.to_string()));
            }
        }

        let empty_list_condition = format!(
            "{} AND attribute_type(credentials, :list_type) AND size(credentials) = :zero",
            account::LIVE_ROW
        );

        match self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .update_expression("SET credentials = :new")
            .condition_expression(empty_list_condition)
            .return_values_on_condition_check_failure(
                aws_sdk_dynamodb::types::ReturnValuesOnConditionCheckFailure::AllOld,
            )
            .expression_attribute_values(":new", AttributeValue::L(vec![serialized.clone()]))
            .expression_attribute_values(":list_type", AttributeValue::S("L".to_string()))
            .expression_attribute_values(":zero", AttributeValue::N("0".to_string()))
            .send()
            .await
        {
            Ok(_) => {
                info!(
                    "Successfully added initial credential to empty row for user {}",
                    user_id
                );
                Ok(())
            }
            Err(e) => {
                if let SdkError::ServiceError(ref service_error) = e
                    && service_error.err().meta().code() == Some("ConditionalCheckFailedException")
                {
                    if let aws_sdk_dynamodb::operation::update_item::UpdateItemError::ConditionalCheckFailedException(refused) =
                        service_error.err()
                        && wrote_it(refused.item())
                    {
                        info!("Initial credential of {} was already written by this call", user_id);
                        return Ok(());
                    }
                    warn!(
                        "add_credential_if_empty rejected for {}: row missing, deleted, or non-empty",
                        user_id
                    );
                    return Err(DynamoDBError::ConditionalConflict);
                }
                error!("Failed to append initial credential: {:?}", e);
                Err(DynamoDBError::SdkError(e.to_string()))
            }
        }
    }

    pub async fn add_credential(
        &self,
        user_id: Uuid,
        credential: Passkey,
    ) -> Result<(), DynamoDBError> {
        info!(
            "Adding credential to DynamoDB table: {}",
            self.credentials_table
        );
        info!(
            "Adding credential with ID: {:?} for user: {}",
            credential.cred_id(),
            user_id
        );

        let serialized = AttributeValue::S(serde_json::to_string(&credential).map_err(|e| {
            error!("Failed to serialize credential: {}", e);
            DynamoDBError::SerdeJsonError(e)
        })?);

        match self
            .client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .update_expression(
                "SET credentials = list_append(if_not_exists(credentials, :empty), :new)",
            )
            // Not on a deleted account's tombstone: a ceremony begun before
            // the deletion must not enroll a passkey on it (#88).
            .condition_expression(account::LIVE_ROW)
            .expression_attribute_values(":empty", AttributeValue::L(vec![]))
            .expression_attribute_values(":new", AttributeValue::L(vec![serialized]))
            .send()
            .await
        {
            Ok(_) => {
                info!("Successfully appended credential for user {}", user_id);
                Ok(())
            }
            Err(e) => {
                if let SdkError::ServiceError(ref service_error) = e {
                    let code = service_error.err().meta().code();
                    if code == Some("ConditionalCheckFailedException") {
                        error!("User {} not found in database", user_id);
                        return Err(DynamoDBError::Internal(format!(
                            "User {} not found",
                            user_id
                        )));
                    }
                    error!(
                        "DynamoDB service error: code={:?}, message={:?}",
                        code,
                        service_error.err().meta().message()
                    );
                } else {
                    error!("Unknown error type: {:?}", e);
                }
                error!("Failed to append credential: {:?}", e);
                Err(DynamoDBError::SdkError(e.to_string()))
            }
        }
    }

    pub(crate) fn parse_user_credentials(
        item: &std::collections::HashMap<String, AttributeValue>,
        default_entitlements: &[String],
    ) -> Result<UserCredentials, DynamoDBError> {
        let user_id = Uuid::parse_str(
            item.get("user_id")
                .ok_or_else(|| DynamoDBError::Internal("No user_id found".into()))?
                .as_s()
                .map_err(|_| DynamoDBError::Internal("Invalid user_id format".into()))?,
        )?;
        let username = item
            .get("username")
            .ok_or_else(|| DynamoDBError::Internal("No username found".into()))?
            .as_s()
            .map_err(|_| DynamoDBError::Internal("Invalid username format".into()))?
            .to_string();
        let handle = match item.get("handle").and_then(|av| av.as_s().ok()) {
            Some(h) => h.clone(),
            None => handle_for_new_account(&username),
        };
        let credentials = if let Some(creds_av) = item.get("credentials") {
            if let Ok(creds_str) = creds_av.as_s() {
                // Deserialize from JSON string
                serde_json::from_str::<Vec<Passkey>>(creds_str)?
            } else if let Ok(creds_list) = creds_av.as_l() {
                // Deserialize from DynamoDB list
                creds_list
                    .iter()
                    .map(|av| {
                        let cred_str = av.as_s().map_err(|_| {
                            DynamoDBError::Internal("Invalid credential format".into())
                        })?;
                        serde_json::from_str::<Passkey>(cred_str).map_err(|_| {
                            DynamoDBError::Internal("Invalid credential format".into())
                        })
                    })
                    .collect::<Result<Vec<Passkey>, DynamoDBError>>()?
            } else {
                return Err(DynamoDBError::Internal("Invalid credentials format".into()));
            }
        } else {
            Vec::new()
        };
        let did = item
            .get("did")
            .ok_or_else(|| DynamoDBError::Internal("No DID found".into()))?
            .as_s()
            .map_err(|_| DynamoDBError::Internal("Invalid DID format".into()))?
            .to_string();
        let entitlements = match item.get("entitlements") {
            None => default_entitlements.to_vec(),
            Some(av) => match av.as_l() {
                Ok(list) => list
                    .iter()
                    .filter_map(|elem| match elem.as_s() {
                        Ok(s) => Some(s.to_string()),
                        Err(_) => {
                            warn!(
                                "Ignoring non-string entitlement element on credentials row for {}",
                                user_id
                            );
                            None
                        }
                    })
                    .collect(),
                Err(_) => {
                    warn!(
                        "Malformed non-list entitlements attribute on credentials row for {}; treating as empty",
                        user_id
                    );
                    Vec::new()
                }
            },
        };
        // Patreon-namespace entitlements are derived at mint (#91). A
        // stored copy (written before `validate_fqns` refused it) would
        // bypass both lapse and suspension and be delegable, so it is
        // dropped on read — every token, delegation and /entities path
        // reads the list through here.
        let entitlements = strip_derived_only(entitlements, &user_id);
        // Nor may a stored copy of a never-stored attribute (the official
        // value, #191) reach a delegation: the authorize subset check and
        // the agent mint read this list.
        let entitlements = strip_never_stored(entitlements, &user_id);
        Ok(UserCredentials {
            user_id,
            username,
            handle,
            credentials,
            did,
            entitlements,
            apple_linked: item.contains_key(apple_tokens::APPLE_LINKED_AT),
            moderator: moderator::is_moderator_item(item, &user_id),
            publishing: None,
        })
    }

    fn item_to_user_credentials(
        &self,
        item: &std::collections::HashMap<String, AttributeValue>,
    ) -> Result<UserCredentials, DynamoDBError> {
        Self::parse_user_credentials(item, &self.default_entitlements)
    }

    /// Persist the did:webvh append-only log (`did.jsonl`) for a user, as a
    /// `webvh_log` attribute on the credentials row. (A future iteration may
    /// move the log to its own table; the credentials-row attribute is the
    /// current home for the resolution endpoint.)
    #[cfg(test)]
    pub async fn put_webvh_log(&self, user_id: &Uuid, log: &str) -> Result<(), DynamoDBError> {
        self.client
            .update_item()
            .table_name(&self.credentials_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .update_expression("SET webvh_log = :log")
            // Only onto a live account: unconditioned, this upserted a row
            // for any user_id, recreating a deleted account (#88).
            .condition_expression(account::LIVE_ROW)
            .expression_attribute_values(":log", AttributeValue::S(log.to_string()))
            .send()
            .await
            .map_err(|e| agent_state::classify(e, &self.credentials_table))?;
        Ok(())
    }

    /// The did:webvh log of a live account, in one read: `None` when the
    /// account does not exist, was deleted, or has no log.
    pub async fn get_live_webvh_log(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<String>, DynamoDBError> {
        let resp = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .projection_expression("webvh_log, deleted_at")
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| self.map_get_item_err(&self.credentials_table, e))?;
        Ok(resp
            .item()
            .filter(|item| !account::is_tombstone(item))
            .and_then(|item| item.get("webvh_log"))
            .and_then(|v| v.as_s().ok())
            .cloned())
    }

    /// Read a user's persisted did:webvh log, if any.
    pub async fn get_webvh_log(&self, user_id: &Uuid) -> Result<Option<String>, DynamoDBError> {
        let resp = self
            .client
            .get_item()
            .table_name(&self.credentials_table)
            .key("user_id", AttributeValue::S(user_id.to_string()))
            .projection_expression("webvh_log")
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| DynamoDBError::SdkError(e.to_string()))?;
        Ok(resp
            .item()
            .and_then(|i| i.get("webvh_log"))
            .and_then(|v| v.as_s().ok())
            .map(|s| s.to_string()))
    }

    // Device binding methods for App Attest
    /// Write `binding`, only if its key has none (409 upstream otherwise).
    pub async fn create_device_binding(
        &self,
        binding: &crate::device_check::DeviceBinding,
    ) -> Result<(), DynamoDBError> {
        info!(
            "Creating device binding in DynamoDB. Table: {}, Device ID: {}",
            self.device_bindings_table, binding.device_id
        );

        let put = self
            .client
            .put_item()
            .table_name(&self.device_bindings_table)
            .set_item(Some(device_binding_item(binding)));
        // A key is bound once, to one account, and never re-attested (#195,
        // owner decision 2026-12-07): Apple attests a key once, and a re-attest
        // used to reset `counter` to 0, which made assertions captured before
        // it acceptable again. A condition failure returns the stored item, so
        // an SDK retry after this call's own put landed is not a conflict.
        let wrote_it = |item: Option<&std::collections::HashMap<String, AttributeValue>>| {
            item.is_some_and(|item| {
                item.get("user_id").and_then(|v| v.as_s().ok())
                    == Some(&binding.user_id.to_string())
                    && item
                        .get("public_key")
                        .and_then(|v| v.as_b().ok())
                        .map(|b| b.as_ref())
                        == Some(binding.public_key.as_slice())
                    && item.get("app_id").and_then(|v| v.as_s().ok()) == Some(&binding.app_id)
                    && item.get("created_at").and_then(|v| v.as_n().ok())
                        == Some(&binding.created_at.to_string())
            })
        };
        match put
            .condition_expression("attribute_not_exists(device_id)")
            .return_values_on_condition_check_failure(
                aws_sdk_dynamodb::types::ReturnValuesOnConditionCheckFailure::AllOld,
            )
            .send()
            .await
        {
            Ok(_) => {
                info!(
                    "Successfully created device binding for device: {}",
                    binding.device_id
                );
                Ok(())
            }
            Err(err) => match err {
                SdkError::ServiceError(ref service_error) => {
                    if service_error.err().meta().code() == Some("ResourceNotFoundException") {
                        error!("Device bindings table does not exist");
                        return Err(DynamoDBError::TableNotExists("device_bindings".to_string()));
                    }
                    if service_error.err().meta().code() == Some("ConditionalCheckFailedException")
                    {
                        if let aws_sdk_dynamodb::operation::put_item::PutItemError::ConditionalCheckFailedException(refused) =
                            service_error.err()
                            && wrote_it(refused.item())
                        {
                            info!(
                                "Device binding {} was already written by this call",
                                binding.device_id
                            );
                            return Ok(());
                        }
                        warn!(
                            "create_device_binding: {} is already bound — write refused",
                            binding.device_id
                        );
                        return Err(DynamoDBError::DeviceBindingConflict);
                    }
                    error!("Failed to write to device bindings table: {:?}", err);
                    Err(DynamoDBError::SdkError(err.to_string()))
                }
                _ => {
                    error!("Unknown error writing to device bindings table: {:?}", err);
                    Err(DynamoDBError::SdkError(err.to_string()))
                }
            },
        }
    }

    pub async fn get_device_binding(
        &self,
        device_id: &str,
    ) -> Result<Option<crate::device_check::DeviceBinding>, DynamoDBError> {
        info!(
            "Querying for device binding. Table: {}, Device ID: {}",
            self.device_bindings_table, device_id
        );

        let result = match self
            .client
            .get_item()
            .table_name(&self.device_bindings_table)
            .key("device_id", AttributeValue::S(device_id.to_string()))
            // Strongly consistent: an assert can follow its bind by two round
            // trips, and a stale replica answers Device Not Found, which an
            // App Attest client reads as "drop the key". The counter read here
            // is also the expected value of `update_device_counter`'s
            // conditional write, so a stale one fails a genuine assertion
            // (#122).
            .consistent_read(true)
            .send()
            .await
        {
            Ok(result) => result,
            Err(err) => {
                error!("Failed to query device binding {}: {:?}", device_id, err);
                return Err(DynamoDBError::from(err));
            }
        };

        if let Some(item) = result.item {
            match self.item_to_device_binding(&item) {
                Ok(binding) => {
                    info!("Found device binding: {}", device_id);
                    Ok(Some(binding))
                }
                Err(err) => {
                    error!(
                        "Failed to parse device binding data for {}: {:?}",
                        device_id, err
                    );
                    Err(err)
                }
            }
        } else {
            info!("No device binding found: {}", device_id);
            Ok(None)
        }
    }

    /// Advance a binding's counter from `expected_counter` to `new_counter`.
    /// [`DynamoDBError::ConditionalConflict`] when another request moved it
    /// first (a concurrent or replayed assertion), so a caller can refuse it
    /// as a client error.
    pub async fn update_device_counter(
        &self,
        device_id: &str,
        new_counter: u32,
        expected_counter: u32,
    ) -> Result<(), DynamoDBError> {
        info!(
            "Updating device counter. Table: {}, Device ID: {}, New Counter: {} (expected: {})",
            self.device_bindings_table, device_id, new_counter, expected_counter
        );

        let updated_at = chrono::Utc::now().timestamp();

        // Use conditional update to prevent race conditions
        // Only update if the current counter matches the expected value
        match self
            .client
            .update_item()
            .table_name(&self.device_bindings_table)
            .key("device_id", AttributeValue::S(device_id.to_string()))
            .update_expression("SET #counter = :counter, updated_at = :updated_at")
            .condition_expression("#counter = :expected_counter")
            .expression_attribute_names("#counter", "counter")
            .expression_attribute_values(":counter", AttributeValue::N(new_counter.to_string()))
            .expression_attribute_values(
                ":expected_counter",
                AttributeValue::N(expected_counter.to_string()),
            )
            .expression_attribute_values(":updated_at", AttributeValue::N(updated_at.to_string()))
            .send()
            .await
        {
            Ok(_) => {
                info!("Successfully updated counter for device: {}", device_id);
                Ok(())
            }
            Err(err) => {
                match &err {
                    SdkError::ServiceError(service_error)
                        if service_error.err().meta().code()
                            == Some("ConditionalCheckFailedException") =>
                    {
                        warn!(
                            "Counter update race condition detected for device {}: expected {}, but counter was modified",
                            device_id, expected_counter
                        );
                        return Err(DynamoDBError::ConditionalConflict);
                    }
                    _ => {}
                }
                error!("Failed to update device counter: {:?}", err);
                Err(DynamoDBError::SdkError(err.to_string()))
            }
        }
    }

    fn item_to_device_binding(
        &self,
        item: &std::collections::HashMap<String, AttributeValue>,
    ) -> Result<crate::device_check::DeviceBinding, DynamoDBError> {
        let device_id = item
            .get("device_id")
            .ok_or_else(|| DynamoDBError::Internal("No device_id found".into()))?
            .as_s()
            .map_err(|_| DynamoDBError::Internal("Invalid device_id format".into()))?
            .to_string();

        let user_id = Uuid::parse_str(
            item.get("user_id")
                .ok_or_else(|| DynamoDBError::Internal("No user_id found".into()))?
                .as_s()
                .map_err(|_| DynamoDBError::Internal("Invalid user_id format".into()))?,
        )?;

        let public_key = item
            .get("public_key")
            .ok_or_else(|| DynamoDBError::Internal("No public_key found".into()))?
            .as_b()
            .map_err(|_| DynamoDBError::Internal("Invalid public_key format".into()))?
            .as_ref()
            .to_vec();

        let counter = item
            .get("counter")
            .ok_or_else(|| DynamoDBError::Internal("No counter found".into()))?
            .as_n()
            .map_err(|_| DynamoDBError::Internal("Invalid counter format".into()))?
            .parse::<u32>()
            .map_err(|_| DynamoDBError::Internal("Failed to parse counter".into()))?;

        let app_id = item
            .get("app_id")
            .ok_or_else(|| DynamoDBError::Internal("No app_id found".into()))?
            .as_s()
            .map_err(|_| DynamoDBError::Internal("Invalid app_id format".into()))?
            .to_string();

        // Optional, unlike the rest (#114): bindings written before it was
        // stored have none, and refusing them would answer every existing
        // device Device Not Found. A value this build cannot read is treated
        // the same way: the token then carries no `app_env`, which the
        // platform reads as unproven, rather than the device losing its token.
        let app_env = match item.get("app_env") {
            None => None,
            Some(v) => {
                let parsed = v
                    .as_s()
                    .ok()
                    .and_then(|s| crate::device_check::AppEnv::parse(s));
                if parsed.is_none() {
                    warn!(
                        "Unreadable app_env on device binding {}: {:?}",
                        device_id, v
                    );
                }
                parsed
            }
        };

        let created_at = item
            .get("created_at")
            .ok_or_else(|| DynamoDBError::Internal("No created_at found".into()))?
            .as_n()
            .map_err(|_| DynamoDBError::Internal("Invalid created_at format".into()))?
            .parse::<i64>()
            .map_err(|_| DynamoDBError::Internal("Failed to parse created_at".into()))?;

        let updated_at = item
            .get("updated_at")
            .ok_or_else(|| DynamoDBError::Internal("No updated_at found".into()))?
            .as_n()
            .map_err(|_| DynamoDBError::Internal("Invalid updated_at format".into()))?
            .parse::<i64>()
            .map_err(|_| DynamoDBError::Internal("Failed to parse updated_at".into()))?;

        // Optional like `app_env`: absent on every binding written before
        // the key-policy checks. Anything but `true` reads as unverified, and
        // an unreadable category as none, never as an error.
        let key_policy_verified = match item.get("key_policy_verified") {
            None => false,
            Some(AttributeValue::Bool(v)) => *v,
            Some(v) => {
                warn!(
                    "Unreadable key_policy_verified on device binding {}: {:?}",
                    device_id, v
                );
                false
            }
        };
        let validation_category = match item.get("validation_category") {
            None => None,
            Some(v) => {
                let parsed = v.as_n().ok().and_then(|n| n.parse::<u32>().ok());
                if parsed.is_none() {
                    warn!(
                        "Unreadable validation_category on device binding {}: {:?}",
                        device_id, v
                    );
                }
                parsed
            }
        };

        Ok(crate::device_check::DeviceBinding {
            device_id,
            user_id,
            public_key,
            counter,
            app_id,
            app_env,
            key_policy_verified,
            validation_category,
            created_at,
            updated_at,
        })
    }

    // ------------------------------------------------------------------
    // App Attest registration rate limiting
    // ------------------------------------------------------------------

    fn item_to_attest_key_record(
        &self,
        item: &std::collections::HashMap<String, AttributeValue>,
    ) -> Result<AttestKeyRecord, DynamoDBError> {
        let key_id = item
            .get("key_id")
            .ok_or_else(|| DynamoDBError::Internal("No key_id found".into()))?
            .as_s()
            .map_err(|_| DynamoDBError::Internal("Invalid key_id format".into()))?
            .to_string();

        let registrations = item
            .get("registrations")
            .ok_or_else(|| DynamoDBError::Internal("No registrations found".into()))?
            .as_n()
            .map_err(|_| DynamoDBError::Internal("Invalid registrations format".into()))?
            .parse::<u32>()
            .map_err(|_| DynamoDBError::Internal("Failed to parse registrations".into()))?;

        let window_base = item
            .get("window_base")
            .ok_or_else(|| DynamoDBError::Internal("No window_base found".into()))?
            .as_n()
            .map_err(|_| DynamoDBError::Internal("Invalid window_base format".into()))?
            .parse::<u32>()
            .map_err(|_| DynamoDBError::Internal("Failed to parse window_base".into()))?;

        let window_started_at = item
            .get("window_started_at")
            .ok_or_else(|| DynamoDBError::Internal("No window_started_at found".into()))?
            .as_n()
            .map_err(|_| DynamoDBError::Internal("Invalid window_started_at format".into()))?
            .parse::<i64>()
            .map_err(|_| DynamoDBError::Internal("Failed to parse window_started_at".into()))?;

        let first_seen_at = item
            .get("first_seen_at")
            .ok_or_else(|| DynamoDBError::Internal("No first_seen_at found".into()))?
            .as_n()
            .map_err(|_| DynamoDBError::Internal("Invalid first_seen_at format".into()))?
            .parse::<i64>()
            .map_err(|_| DynamoDBError::Internal("Failed to parse first_seen_at".into()))?;

        let last_reg_at = item
            .get("last_reg_at")
            .ok_or_else(|| DynamoDBError::Internal("No last_reg_at found".into()))?
            .as_n()
            .map_err(|_| DynamoDBError::Internal("Invalid last_reg_at format".into()))?
            .parse::<i64>()
            .map_err(|_| DynamoDBError::Internal("Failed to parse last_reg_at".into()))?;

        Ok(AttestKeyRecord {
            key_id,
            registrations,
            window_base,
            window_started_at,
            first_seen_at,
            last_reg_at,
        })
    }

    pub(crate) async fn get_attest_key_record(
        &self,
        key_id: &str,
    ) -> Result<Option<AttestKeyRecord>, DynamoDBError> {
        let result = self
            .client
            .get_item()
            .table_name(&self.device_attest_keys_table)
            .key("key_id", AttributeValue::S(key_id.to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(|err| self.map_get_item_err(&self.device_attest_keys_table, err))?;

        match result.item {
            Some(item) => Ok(Some(self.item_to_attest_key_record(&item)?)),
            None => Ok(None),
        }
    }

    /// Create the rate-limit row for a key seen for the first time. The
    /// condition guards the same race `create_device_binding` guards against
    /// on its own table: two attestations for a brand-new `key_id` arriving
    /// concurrently must not both believe they created (and thus own) the
    /// first slot.
    async fn put_attest_key_record_if_absent(
        &self,
        record: &AttestKeyRecord,
    ) -> Result<(), DynamoDBError> {
        match self
            .client
            .put_item()
            .table_name(&self.device_attest_keys_table)
            .item("key_id", AttributeValue::S(record.key_id.clone()))
            .item(
                "registrations",
                AttributeValue::N(record.registrations.to_string()),
            )
            .item(
                "window_base",
                AttributeValue::N(record.window_base.to_string()),
            )
            .item(
                "window_started_at",
                AttributeValue::N(record.window_started_at.to_string()),
            )
            .item(
                "first_seen_at",
                AttributeValue::N(record.first_seen_at.to_string()),
            )
            .item(
                "last_reg_at",
                AttributeValue::N(record.last_reg_at.to_string()),
            )
            .condition_expression("attribute_not_exists(key_id)")
            .send()
            .await
        {
            Ok(_) => Ok(()),
            Err(err) => {
                if let SdkError::ServiceError(ref service_error) = err {
                    match service_error.err().meta().code() {
                        Some("ConditionalCheckFailedException") => {
                            return Err(DynamoDBError::ConditionalConflict);
                        }
                        Some("ResourceNotFoundException") => {
                            error!(
                                "device_attest_keys table {} does not exist",
                                self.device_attest_keys_table
                            );
                            return Err(DynamoDBError::TableNotExists(
                                self.device_attest_keys_table.clone(),
                            ));
                        }
                        _ => {}
                    }
                }
                error!("Failed to create attest key record: {:?}", err);
                Err(DynamoDBError::SdkError(err.to_string()))
            }
        }
    }

    /// Advance an existing rate-limit row to `next`, conditional on the
    /// `registrations` value it was computed from — the same
    /// read-compute-conditional-write shape as [`Self::update_device_counter`],
    /// so two concurrent attests for the same key cannot both take the last
    /// slot.
    async fn update_attest_key_record(
        &self,
        next: &AttestKeyRecord,
        expected_registrations: u32,
    ) -> Result<(), DynamoDBError> {
        match self
            .client
            .update_item()
            .table_name(&self.device_attest_keys_table)
            .key("key_id", AttributeValue::S(next.key_id.clone()))
            .update_expression(
                "SET registrations = :registrations, window_base = :window_base, \
                 window_started_at = :window_started_at, last_reg_at = :last_reg_at",
            )
            .condition_expression("registrations = :expected_registrations")
            .expression_attribute_values(
                ":registrations",
                AttributeValue::N(next.registrations.to_string()),
            )
            .expression_attribute_values(
                ":window_base",
                AttributeValue::N(next.window_base.to_string()),
            )
            .expression_attribute_values(
                ":window_started_at",
                AttributeValue::N(next.window_started_at.to_string()),
            )
            .expression_attribute_values(
                ":last_reg_at",
                AttributeValue::N(next.last_reg_at.to_string()),
            )
            .expression_attribute_values(
                ":expected_registrations",
                AttributeValue::N(expected_registrations.to_string()),
            )
            .send()
            .await
        {
            Ok(_) => Ok(()),
            Err(err) => {
                if let SdkError::ServiceError(ref service_error) = err {
                    match service_error.err().meta().code() {
                        Some("ConditionalCheckFailedException") => {
                            return Err(DynamoDBError::ConditionalConflict);
                        }
                        Some("ResourceNotFoundException") => {
                            error!(
                                "device_attest_keys table {} does not exist",
                                self.device_attest_keys_table
                            );
                            return Err(DynamoDBError::TableNotExists(
                                self.device_attest_keys_table.clone(),
                            ));
                        }
                        _ => {}
                    }
                }
                error!("Failed to update attest key record: {:?}", err);
                Err(DynamoDBError::SdkError(err.to_string()))
            }
        }
    }

    /// Read-only budget check for the pre-registration preflight.
    ///
    /// Advisory: it takes no slot. The slot is taken by
    /// [`Self::reserve_attest_registration`] at account creation, so a key that
    /// passes here can still be refused there. Its job is to refuse an
    /// exhausted device at attest time rather than after a full WebAuthn
    /// ceremony, and to keep the 429/403 the client already handles on the
    /// preflight response.
    pub async fn check_attest_registration_budget(
        &self,
        key_id: &str,
    ) -> Result<(), DynamoDBError> {
        let now = chrono::Utc::now().timestamp();
        match self.get_attest_key_record(key_id).await? {
            None => Ok(()),
            Some(record) if attest_slot_available(&record, now) => Ok(()),
            Some(record) => Err(attest_refusal_error(&record, now)),
        }
    }

    /// Reserve one registration slot for `key_id`, creating its rate-limit
    /// row on first use.
    ///
    /// Two attempts total: the retry exists only to absorb a lost race
    /// against a concurrent reservation for the *same* key (either the
    /// first-ever create, or the conditional update below) -- a policy
    /// refusal (window or lifetime budget exhausted) returns immediately
    /// without retrying, since re-reading cannot change that answer.
    pub async fn reserve_attest_registration(
        &self,
        key_id: &str,
    ) -> Result<AttestKeyRecord, DynamoDBError> {
        use crate::constants::ATTEST_REG_WINDOW_SECONDS;

        let now = chrono::Utc::now().timestamp();

        for _attempt in 0..2 {
            match self.get_attest_key_record(key_id).await? {
                None => {
                    let record = AttestKeyRecord {
                        key_id: key_id.to_string(),
                        registrations: 1,
                        window_base: 0,
                        window_started_at: now,
                        first_seen_at: now,
                        last_reg_at: now,
                    };
                    match self.put_attest_key_record_if_absent(&record).await {
                        Ok(()) => return Ok(record),
                        Err(DynamoDBError::ConditionalConflict) => continue,
                        Err(e) => return Err(e),
                    }
                }
                Some(record) => {
                    if !attest_slot_available(&record, now) {
                        // attest_refusal_error tells window-exhausted (retry
                        // later) apart from lifetime-capped (never retry) --
                        // see its doc comment and AttestLifetimeCapExceeded.
                        return Err(attest_refusal_error(&record, now));
                    }

                    let rolled_over = now - record.window_started_at >= ATTEST_REG_WINDOW_SECONDS;
                    let next = AttestKeyRecord {
                        key_id: record.key_id.clone(),
                        registrations: record.registrations + 1,
                        window_base: if rolled_over {
                            record.registrations
                        } else {
                            record.window_base
                        },
                        window_started_at: if rolled_over {
                            now
                        } else {
                            record.window_started_at
                        },
                        first_seen_at: record.first_seen_at,
                        last_reg_at: now,
                    };

                    match self
                        .update_attest_key_record(&next, record.registrations)
                        .await
                    {
                        Ok(()) => return Ok(next),
                        Err(DynamoDBError::ConditionalConflict) => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        }

        // Lost the race twice in a row: another attest for this key won
        // both attempts. This is contention, not exhaustion, so a short
        // retry_after is appropriate rather than the window-remainder value
        // used for a genuine policy refusal above.
        Err(DynamoDBError::RateLimited { retry_after: 1 })
    }

    /// Give back the slot [`Self::reserve_attest_registration`] took, when
    /// the registration it was taken for wrote nothing and its ticket goes
    /// back for a retry, which takes a slot again (#193). Conditional on the
    /// count still being the one that reservation set, so a later
    /// reservation is never undone: a lost race keeps the charge.
    pub async fn release_attest_registration(
        &self,
        charged: &AttestKeyRecord,
    ) -> Result<(), DynamoDBError> {
        if charged.registrations == 0 {
            return Ok(());
        }
        let previous = AttestKeyRecord {
            registrations: charged.registrations - 1,
            ..charged.clone()
        };
        match self
            .update_attest_key_record(&previous, charged.registrations)
            .await
        {
            Ok(()) | Err(DynamoDBError::ConditionalConflict) => Ok(()),
            Err(e) => Err(e),
        }
    }

    // ------------------------------------------------------------------
    // Agent delegation (PE → agent NPE)
    // ------------------------------------------------------------------

    /// Get an agent delegation by agent DID. Strongly consistent: authorize,
    /// challenge and token issuance all decide on what it returns.
    pub async fn get_agent_delegation(
        &self,
        agent_did: &str,
    ) -> Result<Option<AgentDelegation>, DynamoDBError> {
        let result = self
            .client
            .get_item()
            .table_name(&self.agent_delegations_table)
            .key("agent_did", AttributeValue::S(agent_did.to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(|err| {
                error!("Failed to query agent delegation {}: {:?}", agent_did, err);
                DynamoDBError::from(err)
            })?;

        match result.item {
            Some(item) => Ok(Some(Self::item_to_agent_delegation(&item)?)),
            None => Ok(None),
        }
    }

    /// List all delegations rooted at a user (GSI `root_user_id-index`).
    pub async fn list_delegations_by_root_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<AgentDelegation>, DynamoDBError> {
        // Paginate: a single query stops at DynamoDB's 1 MB page boundary,
        // which would silently drop delegations from the listing -- a revoked
        // one that never appears is worse than a slow response.
        let mut delegations = Vec::new();
        let mut exclusive_start = None;
        loop {
            let mut query = self
                .client
                .query()
                .table_name(&self.agent_delegations_table)
                .index_name("root_user_id-index")
                .key_condition_expression("root_user_id = :root_user_id")
                .expression_attribute_values(
                    ":root_user_id",
                    AttributeValue::S(user_id.to_string()),
                );
            if let Some(key) = exclusive_start {
                query = query.set_exclusive_start_key(Some(key));
            }
            let result = query.send().await.map_err(|err| {
                error!("Failed to list delegations for user {}: {:?}", user_id, err);
                DynamoDBError::from(err)
            })?;

            for item in result.items.unwrap_or_default() {
                match Self::item_to_agent_delegation(&item) {
                    Ok(d) => delegations.push(d),
                    Err(err) => warn!("Skipping unparseable delegation item: {:?}", err),
                }
            }
            match result.last_evaluated_key {
                Some(k) => exclusive_start = Some(k),
                None => break,
            }
        }
        Ok(delegations)
    }

    /// Count active (non-revoked) delegations rooted at a user.
    pub async fn count_delegations_by_root_user(
        &self,
        user_id: Uuid,
    ) -> Result<u32, DynamoDBError> {
        // Paginate, and count only rows that still hold the quota. `Count`
        // with a filter reports what survived the filter *on the scanned
        // page*, so a single call under-reports once the index spans pages.
        // Expired-but-unrevoked rows are excluded because they are now
        // replaceable by a new authorize; counting them would
        // let dead rows accumulate against MAX_AGENTS_PER_USER forever.
        let now = chrono::Utc::now().timestamp();
        let mut total = 0u32;
        let mut exclusive_start = None;
        loop {
            let mut query = self
                .client
                .query()
                .table_name(&self.agent_delegations_table)
                .index_name("root_user_id-index")
                .key_condition_expression("root_user_id = :root_user_id")
                .filter_expression(
                    "attribute_not_exists(revoked_at) AND (attribute_not_exists(expires_at) OR expires_at >= :now)",
                )
                .expression_attribute_values(
                    ":root_user_id",
                    AttributeValue::S(user_id.to_string()),
                )
                .expression_attribute_values(":now", AttributeValue::N(now.to_string()))
                .select(aws_sdk_dynamodb::types::Select::Count);
            if let Some(key) = exclusive_start {
                query = query.set_exclusive_start_key(Some(key));
            }
            let result = query.send().await.map_err(|err| {
                error!(
                    "Failed to count delegations for user {}: {:?}",
                    user_id, err
                );
                DynamoDBError::from(err)
            })?;
            total = total.saturating_add(result.count as u32);
            match result.last_evaluated_key {
                Some(k) => exclusive_start = Some(k),
                None => break,
            }
        }
        Ok(total)
    }

    /// Revoke one delegation (sets `revoked_at`) and move its
    /// `state_version`, so no write that read the live row can clear the
    /// revocation and keep the version its tokens carry. The cascade uses
    /// this; `DELETE /agents/delegations/{did}` itself goes through the
    /// owner- and version-conditioned `revoke_agent`.
    pub async fn revoke_delegation(&self, agent_did: &str) -> Result<(), DynamoDBError> {
        let revoked_at = chrono::Utc::now().timestamp();
        self.client
            .update_item()
            .table_name(&self.agent_delegations_table)
            .key("agent_did", AttributeValue::S(agent_did.to_string()))
            .condition_expression("attribute_exists(agent_did)")
            .update_expression(
                "SET revoked_at = :revoked_at, \
                 state_version = if_not_exists(state_version, :zero) + :one",
            )
            .expression_attribute_values(":revoked_at", AttributeValue::N(revoked_at.to_string()))
            .expression_attribute_values(":zero", AttributeValue::N("0".into()))
            .expression_attribute_values(":one", AttributeValue::N("1".into()))
            .send()
            .await
            .map_err(|err| agent_state::classify(err, &self.agent_delegations_table))?;
        info!("Revoked delegation for: {}", agent_did);
        Ok(())
    }

    /// Cascade: revoke every active delegation of `root_user_id` whose chain
    /// contains `did`.
    ///
    /// A delegation chained under `did` has the same root user, so this reads
    /// that user's rows from `root_user_id-index` and never scans the table.
    /// Paginated, so a large account cannot silently drop descendants.
    /// Agent→agent is out of v1 scope (`chain` is empty for depth-0 rows), so
    /// today this revokes nothing.
    pub async fn revoke_delegations_with_chain(
        &self,
        root_user_id: &Uuid,
        did: &str,
    ) -> Result<u32, DynamoDBError> {
        let mut exclusive_start = None;
        let mut revoked = 0u32;
        loop {
            let result = self
                .client
                .query()
                .table_name(&self.agent_delegations_table)
                .index_name("root_user_id-index")
                .key_condition_expression("root_user_id = :root")
                .filter_expression("contains(#chain, :did) AND attribute_not_exists(revoked_at)")
                .expression_attribute_names("#chain", "chain")
                .expression_attribute_values(":root", AttributeValue::S(root_user_id.to_string()))
                .expression_attribute_values(":did", AttributeValue::S(did.to_string()))
                .set_exclusive_start_key(exclusive_start)
                .send()
                .await
                .map_err(|err| {
                    error!("Failed to query delegations for a chain cascade: {err:?}");
                    DynamoDBError::from(err)
                })?;

            for item in result.items.unwrap_or_default() {
                if let Some(agent_did_av) = item.get("agent_did")
                    && let Ok(agent_did) = agent_did_av.as_s()
                {
                    match self.revoke_delegation(agent_did).await {
                        Ok(()) => revoked += 1,
                        Err(DynamoDBError::ConditionalConflict) => {}
                        Err(err) => {
                            error!("Cascade revoke failed for {}: {:?}", agent_did, err);
                            return Err(err);
                        }
                    }
                }
            }
            match result.last_evaluated_key {
                Some(k) => exclusive_start = Some(k),
                None => break,
            }
        }
        Ok(revoked)
    }

    /// Store a pending challenge on the delegation row (replaces any prior one),
    /// only while the identity may be issued a token at `issued_at`: stored
    /// `eligible` with `appraised_until` after it, not revoked, and not past
    /// `expires_at` (live through it, as `agent::is_live` says). A
    /// quarantine, revocation, expiry or lapsed appraisal that lands after
    /// the caller's read therefore stores no challenge. `ConditionalConflict`
    /// when the row is missing or not issuable.
    pub async fn put_agent_challenge(
        &self,
        agent_did: &str,
        challenge: &str,
        nonce: &str,
        issued_at: i64,
    ) -> Result<(), DynamoDBError> {
        // Last writer wins. Refusing to replace an unexpired challenge made
        // GET /agents/challenge -- which needs no credential -- a denial of
        // service: anyone who knows the agent's did:key (it is in the pairing
        // QR) could re-request once a minute and keep the real agent on 409
        // forever. It also stranded a legitimate agent for the rest of the
        // TTL whenever a token response was lost. Overwriting costs nothing:
        // challenges are single-use, high-entropy, and taken atomically, so a
        // racing writer can only make the honest client ask again.
        let result = self
            .client
            .update_item()
            .table_name(&self.agent_delegations_table)
            .key("agent_did", AttributeValue::S(agent_did.to_string()))
            .condition_expression(
                "#st = :eligible AND appraised_until > :t \
                 AND attribute_not_exists(revoked_at) \
                 AND (attribute_not_exists(expires_at) OR expires_at >= :t)",
            )
            .update_expression("SET challenge = :c, challenge_nonce = :n, challenge_issued_at = :t")
            .expression_attribute_names("#st", "state")
            .expression_attribute_values(
                ":eligible",
                AttributeValue::S(AgentState::Eligible.as_str().to_string()),
            )
            .expression_attribute_values(":c", AttributeValue::S(challenge.to_string()))
            .expression_attribute_values(":n", AttributeValue::S(nonce.to_string()))
            .expression_attribute_values(":t", AttributeValue::N(issued_at.to_string()))
            .send()
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(err) => {
                if let SdkError::ServiceError(ref se) = err
                    && se.err().meta().code() == Some("ConditionalCheckFailedException")
                {
                    return Err(DynamoDBError::ConditionalConflict);
                }
                error!(
                    "Failed to store agent challenge for {}: {:?}",
                    agent_did, err
                );
                Err(DynamoDBError::SdkError(err.to_string()))
            }
        }
    }

    /// Plant a pending challenge on a row as given, unconditionally: tests
    /// use it to reach `/agents/token` for rows the challenge endpoint
    /// would refuse.
    #[cfg(test)]
    pub async fn plant_agent_challenge(
        &self,
        agent_did: &str,
        challenge: &str,
        nonce: &str,
        issued_at: i64,
    ) -> Result<(), DynamoDBError> {
        self.client
            .update_item()
            .table_name(&self.agent_delegations_table)
            .key("agent_did", AttributeValue::S(agent_did.to_string()))
            .update_expression("SET challenge = :c, challenge_nonce = :n, challenge_issued_at = :t")
            .expression_attribute_values(":c", AttributeValue::S(challenge.to_string()))
            .expression_attribute_values(":n", AttributeValue::S(nonce.to_string()))
            .expression_attribute_values(":t", AttributeValue::N(issued_at.to_string()))
            .send()
            .await
            .map_err(|e| DynamoDBError::SdkError(e.to_string()))?;
        Ok(())
    }

    /// Atomically take the pending challenge if `(challenge, nonce)` match.
    ///
    /// Returns `Ok(None)` when nothing matched (unknown DID, no pending
    /// challenge, or mismatch) — the caller treats all of those as a failed
    /// proof. A matched challenge is removed so it can never be replayed.
    pub async fn take_agent_challenge(
        &self,
        agent_did: &str,
        challenge: &str,
        nonce: &str,
    ) -> Result<Option<TakenChallenge>, DynamoDBError> {
        let result = self
            .client
            .update_item()
            .table_name(&self.agent_delegations_table)
            .key("agent_did", AttributeValue::S(agent_did.to_string()))
            .condition_expression("challenge = :c AND challenge_nonce = :n")
            .update_expression("REMOVE challenge, challenge_nonce, challenge_issued_at")
            .expression_attribute_values(":c", AttributeValue::S(challenge.to_string()))
            .expression_attribute_values(":n", AttributeValue::S(nonce.to_string()))
            .return_values(aws_sdk_dynamodb::types::ReturnValue::AllOld)
            .send()
            .await;

        match result {
            Ok(out) => {
                let issued_at = out
                    .attributes
                    .as_ref()
                    .and_then(|a| a.get("challenge_issued_at"))
                    .and_then(|av| av.as_n().ok())
                    .and_then(|n| n.parse::<i64>().ok())
                    .ok_or_else(|| {
                        DynamoDBError::Internal("challenge_issued_at missing on take".into())
                    })?;
                Ok(Some(TakenChallenge { issued_at }))
            }
            Err(err) => {
                if let SdkError::ServiceError(ref service_error) = err
                    && service_error.err().meta().code() == Some("ConditionalCheckFailedException")
                {
                    return Ok(None);
                }
                error!(
                    "Failed to take agent challenge for {}: {:?}",
                    agent_did, err
                );
                Err(DynamoDBError::SdkError(err.to_string()))
            }
        }
    }

    fn item_to_agent_delegation(
        item: &std::collections::HashMap<String, AttributeValue>,
    ) -> Result<AgentDelegation, DynamoDBError> {
        fn req_s(
            item: &std::collections::HashMap<String, AttributeValue>,
            key: &str,
        ) -> Result<String, DynamoDBError> {
            item.get(key)
                .ok_or_else(|| DynamoDBError::Internal(format!("No {} found", key)))?
                .as_s()
                .map(|s| s.to_string())
                .map_err(|_| DynamoDBError::Internal(format!("Invalid {} format", key)))
        }
        fn req_n<T: std::str::FromStr>(
            item: &std::collections::HashMap<String, AttributeValue>,
            key: &str,
        ) -> Result<T, DynamoDBError> {
            item.get(key)
                .ok_or_else(|| DynamoDBError::Internal(format!("No {} found", key)))?
                .as_n()
                .map_err(|_| DynamoDBError::Internal(format!("Invalid {} format", key)))?
                .parse::<T>()
                .map_err(|_| DynamoDBError::Internal(format!("Failed to parse {}", key)))
        }
        fn opt_n(
            item: &std::collections::HashMap<String, AttributeValue>,
            key: &str,
        ) -> Result<Option<i64>, DynamoDBError> {
            match item.get(key) {
                None => Ok(None),
                Some(av) => av
                    .as_n()
                    .map_err(|_| DynamoDBError::Internal(format!("Invalid {} format", key)))?
                    .parse::<i64>()
                    .map(Some)
                    .map_err(|_| DynamoDBError::Internal(format!("Failed to parse {}", key))),
            }
        }
        fn list_s(
            item: &std::collections::HashMap<String, AttributeValue>,
            key: &str,
        ) -> Result<Vec<String>, DynamoDBError> {
            Ok(item
                .get(key)
                .ok_or_else(|| DynamoDBError::Internal(format!("No {} found", key)))?
                .as_l()
                .map_err(|_| DynamoDBError::Internal(format!("Invalid {} format", key)))?
                .iter()
                .filter_map(|av| av.as_s().ok().map(|s| s.to_string()))
                .collect())
        }

        Ok(AgentDelegation {
            agent_did: req_s(item, "agent_did")?,
            delegator_type: req_s(item, "delegator_type")?,
            delegator_id: req_s(item, "delegator_id")?,
            delegator_username: item
                .get("delegator_username")
                .and_then(|av| av.as_s().ok())
                .map(|s| s.to_string()),
            entitlements: list_s(item, "entitlements")?,
            name: req_s(item, "name")?,
            depth: req_n(item, "depth")?,
            root_user_id: Uuid::parse_str(&req_s(item, "root_user_id")?)?,
            chain: list_s(item, "chain")?,
            created_at: req_n(item, "created_at")?,
            expires_at: opt_n(item, "expires_at")?,
            revoked_at: opt_n(item, "revoked_at")?,
            short_lived: item
                .get("short_lived")
                .and_then(|av| av.as_bool().ok())
                .copied()
                .unwrap_or(false),
            swarm: item
                .get("swarm")
                .and_then(|av| av.as_s().ok())
                .cloned()
                .unwrap_or_default(),
            trust: agent_state::trust_from_item(item)?,
        })
    }
}

/// `patreon_tokens` attributes holding a creator link's owned campaign tiers.
const OWNED_TIER_IDS: &str = "campaign_tier_ids";
const OWNED_TIER_SLUGS: &str = "campaign_tier_slugs";
/// The ladder and the campaign's name, for the entity view (and its creator
/// fallback) only.
const OWNED_TIER_LADDER: &str = "campaign_tiers";
const OWNED_CAMPAIGN_NAME: &str = "campaign_name";
/// Set when Patreon refused the link's refresh token and its sealed tokens
/// were removed (`forget_patreon_tokens`). A new link's whole-row put drops it.
pub(crate) const RELINK_REQUIRED_AT: &str = "relink_required_at";

fn string_list(values: &[String]) -> AttributeValue {
    AttributeValue::L(values.iter().cloned().map(AttributeValue::S).collect())
}

fn ladder_list(tiers: &[crate::cwt::OwnedTier]) -> AttributeValue {
    AttributeValue::L(
        tiers
            .iter()
            .map(|t| {
                let mut m = std::collections::HashMap::from([(
                    "id".to_string(),
                    AttributeValue::S(t.id.clone()),
                )]);
                if let Some(v) = &t.title {
                    m.insert("title".into(), AttributeValue::S(v.clone()));
                }
                if let Some(v) = t.amount_cents {
                    m.insert("amount_cents".into(), AttributeValue::N(v.to_string()));
                }
                if let Some(v) = t.published {
                    m.insert("published".into(), AttributeValue::Bool(v));
                }
                AttributeValue::M(m)
            })
            .collect(),
    )
}

/// A stored ladder. Absent (rows written before it) or malformed reads as
/// empty, like the tier lists: the next successful tier fetch rewrites it.
fn read_owned_ladder(
    item: &std::collections::HashMap<String, AttributeValue>,
) -> Vec<crate::cwt::OwnedTier> {
    let Some(v) = item.get(OWNED_TIER_LADDER) else {
        return Vec::new();
    };
    let parsed: Option<Vec<crate::cwt::OwnedTier>> = v.as_l().ok().and_then(|l| {
        l.iter()
            .map(|e| {
                let m = e.as_m().ok()?;
                Some(crate::cwt::OwnedTier {
                    id: m.get("id")?.as_s().ok()?.clone(),
                    title: m.get("title").and_then(|v| v.as_s().ok()).cloned(),
                    amount_cents: m
                        .get("amount_cents")
                        .and_then(|v| v.as_n().ok())
                        .and_then(|n| n.parse().ok()),
                    published: m.get("published").and_then(|v| v.as_bool().ok()).copied(),
                })
            })
            .collect()
    });
    parsed.unwrap_or_else(|| {
        warn!(
            "Malformed patreon field {}; reading it as empty",
            OWNED_TIER_LADDER
        );
        Vec::new()
    })
}

/// A stored owned-tier list. Absent (rows written before #99) reads as empty,
/// and so does a malformed one: failing the read would cost the link its
/// memberships too, while the next successful tier fetch rewrites it.
fn read_owned_tier_list(
    item: &std::collections::HashMap<String, AttributeValue>,
    key: &str,
) -> Vec<String> {
    let Some(v) = item.get(key) else {
        return Vec::new();
    };
    let parsed: Option<Vec<String>> = v.as_l().ok().and_then(|l| {
        l.iter()
            .map(|e| e.as_s().ok().map(|s| s.to_string()))
            .collect()
    });
    parsed.unwrap_or_else(|| {
        warn!("Malformed patreon field {}; reading it as empty", key);
        Vec::new()
    })
}

fn item_to_patreon_link(
    item: &std::collections::HashMap<String, AttributeValue>,
) -> Result<crate::patreon::PatreonLink, DynamoDBError> {
    fn read_string(
        item: &std::collections::HashMap<String, AttributeValue>,
        key: &str,
    ) -> Result<String, DynamoDBError> {
        item.get(key)
            .ok_or_else(|| DynamoDBError::Internal(format!("Missing patreon field {}", key)))?
            .as_s()
            .map_err(|_| DynamoDBError::Internal(format!("Invalid patreon field {}", key)))
            .map(|s| s.to_string())
    }
    fn read_bytes(
        item: &std::collections::HashMap<String, AttributeValue>,
        key: &str,
    ) -> Result<Vec<u8>, DynamoDBError> {
        item.get(key)
            .ok_or_else(|| DynamoDBError::Internal(format!("Missing patreon field {}", key)))?
            .as_b()
            .map_err(|_| DynamoDBError::Internal(format!("Invalid patreon field {}", key)))
            .map(|b| b.as_ref().to_vec())
    }
    fn read_i64(
        item: &std::collections::HashMap<String, AttributeValue>,
        key: &str,
    ) -> Result<i64, DynamoDBError> {
        item.get(key)
            .ok_or_else(|| DynamoDBError::Internal(format!("Missing patreon field {}", key)))?
            .as_n()
            .map_err(|_| DynamoDBError::Internal(format!("Invalid patreon field {}", key)))?
            .parse::<i64>()
            .map_err(|_| DynamoDBError::Internal(format!("Unparseable number for {}", key)))
    }

    let user_id = Uuid::parse_str(&read_string(item, "user_id")?)?;
    let role = read_string(item, "role")?;
    // Rows written before multi-client support have no client_id; an empty
    // string defers to PatreonOAuthConfig::client_by_id's single-client
    // fallback rather than failing the read.
    let client_id = item
        .get("client_id")
        .and_then(|v| v.as_s().ok())
        .map(|s| s.to_string())
        .unwrap_or_default();
    let patreon_user_id = read_string(item, "patreon_user_id")?;
    let scopes = read_string(item, "scopes")?;
    // A refused link holds no tokens: read them as empty, never as an error,
    // so the link still reads (and yields nothing) until a new link.
    let relink_required_at = match item.get(RELINK_REQUIRED_AT) {
        None => None,
        Some(_) => Some(read_i64(item, RELINK_REQUIRED_AT)?),
    };
    let token_bytes = |key: &str| match relink_required_at {
        Some(_) => Ok(Vec::new()),
        None => read_bytes(item, key),
    };
    let access_token_ct = token_bytes("access_token_ct")?;
    let access_token_nonce = token_bytes("access_token_nonce")?;
    let refresh_token_ct = token_bytes("refresh_token_ct")?;
    let refresh_token_nonce = token_bytes("refresh_token_nonce")?;
    let wrapped_dek = token_bytes("wrapped_dek")?;
    let token_expires_at = match relink_required_at {
        Some(_) => 0,
        None => read_i64(item, "token_expires_at")?,
    };
    let linked_at = read_i64(item, "linked_at")?;
    let last_verified_at = match item.get("last_verified_at") {
        None => None,
        Some(v) => Some(
            v.as_n()
                .map_err(|_| DynamoDBError::Internal("patreon_tokens last_verified_at not N".into()))?
                .parse::<i64>()
                .map_err(|_| DynamoDBError::Internal("patreon_tokens last_verified_at invalid".into()))?,
        ),
    };
    let campaign_id = item
        .get("campaign_id")
        .and_then(|v| v.as_s().ok())
        .map(|s| s.to_string());
    let owned_tiers = crate::cwt::OwnedCampaignTiers {
        ids: read_owned_tier_list(item, OWNED_TIER_IDS),
        slugs: read_owned_tier_list(item, OWNED_TIER_SLUGS),
        name: item
            .get(OWNED_CAMPAIGN_NAME)
            .and_then(|v| v.as_s().ok())
            .cloned(),
        ladder: read_owned_ladder(item),
    };

    Ok(crate::patreon::PatreonLink {
        user_id,
        role,
        client_id,
        patreon_user_id,
        campaign_id,
        scopes,
        access_token_ct,
        access_token_nonce,
        refresh_token_ct,
        refresh_token_nonce,
        wrapped_dek,
        token_expires_at,
        linked_at,
        last_verified_at,
        owned_tiers,
        relink_required_at,
    })
}

/// Remove never-stored entitlements ([`crate::constants::is_never_stored`])
/// from an account's stored list, logging when the row actually held one.
/// Only for the `credentials` row: a delegation row keeps the market
/// entitlements every account holds.
pub(crate) fn strip_never_stored(list: Vec<String>, owner: &dyn std::fmt::Display) -> Vec<String> {
    use crate::constants::is_never_stored;
    if !list.iter().any(|e| is_never_stored(e)) {
        return list;
    }
    warn!(
        "Stored entitlements for {owner} contain never-stored values; ignoring the stored copies"
    );
    list.into_iter().filter(|e| !is_never_stored(e)).collect()
}

/// Remove derived-only entitlements from a stored list, logging when a row
/// actually held one.
pub(crate) fn strip_derived_only(list: Vec<String>, owner: &dyn std::fmt::Display) -> Vec<String> {
    use crate::constants::is_derived_only;
    if !list.iter().any(|e| is_derived_only(e)) {
        return list;
    }
    warn!(
        "Stored entitlements for {} contain derived-only ({} or {}) values; ignoring the stored copies",
        owner,
        crate::constants::PATREON_ENTITLEMENT_NAMESPACE,
        crate::constants::CREATOR_ATTRIBUTE
    );
    list.into_iter().filter(|e| !is_derived_only(e)).collect()
}

/// Privacy-preserving subject masker used by `link_identity` logs.
///
/// Returns the first 8 *characters* of an opaque IdP subject (Apple `sub`,
/// future Google `sub`, etc.) so log lines can be correlated end-to-end
/// without disclosing the full pseudonymous identifier. `char_indices` is
/// used so multi-byte UTF-8 subjects do not panic on a mid-codepoint slice.
fn log_subject_prefix(subject: &str) -> &str {
    match subject.char_indices().nth(8) {
        Some((byte_idx, _)) => &subject[..byte_idx],
        None => subject,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn test_did_format_validation() {
        // Valid DIDs
        assert!("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".starts_with("did:key:"));
        assert!("did:key:abc123".starts_with("did:key:"));

        // Invalid DIDs
        assert!(!"did:web:example.com".starts_with("did:key:"));
        assert!(!"invalid".starts_with("did:key:"));
        assert!(!"".starts_with("did:key:"));
    }

    #[test]
    fn test_username_validation() {
        // Empty username should be rejected
        let empty = "";
        let alice = "alice";
        let user123 = "user123";
        assert!(empty.is_empty());
        assert!(!alice.is_empty());
        assert!(!user123.is_empty());
    }

    #[test]
    fn test_handle_format() {
        let username = "alice";
        let expected_handle = format!("{}.arkavo.social", username);
        assert_eq!(expected_handle, "alice.arkavo.social");
    }

    #[test]
    fn test_error_conversions() {
        // Test UUID error
        let uuid_err = Uuid::parse_str("not-a-uuid").unwrap_err();
        let db_err: DynamoDBError = uuid_err.into();
        assert!(matches!(db_err, DynamoDBError::UuidError(_)));

        // Test JSON error
        let json_err = serde_json::from_str::<UserCredentials>("invalid").unwrap_err();
        let db_err: DynamoDBError = json_err.into();
        assert!(matches!(db_err, DynamoDBError::SerdeJsonError(_)));
    }

    #[test]
    fn a_new_account_is_issued_its_lowercased_username_handle() {
        assert_eq!(handle_for_new_account("Alice"), "alice.arkavo.social");
    }

    #[test]
    fn a_row_without_a_handle_reads_as_its_username_handle() {
        let mut item = std::collections::HashMap::new();
        item.insert(
            "user_id".into(),
            AttributeValue::S(Uuid::new_v4().to_string()),
        );
        item.insert("username".into(), AttributeValue::S("alice".into()));
        item.insert("did".into(), AttributeValue::S("did:key:z6Mkx".into()));
        let user = DynamoDBStore::parse_user_credentials(&item, &[]).unwrap();
        assert_eq!(user.handle, "alice.arkavo.social");

        // A stored handle wins over the username: the username may change.
        item.insert("username".into(), AttributeValue::S("alicia".into()));
        item.insert(
            "handle".into(),
            AttributeValue::S("alice.arkavo.social".into()),
        );
        let user = DynamoDBStore::parse_user_credentials(&item, &[]).unwrap();
        assert_eq!(user.handle, "alice.arkavo.social");
    }

    #[test]
    fn test_user_credentials_structure() {
        let user = UserCredentials {
            user_id: Uuid::new_v4(),
            username: "testuser".to_string(),
            handle: format!("{}.arkavo.social", "testuser"),
            credentials: vec![],
            did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string(),
            entitlements: crate::constants::DEFAULT_USER_ENTITLEMENTS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            apple_linked: false,
            moderator: false,
            publishing: None,
        };

        assert_eq!(user.username, "testuser");
        assert!(user.credentials.is_empty());
        assert!(user.did.starts_with("did:key:"));
    }

    #[test]
    fn test_user_credentials_json_roundtrip() {
        let original = UserCredentials {
            user_id: Uuid::new_v4(),
            username: "alice".to_string(),
            handle: format!("{}.arkavo.social", "alice"),
            credentials: vec![],
            did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string(),
            entitlements: crate::constants::DEFAULT_USER_ENTITLEMENTS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            apple_linked: false,
            moderator: false,
            publishing: None,
        };

        // Serialize to JSON
        let json = serde_json::to_string(&original).unwrap();

        // Deserialize back
        let deserialized: UserCredentials = serde_json::from_str(&json).unwrap();

        assert_eq!(original.user_id, deserialized.user_id);
        assert_eq!(original.username, deserialized.username);
        assert_eq!(original.did, deserialized.did);
        assert_eq!(original.credentials.len(), deserialized.credentials.len());
    }

    #[test]
    fn test_dynamodb_error_messages() {
        let errors = vec![
            DynamoDBError::Internal("test".to_string()),
            DynamoDBError::TableNotExists("credentials".to_string()),
            DynamoDBError::CredentialError("not found".to_string()),
            DynamoDBError::InvalidDID("bad format".to_string()),
            DynamoDBError::SdkError("aws error".to_string()),
            DynamoDBError::LinkConflict,
        ];

        for error in errors {
            let msg = error.to_string();
            assert!(!msg.is_empty());
        }
    }

    #[test]
    fn test_link_conflict_error() {
        let error = DynamoDBError::LinkConflict;
        assert_eq!(
            error.to_string(),
            "Identity already linked to a different user"
        );
    }

    #[test]
    fn test_table_not_exists_error() {
        let error = DynamoDBError::TableNotExists("credentials".to_string());
        assert_eq!(error.to_string(), "Table does not exist: credentials");
    }

    #[test]
    fn test_invalid_did_error() {
        let error = DynamoDBError::InvalidDID("DID must start with 'did:key:'".to_string());
        assert!(error.to_string().contains("did:key:"));
    }

    #[test]
    fn test_log_subject_prefix_caps_at_eight_chars() {
        assert_eq!(log_subject_prefix("001234.abcdef.ghijkl"), "001234.a");
        assert_eq!(log_subject_prefix("short"), "short");
        assert_eq!(log_subject_prefix(""), "");
    }

    #[test]
    fn test_log_subject_prefix_handles_multibyte_utf8() {
        // Regression guard: byte-slicing would panic mid-codepoint here.
        let sub = "αβγδεζηθι";
        let prefix = log_subject_prefix(sub);
        assert_eq!(prefix, "αβγδεζηθ");
        assert_eq!(prefix.chars().count(), 8);
    }

    #[test]
    fn user_credentials_entitlements_default_when_attribute_missing() {
        use aws_sdk_dynamodb::types::AttributeValue;
        let mut item = std::collections::HashMap::new();
        item.insert(
            "user_id".to_string(),
            AttributeValue::S(Uuid::nil().to_string()),
        );
        item.insert("username".to_string(), AttributeValue::S("alice".into()));
        item.insert(
            "did".to_string(),
            AttributeValue::S("did:key:z6Mkabc".into()),
        );
        let defaults: Vec<String> = crate::constants::DEFAULT_USER_ENTITLEMENTS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let parsed = DynamoDBStore::parse_user_credentials(&item, &defaults).unwrap();
        assert_eq!(parsed.entitlements, defaults);
    }

    #[test]
    fn user_credentials_entitlements_parsed_from_list() {
        use aws_sdk_dynamodb::types::AttributeValue;
        let mut item = std::collections::HashMap::new();
        item.insert(
            "user_id".to_string(),
            AttributeValue::S(Uuid::nil().to_string()),
        );
        item.insert("username".to_string(), AttributeValue::S("alice".into()));
        item.insert(
            "did".to_string(),
            AttributeValue::S("did:key:z6Mkabc".into()),
        );
        item.insert(
            "entitlements".to_string(),
            AttributeValue::L(vec![AttributeValue::S(
                "https://arkavo.ai/attr/action/value/read".into(),
            )]),
        );
        let parsed = DynamoDBStore::parse_user_credentials(&item, &[]).unwrap();
        assert_eq!(
            parsed.entitlements,
            vec!["https://arkavo.ai/attr/action/value/read".to_string()]
        );
    }

    // ---- DynamoDB Local integration tests ----
    //
    // Skipped unless AWS_ENDPOINT_URL_DYNAMODB points at a DynamoDB Local (or
    // equivalent) instance with the tables from
    // `scripts/dynamodb-local-tables.sh` created. Same gating style as
    // `tests/agent_flow.rs`: absent endpoint => the test returns early rather
    // than failing, so `cargo test` stays green without Docker.
    pub(crate) fn local_store() -> Option<DynamoDBStore> {
        local_store_with_credentials_table("credentials")
    }

    /// [`local_store`] whose credentials table is `credentials_table`: a
    /// name with no table makes every write to it fail as a storage fault.
    pub(crate) fn local_store_with_credentials_table(
        credentials_table: &str,
    ) -> Option<DynamoDBStore> {
        // Deliberately NOT `AWS_ENDPOINT_URL_DYNAMODB`: a test elsewhere in this
        // binary sets that to a dead `http://127.0.0.1:1` to exercise failure
        // handling, and the whole suite shares one process environment. This
        // dedicated variable mirrors `AUTHNZ_TEST_BASE_URL` in
        // `tests/agent_flow.rs` and nothing else touches it.
        let endpoint = std::env::var("AUTHNZ_TEST_DYNAMODB_ENDPOINT").ok()?;
        Some(store_at(endpoint, credentials_table))
    }

    /// [`local_store`] behind a proxy that applies every write and loses the
    /// reply: the caller gets a 500. Reads are answered.
    pub(crate) async fn local_store_losing_write_replies() -> Option<DynamoDBStore> {
        use axum::http::{HeaderMap, StatusCode};
        let endpoint = std::env::var("AUTHNZ_TEST_DYNAMODB_ENDPOINT").ok()?;
        let http = crate::pq_tls::http_client_builder().build().unwrap();
        let forward = move |headers: HeaderMap, body: axum::body::Bytes| {
            let mut request = http.post(&endpoint).body(body);
            for (name, value) in &headers {
                if name != "host" && name != "content-length" {
                    request = request.header(name, value);
                }
            }
            async move {
                let reply = request.send().await.unwrap();
                let read = headers["x-amz-target"]
                    .to_str()
                    .unwrap()
                    .ends_with(".GetItem");
                let status = if read {
                    reply.status()
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                let body = if read {
                    reply.bytes().await.unwrap()
                } else {
                    Default::default()
                };
                (status, body)
            }
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback(forward);
        tokio::spawn(async move { axum::serve(listener, app).await });
        Some(store_at(format!("http://{address}"), "credentials"))
    }

    fn store_at(endpoint: String, credentials_table: &str) -> DynamoDBStore {
        // Credentials and region are pinned, NOT read from the environment:
        // other tests in this process mutate AWS_* vars, and DynamoDB Local
        // keys its table namespace off them. These must match
        // `scripts/dynamodb-local-tables.sh`, which creates the tables.
        let conf = aws_sdk_dynamodb::config::Builder::new()
            .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
            .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                "local",
                "local",
                None,
                None,
                "authnz-tests",
            ))
            .endpoint_url(endpoint)
            .build();
        DynamoDBStore::with_client(
            Client::from_conf(conf),
            credentials_table.into(),
            "handles".into(),
            "device_bindings".into(),
            "identity_links".into(),
            "patreon_tokens".into(),
            "agent_delegations".into(),
            "device_attest_keys".into(),
            "guardians".into(),
            vec!["https://arkavo.ai/attr/tdf/value/decrypt".to_string()],
        )
    }

    #[tokio::test]
    async fn get_identity_link_returns_the_linked_user() {
        let Some(store) = local_store() else {
            return;
        };
        let user_id = Uuid::new_v4();
        let subject = format!("sub-{}", Uuid::new_v4());

        store
            .link_identity(user_id, "google", &subject)
            .await
            .expect("link write should succeed");

        let resolved = store
            .get_identity_link("google", &subject)
            .await
            .expect("link read should succeed");
        assert_eq!(resolved, Some(user_id));
    }

    #[tokio::test]
    async fn get_identity_link_is_absent_for_an_unlinked_subject() {
        let Some(store) = local_store() else {
            return;
        };
        let resolved = store
            .get_identity_link("google", &format!("never-linked-{}", Uuid::new_v4()))
            .await
            .expect("link read should succeed");
        assert_eq!(resolved, None);
    }

    #[tokio::test]
    async fn get_identity_link_does_not_confuse_providers() {
        let Some(store) = local_store() else {
            return;
        };
        let user_id = Uuid::new_v4();
        let subject = format!("shared-{}", Uuid::new_v4());
        store
            .link_identity(user_id, "google", &subject)
            .await
            .expect("link write should succeed");

        // Same subject string under a different provider is a different link.
        assert_eq!(
            store.get_identity_link("apple", &subject).await.unwrap(),
            None
        );
    }

    fn creator_patreon_link(user_id: Uuid, campaign_id: &str) -> crate::patreon::PatreonLink {
        crate::patreon::PatreonLink {
            user_id,
            role: "creator".into(),
            client_id: "c".into(),
            patreon_user_id: "p-1".into(),
            campaign_id: Some(campaign_id.into()),
            scopes: "identity campaigns".into(),
            access_token_ct: vec![1],
            access_token_nonce: vec![2],
            refresh_token_ct: vec![3],
            refresh_token_nonce: vec![4],
            wrapped_dek: vec![5],
            token_expires_at: 10,
            linked_at: 1,
            last_verified_at: None,
            owned_tiers: Default::default(),
            relink_required_at: None,
        }
    }

    #[tokio::test]
    async fn ownership_stores_only_on_the_same_link_and_survives_a_rotation() {
        let Some(store) = local_store() else {
            return;
        };
        let user_id = Uuid::new_v4();
        let tiers = crate::cwt::OwnedCampaignTiers {
            ids: vec!["10".into(), "11".into()],
            slugs: vec!["free".into()],
            name: Some("Arkavo".into()),
            ladder: vec![
                crate::cwt::OwnedTier {
                    id: "10".into(),
                    title: Some("Free".into()),
                    amount_cents: Some(0),
                    published: Some(true),
                },
                crate::cwt::OwnedTier {
                    id: "11".into(),
                    title: None,
                    amount_cents: None,
                    published: None,
                },
            ],
        };
        // No row: nothing is created.
        assert!(
            !store
                .put_patreon_ownership(user_id, "p-1", 1, Some("42"), &tiers, None)
                .await
                .unwrap()
        );
        assert!(store.get_patreon_link(user_id).await.unwrap().is_none());

        // A consumer link whose account turns out to own campaign 42.
        let link = crate::patreon::PatreonLink {
            role: "consumer".into(),
            campaign_id: None,
            ..creator_patreon_link(user_id, "unused")
        };
        store.put_patreon_link(&link).await.unwrap();
        // Another link generation (a re-link raced this write): refused.
        for (pid, la) in [("p-2", 1), ("p-1", 2)] {
            assert!(
                !store
                    .put_patreon_ownership(user_id, pid, la, Some("42"), &tiers, None)
                    .await
                    .unwrap()
            );
        }
        assert!(
            store
                .put_patreon_ownership(user_id, "p-1", 1, Some("42"), &tiers, None)
                .await
                .unwrap()
        );
        let stored = store.get_patreon_link(user_id).await.unwrap().unwrap();
        assert_eq!(stored.role, "creator");
        assert_eq!(stored.campaign_id.as_deref(), Some("42"));
        assert_eq!(stored.owned_tiers, tiers);

        // A token rotation rewrites the row from the link it read.
        assert!(store.put_rotated_patreon_link(&stored, None).await.unwrap());
        let rotated = store.get_patreon_link(user_id).await.unwrap().unwrap();
        assert_eq!(rotated.owned_tiers, tiers);
        assert_eq!(rotated.campaign_id.as_deref(), Some("42"));

        // A read that brought no name removes the stored one.
        let unnamed = crate::cwt::OwnedCampaignTiers {
            name: None,
            ..tiers.clone()
        };
        assert!(
            store
                .put_patreon_ownership(user_id, "p-1", 1, Some("42"), &unnamed, None)
                .await
                .unwrap()
        );
        let stored = store.get_patreon_link(user_id).await.unwrap().unwrap();
        assert_eq!(stored.owned_tiers, unnamed);

        // Patreon now says it owns none: back to a consumer row.
        assert!(
            store
                .put_patreon_ownership(user_id, "p-1", 1, None, &Default::default(), None)
                .await
                .unwrap()
        );
        let gone = store.get_patreon_link(user_id).await.unwrap().unwrap();
        assert_eq!(gone.role, "consumer");
        assert_eq!(gone.campaign_id, None);
        assert_eq!(gone.owned_tiers, Default::default());
    }

    #[test]
    fn rate_limited_error_carries_a_retry_after() {
        let e = DynamoDBError::RateLimited { retry_after: 3600 };
        assert_eq!(e.to_string(), "Rate limited; retry after 3600s");
    }

    #[test]
    fn window_rolls_over_after_the_configured_period() {
        use crate::constants::{ATTEST_REG_PER_WINDOW, ATTEST_REG_WINDOW_SECONDS};
        let now = 1_800_000_000i64;

        // Window still open and exhausted -> refuse.
        let exhausted = AttestKeyRecord {
            key_id: "k".into(),
            registrations: ATTEST_REG_PER_WINDOW,
            window_base: 0,
            window_started_at: now - 10,
            first_seen_at: now - 10,
            last_reg_at: now - 10,
        };
        assert!(!attest_slot_available(&exhausted, now));

        // Same counts, but the window has rolled over -> allow.
        let rolled = AttestKeyRecord {
            window_started_at: now - ATTEST_REG_WINDOW_SECONDS - 1,
            ..exhausted.clone()
        };
        assert!(attest_slot_available(&rolled, now));
    }

    #[test]
    fn lifetime_cap_is_absolute() {
        use crate::constants::ATTEST_REG_LIFETIME_CAP;
        let now = 1_800_000_000i64;
        let maxed = AttestKeyRecord {
            key_id: "k".into(),
            registrations: ATTEST_REG_LIFETIME_CAP,
            window_base: 0,
            window_started_at: now - 10_000_000,
            first_seen_at: now - 10_000_000,
            last_reg_at: now - 10_000_000,
        };
        assert!(
            !attest_slot_available(&maxed, now),
            "the lifetime cap must hold even with a long-expired window"
        );
    }

    #[test]
    fn lifetime_cap_refusal_does_not_say_retry_now() {
        // Regression for a review finding: the window-remainder formula
        // (window_started_at + WINDOW - now) evaluates to 0 for a key whose
        // window rolled over long ago, which is exactly the shape of a
        // lifetime-capped key. That must never surface as `RateLimited { 0
        // }` -- a caller (Task 5's HTTP layer) needs to be able to tell "try
        // again shortly" apart from "this key_id is permanently spent"
        // without re-reading the record.
        use crate::constants::ATTEST_REG_LIFETIME_CAP;
        let now = 1_800_000_000i64;
        let maxed = AttestKeyRecord {
            key_id: "k".into(),
            registrations: ATTEST_REG_LIFETIME_CAP,
            window_base: 0,
            window_started_at: now - 10_000_000,
            first_seen_at: now - 10_000_000,
            last_reg_at: now - 10_000_000,
        };
        match attest_refusal_error(&maxed, now) {
            DynamoDBError::AttestLifetimeCapExceeded => {}
            other => panic!("expected AttestLifetimeCapExceeded, got {other:?}"),
        }
    }

    #[test]
    fn malformed_row_with_window_base_above_registrations_refuses() {
        // The write paths never produce this, but the row comes from DynamoDB.
        // A hand-edited or partially-written one must fail closed, not wrap the
        // u32 subtraction (huge count) and not saturate to zero (fresh budget).
        let now = 1_800_000_000i64;
        let corrupt = AttestKeyRecord {
            key_id: "k".into(),
            registrations: 1,
            window_base: 9,
            window_started_at: now - 10,
            first_seen_at: now - 10,
            last_reg_at: now - 10,
        };
        assert!(!attest_slot_available(&corrupt, now));
    }

    #[test]
    fn window_refusal_reports_the_remaining_window_as_retry_after() {
        use crate::constants::{ATTEST_REG_PER_WINDOW, ATTEST_REG_WINDOW_SECONDS};
        let now = 1_800_000_000i64;
        let exhausted = AttestKeyRecord {
            key_id: "k".into(),
            registrations: ATTEST_REG_PER_WINDOW,
            window_base: 0,
            window_started_at: now - 10,
            first_seen_at: now - 10,
            last_reg_at: now - 10,
        };
        match attest_refusal_error(&exhausted, now) {
            DynamoDBError::RateLimited { retry_after } => {
                assert_eq!(retry_after, ATTEST_REG_WINDOW_SECONDS - 10);
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
    }
}
