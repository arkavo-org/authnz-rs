//! Creator-publishing entitlement (#91) through the real mint paths and the
//! suspension endpoints, against DynamoDB Local. Every test returns early
//! unless `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set. The pure qualification
//! rules are unit-tested in `publishing.rs`, which needs no database.
//!
//! Bin-local for the same reason as `agent_plane_tests.rs`: `AppState` is not
//! in the lib.

use crate::AppState;
use crate::constants::ENTITLEMENT_CREATOR_PUBLISH;
use crate::cwt::{ArkavoClaims, ArkavoPatreon, ArkavoPatreonMembership};
use crate::db::{DynamoDBStore, PublishingSuspension, SuspensionSet};
use crate::oidc::AuthenticatedUser;
use crate::patreon::{PatreonClient, PatreonOAuthConfig, PatreonState, TokenSealer};
use crate::publishing::PublisherConfig;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Extension, Router};
use chrono::Utc;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

pub(crate) const ARKAVO_CAMPAIGN: &str = "arkavo-campaign";
pub(crate) const PUBLISH_TIER: &str = "tier-publisher";
/// Allowlisted on `MODERATION_CLIENT_IDS` by `test_helpers`.
const MODERATION_CLIENT: &str = "moderation";

pub(crate) fn publisher_cfg() -> PublisherConfig {
    PublisherConfig::parse(Some(ARKAVO_CAMPAIGN), Some(PUBLISH_TIER)).unwrap()
}

/// A fresh snapshot naming an active, qualifying membership of Arkavo's
/// campaign.
pub(crate) fn qualifying_snapshot(role: &str) -> ArkavoPatreon {
    let now = Utc::now().timestamp();
    ArkavoPatreon {
        role: role.into(),
        patreon_user_id: "p-pub".into(),
        campaign_id: (role == "creator").then(|| "creators-own-campaign".into()),
        memberships: vec![ArkavoPatreonMembership {
            creator_sub: None,
            campaign_name: Some("Arkavo".into()),
            campaign_id: ARKAVO_CAMPAIGN.into(),
            patron_status: Some("active_patron".into()),
            tier_ids: vec![PUBLISH_TIER.into()],
            tier_slugs: vec!["publisher".into()],
        }],
        owned_tiers: Default::default(),
        verified_at: now,
        cache_expires_at: now + 300,
    }
}

/// An enabled Patreon state (configured client, plaintext sealer) whose
/// membership cache — the in-memory fallback, Redis being unconnected —
/// already holds `snap` for `user_id`, so a mint reads it without any
/// Patreon or `patreon_tokens` call.
pub(crate) async fn patreon_with(user_id: Uuid, snap: &ArkavoPatreon) -> PatreonState {
    let redis =
        fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
    let state = PatreonState::new(
        Some(PatreonOAuthConfig {
            clients: vec![PatreonClient {
                client_id: "c".into(),
                client_secret: "s".into(),
                redirect_uris: vec!["https://x/cb".into()],
            }],
        }),
        Some(TokenSealer::Plaintext),
        redis,
    );
    state.cache.put(user_id, snap).await;
    state
}

pub(crate) struct Fixture {
    pub state: AppState,
    pub store: Arc<DynamoDBStore>,
    pub patreon: PatreonState,
    pub user_id: Uuid,
    pub stored: Vec<String>,
}

impl Fixture {
    /// A fresh user, the feature configured, and a qualifying snapshot cached.
    pub async fn new() -> Option<Self> {
        let store = Arc::new(crate::db::tests::local_store()?);
        let mut state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        state.publisher = Arc::new(Some(publisher_cfg()));
        let user = store
            .create_user(
                &format!("pub-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6Mkpublishing",
            )
            .await
            .unwrap();
        let patreon = patreon_with(user.user_id, &qualifying_snapshot("creator")).await;
        Some(Self {
            state,
            store,
            patreon,
            user_id: user.user_id,
            stored: user.entitlements,
        })
    }

    pub fn webauthn_user(&self) -> AuthenticatedUser {
        AuthenticatedUser::webauthn(self.user_id, self.stored.clone())
    }

    pub async fn claims(&self) -> crate::cwt::ArkavoUserClaims {
        crate::oidc::arkavo_user_claims(&self.state, &self.patreon, &self.webauthn_user()).await
    }

    /// The builder's `derived_entitlements` without the account's own
    /// creator value (#117), which every account holds whatever its
    /// publishing state. Asserts that value is there.
    pub async fn derived(&self) -> Vec<String> {
        without_own_creator(&self.claims().await, self.user_id)
    }

    pub async fn suspend(&self) {
        let out = self
            .store
            .set_publishing_suspension(
                &self.user_id,
                &PublishingSuspension {
                    reason: "test".into(),
                    report_id: None,
                    suspended_by: "client:moderation".into(),
                    suspended_at: Utc::now().timestamp(),
                },
            )
            .await
            .unwrap();
        assert_eq!(out, SuspensionSet::Created);
    }
}

pub(crate) fn decode(token: &str) -> ArkavoClaims {
    use coset::CborSerializable;
    let raw = crate::cwt::decode_from_header(token).unwrap();
    let inner = crate::cwt::strip_cwt_tag(&raw).unwrap();
    let sign1 = coset::CoseSign1::from_slice(inner).unwrap();
    crate::cwt::claims_from_cbor(sign1.payload.as_ref().unwrap()).unwrap()
}

pub(crate) fn has_publish(claims: &ArkavoClaims) -> bool {
    claims
        .custom
        .arkavo_entitlements
        .as_ref()
        .is_some_and(|e| e.iter().any(|x| x == ENTITLEMENT_CREATOR_PUBLISH))
}

/// `without_own_creator(&user, f.user_id)` without `user_id`'s own creator value (#117),
/// asserting it is present exactly once.
fn without_own_creator(user: &crate::cwt::ArkavoUserClaims, user_id: Uuid) -> Vec<String> {
    let own = crate::constants::creator_entitlement(&user_id);
    let mut derived = user.derived_entitlements.clone();
    assert_eq!(
        derived.iter().filter(|e| **e == own).count(),
        1,
        "every account holds its own creator value"
    );
    derived.retain(|e| *e != own);
    derived
}

#[tokio::test]
async fn qualifying_creator_gets_publish_on_auth_access_and_devicecheck_not_registration() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let user = f.claims().await;
    assert_eq!(
        without_own_creator(&user, f.user_id),
        vec![ENTITLEMENT_CREATOR_PUBLISH.to_string()]
    );
    // The stored list is untouched; the derived one rides alongside it.
    assert_eq!(user.entitlements, f.stored);
    assert!(
        !user
            .entitlements
            .contains(&ENTITLEMENT_CREATOR_PUBLISH.to_string())
    );
    // The creator's own campaign claim is kept alongside its memberships.
    let snap = user.patreon.as_ref().expect("snapshot");
    assert_eq!(snap.campaign_id.as_deref(), Some("creators-own-campaign"));

    // Passkey auth CWT.
    let auth = decode(
        &crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
            .await
            .unwrap(),
    );
    assert!(has_publish(&auth), "auth CWT must carry it");

    // OIDC access token.
    let access = decode(
        &crate::oidc::mint_access_token(
            &f.state,
            &format!("arkavo:{}", f.user_id),
            "opentdf",
            Some(crate::oidc::AccessTokenExtras {
                idp: "webauthn".into(),
                arkavo_user: Some(user.clone()),
                ..Default::default()
            }),
            None,
        )
        .await
        .unwrap(),
    );
    assert!(has_publish(&access), "access token must carry it");

    // DeviceCheck assertion CWT.
    let scalar = p256::FieldBytes::from([0x77u8; 32]);
    let secret = p256::SecretKey::from_bytes(&scalar).unwrap();
    let vk = *p256::ecdsa::SigningKey::from(&secret).verifying_key();
    let now = Utc::now().timestamp();
    let binding = crate::device_check::DeviceBinding {
        device_id: "device-pub".into(),
        user_id: f.user_id,
        public_key: {
            use p256::pkcs8::EncodePublicKey;
            vk.to_public_key_der().unwrap().as_bytes().to_vec()
        },
        counter: 1,
        app_id: "app".into(),
        app_env: Some(crate::device_check::AppEnv::Production),
        key_policy_verified: false,
        validation_category: None,
        created_at: now,
        updated_at: now,
    };
    let dc = decode(
        &crate::device_check::mint_assertion_token(&f.state, &binding, Some(&user), now)
            .await
            .unwrap(),
    );
    assert!(has_publish(&dc), "DeviceCheck CWT must carry it");

    // ~99-year registration token: never.
    let cnf = crate::cwt::cnf_from_ed25519(&[5u8; 32], b"kid");
    let reg = decode(
        &crate::authn::mint_registration_token(&f.state, &f.user_id, Some(&user), None, cnf)
            .await
            .unwrap(),
    );
    assert!(!has_publish(&reg), "registration token must not carry it");
    assert_eq!(reg.custom.arkavo_entitlements, Some(f.stored.clone()));

    // Never stored, so never delegable to agents (/entities derives it live).
    let stored = f.store.get_user_entitlements(&f.user_id).await.unwrap();
    assert!(!stored.contains(&ENTITLEMENT_CREATOR_PUBLISH.to_string()));
}

#[tokio::test]
async fn suspension_withholds_publish_until_lifted() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    f.suspend().await;
    let user = f.claims().await;
    assert!(
        without_own_creator(&user, f.user_id).is_empty(),
        "suspended ⇒ none"
    );
    // Membership is still reported; only the derived entitlement is withheld.
    assert!(user.patreon.is_some());
    let auth = decode(
        &crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
            .await
            .unwrap(),
    );
    assert!(!has_publish(&auth));

    f.store
        .lift_publishing_suspension(&f.user_id)
        .await
        .unwrap();
    assert_eq!(
        f.derived().await,
        vec![ENTITLEMENT_CREATOR_PUBLISH.to_string()]
    );
}

/// The owner of Arkavo's campaign (no membership: Patreon does not let it
/// pledge to itself) publishes through the real mint path, and a suspension
/// still withholds it.
#[tokio::test]
async fn the_publisher_campaign_owner_publishes_unless_suspended() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    let mut owner = qualifying_snapshot("creator");
    owner.campaign_id = Some(ARKAVO_CAMPAIGN.into());
    owner.memberships.clear();
    f.patreon = patreon_with(f.user_id, &owner).await;

    let user = f.claims().await;
    assert_eq!(
        without_own_creator(&user, f.user_id),
        vec![ENTITLEMENT_CREATOR_PUBLISH.to_string()]
    );
    let auth = decode(
        &crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
            .await
            .unwrap(),
    );
    assert!(has_publish(&auth), "auth CWT must carry it");

    f.suspend().await;
    assert!(f.derived().await.is_empty(), "suspended ⇒ none");
}

#[tokio::test]
async fn feature_unset_or_non_qualifying_membership_grants_nothing() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    f.state.publisher = Arc::new(None);
    assert!(f.derived().await.is_empty());

    f.state.publisher = Arc::new(Some(publisher_cfg()));
    let mut lapsed = qualifying_snapshot("consumer");
    lapsed.memberships[0].patron_status = Some("declined_patron".into());
    f.patreon = patreon_with(f.user_id, &lapsed).await;
    assert!(f.derived().await.is_empty());

    // A consumer link qualifies exactly like a creator link.
    f.patreon = patreon_with(f.user_id, &qualifying_snapshot("consumer")).await;
    assert_eq!(f.derived().await.len(), 1);

    // No Patreon state at all (unlinked / disabled).
    f.patreon = PatreonState::new(
        None,
        None,
        fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None),
    );
    assert!(f.derived().await.is_empty());
}

// ---- App Store Creator Membership ----

mod app_store_source {
    use super::*;
    use crate::app_store::{AppStoreConfig, Environment};
    use crate::db::{AppStoreRecord, GraceUpdate, StateOutcome};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PRODUCT: &str = "com.arkavo.ArkavoCreator.membership.monthly";

    fn publish_count(derived: &[String]) -> usize {
        derived
            .iter()
            .filter(|e| *e == ENTITLEMENT_CREATOR_PUBLISH)
            .count()
    }

    /// A fresh user with the App Store feature configured and Patreon off
    /// (no publisher config, no snapshot).
    async fn app_store_only() -> Option<Fixture> {
        let mut f = Fixture::new().await?;
        f.state.publisher = Arc::new(None);
        f.state.app_store = Arc::new(Some(AppStoreConfig::for_tests(Vec::new())));
        f.patreon = PatreonState::new(
            None,
            None,
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None),
        );
        Some(f)
    }

    fn record(otid: &str, env: Environment, expires_at: i64, signed: i64) -> AppStoreRecord {
        AppStoreRecord {
            original_transaction_id: otid.into(),
            transaction_id: Some(otid.into()),
            product_id: PRODUCT.into(),
            environment: env,
            purchase_at: None,
            expires_at,
            grace_expires_at: None,
            revoked_at: None,
            last_signed_at: signed,
            will_renew: None,
        }
    }

    async fn put(f: &Fixture, rec: &AppStoreRecord, grace: GraceUpdate) {
        let out = f
            .store
            .put_app_store_state(&f.user_id, rec, grace)
            .await
            .unwrap();
        assert_eq!(out, StateOutcome::Applied);
    }

    fn unique_otid() -> String {
        Uuid::new_v4().as_u128().to_string()
    }

    #[tokio::test]
    async fn app_store_only_member_gets_publish_without_patreon_config_or_snapshot() {
        let Some(f) = app_store_only().await else {
            return;
        };
        let now = Utc::now().timestamp();
        // Nothing bound yet.
        assert!(f.derived().await.is_empty());

        put(
            &f,
            &record(&unique_otid(), Environment::Production, now + 3600, now),
            GraceUpdate::Keep,
        )
        .await;
        let user = f.claims().await;
        assert!(user.patreon.is_none());
        assert_eq!(
            without_own_creator(&user, f.user_id),
            vec![ENTITLEMENT_CREATOR_PUBLISH.to_string()]
        );
        // Derived, never stored.
        assert_eq!(user.entitlements, f.stored);
        assert!(
            !f.store
                .get_user_entitlements(&f.user_id)
                .await
                .unwrap()
                .contains(&ENTITLEMENT_CREATOR_PUBLISH.to_string())
        );
        let auth = decode(
            &crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
                .await
                .unwrap(),
        );
        assert!(has_publish(&auth));
    }

    #[tokio::test]
    async fn expired_membership_grants_nothing() {
        let Some(f) = app_store_only().await else {
            return;
        };
        let now = Utc::now().timestamp();
        put(
            &f,
            &record(
                &unique_otid(),
                Environment::Production,
                now - 10,
                now - 2_592_000,
            ),
            GraceUpdate::Keep,
        )
        .await;
        assert!(f.derived().await.is_empty());
    }

    #[tokio::test]
    async fn grace_period_still_grants() {
        let Some(f) = app_store_only().await else {
            return;
        };
        let now = Utc::now().timestamp();
        put(
            &f,
            &record(
                &unique_otid(),
                Environment::Production,
                now - 10,
                now - 2_592_000,
            ),
            GraceUpdate::Set(Some(now + 3600)),
        )
        .await;
        assert_eq!(
            f.derived().await,
            vec![ENTITLEMENT_CREATOR_PUBLISH.to_string()]
        );
    }

    /// Review Focus 4: a refund ends the entitlement at the very next mint,
    /// although `expires_at` is still in the future.
    #[tokio::test]
    async fn refunded_membership_grants_nothing_at_next_mint() {
        let Some(f) = app_store_only().await else {
            return;
        };
        let now = Utc::now().timestamp();
        let otid = unique_otid();
        let mut rec = record(&otid, Environment::Production, now + 3600, now - 100);
        put(&f, &rec, GraceUpdate::Keep).await;
        assert_eq!(f.derived().await.len(), 1);

        rec.revoked_at = Some(now);
        rec.last_signed_at = now;
        put(&f, &rec, GraceUpdate::Keep).await;
        assert!(f.derived().await.is_empty());
    }

    #[tokio::test]
    async fn suspended_app_store_member_grants_nothing() {
        let Some(f) = app_store_only().await else {
            return;
        };
        let now = Utc::now().timestamp();
        put(
            &f,
            &record(&unique_otid(), Environment::Production, now + 3600, now),
            GraceUpdate::Keep,
        )
        .await;
        f.suspend().await;
        assert!(f.derived().await.is_empty());
        f.store
            .lift_publishing_suspension(&f.user_id)
            .await
            .unwrap();
        assert_eq!(f.derived().await.len(), 1);
    }

    #[tokio::test]
    async fn patreon_and_app_store_member_gets_one_fqn() {
        let Some(mut f) = Fixture::new().await else {
            return;
        };
        f.state.app_store = Arc::new(Some(AppStoreConfig::for_tests(Vec::new())));
        let now = Utc::now().timestamp();
        put(
            &f,
            &record(&unique_otid(), Environment::Production, now + 3600, now),
            GraceUpdate::Keep,
        )
        .await;
        assert_eq!(publish_count(&f.derived().await), 1);

        // Patreon alone still grants once, with the App Store feature on and
        // nothing bound to the account.
        let g = Fixture::new().await.unwrap();
        let mut state = g.state.clone();
        state.app_store = f.state.app_store.clone();
        let derived = crate::publishing::derived_entitlements(
            &state,
            Some(g.user_id),
            Some(&qualifying_snapshot("consumer")),
        )
        .await;
        assert_eq!(derived, vec![ENTITLEMENT_CREATOR_PUBLISH.to_string()]);
    }

    #[tokio::test]
    async fn sandbox_record_ignored_when_only_production_configured() {
        let Some(mut f) = app_store_only().await else {
            return;
        };
        let now = Utc::now().timestamp();
        put(
            &f,
            &record(&unique_otid(), Environment::Sandbox, now + 3600, now),
            GraceUpdate::Keep,
        )
        .await;
        // Sandbox is accepted by default (owner decision).
        assert_eq!(f.derived().await.len(), 1);

        let mut cfg = AppStoreConfig::for_tests(Vec::new());
        cfg.apps[0].environments = [Environment::Production].into_iter().collect();
        f.state.app_store = Arc::new(Some(cfg));
        assert!(f.derived().await.is_empty());
    }

    #[tokio::test]
    async fn state_read_error_fails_closed() {
        let Some(mut f) = Fixture::new().await else {
            return;
        };
        f.state.app_store = Arc::new(Some(AppStoreConfig::for_tests(Vec::new())));
        let now = Utc::now().timestamp();
        put(
            &f,
            &record(&unique_otid(), Environment::Production, now + 3600, now),
            GraceUpdate::Keep,
        )
        .await;
        // Both sources would grant, and the read of the row fails.
        assert_eq!(f.derived().await.len(), 1);
        f.state.db_store = Arc::new(
            f.store
                .with_credentials_table(format!("missing-credentials-{}", Uuid::new_v4().simple())),
        );
        assert!(f.derived().await.is_empty());
    }

    /// A mint reads the account row once: what decides the derived
    /// entitlements comes with it, and decides them as a second read would.
    #[tokio::test]
    async fn a_mint_reads_the_account_row_once() {
        let Some(mut f) = Fixture::new().await else {
            return;
        };
        let now = Utc::now().timestamp();
        put(
            &f,
            &record(&unique_otid(), Environment::Production, now + 3600, now),
            GraceUpdate::Keep,
        )
        .await;
        let reads = Arc::new(AtomicUsize::new(0));
        f.state.db_store = Arc::new(f.store.counting_get_items(reads.clone()));
        f.state.app_store = Arc::new(Some(AppStoreConfig::for_tests(Vec::new())));
        f.state.publisher = Arc::new(None);
        let person = async || {
            let row = f.state.db_store.get_user_for_mint(&f.user_id).await;
            AuthenticatedUser::person(&row.unwrap().unwrap())
        };

        let user = person().await;
        let claims = crate::oidc::arkavo_user_claims(&f.state, &f.patreon, &user).await;
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(claims, f.claims().await);
        let publish = crate::constants::ENTITLEMENT_CREATOR_PUBLISH;
        assert!(claims.derived_entitlements.iter().any(|e| e == publish));

        // The registration token's claims decide nothing derived.
        reads.store(0, Ordering::SeqCst);
        let stored =
            crate::oidc::registration_user_claims(&f.state, &f.patreon, &f.webauthn_user()).await;
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert_eq!(stored, claims.stored_only());

        // A suspension is in the same row.
        f.suspend().await;
        let user = person().await;
        let claims = crate::oidc::arkavo_user_claims(&f.state, &f.patreon, &user).await;
        assert_eq!(claims, f.claims().await);
        assert!(!claims.derived_entitlements.iter().any(|e| e == publish));

        // What the row held is never stored with a code.
        assert!(user.publishing.is_some());
        let stored = serde_json::to_string(&user).unwrap();
        assert!(!stored.contains("suspension"), "{stored}");
    }

    #[tokio::test]
    async fn neither_source_configured_does_no_read() {
        let Some(mut f) = Fixture::new().await else {
            return;
        };
        let now = Utc::now().timestamp();
        // A record that would be active if the feature were on.
        put(
            &f,
            &record(&unique_otid(), Environment::Production, now + 3600, now),
            GraceUpdate::Keep,
        )
        .await;
        let reads = Arc::new(AtomicUsize::new(0));
        f.state.db_store = Arc::new(f.store.counting_get_items(reads.clone()));
        let snap = qualifying_snapshot("consumer");

        // Neither Patreon publishing, the App Store nor approvals configured.
        f.state.publisher = Arc::new(None);
        f.state.app_store = Arc::new(None);
        let approvers = std::mem::take(&mut f.state.publishing_approval_client_ids);
        let derived =
            crate::publishing::derived_entitlements(&f.state, Some(f.user_id), Some(&snap)).await;
        assert!(derived.is_empty());
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // Approvals on: an approval could grant, so the row is read.
        f.state.publishing_approval_client_ids = approvers;
        let derived =
            crate::publishing::derived_entitlements(&f.state, Some(f.user_id), Some(&snap)).await;
        assert!(derived.is_empty());
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        reads.store(0, Ordering::SeqCst);
        f.state.publishing_approval_client_ids = Arc::default();

        // Patreon configured but the membership does not qualify, App Store off.
        f.state.publisher = Arc::new(Some(publisher_cfg()));
        let mut lapsed = snap.clone();
        lapsed.memberships[0].patron_status = Some("declined_patron".into());
        let derived =
            crate::publishing::derived_entitlements(&f.state, Some(f.user_id), Some(&lapsed)).await;
        assert!(derived.is_empty());
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // A service account has no user id: no read even with the feature on.
        f.state.app_store = Arc::new(Some(AppStoreConfig::for_tests(Vec::new())));
        let derived = crate::publishing::derived_entitlements(&f.state, None, None).await;
        assert!(derived.is_empty());
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // With a source that can grant, exactly one read replaces the old
        // suspension read.
        let derived =
            crate::publishing::derived_entitlements(&f.state, Some(f.user_id), Some(&snap)).await;
        assert_eq!(derived.len(), 1);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        f.state.publisher = Arc::new(None);
        let derived =
            crate::publishing::derived_entitlements(&f.state, Some(f.user_id), None).await;
        assert_eq!(derived.len(), 1);
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }
}

// ---- Admin endpoint ----

fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/admin/users/:id/publishing-suspension",
            get(crate::publishing::get_publishing_suspension)
                .put(crate::publishing::put_publishing_suspension)
                .delete(crate::publishing::delete_publishing_suspension),
        )
        .layer(Extension(state))
}

fn service_token(state: &AppState, client: &str) -> String {
    let claims = ArkavoClaims::auth(&state.issuer, &format!("client:{client}"), 1, None)
        .with_arkavo_roles(vec!["service-account".into()]);
    crate::cwt::encode_for_header(
        &crate::cwt::mint(&claims, &state.cwt_signing_key, &state.cwt_kid).unwrap(),
    )
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

fn req(method: &str, user: Uuid, token: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(format!("/admin/users/{user}/publishing-suspension"));
    if let Some(t) = token {
        b = b.header("X-Auth-Token", t);
    }
    match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

#[tokio::test]
async fn suspension_endpoint_auth_set_lift_and_audit_fields() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let app = router(f.state.clone());
    let body = json!({"reason": "upheld report", "reportId": "rpt-42"});
    let moderator = service_token(&f.state, MODERATION_CLIENT);

    // No token ⇒ 401; a service client off the allowlist (even an admin) ⇒ 403;
    // a user's passkey CWT ⇒ 403.
    let (s, _) = send(&app, req("PUT", f.user_id, None, Some(body.clone()))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let admin = service_token(&f.state, "it");
    let (s, _) = send(
        &app,
        req("PUT", f.user_id, Some(&admin), Some(body.clone())),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let user_cwt = crate::authn::mint_auth_token(&f.state, &f.user_id, false, None, None)
        .await
        .unwrap();
    let (s, _) = send(
        &app,
        req("PUT", f.user_id, Some(&user_cwt), Some(body.clone())),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Bad body ⇒ 400.
    let (s, _) = send(
        &app,
        req(
            "PUT",
            f.user_id,
            Some(&moderator),
            Some(json!({"reason": " "})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // A reportId that could forge an audit line ⇒ 400.
    let (s, _) = send(
        &app,
        req(
            "PUT",
            f.user_id,
            Some(&moderator),
            Some(
                json!({"reason": "r", "reportId": "x\naudit publishing_suspension outcome=lifted"}),
            ),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Set ⇒ 201 with the audit record.
    let (s, b) = send(
        &app,
        req("PUT", f.user_id, Some(&moderator), Some(body.clone())),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["suspended"], true);
    assert_eq!(b["suspension"]["reason"], "upheld report");
    assert_eq!(b["suspension"]["reportId"], "rpt-42");
    assert_eq!(b["suspension"]["suspended_by"], "client:moderation");
    let at = b["suspension"]["suspended_at"].as_i64().unwrap();
    assert!((Utc::now().timestamp() - at).abs() < 60);

    // Repeat ⇒ 200, original record kept.
    let (s, b2) = send(
        &app,
        req(
            "PUT",
            f.user_id,
            Some(&moderator),
            Some(json!({"reason": "second"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b2["suspension"]["reason"], "upheld report");
    assert_eq!(b2["suspension"]["suspended_at"].as_i64(), Some(at));

    // GET shows it, and nothing about Patreon.
    let (s, g) = send(&app, req("GET", f.user_id, Some(&moderator), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(g["suspended"], true);
    assert_eq!(g["suspension"]["reportId"], "rpt-42");
    assert_eq!(
        g.as_object().unwrap().keys().collect::<Vec<_>>(),
        vec!["suspended", "suspension", "user_id"]
    );

    // Suspension is in force at the next mint.
    assert!(f.derived().await.is_empty());

    // Lift ⇒ 204, idempotent; GET shows not suspended; the entitlement returns.
    let (s, _) = send(&app, req("DELETE", f.user_id, Some(&moderator), None)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = send(&app, req("DELETE", f.user_id, Some(&moderator), None)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, g) = send(&app, req("GET", f.user_id, Some(&moderator), None)).await;
    assert_eq!(g["suspended"], false);
    assert!(g.get("suspension").is_none());
    assert_eq!(f.derived().await.len(), 1);

    // Unknown user ⇒ 404 on every verb, and no row is created.
    let ghost = Uuid::new_v4();
    for (m, b) in [("PUT", Some(body.clone())), ("DELETE", None), ("GET", None)] {
        let (s, _) = send(&app, req(m, ghost, Some(&moderator), b)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{m}");
    }
    assert!(f.store.get_user_by_id(&ghost).await.unwrap().is_none());
}

#[tokio::test]
async fn empty_moderation_allowlist_refuses_everyone() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    f.state.moderation_client_ids = Arc::new(vec![]);
    let app = router(f.state.clone());
    let moderator = service_token(&f.state, MODERATION_CLIENT);
    let (s, _) = send(&app, req("GET", f.user_id, Some(&moderator), None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn publish_is_never_delegable_to_an_agent() {
    use crate::agent_plane_tests::{authorize_body, did_key, fresh_agent};
    let Some(f) = Fixture::new().await else {
        return;
    };
    // The owner's auth CWT does carry it...
    let user = f.claims().await;
    let cwt = crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
        .await
        .unwrap();
    assert!(has_publish(&decode(&cwt)));
    // ...but authorize delegates from the stored list, which never holds it.
    let app = crate::agent_plane_tests::router(f.state.clone());
    let a = fresh_agent();
    let mut body = authorize_body(&a, "", false);
    body["entitlements"] = json!([ENTITLEMENT_CREATOR_PUBLISH]);
    let (st, _) = send(
        &app,
        Request::post("/agents/authorize")
            .header("X-Auth-Token", &cwt)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        f.store
            .get_agent_delegation(&did_key(&a))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_stored_copy_is_never_emitted_or_delegated() {
    use crate::agent_plane_tests::{authorize_body, did_key, fresh_agent};
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    let publish = ENTITLEMENT_CREATOR_PUBLISH.to_string();
    let decrypt = "https://arkavo.ai/attr/tdf/value/decrypt".to_string();
    let campaign = "https://patreon.arkavo.com/attr/campaign/value/123".to_string();
    // Another account's creator value (#117): holding it would open that
    // creator's content.
    let others_creator = crate::constants::creator_entitlement(&Uuid::new_v4());
    // The official value (#191): the platform grants it, never identity.
    let official = format!(
        "{}value/{}",
        crate::constants::OFFICIAL_ATTRIBUTE,
        f.user_id
    );
    // A row written before validate_fqns refused the FQNs.
    f.store
        .put_user_entitlements(
            &f.user_id,
            &[
                decrypt.clone(),
                publish.clone(),
                campaign.clone(),
                others_creator.clone(),
                official.clone(),
            ],
        )
        .await
        .unwrap();

    // Every read of the stored list drops it (tokens, delegation, /entities).
    let row = f.store.get_user_by_id(&f.user_id).await.unwrap().unwrap();
    assert_eq!(row.entitlements, vec![decrypt.clone()]);
    assert_eq!(
        f.store.get_user_entitlements(&f.user_id).await.unwrap(),
        vec![decrypt.clone()]
    );

    // Even a stored copy that reached the builder is not emitted while the
    // account is suspended or unqualified. Only the account's own creator
    // value, derived, rides alongside the stored list.
    let own = crate::constants::creator_entitlement(&f.user_id);
    let leaked = AuthenticatedUser::webauthn(
        f.user_id,
        vec![
            decrypt.clone(),
            publish.clone(),
            campaign.clone(),
            others_creator.clone(),
        ],
    );
    f.suspend().await;
    let suspended = crate::oidc::arkavo_user_claims(&f.state, &f.patreon, &leaked).await;
    assert_eq!(
        suspended.effective_entitlements(),
        vec![decrypt.clone(), own.clone()]
    );
    f.store
        .lift_publishing_suspension(&f.user_id)
        .await
        .unwrap();
    f.state.publisher = Arc::new(None);
    let unqualified = crate::oidc::arkavo_user_claims(&f.state, &f.patreon, &leaked).await;
    assert_eq!(
        unqualified.effective_entitlements(),
        vec![decrypt.clone(), own.clone()]
    );

    // And it cannot be delegated.
    let cwt = crate::authn::mint_auth_token(&f.state, &f.user_id, false, None, None)
        .await
        .unwrap();
    let app = crate::agent_plane_tests::router(f.state.clone());
    for fqn in [publish, official] {
        let a = fresh_agent();
        let mut body = authorize_body(&a, "", false);
        body["entitlements"] = json!([fqn]);
        let (st, _) = send(
            &app,
            Request::post("/agents/authorize")
                .header("X-Auth-Token", &cwt)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{fqn}");
        assert!(
            f.store
                .get_agent_delegation(&did_key(&a))
                .await
                .unwrap()
                .is_none(),
            "{fqn}"
        );
    }
}

/// `GET /entities` shows a person as a fresh mint would: the same
/// `arkavo_entitlements` (stored + derived) and the same `arkavo_patreon`, so
/// the platform ERS's live source can stand in for the token's Patreon claims.
#[tokio::test]
async fn entities_person_is_the_fresh_mint_view() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let user = f.claims().await;
    let token = decode(
        &crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
            .await
            .unwrap(),
    );

    let app = Router::new()
        .route("/entities/:id", get(crate::entities::get_entity))
        .layer(Extension(f.patreon.clone()))
        .layer(Extension(f.state.clone()));
    let (status, body) = send(
        &app,
        Request::get(format!("/entities/arkavo:{}", f.user_id))
            .header("X-Auth-Token", service_token(&f.state, "entity-reader"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let claims = &body["claims"];
    assert_eq!(claims["sub"], json!(format!("arkavo:{}", f.user_id)));
    assert_eq!(claims["arkavo_account_id"], json!(f.user_id.to_string()));
    assert_eq!(
        claims["arkavo_entitlements"],
        json!(token.custom.arkavo_entitlements.unwrap())
    );
    let entitlements = claims["arkavo_entitlements"].as_array().unwrap();
    assert!(entitlements.contains(&json!(ENTITLEMENT_CREATOR_PUBLISH)));
    assert!(entitlements.contains(&json!(crate::constants::creator_entitlement(&f.user_id))));
    // The token's map, names and owned campaign included (#128).
    let snap = user.patreon.as_ref().unwrap();
    assert_eq!(
        claims["arkavo_patreon"],
        crate::cwt::patreon_to_json(token.custom.arkavo_patreon.as_ref().unwrap())
    );
    assert_eq!(claims["arkavo_patreon"], crate::cwt::patreon_to_json(snap));
    assert_eq!(
        claims["arkavo_patreon"]["memberships"][0]["campaign_name"],
        json!("Arkavo")
    );
    assert_eq!(
        claims["arkavo_patreon"]["owned_campaign"],
        json!({"id": "creators-own-campaign", "tiers": []})
    );
}

/// A failed publishing-state read: a mint withholds the entitlement, but
/// `/entities` must see the error (it answers 5xx, so the platform keeps its
/// last answer) rather than a 200 without it.
#[tokio::test]
async fn a_failed_publishing_read_is_an_error_for_entities_not_a_negative() {
    let dead = aws_sdk_dynamodb::config::Builder::new()
        .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
        .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
        .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
            "x", "x", None, None, "dead",
        ))
        .endpoint_url("http://127.0.0.1:1")
        .retry_config(aws_sdk_dynamodb::config::retry::RetryConfig::disabled())
        .build();
    let store = Arc::new(DynamoDBStore::with_client(
        aws_sdk_dynamodb::Client::from_conf(dead),
        "credentials".into(),
        "handles".into(),
        "device_bindings".into(),
        "identity_links".into(),
        "patreon_tokens".into(),
        "agent_delegations".into(),
        "device_attest_keys".into(),
        "guardians".into(),
        Vec::new(),
    ));
    let mut state = crate::test_helpers::build_test_app_state_with_store(store);
    state.publisher = Arc::new(Some(publisher_cfg()));
    let snap = qualifying_snapshot("consumer");
    let id = Uuid::new_v4();
    let user_id = Some(id);

    assert!(
        crate::publishing::try_derived_entitlements(&state, user_id, Some(&snap))
            .await
            .is_err()
    );
    assert!(
        crate::publishing::derived_entitlements(&state, user_id, Some(&snap))
            .await
            .is_empty()
    );
    let user = AuthenticatedUser::webauthn(id, Vec::new());
    assert!(
        crate::oidc::try_arkavo_user_claims_from(&state, &user, Some(snap))
            .await
            .is_err()
    );
}

// ---- Online play (the Game Pass): its own path ----

mod online_play_source {
    use super::*;
    use crate::app_store::{AppStoreApp, AppStoreConfig, Environment, Grant};
    use crate::constants::ENTITLEMENT_ONLINE_PLAY;
    use crate::db::{AppStoreRecord, GraceUpdate, StateOutcome};
    use std::collections::HashMap;

    const MEMBERSHIP: &str = "com.arkavo.ArkavoCreator.membership.monthly";
    const PASS: &str = "com.example.game.pass.monthly";

    fn two_apps() -> AppStoreConfig {
        let mut cfg = AppStoreConfig::for_tests(Vec::new());
        cfg.apps.push(AppStoreApp {
            bundle_id: "com.example.game".into(),
            app_apple_id: 4_242,
            products: HashMap::from([(PASS.to_string(), Grant::OnlinePlay)]),
            creator_access_prefix: None,
            environments: [Environment::Production, Environment::Sandbox].into(),
        });
        cfg
    }

    /// A fresh user with both apps configured and Patreon off.
    async fn fixture() -> Option<Fixture> {
        let mut f = Fixture::new().await?;
        f.state.publisher = Arc::new(None);
        f.state.app_store = Arc::new(Some(two_apps()));
        f.patreon = PatreonState::new(
            None,
            None,
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None),
        );
        Some(f)
    }

    async fn put(f: &Fixture, product: &str, expires_at: i64) {
        let otid = Uuid::new_v4().as_u128().to_string();
        let record = AppStoreRecord {
            original_transaction_id: otid.clone(),
            transaction_id: Some(otid),
            product_id: product.into(),
            environment: Environment::Production,
            purchase_at: None,
            expires_at,
            grace_expires_at: None,
            revoked_at: None,
            last_signed_at: Utc::now().timestamp(),
            will_renew: None,
        };
        let out = f
            .store
            .put_app_store_state(&f.user_id, &record, GraceUpdate::Keep)
            .await
            .unwrap();
        assert_eq!(out, StateOutcome::Applied);
    }

    #[tokio::test]
    async fn a_pass_grants_online_play_and_never_publishing() {
        let Some(f) = fixture().await else { return };
        assert!(f.derived().await.is_empty());
        put(&f, PASS, Utc::now().timestamp() + 3600).await;
        assert_eq!(f.derived().await, vec![ENTITLEMENT_ONLINE_PLAY.to_string()]);
    }

    #[tokio::test]
    async fn a_membership_grants_publishing_and_never_online_play() {
        let Some(f) = fixture().await else { return };
        put(&f, MEMBERSHIP, Utc::now().timestamp() + 3600).await;
        assert_eq!(
            f.derived().await,
            vec![ENTITLEMENT_CREATOR_PUBLISH.to_string()]
        );
    }

    #[tokio::test]
    async fn both_purchases_grant_both_and_a_lapsed_pass_only_publishing() {
        let Some(f) = fixture().await else { return };
        let now = Utc::now().timestamp();
        put(&f, MEMBERSHIP, now + 3600).await;
        put(&f, PASS, now + 3600).await;
        assert_eq!(
            f.derived().await,
            vec![
                ENTITLEMENT_CREATOR_PUBLISH.to_string(),
                ENTITLEMENT_ONLINE_PLAY.to_string()
            ]
        );

        let Some(g) = fixture().await else { return };
        put(&g, MEMBERSHIP, now + 3600).await;
        put(&g, PASS, now - 10).await;
        assert_eq!(
            g.derived().await,
            vec![ENTITLEMENT_CREATOR_PUBLISH.to_string()]
        );
    }

    #[tokio::test]
    async fn a_publishing_suspension_keeps_the_pass() {
        let Some(f) = fixture().await else { return };
        let now = Utc::now().timestamp();
        put(&f, MEMBERSHIP, now + 3600).await;
        put(&f, PASS, now + 3600).await;
        f.suspend().await;
        assert_eq!(f.derived().await, vec![ENTITLEMENT_ONLINE_PLAY.to_string()]);
    }

    /// A linked market purchase that cannot be checked leaves publishing
    /// unknown. The pass was decided on its own path, so a mint keeps it,
    /// while `GET /entities` still answers 503 for the unknown.
    #[tokio::test]
    async fn a_market_outage_keeps_the_pass() {
        use crate::market::MarketGrant;
        use crate::publishing::{DeriveError, Sources, derive};
        let Some(f) = fixture().await else { return };
        put(&f, PASS, Utc::now().timestamp() + 3600).await;
        let state = f.store.get_publishing_state(&f.user_id).await.unwrap();
        let sources = Sources::Read {
            state,
            market: MarketGrant::Unavailable,
            subscription: crate::market::subscription::Subscription::None,
            evaluated_at: Utc::now().timestamp(),
        };
        let derived = derive(&f.state, Some(f.user_id), None, sources)
            .await
            .unwrap();
        assert_eq!(derived.entitlements, [ENTITLEMENT_ONLINE_PLAY]);
        assert!(derived.market_unavailable);
        assert!(matches!(
            derived.complete(),
            Err(DeriveError::MarketUnavailable)
        ));
    }

    #[tokio::test]
    async fn the_pass_needs_its_app_configured() {
        let Some(mut f) = fixture().await else { return };
        put(&f, PASS, Utc::now().timestamp() + 3600).await;
        f.state.app_store = Arc::new(Some(AppStoreConfig::for_tests(Vec::new())));
        assert!(f.derived().await.is_empty());
        f.state.app_store = Arc::new(None);
        assert!(f.derived().await.is_empty());
    }

    #[tokio::test]
    async fn the_pass_is_derived_only_and_never_in_the_registration_token() {
        let Some(f) = fixture().await else { return };
        put(&f, PASS, Utc::now().timestamp() + 3600).await;
        let user = f.claims().await;
        assert!(
            user.derived_entitlements
                .contains(&ENTITLEMENT_ONLINE_PLAY.to_string())
        );
        assert!(
            !user
                .entitlements
                .contains(&ENTITLEMENT_ONLINE_PLAY.to_string())
        );
        let has_pass = |claims: &ArkavoClaims| {
            claims
                .custom
                .arkavo_entitlements
                .as_ref()
                .is_some_and(|e| e.contains(&ENTITLEMENT_ONLINE_PLAY.to_string()))
        };

        // The 1 h passkey auth CWT carries it.
        let auth = decode(
            &crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
                .await
                .unwrap(),
        );
        assert!(has_pass(&auth));
        assert!(auth.exp - auth.iat <= 3600);

        // The ~99-year registration token never does.
        let cnf = crate::cwt::cnf_from_ed25519(&[5u8; 32], b"kid");
        let reg = decode(
            &crate::authn::mint_registration_token(&f.state, &f.user_id, Some(&user), None, cnf)
                .await
                .unwrap(),
        );
        assert!(!has_pass(&reg));

        // Never stored, so never delegable to an agent.
        let stored = f.store.get_user_entitlements(&f.user_id).await.unwrap();
        assert!(!stored.contains(&ENTITLEMENT_ONLINE_PLAY.to_string()));
        assert!(matches!(
            crate::entitlements::validate_fqns(&[ENTITLEMENT_ONLINE_PLAY.to_string()]),
            Err(crate::entitlements::EntitlementError::DerivedOnly(_))
        ));
    }
}

/// A market outage withholds only what the market would have granted: what
/// was granted stands at a mint, while `GET /entities` still answers 503.
#[test]
fn an_unknown_publish_answer_keeps_what_was_granted() {
    use crate::constants::ENTITLEMENT_ONLINE_PLAY;
    use crate::publishing::{DeriveError, Derived};
    let derived = Derived {
        entitlements: vec![ENTITLEMENT_ONLINE_PLAY.to_string()],
        market_unavailable: true,
    };
    assert_eq!(derived.entitlements, [ENTITLEMENT_ONLINE_PLAY]);
    assert!(matches!(
        derived.complete(),
        Err(DeriveError::MarketUnavailable)
    ));
    let known = Derived {
        entitlements: vec![ENTITLEMENT_ONLINE_PLAY.to_string()],
        market_unavailable: false,
    };
    assert_eq!(known.complete().unwrap(), [ENTITLEMENT_ONLINE_PLAY]);
}

// ---- The two paths, decided from what was read (no database) ----

mod paths {
    use crate::app_store::{AppStoreApp, AppStoreConfig, Environment, Grant};
    use crate::constants::{ENTITLEMENT_CREATOR_PUBLISH, ENTITLEMENT_ONLINE_PLAY};
    use crate::db::{AppStoreRecord, PublishingState, PublishingSuspension};
    use crate::market::subscription::Subscription;
    use crate::market::{MarketGrant, Tier};
    use crate::publishing::{Derived, Sources, derive};
    use chrono::Utc;
    use std::collections::HashMap;
    use std::sync::Arc;
    use uuid::Uuid;

    const PASS: &str = "com.example.game.pass.monthly";

    fn lifetime() -> MarketGrant {
        MarketGrant::Granted(Tier::Lifetime.entitlements())
    }

    fn account(suspended: bool, pass: bool) -> PublishingState {
        let now = Utc::now().timestamp();
        PublishingState {
            suspension: suspended.then(|| PublishingSuspension {
                reason: "test".into(),
                report_id: None,
                suspended_by: "client:moderation".into(),
                suspended_at: now,
            }),
            app_store: pass
                .then(|| AppStoreRecord {
                    original_transaction_id: "1".into(),
                    transaction_id: Some("1".into()),
                    product_id: PASS.into(),
                    environment: Environment::Production,
                    purchase_at: None,
                    expires_at: now + 3600,
                    grace_expires_at: None,
                    revoked_at: None,
                    last_signed_at: now,
                    will_renew: None,
                })
                .into_iter()
                .collect(),
            market_links: Vec::new(),
            approval: None,
        }
    }

    async fn decide(
        state: PublishingState,
        market: MarketGrant,
        subscription: Subscription,
    ) -> Derived {
        let mut app_state = crate::test_helpers::build_test_app_state().await;
        let mut cfg = AppStoreConfig::for_tests(Vec::new());
        cfg.apps.push(AppStoreApp {
            bundle_id: "com.example.game".into(),
            app_apple_id: 4_242,
            products: HashMap::from([(PASS.to_string(), Grant::OnlinePlay)]),
            creator_access_prefix: None,
            environments: [Environment::Production].into(),
        });
        app_state.app_store = Arc::new(Some(cfg));
        let sources = Sources::Read {
            state: Some(state),
            market,
            subscription,
            evaluated_at: Utc::now().timestamp(),
        };
        derive(&app_state, Some(Uuid::new_v4()), None, sources)
            .await
            .unwrap()
    }

    fn fqns(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[tokio::test]
    async fn a_lifetime_membership_grants_both_and_a_suspension_only_removes_publishing() {
        let both = decide(account(false, false), lifetime(), Subscription::None).await;
        assert_eq!(
            both.entitlements,
            fqns(&[ENTITLEMENT_CREATOR_PUBLISH, ENTITLEMENT_ONLINE_PLAY])
        );
        assert!(!both.market_unavailable);

        let suspended = decide(account(true, false), lifetime(), Subscription::None).await;
        assert_eq!(suspended.entitlements, fqns(&[ENTITLEMENT_ONLINE_PLAY]));
        assert!(!suspended.market_unavailable);
    }

    #[tokio::test]
    async fn every_online_play_source_at_once_grants_it_once() {
        let all = decide(account(false, true), lifetime(), Subscription::Active).await;
        assert_eq!(
            all.entitlements,
            fqns(&[ENTITLEMENT_CREATOR_PUBLISH, ENTITLEMENT_ONLINE_PLAY])
        );
    }

    #[tokio::test]
    async fn each_online_play_source_alone_grants_only_online_play() {
        for (pass, subscription) in [(true, Subscription::None), (false, Subscription::Active)] {
            let derived = decide(account(false, pass), MarketGrant::NotGranted, subscription).await;
            assert_eq!(derived.entitlements, fqns(&[ENTITLEMENT_ONLINE_PLAY]));
            assert!(!derived.market_unavailable);
        }
        for subscription in [Subscription::None, Subscription::Unavailable] {
            let derived =
                decide(account(false, false), MarketGrant::NotGranted, subscription).await;
            assert_eq!(derived, Derived::default(), "{subscription:?}");
        }
    }

    /// A lifetime membership the account lookup answers (0.71.0) grants what
    /// a linked one grants, and a suspension removes only publishing.
    #[tokio::test]
    async fn a_lifetime_answer_from_the_lookup_grants_both() {
        let both = decide(
            account(false, false),
            MarketGrant::NotGranted,
            Subscription::Lifetime,
        )
        .await;
        assert_eq!(
            both.entitlements,
            fqns(&[ENTITLEMENT_CREATOR_PUBLISH, ENTITLEMENT_ONLINE_PLAY])
        );
        assert!(!both.market_unavailable);

        let suspended = decide(
            account(true, false),
            MarketGrant::NotGranted,
            Subscription::Lifetime,
        )
        .await;
        assert_eq!(suspended.entitlements, fqns(&[ENTITLEMENT_ONLINE_PLAY]));

        // Beside a linked membership and a pass, each value once.
        let all = decide(account(false, true), lifetime(), Subscription::Lifetime).await;
        assert_eq!(
            all.entitlements,
            fqns(&[ENTITLEMENT_CREATOR_PUBLISH, ENTITLEMENT_ONLINE_PLAY])
        );
    }

    /// A lookup that could not answer fails closed and, unlike a linked
    /// purchase the market could not confirm, is never an unknown: it is
    /// asked for every account.
    #[tokio::test]
    async fn an_unanswered_lookup_grants_nothing_and_is_not_an_unknown() {
        let derived = decide(
            account(false, false),
            MarketGrant::NotGranted,
            Subscription::Unavailable,
        )
        .await;
        assert_eq!(derived, Derived::default());
        assert_eq!(derived.complete().unwrap(), Vec::<String>::new());
        // A term grants online play only, never publishing.
        let term = decide(
            account(false, false),
            MarketGrant::NotGranted,
            Subscription::Active,
        )
        .await;
        assert_eq!(term.entitlements, fqns(&[ENTITLEMENT_ONLINE_PLAY]));
    }

    /// A suspended account now reaches the market (its membership may grant
    /// online play). When the market cannot answer, publishing is still a
    /// definite "no", so `GET /entities` answers 200, not 503.
    #[tokio::test]
    async fn a_suspended_accounts_unreachable_market_is_not_an_unknown() {
        let derived = decide(
            account(true, false),
            MarketGrant::Unavailable,
            Subscription::Unavailable,
        )
        .await;
        assert_eq!(derived, Derived::default());
        assert_eq!(derived.complete().unwrap(), Vec::<String>::new());

        // Not suspended: publishing is unknown, as before.
        let unknown = decide(
            account(false, true),
            MarketGrant::Unavailable,
            Subscription::None,
        )
        .await;
        assert_eq!(unknown.entitlements, fqns(&[ENTITLEMENT_ONLINE_PLAY]));
        assert!(unknown.market_unavailable);
    }
}
