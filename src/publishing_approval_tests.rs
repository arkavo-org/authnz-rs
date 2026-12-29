//! The publishing approval through its routes and the real mint
//! paths, against DynamoDB Local. Every database test returns early unless
//! `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set.

use crate::AppState;
use crate::app_store::{AppStoreConfig, Environment};
use crate::constants::ENTITLEMENT_CREATOR_PUBLISH;
use crate::cwt::ArkavoClaims;
use crate::db::{AppStoreRecord, DynamoDBStore, GraceUpdate, PublishingSuspension, StateOutcome};
use crate::oidc::AuthenticatedUser;
use crate::patreon::PatreonState;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Extension, Router};
use chrono::Utc;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

/// Allowlisted on `PUBLISHING_APPROVAL_CLIENT_IDS` by `test_helpers`.
const APPROVER: &str = "publishing-approver";
/// Allowlisted on `MODERATION_CLIENT_IDS` by `test_helpers`.
const MODERATION: &str = "moderation";
const PRODUCT: &str = "com.arkavo.ArkavoCreator.membership.monthly";

#[test]
fn the_approver_list_may_hold_the_moderation_client() {
    // The service that suspends publishing also approves it (0.68.0).
    assert_eq!(
        super::approval_client_ids(Some(" ops , moderation,".into())),
        vec!["ops".to_string(), MODERATION.to_string()]
    );
    assert!(super::approval_client_ids(None).is_empty());
}

#[test]
fn a_reason_is_a_ticket_reference_and_nothing_else() {
    for ok in ["T-1", "SUP#1234", "zendesk:9876", "2026/12/26-a", "a.b_c"] {
        assert_eq!(super::ticket_reference(Some(ok.into())).unwrap(), ok);
    }
    assert_eq!(
        super::ticket_reference(Some("  T-2 ".into())).unwrap(),
        "T-2"
    );
    for bad in [
        None,
        Some(String::new()),
        Some("   ".into()),
        Some("person@example.com".into()),
        Some("approved after a call".into()),
        Some("é".into()),
        Some("x".repeat(crate::constants::APPROVAL_REASON_MAX_LEN + 1)),
    ] {
        assert!(super::ticket_reference(bad.clone()).is_err(), "{bad:?}");
    }
    assert!(
        super::ticket_reference(Some("x".repeat(crate::constants::APPROVAL_REASON_MAX_LEN)))
            .is_ok()
    );
}

struct Fixture {
    state: AppState,
    store: Arc<DynamoDBStore>,
    patreon: PatreonState,
    user_id: Uuid,
    handle: String,
}

impl Fixture {
    async fn new() -> Option<Self> {
        let store = Arc::new(crate::db::tests::local_store()?);
        let state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let (user_id, handle) = account(&store).await;
        Some(Self {
            state,
            store,
            patreon: crate::account_tests::patreon_off(),
            user_id,
            handle,
        })
    }

    fn router(&self) -> Router {
        Router::new()
            .route(
                "/admin/users/:id/publishing-approval",
                get(super::get_publishing_approval)
                    .put(super::put_publishing_approval)
                    .delete(super::delete_publishing_approval),
            )
            .route("/admin/handles/:handle", get(super::get_handle_owner))
            .route("/entities/:id", get(crate::entities::get_entity))
            .layer(Extension(self.patreon.clone()))
            .layer(Extension(self.state.clone()))
    }

    fn service_token(&self, client: &str) -> String {
        let claims = ArkavoClaims::auth(&self.state.issuer, &format!("client:{client}"), 1, None)
            .with_arkavo_roles(vec!["service-account".into()]);
        crate::cwt::encode_for_header(
            &crate::cwt::mint(&claims, &self.state.cwt_signing_key, &self.state.cwt_kid).unwrap(),
        )
    }

    fn passkey_token(&self) -> String {
        let claims = ArkavoClaims::auth(&self.state.issuer, &self.user_id.to_string(), 1, None);
        crate::cwt::encode_for_header(
            &crate::cwt::mint(&claims, &self.state.cwt_signing_key, &self.state.cwt_kid).unwrap(),
        )
    }

    fn uri(&self) -> String {
        format!("/admin/users/{}/publishing-approval", self.user_id)
    }

    fn approve_body(&self) -> Value {
        json!({"handle": self.handle, "reason": "SUP-1", "adult_confirmed": true})
    }

    async fn approve(&self) {
        let (s, v) = send(
            &self.router(),
            req(
                "PUT",
                self.uri(),
                Some(&self.service_token(APPROVER)),
                Some(self.approve_body()),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
    }

    async fn revoke(&self) {
        let (s, v) = send(
            &self.router(),
            req(
                "DELETE",
                self.uri(),
                Some(&self.service_token(APPROVER)),
                Some(json!({"reason": "SUP-2"})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }

    /// The claims a mint builds now: the row read once, as a sign-in does.
    async fn minted(&self) -> crate::cwt::ArkavoUserClaims {
        let row = self
            .state
            .db_store
            .get_user_for_mint(&self.user_id)
            .await
            .unwrap()
            .unwrap();
        crate::oidc::arkavo_user_claims(
            &self.state,
            &self.patreon,
            &AuthenticatedUser::person(&row),
        )
        .await
    }

    async fn publishes(&self) -> bool {
        has(&self.minted().await.derived_entitlements)
    }

    async fn suspend(&self) {
        self.store
            .set_publishing_suspension(
                &self.user_id,
                &PublishingSuspension {
                    reason: "report upheld".into(),
                    report_id: None,
                    suspended_by: format!("client:{MODERATION}"),
                    suspended_at: Utc::now().timestamp(),
                },
            )
            .await
            .unwrap();
    }

    /// An App Store Creator Membership on the account, active until
    /// `expires_at`, under one transaction id per fixture.
    async fn membership(&self, expires_at: i64) {
        let otid = (self.user_id.as_u128() % 1_000_000_000_000).to_string();
        let out = self
            .store
            .put_app_store_state(
                &self.user_id,
                &AppStoreRecord {
                    original_transaction_id: otid,
                    transaction_id: None,
                    product_id: PRODUCT.into(),
                    environment: Environment::Production,
                    purchase_at: None,
                    expires_at,
                    grace_expires_at: None,
                    revoked_at: None,
                    last_signed_at: Utc::now().timestamp(),
                    will_renew: None,
                },
                GraceUpdate::Keep,
            )
            .await
            .unwrap();
        assert_eq!(out, StateOutcome::Applied);
    }
}

/// A fresh account with its handle row, as registration leaves it.
async fn account(store: &DynamoDBStore) -> (Uuid, String) {
    let u = store
        .create_user(
            &format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
            "did:key:z6Mkpublishingapproval",
        )
        .await
        .unwrap();
    store
        .put_handle(&u.handle, &u.did, &u.user_id)
        .await
        .unwrap();
    (u.user_id, u.handle)
}

fn has(entitlements: &[String]) -> bool {
    entitlements
        .iter()
        .any(|e| e == ENTITLEMENT_CREATOR_PUBLISH)
}

fn token_has(token: &str) -> bool {
    crate::publishing_tests::decode(token)
        .custom
        .arkavo_entitlements
        .is_some_and(|e| has(&e))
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

fn req(method: &str, uri: String, token: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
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

/// Every person token minted after the approval carries the publish value,
/// and none minted after the revocation does. The registration token never
/// does.
#[tokio::test]
async fn an_approval_shows_in_the_next_mint_of_each_token_and_a_revocation_stops_it() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    assert!(!f.publishes().await);
    f.approve().await;

    let user = f.minted().await;
    assert!(has(&user.derived_entitlements));
    // Never stored: the stored list is the one registration wrote.
    assert!(!has(&user.entitlements));
    assert!(!has(&f
        .store
        .get_user_entitlements(&f.user_id)
        .await
        .unwrap()));

    // Passkey sign-in token.
    let auth = crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
        .await
        .unwrap();
    assert!(token_has(&auth), "sign-in token");
    // Session renewal, a passkey sign-in and the OIDC refresh grant build
    // their claims with the rechecking builder from a fresh row read.
    let row = f
        .store
        .get_user_for_mint(&f.user_id)
        .await
        .unwrap()
        .unwrap();
    let renewed = crate::oidc::arkavo_user_claims_rechecking(
        &f.state,
        &f.patreon,
        &AuthenticatedUser::person(&row),
    )
    .await;
    assert!(has(&renewed.derived_entitlements), "renewal");
    // OIDC access token.
    let access = crate::oidc::mint_access_token(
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
    .unwrap();
    assert!(token_has(&access), "access token");
    // DeviceCheck token.
    let now = Utc::now().timestamp();
    let vk = *p256::ecdsa::SigningKey::from(
        &p256::SecretKey::from_bytes(&p256::FieldBytes::from([0x55u8; 32])).unwrap(),
    )
    .verifying_key();
    let binding = crate::device_check::DeviceBinding {
        device_id: "device-approval".into(),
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
    let dc = crate::device_check::mint_assertion_token(&f.state, &binding, Some(&user), now)
        .await
        .unwrap();
    assert!(token_has(&dc), "DeviceCheck token");
    // The ~99-year registration token: never.
    let cnf = crate::cwt::cnf_from_ed25519(&[6u8; 32], b"kid");
    let reg = crate::authn::mint_registration_token(&f.state, &f.user_id, Some(&user), None, cnf)
        .await
        .unwrap();
    assert!(!token_has(&reg), "registration token");
    // The entity view derives it live.
    let entity = format!("/entities/arkavo:{}", f.user_id);
    let reader = f.service_token("entity-reader");
    let (s, v) = send(&f.router(), req("GET", entity.clone(), Some(&reader), None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["claims"]["arkavo_entitlements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == ENTITLEMENT_CREATOR_PUBLISH),
        "{v}"
    );

    f.revoke().await;
    assert!(!f.publishes().await);
    let user = f.minted().await;
    let auth = crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
        .await
        .unwrap();
    assert!(!token_has(&auth));
    let (s, v) = send(&f.router(), req("GET", entity, Some(&reader), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        !v["claims"]["arkavo_entitlements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == ENTITLEMENT_CREATOR_PUBLISH),
        "{v}"
    );
}

#[tokio::test]
async fn only_a_listed_client_approves_and_every_change_is_kept() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let app = f.router();
    let uri = f.uri();
    let body = f.approve_body();
    let approver = f.service_token(APPROVER);

    // No token ⇒ 401. The moderation client (not listed here), the
    // entitlements admin, the moderator admin and the person's own token ⇒ 403.
    let (s, _) = send(&app, req("PUT", uri.clone(), None, Some(body.clone()))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    for token in [
        f.service_token(MODERATION),
        f.service_token("it"),
        f.service_token("moderator-admin"),
        f.passkey_token(),
    ] {
        let (s, _) = send(
            &app,
            req("PUT", uri.clone(), Some(&token), Some(body.clone())),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = send(&app, req("GET", uri.clone(), Some(&token), None)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = send(
            &app,
            req(
                "GET",
                format!("/admin/handles/{}", f.handle),
                Some(&token),
                None,
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    assert!(!f.publishes().await);

    // The handle resolves to the account.
    let (s, v) = send(
        &app,
        req(
            "GET",
            format!("/admin/handles/{}", f.handle.to_uppercase()),
            Some(&approver),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"handle": f.handle, "user_id": f.user_id}));
    let (s, _) = send(
        &app,
        req(
            "GET",
            "/admin/handles/nobody.example".into(),
            Some(&approver),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Before any approval the view shows every source off.
    let (s, v) = send(&app, req("GET", uri.clone(), Some(&approver), None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["approved"], false);
    assert_eq!(v["handle"], f.handle);
    assert_eq!(
        v["sources"],
        json!({"approval": false, "patreon": false, "app_store": false, "market": false})
    );
    assert_eq!(v["suspended"], false);
    assert_eq!(v["publishing"], false);

    // Each required field, and a reason that is not a ticket reference.
    for bad in [
        json!({"handle": f.handle, "reason": "SUP-1"}),
        json!({"handle": f.handle, "reason": "SUP-1", "adult_confirmed": false}),
        json!({"handle": f.handle, "adult_confirmed": true}),
        json!({"handle": f.handle, "reason": "person@example.com", "adult_confirmed": true}),
        json!({"handle": f.handle, "reason": "x".repeat(65), "adult_confirmed": true}),
        json!({"reason": "SUP-1", "adult_confirmed": true}),
        json!({"handle": "", "reason": "SUP-1", "adult_confirmed": true}),
    ] {
        let (s, v) = send(
            &app,
            req("PUT", uri.clone(), Some(&approver), Some(bad.clone())),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} {v}");
    }
    assert!(!f.publishes().await);

    // Approve: 201, then a repeat keeps the first record (200).
    let (s, v) = send(
        &app,
        req("PUT", uri.clone(), Some(&approver), Some(body.clone())),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["approved"], true);
    assert_eq!(v["record"]["handle"], f.handle);
    assert_eq!(v["record"]["reason"], "SUP-1");
    assert_eq!(v["record"]["adult_confirmed"], true);
    assert_eq!(v["record"]["granted_by"], format!("client:{APPROVER}"));
    assert_eq!(v["sources"]["approval"], true);
    assert_eq!(v["publishing"], true);
    let first_at = v["record"]["granted_at"].clone();
    let (s, v) = send(
        &app,
        req(
            "PUT",
            uri.clone(),
            Some(&approver),
            Some(json!({"handle": f.handle, "reason": "SUP-9", "adult_confirmed": true})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["record"]["reason"], "SUP-1");
    assert_eq!(v["record"]["granted_at"], first_at);

    // Revocation needs a ticket reference too, and keeps the record.
    let (s, _) = send(
        &app,
        req("DELETE", uri.clone(), Some(&approver), Some(json!({}))),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = send(
        &app,
        req(
            "DELETE",
            uri.clone(),
            Some(&approver),
            Some(json!({"reason": "SUP-2"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["approved"], false);
    assert_eq!(v["record"]["removed_by"], format!("client:{APPROVER}"));
    assert_eq!(v["record"]["removal_reason"], "SUP-2");
    assert_eq!(v["sources"]["approval"], false);
    assert_eq!(v["publishing"], false);

    // A new approval keeps the revoked record in the history.
    let (s, v) = send(&app, req("PUT", uri.clone(), Some(&approver), Some(body))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, v2) = send(&app, req("GET", uri, Some(&approver), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v2, v);
    assert_eq!(v["history"].as_array().unwrap().len(), 1);
    assert_eq!(v["history"][0]["removal_reason"], "SUP-2");

    // An unknown account is 404.
    let (s, _) = send(
        &app,
        req(
            "GET",
            format!("/admin/users/{}/publishing-approval", Uuid::new_v4()),
            Some(&approver),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// The handle must be the account's: another account's handle, a handle
/// nobody holds and a retired one are refused, and nothing is written.
#[tokio::test]
async fn a_handle_that_is_not_the_accounts_is_refused() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let app = f.router();
    let approver = f.service_token(APPROVER);
    let (_, other_handle) = account(&f.store).await;
    for handle in [other_handle.clone(), "nobody.example".into()] {
        let (s, v) = send(
            &app,
            req(
                "PUT",
                f.uri(),
                Some(&approver),
                Some(json!({"handle": handle, "reason": "SUP-1", "adult_confirmed": true})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    assert!(!f.publishes().await);
    assert_eq!(
        f.store
            .get_publishing_approval(&f.user_id)
            .await
            .unwrap()
            .unwrap(),
        crate::db::ApprovalState::default()
    );
    // A retired handle names nobody.
    assert!(
        f.store
            .retire_handle_if_owned(&f.handle, &f.user_id, Utc::now().timestamp())
            .await
            .is_ok()
    );
    let (s, _) = send(
        &app,
        req("PUT", f.uri(), Some(&approver), Some(f.approve_body())),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_suspension_wins_over_an_approval() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    f.approve().await;
    assert!(f.publishes().await);
    f.suspend().await;
    assert!(!f.publishes().await);
    let (s, v) = send(
        &f.router(),
        req("GET", f.uri(), Some(&f.service_token(APPROVER)), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["sources"]["approval"], true);
    assert_eq!(v["suspended"], true);
    assert_eq!(v["publishing"], false);
    f.store
        .lift_publishing_suspension(&f.user_id)
        .await
        .unwrap();
    assert!(f.publishes().await);
}

/// A membership bought later and an approval each grant on their own; the
/// token carries the value once.
#[tokio::test]
async fn a_paid_source_and_an_approval_are_independent() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    f.state.app_store = Arc::new(Some(AppStoreConfig::for_tests(Vec::new())));
    let now = Utc::now().timestamp();
    f.approve().await;
    f.membership(now + 3600).await;
    let user = f.minted().await;
    assert_eq!(
        user.derived_entitlements
            .iter()
            .filter(|e| *e == ENTITLEMENT_CREATOR_PUBLISH)
            .count(),
        1
    );
    // Revoking the approval leaves the membership granting.
    f.revoke().await;
    assert!(f.publishes().await);
    let (_, v) = send(
        &f.router(),
        req("GET", f.uri(), Some(&f.service_token(APPROVER)), None),
    )
    .await;
    assert_eq!(v["sources"]["approval"], false);
    assert_eq!(v["sources"]["app_store"], true);
    assert_eq!(v["publishing"], true);
    // The membership lapsing leaves an approval granting.
    f.approve().await;
    f.membership(now - 60).await;
    assert!(f.publishes().await);
    f.revoke().await;
    assert!(!f.publishes().await);
}

/// With the approver list empty the feature is off: the routes refuse, and
/// an approval already recorded grants nothing until the list is set again.
#[tokio::test]
async fn an_empty_approver_list_turns_approvals_off() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    f.approve().await;
    assert!(f.publishes().await);
    f.state.publishing_approval_client_ids = Arc::new(vec![]);
    assert!(!f.publishes().await);
    let (s, _) = send(
        &f.router(),
        req("GET", f.uri(), Some(&f.service_token(APPROVER)), None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    f.state.publishing_approval_client_ids = Arc::new(vec![APPROVER.into()]);
    assert!(f.publishes().await);
}

/// The moderation client on the list approves like any approver (0.68.0),
/// and a suspension still withholds what it approved.
#[tokio::test]
async fn the_moderation_client_approves_and_a_suspension_still_wins() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    f.state.publishing_approval_client_ids = Arc::new(vec![MODERATION.into()]);
    let (s, v) = send(
        &f.router(),
        req(
            "PUT",
            f.uri(),
            Some(&f.service_token(MODERATION)),
            Some(f.approve_body()),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["record"]["granted_by"], format!("client:{MODERATION}"));
    assert!(f.publishes().await);
    f.suspend().await;
    assert!(!f.publishes().await);
    // The view shows the approval and the suspension withholding it.
    let (s, v) = send(
        &f.router(),
        req("GET", f.uri(), Some(&f.service_token(MODERATION)), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["approved"], true);
    assert_eq!(v["sources"]["approval"], true);
    assert_eq!(v["suspended"], true);
    assert_eq!(v["publishing"], false);
    // A client no longer on the list is refused.
    let (s, _) = send(
        &f.router(),
        req("GET", f.uri(), Some(&f.service_token(APPROVER)), None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn deletion_removes_the_approval() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    f.approve().await;
    f.revoke().await;
    f.approve().await;
    f.store
        .tombstone_account(
            &f.user_id,
            &format!("{}.test", f.user_id),
            Some(&f.handle),
            Utc::now().timestamp(),
        )
        .await
        .unwrap();
    assert_eq!(
        f.store.get_publishing_approval(&f.user_id).await.unwrap(),
        None
    );
    let approver = f.service_token(APPROVER);
    for method in ["GET", "PUT"] {
        let body = (method == "PUT").then(|| f.approve_body());
        let (s, _) = send(&f.router(), req(method, f.uri(), Some(&approver), body)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{method}");
    }
}

/// An approved owner's agents never get the value: authorize delegates
/// from the stored list, which never holds it.
#[tokio::test]
async fn an_approval_is_never_delegable_to_an_agent() {
    use crate::agent_plane_tests::{authorize_body, did_key, fresh_agent};
    let Some(f) = Fixture::new().await else {
        return;
    };
    f.approve().await;
    let user = f.minted().await;
    let cwt = crate::authn::mint_auth_token(&f.state, &f.user_id, false, Some(&user), None)
        .await
        .unwrap();
    assert!(token_has(&cwt));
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

/// An account from before handles recorded their owner: its handles row
/// holds its DID and no `user_id`. Its handle resolves to it, and it can be
/// approved. The same row with another DID names nobody, and so does a
/// handle with no row.
#[tokio::test]
async fn a_handle_from_before_handles_recorded_owners_still_resolves() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let app = f.router();
    let approver = f.service_token(APPROVER);
    let legacy = |store: Arc<DynamoDBStore>| async move {
        let u = store
            .create_user(
                &format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                &format!("did:key:z6Mk{}", Uuid::new_v4().simple()),
            )
            .await
            .unwrap();
        (u.user_id, u.handle, u.did)
    };
    let (with_row, row_handle, did) = legacy(f.store.clone()).await;
    f.store.put_legacy_handle_row(&row_handle, &did).await;
    let (s, v) = send(
        &app,
        req(
            "GET",
            format!("/admin/handles/{row_handle}"),
            Some(&approver),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["user_id"], json!(with_row));
    let (s, v) = send(
        &app,
        req(
            "PUT",
            format!("/admin/users/{with_row}/publishing-approval"),
            Some(&approver),
            Some(json!({"handle": row_handle, "reason": "SUP-7", "adult_confirmed": true})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["handle"], json!(row_handle));

    // A row written for another DID, and no row at all, name nobody.
    let (wrong_did, wrong_handle, _) = legacy(f.store.clone()).await;
    f.store
        .put_legacy_handle_row(&wrong_handle, "did:key:z6Mksomeoneelse")
        .await;
    let (no_row, bare_handle, _) = legacy(f.store.clone()).await;
    for (id, handle) in [(wrong_did, &wrong_handle), (no_row, &bare_handle)] {
        let (s, _) = send(
            &app,
            req(
                "GET",
                format!("/admin/handles/{handle}"),
                Some(&approver),
                None,
            ),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = send(
            &app,
            req(
                "PUT",
                format!("/admin/users/{id}/publishing-approval"),
                Some(&approver),
                Some(json!({"handle": handle, "reason": "SUP-7", "adult_confirmed": true})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    // A legacy handle is not another account's to claim.
    let (s, _) = send(
        &app,
        req(
            "PUT",
            f.uri(),
            Some(&approver),
            Some(json!({"handle": row_handle, "reason": "SUP-8", "adult_confirmed": true})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // A row that records an owner names only that owner, whatever the
    // username lookup would say.
    let (other, other_handle, other_did) = legacy(f.store.clone()).await;
    f.store
        .put_handle(&other_handle, &other_did, &f.user_id)
        .await
        .unwrap();
    let (s, _) = send(
        &app,
        req(
            "PUT",
            format!("/admin/users/{other}/publishing-approval"),
            Some(&approver),
            Some(json!({"handle": other_handle, "reason": "SUP-9", "adult_confirmed": true})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

impl Fixture {
    /// `PUT` with `days` (any JSON, so out-of-range values reach the route).
    async fn approve_for(&self, days: Value) -> (StatusCode, Value) {
        let mut body = self.approve_body();
        body["days"] = days;
        self.put(body).await
    }

    /// `PUT` the approval's usual body with `extra` fields merged in.
    async fn approve_with(&self, extra: Value) -> (StatusCode, Value) {
        let mut body = self.approve_body();
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        self.put(body).await
    }

    async fn put(&self, body: Value) -> (StatusCode, Value) {
        send(
            &self.router(),
            req(
                "PUT",
                self.uri(),
                Some(&self.service_token(APPROVER)),
                Some(body),
            ),
        )
        .await
    }

    async fn view(&self) -> Value {
        let (s, v) = send(
            &self.router(),
            req("GET", self.uri(), Some(&self.service_token(APPROVER)), None),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    /// Put a record in force that ended a second ago, in place of the
    /// current one: time passing, without waiting for it.
    async fn lapse(&self) {
        let now = Utc::now().timestamp();
        let lapsed = crate::db::ApprovalRecord {
            handle: self.handle.clone(),
            reason: "SUP-1".into(),
            adult_confirmed: true,
            granted_by: format!("client:{APPROVER}"),
            granted_at: now - 90 * 86_400,
            expires_at: Some(now - 1),
            removed_by: None,
            removed_at: None,
            removal_reason: None,
        };
        self.store
            .grant_publishing_approval(&self.user_id, &lapsed, false)
            .await
            .unwrap();
    }
}

/// A term of 90 days ends 90 days after the approval, and the approval
/// stops granting by itself once it ends: the next mint lacks the value and
/// the view says so.
#[tokio::test]
async fn a_term_ends_the_approval_by_itself() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (s, v) = f.approve_for(json!(90)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let granted_at = v["record"]["granted_at"].as_i64().unwrap();
    assert_eq!(
        v["record"]["expires_at"].as_i64(),
        Some(granted_at + 90 * 86_400)
    );
    assert_eq!(v["approved"], true);
    assert!(f.publishes().await);

    f.lapse().await;
    assert!(!f.publishes().await);
    let v = f.view().await;
    assert_eq!(v["approved"], false);
    assert_eq!(v["sources"]["approval"], false);
    assert_eq!(v["publishing"], false);
    assert!(v["record"]["expires_at"].as_i64().unwrap() <= Utc::now().timestamp());
    // Lapsed, not revoked.
    assert!(v["record"].get("removed_at").is_none());
}

/// Extending before the end writes a new record in its place; approving
/// again after it lapsed does too. Every earlier record is kept.
#[tokio::test]
async fn a_term_is_extended_before_it_ends_and_renewed_after() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (s, first) = f.approve_for(json!(30)).await;
    assert_eq!(s, StatusCode::CREATED, "{first}");
    let (s, v) = f.approve_for(json!(90)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let granted_at = v["record"]["granted_at"].as_i64().unwrap();
    assert_eq!(
        v["record"]["expires_at"].as_i64(),
        Some(granted_at + 90 * 86_400)
    );
    assert_eq!(v["history"].as_array().unwrap().len(), 1);
    assert_eq!(v["history"][0], first["record"]);
    assert!(f.publishes().await);

    f.lapse().await;
    assert!(!f.publishes().await);
    let (s, v) = f.approve_for(json!(90)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["approved"], true);
    assert_eq!(v["history"].as_array().unwrap().len(), 3);
    assert!(f.publishes().await);
}

/// An approval given no term is the one before 0.70.0: it has no end, and a
/// repeat keeps the first record.
#[tokio::test]
async fn an_approval_without_a_term_has_no_end() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (s, v) = f.put(f.approve_body()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(v["record"].get("expires_at").is_none(), "{v}");
    let (s, again) = send(
        &f.router(),
        req(
            "PUT",
            f.uri(),
            Some(&f.service_token(APPROVER)),
            Some(f.approve_body()),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{again}");
    assert_eq!(again["record"], v["record"]);
    assert_eq!(again["history"], json!([]));
    assert!(f.publishes().await);
}

#[tokio::test]
async fn a_term_out_of_range_is_refused() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let max = crate::constants::APPROVAL_MAX_DAYS;
    for bad in [
        json!(0),
        json!(-1),
        json!(max + 1),
        json!("90"),
        json!(1.5),
        json!(true),
        Value::Null,
    ] {
        let (s, v) = f.approve_for(bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    assert!(!f.publishes().await);
    let (s, v) = f.approve_for(json!(max)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

/// A suspension withholds an approval with a term like any other.
#[tokio::test]
async fn a_suspension_wins_over_an_approval_with_a_term() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (s, v) = f.approve_for(json!(90)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(f.publishes().await);
    f.suspend().await;
    assert!(!f.publishes().await);
    let v = f.view().await;
    assert_eq!(v["sources"]["approval"], true);
    assert_eq!(v["publishing"], false);
    f.store
        .lift_publishing_suspension(&f.user_id)
        .await
        .unwrap();
    assert!(f.publishes().await);
}

#[test]
fn a_term_is_whole_days_within_the_bound() {
    use super::term_days;
    assert_eq!(term_days(None).unwrap(), None);
    assert!(term_days(Some(&Value::Null)).is_err(), "null is no term");
    assert_eq!(term_days(Some(&json!(90))).unwrap(), Some(90));
    assert_eq!(term_days(Some(&json!(1))).unwrap(), Some(1));
    let max = crate::constants::APPROVAL_MAX_DAYS;
    assert_eq!(term_days(Some(&json!(max))).unwrap(), Some(max));
    for bad in [json!(0), json!(max + 1), json!(-5), json!("1"), json!(2.5)] {
        assert!(term_days(Some(&bad)).is_err(), "{bad}");
    }
}

/// A field the route does not know is refused, so a misspelt term never
/// stores an approval without an end; so is a `null` term, and only an
/// absent `days` means no end.
#[tokio::test]
async fn an_unknown_field_or_a_null_term_is_refused() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    for extra in [
        json!({"day": 90}),
        json!({"Days": 90}),
        json!({"expires_at": 1}),
        json!({"days": 90, "note": "x"}),
    ] {
        let (s, v) = f.approve_with(extra.clone()).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{extra}: {v}");
    }
    for extra in [json!({"days": null}), json!({"no_end": null})] {
        let (s, v) = f.approve_with(extra.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{extra}: {v}");
    }
    assert!(f.view().await.get("record").is_none());
    assert!(!f.publishes().await);

    let (s, v) = send(
        &f.router(),
        req(
            "DELETE",
            f.uri(),
            Some(&f.service_token(APPROVER)),
            Some(json!({"reason": "SUP-2", "days": 1})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
}

/// Over an approval in force that has an end, an approval without one is
/// refused unless it says `no_end: true`: a caller repeating a request that
/// names no term cannot make a dated approval endless.
#[tokio::test]
async fn removing_an_end_must_be_asked_for() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (s, dated) = f.approve_for(json!(90)).await;
    assert_eq!(s, StatusCode::CREATED, "{dated}");
    let (s, v) = f.put(f.approve_body()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"], "end_in_force", "{v}");
    assert_eq!(f.view().await["record"], dated["record"], "nothing written");

    for bad in [
        json!({"no_end": false}),
        json!({"no_end": "true"}),
        json!({"no_end": true, "days": 30}),
    ] {
        let (s, v) = f.approve_with(bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }

    let (s, v) = f.approve_with(json!({"no_end": true})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(v["record"].get("expires_at").is_none(), "{v}");
    assert_eq!(v["history"][0], dated["record"]);
    // With no end in force, `no_end` and the plain request are the same.
    let (s, again) = f.approve_with(json!({"no_end": true})).await;
    assert_eq!(s, StatusCode::OK, "{again}");
    assert_eq!(again["record"], v["record"]);

    // A lapsed approval is not in force: no flag is needed after it.
    f.lapse().await;
    let (s, v) = f.put(f.approve_body()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

/// A record whose end cannot be read: the view says so and grants nothing,
/// and a revocation clears it, so it is repaired through the routes.
#[tokio::test]
async fn an_unreadable_end_is_shown_and_cleared_by_a_revocation() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (s, v) = f.approve_for(json!(90)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    f.store.damage_publishing_approval_end(&f.user_id).await;
    let v = f.view().await;
    assert_eq!(v["record_unreadable"], true, "{v}");
    assert_eq!(v["approved"], false);
    assert!(!f.publishes().await);
    // It may have had an end: an approval over it must say whether it has.
    let (s, v) = f.put(f.approve_body()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"], "record_unreadable", "{v}");

    let (s, v) = send(
        &f.router(),
        req(
            "DELETE",
            f.uri(),
            Some(&f.service_token(APPROVER)),
            Some(json!({"reason": "SUP-3"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("record_unreadable").is_none(), "{v}");
    assert_eq!(v["history_unreadable"], 1, "{v}");
    let (s, v) = f.approve_for(json!(30)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(f.publishes().await);
}

/// The caller is checked before the body: a request without a valid token
/// gets 401 whatever its body, never a 422 naming the fields.
#[tokio::test]
async fn the_caller_is_checked_before_the_body() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    for method in ["PUT", "DELETE"] {
        let (s, v) = send(
            &f.router(),
            req(method, f.uri(), None, Some(json!({"day": 90, "handle": 1}))),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{method}: {v}");
        let text = v.to_string();
        assert!(!text.contains("day") && !text.contains("handle"), "{text}");
    }
}

/// A lapsed approval is revoked through the route like one in force, and
/// the record says who closed it.
#[tokio::test]
async fn a_lapsed_approval_is_revoked_through_the_route() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (s, v) = f.approve_for(json!(30)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    f.lapse().await;
    let (s, v) = send(
        &f.router(),
        req(
            "DELETE",
            f.uri(),
            Some(&f.service_token(APPROVER)),
            Some(json!({"reason": "SUP-4"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["record"]["removal_reason"], "SUP-4", "{v}");
    assert!(v["record"]["expires_at"].is_i64(), "{v}");
}

/// Approvals per account are bounded per hour, so a caller cannot push the
/// history's records past its bound quickly; a revocation is never limited.
#[tokio::test]
async fn approvals_per_account_are_limited_and_revocations_are_not() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let max = crate::constants::APPROVALS_PER_ACCOUNT_PER_HOUR;
    for k in 0..max {
        let (s, v) = f.approve_for(json!(30 + k)).await;
        assert_eq!(s, StatusCode::CREATED, "{k}: {v}");
    }
    let resp = f
        .router()
        .oneshot(req(
            "PUT",
            f.uri(),
            Some(&f.service_token(APPROVER)),
            Some(
                json!({"handle": f.handle, "reason": "SUP-1", "adult_confirmed": true, "days": 5}),
            ),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = resp.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=3600).contains(&retry), "{retry}");
    let (s, v) = send(
        &f.router(),
        req(
            "DELETE",
            f.uri(),
            Some(&f.service_token(APPROVER)),
            Some(json!({"reason": "SUP-2"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["approved"], false);
}

/// Each 409 names its case in a machine-readable code.
#[tokio::test]
async fn each_conflict_carries_its_code() {
    use super::ApprovalError;
    for (e, code) in [
        (ApprovalError::Conflict, "changed_concurrently"),
        (ApprovalError::WouldRemoveEnd, "end_in_force"),
        (ApprovalError::RecordUnreadable, "record_unreadable"),
    ] {
        let resp = axum::response::IntoResponse::into_response(e);
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], code);
        assert!(v["message"].as_str().is_some_and(|m| !m.is_empty()));
    }
}

/// The view's `market` source: a lifetime answer is shown, a prepaid term
/// is not publishing, a lookup that failed is never "no", and a link check
/// that failed does not hide a lifetime answer.
#[test]
fn the_market_source_reads_both_market_answers() {
    use crate::market::MarketGrant;
    use crate::market::subscription::Subscription as S;
    let publish = || MarketGrant::Granted(vec![ENTITLEMENT_CREATOR_PUBLISH.to_string()]);
    let play = || MarketGrant::Granted(vec![crate::constants::ENTITLEMENT_ONLINE_PLAY.to_string()]);
    let cases = [
        (MarketGrant::NotGranted, S::Lifetime, Some(true)),
        (MarketGrant::NotGranted, S::Active, Some(false)),
        (MarketGrant::NotGranted, S::None, Some(false)),
        (MarketGrant::NotGranted, S::Unavailable, None),
        (MarketGrant::NotGranted, S::Unconfirmed, None),
        (MarketGrant::Unavailable, S::Lifetime, Some(true)),
        (MarketGrant::Unavailable, S::None, None),
        (MarketGrant::Unavailable, S::Active, None),
        (publish(), S::Unavailable, Some(true)),
        (publish(), S::None, Some(true)),
        (play(), S::None, Some(false)),
        (play(), S::Active, Some(false)),
        (play(), S::Unavailable, None),
        (play(), S::Lifetime, Some(true)),
    ];
    for (linked, answered, expected) in cases {
        assert_eq!(
            super::market_view(&linked, answered),
            expected,
            "{linked:?} / {answered:?}"
        );
    }
}

/// An App Store pass for `user` (online play), active for an hour.
async fn with_pass(f: &mut Fixture) {
    use crate::app_store::{AppStoreApp, Grant};
    const PASS: &str = "com.example.game.pass.monthly";
    let mut cfg = AppStoreConfig::for_tests(Vec::new());
    cfg.apps.push(AppStoreApp {
        bundle_id: "com.example.game".into(),
        app_apple_id: 4_242,
        products: std::collections::HashMap::from([(PASS.to_string(), Grant::OnlinePlay)]),
        creator_access_prefix: None,
        environments: [Environment::Production].into(),
    });
    f.state.app_store = Arc::new(Some(cfg));
    let now = Utc::now().timestamp();
    let otid = Uuid::new_v4().as_u128().to_string();
    f.store
        .put_app_store_state(
            &f.user_id,
            &AppStoreRecord {
                original_transaction_id: otid.clone(),
                transaction_id: Some(otid),
                product_id: PASS.into(),
                environment: Environment::Production,
                purchase_at: None,
                expires_at: now + 3600,
                grace_expires_at: None,
                revoked_at: None,
                last_signed_at: now,
                will_renew: None,
            },
            GraceUpdate::Keep,
        )
        .await
        .unwrap();
}

/// A sign-in asks the market about publishing even when an App Store pass
/// already grants online play: a lifetime answer is the account's only
/// publishing source.
#[tokio::test]
async fn a_sign_in_publishes_from_a_lifetime_answer_beside_a_pass() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    let market = crate::market::subscription::tests::Harness::new().await;
    f.state.market = Arc::new(Some(market.source_for_state()));
    with_pass(&mut f).await;
    market.hold_lifetime(&f.user_id);
    assert!(f.publishes().await);
    assert_eq!(market.hits(), 1);
}

/// The view's `market` source reads the lookup: a lifetime answer is shown
/// as granting, and a lookup that fails as unknown, never "no".
#[tokio::test]
async fn the_view_shows_the_lookups_answer() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    let market = crate::market::subscription::tests::Harness::new().await;
    f.state.market = Arc::new(Some(market.source_for_state()));
    let view = |f: &Fixture| {
        let (router, uri, token) = (f.router(), f.uri(), f.service_token(APPROVER));
        async move { send(&router, req("GET", uri, Some(&token), None)).await }
    };
    market.hold_lifetime(&f.user_id);
    let (s, v) = view(&f).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["sources"]["market"], true, "{v}");
    assert_eq!(v["publishing"], true, "{v}");

    let (other, _) = account(&f.store).await;
    f.user_id = other;
    market.answer_status(&other, 503);
    let (s, v) = view(&f).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["sources"]["market"], Value::Null, "{v}");
}
