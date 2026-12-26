//! The moderator role's admin endpoints, startup check and the person
//! tokens that carry it (#182). The refresh grant and code exchange are
//! covered in `oidc.rs`, the registration token in `authn.rs`, the device
//! token in `device_check.rs`.

use crate::AppState;
use crate::constants::{ROLE_MODERATOR, ROLE_USER};
use crate::cwt::ArkavoClaims;
use crate::oidc::AuthenticatedUser;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Extension, Router};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "moderator-admin";

#[test]
fn a_moderation_client_may_not_grant_moderators() {
    let moderation = vec!["arkavo-moderation".to_string()];
    let err =
        super::admin_client_ids(Some("ops, arkavo-moderation".into()), &moderation).unwrap_err();
    assert!(err.contains("arkavo-moderation"), "{err}");
    assert_eq!(
        super::admin_client_ids(Some(" ops ,".into()), &moderation).unwrap(),
        vec!["ops".to_string()]
    );
    assert!(
        super::admin_client_ids(None, &moderation)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_role_comes_after_user_and_never_rides_the_registration_claims() {
    let id = Uuid::new_v4();
    assert_eq!(
        AuthenticatedUser::webauthn(id, vec![]).roles,
        vec![ROLE_USER]
    );
    let m = AuthenticatedUser::webauthn(id, vec![]).with_moderator(true);
    assert_eq!(m.roles, vec![ROLE_USER, ROLE_MODERATOR]);
    assert_eq!(m.with_moderator(false).roles, vec![ROLE_USER]);
    let claims = crate::cwt::ArkavoUserClaims {
        account_id: id.to_string(),
        roles: vec![ROLE_USER.into(), ROLE_MODERATOR.into()],
        entitlements: vec![],
        derived_entitlements: vec![],
        patreon: None,
    };
    assert_eq!(claims.stored_only().roles, vec![ROLE_USER]);
}

#[test]
fn the_role_is_no_entitlement_and_no_default() {
    let role = vec![ROLE_MODERATOR.to_string()];
    assert!(crate::entitlements::validate_fqns(&role).is_err());
    assert!(crate::entitlements::parse_user_default_entitlements(Some(ROLE_MODERATOR)).is_err());
}

#[test]
fn a_person_carries_the_role_only_while_the_row_holds_it() {
    let mut record = crate::db::UserCredentials {
        user_id: Uuid::new_v4(),
        username: "m".into(),
        handle: "m.arkavo.social".into(),
        credentials: vec![],
        did: "did:key:z6Mk".into(),
        entitlements: vec![],
        apple_linked: false,
        moderator: true,
        publishing: None,
    };
    assert_eq!(
        AuthenticatedUser::person(&record).roles,
        vec![ROLE_USER, ROLE_MODERATOR]
    );
    record.moderator = false;
    assert_eq!(AuthenticatedUser::person(&record).roles, vec![ROLE_USER]);
}

struct Fixture {
    state: AppState,
    store: Arc<crate::db::DynamoDBStore>,
    user_id: Uuid,
}

impl Fixture {
    async fn new() -> Option<Self> {
        let store = Arc::new(crate::db::tests::local_store()?);
        let state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let user_id = store
            .create_user(
                &format!("mod-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6Mkmoderatorrole",
            )
            .await
            .unwrap()
            .user_id;
        Some(Self {
            state,
            store,
            user_id,
        })
    }

    fn router(&self) -> Router {
        Router::new()
            .route(
                "/admin/users/:id/moderator",
                get(super::get_moderator)
                    .put(super::put_moderator)
                    .delete(super::delete_moderator),
            )
            .route("/entities/:id", get(crate::entities::get_entity))
            .layer(Extension(crate::account_tests::patreon_off()))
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

#[tokio::test]
async fn only_the_admin_client_grants_and_every_change_is_kept() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let app = f.router();
    let uri = format!("/admin/users/{}/moderator", f.user_id);
    let body = json!({"reason": "community moderator"});
    let admin = f.service_token(ADMIN);

    // No token ⇒ 401. arks's moderation client, the entitlements admin and
    // a person's own passkey token ⇒ 403.
    let (s, _) = send(&app, req("PUT", uri.clone(), None, Some(body.clone()))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    for token in [
        f.service_token("moderation"),
        f.service_token("it"),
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
    }
    assert!(
        !f.store
            .get_user_by_id(&f.user_id)
            .await
            .unwrap()
            .unwrap()
            .moderator
    );

    // A reason is required.
    let (s, _) = send(
        &app,
        req(
            "PUT",
            uri.clone(),
            Some(&admin),
            Some(json!({"reason": "  "})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Grant: 201, then a repeat keeps the first record (200).
    let (s, v) = send(
        &app,
        req("PUT", uri.clone(), Some(&admin), Some(body.clone())),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["moderator"], true);
    assert_eq!(v["record"]["granted_by"], format!("client:{ADMIN}"));
    assert_eq!(v["record"]["reason"], "community moderator");
    let first_at = v["record"]["granted_at"].clone();
    let (s, v) = send(
        &app,
        req(
            "PUT",
            uri.clone(),
            Some(&admin),
            Some(json!({"reason": "again"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["record"]["reason"], "community moderator");
    assert_eq!(v["record"]["granted_at"], first_at);
    assert!(
        f.store
            .get_user_by_id(&f.user_id)
            .await
            .unwrap()
            .unwrap()
            .moderator
    );

    // The entity view shows the role, after `user`.
    let entity = format!("/entities/arkavo:{}", f.user_id);
    let reader = f.service_token("entity-reader");
    let (s, v) = send(&app, req("GET", entity.clone(), Some(&reader), None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["claims"]["arkavo_roles"],
        json!([ROLE_USER, ROLE_MODERATOR]),
        "{v}"
    );

    // Removal needs a reason too, and keeps the record.
    let (s, _) = send(&app, req("DELETE", uri.clone(), Some(&admin), None)).await;
    assert!(s.is_client_error(), "{s}");
    let (s, v) = send(
        &app,
        req(
            "DELETE",
            uri.clone(),
            Some(&admin),
            Some(json!({"reason": "stepped down"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["moderator"], false);
    assert_eq!(v["record"]["removed_by"], format!("client:{ADMIN}"));
    assert_eq!(v["record"]["removal_reason"], "stepped down");
    assert_eq!(v["record"]["granted_at"], first_at);
    assert!(
        !f.store
            .get_user_by_id(&f.user_id)
            .await
            .unwrap()
            .unwrap()
            .moderator
    );
    let (s, v) = send(&app, req("GET", entity, Some(&reader), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["claims"]["arkavo_roles"], json!([ROLE_USER]));

    // Removing again changes nothing; a new grant keeps the removed record.
    let (s, v) = send(
        &app,
        req(
            "DELETE",
            uri.clone(),
            Some(&admin),
            Some(json!({"reason": "again"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["record"]["removal_reason"], "stepped down");
    let (s, v) = send(&app, req("PUT", uri.clone(), Some(&admin), Some(body))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, v2) = send(&app, req("GET", uri, Some(&admin), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v2, v);
    assert_eq!(v["moderator"], true);
    assert_eq!(v["history"].as_array().unwrap().len(), 1);
    assert_eq!(v["history"][0]["removal_reason"], "stepped down");

    // An unknown account is 404.
    let (s, _) = send(
        &app,
        req(
            "PUT",
            format!("/admin/users/{}/moderator", Uuid::new_v4()),
            Some(&admin),
            Some(json!({"reason": "x"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_empty_admin_list_refuses_everyone() {
    let Some(mut f) = Fixture::new().await else {
        return;
    };
    f.state.moderator_admin_client_ids = Arc::new(vec![]);
    let app = f.router();
    let (s, _) = send(
        &app,
        req(
            "PUT",
            format!("/admin/users/{}/moderator", f.user_id),
            Some(&f.service_token(ADMIN)),
            Some(json!({"reason": "x"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}
