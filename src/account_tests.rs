//! Account deletion (#88) through the real handlers against DynamoDB Local.
//! Every test returns early unless `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set, as
//! CI's `test` job sets it.

use crate::agent_plane_tests::{Plane, READ, authorize_body, enroll_body, fresh_agent};
use crate::db::DeletionState;
use crate::device_check::DeviceBinding;
use crate::patreon::PatreonState;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::{delete, get};
use axum::{Extension, Router};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

pub(crate) fn patreon_off() -> PatreonState {
    PatreonState::new(
        None,
        None,
        fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None),
    )
}

/// The agent plane's routes plus the deletion endpoints.
fn router(p: &Plane) -> Router {
    router_for(&p.state)
}

fn router_for(state: &crate::AppState) -> Router {
    crate::agent_plane_tests::router(state.clone()).merge(
        Router::new()
            .route("/account", delete(crate::account::delete_account))
            .route(
                "/account/deletions/:id",
                get(crate::account::get_deletion_status),
            )
            .layer(Extension(state.clone()))
            .layer(Extension(patreon_off()))
            .layer(Extension(crate::apple_tokens::AppleTokens::disabled())),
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

async fn delete_account(app: &Router, token: &str) -> (StatusCode, Value) {
    send(
        app,
        Request::delete("/account")
            .header("X-Auth-Token", token)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn status(app: &Router, id: &str) -> (StatusCode, Value) {
    send(
        app,
        Request::get(format!("/account/deletions/{id}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

fn binding(device_id: &str, user_id: Uuid) -> DeviceBinding {
    DeviceBinding {
        device_id: device_id.to_string(),
        user_id,
        public_key: vec![4; 65],
        counter: 0,
        app_id: "app".into(),
        app_env: Some(crate::device_check::AppEnv::Production),
        key_policy_verified: false,
        validation_category: None,
        created_at: 1,
        updated_at: 1,
    }
}

/// The whole lifecycle: accept, refuse the account's tokens, sweep, complete.
#[tokio::test]
async fn deletion_removes_the_account_then_everything_bound_to_it() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let (uid, cwt) = p.user(&[READ]).await;
    let username = p
        .store
        .get_user_by_id(&uid)
        .await
        .unwrap()
        .unwrap()
        .username;
    let handle = format!("{username}.arkavo.social");
    let suffix = Uuid::new_v4().simple().to_string();

    // Bind things to the account in every other table.
    p.store
        .put_handle(&handle, "did:webvh:x", &uid)
        .await
        .unwrap();
    p.store
        .link_identity(uid, "apple", &format!("apple-{suffix}"))
        .await
        .unwrap();
    p.store
        .link_identity(uid, "google", &format!("google-{suffix}"))
        .await
        .unwrap();
    let device = format!("dev-{suffix}");
    p.store
        .create_device_binding(&binding(&device, uid))
        .await
        .unwrap();
    let agent = fresh_agent();
    let did = crate::agent_plane_tests::did_key(&agent);
    let (st, body) = p
        .authorize(("X-Auth-Token", &cwt), authorize_body(&agent, "", false))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let gsk = fresh_agent();
    let (st, body) = p
        .post_json(
            "/guardians",
            ("X-Auth-Token", &cwt),
            enroll_body(uid, &gsk, "pager"),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let gid = body["guardian_id"].as_str().unwrap().to_string();

    // Accept.
    let (st, body) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "pending");
    let id = body["deletion_id"].as_str().unwrap().to_string();
    assert_eq!(
        body["completes_by"].as_i64().unwrap() - body["requested_at"].as_i64().unwrap(),
        crate::constants::ACCOUNT_DELETION_COMPLETES_WITHIN_SECONDS
    );

    // The account is gone at once, and its handle retired.
    assert!(p.store.get_user_by_id(&uid).await.unwrap().is_none());
    assert!(p.store.get_user_by_name(&username).await.unwrap().is_none());
    let retired = retired_at(&p, &handle).await;
    let row = p.store.raw_credentials_item(&uid).await.unwrap();
    for gone in [
        "username",
        "credentials",
        "did",
        "entitlements",
        "webvh_log",
    ] {
        assert!(!row.contains_key(gone), "tombstone still has {gone}");
    }

    // A retry reports the same deletion.
    let (st, again) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{again}");
    assert_eq!(again["deletion_id"], id.as_str());
    let (st, s) = status(&app, &id).await;
    assert_eq!(st, StatusCode::OK, "{s}");
    assert_eq!(s["status"], "pending");

    // The account's still-unexpired token acts for nothing.
    let (st, _) = p
        .authorize(
            ("X-Auth-Token", &cwt),
            authorize_body(&fresh_agent(), "", false),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = p
        .post_json(
            "/guardians",
            ("X-Auth-Token", &cwt),
            enroll_body(uid, &fresh_agent(), "late"),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Sweep (the handler schedules it after the grace; run it now).
    crate::account::run_once(
        &p.store,
        &patreon_off(),
        &crate::apple_tokens::AppleTokens::disabled(),
        &uid,
    )
    .await
    .unwrap();
    assert_eq!(
        p.store
            .get_identity_link("apple", &format!("apple-{suffix}"))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        p.store
            .get_identity_link("google", &format!("google-{suffix}"))
            .await
            .unwrap(),
        None
    );
    assert!(p.store.get_device_binding(&device).await.unwrap().is_none());
    assert!(p.store.get_patreon_link(uid).await.unwrap().is_none());
    assert_eq!(
        retired_at(&p, &handle).await,
        retired,
        "the sweep keeps the first retirement"
    );
    let d = p.store.get_agent_delegation(&did).await.unwrap().unwrap();
    assert!(d.revoked_at.is_some(), "delegation not revoked");
    assert_eq!(d.name, "");
    assert_eq!(d.delegator_username, None);
    let g = p.store.get_guardian(&gid).await.unwrap().unwrap();
    assert!(g.revoked_at.is_some(), "guardian not revoked");
    assert_eq!(g.name, "");

    let (st, s) = status(&app, &id).await;
    assert_eq!(st, StatusCode::OK, "{s}");
    assert_eq!(s["status"], "completed");
    assert!(s["completed_at"].as_i64().is_some());
    let row = p.store.raw_credentials_item(&uid).await.unwrap();
    assert!(
        !row.contains_key("deletion_handle"),
        "username kept past completion"
    );

    // A second sweep is a no-op.
    crate::account::run_once(
        &p.store,
        &patreon_off(),
        &crate::apple_tokens::AppleTokens::disabled(),
        &uid,
    )
    .await
    .unwrap();
    assert_eq!(
        p.store
            .get_account_deletion(&uid)
            .await
            .unwrap()
            .unwrap()
            .state,
        DeletionState::Completed
    );
}

#[tokio::test]
async fn deletion_needs_a_fresh_passkey_auth_token() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let (uid, _) = p.user(&[]).await;

    let stale = crate::test_helpers::auth_cwt_aged(&p.state, uid, 301);
    let (st, body) = delete_account(&app, &stale).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    let registration = crate::authn::mint_registration_token(
        &p.state,
        &uid,
        None,
        None,
        crate::cwt::cnf_from_ed25519(&[7u8; 32], b"kid"),
    )
    .await
    .unwrap();
    let (st, body) = delete_account(&app, &registration).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    let (st, _) = send(
        &app,
        Request::delete("/account").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // An account that never existed.
    let ghost = crate::authn::mint_auth_token(&p.state, &Uuid::new_v4(), false, None, None)
        .await
        .unwrap();
    let (st, body) = delete_account(&app, &ghost).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // None of that deleted anything.
    assert!(p.store.get_user_by_id(&uid).await.unwrap().is_some());
}

#[tokio::test]
async fn the_status_endpoint_needs_the_whole_id() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let (uid, cwt) = p.user(&[]).await;
    let (_, body) = delete_account(&app, &cwt).await;
    let id = body["deletion_id"].as_str().unwrap();

    let forged = format!("{uid}.{}", "0".repeat(32));
    for bad in [forged.as_str(), &uid.to_string(), "nonsense"] {
        let (st, _) = status(&app, bad).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{bad}");
    }
    let (st, _) = status(&app, id).await;
    assert_eq!(st, StatusCode::OK);
}

/// Nothing written after the tombstone lands on it or recreates the account.
#[tokio::test]
async fn writes_after_deletion_are_refused() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let (uid, cwt) = p.user(&[READ]).await;
    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);

    assert!(p.store.put_webvh_log(&uid, "{}").await.is_err());
    assert!(p.store.put_user_entitlements(&uid, &[]).await.is_err());
    let sus = crate::db::PublishingSuspension {
        reason: "r".into(),
        report_id: None,
        suspended_by: "client:mod".into(),
        suspended_at: 1,
    };
    assert_eq!(
        p.store.set_publishing_suspension(&uid, &sus).await.unwrap(),
        crate::db::SuspensionSet::UserNotFound
    );
    assert_eq!(p.store.get_publishing_suspension(&uid).await.unwrap(), None);
    // A webvh log for a user that never existed is not an upsert either.
    assert!(p.store.put_webvh_log(&Uuid::new_v4(), "{}").await.is_err());

    let row = p.store.raw_credentials_item(&uid).await.unwrap();
    assert!(!row.contains_key("webvh_log"));
    assert!(!row.contains_key("entitlements"));
    assert!(!row.contains_key("publishing_suspension"));
}

/// The handle row is retired: kept, naming neither a DID nor an account.
/// Returns its `retired_at`.
async fn retired_at(p: &Plane, handle: &str) -> i64 {
    let row = p
        .store
        .raw_handle_item(handle)
        .await
        .expect("a retired handle keeps its row");
    assert!(!row.contains_key("did"), "a retired handle still resolves");
    assert!(
        !row.contains_key("user_id"),
        "a retired handle still names the account"
    );
    row.get("retired_at")
        .and_then(|v| v.as_n().ok())
        .expect("retired_at")
        .parse()
        .unwrap()
}

/// A deleted account's handle is never issued again (#132).
#[tokio::test]
async fn a_deleted_accounts_handle_is_never_issued_again() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let handle_of = |uid: Uuid| {
        let store = p.store.clone();
        async move { store.get_user_by_id(&uid).await.unwrap().unwrap().handle }
    };

    // A published handle is retired in the request, and nobody can claim it.
    let (uid, cwt) = p.user(&[]).await;
    let handle = handle_of(uid).await;
    p.store
        .put_handle(&handle, "did:webvh:old", &uid)
        .await
        .unwrap();
    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    retired_at(&p, &handle).await;
    assert!(p.store.handle_has_row(&handle).await.unwrap());
    assert!(matches!(
        p.store
            .put_handle(&handle, "did:webvh:new", &Uuid::new_v4())
            .await,
        Err(crate::db::DynamoDBError::LinkConflict)
    ));

    // An account with no handle row (registered without a did:webvh signer)
    // still had its handle issued: deletion writes it retired.
    let (uid, cwt) = p.user(&[]).await;
    let handle = handle_of(uid).await;
    assert!(!p.store.handle_has_row(&handle).await.unwrap());
    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    retired_at(&p, &handle).await;

    // Retirement never writes a row it does not find held: a missing row
    // could be a handle a new account is being issued. The claim before the
    // tombstone is what makes the row exist, and on its own it already
    // refuses a registrant, should the retirement in the request fail.
    let handle = format!("unclaimed-{}.arkavo.social", Uuid::new_v4().simple());
    let uid = Uuid::new_v4();
    p.store
        .retire_handle_if_owned(&handle, &uid, 1)
        .await
        .unwrap();
    assert!(!p.store.handle_has_row(&handle).await.unwrap());
    p.store
        .claim_handle_row(&handle, &uid, "did:key:z6Mkunclaimed")
        .await
        .unwrap();
    assert!(p.store.handle_has_row(&handle).await.unwrap());
    assert_eq!(p.store.handle_owner(&handle).await, Some(uid.to_string()));

    // Another account's row (a handle reissued before 0.27.1) is left alone,
    // by the request and by the sweep.
    let (uid, cwt) = p.user(&[]).await;
    let handle = handle_of(uid).await;
    let other = Uuid::new_v4();
    p.store
        .put_handle(&handle, "did:webvh:other", &other)
        .await
        .unwrap();
    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    crate::account::run_once(
        &p.store,
        &patreon_off(),
        &crate::apple_tokens::AppleTokens::disabled(),
        &uid,
    )
    .await
    .unwrap();
    assert_eq!(p.store.handle_owner(&handle).await, Some(other.to_string()));
    let row = p.store.raw_handle_item(&handle).await.unwrap();
    assert!(!row.contains_key("retired_at"));
}

/// A handle row from before 0.6.0 names no owner. Deleting the account it
/// was written for (the row holds the account's DID) claims and retires it,
/// so the DID stops resolving. One that holds another DID is left alone.
#[tokio::test]
async fn deletion_retires_a_handle_row_from_before_owners_were_recorded() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let handle_of = |uid: Uuid| {
        let store = p.store.clone();
        async move { store.get_user_by_id(&uid).await.unwrap().unwrap().handle }
    };
    let (uid, cwt) = p.user(&[]).await;
    let handle = handle_of(uid).await;
    let did = p.store.get_user_by_id(&uid).await.unwrap().unwrap().did;
    p.store.put_legacy_handle_row(&handle, &did).await;
    assert_eq!(p.store.handle_owner(&handle).await, None);
    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    retired_at(&p, &handle).await;

    // A row that holds another DID was not written for this account.
    let (uid, cwt) = p.user(&[]).await;
    let handle = handle_of(uid).await;
    p.store
        .put_legacy_handle_row(&handle, "did:key:z6Mksomeoneelse")
        .await;
    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    crate::account::run_once(
        &p.store,
        &patreon_off(),
        &crate::apple_tokens::AppleTokens::disabled(),
        &uid,
    )
    .await
    .unwrap();
    let row = p.store.raw_handle_item(&handle).await.unwrap();
    assert!(!row.contains_key("retired_at"));
    assert!(!row.contains_key("user_id"));
    assert_eq!(
        row.get("did").and_then(|v| v.as_s().ok()).map(String::as_str),
        Some("did:key:z6Mksomeoneelse")
    );
}

/// Every OIDC path that trusts a token refuses a deleted account's.
#[tokio::test]
async fn oidc_refuses_a_deleted_accounts_tokens() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let (uid, cwt) = p.user(&[READ]).await;
    let mut oidc = (*crate::oidc::tests::test_oidc_config()).clone();
    oidc.clients.insert(
        "test-client".into(),
        crate::oidc::OidcClient {
            client_id: "test-client".into(),
            client_secret: None,
            redirect_uris: vec!["https://rp.example/cb".into()],
        },
    );
    let oidc = std::sync::Arc::new(oidc);
    let access = crate::oidc::mint_access_token(
        &p.state,
        &format!("arkavo:{uid}"),
        "test-client",
        Some(crate::oidc::AccessTokenExtras {
            idp: "webauthn".into(),
            arkavo_user: Some(crate::cwt::ArkavoUserClaims {
                account_id: uid.to_string(),
                roles: vec!["user".into()],
                entitlements: vec![READ.into()],
                derived_entitlements: vec![],
                patreon: None,
            }),
            ..Default::default()
        }),
        None,
    )
    .await
    .unwrap();
    let userinfo = |token: String| {
        let (state, oidc) = (p.state.clone(), oidc.clone());
        async move {
            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
            crate::oidc::userinfo(Extension(state), Extension(oidc), headers)
                .await
                .status()
        }
    };

    assert!(
        crate::oidc::resolve_from_arkavo_jwt(&p.state, &oidc, &cwt)
            .await
            .is_ok()
    );
    assert_eq!(userinfo(access.clone()).await, StatusCode::OK);

    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);

    assert!(
        crate::oidc::resolve_from_arkavo_jwt(&p.state, &oidc, &cwt)
            .await
            .is_err()
    );
    assert_eq!(userinfo(access).await, StatusCode::UNAUTHORIZED);
}

/// An agent token minted before the deletion stops working at once: the
/// request revokes the delegation, and the status the platform checks refuses
/// an agent whose owner is deleted even where the row was not revoked.
#[tokio::test]
async fn a_deleted_accounts_agents_stop_at_once() {
    use crate::agent_plane_tests::{STATUS_CLIENT, service_cwt};
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let status_cwt = service_cwt(&p, STATUS_CLIENT);

    // Through the endpoint: revoked in the request, before any sweep.
    let (_, cwt) = p.user(&[READ]).await;
    let agent = fresh_agent();
    let did = crate::agent_plane_tests::did_key(&agent);
    let (st, body) = p
        .authorize(("X-Auth-Token", &cwt), authorize_body(&agent, "", false))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        p.status(&did, Some(&status_cwt)).await.status(),
        StatusCode::OK
    );
    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let d = p.store.get_agent_delegation(&did).await.unwrap().unwrap();
    assert!(d.revoked_at.is_some(), "not revoked by the request");
    assert_eq!(
        p.status(&did, Some(&status_cwt)).await.status(),
        StatusCode::NOT_FOUND
    );

    // A tombstone whose revocation never happened (it failed, or raced a
    // late authorize): the status and the token path still refuse it.
    let (uid, cwt) = p.user(&[READ]).await;
    let agent = fresh_agent();
    let did = crate::agent_plane_tests::did_key(&agent);
    let (st, body) = p
        .authorize(("X-Auth-Token", &cwt), authorize_body(&agent, "", false))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    p.store
        .tombstone_account(&uid, &format!("{uid}.{}", "a".repeat(32)), None, 1)
        .await
        .unwrap();
    let d = p.store.get_agent_delegation(&did).await.unwrap().unwrap();
    assert!(d.revoked_at.is_none());
    assert_eq!(
        p.status(&did, Some(&status_cwt)).await.status(),
        StatusCode::NOT_FOUND
    );
    let (st, body) = p.mint(&agent).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
}

/// Review Focus 3: the sweep deletes the `appstore#` link, so the same
/// subscription can be bound by another account afterwards.
#[tokio::test]
async fn sweep_frees_the_subscription_for_another_account() {
    use crate::db::LinkOutcome;
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let (a, cwt_a) = p.user(&[]).await;
    let (b, _) = p.user(&[]).await;
    let otid = Uuid::new_v4().as_u128().to_string();

    assert_eq!(
        p.store.bind_app_store_link(&otid, &a).await.unwrap(),
        LinkOutcome::Bound
    );
    assert_eq!(
        p.store.bind_app_store_link(&otid, &b).await.unwrap(),
        LinkOutcome::BoundElsewhere
    );

    let (st, body) = delete_account(&app, &cwt_a).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    crate::account::run_once(
        &p.store,
        &patreon_off(),
        &crate::apple_tokens::AppleTokens::disabled(),
        &a,
    )
    .await
    .unwrap();

    assert_eq!(p.store.app_store_link_owner(&otid).await.unwrap(), None);
    assert_eq!(
        p.store.bind_app_store_link(&otid, &b).await.unwrap(),
        LinkOutcome::Bound
    );
    assert_eq!(p.store.app_store_link_owner(&otid).await.unwrap(), Some(b));
}

/// #195: a key is bound once. Neither the same account (a re-attest, which
/// used to reset the counter) nor another account may bind it again, but an
/// SDK retry of the same put is not refused.
#[tokio::test]
async fn a_bound_key_is_never_bound_again() {
    let Some(p) = Plane::new().await else { return };
    let (uid, _) = p.user(&[]).await;
    let (other, _) = p.user(&[]).await;
    let key = format!("dev-once-{}", Uuid::new_v4().simple());
    let first = binding(&key, uid);
    p.store.create_device_binding(&first).await.unwrap();
    // The same item again: what a retry after a landed put sends.
    p.store.create_device_binding(&first).await.unwrap();
    p.store.update_device_counter(&key, 3, 0).await.unwrap();

    let mut reattest = binding(&key, uid);
    reattest.created_at = first.created_at + 1;
    reattest.updated_at = reattest.created_at;
    let mut elsewhere = binding(&key, other);
    elsewhere.created_at = first.created_at;
    for refused in [reattest, elsewhere] {
        assert!(matches!(
            p.store.create_device_binding(&refused).await,
            Err(crate::db::DynamoDBError::DeviceBindingConflict)
        ));
    }
    let stored = p.store.get_device_binding(&key).await.unwrap().unwrap();
    assert_eq!((stored.user_id, stored.counter), (uid, 3));
}

/// #114: a binding stores its App Attest environment, and one written
/// before it was stored (no `app_env` attribute) still reads, as `None`.
#[tokio::test]
async fn a_device_binding_keeps_its_app_environment() {
    let Some(p) = Plane::new().await else { return };
    let (uid, _) = p.user(&[]).await;
    let suffix = Uuid::new_v4().simple().to_string();

    let with_env = format!("dev-env-{suffix}");
    p.store
        .create_device_binding(&binding(&with_env, uid))
        .await
        .unwrap();
    let read = p
        .store
        .get_device_binding(&with_env)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.app_env, Some(crate::device_check::AppEnv::Production));

    let legacy = format!("dev-legacy-{suffix}");
    let mut b = binding(&legacy, uid);
    b.app_env = None;
    p.store.create_device_binding(&b).await.unwrap();
    let read = p.store.get_device_binding(&legacy).await.unwrap().unwrap();
    assert_eq!(read.app_env, None);
    assert_eq!(read.app_id, "app");
}

/// The client goes away once the account is gone but before the answer: the
/// handler is dropped, and the deletion still runs to its end.
#[tokio::test]
async fn a_client_that_disconnects_leaves_no_deletion_without_its_sweep() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let (uid, cwt) = p.user(&[READ]).await;
    let agent = fresh_agent();
    let did = crate::agent_plane_tests::did_key(&agent);
    let (st, body) = p
        .authorize(("X-Auth-Token", &cwt), authorize_body(&agent, "", false))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // `select!` drops the request as soon as the tombstone is there.
    tokio::select! {
        _ = delete_account(&app, &cwt) => {}
        _ = async {
            while p.store.get_account_deletion(&uid).await.unwrap().is_none() {
                tokio::task::yield_now().await;
            }
        } => {}
    }

    let revoked = async {
        loop {
            let agent = p.store.get_agent_delegation(&did).await.unwrap().unwrap();
            if agent.revoked_at.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), revoked)
        .await
        .expect("the deletion must go on without its client");
    assert!(crate::account::sweep_is_scheduled(&uid));
}

/// The process that accepted the deletion stopped before its sweep: a
/// retried request schedules it, and only one.
#[tokio::test]
async fn a_retried_deletion_schedules_a_sweep_that_was_lost() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let (uid, cwt) = p.user(&[READ]).await;
    let id = format!("{uid}.{}", "a".repeat(32));
    p.store
        .tombstone_account(&uid, &id, None, chrono::Utc::now().timestamp())
        .await
        .unwrap();
    assert!(!crate::account::sweep_is_scheduled(&uid));

    for _ in 0..2 {
        let (st, body) = delete_account(&app, &cwt).await;
        assert_eq!(st, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["deletion_id"], id);
    }
    assert!(crate::account::sweep_is_scheduled(&uid));

    // A finished one is only reported.
    let (done, cwt) = p.user(&[READ]).await;
    p.store
        .tombstone_account(&done, &format!("{done}.{}", "b".repeat(32)), None, 1)
        .await
        .unwrap();
    p.store.complete_account_deletion(&done, 2).await.unwrap();
    let (st, body) = delete_account(&app, &cwt).await;
    assert_eq!(
        (st, &body["status"]),
        (StatusCode::ACCEPTED, &"completed".into())
    );
    assert!(!crate::account::sweep_is_scheduled(&done));
}

// --------- The market's deletion signal (owner decision 2026-12-24) ---------

use crate::account::{SignalTiming, market_signal_is_scheduled, schedule_market_signal};
use crate::db::MarketSignal;
use crate::market::deletion::stand_in::{Market, token};
use std::sync::Arc;

/// Fast tries: none of the 20 minutes, 10 ms between tries.
fn quick(give_up: i64) -> SignalTiming {
    SignalTiming {
        delay: 0,
        gap: |_| std::time::Duration::from_millis(10),
        give_up,
    }
}

/// A live account tombstoned as if deleted at `deleted_at`.
async fn tombstoned_at(p: &Plane, deleted_at: i64) -> crate::db::AccountDeletion {
    let (uid, _) = p.user(&[]).await;
    let id = format!("{uid}.{}", "0".repeat(32));
    match p
        .store
        .tombstone_account(&uid, &id, None, deleted_at)
        .await
        .unwrap()
    {
        crate::db::Tombstoned::Created(d) => d,
        other => panic!("{other:?}"),
    }
}

/// Wait for a signal task, failing rather than hanging if it never ends.
async fn finished(task: tokio::task::JoinHandle<()>) {
    tokio::time::timeout(std::time::Duration::from_secs(30), task)
        .await
        .expect("the signal task ended")
        .unwrap();
}

async fn signal_of(p: &Plane, uid: &Uuid) -> Option<MarketSignal> {
    p.store
        .get_account_deletion(uid)
        .await
        .unwrap()
        .unwrap()
        .market_signal
}

#[tokio::test]
async fn deleting_an_account_schedules_the_market_signal_when_it_is_on() {
    let Some(p) = Plane::new().await else { return };
    let market = Market::answering(204).await;
    let mut on = p.state.clone();
    on.market = Arc::new(Some(market.source(Some(&token()))));
    let app = router_for(&on);

    let (uid, cwt) = p.user(&[]).await;
    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(market_signal_is_scheduled(&uid));
    // Not before the 20 minutes: nothing sent, nothing recorded.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(market.calls_for(&uid), 0);
    assert_eq!(signal_of(&p, &uid).await, None);
    // A retried request finds it scheduled already.
    let (st, _) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(market_signal_is_scheduled(&uid));

    // Without its token the signal is off.
    let mut off = p.state.clone();
    off.market = Arc::new(Some(market.source(None)));
    let (uid, cwt) = p.user(&[]).await;
    let (st, _) = delete_account(&router_for(&off), &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(!market_signal_is_scheduled(&uid));
}

#[tokio::test]
async fn the_market_is_told_until_it_answers_204() {
    let Some(p) = Plane::new().await else { return };
    let market = Market::answering(204).await;
    market.then_answer(&[503, 401]);
    let source = Arc::new(Some(market.source(Some(&token()))));
    let d = tombstoned_at(&p, chrono::Utc::now().timestamp()).await;
    let listed = |p: &Plane, uid: Uuid| {
        let store = p.store.clone();
        async move {
            store
                .list_unsignalled_deletions()
                .await
                .unwrap()
                .iter()
                .any(|d| d.user_id == uid)
        }
    };
    assert!(
        listed(&p, d.user_id).await,
        "a fresh tombstone is still to be told"
    );

    let task = schedule_market_signal(p.store.clone(), source.clone(), &d, quick(7 * 86400))
        .expect("scheduled");
    finished(task).await;
    assert_eq!(market.calls_for(&d.user_id), 3);
    assert_eq!(signal_of(&p, &d.user_id).await, Some(MarketSignal::Sent));
    assert!(!market_signal_is_scheduled(&d.user_id));
    assert!(!listed(&p, d.user_id).await, "told: not listed at startup");
    // A second record (another instance) changes nothing.
    p.store
        .record_market_signal(&d.user_id, MarketSignal::Abandoned, 0)
        .await
        .unwrap();
    assert_eq!(signal_of(&p, &d.user_id).await, Some(MarketSignal::Sent));

    // Told once: never again.
    let told = p
        .store
        .get_account_deletion(&d.user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(schedule_market_signal(p.store.clone(), source, &told, quick(7 * 86400)).is_none());
}

#[tokio::test]
async fn the_market_signal_gives_up_after_its_time_and_says_so() {
    let Some(p) = Plane::new().await else { return };
    let market = Market::answering(503).await;
    let source = Arc::new(Some(market.source(Some(&token()))));
    let now = chrono::Utc::now().timestamp();
    let d = tombstoned_at(&p, now - 3600).await;

    let task = schedule_market_signal(p.store.clone(), source, &d, quick(3600)).expect("scheduled");
    finished(task).await;
    assert_eq!(market.calls_for(&d.user_id), 1);
    assert_eq!(
        signal_of(&p, &d.user_id).await,
        Some(MarketSignal::Abandoned)
    );
}

#[tokio::test]
async fn deletions_from_before_the_signal_get_one_call_each_in_turn() {
    let Some(p) = Plane::new().await else { return };
    let month_ago = chrono::Utc::now().timestamp() - 30 * 86400;
    let (a, b) = (
        tombstoned_at(&p, month_ago).await,
        tombstoned_at(&p, month_ago).await,
    );
    let market = Market::answering(503).await;

    // The market is down: the first call fails and stops the rest; nothing
    // is recorded, so the next startup tries again.
    let source = Arc::new(market.source(Some(&token())));
    finished(tokio::spawn({
        let (store, source, due) = (p.store.clone(), source.clone(), [a.clone(), b.clone()]);
        async move { crate::account::signal_earlier(&store, &source, &due).await }
    }))
    .await;
    assert_eq!(market.calls().len(), 1);
    assert_eq!(market.calls_for(&a.user_id), 1);
    assert_eq!(signal_of(&p, &a.user_id).await, None);
    assert_eq!(signal_of(&p, &b.user_id).await, None);

    // Up again: one call each, both recorded.
    market.always_answer(204);
    finished(tokio::spawn({
        let (store, source, due) = (p.store.clone(), source.clone(), [a.clone(), b.clone()]);
        async move { crate::account::signal_earlier(&store, &source, &due).await }
    }))
    .await;
    assert_eq!(market.calls_for(&a.user_id), 2);
    assert_eq!(market.calls_for(&b.user_id), 1);
    assert_eq!(signal_of(&p, &a.user_id).await, Some(MarketSignal::Sent));
    assert_eq!(signal_of(&p, &b.user_id).await, Some(MarketSignal::Sent));

    // A 404 is that account's alone: skipped, unmarked, and the next goes on.
    let (c, e) = (
        tombstoned_at(&p, month_ago).await,
        tombstoned_at(&p, month_ago).await,
    );
    market.then_answer(&[404]);
    finished(tokio::spawn({
        let (store, source, due) = (p.store.clone(), source.clone(), [c.clone(), e.clone()]);
        async move { crate::account::signal_earlier(&store, &source, &due).await }
    }))
    .await;
    assert_eq!(market.calls_for(&c.user_id), 1);
    assert_eq!(market.calls_for(&e.user_id), 1);
    assert_eq!(signal_of(&p, &c.user_id).await, None);
    assert_eq!(signal_of(&p, &e.user_id).await, Some(MarketSignal::Sent));

    // A 429 is the market's limit: the same account goes again after its
    // Retry-After, and the pass goes on.
    let (f, g) = (
        tombstoned_at(&p, month_ago).await,
        tombstoned_at(&p, month_ago).await,
    );
    market.then_answer(&[429]);
    let started = std::time::Instant::now();
    finished(tokio::spawn({
        let (store, source, due) = (p.store.clone(), source.clone(), [f.clone(), g.clone()]);
        async move { crate::account::signal_earlier(&store, &source, &due).await }
    }))
    .await;
    assert!(started.elapsed() >= std::time::Duration::from_millis(900));
    assert_eq!(market.calls_for(&f.user_id), 2);
    assert_eq!(market.calls_for(&g.user_id), 1);
    assert_eq!(signal_of(&p, &f.user_id).await, Some(MarketSignal::Sent));
    assert_eq!(signal_of(&p, &g.user_id).await, Some(MarketSignal::Sent));
    // A limit that never lifts stops the pass like an outage: ten 429s in a
    // row, then the rest waits for the next start.
    let (h, j) = (
        tombstoned_at(&p, month_ago).await,
        tombstoned_at(&p, month_ago).await,
    );
    market.then_answer(&[429; 10]);
    finished(tokio::spawn({
        let (store, source, due) = (p.store.clone(), source.clone(), [h.clone(), j.clone()]);
        async move { crate::account::signal_earlier(&store, &source, &due).await }
    }))
    .await;
    assert_eq!(market.calls_for(&h.user_id), 10);
    assert_eq!(market.calls_for(&j.user_id), 0);
    assert_eq!(signal_of(&p, &h.user_id).await, None);
}

/// The catalog node's deletion job (docs/account-deletion-lookup.md) reads
/// `user_id` (S) and `deleted_at` (N) by `GetItem`. A contract: renaming
/// either, retyping it, or leaving `deleted_at` off a deleted account fails
/// here.
#[tokio::test]
async fn the_deletion_jobs_lookup_reads_two_attributes() {
    let Some(p) = Plane::new().await else { return };
    let app = router(&p);
    let (uid, cwt) = p.user(&[]).await;
    let names =
        |item: &std::collections::HashMap<String, aws_sdk_dynamodb::types::AttributeValue>| {
            let mut n: Vec<_> = item.keys().cloned().collect();
            n.sort();
            n
        };

    // Live: the row is found, without `deleted_at`.
    let live = p.store.deletion_job_lookup(&uid).await.expect("a live row");
    assert_eq!(names(&live), ["user_id"]);
    assert_eq!(
        live["user_id"].as_s().unwrap(),
        &uid.hyphenated().to_string()
    );

    let before = chrono::Utc::now().timestamp();
    let (st, body) = delete_account(&app, &cwt).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    let after = chrono::Utc::now().timestamp();

    // Deleted: `deleted_at` is there, a number, at once and after the sweep.
    for step in ["accepted", "completed"] {
        if step == "completed" {
            p.store
                .complete_account_deletion(&uid, after)
                .await
                .unwrap();
        }
        let gone = p
            .store
            .deletion_job_lookup(&uid)
            .await
            .expect("the tombstone");
        assert_eq!(names(&gone), ["deleted_at", "user_id"], "{step}");
        let id = gone["user_id"].as_s().unwrap();
        assert_eq!(id, &uid.to_string(), "{step}");
        assert_eq!(id, &id.to_lowercase(), "{step}: lowercase");
        let at: i64 = gone["deleted_at"].as_n().unwrap().parse().unwrap();
        assert!((before..=after).contains(&at), "{step}: {at}");
    }

    // Never an account: no item.
    assert!(p.store.deletion_job_lookup(&Uuid::new_v4()).await.is_none());
}
