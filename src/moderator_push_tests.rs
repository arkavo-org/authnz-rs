use super::*;
use crate::test_helpers::{auth_cwt_aged, build_test_app_state, build_test_app_state_with_store};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request};
use axum::routing::{get, put};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

/// The client `build_test_app_state` lists in `MODERATOR_PUSH_CLIENT_IDS`.
const CLIENT: &str = "owner-kas-relay";

fn service_cwt(state: &AppState, client: &str) -> String {
    let claims =
        crate::cwt::ArkavoClaims::auth(&state.issuer, &format!("client:{client}"), 1, None)
            .with_arkavo_roles(vec!["service-account".into()]);
    crate::cwt::encode_for_header(
        &crate::cwt::mint(&claims, &state.cwt_signing_key, &state.cwt_kid).unwrap(),
    )
}

fn token() -> String {
    hex::encode([Uuid::new_v4().as_bytes().as_slice(), Uuid::new_v4().as_bytes()].concat())
}

async fn call(
    state: &AppState,
    method: Method,
    path: &str,
    auth: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Value) {
    let app = Router::new()
        .route("/me/moderator-push", put(put_own).delete(delete_own))
        .route("/moderators/push", get(list).delete(unregister))
        .layer(Extension(state.clone()));
    let mut req = Request::builder().method(method).uri(path);
    if let Some(t) = auth {
        req = req.header("X-Auth-Token", t);
    }
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let resp = app.oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let cache = resp
        .headers()
        .get(header::CACHE_CONTROL)
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, cache, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn device(user_id: Uuid, t: &str, at: i64) -> ModeratorPushDevice {
    ModeratorPushDevice {
        user_id,
        apns_token: t.to_string(),
        environment: "production".into(),
        registered_at: at,
    }
}

#[test]
fn a_registration_moves_a_token_and_keeps_five_phones_an_account() {
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let tokens: Vec<String> = (0..7).map(|_| token()).collect();
    let mut devices = vec![device(b, &tokens[0], 1)];

    // The same phone, now signed in to A: it moves.
    register(&mut devices, a, &tokens[0], 2).unwrap();
    assert_eq!(devices, vec![device(a, &tokens[0], 2)]);

    for (i, t) in tokens[1..5].iter().enumerate() {
        register(&mut devices, a, t, 3 + i as i64).unwrap();
    }
    register(&mut devices, b, &tokens[5], 10).unwrap();
    assert_eq!(devices.iter().filter(|d| d.user_id == a).count(), 5);

    // A sixth phone replaces A's oldest; B's is untouched.
    register(&mut devices, a, &tokens[6], 11).unwrap();
    let own: Vec<&str> = devices
        .iter()
        .filter(|d| d.user_id == a)
        .map(|d| d.apns_token.as_str())
        .collect();
    assert_eq!(own, [&tokens[1], &tokens[2], &tokens[3], &tokens[4], &tokens[6]]);
    assert!(devices.contains(&device(b, &tokens[5], 10)));

    // A repeat refreshes and moves to the end.
    register(&mut devices, a, &tokens[2], 12).unwrap();
    assert_eq!(devices.last(), Some(&device(a, &tokens[2], 12)));
    assert_eq!(devices.iter().filter(|d| d.user_id == a).count(), 5);
}

#[test]
fn past_the_total_nothing_is_added() {
    let mut devices: Vec<_> = (0..MAX_DEVICES_TOTAL)
        .map(|_| device(Uuid::new_v4(), &token(), 1))
        .collect();
    let before = devices.clone();
    assert_eq!(register(&mut devices, Uuid::new_v4(), &token(), 2), Err(Full));
    assert_eq!(devices, before);
    // A phone already registered still moves, since it frees its place.
    let moved = before[0].apns_token.clone();
    register(&mut devices, Uuid::new_v4(), &moved, 3).unwrap();
    assert_eq!(devices.len(), MAX_DEVICES_TOTAL);
}

#[test]
fn a_token_is_lowercase_hex_and_logged_only_as_a_hash() {
    let t = token();
    assert!(is_apns_token(&t));
    assert!(!is_apns_token(&t.to_uppercase()));
    assert!(!is_apns_token(&t[..63]));
    assert!(!is_apns_token(&"a".repeat(201)));
    let r = token_ref(&t);
    assert_eq!(r.len(), 12);
    assert!(!t.contains(&r));
}

/// Decided before any store read.
#[tokio::test]
async fn who_may_call_and_what_a_body_must_be() {
    let state = build_test_app_state().await;
    let t = token();
    let reg = json!({ "apns_token": t, "environment": "production" });

    for (method, path, body) in [
        (Method::PUT, "/me/moderator-push", reg.clone()),
        (Method::DELETE, "/me/moderator-push", json!({ "apns_token": t })),
        (Method::GET, "/moderators/push", Value::Null),
        (Method::DELETE, "/moderators/push", json!({ "apns_token": t })),
    ] {
        for auth in [None, Some("not-a-token")] {
            let (st, _, b) = call(&state, method.clone(), path, auth, Some(body.clone())).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert_eq!(b, json!({ "error": "unauthorized" }));
        }
    }

    // The service routes: a listed client only; a person is forbidden.
    let person = auth_cwt_aged(&state, Uuid::new_v4(), 0);
    let other = service_cwt(&state, "arks-media");
    for auth in [&person, &other] {
        let (st, _, b) = call(&state, Method::GET, "/moderators/push", Some(auth), None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(b, json!({ "error": "forbidden" }));
    }
    // A service token is not a person.
    let relay = service_cwt(&state, CLIENT);
    let (st, _, _) =
        call(&state, Method::PUT, "/me/moderator-push", Some(&relay), Some(reg.clone())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    for (body, error) in [
        (json!({ "apns_token": t }), "invalid_request"),
        (json!({ "apns_token": t, "environment": "production", "x": 1 }), "invalid_request"),
        (json!({ "apns_token": t, "environment": "development" }), "invalid_push"),
        (json!({ "apns_token": t.to_uppercase(), "environment": "production" }), "invalid_push"),
    ] {
        let (st, cache, b) =
            call(&state, Method::PUT, "/me/moderator-push", Some(&person), Some(body)).await;
        assert_eq!((st, b), (StatusCode::BAD_REQUEST, json!({ "error": error })));
        assert_eq!(cache.as_deref(), Some("no-store"));
    }
    let (st, _, b) = call(
        &state,
        Method::DELETE,
        "/moderators/push",
        Some(&relay),
        Some(json!({ "apns_token": "zz" })),
    )
    .await;
    assert_eq!((st, b), (StatusCode::BAD_REQUEST, json!({ "error": "invalid_push" })));
}

fn grant() -> crate::db::ModeratorRecord {
    crate::db::ModeratorRecord {
        reason: "test".into(),
        granted_by: "client:moderator-admin".into(),
        granted_at: Utc::now().timestamp(),
        removed_by: None,
        removed_at: None,
        removal_reason: None,
    }
}

async fn listed(state: &AppState) -> Vec<String> {
    let relay = service_cwt(state, CLIENT);
    let (st, cache, body) = call(state, Method::GET, "/moderators/push", Some(&relay), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cache.as_deref(), Some("no-store"));
    body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            assert_eq!(d["environment"], "production");
            assert_eq!(d.as_object().unwrap().len(), 2, "no account id");
            d["apns_token"].as_str().unwrap().to_string()
        })
        .collect()
}

/// Needs `AUTHNZ_TEST_DYNAMODB_ENDPOINT`; returns early without it. The
/// registrations are one shared item, so this checks only its own tokens.
#[tokio::test]
async fn a_moderators_phones_are_listed_while_the_role_is_held() {
    let Some(store) = crate::db::tests::local_store() else {
        return;
    };
    let store = Arc::new(store);
    let state = build_test_app_state_with_store(store.clone());
    let name = |p: &str| format!("{p}-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let moderator = store.create_user(&name("mp"), "did:key:z6Mkmp").await.unwrap();
    let viewer = store.create_user(&name("mv"), "did:key:z6Mkmv").await.unwrap();
    store.grant_moderator(&moderator.user_id, &grant()).await.unwrap();
    let m_auth = auth_cwt_aged(&state, moderator.user_id, 0);
    let v_auth = auth_cwt_aged(&state, viewer.user_id, 0);
    let relay = service_cwt(&state, CLIENT);
    let reg = |t: &str| Some(json!({ "apns_token": t, "environment": "production" }));

    // Not a moderator: refused, never stored.
    let vt = token();
    let (st, _, b) = call(&state, Method::PUT, "/me/moderator-push", Some(&v_auth), reg(&vt)).await;
    assert_eq!((st, b), (StatusCode::FORBIDDEN, json!({ "error": "not_moderator" })));
    assert!(!listed(&state).await.contains(&vt));

    let phones: Vec<String> = (0..6).map(|_| token()).collect();
    for t in &phones {
        let (st, cache, _) =
            call(&state, Method::PUT, "/me/moderator-push", Some(&m_auth), reg(t)).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        assert_eq!(cache.as_deref(), Some("no-store"));
    }
    let now = listed(&state).await;
    assert!(!now.contains(&phones[0]), "the sixth replaced the oldest");
    assert!(phones[1..].iter().all(|t| now.contains(t)));

    // APNs said unregistered: that token only, and again is fine.
    for _ in 0..2 {
        let (st, _, _) = call(
            &state,
            Method::DELETE,
            "/moderators/push",
            Some(&relay),
            Some(json!({ "apns_token": phones[1] })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    // Sign-out: the viewer can't remove the moderator's phone; the owner can.
    let gone = json!({ "apns_token": phones[2] });
    let (st, _, _) =
        call(&state, Method::DELETE, "/me/moderator-push", Some(&v_auth), Some(gone.clone())).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(listed(&state).await.contains(&phones[2]));
    let (st, _, _) =
        call(&state, Method::DELETE, "/me/moderator-push", Some(&m_auth), Some(gone)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let now = listed(&state).await;
    assert!(!now.contains(&phones[1]) && !now.contains(&phones[2]));
    assert!(phones[3..].iter().all(|t| now.contains(t)));

    // The role removed: none listed at once, and the hook erases them.
    store
        .remove_moderator(&moderator.user_id, "client:moderator-admin", Utc::now().timestamp(), "t")
        .await
        .unwrap();
    let now = listed(&state).await;
    assert!(phones.iter().all(|t| !now.contains(t)));
    forget_on_role_removal(&state, &moderator.user_id).await;
    let (_, stored) = store.read_moderator_push().await.unwrap();
    assert!(stored.iter().all(|d| d.user_id != moderator.user_id));

    // Granted again, registered, then deleted: never listed, and the
    // sweep's step erases the phone.
    store.grant_moderator(&moderator.user_id, &grant()).await.unwrap();
    let last = token();
    let (st, _, _) = call(&state, Method::PUT, "/me/moderator-push", Some(&m_auth), reg(&last)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(listed(&state).await.contains(&last));
    store
        .tombstone_account(
            &moderator.user_id,
            &format!("{}.{}", moderator.user_id, "0".repeat(32)),
            None,
            2,
        )
        .await
        .unwrap();
    assert!(!listed(&state).await.contains(&last));
    let (st, _, _) = call(&state, Method::PUT, "/me/moderator-push", Some(&m_auth), reg(&token())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(store.remove_moderator_push_of(&moderator.user_id).await.unwrap(), 1);
    let (_, stored) = store.read_moderator_push().await.unwrap();
    assert!(stored.iter().all(|d| d.user_id != moderator.user_id));
}
