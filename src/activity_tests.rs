//! Activity-log pseudonyms (#172). Tests that read or write an account return
//! early unless `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set, as CI's `test` job
//! sets it.

use super::*;
use crate::publishing_tests::{patreon_with, qualifying_snapshot};
use crate::test_helpers::{auth_cwt_aged, build_test_app_state, build_test_app_state_with_store};
use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum::routing::post;
use chrono::TimeZone;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const KAS: &str = "activity-kas";

/// Enabled Patreon state with the plaintext test sealer.
async fn sealing() -> PatreonState {
    patreon_with(Uuid::new_v4(), &qualifying_snapshot("consumer")).await
}

fn service_cwt(state: &AppState, client: &str) -> String {
    let claims =
        authnz_rs::cwt::ArkavoClaims::auth(&state.issuer, &format!("client:{client}"), 1, None)
            .with_arkavo_roles(vec!["service-account".into()]);
    authnz_rs::cwt::encode_for_header(
        &authnz_rs::cwt::mint(&claims, &state.cwt_signing_key, &state.cwt_kid).unwrap(),
    )
}

async fn ask(
    state: &AppState,
    patreon: &PatreonState,
    token: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let app = Router::new()
        .route("/activity/owner", post(owner_handler))
        .layer(Extension(state.clone()))
        .layer(Extension(patreon.clone()));
    let mut req = Request::post("/activity/owner");
    if let Some(token) = token {
        req = req.header("X-Auth-Token", token);
    }
    let resp = app
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// The vectors in `docs/activity-pseudonyms.md`.
#[test]
fn pseudonyms_match_the_contract() {
    let secret = [1u8; SECRET_LEN];
    assert_eq!(
        owner_value(&secret, "2026-12"),
        "https://arkavo.net/attr/log-reader/value/owner-3af1029a32ed1ce5bcff543ab88c7631"
    );
    assert_eq!(
        owner_value(&secret, "2027-01"),
        "https://arkavo.net/attr/log-reader/value/owner-edd9f8aac5ae5776334f56f9b7a16397"
    );
    assert_ne!(
        owner_value(&secret, "2026-12"),
        owner_value(&[2u8; SECRET_LEN], "2026-12")
    );
}

#[test]
fn an_answer_lasts_an_hour_but_never_past_its_month() {
    let at = |y, mo, d, h, mi| Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap();
    let mid = at(2026, 12, 4, 10, 0);
    assert_eq!(
        month_and_expiry(mid),
        ("2026-12".into(), mid.timestamp() + 3600)
    );
    assert_eq!(
        month_and_expiry(at(2026, 12, 31, 23, 30)),
        ("2026-12".into(), at(2027, 1, 1, 0, 0).timestamp())
    );
    assert_eq!(month_and_expiry(at(2027, 1, 1, 0, 0)).0, "2027-01");
}

#[tokio::test]
async fn only_a_listed_service_may_ask() {
    let state = build_test_app_state().await;
    let patreon = sealing().await;
    let body = json!({ "account": Uuid::new_v4() }).to_string();

    let (status, answer) = ask(&state, &patreon, None, &body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer, json!({ "error": "unauthorized" }));

    // Not another service, and not a person.
    for token in [
        service_cwt(&state, "arks-media"),
        auth_cwt_aged(&state, Uuid::new_v4(), 0),
    ] {
        let (status, answer) = ask(&state, &patreon, Some(&token), &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(answer, json!({ "error": "forbidden" }));
    }
}

#[tokio::test]
async fn a_malformed_request_or_missing_sealer_is_refused_before_any_read() {
    let state = build_test_app_state().await;
    let mut patreon = sealing().await;
    let kas = service_cwt(&state, KAS);
    let account = Uuid::new_v4();
    for body in [
        String::new(),
        json!({ "account": "someone" }).to_string(),
        // Only the current month can be asked for.
        json!({ "account": account, "month": "2026-11" }).to_string(),
    ] {
        let (status, answer) = ask(&state, &patreon, Some(&kas), &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer, json!({ "error": "invalid_request" }));
    }

    patreon.sealer = None;
    let body = json!({ "account": account }).to_string();
    let (status, answer) = ask(&state, &patreon, Some(&kas), &body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, json!({ "error": "activity_unavailable" }));
}

#[tokio::test]
async fn the_pseudonym_is_stable_until_the_account_is_deleted() {
    let Some(store) = crate::db::tests::local_store().map(Arc::new) else {
        return;
    };
    let state = build_test_app_state_with_store(store.clone());
    let patreon = sealing().await;
    let kas = service_cwt(&state, KAS);
    let mut owners = Vec::new();
    for _ in 0..2 {
        let name = format!("act-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let user = store.create_user(&name, "did:key:z6Mkactivity").await;
        let id = user.unwrap().user_id;
        let body = json!({ "account": id }).to_string();

        // First requests at the same moment agree on one secret.
        let (a, b) = tokio::join!(
            ask(&state, &patreon, Some(&kas), &body),
            ask(&state, &patreon, Some(&kas), &body)
        );
        assert_eq!(a.0, StatusCode::OK, "{}", a.1);
        assert_eq!(a.1["owner"], b.1["owner"]);
        let again = ask(&state, &patreon, Some(&kas), &body).await;
        assert_eq!(a.1["owner"], again.1["owner"]);
        owners.push((id, a.1["owner"].clone()));
    }
    assert_ne!(owners[0].1, owners[1].1);

    // Deleting the account deletes the secret with the row, at once.
    let id = owners[0].0;
    store
        .tombstone_account(&id, &format!("{id}.00"), None, Utc::now().timestamp())
        .await
        .unwrap();
    let body = json!({ "account": id }).to_string();
    let (status, answer) = ask(&state, &patreon, Some(&kas), &body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(answer, json!({ "error": "unknown_account" }));

    // And nothing can give a deleted account a new one.
    let sealed = TokenSealer::Plaintext.seal(&[9; SECRET_LEN]).await.unwrap();
    assert!(!store.set_activity_secret(&id, &sealed).await.unwrap());
}
