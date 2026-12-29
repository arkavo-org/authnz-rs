//! `GET /market/accounts/:handle`. The database tests return early unless
//! `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set.

use super::*;
use crate::db::DynamoDBStore;
use crate::market::{MarketConfig, MarketSource};
use axum::body::Body;
use axum::http::Request;
use axum::routing::get;
use axum::{Extension, Router};
use p256::ecdsa::SigningKey;
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

/// A secret made in the test, never committed.
fn secret() -> String {
    format!(
        "acct-{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )
}

fn source(token: Option<&str>) -> MarketSource {
    use p256::elliptic_curve::Generate;
    let key = SigningKey::generate();
    let cfg = MarketConfig::for_tests("https://market.example", "https://identity.example", &key);
    let source = MarketSource::new(cfg).unwrap();
    match token {
        Some(t) => {
            source.with_account_token(AccountToken::parse(Some(t), None, None).unwrap().unwrap())
        }
        None => source,
    }
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/market/accounts/:handle", get(account_handler))
        .layer(Extension(state))
}

async fn ask(app: &Router, handle: &str, bearer: Option<&str>) -> (StatusCode, Value, Duration) {
    let mut req = Request::builder().uri(format!("/market/accounts/{handle}"));
    if let Some(b) = bearer {
        req = req.header("Authorization", format!("Bearer {b}"));
    }
    let started = std::time::Instant::now();
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let took = started.elapsed();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body, took)
}

#[test]
fn the_secret_is_usable_and_never_another_markets_secret() {
    let good = secret();
    assert!(AccountToken::parse(None, None, None).unwrap().is_none());
    assert!(
        AccountToken::parse(Some("  "), None, None)
            .unwrap()
            .is_none()
    );
    assert!(AccountToken::parse(Some("short"), None, None).is_err());
    assert!(AccountToken::parse(Some(&format!("{good} x")), None, None).is_err());
    assert!(AccountToken::parse(Some(&good), Some(&good), None).is_err());
    assert!(AccountToken::parse(Some(&good), None, Some(&format!(" {good} "))).is_err());
    let token = AccountToken::parse(Some(&good), Some(&secret()), Some(&secret()))
        .unwrap()
        .unwrap();
    let shown = format!("{token:?}");
    assert!(!shown.contains(&good), "Debug must not show the secret");
    let err = AccountToken::parse(Some(&good), Some(&good), None).unwrap_err();
    assert!(!err.contains(&good), "the error must not carry the value");
}

#[test]
fn only_the_secret_as_a_bearer_is_admitted() {
    let good = secret();
    let token = AccountToken::parse(Some(&good), None, None)
        .unwrap()
        .unwrap();
    let with = |value: &str| {
        let mut h = HeaderMap::new();
        h.insert(axum::http::header::AUTHORIZATION, value.parse().unwrap());
        h
    };
    assert!(token.admits(&with(&format!("Bearer {good}"))));
    assert!(!token.admits(&HeaderMap::new()));
    assert!(!token.admits(&with(&good)));
    assert!(!token.admits(&with(&format!("Basic {good}"))));
    assert!(!token.admits(&with(&format!("Bearer {good}x"))));
    assert!(!token.admits(&with(&format!("Bearer {}", &good[1..]))));
    assert!(!token.admits(&with(&format!("Bearer {}", secret()))));
}

#[test]
fn the_limit_is_per_minute_in_all() {
    let lookups = AccountLookups::new(
        AccountToken::parse(Some(&secret()), None, None)
            .unwrap()
            .unwrap(),
    );
    let t0 = 1_800_000_000;
    for _ in 0..MARKET_ACCOUNT_LOOKUPS_PER_MINUTE {
        assert!(lookups.admit(t0).is_ok());
    }
    assert_eq!(lookups.admit(t0 + 10), Err(50));
    assert_eq!(lookups.admit(t0 + 59), Err(1));
    assert!(lookups.admit(t0 + 60).is_ok(), "a new minute");
}

#[tokio::test]
async fn without_the_secret_configured_the_route_is_unavailable() {
    let mut state = crate::test_helpers::build_test_app_state().await;
    let app = router(state.clone());
    let (status, body, _) = ask(&app, "someone.arkavo.social", Some(&secret())).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "unavailable");

    state.market = Arc::new(Some(source(None)));
    let (status, ..) = ask(&router(state), "someone.arkavo.social", Some(&secret())).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_caller_without_the_secret_learns_nothing() {
    let good = secret();
    let mut state = crate::test_helpers::build_test_app_state().await;
    state.market = Arc::new(Some(source(Some(&good))));
    let app = router(state);
    for bearer in [None, Some(secret())] {
        let (status, body, _) = ask(&app, "someone.arkavo.social", bearer.as_deref()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, Value::Null, "no body");
    }
}

/// A fresh account with its handle row, as registration leaves it.
async fn account(store: &DynamoDBStore) -> (Uuid, String) {
    let u = store
        .create_user(
            &format!("mkt-{}", &Uuid::new_v4().simple().to_string()[..12]),
            "did:key:z6Mkmarketaccountlookup",
        )
        .await
        .unwrap();
    store
        .put_handle(&u.handle, &u.did, &u.user_id)
        .await
        .unwrap();
    (u.user_id, u.handle)
}

/// Only a live account's handle answers its id; every other handle answers
/// the same 404, never sooner than the minimum time.
#[tokio::test]
async fn a_live_accounts_handle_names_it_and_nothing_else_does() {
    let Some(store) = crate::db::tests::local_store() else {
        return;
    };
    let store = Arc::new(store);
    let good = secret();
    let mut state = crate::test_helpers::build_test_app_state_with_store(store.clone());
    state.market = Arc::new(Some(source(Some(&good))));
    let app = router(state);

    let (live, live_handle) = account(&store).await;
    let (status, body, _) = ask(&app, &live_handle, Some(&good)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, serde_json::json!({ "account_id": live.to_string() }));
    // Typed in another case or with spaces around it: the same handle.
    let (status, body, _) = ask(
        &app,
        &format!("%20{}%20", live_handle.to_uppercase()),
        Some(&good),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Retired by a deletion's sweep.
    let (retired, retired_handle) = account(&store).await;
    store
        .retire_handle_if_owned(&retired_handle, &retired, Utc::now().timestamp())
        .await
        .unwrap();
    // Deleted, the sweep not yet at its handle.
    let (deleted, deleted_handle) = account(&store).await;
    store
        .tombstone_account(
            &deleted,
            &format!("{deleted}.{}", "a".repeat(32)),
            Some(&deleted_handle),
            Utc::now().timestamp(),
        )
        .await
        .unwrap();
    let unknown = format!(
        "nobody-{}.arkavo.social",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let floor = Duration::from_millis(MARKET_ACCOUNT_NOT_FOUND_MIN_MILLIS);
    for handle in [
        retired_handle.as_str(),
        deleted_handle.as_str(),
        unknown.as_str(),
        "not%20a%20handle",
        "under_score.arkavo.social",
    ] {
        let (status, body, took) = ask(&app, handle, Some(&good)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{handle}");
        assert_eq!(
            body,
            serde_json::json!({ "error": "not_found" }),
            "{handle}"
        );
        assert!(took >= floor, "{handle} answered in {took:?}");
    }
}
