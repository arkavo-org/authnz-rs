//! Tests for the assessment-record routes (#195).
//!
//! Refusals decided before any read always run. Tests that read or write
//! bindings and accounts return early unless `AUTHNZ_TEST_DYNAMODB_ENDPOINT`
//! is set (CI's `test` job sets it). No test makes a live attestation: the
//! App Attest key is a software key (`age_range_tests::AttestKey`).

use super::*;
use crate::age_range_tests::AttestKey;
use crate::authentication_tests::{registered_account, unique_name};
use crate::ephemeral::EphemeralStore;
use crate::test_helpers::{
    auth_cwt_aged, auth_cwt_lasting, build_test_app_state, build_test_app_state_with_store,
    registration_cwt_aged,
};
use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum::routing::post;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const AUD: &str = "arks:assessment-records";
const BUNDLE: &str = "M8GS7ZT95Y.com.arkavo.ArkavoCreator";
const CHALLENGE_URI: &str = "/device-check/assessment-challenge";
const TOKEN_URI: &str = "/device-check/assessment-token";

fn router(state: AppState) -> Router {
    Router::new()
        .route(CHALLENGE_URI, post(challenge_handler))
        .route(TOKEN_URI, post(token_handler))
        .layer(Extension(state))
}

/// The feature on, for `key`'s app, with Redis stood in for by the local map.
fn configure(state: &mut AppState, key: &AttestKey) {
    state.assessment = Arc::new(AssessmentTokens::parse(Some(AUD), &[]).unwrap());
    state.app_attest_app_id = Arc::new(vec![key.app_id.clone()]);
    state.ephemeral_store = EphemeralStore::local_only_standing_for_redis();
}

async fn send(
    app: &Router,
    uri: &str,
    token: Option<&str>,
    body: impl Into<Body>,
) -> (StatusCode, HeaderMap, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("X-Auth-Token", token);
    }
    let response = app
        .clone()
        .oneshot(request.body(body.into()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn post_json(app: &Router, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let (status, _, body) = send(app, uri, Some(token), body.to_string()).await;
    (status, body)
}

fn digest(n: u8) -> [u8; 32] {
    [n; 32]
}

fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A challenge for `key`, which must be granted.
async fn challenge_for(app: &Router, token: &str, key: &AttestKey) -> String {
    let (status, body) = post_json(app, CHALLENGE_URI, token, json!({ "keyId": key.key_id })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["challenge"].as_str().unwrap().to_string()
}

/// The token request `key` makes for `record`, its assertion signed over
/// `signed` (normally `record`) with `counter`.
fn token_request(
    key: &AttestKey,
    challenge: &str,
    record: [u8; 32],
    signed: [u8; 32],
    counter: u32,
) -> Value {
    let raw = bytes32(challenge).unwrap();
    let hash = assessment_token::client_data_hash(&raw, &signed);
    json!({
        "keyId": key.key_id,
        "challenge": challenge,
        "recordDigest": b64u(&record),
        "assertion": key.assert_over(&hash, counter),
    })
}

// ---- refusals decided before any read ----

#[test]
fn the_setting_names_one_audience_no_other_token_carries() {
    assert_eq!(AssessmentTokens::parse(None, &[]).unwrap().audience, None);
    assert_eq!(
        AssessmentTokens::parse(Some(" "), &[]).unwrap().audience,
        None
    );
    assert_eq!(
        AssessmentTokens::parse(Some(AUD), &[])
            .unwrap()
            .audience
            .as_deref(),
        Some(AUD)
    );
    let taken = ["arkavo", "https://game.example"];
    for bad in [
        "arks:a,arks:b",
        "https://game.example/",
        "ARKAVO",
        "arkavo:devicecheck",
        "owner-kas:01J",
        "has space",
    ] {
        assert!(AssessmentTokens::parse(Some(bad), &taken).is_err(), "{bad}");
    }
    let on = AssessmentTokens::parse(Some(AUD), &taken).unwrap();
    assert!(on.refuse_client_ids(["opentdf", AUD].into_iter()).is_err());
    assert!(on.refuse_client_ids(["opentdf"].into_iter()).is_ok());
    assert_eq!(on.audiences(), [AUD.to_string()]);
}

#[tokio::test]
async fn unconfigured_or_without_apps_both_routes_answer_503() {
    let off = build_test_app_state().await;
    let token = auth_cwt_aged(&off, Uuid::new_v4(), 10);
    let mut no_apps = off.clone();
    no_apps.assessment = Arc::new(AssessmentTokens::parse(Some(AUD), &[]).unwrap());
    for state in [off, no_apps] {
        let app = router(state);
        for uri in [CHALLENGE_URI, TOKEN_URI] {
            let (status, headers, body) = send(&app, uri, Some(&token), "{}").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
            assert_eq!(body, json!({ "error": "assessment_tokens_unavailable" }));
            assert_eq!(headers["cache-control"], "no-store");
        }
    }
}

#[tokio::test]
async fn only_a_passkey_auth_token_of_an_hour_at_most_is_accepted() {
    let mut state = build_test_app_state().await;
    let key = AttestKey::new(BUNDLE);
    configure(&mut state, &key);
    let user = Uuid::new_v4();
    let device_token = crate::device_check::mint_assertion_token(
        &state,
        &key.binding(user, 0),
        None,
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    let refused = [
        None,
        Some("not-a-token".to_string()),
        Some(registration_cwt_aged(&state, user, 10)),
        Some(auth_cwt_lasting(&state, user, 2 * 3600)),
        Some(device_token),
    ];
    let app = router(state);
    let body = json!({ "keyId": key.key_id }).to_string();
    for token in refused {
        for uri in [CHALLENGE_URI, TOKEN_URI] {
            let (status, _, answer) = send(&app, uri, token.as_deref(), body.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri} {token:?}");
            assert_eq!(answer, json!({ "error": "unauthorized" }));
        }
    }
}

#[tokio::test]
async fn malformed_bodies_are_invalid_requests() {
    let mut state = build_test_app_state().await;
    let key = AttestKey::new(BUNDLE);
    configure(&mut state, &key);
    let token = auth_cwt_aged(&state, Uuid::new_v4(), 10);
    let app = router(state);
    let challenge = b64u(&[3; 32]);
    let good = token_request(&key, &challenge, digest(1), digest(1), 1);
    let edited = |edit: &dyn Fn(&mut Value)| {
        let mut body = good.clone();
        edit(&mut body);
        body.to_string()
    };
    let unpadded = key.key_id.trim_end_matches('=').to_string();
    for (uri, body) in [
        (CHALLENGE_URI, "not json".to_string()),
        (CHALLENGE_URI, "{}".to_string()),
        (CHALLENGE_URI, json!({ "keyId": "abc" }).to_string()),
        (CHALLENGE_URI, json!({ "keyId": unpadded }).to_string()),
        (
            CHALLENGE_URI,
            json!({ "keyId": b64u(&[1; 32]) }).to_string(),
        ),
        (
            CHALLENGE_URI,
            json!({ "keyId": key.key_id, "extra": 1 }).to_string(),
        ),
        (
            TOKEN_URI,
            edited(&|b| b["recordDigest"] = b64u(&[1; 31]).into()),
        ),
        (
            TOKEN_URI,
            edited(&|b| b["recordDigest"] = format!("{}=", b64u(&[1; 32])).into()),
        ),
        (TOKEN_URI, edited(&|b| b["challenge"] = "+/+/".into())),
        (TOKEN_URI, edited(&|b| b["assertion"] = "".into())),
        (TOKEN_URI, edited(&|b| b["keyId"] = unpadded.clone().into())),
        (TOKEN_URI, edited(&|b| b["extra"] = 1.into())),
        (
            TOKEN_URI,
            edited(&|b| {
                b.as_object_mut().unwrap().remove("recordDigest");
            }),
        ),
    ] {
        let (status, _, answer) = send(&app, uri, Some(&token), body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri} {body}");
        assert_eq!(answer, json!({ "error": "invalid_request" }), "{body}");
    }
}

// ---- with DynamoDB ----

/// A live account with `key` bound to it, and the router over its store.
async fn bound_account(
    key: &AttestKey,
    edit: impl FnOnce(&mut DeviceBinding),
) -> Option<(AppState, Router, Uuid, String)> {
    let acct = registered_account(&unique_name()).await?;
    let mut state = build_test_app_state_with_store(acct.ceremony.store.clone());
    configure(&mut state, key);
    let mut binding = key.binding(acct.user_id, 0);
    edit(&mut binding);
    state
        .db_store
        .create_device_binding(&binding)
        .await
        .unwrap();
    let token = auth_cwt_aged(&state, acct.user_id, 10);
    let app = router(state.clone());
    Some((state, app, acct.user_id, token))
}

#[tokio::test]
async fn a_record_signed_by_a_bound_key_gets_a_token_naming_it() {
    let key = AttestKey::new(BUNDLE);
    let Some((state, app, user_id, token)) = bound_account(&key, |_| {}).await else {
        return;
    };

    let before = chrono::Utc::now().timestamp();
    let (status, headers, body) = send(
        &app,
        CHALLENGE_URI,
        Some(&token),
        json!({ "keyId": key.key_id }).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["cache-control"], "no-store");
    let challenge = body["challenge"].as_str().unwrap().to_string();
    assert!(
        bytes32(&challenge).is_some(),
        "32 bytes, unpadded base64url"
    );
    let expires_at = body["expiresAt"].as_i64().unwrap();
    assert!((before + 300..=before + 302).contains(&expires_at));

    let request = token_request(&key, &challenge, digest(1), digest(1), 1);
    let (status, headers, body) = send(&app, TOKEN_URI, Some(&token), request.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["cache-control"], "no-store");
    let bytes = authnz_rs::cwt::decode_from_header(body["token"].as_str().unwrap()).unwrap();
    let minted = assessment_token::verify(
        &bytes,
        &state.cwt_keys,
        &state.issuer,
        AUD,
        chrono::Utc::now().timestamp(),
        60,
    )
    .unwrap();
    assert_eq!(minted.sub, user_id.to_string());
    assert_eq!(minted.record, digest(1));
    assert_eq!(minted.device_id, key.key_id);
    assert_eq!(minted.app_id_hash, key.app_id);
    assert_eq!(minted.app_env, "production");
    assert_eq!(minted.exp - minted.iat, 300);
    assert_eq!(body["expiresAt"], json!(minted.exp));
    let stored = state
        .db_store
        .get_device_binding(&key.key_id)
        .await
        .unwrap();
    assert_eq!(stored.unwrap().counter, 1);

    // The same request again: its challenge is spent.
    let (status, body) = post_json(&app, TOKEN_URI, &token, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "challenge_invalid" }));

    // A counter that does not rise, on a fresh challenge.
    let c = challenge_for(&app, &token, &key).await;
    let (status, body) = post_json(
        &app,
        TOKEN_URI,
        &token,
        token_request(&key, &c, digest(2), digest(2), 1),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "error": "counter_stale" }));

    // An assertion over another record: refused, and its challenge is spent.
    let c = challenge_for(&app, &token, &key).await;
    let (status, body) = post_json(
        &app,
        TOKEN_URI,
        &token,
        token_request(&key, &c, digest(3), digest(4), 2),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "assertion_invalid" }));
    let (status, body) = post_json(
        &app,
        TOKEN_URI,
        &token,
        token_request(&key, &c, digest(3), digest(3), 2),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "challenge_invalid" }));

    // The next record, with the next counter.
    let c = challenge_for(&app, &token, &key).await;
    let (status, body) = post_json(
        &app,
        TOKEN_URI,
        &token,
        token_request(&key, &c, digest(3), digest(3), 2),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_challenge_is_for_one_account_and_one_key() {
    let k1 = AttestKey::new(BUNDLE);
    let Some((state, app, user_id, token)) = bound_account(&k1, |_| {}).await else {
        return;
    };
    let k2 = AttestKey::new(BUNDLE);
    state
        .db_store
        .create_device_binding(&k2.binding(user_id, 0))
        .await
        .unwrap();
    let kb = AttestKey::new(BUNDLE);
    let Some((_, _, _, other_token)) = bound_account(&kb, |_| {}).await else {
        return;
    };

    // Another account's key, and a key bound to no one.
    for (key, who) in [(&k1, &other_token), (&AttestKey::new(BUNDLE), &token)] {
        let (status, body) =
            post_json(&app, CHALLENGE_URI, who, json!({ "keyId": key.key_id })).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, json!({ "error": "device_not_bound" }));
    }

    // Issued for k1, presented with k2.
    let c = challenge_for(&app, &token, &k1).await;
    let (status, body) = post_json(
        &app,
        TOKEN_URI,
        &token,
        token_request(&k2, &c, digest(1), digest(1), 1),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "challenge_invalid" }));

    // Issued to this account, presented by another one with its own key.
    let c = challenge_for(&app, &token, &k1).await;
    let (status, body) = post_json(
        &app,
        TOKEN_URI,
        &other_token,
        token_request(&kb, &c, digest(1), digest(1), 1),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "challenge_invalid" }));

    // A malformed request does not spend the challenge.
    let c = challenge_for(&app, &token, &k1).await;
    let mut bad = token_request(&k1, &c, digest(1), digest(1), 1);
    bad["recordDigest"] = b64u(&[1; 31]).into();
    let (status, _) = post_json(&app, TOKEN_URI, &token, bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = post_json(
        &app,
        TOKEN_URI,
        &token,
        token_request(&k1, &c, digest(1), digest(1), 1),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // No account behind the token.
    let ghost = auth_cwt_aged(&state, Uuid::new_v4(), 10);
    let (status, body) =
        post_json(&app, CHALLENGE_URI, &ghost, json!({ "keyId": k1.key_id })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({ "error": "unauthorized" }));
}

#[tokio::test]
async fn a_binding_without_an_environment_or_for_another_app_is_refused() {
    let old = AttestKey::new(BUNDLE);
    let Some((mut state, app, user_id, token)) = bound_account(&old, |b| b.app_env = None).await
    else {
        return;
    };
    let (status, body) =
        post_json(&app, CHALLENGE_URI, &token, json!({ "keyId": old.key_id })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "device_not_bound" }));

    let other_app = AttestKey::new("M8GS7ZT95Y.com.example.Other");
    state
        .db_store
        .create_device_binding(&other_app.binding(user_id, 0))
        .await
        .unwrap();
    let (status, body) = post_json(
        &app,
        CHALLENGE_URI,
        &token,
        json!({ "keyId": other_app.key_id }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "device_not_bound" }));

    // Accepted once the server lists that app.
    state.app_attest_app_id = Arc::new(vec![old.app_id.clone(), other_app.app_id.clone()]);
    let app = router(state);
    challenge_for(&app, &token, &other_app).await;
}

#[tokio::test]
async fn without_redis_both_routes_answer_503() {
    let key = AttestKey::new(BUNDLE);
    let Some((mut state, _, _, token)) = bound_account(&key, |_| {}).await else {
        return;
    };
    state.ephemeral_store = EphemeralStore::local_only();
    let app = router(state);
    let (status, body) =
        post_json(&app, CHALLENGE_URI, &token, json!({ "keyId": key.key_id })).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({ "error": "assessment_tokens_unavailable" }));
    let request = token_request(&key, &b64u(&[5; 32]), digest(1), digest(1), 1);
    let (status, body) = post_json(&app, TOKEN_URI, &token, request).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({ "error": "assessment_tokens_unavailable" }));
}

#[tokio::test]
async fn challenges_are_limited_per_account() {
    let key = AttestKey::new(BUNDLE);
    let Some((_, app, _, token)) = bound_account(&key, |_| {}).await else {
        return;
    };
    for _ in 0..ASSESSMENT_CHALLENGES_PER_MINUTE {
        challenge_for(&app, &token, &key).await;
    }
    let (status, headers, body) = send(
        &app,
        CHALLENGE_URI,
        Some(&token),
        json!({ "keyId": key.key_id }).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(headers.contains_key("retry-after"));
}

/// #195: the key a registration attested is bound to the new account by
/// `POST /register` and signs a record at once, with no attest of its own.
#[tokio::test]
async fn the_key_a_registration_attested_signs_a_record_at_once() {
    let key = AttestKey::new(BUNDLE);
    let Some(mut c) =
        crate::registration_gate_tests::Ceremony::begin_with(|state| configure(state, &key)).await
    else {
        return;
    };
    c.seed_key(&key.key_id, &key.public_key_der, &key.app_id)
        .await;
    let user_id = crate::registration_gate_tests::register(&c).await;

    let app = router(c.state.clone());
    let token = auth_cwt_aged(&c.state, user_id, 10);
    let challenge = challenge_for(&app, &token, &key).await;
    let (status, body) = post_json(
        &app,
        TOKEN_URI,
        &token,
        token_request(&key, &challenge, digest(3), digest(3), 1),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let minted = authnz_rs::cwt::decode_from_header(body["token"].as_str().unwrap()).unwrap();
    let claims = assessment_token::verify(
        &minted,
        &c.state.cwt_keys,
        &c.state.issuer,
        AUD,
        chrono::Utc::now().timestamp(),
        60,
    )
    .unwrap();
    assert_eq!(claims.sub, user_id.to_string());
    assert_eq!(claims.device_id, key.key_id);
    assert_eq!(claims.record, digest(3));
}
