//! Tests for App Attest–bound Declared Age Range, server-side IP geolocation,
//! and ML-KEM-1024 TDF-CBOR by-reference subject facts (`GET /facts/:facts_id`).
//!
//! Pure tests always run; tests exercising DynamoDB Local return early unless
//! `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set (as CI's `test` job sets it).

use crate::AppState;
use crate::age_range::{age_range_message, issue_challenge, submit_age_range};
use crate::authentication_tests::{registered_account, unique_name};
use crate::device_check::{AppEnv, DeviceBinding, verify_assertion};
use crate::facts::test_support::TestFactsKas;
use crate::facts::{get_facts, store_facts_bundle};
use crate::geo::test_support::test_geo_ip;
use crate::session::{
    open_message, open_session, refresh_message, refresh_session, signout_message, signout_session,
};
use authnz_rs::cwt::{ArkavoAgeRange, ArkavoLocation};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use p256::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePublicKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

/// Software stand-in for an Apple App Attest Secure Enclave key.
pub(crate) struct AttestKey {
    pub(crate) key_id: String,
    signing_key: SigningKey,
    pub(crate) public_key_der: Vec<u8>,
    pub(crate) app_id: String,
}

impl AttestKey {
    pub(crate) fn new(bundle_id: &str) -> Self {
        let signing_key = SigningKey::generate();
        let vk = *signing_key.verifying_key();
        let public_key_der = vk.to_public_key_der().unwrap().as_bytes().to_vec();
        let point = vk.to_sec1_point(false);
        let key_id = STANDARD.encode(Sha256::digest(point.as_bytes()));
        let app_id = hex::encode(Sha256::digest(bundle_id.as_bytes()));
        Self {
            key_id,
            signing_key,
            public_key_der,
            app_id,
        }
    }

    pub(crate) fn binding(&self, user_id: Uuid, counter: u32) -> DeviceBinding {
        let now = Utc::now().timestamp();
        DeviceBinding {
            device_id: self.key_id.clone(),
            user_id,
            public_key: self.public_key_der.clone(),
            counter,
            app_id: self.app_id.clone(),
            app_env: Some(AppEnv::Production),
            key_policy_verified: false,
            validation_category: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Produce a valid App Attest CBOR assertion over `client_data_hash` with `counter`.
    pub(crate) fn assert_over(&self, client_data_hash: &[u8], counter: u32) -> String {
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&hex::decode(&self.app_id).unwrap());
        auth_data.push(0x01); // UP flag
        auth_data.extend_from_slice(&counter.to_be_bytes());

        let mut nonce_input = auth_data.clone();
        nonce_input.extend_from_slice(client_data_hash);
        let nonce = Sha256::digest(&nonce_input);
        let sig: DerSignature = self.signing_key.sign(&nonce);

        let cbor = ciborium::value::Value::Map(vec![
            (
                ciborium::value::Value::Text("signature".into()),
                ciborium::value::Value::Bytes(sig.as_bytes().to_vec()),
            ),
            (
                ciborium::value::Value::Text("authenticatorData".into()),
                ciborium::value::Value::Bytes(auth_data),
            ),
        ]);
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&cbor, &mut bytes).unwrap();
        STANDARD.encode(bytes)
    }

    fn sign_age_range(
        &self,
        challenge: &str,
        session_id: &Uuid,
        lower_bound: Option<u8>,
        upper_bound: Option<u8>,
        declaration: Option<&str>,
        counter: u32,
    ) -> String {
        let msg = age_range_message(challenge, session_id, lower_bound, upper_bound, declaration);
        let hash = Sha256::digest(msg.as_bytes());
        self.assert_over(&hash, counter)
    }
}

fn claims_of(state: &AppState, token: &str) -> crate::cwt::ArkavoClaims {
    crate::cwt::verify(
        &crate::cwt::decode_from_header(token).unwrap(),
        &state.cwt_keys,
        &crate::cwt::VerifyOptions {
            expected_iss: None,
            expected_aud: Some("arkavo"),
            now: Utc::now().timestamp(),
            skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
        },
    )
    .unwrap()
}

fn claims_for(state: &AppState, token: &str, aud: &str) -> crate::cwt::ArkavoClaims {
    crate::cwt::verify(
        &crate::cwt::decode_from_header(token).unwrap(),
        &state.cwt_keys,
        &crate::cwt::VerifyOptions {
            expected_iss: None,
            expected_aud: Some(aud),
            now: Utc::now().timestamp(),
            skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
        },
    )
    .unwrap()
}

/// The session device key's raw r‖s signature over the age-range message.
fn session_proof(
    device: &SigningKey,
    challenge: &str,
    session_id: &Uuid,
    lower_bound: Option<u8>,
    upper_bound: Option<u8>,
    declaration: Option<&str>,
) -> String {
    let msg = age_range_message(challenge, session_id, lower_bound, upper_bound, declaration);
    let sig: Signature = device.sign(msg.as_bytes());
    URL_SAFE_NO_PAD.encode(sig.to_bytes())
}

fn service_cwt(state: &AppState, client: &str) -> String {
    let claims =
        authnz_rs::cwt::ArkavoClaims::auth(&state.issuer, &format!("client:{client}"), 1, None)
            .with_arkavo_roles(vec!["service-account".into()]);
    authnz_rs::cwt::encode_for_header(
        &authnz_rs::cwt::mint(&claims, &state.cwt_signing_key, &state.cwt_kid).unwrap(),
    )
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/age-range/challenge", get(issue_challenge))
        .route("/age-range", post(submit_age_range))
        .route("/facts/:facts_id", get(get_facts))
        .route("/session", post(open_session))
        .route("/session/refresh", post(refresh_session))
        .route("/session/signout", post(signout_session))
        .layer(Extension(state))
        .layer(Extension(crate::account_tests::patreon_off()))
}

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    auth_header: Option<(&str, &str)>,
    peer: Option<SocketAddr>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some((k, v)) = auth_header {
        builder = builder.header(k, v);
    }
    let req_body = match body {
        Some(v) => {
            builder = builder.header("Content-Type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let mut req = builder.body(req_body).unwrap();
    if let Some(addr) = peer {
        req.extensions_mut().insert(ConnectInfo(addr));
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn fake_aws() {
    unsafe {
        std::env::set_var("AWS_REGION", "us-east-1");
        std::env::set_var("AWS_ACCESS_KEY_ID", "fake_access_key");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake_secret_key");
    }
}

// ---- pure tests (no DynamoDB needed) ----

#[test]
fn app_attest_assertion_binds_session_and_every_age_range_field() {
    let key = AttestKey::new("M8GS7ZT95Y.com.arkavo.Arkavo");
    let sid = Uuid::new_v4();
    let other_sid = Uuid::new_v4();
    let assertion = key.sign_age_range("ch-42", &sid, Some(18), None, Some("self_declared"), 1);

    let good_hash = Sha256::digest(
        age_range_message("ch-42", &sid, Some(18), None, Some("self_declared")).as_bytes(),
    );
    let auth_data =
        verify_assertion(&assertion, &good_hash, &key.public_key_der, &key.app_id).unwrap();
    assert_eq!(auth_data.counter, 1);

    // Mutating any single field (including sessionId) must fail signature verification.
    for tampered in [
        age_range_message("ch-99", &sid, Some(18), None, Some("self_declared")),
        age_range_message("ch-42", &other_sid, Some(18), None, Some("self_declared")),
        age_range_message("ch-42", &sid, Some(21), None, Some("self_declared")),
        age_range_message("ch-42", &sid, Some(18), Some(25), Some("self_declared")),
        age_range_message("ch-42", &sid, Some(18), None, Some("guardian_declared")),
        age_range_message("ch-42", &sid, Some(18), None, None),
    ] {
        let bad_hash = Sha256::digest(tampered.as_bytes());
        assert!(
            verify_assertion(&assertion, &bad_hash, &key.public_key_der, &key.app_id).is_err(),
            "tampered payload must fail App Attest verification: {tampered:?}"
        );
    }
}

#[tokio::test]
async fn facts_endpoint_answers_only_entity_service_clients() {
    fake_aws();
    let mut state = crate::test_helpers::build_test_app_state().await;
    let kas = TestFactsKas::generate();
    state.geo_ip = Arc::new(Some(test_geo_ip()));
    state.facts_sealer = Arc::new(Some(kas.sealer.clone()));

    let uid = Uuid::new_v4();
    let sid = Uuid::new_v4();
    let exp = Utc::now().timestamp() + 3600;
    let loc = state
        .lookup_location(Some(SocketAddr::from((
            Ipv4Addr::new(203, 0, 113, 10),
            443,
        ))))
        .expect("US-TX");
    assert_eq!(
        loc,
        ArkavoLocation {
            country: "US".into(),
        }
    );

    let age = ArkavoAgeRange {
        bracket: "18+".into(),
        lower_bound: Some(18),
        upper_bound: None,
        declaration: Some("self_declared".into()),
        verified_at: 1_790_000_000,
    };
    let age_tdf = kas
        .sealer
        .seal_age_range(&uid, &sid, exp + 82_800, &age)
        .unwrap();

    let facts_id = store_facts_bundle(&state, &uid, exp, Some(&age_tdf), Some(&loc))
        .await
        .unwrap()
        .expect("facts_id issued");

    // Passkey CWT carries only the compact opaque facts_id — never plaintext facts.
    let token = crate::authn::mint_auth_token_with_facts_id(
        &state,
        &uid,
        false,
        None,
        None,
        Some(&facts_id),
    )
    .await
    .unwrap();
    let claims = claims_of(&state, &token);
    assert_eq!(
        claims.custom.arkavo_facts_id.as_deref(),
        Some(facts_id.as_str())
    );
    let raw_cwt = crate::cwt::decode_from_header(&token).unwrap();
    assert!(!raw_cwt.windows(5).any(|w| w == b"US-TX"));
    assert!(!raw_cwt.windows(13).any(|w| w == b"self_declared"));

    // OIDC access token never carries arkavo_facts_id.
    let oidc = crate::oidc::mint_access_token(&state, &uid.to_string(), "rp", None, None)
        .await
        .unwrap();
    let oidc_claims = crate::cwt::verify(
        &crate::cwt::decode_from_header(&oidc).unwrap(),
        &state.cwt_keys,
        &crate::cwt::VerifyOptions {
            expected_iss: None,
            expected_aud: Some("rp"),
            now: Utc::now().timestamp(),
            skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
        },
    )
    .unwrap();
    assert_eq!(oidc_claims.custom.arkavo_facts_id, None);
    assert_eq!(oidc_claims.custom.arkavo_age_shared, None);

    // Nor does the DeviceCheck assertion token.
    let key = AttestKey::new("M8GS7ZT95Y.com.arkavo.Arkavo");
    let binding = key.binding(uid, 1);
    let now = Utc::now().timestamp();
    let device = crate::device_check::mint_assertion_token(&state, &binding, None, now)
        .await
        .unwrap();
    let device_claims = claims_for(&state, &device, "arkavo:devicecheck");
    assert_eq!(device_claims.custom.arkavo_facts_id, None);
    assert_eq!(device_claims.custom.arkavo_age_shared, None);

    let app = router(state.clone());
    let path = format!("/facts/{facts_id}");

    // Unauthenticated -> 401.
    let (st, _) = send_json(&app, "GET", &path, None, None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Human passkey token -> 403 (not a service client).
    let (st, _) = send_json(
        &app,
        "GET",
        &path,
        Some(("X-Auth-Token", &token)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Non-allowlisted service client -> 403.
    let other_svc = service_cwt(&state, "unlisted-client");
    let (st, _) = send_json(
        &app,
        "GET",
        &path,
        Some(("X-Auth-Token", &other_svc)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // The allowlisted client's 200 needs the account row: see
    // `facts_endpoint_serves_a_live_account_and_never_a_deleted_one`.
    let platform_svc = service_cwt(&state, "entity-reader");

    // Unknown facts_id -> 404.
    let (st, _) = send_json(
        &app,
        "GET",
        "/facts/does-not-exist",
        Some(("X-Auth-Token", &platform_svc)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn age_range_endpoints_fail_closed_and_reject_malformed_requests() {
    fake_aws();
    let mut state = crate::test_helpers::build_test_app_state().await;
    let uid = Uuid::new_v4();
    let sid = Uuid::new_v4();
    let cwt = crate::authn::mint_auth_token(&state, &uid, false, None, None)
        .await
        .unwrap();

    // Without facts_sealer configured -> 503 on both routes (never falls back
    // to plaintext); the challenge fails before the client spends an
    // App Attest assertion.
    state.app_attest_app_id = Arc::new(vec![AttestKey::new("M8GS7ZT95Y.com.arkavo.Arkavo").app_id]);
    let unconfigured_app = router(state.clone());
    let (st, body) = send_json(
        &unconfigured_app,
        "GET",
        "/age-range/challenge",
        Some(("X-Auth-Token", &cwt)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let (st, body) = send_json(
        &unconfigured_app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &cwt)),
        None,
        Some(json!({
            "sessionId": sid,
            "challenge": "c",
            "keyId": "k",
            "assertion": "a",
            "sessionProof": "p",
            "lowerBound": 18
        })),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    // With facts_sealer enabled, test auth and input validation.
    let kas = TestFactsKas::generate();
    state.facts_sealer = Arc::new(Some(kas.sealer));
    let app = router(state.clone());

    let (st, _) = send_json(&app, "GET", "/age-range/challenge", None, None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _) = send_json(
        &app,
        "POST",
        "/age-range",
        None,
        None,
        Some(json!({
            "sessionId": sid,
            "challenge": "c",
            "keyId": "k",
            "assertion": "a",
            "sessionProof": "p",
            "lowerBound": 18
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Bad bounds -> 400.
    let (st, body) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &cwt)),
        None,
        Some(json!({
            "sessionId": sid,
            "challenge": "c",
            "keyId": "k",
            "assertion": "a",
            "sessionProof": "p"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // Unknown/unissued challenge -> 400.
    let (st, body) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &cwt)),
        None,
        Some(json!({
            "sessionId": sid,
            "challenge": "never-issued",
            "keyId": "k",
            "assertion": "a",
            "sessionProof": "p",
            "lowerBound": 18
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
}

/// With no `APP_ATTEST_APP_ID`, no app is trusted to vouch for an age: both
/// routes answer 503 instead of accepting any app's assertion.
#[tokio::test]
async fn age_range_is_refused_when_no_app_is_configured() {
    fake_aws();
    let mut state = crate::test_helpers::build_test_app_state().await;
    state.facts_sealer = Arc::new(Some(TestFactsKas::generate().sealer));
    assert!(state.app_attest_app_id.is_empty());
    let app = router(state.clone());
    let cwt = crate::authn::mint_auth_token(&state, &Uuid::new_v4(), false, None, None)
        .await
        .unwrap();

    let (st, body) = send_json(
        &app,
        "GET",
        "/age-range/challenge",
        Some(("X-Auth-Token", &cwt)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    let (st, body) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &cwt)),
        None,
        Some(json!({
            "sessionId": Uuid::new_v4(),
            "challenge": "c",
            "keyId": "k",
            "assertion": "a",
            "sessionProof": "p",
            "lowerBound": 18
        })),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

// ---- DynamoDB Local integration tests ----

#[tokio::test]
async fn facts_endpoint_serves_a_live_account_and_never_a_deleted_one() {
    let Some(acct) = registered_account(&unique_name()).await else {
        return;
    };
    let mut state =
        crate::test_helpers::build_test_app_state_with_store(acct.ceremony.store.clone());
    let kas = TestFactsKas::generate();
    state.facts_sealer = Arc::new(Some(kas.sealer.clone()));

    let uid = acct.user_id;
    let sid = Uuid::new_v4();
    let exp = Utc::now().timestamp() + 3600;
    let loc = ArkavoLocation {
        country: "US".into(),
    };
    let age = ArkavoAgeRange {
        bracket: "18+".into(),
        lower_bound: Some(18),
        upper_bound: None,
        declaration: Some("self_declared".into()),
        verified_at: 1_790_000_000,
    };
    let age_tdf = kas
        .sealer
        .seal_age_range(&uid, &sid, exp + 82_800, &age)
        .unwrap();
    let facts_id = store_facts_bundle(&state, &uid, exp, Some(&age_tdf), Some(&loc))
        .await
        .unwrap()
        .expect("facts_id issued");

    let app = router(state.clone());
    let path = format!("/facts/{facts_id}");
    let platform_svc = service_cwt(&state, "entity-reader");

    // Allowlisted ENTITY_CLIENT_IDS (`entity-reader`) -> 200 with valid ML-KEM-1024 TDF-CBORs.
    let (st, body) = send_json(
        &app,
        "GET",
        &path,
        Some(("X-Auth-Token", &platform_svc)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["factsId"], facts_id);
    assert_eq!(body["sub"], uid.to_string());
    let got_age_tdf = URL_SAFE_NO_PAD
        .decode(body["ageRangeTdf"].as_str().unwrap())
        .unwrap();
    let got_loc_tdf = URL_SAFE_NO_PAD
        .decode(body["locationTdf"].as_str().unwrap())
        .unwrap();
    let opened_age = kas.open_tdf_cbor(&got_age_tdf);
    assert_eq!(opened_age["sub"], uid.to_string());
    assert_eq!(opened_age["session_id"], sid.to_string());
    assert_eq!(opened_age["age_range"]["bracket"], "18+");
    let opened_loc = kas.open_tdf_cbor(&got_loc_tdf);
    assert_eq!(opened_loc["sub"], uid.to_string());
    assert_eq!(opened_loc["facts_id"], facts_id);
    assert_eq!(opened_loc["location"]["country"], "US");
    assert!(opened_loc["location"].get("region").is_none());

    // Non-destructive read: a second platform replica can fetch the same bundle.
    let (st, _) = send_json(
        &app,
        "GET",
        &path,
        Some(("X-Auth-Token", &platform_svc)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // The account is deleted while its token, and so the bundle, is unexpired:
    // 404 like an unknown id, and the bundle is evicted.
    state
        .db_store
        .tombstone_account(&uid, &format!("{uid}.00"), None, Utc::now().timestamp())
        .await
        .unwrap();
    let (st, body) = send_json(
        &app,
        "GET",
        &path,
        Some(("X-Auth-Token", &platform_svc)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "not_found");
    let left: Option<crate::facts::FactsBundle> = state
        .ephemeral_store
        .peek(crate::facts::EPH_NS_FACTS, &facts_id)
        .await
        .unwrap();
    assert!(left.is_none(), "a deleted account's bundle is evicted");
}

#[tokio::test]
async fn a_canary_s_age_range_token_is_ml_dsa_87() {
    use crate::test_helpers::{Canary, ML_DSA_87, alg_and_kid, with_canary};
    let Some(acct) = registered_account(&unique_name()).await else {
        return;
    };
    let mut state =
        crate::test_helpers::build_test_app_state_with_store(acct.ceremony.store.clone());
    let kas = TestFactsKas::generate();
    state.facts_sealer = Arc::new(Some(kas.sealer.clone()));
    let key = AttestKey::new("M8GS7ZT95Y.com.arkavo.Arkavo");
    state.app_attest_app_id = Arc::new(vec![key.app_id.clone()]);
    state
        .db_store
        .create_device_binding(&key.binding(acct.user_id, 0))
        .await
        .unwrap();
    let (down, _) = with_canary(state.clone(), &[acct.user_id], &[], Canary::Down);
    let (state, kid) = with_canary(state, &[acct.user_id], &[], Canary::Up);
    let sign_in = crate::test_helpers::auth_cwt_aged(&state, acct.user_id, 10);
    let app = router(state.clone());
    let app_down = router(down);
    let peer = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 443));

    let dev_key = SigningKey::generate();
    let dev_pub = URL_SAFE_NO_PAD.encode(dev_key.verifying_key().to_sec1_point(false).as_bytes());
    let orig = claims_of(&state, &sign_in);
    let open_sig: Signature = dev_key.sign(open_message(&orig.sub, &orig.cti, &dev_pub).as_bytes());
    let (st, opened) = send_json(
        &app,
        "POST",
        "/session",
        Some(("X-Auth-Token", &sign_in)),
        Some(peer),
        Some(json!({
            "publicKey": dev_pub,
            "proof": URL_SAFE_NO_PAD.encode(open_sig.to_bytes()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{opened}");
    let session_id: Uuid = opened["sessionId"].as_str().unwrap().parse().unwrap();
    let submit = async |app: &Router, counter: u32| {
        let (st, ch) = send_json(
            app,
            "GET",
            "/age-range/challenge",
            Some(("X-Auth-Token", &sign_in)),
            Some(peer),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ch}");
        let challenge = ch["challenge"].as_str().unwrap().to_string();
        send_json(
            app,
            "POST",
            "/age-range",
            Some(("X-Auth-Token", &sign_in)),
            Some(peer),
            Some(json!({
                "sessionId": session_id,
                "challenge": challenge,
                "keyId": key.key_id,
                "assertion": key.sign_age_range(&challenge, &session_id, Some(18), None, Some("self_declared"), counter),
                "sessionProof": session_proof(&dev_key, &challenge, &session_id, Some(18), None, Some("self_declared")),
                "lowerBound": 18,
                "declaration": "self_declared",
            })),
        )
        .await
    };
    // The signer down: try again, never a refusal.
    let (st, resp) = submit(&app_down, 1).await;
    assert_eq!(
        (st, resp["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("signing_unavailable"))
    );
    let (st, resp) = submit(&app, 2).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(
        alg_and_kid(resp["token"].as_str().unwrap()),
        (ML_DSA_87, kid)
    );
}

#[tokio::test]
async fn end_to_end_age_range_tdf_is_session_scoped_and_rides_renewal_with_geoip() {
    let Some(acct) = registered_account(&unique_name()).await else {
        return;
    };
    let mut state =
        crate::test_helpers::build_test_app_state_with_store(acct.ceremony.store.clone());
    let kas = TestFactsKas::generate();
    state.geo_ip = Arc::new(Some(test_geo_ip()));
    state.facts_sealer = Arc::new(Some(kas.sealer.clone()));
    let key = AttestKey::new("M8GS7ZT95Y.com.arkavo.Arkavo");
    state.app_attest_app_id = Arc::new(vec![key.app_id.clone()]);

    state
        .db_store
        .create_device_binding(&key.binding(acct.user_id, 0))
        .await
        .unwrap();

    // `POST /session` and both age-range routes take a passkey sign-in
    // token; the registration token's ~99-year lifetime is refused.
    let sign_in = crate::test_helpers::auth_cwt_aged(&state, acct.user_id, 10);
    let app = router(state.clone());
    let us_tx = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 443));
    let gb = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 20), 443));
    let platform_svc = service_cwt(&state, "entity-reader");

    // 1. Open a device-bound passkey session (uses original passkey auth CWT).
    let dev_key = SigningKey::generate();
    let dev_pub = URL_SAFE_NO_PAD.encode(dev_key.verifying_key().to_sec1_point(false).as_bytes());
    let orig_claims = claims_of(&state, &sign_in);
    let open_sig: Signature =
        dev_key.sign(open_message(&orig_claims.sub, &orig_claims.cti, &dev_pub).as_bytes());
    let (st, opened) = send_json(
        &app,
        "POST",
        "/session",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        Some(json!({
            "publicKey": dev_pub,
            "proof": URL_SAFE_NO_PAD.encode(open_sig.to_bytes()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{opened}");
    let session_id: Uuid = opened["sessionId"].as_str().unwrap().parse().unwrap();
    let cred1 = opened["credential"].as_str().unwrap().to_string();

    // 2a. Another device bound to the account (its own App Attest key, its
    // own session key) cannot attach its answer to this session, and the
    // refusal does not spend the App Attest counter.
    let (st, ch0) = send_json(
        &app,
        "GET",
        "/age-range/challenge",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ch0}");
    let c0 = ch0["challenge"].as_str().unwrap();
    let other_device = SigningKey::generate();
    let (st, body) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": c0,
            "keyId": key.key_id,
            "assertion": key.sign_age_range(c0, &session_id, Some(18), None, Some("self_declared"), 1),
            "sessionProof": session_proof(&other_device, c0, &session_id, Some(18), None, Some("self_declared")),
            "lowerBound": 18,
            "declaration": "self_declared",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 2b. A proof over different age-range fields is refused too.
    let (st, ch0b) = send_json(
        &app,
        "GET",
        "/age-range/challenge",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ch0b}");
    let c0b = ch0b["challenge"].as_str().unwrap();
    let (st, body) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": c0b,
            "keyId": key.key_id,
            "assertion": key.sign_age_range(c0b, &session_id, Some(18), None, Some("self_declared"), 1),
            "sessionProof": session_proof(&dev_key, c0b, &session_id, Some(21), None, Some("self_declared")),
            "lowerBound": 18,
            "declaration": "self_declared",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 2c. The session's own device: counter 1 is still unspent.
    let (st, ch) = send_json(
        &app,
        "GET",
        "/age-range/challenge",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ch}");
    let challenge = ch["challenge"].as_str().unwrap().to_string();

    let assertion = key.sign_age_range(
        &challenge,
        &session_id,
        Some(18),
        None,
        Some("self_declared"),
        1,
    );
    let (st, resp) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": challenge,
            "keyId": key.key_id,
            "assertion": assertion,
            "sessionProof": session_proof(&dev_key, &challenge, &session_id, Some(18), None, Some("self_declared")),
            "lowerBound": 18,
            "declaration": "self_declared",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(resp["ageRange"]["bracket"], "18+");

    // Session row stores opaque TDF-CBOR bytes (never plaintext age bracket).
    let stored_session = state
        .db_store
        .get_session(&session_id)
        .await
        .unwrap()
        .expect("live session");
    let stored_tdf = stored_session
        .age_range_tdf
        .as_ref()
        .expect("age_range_tdf stored");
    assert!(opentdf_protocol::tdf_cbor::TdfCbor::has_magic_bytes(
        stored_tdf
    ));
    assert!(!stored_tdf.windows(13).any(|w| w == b"self_declared"));

    // Returned CWT carries arkavo_facts_id + presence-only arkavo_age_shared,
    // preserves auth_time, and clamps exp.
    let updated_claims = claims_of(&state, resp["token"].as_str().unwrap());
    let facts_id_1 = updated_claims
        .custom
        .arkavo_facts_id
        .as_deref()
        .expect("arkavo_facts_id present");
    assert_eq!(updated_claims.custom.arkavo_age_shared, Some(true));
    assert_eq!(updated_claims.custom.auth_time, Some(orig_claims.iat));
    assert!(updated_claims.exp <= orig_claims.exp);

    // Platform fetches GET /facts/:facts_id and decrypts ML-KEM-1024 TDF-CBORs.
    let (st, f1) = send_json(
        &app,
        "GET",
        &format!("/facts/{facts_id_1}"),
        Some(("X-Auth-Token", &platform_svc)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{f1}");
    let age_tdf_1 = URL_SAFE_NO_PAD
        .decode(f1["ageRangeTdf"].as_str().unwrap())
        .unwrap();
    assert_eq!(&age_tdf_1, stored_tdf);
    let opened_age_1 = kas.open_tdf_cbor(&age_tdf_1);
    assert_eq!(opened_age_1["age_range"]["bracket"], "18+");
    assert_eq!(opened_age_1["age_range"]["declaration"], "self_declared");
    let opened_loc_1 = kas.open_tdf_cbor(
        &URL_SAFE_NO_PAD
            .decode(f1["locationTdf"].as_str().unwrap())
            .unwrap(),
    );
    assert_eq!(opened_loc_1["location"]["country"], "US");
    assert!(opened_loc_1["location"].get("region").is_none());

    // 3. Challenge replay is refused.
    let (st, _) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": challenge,
            "keyId": key.key_id,
            "assertion": assertion,
            "sessionProof": session_proof(&dev_key, &challenge, &session_id, Some(18), None, Some("self_declared")),
            "lowerBound": 18,
            "declaration": "self_declared",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Counter reuse (counter == 1 again) is refused.
    let (st, ch2) = send_json(
        &app,
        "GET",
        "/age-range/challenge",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let c2 = ch2["challenge"].as_str().unwrap();
    let stale_counter =
        key.sign_age_range(c2, &session_id, Some(18), None, Some("self_declared"), 1);
    let (st, _) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": c2,
            "keyId": key.key_id,
            "assertion": stale_counter,
            "sessionProof": session_proof(&dev_key, c2, &session_id, Some(18), None, Some("self_declared")),
            "lowerBound": 18,
            "declaration": "self_declared",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 5. Cross-account session and key ownership are refused.
    let other = registered_account(&unique_name()).await.unwrap();
    let other_sign_in = crate::test_helpers::auth_cwt_aged(&state, other.user_id, 10);
    let (st, ch3) = send_json(
        &app,
        "GET",
        "/age-range/challenge",
        Some(("X-Auth-Token", &other_sign_in)),
        Some(us_tx),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let c3 = ch3["challenge"].as_str().unwrap();
    let cross_assertion = key.sign_age_range(c3, &session_id, Some(18), None, None, 2);
    let (st, _) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &other_sign_in)),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": c3,
            "keyId": key.key_id,
            "assertion": cross_assertion,
            "sessionProof": session_proof(&dev_key, c3, &session_id, Some(18), None, None),
            "lowerBound": 18,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 6. Session renewal from GB copies stored age_range_tdf verbatim + seals fresh GB location_tdf.
    let ref_sig: Signature = dev_key.sign(refresh_message(&session_id, &cred1).as_bytes());
    let (st, refreshed) = send_json(
        &app,
        "POST",
        "/session/refresh",
        None,
        Some(gb),
        Some(json!({
            "sessionId": session_id,
            "credential": cred1,
            "signature": URL_SAFE_NO_PAD.encode(ref_sig.to_bytes()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{refreshed}");
    let refreshed_claims = claims_of(&state, refreshed["token"].as_str().unwrap());
    let facts_id_2 = refreshed_claims
        .custom
        .arkavo_facts_id
        .as_deref()
        .expect("renewed arkavo_facts_id");
    assert_eq!(refreshed_claims.custom.arkavo_age_shared, Some(true));
    assert_ne!(facts_id_2, facts_id_1);

    let (st, f2) = send_json(
        &app,
        "GET",
        &format!("/facts/{facts_id_2}"),
        Some(("X-Auth-Token", &platform_svc)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{f2}");
    // Stored age_range TDF-CBOR copied verbatim (zero decrypt in authnz-rs).
    let age_tdf_2 = URL_SAFE_NO_PAD
        .decode(f2["ageRangeTdf"].as_str().unwrap())
        .unwrap();
    assert_eq!(&age_tdf_2, stored_tdf);
    let opened_loc_2 = kas.open_tdf_cbor(
        &URL_SAFE_NO_PAD
            .decode(f2["locationTdf"].as_str().unwrap())
            .unwrap(),
    );
    assert_eq!(opened_loc_2["location"]["country"], "GB");
    assert!(opened_loc_2["location"].get("region").is_none());

    // 7. The registration token never carries a facts reference.
    let registration = claims_of(&state, &acct.token);
    assert_eq!(registration.custom.arkavo_facts_id, None);
    assert_eq!(registration.custom.arkavo_age_shared, None);

    // 8. The answer stays with its session: another session of the same
    // account (another device's key) renews with location but no age range.
    let second_device = SigningKey::generate();
    let second_pub = URL_SAFE_NO_PAD.encode(
        second_device
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes(),
    );
    let second_sign_in = crate::test_helpers::auth_cwt_aged(&state, acct.user_id, 10);
    let second_claims = claims_of(&state, &second_sign_in);
    let open2: Signature = second_device
        .sign(open_message(&second_claims.sub, &second_claims.cti, &second_pub).as_bytes());
    let (st, opened2) = send_json(
        &app,
        "POST",
        "/session",
        Some(("X-Auth-Token", &second_sign_in)),
        Some(us_tx),
        Some(json!({
            "publicKey": second_pub,
            "proof": URL_SAFE_NO_PAD.encode(open2.to_bytes()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{opened2}");
    let session2 = opened2["sessionId"].as_str().unwrap().to_string();
    let session2_cred = opened2["credential"].as_str().unwrap().to_string();
    let sig2: Signature = second_device.sign(
        refresh_message(&session2.parse().unwrap(), &session2_cred).as_bytes(),
    );
    let (st, refreshed2) = send_json(
        &app,
        "POST",
        "/session/refresh",
        None,
        Some(us_tx),
        Some(json!({
            "sessionId": session2,
            "credential": session2_cred,
            "signature": URL_SAFE_NO_PAD.encode(sig2.to_bytes()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{refreshed2}");
    let other_session = claims_of(&state, refreshed2["token"].as_str().unwrap());
    // `arkavo_age_shared` is presence-only: absent when this session has none.
    assert_eq!(other_session.custom.arkavo_age_shared, None);
    let facts_id_3 = other_session
        .custom
        .arkavo_facts_id
        .as_deref()
        .expect("location still shared");
    let (st, f3) = send_json(
        &app,
        "GET",
        &format!("/facts/{facts_id_3}"),
        Some(("X-Auth-Token", &platform_svc)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{f3}");
    assert!(f3.get("ageRangeTdf").is_none_or(Value::is_null), "{f3}");

    // 9. A caller token already past `exp` (inside verify's 60 s skew) is
    // refused before any write: the counter (now 1) stays unspent.
    let (st, ch9) = send_json(
        &app,
        "GET",
        "/age-range/challenge",
        Some(("X-Auth-Token", &sign_in)),
        Some(us_tx),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ch9}");
    let c9 = ch9["challenge"].as_str().unwrap();
    let just_expired = crate::test_helpers::auth_cwt_aged(
        &state,
        acct.user_id,
        crate::constants::AUTH_TOKEN_HOURS * 3600 + 30,
    );
    let (st, body) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(("X-Auth-Token", &just_expired)),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": c9,
            "keyId": key.key_id,
            "assertion": key.sign_age_range(c9, &session_id, Some(21), None, None, 2),
            "sessionProof": session_proof(&dev_key, c9, &session_id, Some(21), None, None),
            "lowerBound": 21,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error_description"], "token has expired", "{body}");
    assert_eq!(
        state
            .db_store
            .get_device_binding(&key.key_id)
            .await
            .unwrap()
            .unwrap()
            .counter,
        1,
        "a refused request spends no counter"
    );
    let unchanged = state.db_store.get_session(&session_id).await.unwrap().unwrap();
    assert_eq!(unchanged.age_range_tdf.as_ref(), Some(stored_tdf));

    // 10. Sign-out removes the answer, and nothing can attach one to an
    // ended session.
    let out: Signature = dev_key.sign(signout_message(&session_id).as_bytes());
    let (st, body) = send_json(
        &app,
        "POST",
        "/session/signout",
        None,
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "signature": URL_SAFE_NO_PAD.encode(out.to_bytes()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");
    assert!(state.db_store.get_session(&session_id).await.unwrap().is_none());
    assert!(
        !state
            .db_store
            .set_session_age_range_tdf(&session_id, &acct.user_id, stored_tdf)
            .await
            .unwrap(),
        "an ended session takes no age range"
    );
}

/// Two assertions that both read the same counter: the second write loses
/// the conditional update and is a `ConditionalConflict`, which
/// `POST /age-range` answers 400 like a sequential replay, not 500.
#[tokio::test]
async fn a_counter_moved_by_another_request_is_a_conditional_conflict() {
    let Some(acct) = registered_account(&unique_name()).await else {
        return;
    };
    let state = crate::test_helpers::build_test_app_state_with_store(acct.ceremony.store.clone());
    let key = AttestKey::new("M8GS7ZT95Y.com.arkavo.Arkavo");
    state
        .db_store
        .create_device_binding(&key.binding(acct.user_id, 0))
        .await
        .unwrap();
    state
        .db_store
        .update_device_counter(&key.key_id, 1, 0)
        .await
        .unwrap();
    assert!(matches!(
        state.db_store.update_device_counter(&key.key_id, 2, 0).await,
        Err(crate::db::DynamoDBError::ConditionalConflict)
    ));
}

/// A renewal that read the row before an age range was attached must not
/// rotate on that stale read: `rotate_session` is conditional on
/// `age_range_rev`, and `refresh_session` re-mints from the new row.
#[tokio::test]
async fn a_rotation_from_a_read_before_an_age_range_write_is_refused() {
    let Some(acct) = registered_account(&unique_name()).await else {
        return;
    };
    let state = crate::test_helpers::build_test_app_state_with_store(acct.ceremony.store.clone());
    let session_id = Uuid::new_v4();
    let now = Utc::now().timestamp();
    let session = crate::db::Session {
        session_id,
        user_id: acct.user_id,
        public_key: SigningKey::generate()
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec(),
        assertion_at: now,
        last_renewed_at: now,
        generation: 1,
        credential_hash: vec![1; 32],
        age_range_tdf: None,
        age_range_rev: 0,
    };
    state.db_store.open_session(&session, now).await.unwrap();
    let stale = state.db_store.get_session(&session_id).await.unwrap().unwrap();
    assert_eq!(stale.age_range_rev, 0);

    assert!(
        state
            .db_store
            .set_session_age_range_tdf(&session_id, &acct.user_id, &[7; 16])
            .await
            .unwrap()
    );
    assert!(
        !state
            .db_store
            .rotate_session(&session_id, 1, &[1; 32], &[2; 32], stale.age_range_rev, now)
            .await
            .unwrap(),
        "a rotation on the stale read fails"
    );
    let fresh = state.db_store.get_session(&session_id).await.unwrap().unwrap();
    assert_eq!(fresh.age_range_rev, 1);
    assert_eq!(fresh.age_range_tdf, Some(vec![7; 16]));
    assert!(
        state
            .db_store
            .rotate_session(&session_id, 1, &[1; 32], &[2; 32], fresh.age_range_rev, now)
            .await
            .unwrap()
    );
}

/// The renewal handler's retry: a renewal that read the row before an age
/// range was attached loses the rotation on `age_range_rev`, re-reads, and
/// returns a token whose new facts bundle carries the stored age range.
#[tokio::test]
async fn a_renewal_that_read_before_an_age_range_write_re_mints_with_it() {
    let Some(acct) = registered_account(&unique_name()).await else {
        return;
    };
    let mut state =
        crate::test_helpers::build_test_app_state_with_store(acct.ceremony.store.clone());
    let kas = TestFactsKas::generate();
    state.facts_sealer = Arc::new(Some(kas.sealer.clone()));
    let session_id = Uuid::new_v4();
    let now = Utc::now().timestamp();
    let session = crate::db::Session {
        session_id,
        user_id: acct.user_id,
        public_key: SigningKey::generate()
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec(),
        assertion_at: now,
        last_renewed_at: now,
        generation: 1,
        credential_hash: vec![1; 32],
        age_range_tdf: None,
        age_range_rev: 0,
    };
    state.db_store.open_session(&session, now).await.unwrap();
    let stale = state.db_store.get_session(&session_id).await.unwrap().unwrap();

    let age = ArkavoAgeRange {
        bracket: "13-15".into(),
        lower_bound: Some(13),
        upper_bound: Some(15),
        declaration: Some("guardian_declared".into()),
        verified_at: now,
    };
    let age_tdf = kas
        .sealer
        .seal_age_range(
            &acct.user_id,
            &session_id,
            now + crate::constants::SESSION_MAX_SECONDS,
            &age,
        )
        .unwrap();
    assert!(
        state
            .db_store
            .set_session_age_range_tdf(&session_id, &acct.user_id, &age_tdf)
            .await
            .unwrap()
    );

    let record = state.db_store.get_user_by_id(&acct.user_id).await.unwrap().unwrap();
    let user = crate::oidc::AuthenticatedUser::webauthn(record.user_id, record.entitlements);
    let arkavo_user = crate::oidc::arkavo_user_claims_rechecking(
        &state,
        &crate::account_tests::patreon_off(),
        &user,
    )
    .await;
    let renewed = crate::session::mint_and_rotate(
        &state,
        stale,
        1,
        record.apple_linked,
        &arkavo_user,
        None,
        now,
    )
    .await
    .unwrap();

    let claims = claims_of(&state, &renewed.token);
    assert_eq!(claims.custom.arkavo_age_shared, Some(true));
    let facts_id = claims
        .custom
        .arkavo_facts_id
        .clone()
        .expect("facts bundle for the age range");
    let platform_svc = service_cwt(&state, "entity-reader");
    let (st, facts) = send_json(
        &router(state.clone()),
        "GET",
        &format!("/facts/{facts_id}"),
        Some(("X-Auth-Token", &platform_svc)),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{facts}");
    let served = URL_SAFE_NO_PAD
        .decode(facts["ageRangeTdf"].as_str().unwrap())
        .unwrap();
    assert_eq!(served, age_tdf);

    let row = state.db_store.get_session(&session_id).await.unwrap().unwrap();
    assert_eq!(row.generation, 2, "rotated once, on the re-read");
    assert_eq!(row.age_range_rev, 1);
}
