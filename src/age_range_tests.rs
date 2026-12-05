//! Tests for App Attest–bound Declared Age Range and server-side IP geolocation.
//!
//! Pure tests always run; tests exercising DynamoDB Local return early unless
//! `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set (as CI's `test` job sets it).

use crate::AppState;
use crate::age_range::{age_range_message, issue_challenge, submit_age_range};
use crate::authentication_tests::{registered_account, unique_name};
use crate::device_check::{AppEnv, DeviceBinding, verify_assertion};
use crate::geo::test_support::test_geo_ip;
use crate::session::{open_message, open_session, refresh_message, refresh_session};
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
struct AttestKey {
    key_id: String,
    signing_key: SigningKey,
    public_key_der: Vec<u8>,
    app_id: String,
}

impl AttestKey {
    fn new(bundle_id: &str) -> Self {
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

    fn binding(&self, user_id: Uuid, counter: u32) -> DeviceBinding {
        let now = Utc::now().timestamp();
        DeviceBinding {
            device_id: self.key_id.clone(),
            user_id,
            public_key: self.public_key_der.clone(),
            counter,
            app_id: self.app_id.clone(),
            app_env: Some(AppEnv::Production),
            created_at: now,
            updated_at: now,
        }
    }

    /// Produce a valid App Attest CBOR assertion over `client_data_hash` with `counter`.
    fn assert_over(&self, client_data_hash: &[u8], counter: u32) -> String {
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

fn router(state: AppState) -> Router {
    Router::new()
        .route("/age-range/challenge", get(issue_challenge))
        .route("/age-range", post(submit_age_range))
        .route("/session", post(open_session))
        .route("/session/refresh", post(refresh_session))
        .layer(Extension(state))
        .layer(Extension(crate::account_tests::patreon_off()))
}

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    peer: Option<SocketAddr>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header("X-Auth-Token", t);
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
async fn mint_auth_token_with_facts_emits_location_and_age_range_only_on_passkey_cwt() {
    fake_aws();
    let mut state = crate::test_helpers::build_test_app_state().await;
    state.geo_ip = Arc::new(Some(test_geo_ip()));
    let uid = Uuid::new_v4();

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
            region: Some("US-TX".into()),
        }
    );

    let age = ArkavoAgeRange {
        bracket: "18+".into(),
        lower_bound: Some(18),
        upper_bound: None,
        declaration: Some("self_declared".into()),
        verified_at: 1_790_000_000,
    };

    let token = crate::authn::mint_auth_token_with_facts(
        &state,
        &uid,
        false,
        None,
        None,
        Some(&loc),
        Some(&age),
    )
    .unwrap();
    let claims = claims_of(&state, &token);
    assert_eq!(claims.custom.arkavo_location, Some(loc));
    assert_eq!(claims.custom.arkavo_age_range, Some(age));

    // Unmapped IP and disabled GeoIP both yield None (claim omitted).
    assert_eq!(
        state.lookup_location(Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 443)))),
        None
    );
    assert_eq!(state.lookup_location(None), None);
    state.geo_ip = Arc::new(None);
    assert_eq!(
        state.lookup_location(Some(SocketAddr::from((
            Ipv4Addr::new(203, 0, 113, 10),
            443
        )))),
        None
    );

    // OIDC access token never carries location or age_range.
    let oidc = crate::oidc::mint_access_token(&state, &uid.to_string(), "rp", None, None).unwrap();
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
    assert_eq!(oidc_claims.custom.arkavo_location, None);
    assert_eq!(oidc_claims.custom.arkavo_age_range, None);
}

#[tokio::test]
async fn age_range_endpoints_reject_unauthenticated_and_malformed_requests() {
    fake_aws();
    let state = crate::test_helpers::build_test_app_state().await;
    let app = router(state.clone());
    let sid = Uuid::new_v4();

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
            "lowerBound": 18
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Authenticated with bad bounds -> 400 before touching DB or EphemeralStore.
    let uid = Uuid::new_v4();
    let cwt = crate::authn::mint_auth_token(&state, &uid, false, None, None).unwrap();
    let (st, body) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(&cwt),
        None,
        Some(json!({
            "sessionId": sid,
            "challenge": "c",
            "keyId": "k",
            "assertion": "a"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // Unknown/unissued challenge -> 400.
    let (st, body) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(&cwt),
        None,
        Some(json!({
            "sessionId": sid,
            "challenge": "never-issued",
            "keyId": "k",
            "assertion": "a",
            "lowerBound": 18
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
}

// ---- DynamoDB Local integration tests ----

#[tokio::test]
async fn end_to_end_age_range_is_session_scoped_and_rides_renewal_with_geoip() {
    let Some(acct) = registered_account(&unique_name()).await else {
        return;
    };
    let mut state =
        crate::test_helpers::build_test_app_state_with_store(acct.ceremony.store.clone());
    state.geo_ip = Arc::new(Some(test_geo_ip()));
    let key = AttestKey::new("M8GS7ZT95Y.com.arkavo.Arkavo");
    state.app_attest_app_id = Arc::new(vec![key.app_id.clone()]);

    state
        .db_store
        .create_device_binding(&key.binding(acct.user_id, 0))
        .await
        .unwrap();

    let app = router(state.clone());
    let us_tx = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 443));
    let gb = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 20), 443));

    // 1. Open a device-bound passkey session (uses original passkey auth CWT).
    let dev_key = SigningKey::generate();
    let dev_pub = URL_SAFE_NO_PAD.encode(dev_key.verifying_key().to_sec1_point(false).as_bytes());
    let orig_claims = claims_of(&state, &acct.token);
    let open_sig: Signature =
        dev_key.sign(open_message(&orig_claims.sub, &orig_claims.cti, &dev_pub).as_bytes());
    let (st, opened) = send_json(
        &app,
        "POST",
        "/session",
        Some(&acct.token),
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

    // 2. Request challenge and attach App Attest–bound age range (18+, self_declared) to session.
    let (st, ch) = send_json(
        &app,
        "GET",
        "/age-range/challenge",
        Some(&acct.token),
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
        Some(&acct.token),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": challenge,
            "keyId": key.key_id,
            "assertion": assertion,
            "lowerBound": 18,
            "declaration": "self_declared",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(resp["ageRange"]["bracket"], "18+");

    let updated_claims = claims_of(&state, resp["token"].as_str().unwrap());
    assert_eq!(
        updated_claims.custom.arkavo_location,
        Some(ArkavoLocation {
            country: "US".into(),
            region: Some("US-TX".into()),
        })
    );
    let claimed_age = updated_claims
        .custom
        .arkavo_age_range
        .as_ref()
        .expect("arkavo_age_range present");
    assert_eq!(claimed_age.bracket, "18+");
    assert_eq!(claimed_age.lower_bound, Some(18));
    assert_eq!(claimed_age.upper_bound, None);
    assert_eq!(claimed_age.declaration.as_deref(), Some("self_declared"));
    // Preserves passkey assertion time and does not extend expiry.
    assert_eq!(updated_claims.custom.auth_time, Some(orig_claims.iat));
    assert!(updated_claims.exp <= orig_claims.exp);

    // 3. Challenge replay is refused.
    let (st, _) = send_json(
        &app,
        "POST",
        "/age-range",
        Some(&acct.token),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": challenge,
            "keyId": key.key_id,
            "assertion": assertion,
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
        Some(&acct.token),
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
        Some(&acct.token),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": c2,
            "keyId": key.key_id,
            "assertion": stale_counter,
            "lowerBound": 18,
            "declaration": "self_declared",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 5. Cross-account session and key ownership are refused.
    let other = registered_account(&unique_name()).await.unwrap();
    let (st, ch3) = send_json(
        &app,
        "GET",
        "/age-range/challenge",
        Some(&other.token),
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
        Some(&other.token),
        Some(us_tx),
        Some(json!({
            "sessionId": session_id,
            "challenge": c3,
            "keyId": key.key_id,
            "assertion": cross_assertion,
            "lowerBound": 18,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 6. Session renewal from a new peer IP (GB) carries this session's age_range + fresh GB location.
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
    assert_eq!(
        refreshed_claims.custom.arkavo_location,
        Some(ArkavoLocation {
            country: "GB".into(),
            region: None,
        })
    );
    assert_eq!(
        refreshed_claims.custom.arkavo_age_range.as_ref(),
        Some(claimed_age)
    );
}
