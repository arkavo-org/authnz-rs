//! The ML-DSA-87 canary (#208) through identity's own mints: every token of
//! a canary account or client is signed by the canary key under its `kid`,
//! everyone else's by ES256, a pseudonymous token never by the canary key,
//! and a canary whose key is down or was never read gets 503 with
//! `Retry-After`, never an ES256 token.

use crate::AppState;
use crate::device_check::DeviceBinding;
use crate::test_helpers::{
    Canary, ES256, ML_DSA_87, alg_and_kid, build_test_app_state, with_canary,
};
use authnz_rs::purpose_token::{Claims, Profile};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use p256::pkcs8::EncodePublicKey;
use uuid::Uuid;

fn binding(user_id: Uuid) -> DeviceBinding {
    let secret = p256::SecretKey::from_bytes(&p256::FieldBytes::from([0x99u8; 32])).unwrap();
    let vk = *p256::ecdsa::SigningKey::from(&secret).verifying_key();
    let now = chrono::Utc::now().timestamp();
    DeviceBinding {
        device_id: "device-1".into(),
        user_id,
        public_key: vk.to_public_key_der().unwrap().as_bytes().to_vec(),
        counter: 1,
        app_id: "app-id".into(),
        app_env: None,
        key_policy_verified: false,
        validation_category: None,
        created_at: now,
        updated_at: now,
    }
}

fn cnf() -> crate::cwt::Cnf {
    let secret = p256::SecretKey::from_bytes(&p256::FieldBytes::from([0x77u8; 32])).unwrap();
    let vk = *p256::ecdsa::SigningKey::from(&secret).verifying_key();
    crate::cwt::Cnf {
        cose_key: crate::cwt::cose_key_from_p256_verifying_key(&vk, b"cred-1"),
        kid: b"cred-1".to_vec(),
    }
}

/// Claims `profile` accepts, for `who`.
fn claims_for(profile: &Profile, who: &Uuid) -> Claims {
    let now = chrono::Utc::now().timestamp();
    Claims {
        iss: "https://identity.arkavo.net".into(),
        sub: who.to_string(),
        aud: "https://purpose.example".into(),
        iat: now,
        exp: now + 60,
        cti: [7; 16],
        cnf: profile.bound.then_some(([2; 32], [3; 32])),
        handle: profile.handle.then(|| "someone.arkavo.social".to_string()),
        entitlements: Vec::new(),
    }
}

/// The token's signature verifies under the key its `kid` names in the
/// set identity publishes.
fn verifies(state: &AppState, token: &str) -> bool {
    use coset::{CborSerializable, TaggedCborSerializable};
    let raw = crate::cwt::decode_from_header(token).unwrap();
    let inner = crate::cwt::strip_cwt_tag(&raw).unwrap_or(&raw);
    let sign1 = coset::CoseSign1::from_tagged_slice(inner)
        .or_else(|_| coset::CoseSign1::from_slice(inner))
        .unwrap();
    state.cwt_keys.verify_sign1(&sign1).is_ok()
}

async fn assert_signer_unavailable(response: Response, error: Option<&str>, what: &str) {
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{what}");
    assert_eq!(
        response.headers()[header::RETRY_AFTER],
        crate::edge::SIGNER_RETRY_AFTER_SECONDS.to_string(),
        "{what}"
    );
    if let Some(error) = error {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], error, "{what}");
    }
}

#[tokio::test]
async fn every_token_of_a_canary_is_ml_dsa_87_under_the_canary_kid() {
    let canary = Uuid::new_v4();
    let other = Uuid::new_v4();
    let (state, kid) = with_canary(
        build_test_app_state().await,
        &[canary],
        &["canary-client"],
        Canary::Up,
    );
    let es_kid = state.cwt_kid.to_vec();
    let check = |token: &str, ml: bool, what: &str| {
        let want = if ml {
            (ML_DSA_87, kid.clone())
        } else {
            (ES256, es_kid.clone())
        };
        assert_eq!(alg_and_kid(token), want, "{what}");
        assert!(verifies(&state, token), "{what}");
    };
    let now = chrono::Utc::now().timestamp();
    for (who, ml) in [(canary, true), (other, false)] {
        let auth = crate::authn::mint_auth_token(&state, &who, false, None, None)
            .await
            .unwrap();
        check(&auth, ml, "passkey auth");
        let registration = crate::authn::mint_registration_token(&state, &who, None, None, cnf())
            .await
            .unwrap();
        check(&registration, ml, "registration");
        let device = crate::device_check::mint_assertion_token(&state, &binding(who), None, now)
            .await
            .unwrap();
        check(&device, ml, "DeviceCheck");
        let access =
            crate::oidc::mint_access_token(&state, &format!("arkavo:{who}"), "opentdf", None, None)
                .await
                .unwrap();
        check(&access, ml, "OIDC access");
        for profile in [
            &authnz_rs::owner_kas_token::PROFILE,
            &authnz_rs::game_token::PROFILE,
        ] {
            let token = crate::mint::sign(&state, profile, &claims_for(profile, &who), &who)
                .await
                .unwrap_or_else(|_| panic!("{}", profile.name));
            check(&token, ml, profile.name);
        }
        // Pseudonymous: never the canary's key, so it can't name the canary.
        let profile = &authnz_rs::activity_token::PROFILE;
        let activity = crate::mint::sign(&state, profile, &claims_for(profile, &who), &who)
            .await
            .unwrap_or_else(|_| panic!("activity"));
        check(&activity, false, "activity");
    }
    for (client, ml) in [("canary-client", true), ("other-client", false)] {
        let token =
            crate::oidc::mint_access_token(&state, &format!("client:{client}"), client, None, None)
                .await
                .unwrap();
        check(&token, ml, client);
    }
}

#[tokio::test]
async fn a_canary_whose_key_is_down_or_unread_gets_503_and_never_es256() {
    for mode in [Canary::Down, Canary::Unread] {
        let canary = Uuid::new_v4();
        let (state, _) = with_canary(
            build_test_app_state().await,
            &[canary],
            &["canary-client"],
            mode,
        );
        let what = |kind: &str| format!("{mode:?} {kind}");
        let now = chrono::Utc::now().timestamp();

        let refused = crate::authn::mint_auth_token(&state, &canary, false, None, None)
            .await
            .unwrap_err();
        assert_signer_unavailable(
            refused.into_response(),
            Some("signing_unavailable"),
            &what("passkey auth"),
        )
        .await;
        let refused =
            crate::device_check::mint_assertion_token(&state, &binding(canary), None, now)
                .await
                .unwrap_err();
        assert_signer_unavailable(
            refused.into_response(),
            Some("signing_unavailable"),
            &what("DeviceCheck"),
        )
        .await;
        for subject in [
            format!("arkavo:{canary}"),
            "client:canary-client".to_string(),
        ] {
            assert!(
                matches!(
                    crate::oidc::mint_access_token(&state, &subject, "canary-client", None, None)
                        .await,
                    Err(crate::cwt::CwtError::SignerUnavailable)
                ),
                "{}",
                what(&subject)
            );
        }
        let profile = &authnz_rs::game_token::PROFILE;
        let Err(refused) =
            crate::mint::sign(&state, profile, &claims_for(profile, &canary), &canary).await
        else {
            panic!("{}", what("game"));
        };
        assert_signer_unavailable(refused, Some("signing_unavailable"), &what("game")).await;

        // Nobody else is touched, and a pseudonymous token still mints.
        let other = crate::authn::mint_auth_token(&state, &Uuid::new_v4(), false, None, None)
            .await
            .unwrap();
        assert_eq!(alg_and_kid(&other).0, ES256, "{}", what("other"));
        let profile = &authnz_rs::activity_token::PROFILE;
        assert!(
            crate::mint::sign(&state, profile, &claims_for(profile, &canary), &canary)
                .await
                .is_ok(),
            "{}",
            what("activity")
        );
    }
}

#[tokio::test]
async fn every_route_answers_a_signer_failure_with_503_and_retry_after() {
    use crate::{age_range::AgeRangeError, passkeys::PasskeyError, session::SessionError};
    for (response, error, what) in [
        (
            SessionError::SignerUnavailable.into_response(),
            Some("signing_unavailable"),
            "session renewal",
        ),
        (
            PasskeyError::SignerUnavailable.into_response(),
            Some("signing_unavailable"),
            "credential attestation",
        ),
        (
            AgeRangeError::SignerUnavailable.into_response(),
            Some("signing_unavailable"),
            "age range",
        ),
        (
            crate::agent::AgentError::SignerUnavailable.into_response(),
            None,
            "agent token",
        ),
        (
            crate::oidc::access_token_signer_unavailable(),
            Some("temporarily_unavailable"),
            "token endpoint",
        ),
    ] {
        assert_signer_unavailable(response, error, what).await;
    }
}

/// arks takes an owner-KAS token of at most this many characters.
const ARKS_OWNER_KAS_TOKEN_MAX_CHARS: usize = 8192;

#[tokio::test]
async fn a_canary_s_owner_kas_token_fits_arks_with_the_longest_handle() {
    let canary = Uuid::new_v4();
    let (state, _) = with_canary(build_test_app_state().await, &[canary], &[], Canary::Up);
    let profile = &authnz_rs::owner_kas_token::PROFILE;
    let mut claims = claims_for(profile, &canary);
    claims.iss = state.issuer.to_string();
    claims.aud = format!("owner-kas:{}", "7".repeat(26));
    claims.exp = claims.iat + 900;
    claims.handle = Some(format!(
        "{}{}",
        "a".repeat(63),
        crate::constants::HANDLE_SUFFIX
    ));
    let token = crate::mint::sign(&state, profile, &claims, &canary)
        .await
        .unwrap_or_else(|_| panic!("owner-KAS"));
    assert_eq!(alg_and_kid(&token).0, ML_DSA_87);
    println!("canary owner-KAS token: {} characters", token.len());
    assert!(
        token.len() <= ARKS_OWNER_KAS_TOKEN_MAX_CHARS,
        "{} characters",
        token.len()
    );
}

#[tokio::test]
async fn while_the_kms_key_is_unread_its_tokens_get_503_at_the_edge() {
    use authnz_rs::token_signer::{CanaryKey, LocalCanaryKey};
    use axum::{Router, body::Body, http::Request, routing::get};
    use tower::ServiceExt;
    let state = build_test_app_state().await;
    let mut keys = (*state.cwt_keys).clone();
    let late = keys.expect_late_key();
    let keys = std::sync::Arc::new(keys);
    let app = Router::new()
        // The route's own answer for a token it can't check.
        .route("/", get(|| async { StatusCode::UNAUTHORIZED }))
        .layer(axum::middleware::from_fn_with_state(
            keys.clone(),
            crate::edge::late_key_tokens,
        ));
    let kms = LocalCanaryKey::generate();
    let claims = authnz_rs::cwt::ArkavoClaims::auth(&state.issuer, "u", 1, None);
    let ml =
        authnz_rs::cwt::encode_for_header(&authnz_rs::cwt::mint(&claims, &kms, kms.kid()).unwrap());
    let es = crate::authn::mint_auth_token(&state, &Uuid::new_v4(), false, None, None)
        .await
        .unwrap();
    let send = |header: Option<(&'static str, String)>| {
        let app = app.clone();
        async move {
            let mut req = Request::builder().uri("/");
            if let Some((name, value)) = header {
                req = req.header(name, value);
            }
            app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
        }
    };

    for header in [
        ("X-Auth-Token", ml.clone()),
        ("Authorization", format!("Bearer {ml}")),
    ] {
        let what = header.0;
        assert_signer_unavailable(send(Some(header)).await, Some("signing_unavailable"), what)
            .await;
    }
    // Everyone else reaches the route.
    assert_eq!(
        send(Some(("X-Auth-Token", es))).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(Some(("X-Auth-Token", "garbage".into())))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(send(None).await.status(), StatusCode::UNAUTHORIZED);

    // Read: the token goes to the route, which now knows its key.
    late.publish(
        authnz_rs::keys::VerifyKey::ml_dsa_87(kms.public_key().to_vec()).unwrap(),
        kms.kid().to_vec(),
    )
    .unwrap();
    assert!(keys.get(kms.kid()).is_some());
    assert_eq!(
        send(Some(("X-Auth-Token", ml))).await.status(),
        StatusCode::UNAUTHORIZED
    );
}
