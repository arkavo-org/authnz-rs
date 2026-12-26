//! `TOKEN_SIGNER=kms` (the switch, #208): the KMS key signs every token,
//! id_tokens included, and is the only key identity publishes, so no ES256
//! token verifies. Rolling back to `pem` with the key's ARN still set keeps
//! the ML-DSA-87 tokens minted meanwhile valid.

use crate::AppState;
use crate::test_helpers::{ES256, ML_DSA_87, alg_and_kid, build_test_app_state};
use authnz_rs::keys::{KeySet, VerifyKey};
use authnz_rs::token_signer::{
    CanaryKey, ENVELOPE_CONTEXT, LocalCanaryKey, Mode, SelfTestFuture, SignerConfig, TokenSigners,
};
use axum::Extension;
use axum::response::IntoResponse;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::sync::Arc;
use uuid::Uuid;

/// `state` switched to `kms` mode under a fresh local ML-DSA-87 key: the
/// key's set alone, its signers, no envelope key. Returns the key too.
fn in_kms_mode(mut state: AppState) -> (AppState, Arc<LocalCanaryKey>) {
    let key = Arc::new(LocalCanaryKey::generate());
    state.cwt_keys = Arc::new(kms_set(&key));
    state.token_signers = Arc::new(TokenSigners::kms(key.clone()));
    state.signing_key = None;
    (state, key)
}

fn kms_set(key: &LocalCanaryKey) -> KeySet {
    KeySet::with_current(
        VerifyKey::ml_dsa_87(key.public_key().to_vec()).unwrap(),
        key.kid().to_vec(),
    )
}

fn verifies(keys: &KeySet, token: &str) -> bool {
    use coset::{CborSerializable, TaggedCborSerializable};
    let raw = crate::cwt::decode_from_header(token).unwrap();
    let inner = crate::cwt::strip_cwt_tag(&raw).unwrap_or(&raw);
    let sign1 = coset::CoseSign1::from_tagged_slice(inner)
        .or_else(|_| coset::CoseSign1::from_slice(inner))
        .unwrap();
    keys.verify_sign1(&sign1).is_ok()
}

fn purpose_claims(
    profile: &authnz_rs::purpose_token::Profile,
    who: &Uuid,
) -> authnz_rs::purpose_token::Claims {
    let now = chrono::Utc::now().timestamp();
    authnz_rs::purpose_token::Claims {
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

#[tokio::test]
async fn in_kms_mode_every_token_is_ml_dsa_87_under_the_kms_kid() {
    let (state, key) = in_kms_mode(build_test_app_state().await);
    let want = (ML_DSA_87, key.kid().to_vec());
    let check = |token: &str, what: &str| {
        assert_eq!(alg_and_kid(token), want, "{what}");
        assert!(verifies(&state.cwt_keys, token), "{what}");
    };
    let who = Uuid::new_v4();
    let auth = crate::authn::mint_auth_token(&state, &who, false, None, None)
        .await
        .unwrap();
    check(&auth, "passkey auth");
    assert!(crate::authn::verify_inbound_account_token(&state, &auth).is_ok());
    let access =
        crate::oidc::mint_access_token(&state, &format!("arkavo:{who}"), "opentdf", None, None)
            .await
            .unwrap();
    check(&access, "OIDC access");
    let service =
        crate::oidc::mint_access_token(&state, "client:catalog-node", "catalog-node", None, None)
            .await
            .unwrap();
    check(&service, "service");
    // Every purpose token, the pseudonymous activity token included: with
    // every token ML-DSA-87, the key names nobody.
    for profile in [
        &authnz_rs::owner_kas_token::PROFILE,
        &authnz_rs::game_token::PROFILE,
        &authnz_rs::activity_token::PROFILE,
    ] {
        let token = crate::mint::sign(&state, profile, &purpose_claims(profile, &who), &who)
            .await
            .unwrap_or_else(|_| panic!("{}", profile.name));
        check(&token, profile.name);
    }
}

#[tokio::test]
async fn in_kms_mode_no_es256_token_verifies() {
    let pem = build_test_app_state().await;
    let es = crate::authn::mint_auth_token(&pem, &Uuid::new_v4(), false, None, None)
        .await
        .unwrap();
    assert_eq!(alg_and_kid(&es).0, ES256);
    assert!(crate::authn::verify_inbound_account_token(&pem, &es).is_ok());
    let (kms, _) = in_kms_mode(pem);
    assert!(matches!(
        crate::authn::verify_inbound_account_token(&kms, &es),
        Err(crate::authn::WebauthnError::Cwt(
            crate::cwt::CwtError::UnknownKey
        ))
    ));
}

/// Phase 1 (pem, the key published verify-only), the switch, the rollback:
/// each step's set verifies what the step before it minted, except that the
/// switch drops ES256.
#[tokio::test]
async fn pem_then_kms_then_pem_keeps_the_ml_dsa_87_tokens() {
    let base = build_test_app_state().await;
    let key = Arc::new(LocalCanaryKey::generate());
    let phase_1 = |base: &AppState| {
        let mut state = base.clone();
        let mut set = (*state.cwt_keys).clone();
        set.add_verify_only_key(
            VerifyKey::ml_dsa_87(key.public_key().to_vec()).unwrap(),
            key.kid().to_vec(),
        )
        .unwrap();
        state.cwt_keys = Arc::new(set);
        state.token_signers = Arc::new(TokenSigners::with_canary(
            state.cwt_signing_key.clone(),
            state.cwt_kid.to_vec(),
            Some(key.clone() as Arc<dyn CanaryKey>),
            Default::default(),
            Default::default(),
        ));
        state
    };
    let mint = |state: AppState| async move {
        crate::authn::mint_auth_token(&state, &Uuid::new_v4(), false, None, None)
            .await
            .unwrap()
    };

    let pem = phase_1(&base);
    let before = mint(pem.clone()).await;
    assert_eq!(alg_and_kid(&before).0, ES256, "pem signs ES256");

    let mut kms = base.clone();
    kms.cwt_keys = Arc::new(kms_set(&key));
    kms.token_signers = Arc::new(TokenSigners::kms(key.clone()));
    let during = mint(kms.clone()).await;
    assert_eq!(alg_and_kid(&during), (ML_DSA_87, key.kid().to_vec()));
    assert!(verifies(&kms.cwt_keys, &during));
    assert!(!verifies(&kms.cwt_keys, &before), "the hard cutover");

    let rolled_back = phase_1(&base);
    assert!(
        verifies(&rolled_back.cwt_keys, &during),
        "kms tokens survive a rollback"
    );
    assert!(verifies(&rolled_back.cwt_keys, &before));
    let after = mint(rolled_back).await;
    assert_eq!(alg_and_kid(&after).0, ES256);
}

fn jws_parts(jwt: &str) -> (serde_json::Value, serde_json::Value, String, Vec<u8>) {
    let mut parts = jwt.split('.');
    let (h, p, s) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    assert!(parts.next().is_none());
    let json = |b64: &str| serde_json::from_slice(&URL_SAFE_NO_PAD.decode(b64).unwrap()).unwrap();
    (
        json(h),
        json(p),
        format!("{h}.{p}"),
        URL_SAFE_NO_PAD.decode(s).unwrap(),
    )
}

#[tokio::test]
async fn in_kms_mode_the_id_token_is_an_ml_dsa_87_jws() {
    let (state, key) = in_kms_mode(build_test_app_state().await);
    let claims = serde_json::json!({"iss": "https://identity.example", "sub": "arkavo:x"});
    let jwt = state.token_signers.mint_jwt(&claims).await.unwrap();
    let (header, payload, input, signature) = jws_parts(&jwt);
    assert_eq!(
        header,
        serde_json::json!({"typ": "JWT", "alg": "ML-DSA-87", "kid": URL_SAFE_NO_PAD.encode(key.kid())})
    );
    assert_eq!(payload, claims);
    assert_eq!(
        signature.len(),
        authnz_rs::signer::ML_DSA_87_SIGNATURE_BYTES
    );
    assert!(authnz_rs::signer::mldsa87_verifies(
        key.public_key(),
        input.as_bytes(),
        &signature
    ));
    let mut tampered = input.into_bytes();
    tampered[0] ^= 1;
    assert!(!authnz_rs::signer::mldsa87_verifies(
        key.public_key(),
        &tampered,
        &signature
    ));
}

/// Before the switch an id_token is ES256 under the PEM key, the canary's
/// included (`jwks.json` lists no ML-DSA-87 key yet), and a standard JWT
/// library verifies it against the JWK identity publishes.
#[tokio::test]
async fn in_pem_mode_the_id_token_is_es256_even_for_a_canary() {
    let canary = Uuid::new_v4();
    let (state, _) = crate::test_helpers::with_canary(
        build_test_app_state().await,
        &[canary],
        &["canary-client"],
        crate::test_helpers::Canary::Up,
    );
    let claims = serde_json::json!({"sub": format!("arkavo:{canary}"), "aud": "canary-client"});
    let jwt = state.token_signers.mint_jwt(&claims).await.unwrap();
    let (header, _, _, _) = jws_parts(&jwt);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], URL_SAFE_NO_PAD.encode(&*state.cwt_kid));

    let (jwks, alg) = crate::oidc::OidcConfig::key_documents(&state.cwt_keys).unwrap();
    assert_eq!(alg, "ES256");
    assert_eq!(
        jwks.len(),
        1,
        "the verify-only ML-DSA-87 key stays out of jwks.json"
    );
    let jwk = &jwks[0];
    let key = jsonwebtoken::DecodingKey::from_ec_components(
        jwk.x.as_deref().unwrap(),
        jwk.y.as_deref().unwrap(),
    )
    .unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.validate_exp = false;
    validation.required_spec_claims.clear();
    validation.set_audience(&["canary-client"]);
    let decoded = jsonwebtoken::decode::<serde_json::Value>(&jwt, &key, &validation).unwrap();
    assert_eq!(decoded.claims, claims);
}

/// The token endpoint, end to end: a client-credentials grant's id_token.
#[tokio::test]
async fn in_kms_mode_the_token_endpoint_issues_an_ml_dsa_87_id_token() {
    let (state, key) = in_kms_mode(build_test_app_state().await);
    let (jwks, alg) = crate::oidc::OidcConfig::key_documents(&state.cwt_keys).unwrap();
    let mut oidc = (*crate::oidc::tests::test_oidc_config()).clone();
    oidc.jwks = jwks;
    oidc.id_token_alg = alg;
    oidc.clients.insert(
        "test-client".to_string(),
        crate::oidc::OidcClient {
            client_id: "test-client".to_string(),
            client_secret: Some("test-secret".to_string()),
            redirect_uris: vec![],
        },
    );
    let response = crate::oidc::tests::client_credentials(state.clone(), Arc::new(oidc)).await;
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let access = body["access_token"].as_str().unwrap();
    assert_eq!(alg_and_kid(access), (ML_DSA_87, key.kid().to_vec()));
    let (header, payload, input, signature) = jws_parts(body["id_token"].as_str().unwrap());
    assert_eq!(header["alg"], "ML-DSA-87");
    assert_eq!(payload["aud"], "test-client");
    assert!(authnz_rs::signer::mldsa87_verifies(
        key.public_key(),
        input.as_bytes(),
        &signature
    ));
}

#[tokio::test]
async fn in_kms_mode_the_key_documents_hold_the_akp_key_alone() {
    let (state, key) = in_kms_mode(build_test_app_state().await);
    let (jwks, alg) = crate::oidc::OidcConfig::key_documents(&state.cwt_keys).unwrap();
    assert_eq!(alg, "ML-DSA-87");
    assert_eq!(
        serde_json::to_value(&jwks).unwrap(),
        serde_json::json!([{
            "kty": "AKP",
            "alg": "ML-DSA-87",
            "pub": URL_SAFE_NO_PAD.encode(key.public_key()),
            "use": "sig",
            "kid": URL_SAFE_NO_PAD.encode(key.kid()),
        }])
    );
    // RFC 9964 thumbprint.
    assert_eq!(
        key.kid(),
        authnz_rs::signer::akp_thumbprint(key.public_key())
    );

    let mut oidc = (*crate::oidc::tests::test_oidc_config()).clone();
    oidc.jwks = jwks;
    oidc.id_token_alg = alg;
    let discovery = crate::oidc::discovery(Extension(Arc::new(oidc)))
        .await
        .into_response();
    let body = axum::body::to_bytes(discovery.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        doc["id_token_signing_alg_values_supported"],
        serde_json::json!(["ML-DSA-87"])
    );

    let cose = crate::oidc::cose_keys(Extension(state.clone()))
        .await
        .into_response();
    let body = axum::body::to_bytes(cose.into_body(), usize::MAX)
        .await
        .unwrap();
    let ciborium::value::Value::Array(keys) = ciborium::de::from_reader(body.as_ref()).unwrap()
    else {
        panic!("not an array")
    };
    assert_eq!(keys.len(), 1, "the KMS key alone");
    let ciborium::value::Value::Map(entries) = &keys[0] else {
        panic!("not a map")
    };
    let label = |n: i64| {
        entries
            .iter()
            .find(|(k, _)| k.as_integer() == Some(n.into()))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        label(1),
        Some(ciborium::value::Value::Integer(7.into())),
        "kty AKP"
    );
    assert_eq!(
        label(2),
        Some(ciborium::value::Value::Bytes(key.kid().to_vec()))
    );
}

#[tokio::test]
async fn in_kms_mode_the_kms_key_signs_the_registration_envelope() {
    let (state, key) = in_kms_mode(build_test_app_state().await);
    let payload = br#"{"user_unique_id":"x","credential_id":"y"}"#;
    let signature = state.token_signers.sign_envelope(payload).await.unwrap();
    let message = [ENVELOPE_CONTEXT, payload.as_slice()].concat();
    assert!(authnz_rs::signer::mldsa87_verifies(
        key.public_key(),
        &message,
        &signature
    ));
    assert!(
        !authnz_rs::signer::mldsa87_verifies(key.public_key(), payload, &signature),
        "never over the bare payload"
    );
    // In pem mode SIGN_KEY_PATH's key signs it, never the token signer.
    let pem = build_test_app_state().await;
    assert!(pem.token_signers.sign_envelope(payload).await.is_err());
}

struct FailingSelfTest(LocalCanaryKey);

impl authnz_rs::signer::CoseSigner for FailingSelfTest {
    fn algorithm(&self) -> coset::iana::Algorithm {
        authnz_rs::signer::CoseSigner::algorithm(&self.0)
    }

    fn cose_sign(&self, to_sign: &[u8]) -> Vec<u8> {
        self.0.cose_sign(to_sign)
    }
}

impl CanaryKey for FailingSelfTest {
    fn kid(&self) -> &[u8] {
        self.0.kid()
    }

    fn public_key(&self) -> &[u8] {
        self.0.public_key()
    }

    fn self_test(&self) -> SelfTestFuture<'_> {
        Box::pin(async { Err(authnz_rs::signer::SignError::Unavailable) })
    }
}

const ARN: &str = "arn:aws:kms:us-east-1:000000000000:key/00000000-0000-0000-0000-000000000000";

fn kms_config() -> SignerConfig {
    SignerConfig::parse(|k| match k {
        authnz_rs::token_signer::ENV_TOKEN_SIGNER => Some("kms".into()),
        authnz_rs::token_signer::ENV_KMS_KEY_ARN => Some(ARN.into()),
        _ => None,
    })
    .unwrap()
}

/// Startup under `TOKEN_SIGNER=kms` has no key to fall back to: an unread
/// key, a failed self-test and a verify-only ES256 key each stop it.
#[tokio::test]
async fn kms_mode_startup_refuses_without_a_working_key_and_with_verify_only_keys() {
    let config = kms_config();
    assert_eq!(config.mode, Mode::Kms);

    let unread = crate::build_kms_signers(&config, None, |_: String| async {
        Err::<Arc<dyn CanaryKey>, _>("AccessDenied".to_string())
    })
    .await;
    assert!(unread.is_err());

    let failing = crate::build_kms_signers(&config, None, |_: String| async {
        Ok(Arc::new(FailingSelfTest(LocalCanaryKey::generate())) as Arc<dyn CanaryKey>)
    })
    .await;
    assert!(failing.is_err());

    let verify_only = crate::build_kms_signers(&config, Some("/keys/old.pem"), |_: String| async {
        panic!("refused before any connection")
    })
    .await;
    assert!(verify_only.is_err());

    let key = Arc::new(LocalCanaryKey::generate());
    let given = key.clone();
    let (signers, set) = crate::build_kms_signers(&config, Some("  "), move |arn: String| {
        let key = given.clone();
        async move {
            assert_eq!(arn, ARN);
            Ok(key as Arc<dyn CanaryKey>)
        }
    })
    .await
    .unwrap();
    assert_eq!(signers.mode(), Mode::Kms);
    let kids: Vec<&[u8]> = set.iter().map(|(kid, _)| kid).collect();
    assert_eq!(kids, vec![key.kid()]);
}

/// The largest tokens the caps allow today fit the 65,536-character person
/// ceiling under ML-DSA-87 without giving up a membership: a patron at the
/// 75-membership cap, and a creator with a 40-tier campaign (the cap test's
/// fixtures, `oidc::tests::a_patron_token_is_capped_at_75_active_memberships`).
#[tokio::test]
async fn in_kms_mode_the_largest_capped_tokens_fit_untrimmed() {
    use crate::cwt::{ArkavoPatreon, ArkavoPatreonMembership};
    use p256::pkcs8::EncodePublicKey;
    let pem = build_test_app_state().await;
    let (state, _) = in_kms_mode(pem.clone());
    let uid = Uuid::new_v4();
    let now = chrono::Utc::now().timestamp();
    let member = |i: usize| ArkavoPatreonMembership {
        campaign_id: format!("{}", 10_000_000 + i),
        campaign_name: Some("N".repeat(64)),
        creator_sub: Some(Uuid::new_v4().to_string()),
        patron_status: Some("active_patron".into()),
        tier_ids: vec![format!("{}", 20_000_000 + i)],
        tier_slugs: vec!["gold-supporter".into()],
    };
    let patron = ArkavoPatreon {
        role: "consumer".into(),
        patreon_user_id: "87654321".into(),
        campaign_id: None,
        memberships: (0..100).map(member).collect(),
        owned_tiers: Default::default(),
        verified_at: now,
        cache_expires_at: now + 300,
    };
    let mut creator = patron.clone();
    creator.role = "creator".into();
    creator.campaign_id = Some("12345678".into());
    creator.owned_tiers = crate::cwt::OwnedCampaignTiers {
        ids: (0..40).map(|i| format!("{}", 30_000_000 + i)).collect(),
        slugs: (0..40).map(|i| format!("tier-title-{i}")).collect(),
        name: Some("N".repeat(64)),
        ladder: (0..40)
            .map(|i| crate::cwt::OwnedTier {
                id: format!("{}", 30_000_000 + i),
                title: Some("T".repeat(64)),
                amount_cents: Some(500 * i),
                published: Some(true),
            })
            .collect(),
    };
    let user = crate::oidc::AuthenticatedUser::webauthn(
        uid,
        crate::constants::DEFAULT_USER_ENTITLEMENTS
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    let spki = p256::ecdsa::SigningKey::from_slice(&[9u8; 32])
        .unwrap()
        .verifying_key()
        .to_public_key_der()
        .unwrap();
    let cnf = crate::cwt::cnf_from_app_attest(spki.as_bytes(), &[7u8; 32]).unwrap();
    for (what, snap) in [("patron", patron), ("creator", creator)] {
        let claims =
            crate::oidc::assemble_user_claims(&state, &user, Some(uid), Some(snap), Vec::new());
        let token =
            crate::authn::mint_auth_token(&state, &uid, false, Some(&claims), Some(cnf.clone()))
                .await
                .unwrap();
        assert_eq!(alg_and_kid(&token).0, ML_DSA_87, "{what}");
        assert!(
            token.len() <= authnz_rs::token_signer::MAX_PERSON_TOKEN_CHARS,
            "{what}: {}",
            token.len()
        );
        // The DeviceCheck token carries the same person claims, in either
        // mode: it shares the person ceiling, never 8,192.
        for state in [&state, &pem] {
            let device = crate::device_check::mint_assertion_token(
                state,
                &device_binding(uid),
                Some(&claims),
                now,
            )
            .await
            .unwrap_or_else(|e| panic!("{what} DeviceCheck: {e}"));
            assert!(device.len() > 8_192, "{what}: {}", device.len());
        }
        let got = crate::authn::verify_inbound_account_token(&state, &token).unwrap();
        assert_eq!(
            got.custom.arkavo_patreon.unwrap().memberships.len(),
            crate::patreon::MAX_CLAIM_MEMBERSHIPS,
            "{what}: nothing given up"
        );
    }
}

fn device_binding(user_id: Uuid) -> crate::device_check::DeviceBinding {
    use p256::pkcs8::EncodePublicKey;
    let secret = p256::SecretKey::from_bytes(&p256::FieldBytes::from([0x99u8; 32])).unwrap();
    let vk = *p256::ecdsa::SigningKey::from(&secret).verifying_key();
    let now = chrono::Utc::now().timestamp();
    crate::device_check::DeviceBinding {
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
