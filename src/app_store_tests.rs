//! StoreKit JWS verification (`app_store::verify_jws`) against fixture chains
//! shaped like Apple's: a root, a WWDR-marked intermediate and a
//! receipt-signing leaf, ES256 unless a test says otherwise. Pure: no
//! network, no database, except `POST /app-store/transactions`, which runs
//! against DynamoDB Local (each of those tests returns early unless
//! `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set, as CI's `test` job sets it).

use crate::app_store::{
    AppStoreConfig, AppStoreError, Environment, Grant, app_store_active, apple_root_g3_der,
    decode_notification, decode_renewal_info, decode_transaction, notifications_handler,
    transactions_handler, verify_jws,
};
use crate::db::GraceUpdate;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DistinguishedName,
    DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    SignatureAlgorithm, date_time_ymd,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// SHA-256 of Apple Root CA - G3's DER, as macOS's SystemRootCertificates
/// keychain lists it.
const APPLE_ROOT_G3_SHA256: &str =
    "63343ABFB89A6A03EBB57E9B3F5FA7BE7C4F5C756F3017B3A8C488C3653E9179";

const WWDR_INTERMEDIATE_OID: &[u64] = &[1, 2, 840, 113635, 100, 6, 2, 1];
const RECEIPT_SIGNING_OID: &[u64] = &[1, 2, 840, 113635, 100, 6, 11, 1];

/// 2020-06-01T00:00:00Z, in Apple's milliseconds.
const JUNE_2020_MS: i64 = 1_590_969_600_000;

const ROOT_CN: &str = "Test Root CA - G3";

type Ymd = (i32, u8, u8);

struct Fixture {
    /// The root presented as `x5c[2]`.
    root_der: Vec<u8>,
    /// Leaf, intermediate, root: the `x5c` order.
    x5c: Vec<Vec<u8>>,
    leaf_key: SigningKey,
}

struct Options {
    leaf_oid: bool,
    intermediate_oid: bool,
    intermediate_alg: &'static SignatureAlgorithm,
    leaf_validity: Option<(Ymd, Ymd)>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            leaf_oid: true,
            intermediate_oid: true,
            intermediate_alg: &PKCS_ECDSA_P256_SHA256,
            leaf_validity: None,
        }
    }
}

fn named(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

fn ca_params(cn: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = named(cn);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
}

/// Apple's marker extensions carry DER NULL as their value.
fn marker(oid: &[u64]) -> CustomExtension {
    CustomExtension::from_oid_content(oid, vec![0x05, 0x00])
}

/// A self-signed root with a fresh key. Two roots made with the same `cn`
/// have identical names and different keys.
fn test_root(cn: &str) -> CertifiedIssuer<'static, KeyPair> {
    test_root_for(cn, &PKCS_ECDSA_P256_SHA256)
}

fn test_root_for(cn: &str, alg: &'static SignatureAlgorithm) -> CertifiedIssuer<'static, KeyPair> {
    CertifiedIssuer::self_signed(ca_params(cn), KeyPair::generate_for(alg).unwrap()).unwrap()
}

fn chain_under(root: &CertifiedIssuer<'static, KeyPair>, opts: Options) -> Fixture {
    chain_issued_by(root, root.der(), opts)
}

/// An intermediate issued by `issuer` and a leaf issued by that intermediate,
/// presented with `root_der` as `x5c[2]`.
fn chain_issued_by(
    issuer: &Issuer<'_, impl rcgen::SigningKey>,
    root_der: &[u8],
    opts: Options,
) -> Fixture {
    let mut int_params = ca_params("Test Worldwide Developer Relations");
    if opts.intermediate_oid {
        int_params
            .custom_extensions
            .push(marker(WWDR_INTERMEDIATE_OID));
    }
    let int_key = KeyPair::generate_for(opts.intermediate_alg).unwrap();
    let intermediate = CertifiedIssuer::signed_by(int_params, int_key, issuer).unwrap();

    let leaf_kp = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::default();
    leaf_params.distinguished_name = named("Test StoreKit Signing");
    if opts.leaf_oid {
        leaf_params
            .custom_extensions
            .push(marker(RECEIPT_SIGNING_OID));
    }
    if let Some(((y0, m0, d0), (y1, m1, d1))) = opts.leaf_validity {
        leaf_params.not_before = date_time_ymd(y0, m0, d0);
        leaf_params.not_after = date_time_ymd(y1, m1, d1);
    }
    let leaf = leaf_params.signed_by(&leaf_kp, &*intermediate).unwrap();

    Fixture {
        root_der: root_der.to_vec(),
        x5c: vec![
            leaf.der().to_vec(),
            intermediate.der().to_vec(),
            root_der.to_vec(),
        ],
        leaf_key: SigningKey::from_pkcs8_der(leaf_kp.serialized_der()).unwrap(),
    }
}

fn fixture(opts: Options) -> Fixture {
    chain_under(&test_root(ROOT_CN), opts)
}

fn segment(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
}

/// Compact JWS as Apple signs it: `x5c` holds standard-base64 DER, the
/// signature is base64url of the 64-byte r||s.
fn sign_jws_with_alg(alg: &str, payload: &Value, fx: &Fixture) -> String {
    let x5c: Vec<String> = fx.x5c.iter().map(|der| STANDARD.encode(der)).collect();
    let input = format!(
        "{}.{}",
        segment(&json!({ "alg": alg, "x5c": x5c })),
        segment(payload)
    );
    let signature: Signature = fx.leaf_key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn sign_jws(payload: &Value, fx: &Fixture) -> String {
    sign_jws_with_alg("ES256", payload, fx)
}

fn transaction(signed_date_ms: i64) -> Value {
    json!({
        "transactionId": "2000000123456789",
        "originalTransactionId": "2000000123456789",
        "bundleId": "com.arkavo.ArkavoCreator",
        "productId": "com.arkavo.ArkavoCreator.membership.monthly",
        "inAppOwnershipType": "PURCHASED",
        "environment": "Sandbox",
        "signedDate": signed_date_ms,
    })
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

#[test]
fn accepts_a_valid_three_certificate_chain() {
    let fx = fixture(Options::default());
    let payload = transaction(now_ms());

    assert_eq!(
        verify_jws(&sign_jws(&payload, &fx), &fx.root_der),
        Ok(payload)
    );
}

/// Apple's own shape: a P-384 root and intermediate, each signing with
/// ecdsa-with-SHA384, over a P-256 leaf.
#[test]
fn accepts_apples_p384_ca_chain() {
    let root = test_root_for(ROOT_CN, &PKCS_ECDSA_P384_SHA384);
    let fx = chain_under(
        &root,
        Options {
            intermediate_alg: &PKCS_ECDSA_P384_SHA384,
            ..Options::default()
        },
    );
    let payload = transaction(now_ms());

    assert_eq!(
        verify_jws(&sign_jws(&payload, &fx), &fx.root_der),
        Ok(payload)
    );
}

#[test]
fn refuses_a_two_certificate_chain() {
    let mut fx = fixture(Options::default());
    fx.x5c.truncate(2);

    let jws = sign_jws(&transaction(now_ms()), &fx);
    assert_eq!(
        verify_jws(&jws, &fx.root_der),
        Err(AppStoreError::InvalidChain)
    );
}

#[test]
fn refuses_a_four_certificate_chain() {
    let mut fx = fixture(Options::default());
    let root = fx.x5c[2].clone();
    fx.x5c.push(root);

    let jws = sign_jws(&transaction(now_ms()), &fx);
    assert_eq!(
        verify_jws(&jws, &fx.root_der),
        Err(AppStoreError::InvalidChain)
    );
}

#[test]
fn refuses_a_chain_to_another_root() {
    let pinned = test_root(ROOT_CN);
    let other = test_root(ROOT_CN);

    // Issued under another root of the same name.
    let fx = chain_under(&other, Options::default());
    let jws = sign_jws(&transaction(now_ms()), &fx);
    assert_eq!(
        verify_jws(&jws, pinned.der()),
        Err(AppStoreError::InvalidChain)
    );

    // Issued under the pinned root, but presented with another root.
    let fx = chain_issued_by(&pinned, other.der(), Options::default());
    let jws = sign_jws(&transaction(now_ms()), &fx);
    assert_eq!(
        verify_jws(&jws, pinned.der()),
        Err(AppStoreError::InvalidChain)
    );
}

#[test]
fn refuses_a_chain_whose_signatures_do_not_link() {
    let pinned = test_root(ROOT_CN);
    let genuine = chain_under(&pinned, Options::default());

    // An intermediate issued by an impostor root with the pinned root's name,
    // presented with the pinned root's bytes.
    let impostor = chain_under(&test_root(ROOT_CN), Options::default());
    let forged_int = Fixture {
        root_der: genuine.root_der.clone(),
        x5c: vec![
            impostor.x5c[0].clone(),
            impostor.x5c[1].clone(),
            genuine.x5c[2].clone(),
        ],
        leaf_key: impostor.leaf_key,
    };
    let jws = sign_jws(&transaction(now_ms()), &forged_int);
    assert_eq!(
        verify_jws(&jws, &forged_int.root_der),
        Err(AppStoreError::InvalidChain)
    );

    // A leaf issued by a second intermediate of the same name, presented with
    // the genuine intermediate.
    let sibling = chain_under(&pinned, Options::default());
    let forged_leaf = Fixture {
        root_der: genuine.root_der.clone(),
        x5c: vec![
            sibling.x5c[0].clone(),
            genuine.x5c[1].clone(),
            genuine.x5c[2].clone(),
        ],
        leaf_key: sibling.leaf_key,
    };
    let jws = sign_jws(&transaction(now_ms()), &forged_leaf);
    assert_eq!(
        verify_jws(&jws, &forged_leaf.root_der),
        Err(AppStoreError::InvalidChain)
    );
}

#[test]
fn refuses_a_link_whose_issuer_name_differs() {
    let pinned = test_root(ROOT_CN);
    // The pinned root's key, signing under another name.
    let renamed = Issuer::new(ca_params("Another Root CA"), pinned.key());
    let fx = chain_issued_by(&renamed, pinned.der(), Options::default());

    let jws = sign_jws(&transaction(now_ms()), &fx);
    assert_eq!(
        verify_jws(&jws, &fx.root_der),
        Err(AppStoreError::InvalidChain)
    );
}

#[test]
fn refuses_a_leaf_without_the_receipt_signing_oid() {
    let fx = fixture(Options {
        leaf_oid: false,
        ..Options::default()
    });

    let jws = sign_jws(&transaction(now_ms()), &fx);
    assert_eq!(
        verify_jws(&jws, &fx.root_der),
        Err(AppStoreError::InvalidChain)
    );
}

#[test]
fn refuses_an_intermediate_without_the_wwdr_oid() {
    let fx = fixture(Options {
        intermediate_oid: false,
        ..Options::default()
    });

    let jws = sign_jws(&transaction(now_ms()), &fx);
    assert_eq!(
        verify_jws(&jws, &fx.root_der),
        Err(AppStoreError::InvalidChain)
    );
}

#[test]
fn refuses_a_tampered_payload() {
    let fx = fixture(Options::default());
    let payload = transaction(now_ms());
    let jws = sign_jws(&payload, &fx);

    let mut tampered = payload.clone();
    tampered["productId"] = json!("com.arkavo.ArkavoCreator.membership.yearly");
    let parts: Vec<&str> = jws.split('.').collect();
    let forged = format!("{}.{}.{}", parts[0], segment(&tampered), parts[2]);

    assert_eq!(
        verify_jws(&forged, &fx.root_der),
        Err(AppStoreError::InvalidSignature)
    );
}

#[test]
fn refuses_alg_other_than_es256() {
    let fx = fixture(Options::default());
    let payload = transaction(now_ms());

    for alg in ["none", "HS256", "ES384", "RS256", "es256"] {
        let jws = sign_jws_with_alg(alg, &payload, &fx);
        assert_eq!(
            verify_jws(&jws, &fx.root_der),
            Err(AppStoreError::Malformed),
            "alg {alg}"
        );
    }
}

#[test]
fn checks_validity_at_signed_date() {
    // Expired now, valid on 2020-06-01.
    let expired = fixture(Options {
        leaf_validity: Some(((2020, 1, 1), (2021, 1, 1))),
        ..Options::default()
    });
    let payload = transaction(JUNE_2020_MS);
    assert_eq!(
        verify_jws(&sign_jws(&payload, &expired), &expired.root_der),
        Ok(payload)
    );

    // Without a signedDate the same leaf is judged now.
    let mut undated = transaction(JUNE_2020_MS);
    undated.as_object_mut().unwrap().remove("signedDate");
    assert_eq!(
        verify_jws(&sign_jws(&undated, &expired), &expired.root_der),
        Err(AppStoreError::InvalidChain)
    );

    // Not yet valid on 2020-06-01.
    let future = fixture(Options {
        leaf_validity: Some(((2030, 1, 1), (2031, 1, 1))),
        ..Options::default()
    });
    assert_eq!(
        verify_jws(
            &sign_jws(&transaction(JUNE_2020_MS), &future),
            &future.root_der
        ),
        Err(AppStoreError::InvalidChain)
    );
}

#[test]
fn apple_root_g3_is_the_published_root() {
    let fingerprint = hex::encode(Sha256::digest(apple_root_g3_der()));
    assert!(
        fingerprint.eq_ignore_ascii_case(APPLE_ROOT_G3_SHA256),
        "Apple Root CA - G3 fingerprint is {fingerprint}"
    );
}

// --------- Semantic decoding ---------

const PRODUCT: &str = "com.arkavo.ArkavoCreator.membership.monthly";
const TOKEN: &str = "6f1c1d3e-8a54-4b0e-9d0b-2f4f6f0a7c11";

/// A signed-in-the-past subscription transaction expiring a month on, with
/// `overrides` applied over its fields (a `null` removes one).
fn purchase(overrides: Value) -> Value {
    let signed = now_ms();
    let mut payload = transaction(signed);
    payload["expiresDate"] = json!(signed + 30 * 86_400_000);
    for (key, value) in overrides.as_object().unwrap() {
        if value.is_null() {
            payload.as_object_mut().unwrap().remove(key);
        } else {
            payload[key] = value.clone();
        }
    }
    payload
}

fn decode(
    fx: &Fixture,
    overrides: Value,
) -> Result<crate::app_store::VerifiedTransaction, AppStoreError> {
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    decode_transaction(&cfg, &sign_jws(&purchase(overrides), fx))
}

#[test]
fn decodes_a_production_transaction() {
    let fx = fixture(Options::default());
    let signed = 1_700_000_123_456_i64;
    let tx = decode_transaction(
        &AppStoreConfig::for_tests(fx.root_der.clone()),
        &sign_jws(
            &json!({
                "transactionId": "2000000987654321",
                "originalTransactionId": "2000000123456789",
                "bundleId": "com.arkavo.ArkavoCreator",
                "productId": PRODUCT,
                "inAppOwnershipType": "PURCHASED",
                "environment": "Production",
                "appAccountToken": TOKEN,
                "expiresDate": 1_700_086_400_999_i64,
                "revocationDate": 1_700_050_000_500_i64,
                "signedDate": signed,
            }),
            &fx,
        ),
    )
    .unwrap();

    assert_eq!(tx.original_transaction_id, "2000000123456789");
    assert_eq!(tx.transaction_id, "2000000987654321");
    assert_eq!(tx.product_id, PRODUCT);
    assert_eq!(tx.environment, Environment::Production);
    assert_eq!(tx.app_account_token, Some(TOKEN.parse().unwrap()));
    assert_eq!(tx.expires_at, 1_700_086_400);
    assert_eq!(tx.revoked_at, Some(1_700_050_000));
    assert_eq!(tx.signed_at, 1_700_000_123);
}

#[test]
fn decodes_a_transaction_without_token_or_revocation() {
    let fx = fixture(Options::default());
    let tx = decode(&fx, json!({})).unwrap();
    assert_eq!(tx.app_account_token, None);
    assert_eq!(tx.revoked_at, None);
}

/// The transaction id says which billing period a snapshot describes, so a
/// transaction without one is refused.
#[test]
fn refuses_a_transaction_without_a_transaction_id() {
    let fx = fixture(Options::default());
    for transaction_id in [json!(null), json!(2_000_000_987_654_321_i64)] {
        assert_eq!(
            decode(&fx, json!({ "transactionId": transaction_id })),
            Err(AppStoreError::Malformed),
            "{transaction_id}"
        );
    }
}

#[test]
fn refuses_wrong_bundle_id() {
    let fx = fixture(Options::default());
    assert_eq!(
        decode(&fx, json!({ "bundleId": "com.example.other" })),
        Err(AppStoreError::WrongApp)
    );
}

#[test]
fn refuses_product_not_configured() {
    let fx = fixture(Options::default());
    assert_eq!(
        decode(&fx, json!({ "productId": "com.arkavo.ArkavoCreator.tip" })),
        Err(AppStoreError::UnknownProduct)
    );
}

#[test]
fn refuses_family_shared() {
    let fx = fixture(Options::default());
    assert_eq!(
        decode(&fx, json!({ "inAppOwnershipType": "FAMILY_SHARED" })),
        Err(AppStoreError::NotPurchased)
    );
    assert_eq!(
        decode(&fx, json!({ "inAppOwnershipType": null })),
        Err(AppStoreError::NotPurchased)
    );
}

#[test]
fn accepts_sandbox_by_default() {
    let fx = fixture(Options::default());
    assert_eq!(
        decode(&fx, json!({ "environment": "Sandbox" }))
            .unwrap()
            .environment,
        Environment::Sandbox
    );
}

#[test]
fn refuses_sandbox_when_only_production() {
    let fx = fixture(Options::default());
    let mut cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    cfg.apps[0].environments = [Environment::Production].into();
    let jws = sign_jws(&purchase(json!({ "environment": "Sandbox" })), &fx);
    assert_eq!(
        decode_transaction(&cfg, &jws),
        Err(AppStoreError::WrongEnvironment)
    );
}

/// Their payloads are unsigned, so the refusal comes before verification: a
/// chain that would not verify still answers `WrongEnvironment`.
#[test]
fn refuses_xcode_and_localtesting() {
    let fx = fixture(Options::default());
    let other_root = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(other_root.root_der.clone());
    for environment in ["Xcode", "LocalTesting"] {
        let jws = sign_jws(&purchase(json!({ "environment": environment })), &fx);
        assert_eq!(
            decode_transaction(&cfg, &jws),
            Err(AppStoreError::WrongEnvironment),
            "{environment}"
        );
    }
    assert_eq!(
        decode_transaction(&cfg, &sign_jws(&purchase(json!({})), &fx)),
        Err(AppStoreError::InvalidChain)
    );
}

#[test]
fn refuses_an_unknown_environment_and_a_bad_token() {
    let fx = fixture(Options::default());
    assert_eq!(
        decode(&fx, json!({ "environment": "Staging" })),
        Err(AppStoreError::WrongEnvironment)
    );
    assert_eq!(
        decode(&fx, json!({ "appAccountToken": "not-a-uuid" })),
        Err(AppStoreError::Malformed)
    );
    assert_eq!(
        decode(&fx, json!({ "expiresDate": null })),
        Err(AppStoreError::Malformed)
    );
}

#[test]
fn refuses_a_transaction_signed_by_another_root() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fixture(Options::default()).root_der);
    assert_eq!(
        decode_transaction(&cfg, &sign_jws(&purchase(json!({})), &fx)),
        Err(AppStoreError::InvalidChain)
    );
}

/// With no test override a config verifies against Apple's root, so a fixture
/// chain does not pass.
#[test]
fn production_config_trusts_only_apples_root() {
    let fx = fixture(Options::default());
    let mut cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    cfg.apps[0].bundle_id = "com.arkavo.ArkavoCreator".into();
    let parsed = AppStoreConfig::parse(
        Some("com.arkavo.ArkavoCreator"),
        Some("6738845556"),
        Some(PRODUCT),
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        decode_transaction(&parsed, &sign_jws(&purchase(json!({})), &fx)),
        Err(AppStoreError::InvalidChain)
    );
}

fn notification(fx: &Fixture, notification_type: &str, data: Value) -> String {
    sign_jws(
        &json!({
            "notificationType": notification_type,
            "notificationUUID": "9f7b6c46-2c1d-4a45-8a34-3c1a2b5d7e90",
            "data": data,
            "signedDate": now_ms(),
        }),
        fx,
    )
}

fn notification_data(fx: &Fixture, environment: &str) -> Value {
    json!({
        "bundleId": "com.arkavo.ArkavoCreator",
        "appAppleId": 6_738_845_556_i64,
        "environment": environment,
        "signedTransactionInfo": sign_jws(&purchase(json!({ "environment": environment })), fx),
    })
}

#[test]
fn production_notification_requires_app_apple_id() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    for app_apple_id in [json!(1), json!(null)] {
        let mut data = notification_data(&fx, "Production");
        data["appAppleId"] = app_apple_id;
        assert_eq!(
            decode_notification(&cfg, &notification(&fx, "DID_RENEW", data)),
            Err(AppStoreError::WrongApp)
        );
    }
    let ok = decode_notification(
        &cfg,
        &notification(&fx, "DID_RENEW", notification_data(&fx, "Production")),
    )
    .unwrap();
    assert_eq!(ok.notification_type, "DID_RENEW");
}

#[test]
fn sandbox_notification_skips_app_apple_id() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    let mut data = notification_data(&fx, "Sandbox");
    data.as_object_mut().unwrap().remove("appAppleId");
    let decoded = decode_notification(&cfg, &notification(&fx, "SUBSCRIBED", data)).unwrap();
    assert_eq!(
        decoded.transaction.unwrap().environment,
        Environment::Sandbox
    );
}

#[test]
fn notification_decodes_nested_transaction_and_grace() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    let mut data = notification_data(&fx, "Production");
    data["signedRenewalInfo"] = json!(sign_jws(
        &json!({
            "originalTransactionId": "2000000123456789",
            "environment": "Production",
            "gracePeriodExpiresDate": 1_700_172_800_321_i64,
        }),
        &fx
    ));
    let decoded = decode_notification(&cfg, &notification(&fx, "DID_FAIL_TO_RENEW", data)).unwrap();

    assert_eq!(decoded.notification_type, "DID_FAIL_TO_RENEW");
    assert_eq!(decoded.grace, GraceUpdate::Set(Some(1_700_172_800)));
    let tx = decoded.transaction.unwrap();
    assert_eq!(tx.original_transaction_id, "2000000123456789");
    assert_eq!(tx.environment, Environment::Production);
}

#[test]
fn notification_refuses_a_bad_nested_transaction() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    let mut data = notification_data(&fx, "Production");
    data["signedTransactionInfo"] = json!(sign_jws(
        &purchase(json!({ "productId": "com.arkavo.ArkavoCreator.tip" })),
        &fx
    ));
    assert_eq!(
        decode_notification(&cfg, &notification(&fx, "DID_RENEW", data)),
        Err(AppStoreError::UnknownProduct)
    );

    let mut data = notification_data(&fx, "Production");
    data["signedTransactionInfo"] = json!("not.a.jws");
    assert_eq!(
        decode_notification(&cfg, &notification(&fx, "DID_RENEW", data)),
        Err(AppStoreError::Malformed)
    );
}

#[test]
fn notification_refuses_wrong_bundle_and_unsigned_environments() {
    let fx = fixture(Options::default());
    let unrelated = AppStoreConfig::for_tests(fixture(Options::default()).root_der);
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());

    let mut data = notification_data(&fx, "Sandbox");
    data["bundleId"] = json!("com.example.other");
    assert_eq!(
        decode_notification(&cfg, &notification(&fx, "DID_RENEW", data)),
        Err(AppStoreError::WrongApp)
    );

    for environment in ["Xcode", "LocalTesting"] {
        let data = json!({ "bundleId": "com.arkavo.ArkavoCreator", "environment": environment });
        assert_eq!(
            decode_notification(&unrelated, &notification(&fx, "TEST", data)),
            Err(AppStoreError::WrongEnvironment),
            "{environment}"
        );
    }
}

#[test]
fn test_notification_has_no_transaction() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    let data = json!({ "bundleId": "com.arkavo.ArkavoCreator", "environment": "Sandbox" });
    let decoded = decode_notification(&cfg, &notification(&fx, "TEST", data)).unwrap();

    assert_eq!(decoded.notification_type, "TEST");
    assert_eq!(decoded.transaction, None);
    assert_eq!(decoded.grace, GraceUpdate::Keep);
}

#[test]
fn renewal_info_without_grace_has_none() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    let jws = sign_jws(&json!({ "environment": "Sandbox" }), &fx);
    let info = decode_renewal_info(&cfg, &jws).unwrap();
    assert_eq!(info.grace_expires_at, None);
    assert_eq!(info.original_transaction_id, None);
    assert_eq!(info.environment, Some(Environment::Sandbox));
    let xcode = sign_jws(&json!({ "environment": "Xcode" }), &fx);
    assert_eq!(
        decode_renewal_info(&cfg, &xcode),
        Err(AppStoreError::WrongEnvironment)
    );
}

fn renewal(fx: &Fixture, overrides: Value) -> String {
    let mut payload = json!({
        "originalTransactionId": "2000000123456789",
        "environment": "Sandbox",
    });
    for (key, value) in overrides.as_object().unwrap() {
        if value.is_null() {
            payload.as_object_mut().unwrap().remove(key);
        } else {
            payload[key] = value.clone();
        }
    }
    sign_jws(&payload, fx)
}

/// The outer environment label decides whether `appAppleId` is checked, so it
/// must not be able to wrap a transaction of the other environment.
#[test]
fn notification_refuses_a_nested_transaction_of_another_environment() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    for (outer, inner) in [("Sandbox", "Production"), ("Production", "Sandbox")] {
        let mut data = notification_data(&fx, outer);
        data["signedTransactionInfo"] =
            json!(sign_jws(&purchase(json!({ "environment": inner })), &fx));
        assert_eq!(
            decode_notification(&cfg, &notification(&fx, "DID_RENEW", data)),
            Err(AppStoreError::WrongEnvironment),
            "{outer} wrapping {inner}"
        );
    }
}

#[test]
fn notification_refuses_renewal_info_of_another_subscription_or_environment() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    let cases = [
        (
            renewal(&fx, json!({ "originalTransactionId": "2000000999999999" })),
            AppStoreError::Malformed,
        ),
        (
            renewal(&fx, json!({ "originalTransactionId": null })),
            AppStoreError::Malformed,
        ),
        (
            renewal(&fx, json!({ "environment": "Production" })),
            AppStoreError::WrongEnvironment,
        ),
    ];
    for (jws, expected) in cases {
        let mut data = notification_data(&fx, "Sandbox");
        data["signedRenewalInfo"] = json!(jws);
        assert_eq!(
            decode_notification(&cfg, &notification(&fx, "DID_FAIL_TO_RENEW", data)),
            Err(expected)
        );
    }

    // A matching renewal info that states no environment is accepted.
    let mut data = notification_data(&fx, "Sandbox");
    data["signedRenewalInfo"] = json!(renewal(
        &fx,
        json!({ "environment": null, "gracePeriodExpiresDate": 1_700_172_800_000_i64 })
    ));
    let decoded = decode_notification(&cfg, &notification(&fx, "DID_FAIL_TO_RENEW", data)).unwrap();
    assert_eq!(decoded.grace, GraceUpdate::Set(Some(1_700_172_800)));
}

/// Only renewal info speaks about the grace period: without it a
/// notification leaves the stored grace alone; with it, an absent
/// `gracePeriodExpiresDate` clears it.
#[test]
fn only_renewal_info_sets_or_clears_the_grace() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());

    let without = notification(&fx, "REFUND", notification_data(&fx, "Sandbox"));
    assert_eq!(
        decode_notification(&cfg, &without).unwrap().grace,
        GraceUpdate::Keep
    );

    let mut data = notification_data(&fx, "Sandbox");
    data["signedRenewalInfo"] = json!(renewal(&fx, json!({})));
    let no_grace = notification(&fx, "DID_RENEW", data);
    assert_eq!(
        decode_notification(&cfg, &no_grace).unwrap().grace,
        GraceUpdate::Set(None)
    );
}

/// `autoRenewStatus` rides the renewal info: 1 renews, 0 does not; absent,
/// no renewal info or any other value is unknown, never a refusal (a refund
/// in the same notification must still land).
#[test]
fn renewal_info_carries_the_auto_renew_status() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    let status = |value: Value| {
        decode_renewal_info(&cfg, &renewal(&fx, json!({ "autoRenewStatus": value })))
            .map(|info| info.will_renew)
    };
    assert_eq!(status(json!(1)), Ok(Some(true)));
    assert_eq!(status(json!(0)), Ok(Some(false)));
    assert_eq!(status(Value::Null), Ok(None));
    assert_eq!(status(json!("1")), Ok(None));
    assert_eq!(status(json!(2)), Ok(None));

    let without = notification(&fx, "REFUND", notification_data(&fx, "Sandbox"));
    assert_eq!(
        decode_notification(&cfg, &without).unwrap().will_renew,
        None
    );
    let mut data = notification_data(&fx, "Sandbox");
    data["signedRenewalInfo"] = json!(renewal(&fx, json!({ "autoRenewStatus": 0 })));
    let disabled = notification(&fx, "DID_CHANGE_RENEWAL_STATUS", data);
    assert_eq!(
        decode_notification(&cfg, &disabled).unwrap().will_renew,
        Some(false)
    );
}

#[test]
fn summary_notification_decodes_without_a_transaction() {
    let fx = fixture(Options::default());
    let cfg = AppStoreConfig::for_tests(fx.root_der.clone());
    let jws = sign_jws(
        &json!({
            "notificationType": "RENEWAL_EXTENSION",
            "subtype": "SUMMARY",
            "summary": { "environment": "Sandbox", "succeededCount": 3 },
            "signedDate": now_ms(),
        }),
        &fx,
    );
    let decoded = decode_notification(&cfg, &jws).unwrap();
    assert_eq!(decoded.notification_type, "RENEWAL_EXTENSION");
    assert_eq!(decoded.transaction, None);

    // Any other verified payload without `data` has no transaction either.
    let bare = sign_jws(
        &json!({ "notificationType": "DID_RENEW", "signedDate": now_ms() }),
        &fx,
    );
    let decoded = decode_notification(&cfg, &bare).unwrap();
    assert_eq!(decoded.notification_type, "DID_RENEW");
    assert_eq!(decoded.transaction, None);

    // Where such a payload names a bundle, it must be this app's.
    for key in ["summary", "externalPurchaseToken"] {
        let named = |bundle: &str| {
            sign_jws(
                &json!({
                    "notificationType": "EXTERNAL_PURCHASE_TOKEN",
                    key: { "bundleId": bundle },
                    "signedDate": now_ms(),
                }),
                &fx,
            )
        };
        assert!(decode_notification(&cfg, &named("com.arkavo.ArkavoCreator")).is_ok());
        assert_eq!(
            decode_notification(&cfg, &named("com.example.other")),
            Err(AppStoreError::WrongApp),
            "{key}"
        );
    }
}

#[test]
fn from_env_disabled_without_bundle_id() {
    let parse = AppStoreConfig::parse;
    assert!(
        parse(None, Some("6738845556"), Some(PRODUCT), None)
            .unwrap()
            .is_none()
    );
    assert!(
        parse(Some(" "), Some("6738845556"), Some(PRODUCT), None)
            .unwrap()
            .is_none()
    );
    assert!(
        parse(Some("b"), None, Some(PRODUCT), None)
            .unwrap()
            .is_none()
    );
    assert!(
        parse(Some("b"), Some("1"), Some(" , "), None)
            .unwrap()
            .is_none()
    );
    assert!(parse(Some("b"), Some("six"), Some(PRODUCT), None).is_err());
}

#[test]
fn config_environments_default_and_validate() {
    let parse = |envs| AppStoreConfig::parse(Some("b"), Some("1"), Some("p1, p2"), envs);
    let both = [Environment::Production, Environment::Sandbox].into();

    let default = parse(None).unwrap().unwrap();
    assert_eq!(default.apps[0].environments, both);
    assert_eq!(default.apps[0].products.len(), 2);
    assert_eq!(parse(Some("")).unwrap().unwrap().apps[0].environments, both);
    assert_eq!(
        parse(Some("Production")).unwrap().unwrap().apps[0].environments,
        [Environment::Production].into()
    );
    assert!(parse(Some("Production,Xcode")).is_err());
    assert!(parse(Some("production")).is_err());
}

// --------- The Active rule ---------

mod active_rule {
    use super::*;
    use crate::db::AppStoreRecord;

    const NOW: i64 = 1_800_000_000;

    fn cfg() -> AppStoreConfig {
        AppStoreConfig::for_tests(Vec::new())
    }

    fn record() -> AppStoreRecord {
        AppStoreRecord {
            original_transaction_id: "1".into(),
            transaction_id: Some("1".into()),
            product_id: PRODUCT.into(),
            environment: Environment::Production,
            purchase_at: None,
            expires_at: NOW + 100,
            grace_expires_at: None,
            revoked_at: None,
            last_signed_at: NOW - 100,
            will_renew: None,
        }
    }

    #[test]
    fn a_current_unrevoked_configured_record_is_active() {
        assert!(app_store_active(&cfg(), Grant::Publish, &[record()], NOW));
        // Not before any record exists.
        assert!(!app_store_active(&cfg(), Grant::Publish, &[], NOW));
    }

    #[test]
    fn expiry_is_exclusive() {
        let r = record();
        assert!(app_store_active(
            &cfg(),
            Grant::Publish,
            std::slice::from_ref(&r),
            r.expires_at - 1
        ));
        assert!(!app_store_active(
            &cfg(),
            Grant::Publish,
            std::slice::from_ref(&r),
            r.expires_at
        ));
        assert!(!app_store_active(
            &cfg(),
            Grant::Publish,
            std::slice::from_ref(&r),
            r.expires_at + 1
        ));
    }

    #[test]
    fn grace_extends_past_expiry_and_never_shortens_it() {
        let in_grace = AppStoreRecord {
            expires_at: NOW - 10,
            grace_expires_at: Some(NOW + 10),
            ..record()
        };
        assert!(app_store_active(
            &cfg(),
            Grant::Publish,
            std::slice::from_ref(&in_grace),
            NOW
        ));
        assert!(!app_store_active(
            &cfg(),
            Grant::Publish,
            &[in_grace],
            NOW + 10
        ));

        // A grace date earlier than the expiry does not cut the term short.
        let early_grace = AppStoreRecord {
            grace_expires_at: Some(NOW - 50),
            ..record()
        };
        assert!(app_store_active(
            &cfg(),
            Grant::Publish,
            &[early_grace],
            NOW
        ));
    }

    #[test]
    fn a_revocation_ends_it_whatever_the_dates() {
        let refunded = AppStoreRecord {
            revoked_at: Some(NOW - 1),
            grace_expires_at: Some(NOW + 1_000),
            ..record()
        };
        assert!(!app_store_active(&cfg(), Grant::Publish, &[refunded], NOW));
    }

    #[test]
    fn an_unconfigured_product_or_environment_grants_nothing() {
        let other_product = AppStoreRecord {
            product_id: "com.example.other".into(),
            ..record()
        };
        assert!(!app_store_active(
            &cfg(),
            Grant::Publish,
            &[other_product],
            NOW
        ));

        let mut production_only = cfg();
        production_only.apps[0].environments = [Environment::Production].into();
        let sandbox = AppStoreRecord {
            environment: Environment::Sandbox,
            ..record()
        };
        assert!(!app_store_active(
            &production_only,
            Grant::Publish,
            std::slice::from_ref(&sandbox),
            NOW
        ));
        assert!(app_store_active(&cfg(), Grant::Publish, &[sandbox], NOW));
    }

    #[test]
    fn any_one_active_record_is_enough() {
        let lapsed = AppStoreRecord {
            expires_at: NOW - 1,
            ..record()
        };
        assert!(app_store_active(
            &cfg(),
            Grant::Publish,
            &[lapsed.clone(), record()],
            NOW
        ));
        assert!(!app_store_active(&cfg(), Grant::Publish, &[lapsed], NOW));
    }
}

// --------- POST /app-store/transactions ---------

mod transactions_route {
    use super::*;
    use crate::AppState;
    use crate::constants::ENTITLEMENT_CREATOR_PUBLISH;
    use crate::cwt::ArkavoUserClaims;
    use crate::db::{AppStoreRecord, DynamoDBStore, GraceUpdate, StateOutcome};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use axum::{Extension, Router};
    use std::sync::Arc;
    use tower::ServiceExt;
    use uuid::Uuid;

    pub(super) const OTHER_ACCOUNT_BODY: &str = "transaction belongs to another account";
    pub(super) const OTHER_SUBSCRIPTION_BODY: &str = "subscription belongs to another account";
    pub(super) const INVALID_BODY: &str = "invalid transaction";
    pub(super) const UNAVAILABLE_BODY: &str = "app store purchases unavailable";

    pub(super) struct Harness {
        pub(super) state: AppState,
        pub(super) store: Arc<DynamoDBStore>,
        pub(super) fx: Fixture,
        pub(super) app: Router,
    }

    impl Harness {
        /// `None` unless DynamoDB Local is configured.
        pub(super) fn new() -> Option<Self> {
            Self::with_config(true)
        }

        pub(super) fn with_config(enabled: bool) -> Option<Self> {
            let store = Arc::new(crate::db::tests::local_store()?);
            let fx = fixture(Options::default());
            let mut state = crate::test_helpers::build_test_app_state_with_store(store.clone());
            state.app_store =
                Arc::new(enabled.then(|| AppStoreConfig::for_tests(fx.root_der.clone())));
            let app = Router::new()
                .route("/app-store/transactions", post(transactions_handler))
                .layer(Extension(state.clone()));
            Some(Self {
                state,
                store,
                fx,
                app,
            })
        }

        pub(super) async fn user(&self) -> Uuid {
            self.store
                .create_user(
                    &format!("as-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    "did:key:z6MkAppStoreRoute",
                )
                .await
                .unwrap()
                .user_id
        }

        pub(super) async fn deleted_user(&self) -> Uuid {
            let id = self.user().await;
            self.store
                .tombstone_account(&id, &format!("{id}.test"), None, 1_700_000_000)
                .await
                .unwrap();
            id
        }

        pub(super) async fn token(&self, id: &Uuid) -> String {
            crate::authn::mint_auth_token(&self.state, id, false, None, None)
                .await
                .unwrap()
        }

        /// A token that carries the derived creator-publishing entitlement.
        pub(super) async fn publishing_token(&self, id: &Uuid) -> String {
            let user = ArkavoUserClaims {
                account_id: id.to_string(),
                roles: vec!["user".into()],
                entitlements: vec![],
                derived_entitlements: vec![ENTITLEMENT_CREATOR_PUBLISH.into()],
                patreon: None,
            };
            crate::authn::mint_auth_token(&self.state, id, false, Some(&user), None)
                .await
                .unwrap()
        }

        pub(super) fn expired_token(&self, id: &Uuid) -> String {
            let mut claims =
                crate::cwt::ArkavoClaims::auth(&self.state.issuer, &id.to_string(), 1, None);
            claims.iat -= 7_200;
            claims.exp -= 7_200;
            let bytes = crate::cwt::mint(&claims, &self.state.cwt_signing_key, &self.state.cwt_kid)
                .unwrap();
            crate::cwt::encode_for_header(&bytes)
        }

        pub(super) fn jws(&self, overrides: Value) -> String {
            sign_jws(&purchase(overrides), &self.fx)
        }

        pub(super) async fn post_raw(
            &self,
            token: Option<&str>,
            body: Vec<u8>,
        ) -> (StatusCode, String) {
            let mut req =
                Request::post("/app-store/transactions").header("content-type", "application/json");
            if let Some(t) = token {
                req = req.header("X-Auth-Token", t);
            }
            let resp = self
                .app
                .clone()
                .oneshot(req.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }

        pub(super) async fn post(&self, token: &str, jws: &str) -> (StatusCode, String) {
            self.post_raw(
                Some(token),
                json!({ "signed_transaction": jws })
                    .to_string()
                    .into_bytes(),
            )
            .await
        }

        pub(super) async fn records(&self, id: &Uuid) -> Vec<AppStoreRecord> {
            self.store
                .get_publishing_state(id)
                .await
                .unwrap()
                .map(|s| s.app_store)
                .unwrap_or_default()
        }
    }

    /// Numeric, as Apple's are; unique per test run (the database is shared).
    pub(super) fn otid() -> String {
        Uuid::new_v4().as_u128().to_string()
    }

    pub(super) fn secs(ms: i64) -> i64 {
        ms.div_euclid(1000)
    }

    pub(super) fn json_body(body: &str) -> Value {
        serde_json::from_str(body).unwrap_or_else(|_| panic!("not json: {body}"))
    }

    /// Covers: a purchase by its own account binds and reports active.
    #[tokio::test]
    async fn binds_and_reports_active() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let payload = purchase(json!({
            "originalTransactionId": t,
            "appAccountToken": id.to_string(),
        }));
        let (status, body) = h
            .post(&h.token(&id).await, &sign_jws(&payload, &h.fx))
            .await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            json_body(&body),
            json!({
                "active": true,
                "expires_at": secs(payload["expiresDate"].as_i64().unwrap()),
                "environment": "Sandbox",
                "entitlement": ENTITLEMENT_CREATOR_PUBLISH,
                "token_can_publish": false,
            })
        );
        // The read-backs prove the database was reached and written.
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(id));
        let records = h.records(&id).await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].original_transaction_id, t);
        assert_eq!(records[0].product_id, PRODUCT);
        assert_eq!(records[0].environment, Environment::Sandbox);
        assert_eq!(
            records[0].last_signed_at,
            secs(payload["signedDate"].as_i64().unwrap())
        );
        assert_eq!(records[0].revoked_at, None);
    }

    #[tokio::test]
    async fn posting_again_is_idempotent() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let jws = h.jws(json!({ "originalTransactionId": t, "appAccountToken": id.to_string() }));
        for _ in 0..2 {
            let (status, body) = h.post(&h.token(&id).await, &jws).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(json_body(&body)["active"], true);
        }
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(id));
        assert_eq!(h.records(&id).await.len(), 1);
    }

    #[tokio::test]
    async fn a_refunded_transaction_binds_but_reports_inactive() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let revoked_ms = now_ms() - 1_000;
        let jws = h.jws(json!({
            "originalTransactionId": t,
            "appAccountToken": id.to_string(),
            "revocationDate": revoked_ms,
        }));
        let (status, body) = h.post(&h.token(&id).await, &jws).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json_body(&body)["active"], false);
        assert_eq!(h.records(&id).await[0].revoked_at, Some(secs(revoked_ms)));
    }

    /// Review Focus 1: the client re-authenticates and re-posts.
    #[tokio::test]
    async fn expired_token_is_401() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let jws = h.jws(json!({ "originalTransactionId": t, "appAccountToken": id.to_string() }));

        let (status, _) = h.post(&h.expired_token(&id), &jws).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(h.records(&id).await.is_empty());

        // The same purchase posted with a fresh token goes through.
        let (status, body) = h.post(&h.token(&id).await, &jws).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn missing_or_garbage_token_is_401() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let jws =
            h.jws(json!({ "originalTransactionId": otid(), "appAccountToken": id.to_string() }));
        let body = json!({ "signed_transaction": jws })
            .to_string()
            .into_bytes();

        let (status, _) = h.post_raw(None, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = h.post_raw(Some("not-a-cwt"), body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn deleted_caller_is_401() {
        let Some(h) = Harness::new() else { return };
        let gone = h.deleted_user().await;
        let t = otid();
        let jws = h.jws(json!({ "originalTransactionId": t, "appAccountToken": gone.to_string() }));

        // Its token still verifies; the account behind it does not exist.
        let (status, _) = h.post(&h.token(&gone).await, &jws).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(h.records(&gone).await.is_empty());
    }

    #[tokio::test]
    async fn missing_app_account_token_is_422() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let jws = h.jws(json!({ "originalTransactionId": t, "appAccountToken": null }));
        let (status, body) = h.post(&h.token(&id).await, &jws).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body, INVALID_BODY);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(h.records(&id).await.is_empty());
    }

    /// Review Focus 5: a leaked JWS replayed by another live account.
    #[tokio::test]
    async fn token_for_other_live_account_is_403() {
        let Some(h) = Harness::new() else { return };
        let (owner, thief) = (h.user().await, h.user().await);
        let t = otid();
        let jws =
            h.jws(json!({ "originalTransactionId": t, "appAccountToken": owner.to_string() }));
        let (status, body) = h.post(&h.token(&thief).await, &jws).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, OTHER_ACCOUNT_BODY);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(h.records(&thief).await.is_empty());
        assert!(h.records(&owner).await.is_empty());
    }

    #[tokio::test]
    async fn token_for_deleted_account_binds_to_caller() {
        let Some(h) = Harness::new() else { return };
        let (gone, caller) = (h.deleted_user().await, h.user().await);
        let t = otid();
        let jws = h.jws(json!({ "originalTransactionId": t, "appAccountToken": gone.to_string() }));
        let (status, body) = h.post(&h.token(&caller).await, &jws).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json_body(&body)["active"], true);
        assert_eq!(
            h.store.app_store_link_owner(&t).await.unwrap(),
            Some(caller)
        );
        assert_eq!(h.records(&caller).await.len(), 1);
    }

    #[tokio::test]
    async fn token_for_unknown_account_binds_to_caller() {
        let Some(h) = Harness::new() else { return };
        let caller = h.user().await;
        let t = otid();
        let jws = h.jws(json!({
            "originalTransactionId": t,
            "appAccountToken": Uuid::new_v4().to_string(),
        }));
        let (status, body) = h.post(&h.token(&caller).await, &jws).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            h.store.app_store_link_owner(&t).await.unwrap(),
            Some(caller)
        );
    }

    /// Review Focus 3.
    #[tokio::test]
    async fn second_account_same_otid_is_409() {
        let Some(h) = Harness::new() else { return };
        let (first, second) = (h.user().await, h.user().await);
        let t = otid();

        let by_first = h.jws(json!({
            "originalTransactionId": t,
            "appAccountToken": first.to_string(),
            "environment": "Production",
        }));
        let (status, body) = h.post(&h.token(&first).await, &by_first).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // The same Apple ID's Production subscription, resubscribed while
        // signed in to another account: the first account is live, so it
        // keeps it.
        let by_second = h.jws(json!({
            "originalTransactionId": t,
            "transactionId": "2000000123456790",
            "appAccountToken": second.to_string(),
            "environment": "Production",
        }));
        let (status, body) = h.post(&h.token(&second).await, &by_second).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, OTHER_SUBSCRIPTION_BODY);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(first));
        assert!(h.records(&second).await.is_empty());
        assert_eq!(h.records(&first).await.len(), 1);
    }

    /// App Review reuses Sandbox Apple IDs with fresh accounts: a Sandbox
    /// resubscription bought for the caller moves the link to it. The old
    /// owner's entry is left to expire.
    #[tokio::test]
    async fn a_sandbox_resubscription_moves_to_the_caller() {
        let Some(h) = Harness::new() else { return };
        let (first, second) = (h.user().await, h.user().await);
        let t = otid();
        let by_first =
            h.jws(json!({ "originalTransactionId": t, "appAccountToken": first.to_string() }));
        assert_eq!(
            h.post(&h.token(&first).await, &by_first).await.0,
            StatusCode::OK
        );
        let first_records = h.records(&first).await;

        let by_second = h.jws(json!({
            "originalTransactionId": t,
            "transactionId": "2000000123456790",
            "appAccountToken": second.to_string(),
        }));
        let (status, body) = h.post(&h.token(&second).await, &by_second).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json_body(&body)["active"], true);
        assert_eq!(
            h.store.app_store_link_owner(&t).await.unwrap(),
            Some(second)
        );
        let moved = h.records(&second).await;
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].transaction_id.as_deref(), Some("2000000123456790"));
        assert_eq!(h.records(&first).await, first_records);

        // The resubscription was bought for the second account, so the first
        // cannot take it back with it.
        let (status, body) = h.post(&h.token(&first).await, &by_second).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, OTHER_ACCOUNT_BODY);
        assert_eq!(
            h.store.app_store_link_owner(&t).await.unwrap(),
            Some(second)
        );
    }

    /// A subscription whose account was deleted (not yet swept) moves to the
    /// caller, Production included.
    #[tokio::test]
    async fn a_dead_owners_subscription_moves_to_the_caller() {
        let Some(h) = Harness::new() else { return };
        let (first, second) = (h.user().await, h.user().await);
        let t = otid();
        let by_first = h.jws(json!({
            "originalTransactionId": t,
            "appAccountToken": first.to_string(),
            "environment": "Production",
        }));
        assert_eq!(
            h.post(&h.token(&first).await, &by_first).await.0,
            StatusCode::OK
        );
        h.store
            .tombstone_account(&first, &format!("{first}.test"), None, 1_700_000_000)
            .await
            .unwrap();
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(first));

        let by_second = h.jws(json!({
            "originalTransactionId": t,
            "appAccountToken": second.to_string(),
            "environment": "Production",
        }));
        let (status, body) = h.post(&h.token(&second).await, &by_second).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            h.store.app_store_link_owner(&t).await.unwrap(),
            Some(second)
        );
        assert_eq!(h.records(&second).await.len(), 1);
    }

    /// A Sandbox purchase whose `appAccountToken` names a third account is
    /// not the caller's to move: 409 while that account is deleted (and the
    /// owner is live), 403 while it is live.
    #[tokio::test]
    async fn a_move_never_happens_for_a_third_accounts_purchase() {
        let Some(h) = Harness::new() else { return };
        let (owner, caller, third) = (h.user().await, h.user().await, h.user().await);
        let t = otid();
        let by_owner =
            h.jws(json!({ "originalTransactionId": t, "appAccountToken": owner.to_string() }));
        assert_eq!(
            h.post(&h.token(&owner).await, &by_owner).await.0,
            StatusCode::OK
        );

        let for_third =
            h.jws(json!({ "originalTransactionId": t, "appAccountToken": third.to_string() }));
        let (status, body) = h.post(&h.token(&caller).await, &for_third).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, OTHER_ACCOUNT_BODY);

        h.store
            .tombstone_account(&third, &format!("{third}.test"), None, 1_700_000_000)
            .await
            .unwrap();
        let (status, body) = h.post(&h.token(&caller).await, &for_third).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, OTHER_SUBSCRIPTION_BODY);

        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(owner));
        assert!(h.records(&caller).await.is_empty());
        assert_eq!(h.records(&owner).await.len(), 1);
    }

    #[tokio::test]
    async fn deleting_the_first_account_frees_the_subscription() {
        let Some(h) = Harness::new() else { return };
        let (first, second) = (h.user().await, h.user().await);
        let t = otid();
        let by_first =
            h.jws(json!({ "originalTransactionId": t, "appAccountToken": first.to_string() }));
        assert_eq!(
            h.post(&h.token(&first).await, &by_first).await.0,
            StatusCode::OK
        );

        h.store
            .tombstone_account(&first, &format!("{first}.test"), None, 1_700_000_000)
            .await
            .unwrap();
        h.store.clear_identity_links_of(&first, 1).await.unwrap();

        let by_second =
            h.jws(json!({ "originalTransactionId": t, "appAccountToken": second.to_string() }));
        let (status, body) = h.post(&h.token(&second).await, &by_second).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            h.store.app_store_link_owner(&t).await.unwrap(),
            Some(second)
        );
    }

    #[tokio::test]
    async fn bad_signature_is_422() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let payload =
            purchase(json!({ "originalTransactionId": t, "appAccountToken": id.to_string() }));
        let genuine = sign_jws(&payload, &h.fx);

        // Signed under another root.
        let other = fixture(Options::default());
        let (status, body) = h
            .post(&h.token(&id).await, &sign_jws(&payload, &other))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body, INVALID_BODY);

        // Payload swapped under the genuine signature.
        let mut parts: Vec<&str> = genuine.split('.').collect();
        let forged_payload = segment(&purchase(json!({
            "originalTransactionId": t,
            "appAccountToken": id.to_string(),
            "expiresDate": now_ms() + 3_650 * 86_400_000,
        })));
        parts[1] = &forged_payload;
        let (status, body) = h.post(&h.token(&id).await, &parts.join(".")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body, INVALID_BODY);

        // Not a JWS at all.
        let (status, body) = h.post(&h.token(&id).await, "garbage").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body, INVALID_BODY);

        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(h.records(&id).await.is_empty());
    }

    #[tokio::test]
    async fn a_transaction_for_another_product_is_422() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let jws = h.jws(json!({
            "originalTransactionId": otid(),
            "appAccountToken": id.to_string(),
            "productId": "com.example.other",
        }));
        let (status, body) = h.post(&h.token(&id).await, &jws).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body, INVALID_BODY);
    }

    #[tokio::test]
    async fn a_body_without_signed_transaction_is_422_after_auth() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        for body in [&b"{}"[..], b"not json", b""] {
            let (status, text) = h.post_raw(Some(&h.token(&id).await), body.to_vec()).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(text, INVALID_BODY);
        }
        // Unauthenticated callers learn nothing about the body.
        let (status, _) = h.post_raw(None, b"{}".to_vec()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn feature_off_is_503() {
        let Some(h) = Harness::with_config(false) else {
            return;
        };
        let id = h.user().await;
        let t = otid();
        let jws = h.jws(json!({ "originalTransactionId": t, "appAccountToken": id.to_string() }));
        let (status, body) = h.post(&h.token(&id).await, &jws).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, UNAVAILABLE_BODY);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(h.records(&id).await.is_empty());
    }

    /// An older snapshot changes nothing; the answer is the stored state, so a
    /// grace period a notification recorded counts.
    #[tokio::test]
    async fn stale_post_returns_stored_state() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let now = secs(now_ms());
        let stored = AppStoreRecord {
            original_transaction_id: t.clone(),
            transaction_id: Some("2000000123456789".into()),
            product_id: PRODUCT.into(),
            environment: Environment::Production,
            purchase_at: None,
            expires_at: now - 600,
            grace_expires_at: Some(now + 3_600),
            revoked_at: None,
            last_signed_at: now + 60,
            will_renew: None,
        };
        assert_eq!(
            h.store
                .put_app_store_state(&id, &stored, GraceUpdate::Set(stored.grace_expires_at))
                .await
                .unwrap(),
            StateOutcome::Applied
        );

        // Signed an hour before the stored snapshot, and expired.
        let older_ms = now_ms() - 3_600_000;
        let jws = sign_jws(
            &{
                let mut p = transaction(older_ms);
                p["originalTransactionId"] = json!(t);
                p["appAccountToken"] = json!(id.to_string());
                p["environment"] = json!("Production");
                p["expiresDate"] = json!(older_ms + 1_000);
                p
            },
            &h.fx,
        );
        let (status, body) = h.post(&h.token(&id).await, &jws).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            json_body(&body),
            json!({
                "active": true,
                "expires_at": stored.expires_at,
                "environment": "Production",
                "entitlement": ENTITLEMENT_CREATOR_PUBLISH,
                "token_can_publish": false,
            })
        );
        assert_eq!(h.records(&id).await, vec![stored]);
        // The subscription is still bound to the caller.
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(id));
    }

    /// Creator posting last month's refunded transaction (signed after this
    /// month's) changes nothing and is answered with the stored period.
    #[tokio::test]
    async fn a_past_period_post_returns_the_stored_state() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = now_ms() - 3_600_000;
        let this_month_end = now_ms() + 30 * 86_400_000;
        let current = h.jws(json!({
            "originalTransactionId": t,
            "transactionId": "t2",
            "appAccountToken": id.to_string(),
            "signedDate": t0,
            "expiresDate": this_month_end,
        }));
        let (status, body) = h.post(&h.token(&id).await, &current).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let before = h.records(&id).await;
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].transaction_id.as_deref(), Some("t2"));

        let last_month = h.jws(json!({
            "originalTransactionId": t,
            "transactionId": "t1",
            "appAccountToken": id.to_string(),
            "signedDate": t0 + 60_000,
            "expiresDate": t0 - 1_000,
            "revocationDate": t0 + 30_000,
        }));
        let (status, body) = h.post(&h.token(&id).await, &last_month).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            json_body(&body),
            json!({
                "active": true,
                "expires_at": secs(this_month_end),
                "environment": "Sandbox",
                "entitlement": ENTITLEMENT_CREATOR_PUBLISH,
                "token_can_publish": false,
            })
        );
        assert_eq!(h.records(&id).await, before);
    }

    /// Last month's transaction is stored first, signed after this month's
    /// renewal; Creator's post of the renewal, signed earlier, is the newer
    /// period and applies.
    #[tokio::test]
    async fn a_post_of_a_newer_period_applies_whatever_its_signing_time() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = now_ms() - 3_600_000;
        let last_month_end = now_ms() + 86_400_000;
        let this_month_end = now_ms() + 30 * 86_400_000;
        let last_month = h.jws(json!({
            "originalTransactionId": t,
            "transactionId": "t1",
            "appAccountToken": id.to_string(),
            "signedDate": t0 + 60_000,
            "expiresDate": last_month_end,
        }));
        let (status, body) = h.post(&h.token(&id).await, &last_month).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json_body(&body)["expires_at"], secs(last_month_end));

        let renewal = h.jws(json!({
            "originalTransactionId": t,
            "transactionId": "t2",
            "appAccountToken": id.to_string(),
            "signedDate": t0,
            "expiresDate": this_month_end,
        }));
        let (status, body) = h.post(&h.token(&id).await, &renewal).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            json_body(&body),
            json!({
                "active": true,
                "expires_at": secs(this_month_end),
                "environment": "Sandbox",
                "entitlement": ENTITLEMENT_CREATOR_PUBLISH,
                "token_can_publish": false,
            })
        );
        let records = h.records(&id).await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].transaction_id.as_deref(), Some("t2"));
        assert_eq!(records[0].expires_at, secs(this_month_end));
    }

    /// A Sandbox snapshot of a subscription stored as Production is refused
    /// and changes nothing.
    #[tokio::test]
    async fn a_post_of_another_environment_is_422() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let signed = now_ms() - 60_000;
        let production = h.jws(json!({
            "originalTransactionId": t,
            "appAccountToken": id.to_string(),
            "environment": "Production",
            "signedDate": signed,
        }));
        let (status, body) = h.post(&h.token(&id).await, &production).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let before = h.records(&id).await;
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].environment, Environment::Production);

        let sandbox = h.jws(json!({
            "originalTransactionId": t,
            "appAccountToken": id.to_string(),
            "environment": "Sandbox",
            "signedDate": signed + 30_000,
            "revocationDate": signed + 10_000,
        }));
        let (status, body) = h.post(&h.token(&id).await, &sandbox).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body, INVALID_BODY);
        assert_eq!(h.records(&id).await, before);
    }

    #[tokio::test]
    async fn reports_whether_the_presented_token_can_publish() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let jws =
            h.jws(json!({ "originalTransactionId": otid(), "appAccountToken": id.to_string() }));

        let (status, body) = h.post(&h.publishing_token(&id).await, &jws).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json_body(&body)["token_can_publish"], true);

        let (status, body) = h.post(&h.token(&id).await, &jws).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json_body(&body)["token_can_publish"], false);
    }

    /// A client post never touches the grace a notification recorded: a
    /// member in billing-retry stays active after opening the app.
    #[tokio::test]
    async fn a_client_post_keeps_the_grace_a_notification_recorded() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let now = secs(now_ms());
        let stored = AppStoreRecord {
            original_transaction_id: t.clone(),
            transaction_id: None,
            product_id: PRODUCT.into(),
            environment: Environment::Sandbox,
            purchase_at: None,
            expires_at: now - 600,
            grace_expires_at: Some(now + 3_600),
            revoked_at: None,
            last_signed_at: now - 100,
            will_renew: None,
        };
        h.store
            .put_app_store_state(&id, &stored, GraceUpdate::Set(stored.grace_expires_at))
            .await
            .unwrap();

        // Signed now (newer than the stored snapshot), same expiry.
        let signed_ms = now_ms();
        let jws = sign_jws(
            &{
                let mut p = transaction(signed_ms);
                p["originalTransactionId"] = json!(t);
                p["appAccountToken"] = json!(id.to_string());
                p["expiresDate"] = json!(stored.expires_at * 1000);
                p
            },
            &h.fx,
        );
        let (status, body) = h.post(&h.token(&id).await, &jws).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        let answer = json_body(&body);
        assert_eq!(answer["active"], true);
        assert_eq!(answer["expires_at"], stored.expires_at);
        // Applied, not stale: the snapshot moved on while the grace stayed.
        assert_eq!(
            h.records(&id).await,
            vec![AppStoreRecord {
                transaction_id: Some("2000000123456789".into()),
                last_signed_at: secs(signed_ms),
                ..stored
            }]
        );
    }

    /// A storage failure in the account lookup is the server's, not a reason
    /// for the client to sign in again.
    #[tokio::test]
    async fn a_failed_account_lookup_is_500_not_401() {
        let Some(mut h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let jws = h.jws(json!({ "originalTransactionId": t, "appAccountToken": id.to_string() }));
        let token = h.token(&id).await;

        let blind = Arc::new(
            h.store
                .with_credentials_table(format!("missing-credentials-{}", Uuid::new_v4().simple())),
        );
        h.state.db_store = blind;
        h.app = Router::new()
            .route("/app-store/transactions", post(transactions_handler))
            .layer(Extension(h.state.clone()));

        let (status, _) = h.post(&token, &jws).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        // A bad token is still the client's to fix.
        let (status, _) = h.post("not-a-cwt", &jws).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
    }
}

// --------- POST /app-store/notifications ---------

mod notifications_route {
    use super::transactions_route::{Harness, json_body, otid, secs};
    use super::*;
    use crate::db::AppStoreRecord;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use axum::{Extension, Router};
    use uuid::Uuid;

    /// A moment well in the past, so the seconds that order snapshots can be
    /// told apart without waiting.
    fn base_ms() -> i64 {
        now_ms() - 3_600_000
    }

    /// A snapshot of one subscription: signed `signed_ms`, valid until
    /// `expires_ms`, bought for `token`.
    fn snapshot(t: &str, token: Option<&Uuid>, signed_ms: i64, expires_ms: i64) -> Value {
        json!({
            "originalTransactionId": t,
            "appAccountToken": token.map(|id| id.to_string()),
            "signedDate": signed_ms,
            "expiresDate": expires_ms,
        })
    }

    impl Harness {
        fn notification_app(&self) -> Router {
            Router::new()
                .route("/app-store/notifications", post(notifications_handler))
                .layer(Extension(self.state.clone()))
        }

        async fn notify_raw(&self, body: Vec<u8>) -> (StatusCode, String) {
            self.notification_app().oneshot_post(body).await
        }

        async fn notify_payload(&self, signed_payload: &str) -> (StatusCode, String) {
            self.notify_raw(
                json!({ "signedPayload": signed_payload })
                    .to_string()
                    .into_bytes(),
            )
            .await
        }

        /// A signed Sandbox notification of `notification_type` carrying the
        /// transaction `tx` (and renewal info `renewal`, if any).
        fn notice(&self, notification_type: &str, tx: Value, renewal: Option<Value>) -> String {
            self.notice_in("Sandbox", notification_type, tx, renewal)
        }

        /// [`Self::notice`] for `environment`, which the transaction and any
        /// renewal info state too (a Production one carries the app's Apple
        /// ID).
        fn notice_in(
            &self,
            environment: &str,
            notification_type: &str,
            mut tx: Value,
            renewal: Option<Value>,
        ) -> String {
            tx["environment"] = json!(environment);
            let mut data = json!({
                "bundleId": "com.arkavo.ArkavoCreator",
                "appAppleId": 6_738_845_556_i64,
                "environment": environment,
                "signedTransactionInfo": self.jws(tx),
            });
            if let Some(mut renewal) = renewal {
                renewal["environment"] = json!(environment);
                data["signedRenewalInfo"] = json!(sign_jws(&renewal, &self.fx));
            }
            notification(&self.fx, notification_type, data)
        }

        async fn deliver_in(
            &self,
            environment: &str,
            notification_type: &str,
            tx: Value,
            renewal: Option<Value>,
        ) -> StatusCode {
            let (status, body) = self
                .notify_payload(&self.notice_in(environment, notification_type, tx, renewal))
                .await;
            assert!(body.is_empty(), "{body}");
            status
        }

        async fn deliver(
            &self,
            notification_type: &str,
            tx: Value,
            renewal: Option<Value>,
        ) -> StatusCode {
            self.deliver_in("Sandbox", notification_type, tx, renewal)
                .await
        }
    }

    trait PostOnce {
        async fn oneshot_post(self, body: Vec<u8>) -> (StatusCode, String);
    }

    impl PostOnce for Router {
        async fn oneshot_post(self, body: Vec<u8>) -> (StatusCode, String) {
            let resp = self
                .oneshot(
                    Request::post("/app-store/notifications")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }
    }

    use tower::ServiceExt;

    fn renewal_info(t: &str, grace_ms: Option<i64>) -> Value {
        let mut info = json!({ "originalTransactionId": t, "environment": "Sandbox" });
        if let Some(grace) = grace_ms {
            info["gracePeriodExpiresDate"] = json!(grace);
        }
        info
    }

    /// A billing period of `t`: the snapshot of transaction `tid`.
    fn period(t: &str, tid: &str, token: &Uuid, signed_ms: i64, expires_ms: i64) -> Value {
        let mut tx = snapshot(t, Some(token), signed_ms, expires_ms);
        tx["transactionId"] = json!(tid);
        tx
    }

    async fn only_record(h: &Harness, id: &Uuid) -> AppStoreRecord {
        let mut records = h.records(id).await;
        assert_eq!(records.len(), 1, "{records:?}");
        records.remove(0)
    }

    /// Covers: a renewal moves the stored expiry forward.
    #[tokio::test]
    async fn renewal_extends_expiry() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let first_expiry = t0 + 30 * 86_400_000;
        let renewed_expiry = first_expiry + 30 * 86_400_000;

        let status = h
            .deliver(
                "SUBSCRIBED",
                snapshot(&t, Some(&id), t0, first_expiry),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(only_record(&h, &id).await.expires_at, secs(first_expiry));

        let status = h
            .deliver(
                "DID_RENEW",
                snapshot(&t, Some(&id), t0 + 5_000, renewed_expiry),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let record = only_record(&h, &id).await;
        assert_eq!(record.expires_at, secs(renewed_expiry));
        assert_eq!(record.last_signed_at, secs(t0 + 5_000));
        assert_eq!(record.product_id, PRODUCT);
        assert_eq!(record.environment, Environment::Sandbox);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(id));
    }

    /// Covers: a refund's `revocationDate` is stored even though the expiry is
    /// in the future.
    #[tokio::test]
    async fn refund_sets_revoked_at() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let expiry = now_ms() + 30 * 86_400_000;
        h.deliver("SUBSCRIBED", snapshot(&t, Some(&id), t0, expiry), None)
            .await;
        assert_eq!(only_record(&h, &id).await.revoked_at, None);

        let mut refund = snapshot(&t, Some(&id), t0 + 10_000, expiry);
        refund["revocationDate"] = json!(t0 + 9_000);
        assert_eq!(h.deliver("REFUND", refund, None).await, StatusCode::OK);

        let record = only_record(&h, &id).await;
        assert_eq!(record.revoked_at, Some(secs(t0 + 9_000)));
        assert_eq!(record.expires_at, secs(expiry));
    }

    /// A REFUND of last month's transaction is signed when Apple sends it,
    /// after this month's renewal. It neither shortens nor revokes the current
    /// period, so the member's own re-post of the current transaction still
    /// applies (before, it was stale and locked the member out).
    #[tokio::test]
    async fn a_later_refund_of_an_earlier_period_keeps_the_current_one() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let this_month_end = now_ms() + 30 * 86_400_000;

        let status = h
            .deliver(
                "DID_RENEW",
                period(&t, "t2", &id, t0 + 10_000, this_month_end),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let current = only_record(&h, &id).await;

        for notification_type in ["CONSUMPTION_REQUEST", "REFUND", "REFUND_REVERSED"] {
            let mut last_month = period(&t, "t1", &id, t0 + 30_000, t0);
            last_month["revocationDate"] = json!(t0 + 20_000);
            assert_eq!(
                h.deliver(notification_type, last_month, None).await,
                StatusCode::OK,
                "{notification_type}"
            );
            assert_eq!(only_record(&h, &id).await, current, "{notification_type}");
        }
        assert_eq!(current.transaction_id.as_deref(), Some("t2"));
        assert_eq!(current.expires_at, secs(this_month_end));
        assert_eq!(current.revoked_at, None);

        // Creator re-posts the current transaction, signed before the refund
        // was sent.
        let repost = h.jws(period(&t, "t2", &id, t0 + 20_000, this_month_end));
        let (status, body) = h.post(&h.token(&id).await, &repost).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json_body(&body)["active"], true);
        assert_eq!(only_record(&h, &id).await.last_signed_at, secs(t0 + 20_000));
    }

    /// A REFUND_DECLINED of last month is signed after this month's renewal
    /// and stored first; the DID_RENEW signed before it is the newer period
    /// and applies whatever its signing time: 200, and the stored period is the
    /// renewal's (the outcome is only logged).
    #[tokio::test]
    async fn a_renewal_signed_before_a_stored_earlier_period_applies() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let last_month_end = now_ms() + 86_400_000;
        let this_month_end = now_ms() + 30 * 86_400_000;

        let status = h
            .deliver(
                "REFUND_DECLINED",
                period(&t, "t1", &id, t0 + 30_000, last_month_end),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            only_record(&h, &id).await.transaction_id.as_deref(),
            Some("t1")
        );

        let (status, body) = h
            .notify_payload(&h.notice(
                "DID_RENEW",
                period(&t, "t2", &id, t0 + 10_000, this_month_end),
                None,
            ))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let renewed = only_record(&h, &id).await;
        assert_eq!(renewed.transaction_id.as_deref(), Some("t2"));
        assert_eq!(renewed.expires_at, secs(this_month_end));
        assert_eq!(renewed.last_signed_at, secs(t0 + 10_000));
    }

    /// A renewal is a new transaction that ends later: it applies, and a
    /// refund of it (the current period) still revokes.
    #[tokio::test]
    async fn a_renewal_by_a_new_transaction_applies_and_its_refund_revokes() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let first_end = t0 + 1_000;
        let second_end = now_ms() + 30 * 86_400_000;

        h.deliver("SUBSCRIBED", period(&t, "t1", &id, t0, first_end), None)
            .await;
        let status = h
            .deliver(
                "DID_RENEW",
                period(&t, "t2", &id, t0 + 5_000, second_end),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let renewed = only_record(&h, &id).await;
        assert_eq!(renewed.transaction_id.as_deref(), Some("t2"));
        assert_eq!(renewed.expires_at, secs(second_end));

        let mut refund = period(&t, "t2", &id, t0 + 10_000, second_end);
        refund["revocationDate"] = json!(t0 + 9_000);
        assert_eq!(h.deliver("REFUND", refund, None).await, StatusCode::OK);
        let refunded = only_record(&h, &id).await;
        assert_eq!(refunded.transaction_id.as_deref(), Some("t2"));
        assert_eq!(refunded.revoked_at, Some(secs(t0 + 9_000)));
        assert_eq!(refunded.expires_at, secs(second_end));
    }

    /// Review Focus 2: an older EXPIRED delivered after a newer DID_RENEW
    /// must not end an active membership.
    #[tokio::test]
    async fn older_expired_after_newer_renew_is_ignored() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let lapsed = t0 + 1_000;
        let renewed = now_ms() + 30 * 86_400_000;

        h.deliver(
            "DID_RENEW",
            snapshot(&t, Some(&id), t0 + 60_000, renewed),
            None,
        )
        .await;
        // The EXPIRED was signed before the renewal and arrives after it.
        let status = h
            .deliver(
                "EXPIRED",
                snapshot(&t, Some(&id), t0 + 30_000, lapsed),
                None,
            )
            .await;

        assert_eq!(status, StatusCode::OK);
        let record = only_record(&h, &id).await;
        assert_eq!(record.expires_at, secs(renewed));
        assert_eq!(record.last_signed_at, secs(t0 + 60_000));
    }

    /// Covers: grace comes from the renewal info and is cleared by the next
    /// snapshot that has none.
    #[tokio::test]
    async fn grace_period_is_stored() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let expiry = t0 + 1_000;
        let grace = now_ms() + 16 * 86_400_000;

        let status = h
            .deliver(
                "DID_FAIL_TO_RENEW",
                snapshot(&t, Some(&id), t0, expiry),
                Some(renewal_info(&t, Some(grace))),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let record = only_record(&h, &id).await;
        assert_eq!(record.grace_expires_at, Some(secs(grace)));
        assert_eq!(record.expires_at, secs(expiry));

        // Billing recovers: the later snapshot carries no grace.
        let status = h
            .deliver(
                "DID_RENEW",
                snapshot(&t, Some(&id), t0 + 5_000, expiry + 30 * 86_400_000),
                Some(renewal_info(&t, None)),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(only_record(&h, &id).await.grace_expires_at, None);
    }

    /// A notification without renewal info (a REFUND_REVERSED, a
    /// CONSUMPTION_REQUEST) leaves a recorded grace period alone: only renewal
    /// info sets or clears it.
    #[tokio::test]
    async fn a_notification_without_renewal_info_keeps_the_grace() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let expiry = t0 + 1_000;
        let grace = now_ms() + 16 * 86_400_000;
        h.deliver(
            "DID_FAIL_TO_RENEW",
            snapshot(&t, Some(&id), t0, expiry),
            Some(renewal_info(&t, Some(grace))),
        )
        .await;
        assert_eq!(
            only_record(&h, &id).await.grace_expires_at,
            Some(secs(grace))
        );

        let status = h
            .deliver(
                "CONSUMPTION_REQUEST",
                snapshot(&t, Some(&id), t0 + 5_000, expiry),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let record = only_record(&h, &id).await;
        // Applied (the snapshot moved on), the grace kept.
        assert_eq!(record.last_signed_at, secs(t0 + 5_000));
        assert_eq!(record.grace_expires_at, Some(secs(grace)));
    }

    /// A Sandbox notification of a subscription stored as Production is
    /// acknowledged and changes nothing, so it cannot flip the record.
    #[tokio::test]
    async fn a_notification_of_another_environment_changes_nothing() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let expiry = now_ms() + 30 * 86_400_000;
        let status = h
            .deliver_in(
                "Production",
                "SUBSCRIBED",
                snapshot(&t, Some(&id), t0, expiry),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let before = only_record(&h, &id).await;
        assert_eq!(before.environment, Environment::Production);

        let mut refund = snapshot(&t, Some(&id), t0 + 10_000, expiry);
        refund["revocationDate"] = json!(t0 + 9_000);
        assert_eq!(
            h.deliver_in("Sandbox", "REFUND", refund, None).await,
            StatusCode::OK
        );
        assert_eq!(only_record(&h, &id).await, before);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(id));
    }

    #[tokio::test]
    async fn unlinked_with_live_token_binds() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);

        let expiry = now_ms() + 30 * 86_400_000;
        let status = h
            .deliver(
                "SUBSCRIBED",
                snapshot(&t, Some(&id), base_ms(), expiry),
                None,
            )
            .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(id));
        assert_eq!(only_record(&h, &id).await.original_transaction_id, t);
    }

    /// A linked Production subscription goes to its live owner, whatever the
    /// token names.
    #[tokio::test]
    async fn a_linked_subscription_follows_its_link() {
        let Some(h) = Harness::new() else { return };
        let owner = h.user().await;
        let other = h.user().await;
        let t = otid();
        let expiry = now_ms() + 30 * 86_400_000;
        h.deliver_in(
            "Production",
            "SUBSCRIBED",
            snapshot(&t, Some(&owner), base_ms(), expiry),
            None,
        )
        .await;

        let status = h
            .deliver_in(
                "Production",
                "DID_RENEW",
                snapshot(&t, Some(&other), base_ms() + 5_000, expiry + 86_400_000),
                None,
            )
            .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(owner));
        assert_eq!(
            only_record(&h, &owner).await.expires_at,
            secs(expiry + 86_400_000)
        );
        assert!(h.records(&other).await.is_empty());
    }

    /// A Sandbox notification for a live account other than the owner moves
    /// the link to it (App Review's reused Sandbox Apple IDs). The old
    /// owner's entry is left to expire.
    #[tokio::test]
    async fn a_sandbox_notification_moves_the_link_to_the_account_it_names() {
        let Some(h) = Harness::new() else { return };
        let (owner, other) = (h.user().await, h.user().await);
        let t = otid();
        let expiry = now_ms() + 30 * 86_400_000;
        h.deliver(
            "SUBSCRIBED",
            snapshot(&t, Some(&owner), base_ms(), expiry),
            None,
        )
        .await;
        let owners_record = only_record(&h, &owner).await;

        let status = h
            .deliver(
                "SUBSCRIBED",
                snapshot(&t, Some(&other), base_ms() + 5_000, expiry + 86_400_000),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(other));
        assert_eq!(
            only_record(&h, &other).await.expires_at,
            secs(expiry + 86_400_000)
        );
        assert_eq!(only_record(&h, &owner).await, owners_record);
    }

    /// A deleted owner's subscription (not yet swept) moves to the live
    /// account a notification names, Production included.
    #[tokio::test]
    async fn a_notification_moves_a_dead_owners_link() {
        let Some(h) = Harness::new() else { return };
        let (owner, other) = (h.user().await, h.user().await);
        let t = otid();
        let expiry = now_ms() + 30 * 86_400_000;
        h.deliver_in(
            "Production",
            "SUBSCRIBED",
            snapshot(&t, Some(&owner), base_ms(), expiry),
            None,
        )
        .await;
        h.store
            .tombstone_account(&owner, &format!("{owner}.test"), None, 1_700_000_000)
            .await
            .unwrap();

        let status = h
            .deliver_in(
                "Production",
                "SUBSCRIBED",
                snapshot(&t, Some(&other), base_ms() + 5_000, expiry),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(other));
        assert_eq!(only_record(&h, &other).await.expires_at, secs(expiry));
    }

    /// A notification never moves a link to an account that is not live, or
    /// when it names none: it follows the link.
    #[tokio::test]
    async fn a_notification_never_moves_to_an_account_that_is_not_live() {
        let Some(h) = Harness::new() else { return };
        let owner = h.user().await;
        let gone = h.deleted_user().await;
        let t = otid();
        let t0 = base_ms();
        let expiry = now_ms() + 30 * 86_400_000;
        h.deliver("SUBSCRIBED", snapshot(&t, Some(&owner), t0, expiry), None)
            .await;

        for (i, token) in [Some(gone), Some(Uuid::new_v4()), None].iter().enumerate() {
            let signed = t0 + 5_000 * (i as i64 + 1);
            let status = h
                .deliver(
                    "DID_RENEW",
                    snapshot(&t, token.as_ref(), signed, expiry),
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{token:?}");
            assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(owner));
            assert_eq!(only_record(&h, &owner).await.last_signed_at, secs(signed));
        }
        assert!(h.records(&gone).await.is_empty());
    }

    #[tokio::test]
    async fn unlinked_without_live_token_is_dropped() {
        let Some(h) = Harness::new() else { return };
        let gone = h.deleted_user().await;
        let unknown = Uuid::new_v4();
        let expiry = now_ms() + 30 * 86_400_000;

        for (name, token) in [
            ("none", None),
            ("unknown", Some(unknown)),
            ("deleted", Some(gone)),
        ] {
            let t = otid();
            let status = h
                .deliver(
                    "DID_RENEW",
                    snapshot(&t, token.as_ref(), base_ms(), expiry),
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{name}");
            assert_eq!(
                h.store.app_store_link_owner(&t).await.unwrap(),
                None,
                "{name}"
            );
        }
        assert!(h.records(&gone).await.is_empty());
        assert!(h.records(&unknown).await.is_empty());
    }

    /// Review Focus 3: a notification racing the deletion sweep cannot write
    /// onto the tombstone.
    #[tokio::test]
    async fn notification_after_sweep_writes_nothing() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let expiry = now_ms() + 30 * 86_400_000;
        h.deliver(
            "SUBSCRIBED",
            snapshot(&t, Some(&id), base_ms(), expiry),
            None,
        )
        .await;
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(id));

        // Tombstoned, links not swept yet: the link still names the account.
        h.store
            .tombstone_account(&id, &format!("{id}.test"), None, 1_700_000_000)
            .await
            .unwrap();
        let before = h.store.get_publishing_state(&id).await.unwrap();
        let status = h
            .deliver(
                "DID_RENEW",
                snapshot(&t, Some(&id), now_ms(), expiry + 30 * 86_400_000),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.store.get_publishing_state(&id).await.unwrap(), before);
        assert!(
            h.records(&id)
                .await
                .iter()
                .all(|r| r.expires_at == secs(expiry))
        );

        // Swept: the link is gone, and the token names a dead account.
        assert_eq!(
            h.store
                .clear_identity_links_of(&id, 1)
                .await
                .unwrap()
                .deleted,
            1
        );
        let status = h
            .deliver(
                "DID_RENEW",
                snapshot(&t, Some(&id), now_ms() + 1_000, expiry + 60 * 86_400_000),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(
            h.records(&id)
                .await
                .iter()
                .all(|r| r.expires_at == secs(expiry))
        );
    }

    #[tokio::test]
    async fn unverified_payload_is_400() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let expiry = now_ms() + 30 * 86_400_000;

        // Signed by a chain to another root.
        let rogue = fixture(Options::default());
        let mut data = json!({
            "bundleId": "com.arkavo.ArkavoCreator",
            "environment": "Sandbox",
        });
        data["signedTransactionInfo"] = json!(sign_jws(
            &purchase(snapshot(&t, Some(&id), base_ms(), expiry)),
            &rogue
        ));
        let forged = notification(&rogue, "SUBSCRIBED", data);
        let (status, _) = h.notify_payload(&forged).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Genuine outer signature, forged nested transaction.
        let mut data = json!({
            "bundleId": "com.arkavo.ArkavoCreator",
            "environment": "Sandbox",
        });
        data["signedTransactionInfo"] = json!(sign_jws(
            &purchase(snapshot(&t, Some(&id), base_ms(), expiry)),
            &rogue
        ));
        let (status, _) = h
            .notify_payload(&notification(&h.fx, "SUBSCRIBED", data))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = h.notify_payload("not.a.jws").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(h.records(&id).await.is_empty());
    }

    #[tokio::test]
    async fn empty_body_is_400() {
        let Some(h) = Harness::new() else { return };
        for body in [&b""[..], b"{}", b"not json", br#"{"signedPayload":7}"#] {
            let (status, _) = h.notify_raw(body.to_vec()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
        }
    }

    #[tokio::test]
    async fn test_notification_is_200() {
        let Some(h) = Harness::new() else { return };
        // Apple's Production TEST carries the app's Apple ID.
        let production = notification(
            &h.fx,
            "TEST",
            json!({
                "bundleId": "com.arkavo.ArkavoCreator",
                "appAppleId": 6_738_845_556_i64,
                "environment": "Production",
            }),
        );
        let sandbox = notification(
            &h.fx,
            "TEST",
            json!({ "bundleId": "com.arkavo.ArkavoCreator", "environment": "Sandbox" }),
        );
        for payload in [production, sandbox] {
            let (status, body) = h.notify_payload(&payload).await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.is_empty(), "{body}");
        }
    }

    #[tokio::test]
    async fn summary_notification_is_200() {
        let Some(h) = Harness::new() else { return };
        let payload = sign_jws(
            &json!({
                "notificationType": "RENEWAL_EXTENSION",
                "subtype": "SUMMARY",
                "summary": { "environment": "Sandbox", "succeededCount": 2 },
                "signedDate": now_ms(),
            }),
            &h.fx,
        );
        let (status, _) = h.notify_payload(&payload).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// Apple's third V2 shape carries an `externalPurchaseToken`, not `data`.
    #[tokio::test]
    async fn payload_without_data_is_200_and_writes_nothing() {
        let Some(h) = Harness::new() else { return };
        let payload = sign_jws(
            &json!({
                "notificationType": "EXTERNAL_PURCHASE_TOKEN",
                "externalPurchaseToken": {
                    "externalPurchaseId": "SANDBOX_abc",
                    "bundleId": "com.arkavo.ArkavoCreator",
                },
                "signedDate": now_ms(),
            }),
            &h.fx,
        );
        let (status, body) = h.notify_payload(&payload).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty(), "{body}");

        let bare = sign_jws(
            &json!({ "notificationType": "SOMETHING_NEW", "signedDate": now_ms() }),
            &h.fx,
        );
        let (status, _) = h.notify_payload(&bare).await;
        assert_eq!(status, StatusCode::OK);

        // Another app's token is not ours.
        let other = sign_jws(
            &json!({
                "notificationType": "EXTERNAL_PURCHASE_TOKEN",
                "externalPurchaseToken": { "bundleId": "com.example.other" },
                "signedDate": now_ms(),
            }),
            &h.fx,
        );
        let (status, _) = h.notify_payload(&other).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// A product of this app that does not grant membership is acknowledged
    /// and writes nothing; a wrong bundle or an unconfigured environment is
    /// still turned away.
    #[tokio::test]
    async fn another_product_is_200_and_writes_nothing() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let expiry = now_ms() + 30 * 86_400_000;
        let mut tx = snapshot(&t, Some(&id), base_ms(), expiry);
        tx["productId"] = json!("com.arkavo.ArkavoCreator.tip");

        let status = h.deliver("DID_RENEW", tx.clone(), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(h.records(&id).await.is_empty());

        // An existing membership is not touched by the other product.
        let member = otid();
        h.deliver(
            "SUBSCRIBED",
            snapshot(&member, Some(&id), base_ms(), expiry),
            None,
        )
        .await;
        let mut tip = snapshot(&member, Some(&id), base_ms() + 5_000, expiry + 86_400_000);
        tip["productId"] = json!("com.arkavo.ArkavoCreator.tip");
        assert_eq!(h.deliver("DID_RENEW", tip, None).await, StatusCode::OK);
        assert_eq!(only_record(&h, &id).await.expires_at, secs(expiry));

        let mut wrong_bundle = tx;
        wrong_bundle["bundleId"] = json!("com.example.other");
        let (status, _) = h
            .notify_payload(&h.notice("DID_RENEW", wrong_bundle, None))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn production_wrong_app_apple_id_is_400() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let expiry = now_ms() + 30 * 86_400_000;
        let mut payload = snapshot(&t, Some(&id), base_ms(), expiry);
        payload["environment"] = json!("Production");
        for app_apple_id in [json!(1), json!(null)] {
            let data = json!({
                "bundleId": "com.arkavo.ArkavoCreator",
                "appAppleId": app_apple_id,
                "environment": "Production",
                "signedTransactionInfo": h.jws(payload.clone()),
            });
            let (status, _) = h
                .notify_payload(&notification(&h.fx, "SUBSCRIBED", data))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        // A Sandbox label wrapped around a Production transaction is no way
        // round the rule.
        let data = json!({
            "bundleId": "com.arkavo.ArkavoCreator",
            "environment": "Sandbox",
            "signedTransactionInfo": h.jws(payload),
        });
        let (status, _) = h
            .notify_payload(&notification(&h.fx, "SUBSCRIBED", data))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), None);
        assert!(h.records(&id).await.is_empty());
    }

    #[tokio::test]
    async fn feature_off_is_503() {
        let Some(h) = Harness::with_config(false) else {
            return;
        };
        let (status, body) = h.notify_payload("anything").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, "app store purchases unavailable");
    }

    /// A storage failure is the server's: Apple retries a 500.
    #[tokio::test]
    async fn a_storage_failure_is_500() {
        let Some(mut h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let payload = h.notice(
            "SUBSCRIBED",
            snapshot(&t, Some(&id), base_ms(), now_ms() + 86_400_000),
            None,
        );
        h.state.db_store = std::sync::Arc::new(
            h.store
                .with_credentials_table(format!("missing-credentials-{}", Uuid::new_v4().simple())),
        );
        let (status, _) = h.notify_payload(&payload).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Ordering keys on `original_transaction_id` and `signedDate`, never on
    /// the JWS bytes: the same snapshot re-signed (new signature bytes) is
    /// absorbed.
    #[tokio::test]
    async fn a_redelivered_snapshot_changes_nothing() {
        let Some(h) = Harness::new() else { return };
        let id = h.user().await;
        let t = otid();
        let t0 = base_ms();
        let expiry = now_ms() + 30 * 86_400_000;
        for _ in 0..2 {
            let status = h
                .deliver("DID_RENEW", snapshot(&t, Some(&id), t0, expiry), None)
                .await;
            assert_eq!(status, StatusCode::OK);
        }
        let record = only_record(&h, &id).await;
        assert_eq!(record.expires_at, secs(expiry));
        assert_eq!(record.last_signed_at, secs(t0));
    }
}

// --------- Several apps, one entitlement per product ---------

mod several_apps {
    use super::*;
    use crate::app_store::AppStoreApp;
    use crate::constants::{ENTITLEMENT_CREATOR_PUBLISH, ENTITLEMENT_ONLINE_PLAY};
    use crate::db::AppStoreRecord;
    use std::collections::HashMap;

    const GAME_BUNDLE: &str = "com.example.game";
    const GAME_APPLE_ID: i64 = 4_242;
    const PASS: &str = "com.example.game.pass.monthly";
    const NOW: i64 = 1_800_000_000;

    /// The first app (publishing) and a second whose one product grants
    /// online play.
    fn two_apps(root_der: Vec<u8>) -> AppStoreConfig {
        let mut cfg = AppStoreConfig::for_tests(root_der);
        cfg.apps.push(AppStoreApp {
            bundle_id: GAME_BUNDLE.into(),
            app_apple_id: GAME_APPLE_ID,
            products: HashMap::from([(PASS.to_string(), Grant::OnlinePlay)]),
            creator_access_prefix: None,
            environments: [Environment::Production, Environment::Sandbox].into(),
        });
        cfg
    }

    fn game_purchase(overrides: Value) -> Value {
        let mut payload = purchase(json!({ "bundleId": GAME_BUNDLE, "productId": PASS }));
        for (key, value) in overrides.as_object().unwrap() {
            payload[key] = value.clone();
        }
        payload
    }

    fn record(product: &str, environment: Environment) -> AppStoreRecord {
        AppStoreRecord {
            original_transaction_id: "1".into(),
            transaction_id: Some("1".into()),
            product_id: product.into(),
            environment,
            purchase_at: None,
            expires_at: NOW + 100,
            grace_expires_at: None,
            revoked_at: None,
            last_signed_at: NOW - 100,
            will_renew: None,
        }
    }

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const FIRST_APP: [(&str, &str); 3] = [
        ("APP_STORE_BUNDLE_ID", "com.example.creator"),
        ("APP_STORE_APP_APPLE_ID", "11"),
        (
            "APP_STORE_PUBLISH_PRODUCT_IDS",
            "creator.monthly, creator.yearly",
        ),
    ];

    const GAME_APP: [(&str, &str); 3] = [
        ("APP_STORE_GAME_BUNDLE_ID", GAME_BUNDLE),
        ("APP_STORE_GAME_APP_APPLE_ID", "4242"),
        ("APP_STORE_GAME_ONLINE_PLAY_PRODUCT_IDS", PASS),
    ];

    #[test]
    fn each_grant_names_its_own_entitlement() {
        assert_eq!(Grant::Publish.fqn(), Some(ENTITLEMENT_CREATOR_PUBLISH));
        assert_eq!(Grant::OnlinePlay.fqn(), Some(ENTITLEMENT_ONLINE_PLAY));
        // Creator access grants no entitlement: the platform decides (#189).
        assert_eq!(Grant::CreatorAccess.fqn(), None);
        assert_ne!(ENTITLEMENT_CREATOR_PUBLISH, ENTITLEMENT_ONLINE_PLAY);
    }

    #[test]
    fn a_transaction_carries_its_products_grant() {
        let fx = fixture(Options::default());
        let cfg = two_apps(fx.root_der.clone());
        let pass = decode_transaction(&cfg, &sign_jws(&game_purchase(json!({})), &fx)).unwrap();
        assert_eq!(pass.grant, Grant::OnlinePlay);
        assert_eq!(pass.product_id, PASS);
        let membership = decode_transaction(&cfg, &sign_jws(&purchase(json!({})), &fx)).unwrap();
        assert_eq!(membership.grant, Grant::Publish);
    }

    #[test]
    fn a_product_counts_only_under_its_own_bundle() {
        let fx = fixture(Options::default());
        let cfg = two_apps(fx.root_der.clone());
        // The first app's publish product, signed for the game's bundle.
        assert_eq!(
            decode_transaction(
                &cfg,
                &sign_jws(&game_purchase(json!({ "productId": PRODUCT })), &fx)
            ),
            Err(AppStoreError::UnknownProduct)
        );
        // The game's pass, signed for the first app's bundle.
        assert_eq!(
            decode_transaction(
                &cfg,
                &sign_jws(&purchase(json!({ "productId": PASS })), &fx)
            ),
            Err(AppStoreError::UnknownProduct)
        );
        assert_eq!(
            decode_transaction(
                &cfg,
                &sign_jws(
                    &game_purchase(json!({ "bundleId": "com.example.other" })),
                    &fx
                )
            ),
            Err(AppStoreError::WrongApp)
        );
        // With only the first app configured the game's purchase is refused.
        assert_eq!(
            decode_transaction(
                &AppStoreConfig::for_tests(fx.root_der.clone()),
                &sign_jws(&game_purchase(json!({})), &fx)
            ),
            Err(AppStoreError::WrongApp)
        );
    }

    #[test]
    fn an_app_accepts_only_its_own_environments() {
        let fx = fixture(Options::default());
        let mut cfg = two_apps(fx.root_der.clone());
        cfg.apps[1].environments = [Environment::Production].into();
        assert_eq!(
            decode_transaction(
                &cfg,
                &sign_jws(&game_purchase(json!({ "environment": "Sandbox" })), &fx)
            ),
            Err(AppStoreError::WrongEnvironment)
        );
        // The first app still accepts Sandbox.
        assert!(
            decode_transaction(
                &cfg,
                &sign_jws(&purchase(json!({ "environment": "Sandbox" })), &fx)
            )
            .is_ok()
        );
    }

    fn game_notification_data(fx: &Fixture, app_apple_id: i64) -> Value {
        json!({
            "bundleId": GAME_BUNDLE,
            "appAppleId": app_apple_id,
            "environment": "Production",
            "signedTransactionInfo": sign_jws(
                &game_purchase(json!({ "environment": "Production" })),
                fx
            ),
        })
    }

    #[test]
    fn a_notification_is_checked_against_its_own_apps_apple_id() {
        let fx = fixture(Options::default());
        let cfg = two_apps(fx.root_der.clone());
        let ok = decode_notification(
            &cfg,
            &notification(
                &fx,
                "SUBSCRIBED",
                game_notification_data(&fx, GAME_APPLE_ID),
            ),
        )
        .unwrap();
        assert_eq!(ok.transaction.unwrap().grant, Grant::OnlinePlay);
        // The first app's Apple ID does not vouch for the game's bundle.
        assert_eq!(
            decode_notification(
                &cfg,
                &notification(
                    &fx,
                    "SUBSCRIBED",
                    game_notification_data(&fx, 6_738_845_556)
                ),
            ),
            Err(AppStoreError::WrongApp)
        );
    }

    #[test]
    fn a_notification_cannot_wrap_another_apps_transaction() {
        let fx = fixture(Options::default());
        let cfg = two_apps(fx.root_der.clone());
        // `data` names the first app (and passes its Apple ID check); the
        // nested transaction is the game's.
        let mut data = notification_data(&fx, "Production");
        data["signedTransactionInfo"] = json!(sign_jws(
            &game_purchase(json!({ "environment": "Production" })),
            &fx
        ));
        assert_eq!(
            decode_notification(&cfg, &notification(&fx, "SUBSCRIBED", data)),
            Err(AppStoreError::WrongApp)
        );
    }

    #[test]
    fn a_record_grants_only_its_products_entitlement() {
        let cfg = two_apps(Vec::new());
        let pass = [record(PASS, Environment::Production)];
        assert!(app_store_active(&cfg, Grant::OnlinePlay, &pass, NOW));
        assert!(!app_store_active(&cfg, Grant::Publish, &pass, NOW));

        let membership = [record(PRODUCT, Environment::Production)];
        assert!(app_store_active(&cfg, Grant::Publish, &membership, NOW));
        assert!(!app_store_active(&cfg, Grant::OnlinePlay, &membership, NOW));

        // A lapsed pass grants nothing; a current membership beside it still
        // grants only publishing.
        let mut lapsed = record(PASS, Environment::Production);
        lapsed.expires_at = NOW - 1;
        let both = [lapsed, record(PRODUCT, Environment::Production)];
        assert!(!app_store_active(&cfg, Grant::OnlinePlay, &both, NOW));
        assert!(app_store_active(&cfg, Grant::Publish, &both, NOW));

        // With the game's app not configured its stored record grants nothing.
        let first_only = AppStoreConfig::for_tests(Vec::new());
        assert_eq!(first_only.grant_of(&pass[0]), None);
    }

    #[test]
    fn a_stored_record_follows_its_own_apps_environments() {
        let mut cfg = two_apps(Vec::new());
        cfg.apps[1].environments = [Environment::Production].into();
        let sandbox_pass = [record(PASS, Environment::Sandbox)];
        assert!(!app_store_active(
            &cfg,
            Grant::OnlinePlay,
            &sandbox_pass,
            NOW
        ));
        let sandbox_membership = [record(PRODUCT, Environment::Sandbox)];
        assert!(app_store_active(
            &cfg,
            Grant::Publish,
            &sandbox_membership,
            NOW
        ));
    }

    #[test]
    fn the_first_apps_three_variables_mean_what_they_did() {
        let (cfg, skipped) = AppStoreConfig::parse_vars(&vars(&FIRST_APP));
        let cfg = cfg.unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(cfg.apps.len(), 1);
        let app = &cfg.apps[0];
        assert_eq!(app.bundle_id, "com.example.creator");
        assert_eq!(app.app_apple_id, 11);
        assert_eq!(
            app.products,
            HashMap::from([
                ("creator.monthly".to_string(), Grant::Publish),
                ("creator.yearly".to_string(), Grant::Publish),
            ])
        );
        assert_eq!(
            app.environments,
            [Environment::Production, Environment::Sandbox].into()
        );

        // Any of the three unset: off, and nothing reported.
        for (missing, (name, _)) in FIRST_APP.iter().enumerate() {
            let mut some = FIRST_APP.to_vec();
            some.remove(missing);
            let (cfg, skipped) = AppStoreConfig::parse_vars(&vars(&some));
            assert!(cfg.is_none(), "without {name}");
            assert!(skipped.is_empty());
        }
        assert!(AppStoreConfig::parse_vars(&HashMap::new()).0.is_none());
    }

    #[test]
    fn a_tagged_app_adds_an_app_with_its_own_grants() {
        let mut all = FIRST_APP.to_vec();
        all.extend(GAME_APP);
        all.push(("APP_STORE_GAME_ENVIRONMENTS", "Production"));
        let (cfg, skipped) = AppStoreConfig::parse_vars(&vars(&all));
        let cfg = cfg.unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(cfg.apps.len(), 2);
        let game = &cfg.apps[1];
        assert_eq!(game.bundle_id, GAME_BUNDLE);
        assert_eq!(game.app_apple_id, 4_242);
        assert_eq!(
            game.products,
            HashMap::from([(PASS.to_string(), Grant::OnlinePlay)])
        );
        assert_eq!(game.environments, [Environment::Production].into());
        // The first app is untouched, Sandbox included.
        assert_eq!(cfg.apps[0].products.len(), 2);
        assert!(cfg.apps[0].environments.contains(&Environment::Sandbox));

        // A tagged app alone is enough to turn the feature on.
        let (alone, skipped) = AppStoreConfig::parse_vars(&vars(&GAME_APP));
        assert_eq!(alone.unwrap().apps.len(), 1);
        assert!(skipped.is_empty());
    }

    #[test]
    fn the_untagged_online_play_list_extends_the_first_app() {
        let mut all = FIRST_APP.to_vec();
        all.push(("APP_STORE_ONLINE_PLAY_PRODUCT_IDS", "creator.pass"));
        let (cfg, skipped) = AppStoreConfig::parse_vars(&vars(&all));
        assert!(skipped.is_empty(), "{skipped:?}");
        let cfg = cfg.unwrap();
        assert_eq!(cfg.apps.len(), 1);
        assert_eq!(cfg.apps[0].products["creator.pass"], Grant::OnlinePlay);
        assert_eq!(cfg.apps[0].products["creator.monthly"], Grant::Publish);
    }

    #[test]
    fn an_unusable_tagged_app_is_left_out_and_the_others_stay() {
        let with = |extra: &[(&str, &str)]| {
            let mut all = FIRST_APP.to_vec();
            all.extend_from_slice(extra);
            AppStoreConfig::parse_vars(&vars(&all))
        };
        let cases: [(&[(&str, &str)], &str); 7] = [
            // No Apple ID.
            (
                &[
                    ("APP_STORE_GAME_BUNDLE_ID", GAME_BUNDLE),
                    ("APP_STORE_GAME_ONLINE_PLAY_PRODUCT_IDS", PASS),
                ],
                "needs its Apple ID",
            ),
            // No product.
            (
                &[
                    ("APP_STORE_GAME_BUNDLE_ID", GAME_BUNDLE),
                    ("APP_STORE_GAME_APP_APPLE_ID", "4242"),
                ],
                "at least one product",
            ),
            // The first app's bundle again.
            (
                &[
                    ("APP_STORE_GAME_BUNDLE_ID", "com.example.creator"),
                    ("APP_STORE_GAME_APP_APPLE_ID", "4242"),
                    ("APP_STORE_GAME_ONLINE_PLAY_PRODUCT_IDS", PASS),
                ],
                "its bundle id is the first app's",
            ),
            // The first app's product: its stored records would change
            // entitlement.
            (
                &[
                    ("APP_STORE_GAME_BUNDLE_ID", GAME_BUNDLE),
                    ("APP_STORE_GAME_APP_APPLE_ID", "4242"),
                    ("APP_STORE_GAME_ONLINE_PLAY_PRODUCT_IDS", "creator.monthly"),
                ],
                "its product id is the first app's",
            ),
            // One product, two entitlements.
            (
                &[
                    ("APP_STORE_GAME_BUNDLE_ID", GAME_BUNDLE),
                    ("APP_STORE_GAME_APP_APPLE_ID", "4242"),
                    ("APP_STORE_GAME_PUBLISH_PRODUCT_IDS", PASS),
                    ("APP_STORE_GAME_ONLINE_PLAY_PRODUCT_IDS", PASS),
                ],
                "two entitlements",
            ),
            // The message names no variable of another app.
            (
                &[
                    ("APP_STORE_GAME_BUNDLE_ID", GAME_BUNDLE),
                    ("APP_STORE_GAME_APP_APPLE_ID", "forty-two"),
                    ("APP_STORE_GAME_ONLINE_PLAY_PRODUCT_IDS", PASS),
                ],
                "the app's Apple ID is not an integer",
            ),
            (
                &[
                    ("APP_STORE_GAME_BUNDLE_ID", GAME_BUNDLE),
                    ("APP_STORE_GAME_APP_APPLE_ID", "4242"),
                    ("APP_STORE_GAME_ONLINE_PLAY_PRODUCT_IDS", PASS),
                    ("APP_STORE_GAME_ENVIRONMENTS", "Production,Xcode"),
                ],
                "only the Production and Sandbox environments",
            ),
        ];
        for (extra, why) in cases {
            let (cfg, skipped) = with(extra);
            let cfg = cfg.unwrap();
            assert_eq!(cfg.apps.len(), 1, "{why}");
            assert_eq!(cfg.apps[0].bundle_id, "com.example.creator", "{why}");
            assert_eq!(skipped.len(), 1, "{why}");
            assert!(
                skipped[0].starts_with("APP_STORE_GAME_BUNDLE_ID: ") && skipped[0].contains(why),
                "{:?} should mention {why:?}",
                skipped[0]
            );
            assert!(
                !skipped[0].contains("APP_STORE_APP_APPLE_ID")
                    && !skipped[0].contains("APP_STORE_ENVIRONMENTS"),
                "{:?} names the first app's variable",
                skipped[0]
            );
        }
    }

    /// A new tagged app that repeats a working tagged app's bundle id or
    /// product id must not take that app's place, whichever tag sorts first.
    #[test]
    fn two_tagged_apps_that_clash_are_both_left_out() {
        for (bundle, product, what) in [
            (GAME_BUNDLE, "arcade.pass", "bundle id"),
            ("com.example.arcade", PASS, "product id"),
        ] {
            let mut all = FIRST_APP.to_vec();
            all.extend(GAME_APP);
            all.extend([
                ("APP_STORE_ARCADE_BUNDLE_ID", bundle),
                ("APP_STORE_ARCADE_APP_APPLE_ID", "77"),
                ("APP_STORE_ARCADE_ONLINE_PLAY_PRODUCT_IDS", product),
                // An unrelated third app is unaffected.
                ("APP_STORE_ZED_BUNDLE_ID", "com.example.zed"),
                ("APP_STORE_ZED_APP_APPLE_ID", "88"),
                ("APP_STORE_ZED_PUBLISH_PRODUCT_IDS", "zed.monthly"),
            ]);
            let (cfg, skipped) = AppStoreConfig::parse_vars(&vars(&all));
            let bundles: Vec<String> = cfg
                .unwrap()
                .apps
                .into_iter()
                .map(|app| app.bundle_id)
                .collect();
            assert_eq!(
                bundles,
                ["com.example.creator", "com.example.zed"],
                "{what}"
            );
            assert_eq!(skipped.len(), 2, "{skipped:?}");
            for (reason, tag) in skipped.iter().zip(["ARCADE", "GAME"]) {
                assert!(
                    reason.starts_with(&format!("APP_STORE_{tag}_BUNDLE_ID: "))
                        && reason.contains(what)
                        && reason.contains("both are left out"),
                    "{reason:?}"
                );
            }
        }
    }
}

// --------- Both routes with a second app ---------

mod several_apps_routes {
    use super::transactions_route::{Harness, INVALID_BODY, json_body, otid};
    use super::*;
    use crate::app_store::AppStoreApp;
    use crate::constants::ENTITLEMENT_ONLINE_PLAY;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use axum::{Extension, Router};
    use std::collections::HashMap;
    use std::sync::Arc;
    use tower::ServiceExt;

    const GAME_BUNDLE: &str = "com.example.game";
    const GAME_APPLE_ID: i64 = 4_242;
    const PASS: &str = "com.example.game.pass.monthly";

    /// The harness with a second app whose one product grants online play.
    /// `None` unless DynamoDB Local is configured.
    fn harness() -> Option<Harness> {
        let mut h = Harness::new()?;
        let mut cfg = AppStoreConfig::for_tests(h.fx.root_der.clone());
        cfg.apps.push(AppStoreApp {
            bundle_id: GAME_BUNDLE.into(),
            app_apple_id: GAME_APPLE_ID,
            products: HashMap::from([(PASS.to_string(), Grant::OnlinePlay)]),
            creator_access_prefix: None,
            environments: [Environment::Production, Environment::Sandbox].into(),
        });
        h.state.app_store = Arc::new(Some(cfg));
        h.app = Router::new()
            .route("/app-store/transactions", post(transactions_handler))
            .route("/app-store/notifications", post(notifications_handler))
            .layer(Extension(h.state.clone()));
        Some(h)
    }

    fn pass_purchase(t: &str, account: &uuid::Uuid, product: &str) -> Value {
        purchase(json!({
            "bundleId": GAME_BUNDLE,
            "productId": product,
            "environment": "Production",
            "originalTransactionId": t,
            "appAccountToken": account.to_string(),
        }))
    }

    async fn notify(h: &Harness, signed_payload: &str) -> StatusCode {
        let req = Request::post("/app-store/notifications")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "signedPayload": signed_payload }).to_string(),
            ))
            .unwrap();
        h.app.clone().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn a_pass_purchase_binds_and_grants_only_online_play() {
        let Some(h) = harness() else { return };
        let id = h.user().await;
        let t = otid();
        let jws = sign_jws(&pass_purchase(&t, &id, PASS), &h.fx);
        let (status, body) = h.post(&h.token(&id).await, &jws).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let body = json_body(&body);
        assert_eq!(body["active"], true);
        assert_eq!(body["entitlement"], ENTITLEMENT_ONLINE_PLAY);
        assert_eq!(body["environment"], "Production");

        let records = h.records(&id).await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].product_id, PASS);
        assert_eq!(
            crate::publishing::derived_entitlements(&h.state, Some(id), None).await,
            vec![ENTITLEMENT_ONLINE_PLAY.to_string()]
        );

        // The first app's membership product, signed for the game's bundle,
        // is not a purchase of anything.
        let other = otid();
        let jws = sign_jws(&pass_purchase(&other, &id, PRODUCT), &h.fx);
        let (status, body) = h.post(&h.token(&id).await, &jws).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body, INVALID_BODY);
        assert_eq!(h.store.app_store_link_owner(&other).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_notification_for_the_second_app_applies_under_its_own_apple_id() {
        let Some(h) = harness() else { return };
        let id = h.user().await;
        let t = otid();
        let data = |app_apple_id: i64| {
            json!({
                "bundleId": GAME_BUNDLE,
                "appAppleId": app_apple_id,
                "environment": "Production",
                "signedTransactionInfo": sign_jws(&pass_purchase(&t, &id, PASS), &h.fx),
            })
        };

        // The first app's Apple ID does not vouch for the game's bundle.
        let wrong = notification(&h.fx, "SUBSCRIBED", data(6_738_845_556));
        assert_eq!(notify(&h, &wrong).await, StatusCode::BAD_REQUEST);
        assert!(h.records(&id).await.is_empty());

        let right = notification(&h.fx, "SUBSCRIBED", data(GAME_APPLE_ID));
        assert_eq!(notify(&h, &right).await, StatusCode::OK);
        let records = h.records(&id).await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].product_id, PASS);
        assert_eq!(h.store.app_store_link_owner(&t).await.unwrap(), Some(id));
        assert_eq!(
            crate::publishing::derived_entitlements(&h.state, Some(id), None).await,
            vec![ENTITLEMENT_ONLINE_PLAY.to_string()]
        );
    }
}

// --------- Creator subscriptions (#189) ---------

/// A product per creator: its id is the app's prefix and the creator's id.
mod creator_access_config {
    use super::*;
    use crate::app_store::AppStoreApp;
    use crate::db::AppStoreRecord;
    use std::collections::{HashMap, HashSet};
    use uuid::Uuid;

    const VIEWER: &str = "com.example.viewer";
    const PREFIX: &str = "com.example.viewer.creator.";

    fn viewer() -> AppStoreApp {
        AppStoreApp {
            bundle_id: VIEWER.into(),
            app_apple_id: 77,
            products: HashMap::new(),
            creator_access_prefix: Some(PREFIX.into()),
            environments: HashSet::from([Environment::Production, Environment::Sandbox]),
        }
    }

    fn cfg(fx: &Fixture) -> AppStoreConfig {
        let mut cfg = AppStoreConfig::for_tests(fx.root_der.clone());
        cfg.apps.push(viewer());
        cfg
    }

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// One creator has one product id: the bare, lowercase, hyphenated id.
    #[test]
    fn only_the_canonical_id_names_a_creator() {
        let app = viewer();
        let creator = Uuid::new_v4();
        let id = creator.hyphenated().to_string();
        assert_eq!(app.creator_of(&format!("{PREFIX}{id}")), Some(creator));
        for other in [
            format!("{PREFIX}{}", id.to_uppercase()),
            format!("{PREFIX}{}", creator.simple()),
            format!("{PREFIX}{{{id}}}"),
            format!("{PREFIX}urn:uuid:{id}"),
            format!("{PREFIX}{id}.2"),
            format!("com.example.other.{id}"),
            PREFIX.to_string(),
        ] {
            assert_eq!(app.creator_of(&other), None, "{other}");
            assert_eq!(app.grant_for(&other), None, "{other}");
        }
        assert_eq!(
            app.grant_for(&format!("{PREFIX}{id}")),
            Some(Grant::CreatorAccess)
        );
        // Without a prefix the app sells no creator.
        let app = AppStoreApp {
            creator_access_prefix: None,
            ..viewer()
        };
        assert_eq!(app.creator_of(&format!("{PREFIX}{id}")), None);
    }

    /// A creator subscription is an auto-renewable one: Apple signs its end.
    #[test]
    fn a_creator_subscription_decodes_with_apple_s_expiry() {
        let fx = fixture(Options::default());
        let creator = Uuid::new_v4();
        let product = format!("{PREFIX}{creator}");
        let tx = decode_transaction(
            &cfg(&fx),
            &sign_jws(
                &purchase(json!({ "bundleId": VIEWER, "productId": product })),
                &fx,
            ),
        )
        .unwrap();
        assert_eq!(tx.grant, Grant::CreatorAccess);
        assert!(tx.expires_at > Utc::now().timestamp());

        let jws = sign_jws(
            &purchase(json!({ "bundleId": VIEWER, "productId": product, "expiresDate": null })),
            &fx,
        );
        assert_eq!(
            decode_transaction(&cfg(&fx), &jws),
            Err(AppStoreError::Malformed)
        );
        // Another spelling of the creator is not a product of the app.
        let jws = sign_jws(
            &purchase(json!({
                "bundleId": VIEWER,
                "productId": format!("{PREFIX}{}", creator.to_string().to_uppercase()),
            })),
            &fx,
        );
        assert_eq!(
            decode_transaction(&cfg(&fx), &jws),
            Err(AppStoreError::UnknownProduct)
        );
    }

    /// A creator record never counts toward an entitlement.
    #[test]
    fn a_creator_record_grants_no_entitlement() {
        let fx = fixture(Options::default());
        let cfg = cfg(&fx);
        let creator = Uuid::new_v4();
        let record = AppStoreRecord {
            original_transaction_id: "1".into(),
            transaction_id: Some("1".into()),
            product_id: format!("{PREFIX}{creator}"),
            environment: Environment::Sandbox,
            purchase_at: Some(1),
            expires_at: i64::MAX,
            grace_expires_at: None,
            revoked_at: None,
            last_signed_at: 1,
            will_renew: None,
        };
        assert_eq!(cfg.grant_of(&record), Some(Grant::CreatorAccess));
        assert_eq!(cfg.creator_of(&record), Some(creator));
        let records = [record];
        for grant in [Grant::Publish, Grant::OnlinePlay] {
            assert!(!app_store_active(&cfg, grant, &records, 0));
        }
        assert!(app_store_active(&cfg, Grant::CreatorAccess, &records, 0));
    }

    #[test]
    fn the_prefix_is_read_from_the_app_s_variables() {
        let (cfg, skipped) = AppStoreConfig::parse_vars(&vars(&[
            ("APP_STORE_VIEWER_BUNDLE_ID", VIEWER),
            ("APP_STORE_VIEWER_APP_APPLE_ID", "77"),
            ("APP_STORE_VIEWER_CREATOR_ACCESS_PRODUCT_PREFIX", PREFIX),
        ]));
        assert!(skipped.is_empty(), "{skipped:?}");
        let cfg = cfg.unwrap();
        assert_eq!(cfg.apps[0].creator_access_prefix.as_deref(), Some(PREFIX));
        assert!(cfg.apps[0].products.is_empty());
    }

    #[test]
    fn an_unusable_prefix_leaves_the_app_out() {
        let long = "a".repeat(65);
        for (prefix, products) in [
            ("com.example viewer.", ""),
            ("com.example/viewer.", ""),
            (long.as_str(), ""),
            // A listed product would also be a creator product.
            ("com.example.viewer.", "com.example.viewer.membership"),
        ] {
            let (cfg, skipped) = AppStoreConfig::parse_vars(&vars(&[
                ("APP_STORE_VIEWER_BUNDLE_ID", VIEWER),
                ("APP_STORE_VIEWER_APP_APPLE_ID", "77"),
                ("APP_STORE_VIEWER_CREATOR_ACCESS_PRODUCT_PREFIX", prefix),
                ("APP_STORE_VIEWER_PUBLISH_PRODUCT_IDS", products),
            ]));
            assert!(cfg.is_none(), "{prefix}");
            assert_eq!(skipped.len(), 1, "{prefix}: {skipped:?}");
        }
    }

    /// Two apps whose creator products could share an id are both left out,
    /// and a tagged app never takes the first app's products.
    #[test]
    fn prefixes_that_clash_leave_the_apps_out() {
        let (cfg, skipped) = AppStoreConfig::parse_vars(&vars(&[
            ("APP_STORE_BUNDLE_ID", "com.arkavo.ArkavoCreator"),
            ("APP_STORE_APP_APPLE_ID", "1"),
            (
                "APP_STORE_PUBLISH_PRODUCT_IDS",
                "com.arkavo.ArkavoCreator.membership.monthly",
            ),
            ("APP_STORE_A_BUNDLE_ID", "com.example.a"),
            ("APP_STORE_A_APP_APPLE_ID", "2"),
            (
                "APP_STORE_A_CREATOR_ACCESS_PRODUCT_PREFIX",
                "com.example.c.",
            ),
            ("APP_STORE_B_BUNDLE_ID", "com.example.b"),
            ("APP_STORE_B_APP_APPLE_ID", "3"),
            (
                "APP_STORE_B_CREATOR_ACCESS_PRODUCT_PREFIX",
                "com.example.c.x",
            ),
            ("APP_STORE_C_BUNDLE_ID", "com.example.c"),
            ("APP_STORE_C_APP_APPLE_ID", "4"),
            (
                "APP_STORE_C_CREATOR_ACCESS_PRODUCT_PREFIX",
                "com.arkavo.ArkavoCreator.",
            ),
        ]));
        let cfg = cfg.unwrap();
        assert_eq!(cfg.apps.len(), 1);
        assert_eq!(cfg.apps[0].bundle_id, "com.arkavo.ArkavoCreator");
        assert_eq!(skipped.len(), 3, "{skipped:?}");
    }

    /// Identity never stores or emits the purchase attribute: the platform
    /// grants it.
    #[test]
    fn the_purchase_attribute_is_never_stored() {
        let fqn = format!(
            "{}value/{}",
            crate::constants::PURCHASE_ATTRIBUTE,
            Uuid::new_v4()
        );
        assert!(crate::constants::is_never_stored(&fqn));
        assert!(crate::constants::is_never_stored(
            &fqn.replace("arkavo.net", "Arkavo.Net")
        ));
        assert!(crate::entitlements::validate_fqns(std::slice::from_ref(&fqn)).is_err());
        let claims = crate::cwt::ArkavoUserClaims {
            account_id: Uuid::new_v4().to_string(),
            roles: vec!["user".into()],
            entitlements: vec![fqn.clone()],
            derived_entitlements: vec![],
            patreon: None,
        };
        assert!(!claims.effective_entitlements().contains(&fqn));
    }
}

mod creator_access_routes {
    use super::transactions_route::{Harness, INVALID_BODY, OTHER_ACCOUNT_BODY, json_body};
    use super::*;
    use crate::app_store::AppStoreApp;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::{get, post};
    use axum::{Extension, Router};
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use tower::ServiceExt;
    use uuid::Uuid;

    const VIEWER: &str = "com.example.viewer";
    const VIEWER_APPLE_ID: i64 = 7_777;
    const PREFIX: &str = "com.example.viewer.creator.";
    const PLATFORM: &str = "platform-test";
    const DAY_MS: i64 = 86_400_000;

    /// The harness with a viewer app selling creator subscriptions, the
    /// creator-access routes, and `PLATFORM` on `ENTITY_CLIENT_IDS`. `None`
    /// unless DynamoDB Local is configured.
    fn harness() -> Option<Harness> {
        let mut h = Harness::new()?;
        let mut cfg = AppStoreConfig::for_tests(h.fx.root_der.clone());
        cfg.apps.push(AppStoreApp {
            bundle_id: VIEWER.into(),
            app_apple_id: VIEWER_APPLE_ID,
            products: HashMap::new(),
            creator_access_prefix: Some(PREFIX.into()),
            environments: HashSet::from([Environment::Production, Environment::Sandbox]),
        });
        h.state.app_store = Arc::new(Some(cfg));
        h.state.entity_client_ids = Arc::new(vec![PLATFORM.to_string()]);
        h.app = Router::new()
            .route("/app-store/transactions", post(transactions_handler))
            .route("/app-store/notifications", post(notifications_handler))
            .route(
                "/creator-access/purchases",
                get(crate::creator_access::own_purchases_handler),
            )
            .route(
                "/accounts/:buyer/purchases/:creator",
                get(crate::creator_access::purchase_lookup_handler),
            )
            .layer(Extension(h.state.clone()));
        Some(h)
    }

    fn service_token(h: &Harness, client: &str) -> String {
        let claims =
            crate::cwt::ArkavoClaims::auth(&h.state.issuer, &format!("client:{client}"), 1, None)
                .with_arkavo_roles(vec!["service-account".into()]);
        crate::cwt::encode_for_header(
            &crate::cwt::mint(&claims, &h.state.cwt_signing_key, &h.state.cwt_kid).unwrap(),
        )
    }

    async fn send(h: &Harness, req: Request<Body>) -> (StatusCode, String) {
        let resp = h.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn lookup(h: &Harness, token: Option<&str>, buyer: &Uuid, creator: &Uuid) -> StatusCode {
        lookup_raw(h, token, &buyer.to_string(), &creator.to_string())
            .await
            .0
    }

    async fn lookup_raw(
        h: &Harness,
        token: Option<&str>,
        buyer: &str,
        creator: &str,
    ) -> (StatusCode, String) {
        let mut req = Request::get(format!("/accounts/{buyer}/purchases/{creator}"));
        if let Some(t) = token {
            req = req.header("X-Auth-Token", t);
        }
        send(h, req.body(Body::empty()).unwrap()).await
    }

    async fn own(h: &Harness, buyer: &Uuid) -> Value {
        let (status, body) = send(
            h,
            Request::get("/creator-access/purchases")
                .header("X-Auth-Token", h.token(buyer).await)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        json_body(&body)
    }

    fn new_tid() -> String {
        (Uuid::new_v4().as_u128() % 10_000_000_000_000_000).to_string()
    }

    /// A first-period transaction of `buyer`'s subscription to `creator`,
    /// bought a day ago and running a month.
    fn subscription(buyer: &Uuid, creator: &Uuid) -> Value {
        let tid = new_tid();
        let bought = now_ms() - DAY_MS;
        purchase(json!({
            "bundleId": VIEWER,
            "productId": format!("{PREFIX}{creator}"),
            "transactionId": tid,
            "originalTransactionId": tid,
            "appAccountToken": buyer.to_string(),
            "purchaseDate": bought,
            "expiresDate": bought + 30 * DAY_MS,
            "signedDate": now_ms() - 60_000,
        }))
    }

    /// The next billing period of `tx`, signed at `signed_ms`.
    fn renewed(tx: &Value, signed_ms: i64) -> Value {
        let mut next = tx.clone();
        let start = tx["expiresDate"].as_i64().unwrap();
        next["transactionId"] = json!(new_tid());
        next["purchaseDate"] = json!(start);
        next["expiresDate"] = json!(start + 30 * DAY_MS);
        next["signedDate"] = json!(signed_ms);
        next
    }

    fn notice(h: &Harness, notification_type: &str, tx: &Value, renewal: Option<Value>) -> String {
        let mut data = json!({
            "bundleId": VIEWER,
            "appAppleId": VIEWER_APPLE_ID,
            "environment": tx["environment"],
            "signedTransactionInfo": sign_jws(tx, &h.fx),
        });
        if let Some(renewal) = renewal {
            data["signedRenewalInfo"] = json!(super::renewal(&h.fx, renewal));
        }
        notification(&h.fx, notification_type, data)
    }

    async fn notify(h: &Harness, signed_payload: &str) -> StatusCode {
        send(
            h,
            Request::post("/app-store/notifications")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "signedPayload": signed_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .0
    }

    async fn expires_at(h: &Harness, buyer: &Uuid, creator: &Uuid) -> Option<i64> {
        let (status, body) = lookup_raw(
            h,
            Some(&service_token(h, PLATFORM)),
            &buyer.to_string(),
            &creator.to_string(),
        )
        .await;
        match status {
            StatusCode::OK => json_body(&body)["expires_at"].as_i64(),
            StatusCode::NOT_FOUND => None,
            other => panic!("lookup answered {other}: {body}"),
        }
    }

    /// Covers: the post, the platform's lookup and the buyer's own read.
    #[tokio::test]
    async fn a_subscription_gives_access_to_its_creator() {
        let Some(h) = harness() else { return };
        let (buyer, creator, other) = (h.user().await, h.user().await, h.user().await);
        let tx = subscription(&buyer, &creator);
        let ends = tx["expiresDate"].as_i64().unwrap() / 1000;

        let (status, body) = h.post(&h.token(&buyer).await, &sign_jws(&tx, &h.fx)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            json_body(&body),
            json!({
                "active": true,
                "expires_at": ends,
                "environment": "Sandbox",
                "creator": creator.to_string(),
            })
        );

        assert_eq!(expires_at(&h, &buyer, &creator).await, Some(ends));
        // Not another creator, and not the other way round.
        assert_eq!(expires_at(&h, &buyer, &other).await, None);
        assert_eq!(expires_at(&h, &creator, &buyer).await, None);

        assert_eq!(
            own(&h, &buyer).await,
            json!({ "purchases": [{
                "creator": creator.to_string(),
                "expires_at": ends,
                "active": true,
                "will_renew": null,
                "creator_live": true,
            }]})
        );
        assert_eq!(own(&h, &creator).await, json!({ "purchases": [] }));

        // It grants the buyer no entitlement.
        let state = h.store.get_publishing_state(&buyer).await.unwrap().unwrap();
        let cfg = h.state.app_store.as_ref().as_ref().unwrap();
        let now = Utc::now().timestamp();
        assert!(!app_store_active(
            cfg,
            Grant::Publish,
            &state.app_store,
            now
        ));
        assert!(!app_store_active(
            cfg,
            Grant::OnlinePlay,
            &state.app_store,
            now
        ));
    }

    /// Renewal, grace, lapse and refund all arrive through Apple's
    /// notifications, as for the membership.
    #[tokio::test]
    async fn the_access_follows_apple_s_notifications() {
        let Some(h) = harness() else { return };
        let (buyer, creator) = (h.user().await, h.user().await);
        let first = subscription(&buyer, &creator);

        // A notification alone records the subscription.
        assert_eq!(
            notify(&h, &notice(&h, "SUBSCRIBED", &first, None)).await,
            StatusCode::OK
        );
        assert_eq!(
            expires_at(&h, &buyer, &creator).await,
            Some(first["expiresDate"].as_i64().unwrap() / 1000)
        );

        // A renewal extends it.
        let second = renewed(&first, now_ms() - 30_000);
        assert_eq!(
            notify(&h, &notice(&h, "DID_RENEW", &second, None)).await,
            StatusCode::OK
        );
        assert_eq!(
            expires_at(&h, &buyer, &creator).await,
            Some(second["expiresDate"].as_i64().unwrap() / 1000)
        );

        // A refund takes it away, and the own read leaves the creator out.
        let mut refunded = second.clone();
        refunded["signedDate"] = json!(now_ms() - 20_000);
        refunded["revocationDate"] = json!(now_ms() - 20_000);
        assert_eq!(
            notify(&h, &notice(&h, "REFUND", &refunded, None)).await,
            StatusCode::OK
        );
        assert_eq!(expires_at(&h, &buyer, &creator).await, None);
        assert_eq!(own(&h, &buyer).await, json!({ "purchases": [] }));

        // A lapsed period in billing-retry grace still gives access until
        // the grace ends.
        let (buyer2, creator2) = (h.user().await, h.user().await);
        let mut lapsed = subscription(&buyer2, &creator2);
        lapsed["purchaseDate"] = json!(now_ms() - 31 * DAY_MS);
        lapsed["expiresDate"] = json!(now_ms() - DAY_MS);
        let grace_ms = now_ms() + 6 * DAY_MS;
        assert_eq!(
            notify(
                &h,
                &notice(
                    &h,
                    "DID_FAIL_TO_RENEW",
                    &lapsed,
                    Some(json!({
                        "originalTransactionId": lapsed["originalTransactionId"],
                        "gracePeriodExpiresDate": grace_ms,
                    })),
                ),
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            expires_at(&h, &buyer2, &creator2).await,
            Some(grace_ms / 1000)
        );
        // Renewal info without a grace ends it: the creator stays listed,
        // lapsed.
        let mut expired = lapsed.clone();
        expired["signedDate"] = json!(now_ms());
        assert_eq!(
            notify(
                &h,
                &notice(
                    &h,
                    "EXPIRED",
                    &expired,
                    Some(json!({ "originalTransactionId": lapsed["originalTransactionId"] })),
                ),
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(expires_at(&h, &buyer2, &creator2).await, None);
        assert_eq!(
            own(&h, &buyer2).await,
            json!({ "purchases": [{
                "creator": creator2.to_string(),
                "expires_at": lapsed["expiresDate"].as_i64().unwrap() / 1000,
                "active": false,
                "will_renew": null,
                "creator_live": true,
            }]})
        );
    }

    /// The buyer's list says whether each subscription renews, from the
    /// last notification's renewal info; the app's own post keeps it.
    #[tokio::test]
    async fn will_renew_follows_the_renewal_info() {
        let Some(h) = harness() else { return };
        let (buyer, creator) = (h.user().await, h.user().await);
        let tx = subscription(&buyer, &creator);
        let (status, body) = h.post(&h.token(&buyer).await, &sign_jws(&tx, &h.fx)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let will_renew = |listed: Value| listed["purchases"][0]["will_renew"].clone();
        assert_eq!(will_renew(own(&h, &buyer).await), Value::Null);

        // The buyer turns auto-renew off.
        let mut off = tx.clone();
        off["signedDate"] = json!(now_ms() - 30_000);
        let original = tx["originalTransactionId"].clone();
        assert_eq!(
            notify(
                &h,
                &notice(
                    &h,
                    "DID_CHANGE_RENEWAL_STATUS",
                    &off,
                    Some(json!({ "originalTransactionId": original, "autoRenewStatus": 0 })),
                ),
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(will_renew(own(&h, &buyer).await), json!(false));

        // The app posts the transaction again, with no renewal info.
        let mut again = tx.clone();
        again["signedDate"] = json!(now_ms() - 20_000);
        let (status, body) = h
            .post(&h.token(&buyer).await, &sign_jws(&again, &h.fx))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(will_renew(own(&h, &buyer).await), json!(false));

        // And back on.
        let mut on = tx.clone();
        on["signedDate"] = json!(now_ms() - 10_000);
        assert_eq!(
            notify(
                &h,
                &notice(
                    &h,
                    "DID_CHANGE_RENEWAL_STATUS",
                    &on,
                    Some(json!({ "originalTransactionId": original, "autoRenewStatus": 1 })),
                ),
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(will_renew(own(&h, &buyer).await), json!(true));
    }

    /// A notification signed before what is stored is refused whole, its
    /// renewal info included, as for the grace: `will_renew` is left as it
    /// was until a newer notification says.
    #[tokio::test]
    async fn a_stale_notification_leaves_will_renew() {
        let Some(h) = harness() else { return };
        let (buyer, creator) = (h.user().await, h.user().await);
        let mut tx = subscription(&buyer, &creator);
        tx["signedDate"] = json!(now_ms() - 10_000);
        let (status, body) = h.post(&h.token(&buyer).await, &sign_jws(&tx, &h.fx)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let mut older = tx.clone();
        older["signedDate"] = json!(now_ms() - 30_000);
        let original = tx["originalTransactionId"].clone();
        assert_eq!(
            notify(
                &h,
                &notice(
                    &h,
                    "DID_CHANGE_RENEWAL_STATUS",
                    &older,
                    Some(json!({ "originalTransactionId": original, "autoRenewStatus": 0 })),
                ),
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            own(&h, &buyer).await["purchases"][0]["will_renew"],
            Value::Null
        );
    }

    /// Two Arkavo accounts on one Apple Account: the subscription follows the
    /// account the newest period names, once the old one's has lapsed.
    #[tokio::test]
    async fn a_resubscription_moves_to_the_account_it_names() {
        let Some(h) = harness() else { return };
        let (first, second, creator) = (h.user().await, h.user().await, h.user().await);
        let mut old = subscription(&first, &creator);
        old["environment"] = json!("Production");
        old["purchaseDate"] = json!(now_ms() - 60 * DAY_MS);
        old["expiresDate"] = json!(now_ms() - 30 * DAY_MS);
        old["signedDate"] = json!(now_ms() - 30 * DAY_MS);
        let (status, body) = h.post(&h.token(&first).await, &sign_jws(&old, &h.fx)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json_body(&body)["active"], false);

        // The second account can't claim the first one's period.
        let (status, body) = h
            .post(&h.token(&second).await, &sign_jws(&old, &h.fx))
            .await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::FORBIDDEN, OTHER_ACCOUNT_BODY)
        );

        // Its own resubscription, on the same subscription, is its own.
        let mut again = old.clone();
        again["transactionId"] = json!(new_tid());
        again["appAccountToken"] = json!(second.to_string());
        again["purchaseDate"] = json!(now_ms() - DAY_MS);
        again["expiresDate"] = json!(now_ms() + 29 * DAY_MS);
        again["signedDate"] = json!(now_ms() - 60_000);
        let (status, body) = h
            .post(&h.token(&second).await, &sign_jws(&again, &h.fx))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json_body(&body)["active"], true);
        assert!(expires_at(&h, &second, &creator).await.is_some());
        assert_eq!(expires_at(&h, &first, &creator).await, None);
    }

    #[tokio::test]
    async fn a_product_that_names_no_creator_is_refused() {
        let Some(h) = harness() else { return };
        let (buyer, creator) = (h.user().await, h.user().await);
        let mut tx = subscription(&buyer, &creator);
        tx["productId"] = json!(format!("{PREFIX}{}", creator.to_string().to_uppercase()));
        let (status, body) = h.post(&h.token(&buyer).await, &sign_jws(&tx, &h.fx)).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::UNPROCESSABLE_ENTITY, INVALID_BODY)
        );
    }

    /// 200 is the only yes and 404 the only no; 401 and 403 are the
    /// caller's credentials, 400 a malformed id.
    #[tokio::test]
    async fn the_lookup_answers_only_its_clients() {
        let Some(h) = harness() else { return };
        let (buyer, creator) = (h.user().await, h.user().await);
        let (status, body) = h
            .post(
                &h.token(&buyer).await,
                &sign_jws(&subscription(&buyer, &creator), &h.fx),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        assert_eq!(
            lookup(&h, None, &buyer, &creator).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            lookup(&h, Some(&h.token(&buyer).await), &buyer, &creator).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            lookup(
                &h,
                Some(&service_token(&h, "someone-else")),
                &buyer,
                &creator
            )
            .await,
            StatusCode::FORBIDDEN
        );
        let platform = service_token(&h, PLATFORM);
        assert_eq!(
            lookup_raw(&h, Some(&platform), "nope", &creator.to_string())
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            lookup(&h, Some(&platform), &buyer, &creator).await,
            StatusCode::OK
        );
        assert_eq!(
            lookup(&h, Some(&platform), &buyer, &buyer).await,
            StatusCode::NOT_FOUND
        );
    }

    /// A deleted creator's subscribers get nothing (and the own read says
    /// why), and a deleted buyer holds nothing.
    #[tokio::test]
    async fn deletion_ends_the_access() {
        let Some(h) = harness() else { return };
        let (buyer, creator) = (h.user().await, h.user().await);
        let tx = subscription(&buyer, &creator);
        h.post(&h.token(&buyer).await, &sign_jws(&tx, &h.fx)).await;
        assert!(expires_at(&h, &buyer, &creator).await.is_some());

        h.store
            .tombstone_account(&creator, &format!("{creator}.test"), None, 1_700_000_000)
            .await
            .unwrap();
        assert_eq!(expires_at(&h, &buyer, &creator).await, None);
        let listed = own(&h, &buyer).await;
        assert_eq!(listed["purchases"][0]["creator_live"], false);
        assert_eq!(listed["purchases"][0]["active"], true);

        let (buyer2, creator2) = (h.user().await, h.user().await);
        h.post(
            &h.token(&buyer2).await,
            &sign_jws(&subscription(&buyer2, &creator2), &h.fx),
        )
        .await;
        h.store
            .tombstone_account(&buyer2, &format!("{buyer2}.test"), None, 1_700_000_000)
            .await
            .unwrap();
        assert_eq!(expires_at(&h, &buyer2, &creator2).await, None);
    }
}
