//! The ML-DSA-87 token key in AWS KMS (#208).
//!
//! KMS holds the private key; identity never sees it. Each signature is made
//! in `EXTERNAL_MU` mode: identity computes μ (FIPS 204 Algorithm 7, line 6)
//! over the COSE `Sig_structure` and KMS signs those 64 bytes with
//! `ML_DSA_SHAKE_256`. That keeps every request at 64 bytes (KMS's `RAW` mode
//! caps a message at 4,096, and a person token's `Sig_structure` is larger)
//! and signs exactly what pure ML-DSA-87 with an empty context signs, so a
//! verifier needs nothing but the public key.
//!
//! - μ = SHAKE256(SHAKE256(pk, 64) ‖ 0x00 ‖ 0x00 ‖ M, 64): `pk` is the raw
//!   2,592-byte public key (from `GetPublicKey`'s SPKI), the two zero bytes
//!   are the pure-mode domain separator and the empty context's length.
//! - **Every signature KMS returns is verified here** under the public key
//!   before it is used; one that does not verify is
//!   [`SignError::BadSignature`] and never reaches a token.
//! - The key policy grants identity `kms:Sign` (only `ML_DSA_SHAKE_256` with
//!   `EXTERNAL_MU`) and `kms:GetPublicKey`, nothing else; the key is named by
//!   its ARN, never an alias.
//! - [`MlDsa87KmsSigner::self_test`] signs [`SELF_TEST_MESSAGE`], a fixed,
//!   labelled text that is no COSE structure, so its signature can never pass
//!   as a token's or an attestation's.

use crate::signer::{
    AsyncCoseSigner, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, SignError, SignFuture,
    akp_thumbprint, mldsa87_verifies,
};
use coset::iana;
use log::error;
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// The DER prefix of an ML-DSA-87 SubjectPublicKeyInfo (RFC 9881): the
/// algorithm `id-ml-dsa-87` (2.16.840.1.101.3.4.3.19) with no parameters,
/// then a BIT STRING of the 2,592-byte key. The key follows it, and nothing
/// else.
pub const ML_DSA_87_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];

/// What the self-test signs. Text, so it starts `0x61` and is no CBOR array
/// or tag: never a `Sig_structure`, a CWT or a COSE_Sign1.
pub const SELF_TEST_MESSAGE: &[u8] =
    b"arkavo-token-signer-self-test-v1\nThis signature authorizes nothing.\n";

/// The raw public key from an ML-DSA-87 SubjectPublicKeyInfo (KMS
/// `GetPublicKey`). Anything but exactly that prefix and 2,592 bytes is
/// refused.
pub fn public_key_from_spki(der: &[u8]) -> Result<Vec<u8>, String> {
    match der.strip_prefix(&ML_DSA_87_SPKI_PREFIX[..]) {
        Some(key) if key.len() == ML_DSA_87_PUBLIC_KEY_BYTES => Ok(key.to_vec()),
        _ => Err("the public key is not an ML-DSA-87 SubjectPublicKeyInfo".to_string()),
    }
}

/// `tr` = SHAKE256(pk, 64) (FIPS 204 Algorithm 7, line 6).
fn public_key_hash(public_key: &[u8]) -> [u8; 64] {
    let mut tr = [0u8; 64];
    let mut h = Shake256::default();
    h.update(public_key);
    h.finalize_xof().read(&mut tr);
    tr
}

/// μ of `message` for pure ML-DSA with an empty context, given `tr`.
fn mu_from_hash(tr: &[u8; 64], message: &[u8]) -> [u8; 64] {
    let mut mu = [0u8; 64];
    let mut h = Shake256::default();
    h.update(tr);
    // M' = 0x00 (pure, not HashML-DSA) ‖ |ctx| = 0 ‖ ctx (empty) ‖ M.
    h.update(&[0x00, 0x00]);
    h.update(message);
    h.finalize_xof().read(&mut mu);
    mu
}

/// μ of `message` under `public_key`: what KMS signs in `EXTERNAL_MU` mode.
pub fn external_mu(public_key: &[u8], message: &[u8]) -> [u8; 64] {
    mu_from_hash(&public_key_hash(public_key), message)
}

/// What signs a μ: KMS in production, a local key in tests.
pub trait MuSigner: Send + Sync {
    fn sign_mu<'a>(&'a self, mu: &'a [u8; 64]) -> SignFuture<'a>;
}

/// KMS `Sign` with `MessageType::ExternalMu` and `ML_DSA_SHAKE_256`.
pub struct KmsMu {
    client: aws_sdk_kms::Client,
    key_arn: String,
}

impl MuSigner for KmsMu {
    fn sign_mu<'a>(&'a self, mu: &'a [u8; 64]) -> SignFuture<'a> {
        Box::pin(async move {
            let out = self
                .client
                .sign()
                .key_id(&self.key_arn)
                .message(aws_sdk_kms::primitives::Blob::new(mu.to_vec()))
                .message_type(aws_sdk_kms::types::MessageType::ExternalMu)
                .signing_algorithm(aws_sdk_kms::types::SigningAlgorithmSpec::MlDsaShake256)
                .send()
                .await
                .map_err(|e| {
                    error!(
                        target: crate::token_signer::LOG_TARGET,
                        "ML-DSA-87 KMS sign failed: {}",
                        kms_failure("Sign", &e)
                    );
                    log::debug!(
                        "ML-DSA-87 KMS sign failed: {}",
                        aws_sdk_kms::error::DisplayErrorContext(&e)
                    );
                    SignError::Unavailable
                })?;
            out.signature()
                .map(|b| b.as_ref().to_vec())
                .ok_or(SignError::Unavailable)
        })
    }
}

/// A KMS call's failure as a log line may carry it: the call, a short class
/// and the AWS error code. Never the error's own text, which names the
/// caller's role, the account and the key ARN (that goes to a debug line).
pub fn kms_failure<E, R>(call: &str, e: &aws_sdk_kms::error::SdkError<E, R>) -> String
where
    E: aws_sdk_kms::error::ProvideErrorMetadata,
{
    use aws_sdk_kms::error::{ProvideErrorMetadata, SdkError};
    let class = match e {
        SdkError::TimeoutError(_) => "timeout",
        SdkError::DispatchFailure(d) if d.is_timeout() => "timeout",
        SdkError::DispatchFailure(_) => "unreachable",
        SdkError::ResponseError(_) => "unreadable response",
        SdkError::ConstructionFailure(_) => "request not built",
        SdkError::ServiceError(_) => match e.code() {
            Some("AccessDeniedException") => "access denied",
            Some("NotFoundException") => "not found",
            Some("DisabledException" | "KMSInvalidStateException") => "key disabled",
            Some("InvalidArnException") => "invalid key ARN",
            Some("InvalidKeyUsageException" | "UnsupportedOperationException") => "wrong key spec",
            Some("ThrottlingException") => "throttled",
            Some(
                "KeyUnavailableException" | "DependencyTimeoutException" | "KMSInternalException",
            ) => "KMS unavailable",
            _ => "refused",
        },
        _ => "failed",
    };
    // An error code is an identifier; anything else is left out.
    let code = e.code().filter(|c| is_identifier(c));
    match code {
        Some(code) => format!("{call}: {class} ({code})"),
        None => format!("{call}: {class}"),
    }
}

/// Whether KMS's text `s` is a bare identifier (an error code, a key spec):
/// 1 to 64 ASCII letters, digits and `_`. Only such text goes in a log line.
fn is_identifier(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// KMS's name for a key's spec or usage, if it is an identifier.
fn named(s: Option<&str>) -> &str {
    s.filter(|s| is_identifier(s)).unwrap_or("another type")
}

/// The token signer whose private key is in KMS.
pub struct MlDsa87KmsSigner {
    mu_signer: Box<dyn MuSigner>,
    public_key: Vec<u8>,
    tr: [u8; 64],
    kid: Vec<u8>,
}

impl MlDsa87KmsSigner {
    /// Read the key's public half (`GetPublicKey`) and check that it is an
    /// ML-DSA-87 signing key that allows `ML_DSA_SHAKE_256`. `key_arn` is the
    /// key's ARN.
    pub async fn connect(client: aws_sdk_kms::Client, key_arn: &str) -> Result<Self, String> {
        if !key_arn.starts_with("arn:") || !key_arn.contains(":key/") {
            return Err("the KMS key must be named by its key ARN, not an alias".to_string());
        }
        let out = client
            .get_public_key()
            .key_id(key_arn)
            .send()
            .await
            .map_err(|e| {
                log::debug!(
                    "ML-DSA-87 KMS GetPublicKey failed: {}",
                    aws_sdk_kms::error::DisplayErrorContext(&e)
                );
                kms_failure("GetPublicKey", &e)
            })?;
        let mu_signer = Box::new(KmsMu {
            client,
            key_arn: key_arn.to_string(),
        });
        Self::from_public_key_output(&out, mu_signer)
    }

    /// The signer `GetPublicKey`'s answer describes, once it is an ML-DSA-87
    /// signing key that allows `ML_DSA_SHAKE_256`, its μ signed by
    /// `mu_signer`.
    pub fn from_public_key_output(
        out: &aws_sdk_kms::operation::get_public_key::GetPublicKeyOutput,
        mu_signer: Box<dyn MuSigner>,
    ) -> Result<Self, String> {
        use aws_sdk_kms::types::{KeySpec, KeyUsageType, SigningAlgorithmSpec};
        if out.key_spec() != Some(&KeySpec::MlDsa87) {
            return Err(format!(
                "the KMS key is {}, not ML_DSA_87",
                named(out.key_spec().map(|k| k.as_str()))
            ));
        }
        if out.key_usage() != Some(&KeyUsageType::SignVerify) {
            return Err(format!(
                "the KMS key's usage is {}, not SIGN_VERIFY",
                named(out.key_usage().map(|k| k.as_str()))
            ));
        }
        if !out
            .signing_algorithms()
            .contains(&SigningAlgorithmSpec::MlDsaShake256)
        {
            return Err("the KMS key does not allow ML_DSA_SHAKE_256".to_string());
        }
        let der = out
            .public_key()
            .ok_or_else(|| "GetPublicKey returned no public key".to_string())?;
        let public_key = public_key_from_spki(der.as_ref())?;
        Self::with_mu_signer(public_key, mu_signer)
    }

    /// A signer over `public_key` whose μ is signed by `mu_signer`.
    pub fn with_mu_signer(
        public_key: Vec<u8>,
        mu_signer: Box<dyn MuSigner>,
    ) -> Result<Self, String> {
        if public_key.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
            return Err("an ML-DSA-87 public key is 2,592 bytes".to_string());
        }
        Ok(Self {
            tr: public_key_hash(&public_key),
            kid: akp_thumbprint(&public_key),
            public_key,
            mu_signer,
        })
    }

    /// The raw 2,592-byte public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// RFC 7638 thumbprint of the key's AKP JWK, raw 32 bytes.
    pub fn kid(&self) -> &[u8] {
        &self.kid
    }

    /// Sign [`SELF_TEST_MESSAGE`] and verify the result; how long it took.
    pub async fn self_test(&self) -> Result<std::time::Duration, SignError> {
        let started = std::time::Instant::now();
        self.sign_verified(SELF_TEST_MESSAGE).await?;
        Ok(started.elapsed())
    }

    async fn sign_verified(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let mu = mu_from_hash(&self.tr, message);
        let signature = self.mu_signer.sign_mu(&mu).await?;
        if signature.len() != ML_DSA_87_SIGNATURE_BYTES
            || !mldsa87_verifies(&self.public_key, message, &signature)
        {
            error!(
                target: crate::token_signer::LOG_TARGET,
                "ML-DSA-87 KMS signature does not verify under the key's public half"
            );
            return Err(SignError::BadSignature);
        }
        Ok(signature)
    }
}

impl AsyncCoseSigner for MlDsa87KmsSigner {
    fn algorithm(&self) -> iana::Algorithm {
        iana::Algorithm::ML_DSA_87
    }

    fn sign<'a>(&'a self, to_sign: &'a [u8]) -> SignFuture<'a> {
        Box::pin(self.sign_verified(to_sign))
    }
}

/// A stand-in for KMS: signs μ with an in-process ML-DSA-87 key through
/// AWS-LC's external-μ path (`EVP_PKEY_sign` on an ML-DSA key takes μ), as
/// KMS does. Tests only.
#[cfg(test)]
pub(crate) struct LocalMu {
    seed: [u8; 32],
}

#[cfg(test)]
impl LocalMu {
    /// The stand-in and the public key its seed gives.
    pub(crate) fn generate() -> (Self, Vec<u8>) {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).unwrap();
        let public_key = crate::signer::MlDsa87Key::from_seed(&seed)
            .unwrap()
            .public_key()
            .to_vec();
        (Self { seed }, public_key)
    }
}

#[cfg(test)]
impl MuSigner for LocalMu {
    fn sign_mu<'a>(&'a self, mu: &'a [u8; 64]) -> SignFuture<'a> {
        use aws_lc_sys::{
            EVP_PKEY_CTX_free, EVP_PKEY_CTX_new, EVP_PKEY_free, EVP_PKEY_pqdsa_new_raw_private_key,
            EVP_PKEY_sign, EVP_PKEY_sign_init, NID_MLDSA87,
        };
        let mut signature = vec![0u8; ML_DSA_87_SIGNATURE_BYTES];
        let mut len = signature.len();
        // SAFETY: every pointer is checked before use and freed once; the
        // buffers outlive the calls and `len` holds the output capacity.
        let ok = unsafe {
            let pkey = EVP_PKEY_pqdsa_new_raw_private_key(
                NID_MLDSA87,
                self.seed.as_ptr(),
                self.seed.len(),
            );
            assert!(!pkey.is_null(), "raw ML-DSA-87 key");
            let ctx = EVP_PKEY_CTX_new(pkey, std::ptr::null_mut());
            assert!(!ctx.is_null(), "pkey ctx");
            let ok = EVP_PKEY_sign_init(ctx) == 1
                && EVP_PKEY_sign(ctx, signature.as_mut_ptr(), &mut len, mu.as_ptr(), mu.len()) == 1;
            EVP_PKEY_CTX_free(ctx);
            EVP_PKEY_free(pkey);
            ok
        };
        Box::pin(async move {
            if ok && len == ML_DSA_87_SIGNATURE_BYTES {
                Ok(signature)
            } else {
                Err(SignError::Unavailable)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_refused_get_public_key_says_access_denied_and_nothing_of_the_account() {
        // A stand-in KMS that refuses every call, naming the caller's role,
        // the account and the key in its message, as KMS does.
        let kms = axum::Router::new().fallback(|| async {
            (
                axum::http::StatusCode::BAD_REQUEST,
                [
                    ("content-type", "application/x-amz-json-1.1"),
                    ("x-amzn-errortype", "AccessDeniedException"),
                ],
                r#"{"__type":"AccessDeniedException","message":"User: arn:aws:sts::111122223333:assumed-role/identity/session is not authorized to perform kms:GetPublicKey on resource arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000000"}"#,
            )
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, kms).await });
        let config = aws_sdk_kms::Config::builder()
            .behavior_version(aws_sdk_kms::config::BehaviorVersion::latest())
            .region(aws_sdk_kms::config::Region::new("us-east-1"))
            .endpoint_url(format!("http://{addr}"))
            .credentials_provider(aws_sdk_kms::config::Credentials::new(
                "local", "local", None, None, "test",
            ))
            .retry_config(aws_sdk_kms::config::retry::RetryConfig::disabled())
            .build();
        let err = MlDsa87KmsSigner::connect(
            aws_sdk_kms::Client::from_conf(config),
            "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000000",
        )
        .await
        .err()
        .expect("refused");
        assert_eq!(err, "GetPublicKey: access denied (AccessDeniedException)");
    }

    #[test]
    fn a_kms_failure_logs_its_class_and_code_never_the_account() {
        use aws_sdk_kms::error::{ErrorMetadata, SdkError};
        use aws_sdk_kms::operation::get_public_key::GetPublicKeyError;
        let refusal = |code: &str| {
            let meta = ErrorMetadata::builder()
                .code(code)
                .message(
                    "User: arn:aws:sts::111122223333:assumed-role/identity/session is not \
                     authorized to perform kms:GetPublicKey on arn:aws:kms:us-east-1:\
                     111122223333:key/00000000-0000-0000-0000-000000000000",
                )
                .build();
            SdkError::<GetPublicKeyError, ()>::service_error(GetPublicKeyError::generic(meta), ())
        };
        for (code, want) in [
            (
                "AccessDeniedException",
                "GetPublicKey: access denied (AccessDeniedException)",
            ),
            (
                "NotFoundException",
                "GetPublicKey: not found (NotFoundException)",
            ),
            (
                "DisabledException",
                "GetPublicKey: key disabled (DisabledException)",
            ),
            (
                "KMSInternalException",
                "GetPublicKey: KMS unavailable (KMSInternalException)",
            ),
            ("SomethingNew", "GetPublicKey: refused (SomethingNew)"),
            ("not a code: arn:aws:iam::1", "GetPublicKey: refused"),
            ("", "GetPublicKey: refused"),
            (&"A".repeat(65), "GetPublicKey: refused"),
        ] {
            let line = kms_failure("GetPublicKey", &refusal(code));
            assert_eq!(line, want);
            assert!(
                !line.contains("arn:") && !line.contains("111122223333"),
                "{line}"
            );
        }
        let long = "A".repeat(64);
        assert_eq!(
            kms_failure("GetPublicKey", &refusal(&long)),
            format!("GetPublicKey: refused ({long})")
        );
        assert_eq!(named(Some("ML_DSA_65")), "ML_DSA_65");
        assert_eq!(named(Some("ML-DSA 65; arn:aws")), "another type");
        assert_eq!(named(None), "another type");
        let slow = SdkError::<GetPublicKeyError, ()>::timeout_error("deadline");
        assert_eq!(kms_failure("Sign", &slow), "Sign: timeout");
    }

    fn signer() -> MlDsa87KmsSigner {
        let (mu, public_key) = LocalMu::generate();
        MlDsa87KmsSigner::with_mu_signer(public_key, Box::new(mu)).unwrap()
    }

    #[tokio::test]
    async fn a_signature_over_external_mu_verifies_as_pure_ml_dsa_87() {
        // The stand-in signs only μ; the signature verifying over the
        // message itself proves μ is computed as FIPS 204 does.
        let s = signer();
        let message = b"any Sig_structure";
        let sig = s.sign(message).await.unwrap();
        assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_BYTES);
        assert!(mldsa87_verifies(s.public_key(), message, &sig));
        assert!(!mldsa87_verifies(s.public_key(), b"another message", &sig));
    }

    #[tokio::test]
    async fn a_signature_that_does_not_verify_is_never_returned() {
        // The KMS key and the public key identity holds disagree.
        let (mu, _) = LocalMu::generate();
        let (_, other_public_key) = LocalMu::generate();
        let s = MlDsa87KmsSigner::with_mu_signer(other_public_key, Box::new(mu)).unwrap();
        assert_eq!(s.sign(b"m").await, Err(SignError::BadSignature));
        assert_eq!(s.self_test().await, Err(SignError::BadSignature));
    }

    #[tokio::test]
    async fn the_self_test_signs_and_verifies() {
        assert!(signer().self_test().await.is_ok());
        assert_eq!(
            SELF_TEST_MESSAGE[0], 0x61,
            "text, never a CBOR array or tag"
        );
    }

    #[test]
    fn the_spki_of_an_ml_dsa_87_key_gives_its_raw_key_and_nothing_else() {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
        // AWS-LC's own encoder, independent of the prefix here.
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let der = pair.public_key().as_der().unwrap();
        let raw = public_key_from_spki(der.as_ref()).unwrap();
        assert_eq!(raw, pair.public_key().as_ref());

        let mut longer = der.as_ref().to_vec();
        longer.push(0);
        assert!(public_key_from_spki(&longer).is_err());
        assert!(public_key_from_spki(&der.as_ref()[..der.as_ref().len() - 1]).is_err());
        let mut other_oid = der.as_ref().to_vec();
        other_oid[16] = 0x12; // id-ml-dsa-65
        assert!(public_key_from_spki(&other_oid).is_err());
    }

    #[tokio::test]
    async fn a_token_signed_through_kms_verifies_under_the_key_set() {
        let s = signer();
        let key = crate::keys::VerifyKey::ml_dsa_87(s.public_key().to_vec()).unwrap();
        let set = crate::keys::KeySet::with_current(key, s.kid().to_vec());
        let claims = crate::cwt::ArkavoClaims::auth("https://identity.example", "u", 1, None);
        let token = crate::cwt::mint_with(&claims, &s, s.kid()).await.unwrap();
        let opts = crate::cwt::VerifyOptions {
            expected_iss: Some("https://identity.example"),
            expected_aud: None,
            now: claims.iat,
            skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
        };
        assert!(crate::cwt::verify(&token, &set, &opts).is_ok());
    }

    fn public_key_output(
        spec: aws_sdk_kms::types::KeySpec,
        usage: aws_sdk_kms::types::KeyUsageType,
        algorithm: aws_sdk_kms::types::SigningAlgorithmSpec,
        public_key: &[u8],
    ) -> aws_sdk_kms::operation::get_public_key::GetPublicKeyOutput {
        let mut der = ML_DSA_87_SPKI_PREFIX.to_vec();
        der.extend_from_slice(public_key);
        aws_sdk_kms::operation::get_public_key::GetPublicKeyOutput::builder()
            .key_spec(spec)
            .key_usage(usage)
            .signing_algorithms(algorithm)
            .public_key(aws_sdk_kms::primitives::Blob::new(der))
            .build()
    }

    #[tokio::test]
    async fn the_key_kms_describes_is_read_with_its_thumbprint_kid() {
        use aws_sdk_kms::types::{KeySpec, KeyUsageType, SigningAlgorithmSpec};
        use base64::Engine;
        use sha2::Digest;
        let (mu, public_key) = LocalMu::generate();
        let out = public_key_output(
            KeySpec::MlDsa87,
            KeyUsageType::SignVerify,
            SigningAlgorithmSpec::MlDsaShake256,
            &public_key,
        );
        let signer = MlDsa87KmsSigner::from_public_key_output(&out, Box::new(mu)).unwrap();
        assert_eq!(signer.public_key(), &public_key[..]);
        // RFC 7638 over the AKP JWK's required members, in order, written
        // out here rather than through `akp_thumbprint`.
        let jwk = format!(
            r#"{{"alg":"ML-DSA-87","kty":"AKP","pub":"{}"}}"#,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public_key)
        );
        assert_eq!(signer.kid(), &sha2::Sha256::digest(jwk.as_bytes())[..]);
        assert!(signer.self_test().await.is_ok());
    }

    #[test]
    fn a_key_that_is_not_an_ml_dsa_87_signing_key_is_refused() {
        use aws_sdk_kms::types::{KeySpec, KeyUsageType, SigningAlgorithmSpec};
        let (_, public_key) = LocalMu::generate();
        for (spec, usage, algorithm, key) in [
            (
                KeySpec::EccNistP256,
                KeyUsageType::SignVerify,
                SigningAlgorithmSpec::MlDsaShake256,
                &public_key[..],
            ),
            (
                KeySpec::MlDsa87,
                KeyUsageType::EncryptDecrypt,
                SigningAlgorithmSpec::MlDsaShake256,
                &public_key[..],
            ),
            (
                KeySpec::MlDsa87,
                KeyUsageType::SignVerify,
                SigningAlgorithmSpec::EcdsaSha256,
                &public_key[..],
            ),
            (
                KeySpec::MlDsa87,
                KeyUsageType::SignVerify,
                SigningAlgorithmSpec::MlDsaShake256,
                &public_key[..100],
            ),
        ] {
            let out = public_key_output(spec.clone(), usage.clone(), algorithm.clone(), key);
            let (mu, _) = LocalMu::generate();
            assert!(
                MlDsa87KmsSigner::from_public_key_output(&out, Box::new(mu)).is_err(),
                "{spec:?} {usage:?} {algorithm:?} {}",
                key.len()
            );
        }
        let no_key = aws_sdk_kms::operation::get_public_key::GetPublicKeyOutput::builder()
            .key_spec(KeySpec::MlDsa87)
            .key_usage(KeyUsageType::SignVerify)
            .signing_algorithms(SigningAlgorithmSpec::MlDsaShake256)
            .build();
        let (mu, _) = LocalMu::generate();
        assert!(MlDsa87KmsSigner::from_public_key_output(&no_key, Box::new(mu)).is_err());
    }
}
