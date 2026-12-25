//! CWT signing-key loading shared by the server binary and `seed-test-user`.
//!
//! Extracted from `main.rs`'s original `load_ec_keys` so both binaries derive
//! the CWT signing/verifying key pair and `kid` identically:
//!   - the signing key comes from the PKCS8 PEM at `ENCODING_KEY_PATH`
//!   - the verifying key comes from the SPKI PEM at `DECODING_KEY_PATH` —
//!     the same source `main.rs` has always used, kept deliberately separate
//!     from the signing key derivation as a tripwire against a
//!     mismatched/rotated key pair (see the mismatch check below)
//!   - `kid` is the RFC 7638 JWK thumbprint as a raw 32-byte SHA-256 hash,
//!     computed from the (decoding-file) verifying key, exactly as `main.rs`
//!     always computed it (see `src/oidc.rs::ec_public_key_to_jwk` for the
//!     JWKS-facing base64url encoding of the same value).

use base64::Engine;
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};
use sha2::{Digest, Sha256};

/// Parse the CWT signing key pair from the `ENCODING_KEY_PATH` (PKCS8 PEM,
/// private) and `DECODING_KEY_PATH` (SPKI PEM, public) files, plus the RFC
/// 7638 thumbprint `kid` derived from the decoding-file public key.
///
/// Returns `Err` if the two files don't describe the same key pair — a
/// mismatched or stale `DECODING_KEY_PATH` would otherwise mint tokens whose
/// signature nothing (including this same process's own verifier) can check.
pub fn load_cwt_keys(
    encoding_pem: &str,
    decoding_pem: &str,
) -> Result<(p256::ecdsa::SigningKey, p256::ecdsa::VerifyingKey, Vec<u8>), String> {
    let secret = p256::SecretKey::from_pkcs8_pem(encoding_pem)
        .map_err(|e| format!("Failed to parse CWT signing key as PKCS8 PEM: {e}"))?;
    let signing_key: p256::ecdsa::SigningKey = secret.into();

    let pk = p256::PublicKey::from_public_key_pem(decoding_pem)
        .map_err(|e| format!("Failed to parse CWT verifying key as SPKI PEM: {e}"))?;
    let verifying_key = p256::ecdsa::VerifyingKey::from(pk);

    if *signing_key.verifying_key() != verifying_key {
        return Err("DECODING_KEY_PATH public key does not match ENCODING_KEY_PATH".to_string());
    }

    let kid = thumbprint_kid(&verifying_key)?;
    Ok((signing_key, verifying_key, kid))
}

/// `kid` = RFC 7638 JWK thumbprint of `vk`, as the raw 32-byte SHA-256 hash.
pub fn thumbprint_kid(vk: &p256::ecdsa::VerifyingKey) -> Result<Vec<u8>, String> {
    let encoded = vk.to_sec1_point(false);
    let x = encoded
        .x()
        .ok_or_else(|| "EC public key missing x coordinate".to_string())?;
    let y = encoded
        .y()
        .ok_or_else(|| "EC public key missing y coordinate".to_string())?;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let thumb_input = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        b64.encode(x),
        b64.encode(y)
    );
    let mut hasher = Sha256::new();
    hasher.update(thumb_input.as_bytes());
    Ok(hasher.finalize().to_vec())
}

/// Parse a verify-only public key (SPKI PEM, one `VERIFY_ONLY_KEY_PATHS`
/// entry) and derive its `kid` as [`thumbprint_kid`] does.
pub fn load_verify_only_key(pem: &str) -> Result<(p256::ecdsa::VerifyingKey, Vec<u8>), String> {
    let pk = p256::PublicKey::from_public_key_pem(pem)
        .map_err(|e| format!("Failed to parse verify-only key as SPKI PEM: {e}"))?;
    let vk = p256::ecdsa::VerifyingKey::from(pk);
    let kid = thumbprint_kid(&vk)?;
    Ok((vk, kid))
}

/// One key of the set: a P-256 key (ES256) or an ML-DSA-87 public key
/// (COSE `alg` -50, AKP, RFC 9964; the raw 2,592 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyKey {
    Es256(p256::ecdsa::VerifyingKey),
    MlDsa87(Vec<u8>),
}

impl VerifyKey {
    /// An ML-DSA-87 key from its raw public key; any other length is refused.
    pub fn ml_dsa_87(public_key: Vec<u8>) -> Result<Self, String> {
        if public_key.len() != crate::signer::ML_DSA_87_PUBLIC_KEY_BYTES {
            return Err(format!(
                "an ML-DSA-87 public key is {} bytes, not {}",
                crate::signer::ML_DSA_87_PUBLIC_KEY_BYTES,
                public_key.len()
            ));
        }
        Ok(Self::MlDsa87(public_key))
    }

    /// The one COSE algorithm this key verifies.
    pub fn algorithm(&self) -> coset::iana::Algorithm {
        match self {
            Self::Es256(_) => coset::iana::Algorithm::ES256,
            Self::MlDsa87(_) => coset::iana::Algorithm::ML_DSA_87,
        }
    }

    /// Whether `signature` (ES256: raw r‖s, 64 bytes; ML-DSA-87: 4,627
    /// bytes, pure, empty context) verifies over `message`.
    pub fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Es256(vk) => {
                use p256::ecdsa::signature::Verifier;
                p256::ecdsa::Signature::from_slice(signature)
                    .is_ok_and(|sig| vk.verify(message, &sig).is_ok())
            }
            Self::MlDsa87(pk) => crate::signer::mldsa87_verifies(pk, message, signature),
        }
    }

    /// The `/.well-known/cose-keys` entry for this key under `kid`.
    pub fn cose_key(&self, kid: &[u8]) -> coset::CoseKey {
        match self {
            Self::Es256(vk) => crate::cwt::cose_key_from_p256_verifying_key(vk, kid),
            Self::MlDsa87(pk) => crate::signer::akp_cose_key(pk, kid),
        }
    }

    /// The P-256 key, for what only ES256 serves (the JWKS's EC entries).
    pub fn es256(&self) -> Option<&p256::ecdsa::VerifyingKey> {
        match self {
            Self::Es256(vk) => Some(vk),
            Self::MlDsa87(_) => None,
        }
    }
}

/// The keys this issuer trusts (#107): the current signing key's public half
/// first, then every verify-only key, each under its `kid`. Every inbound CWT
/// is checked against the key its protected-header `kid` names, and only
/// with that key's algorithm. `/.well-known/cose-keys` publishes the set in
/// this order; `jwks.json` publishes what [`KeySet::jwks_keys`] names. Only
/// the current key signs; a verify-only key is the next key published ahead
/// of a rotation, or a retired one kept while what it signed must still
/// verify.
#[derive(Debug, Clone)]
pub struct KeySet {
    keys: Vec<(Vec<u8>, VerifyKey)>,
    /// A key read after startup ([`KeySet::expect_late_key`]): the ML-DSA-87
    /// KMS key when KMS could not be reached at boot (#208). Shared by every
    /// clone, so publishing it reaches every route at once.
    late: Option<LateSlot>,
}

/// Where a late key lands: empty until published, then `(kid, key)`.
type LateSlot = std::sync::Arc<std::sync::OnceLock<(Vec<u8>, VerifyKey)>>;

/// Where a key read after startup is published: see
/// [`KeySet::expect_late_key`].
#[derive(Debug, Clone)]
pub struct LateKey {
    slot: LateSlot,
    others: Vec<(Vec<u8>, VerifyKey)>,
}

impl LateKey {
    /// Publish the key: from now on it verifies, and `cose-keys` lists it.
    /// Refused, like [`KeySet::add_verify_only_key`], for a `kid` or key
    /// already in the set, and a second time.
    pub fn publish(&self, key: VerifyKey, kid: Vec<u8>) -> Result<(), String> {
        if self.others.iter().any(|(k, v)| *k == kid || *v == key) {
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            return Err(format!(
                "late key {} is already in the key set",
                b64.encode(&kid)
            ));
        }
        self.slot
            .set((kid, key))
            .map_err(|_| "the late key is already published".to_string())
    }
}

impl KeySet {
    /// A set holding only the current key, a P-256 one.
    pub fn new(current: p256::ecdsa::VerifyingKey, kid: Vec<u8>) -> Self {
        Self::with_current(VerifyKey::Es256(current), kid)
    }

    /// A set holding only the current key.
    pub fn with_current(current: VerifyKey, kid: Vec<u8>) -> Self {
        Self {
            keys: vec![(kid, current)],
            late: None,
        }
    }

    /// Reserve a place for an ML-DSA-87 key read after startup. Until it is
    /// published, an ML-DSA-87 token whose `kid` the set does not hold may be
    /// that key's, so it is [`crate::cwt::CwtError::SignerUnavailable`]
    /// (answered 503, try again), never `UnknownKey` (401, which a client
    /// takes as signed out). Call it after every other key is in the set.
    pub fn expect_late_key(&mut self) -> LateKey {
        let slot = std::sync::Arc::new(std::sync::OnceLock::new());
        self.late = Some(slot.clone());
        LateKey {
            slot,
            others: self.keys.clone(),
        }
    }

    /// Whether a key reserved with [`KeySet::expect_late_key`] is still
    /// unread.
    pub fn awaits_late_key(&self) -> bool {
        self.late.as_ref().is_some_and(|slot| slot.get().is_none())
    }

    /// Whether `header`'s token may be the unread late key's: ML-DSA-87,
    /// under a `kid` the set does not hold, while the late key is unread.
    pub fn may_be_late_keys(&self, header: &coset::Header) -> bool {
        self.awaits_late_key()
            && header.alg
                == Some(coset::Algorithm::Assigned(
                    coset::iana::Algorithm::ML_DSA_87,
                ))
            && self.get(&header.key_id).is_none()
    }

    /// [`KeySet::may_be_late_keys`] for a token as it arrives: a CWT or a
    /// COSE_Sign1, tagged or not. False for bytes that are neither.
    pub fn token_may_be_late_keys(&self, token: &[u8]) -> bool {
        use coset::{CborSerializable, TaggedCborSerializable};
        if !self.awaits_late_key() {
            return false;
        }
        let inner = crate::cwt::strip_cwt_tag(token).unwrap_or(token);
        coset::CoseSign1::from_tagged_slice(inner)
            .or_else(|_| coset::CoseSign1::from_slice(inner))
            .is_ok_and(|sign1| self.may_be_late_keys(&sign1.protected.header))
    }

    /// Add a verify-only P-256 key. See [`KeySet::add_verify_only_key`].
    pub fn add_verify_only(
        &mut self,
        vk: p256::ecdsa::VerifyingKey,
        kid: Vec<u8>,
    ) -> Result<(), String> {
        self.add_verify_only_key(VerifyKey::Es256(vk), kid)
    }

    /// Add a verify-only key. A `kid` or key already in the set is refused:
    /// listing the current key again, or one key twice, is a config error.
    pub fn add_verify_only_key(&mut self, key: VerifyKey, kid: Vec<u8>) -> Result<(), String> {
        if self.keys.iter().any(|(k, v)| *k == kid || *v == key) {
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            return Err(format!(
                "verify-only key {} is already in the key set",
                b64.encode(&kid)
            ));
        }
        self.keys.push((kid, key));
        Ok(())
    }

    /// The key published under `kid`, if any. An empty `kid` names none.
    pub fn get(&self, kid: &[u8]) -> Option<&VerifyKey> {
        if kid.is_empty() {
            return None;
        }
        self.iter().find(|(k, _)| *k == kid).map(|(_, v)| v)
    }

    /// `(kid, key)` pairs, current key first, a published late key last.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &VerifyKey)> {
        let late = self.late.as_ref().and_then(|slot| slot.get());
        self.keys.iter().chain(late).map(|(k, v)| (k.as_slice(), v))
    }

    /// The keys `jwks.json` lists, in set order. While the current key is
    /// P-256, only the P-256 keys: an id_token is ES256 until the switch, and
    /// a JWKS reader that refuses a whole set holding a key type it does not
    /// know (lestrrat-go/jwx v2 by default) would break for nothing. Once the
    /// current key is ML-DSA-87, every key, so id_tokens verify.
    pub fn jwks_keys(&self) -> impl Iterator<Item = (&[u8], &VerifyKey)> {
        let all = !matches!(self.keys.first(), Some((_, VerifyKey::Es256(_))));
        self.iter()
            .filter(move |(_, key)| all || matches!(key, VerifyKey::Es256(_)))
    }

    /// Check a COSE_Sign1 against the key its protected-header `kid` names:
    /// [`crate::cwt::CwtError::UnknownKey`] for a `kid` outside the set,
    /// `UnsupportedAlg` when the header's `alg` is not that key's algorithm
    /// (so an ES256 header never selects an ML-DSA key, nor the reverse), and
    /// `InvalidSignature` when the signature does not verify. The caller has
    /// checked everything else in the header.
    pub fn verify_sign1(&self, sign1: &coset::CoseSign1) -> Result<(), crate::cwt::CwtError> {
        use crate::cwt::CwtError;
        let header = &sign1.protected.header;
        if self.may_be_late_keys(header) {
            return Err(CwtError::SignerUnavailable);
        }
        let key = self.get(&header.key_id).ok_or(CwtError::UnknownKey)?;
        if header.alg != Some(coset::Algorithm::Assigned(key.algorithm())) {
            return Err(CwtError::UnsupportedAlg);
        }
        sign1
            .verify_signature(b"", |sig, to_verify| {
                if key.verifies(to_verify, sig) {
                    Ok(())
                } else {
                    Err(())
                }
            })
            .map_err(|_| CwtError::InvalidSignature)
    }
}

/// Whether `alg` is one a key in a set can have. A verifier refuses any
/// other before it looks at the `kid`.
pub fn is_supported_alg(alg: &Option<coset::Algorithm>) -> bool {
    matches!(
        alg,
        Some(coset::Algorithm::Assigned(
            coset::iana::Algorithm::ES256 | coset::iana::Algorithm::ML_DSA_87
        ))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    /// Build a PKCS8 private-key PEM and matching SPKI public-key PEM at
    /// runtime from a fixed 32-byte scalar, rather than hardcoding literal
    /// PEM blocks in source (GitGuardian flags a literal PEM private key
    /// even when it's test-only and derived from a trivially-fixed scalar).
    fn test_key_pems(scalar_byte: u8) -> (String, String) {
        let secret = p256::SecretKey::from_slice(&[scalar_byte; 32]).unwrap();
        let encoding_pem = secret
            .to_pkcs8_pem(LineEnding::LF)
            .expect("encode PKCS8 PEM")
            .to_string();
        let decoding_pem = secret
            .public_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("encode SPKI PEM");
        (encoding_pem, decoding_pem)
    }

    #[test]
    fn load_cwt_keys_derives_matching_pair_and_kid() {
        let (encoding_pem, decoding_pem) = test_key_pems(0x42);
        let (sk, vk, kid) =
            load_cwt_keys(&encoding_pem, &decoding_pem).expect("matching encoding/decoding PEMs");
        assert_eq!(*sk.verifying_key(), vk);
        assert_eq!(kid.len(), 32, "kid must be a raw 32-byte SHA-256 hash");
    }

    #[test]
    fn load_cwt_keys_is_deterministic() {
        let (encoding_pem, decoding_pem) = test_key_pems(0x42);
        let (_, _, kid1) = load_cwt_keys(&encoding_pem, &decoding_pem).unwrap();
        let (_, _, kid2) = load_cwt_keys(&encoding_pem, &decoding_pem).unwrap();
        assert_eq!(kid1, kid2);
    }

    #[test]
    fn load_cwt_keys_rejects_garbage_pem() {
        assert!(load_cwt_keys("not a pem", "not a pem either").is_err());
    }

    #[test]
    fn verify_only_key_kid_matches_load_cwt_keys() {
        let (encoding_pem, decoding_pem) = test_key_pems(0x42);
        let (_, vk, kid) = load_cwt_keys(&encoding_pem, &decoding_pem).unwrap();
        let (vk2, kid2) = load_verify_only_key(&decoding_pem).unwrap();
        assert_eq!((vk, kid), (vk2, kid2));
        assert!(
            load_verify_only_key(&encoding_pem).is_err(),
            "a private key is not SPKI"
        );
    }

    #[test]
    fn key_set_looks_up_by_kid_and_refuses_duplicates() {
        let (enc_a, dec_a) = test_key_pems(0x42);
        let (_, dec_b) = test_key_pems(0x43);
        let (_, vk_a, kid_a) = load_cwt_keys(&enc_a, &dec_a).unwrap();
        let (vk_b, kid_b) = load_verify_only_key(&dec_b).unwrap();
        assert_ne!(kid_a, kid_b);

        let mut set = KeySet::new(vk_a, kid_a.clone());
        set.add_verify_only(vk_b, kid_b.clone()).unwrap();
        assert_eq!(set.get(&kid_a), Some(&VerifyKey::Es256(vk_a)));
        assert_eq!(set.get(&kid_b), Some(&VerifyKey::Es256(vk_b)));
        assert_eq!(set.get(b"unknown"), None);
        assert_eq!(set.get(b""), None);
        let kids: Vec<&[u8]> = set.iter().map(|(k, _)| k).collect();
        assert_eq!(
            kids,
            vec![kid_a.as_slice(), kid_b.as_slice()],
            "current key first"
        );

        // The current key again, a duplicate, or one key under another kid.
        assert!(set.add_verify_only(vk_a, kid_a.clone()).is_err());
        assert!(set.add_verify_only(vk_b, kid_b).is_err());
        assert!(set.add_verify_only(vk_a, b"other-kid".to_vec()).is_err());
        assert_eq!(set.iter().count(), 2);
    }

    /// An ES256 key and an ML-DSA-87 key, both generated here, with the
    /// Phase 1 set (ES256 current, ML-DSA-87 verify-only) and the Phase 2
    /// set (ML-DSA-87 alone).
    fn two_key_sets() -> (
        p256::ecdsa::SigningKey,
        Vec<u8>,
        crate::signer::MlDsa87Key,
        KeySet,
        KeySet,
    ) {
        let es = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let es_kid = thumbprint_kid(es.verifying_key()).unwrap();
        let ml = crate::signer::MlDsa87Key::generate().unwrap();
        let ml_key = VerifyKey::ml_dsa_87(ml.public_key().to_vec()).unwrap();
        let mut phase1 = KeySet::new(*es.verifying_key(), es_kid.clone());
        phase1
            .add_verify_only_key(ml_key.clone(), ml.kid())
            .unwrap();
        let phase2 = KeySet::with_current(ml_key, ml.kid());
        (es, es_kid, ml, phase1, phase2)
    }

    fn opts(now: i64) -> crate::cwt::VerifyOptions<'static> {
        crate::cwt::VerifyOptions {
            expected_iss: Some("https://identity.example"),
            expected_aud: None,
            now,
            skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
        }
    }

    #[test]
    fn an_ml_dsa_87_token_verifies_under_its_kid_in_either_phase() {
        let (es, es_kid, ml, phase1, phase2) = two_key_sets();
        let claims = crate::cwt::ArkavoClaims::auth("https://identity.example", "u", 1, None);
        let now = claims.iat;
        let ml_token = crate::cwt::mint(&claims, &ml, &ml.kid()).unwrap();
        assert!(crate::cwt::verify(&ml_token, &phase1, &opts(now)).is_ok());
        assert!(crate::cwt::verify(&ml_token, &phase2, &opts(now)).is_ok());

        // ES256 still verifies in Phase 1, and is unknown in Phase 2.
        let es_token = crate::cwt::mint(&claims, &es, &es_kid).unwrap();
        assert!(crate::cwt::verify(&es_token, &phase1, &opts(now)).is_ok());
        assert!(matches!(
            crate::cwt::verify(&es_token, &phase2, &opts(now)),
            Err(crate::cwt::CwtError::UnknownKey)
        ));
    }

    #[test]
    fn a_late_key_is_try_again_until_published_then_verifies_and_is_listed() {
        let (es, es_kid, ml, _, _) = two_key_sets();
        let claims = crate::cwt::ArkavoClaims::auth("https://identity.example", "u", 1, None);
        let now = claims.iat;
        let ml_token = crate::cwt::mint(&claims, &ml, &ml.kid()).unwrap();
        let es_token = crate::cwt::mint(&claims, &es, &es_kid).unwrap();
        let other_es = p256::ecdsa::SigningKey::from_slice(&[0x44; 32]).unwrap();
        let stray_es = crate::cwt::mint(&claims, &other_es, b"stray").unwrap();

        // No late key expected: an unknown kid is unknown, whatever its alg.
        let plain = KeySet::new(*es.verifying_key(), es_kid.clone());
        assert!(!plain.awaits_late_key());
        assert!(!plain.token_may_be_late_keys(&ml_token));
        assert!(matches!(
            crate::cwt::verify(&ml_token, &plain, &opts(now)),
            Err(crate::cwt::CwtError::UnknownKey)
        ));

        let mut set = plain.clone();
        let late = set.expect_late_key();
        let shared = set.clone();
        assert!(shared.awaits_late_key());
        assert!(shared.token_may_be_late_keys(&ml_token));
        assert!(!shared.token_may_be_late_keys(&es_token));
        assert!(!shared.token_may_be_late_keys(&stray_es));
        assert!(!shared.token_may_be_late_keys(b"not a token"));
        // ML-DSA-87 under a kid the set holds is that key's to answer.
        let held = crate::cwt::mint(&claims, &ml, &es_kid).unwrap();
        assert!(!shared.token_may_be_late_keys(&held));
        assert!(matches!(
            crate::cwt::verify(&held, &shared, &opts(now)),
            Err(crate::cwt::CwtError::UnsupportedAlg)
        ));
        assert!(matches!(
            crate::cwt::verify(&ml_token, &shared, &opts(now)),
            Err(crate::cwt::CwtError::SignerUnavailable)
        ));
        assert!(matches!(
            crate::cwt::verify(&stray_es, &shared, &opts(now)),
            Err(crate::cwt::CwtError::UnknownKey)
        ));
        assert!(crate::cwt::verify(&es_token, &shared, &opts(now)).is_ok());
        assert_eq!(shared.iter().count(), 1);

        // The current key, or its kid, cannot be published again.
        assert!(
            late.publish(VerifyKey::Es256(*es.verifying_key()), b"x".to_vec())
                .is_err()
        );
        let ml_key = VerifyKey::ml_dsa_87(ml.public_key().to_vec()).unwrap();
        assert!(late.publish(ml_key.clone(), es_kid.clone()).is_err());

        // Published: every clone verifies it and lists it, last.
        late.publish(ml_key.clone(), ml.kid()).unwrap();
        assert!(late.publish(ml_key, ml.kid()).is_err(), "only once");
        for s in [&set, &shared] {
            assert!(!s.awaits_late_key());
            assert!(!s.token_may_be_late_keys(&ml_token));
            assert!(crate::cwt::verify(&ml_token, s, &opts(now)).is_ok());
            let kids: Vec<&[u8]> = s.iter().map(|(k, _)| k).collect();
            assert_eq!(kids, [es_kid.as_slice(), ml.kid().as_slice()]);
            assert_eq!(s.jwks_keys().count(), 1, "jwks.json stays ES256");
        }
    }

    #[test]
    fn a_header_alg_must_be_that_of_the_key_its_kid_names() {
        let (es, es_kid, ml, phase1, _) = two_key_sets();
        let claims = crate::cwt::ArkavoClaims::auth("https://identity.example", "u", 1, None);
        let now = claims.iat;
        // ES256 signature under the ML-DSA kid, and ML-DSA under the ES256 kid.
        let es_under_ml_kid = crate::cwt::mint(&claims, &es, &ml.kid()).unwrap();
        let ml_under_es_kid = crate::cwt::mint(&claims, &ml, &es_kid).unwrap();
        for token in [es_under_ml_kid, ml_under_es_kid] {
            assert!(matches!(
                crate::cwt::verify(&token, &phase1, &opts(now)),
                Err(crate::cwt::CwtError::UnsupportedAlg)
            ));
        }
    }

    #[test]
    fn a_flipped_ml_dsa_87_signature_is_refused() {
        let (_, _, ml, _, phase2) = two_key_sets();
        let claims = crate::cwt::ArkavoClaims::auth("https://identity.example", "u", 1, None);
        let now = claims.iat;
        let mut token = crate::cwt::mint(&claims, &ml, &ml.kid()).unwrap();
        let last = token.len() - 1;
        token[last] ^= 0x01;
        assert!(matches!(
            crate::cwt::verify(&token, &phase2, &opts(now)),
            Err(crate::cwt::CwtError::InvalidSignature)
        ));
    }

    #[test]
    fn jwks_lists_ml_dsa_87_only_once_it_is_the_current_key() {
        let (_, es_kid, ml, phase1, phase2) = two_key_sets();
        let phase1_kids: Vec<&[u8]> = phase1.jwks_keys().map(|(k, _)| k).collect();
        assert_eq!(phase1_kids, vec![es_kid.as_slice()]);
        assert_eq!(phase1.iter().count(), 2, "cose-keys lists both");
        let ml_kid = ml.kid();
        let phase2_kids: Vec<&[u8]> = phase2.jwks_keys().map(|(k, _)| k).collect();
        assert_eq!(phase2_kids, vec![ml_kid.as_slice()]);
    }

    #[test]
    fn an_ml_dsa_87_key_of_the_wrong_length_or_listed_twice_is_refused() {
        let (_, _, ml, mut phase1, _) = two_key_sets();
        assert!(VerifyKey::ml_dsa_87(vec![0; 32]).is_err());
        let again = VerifyKey::ml_dsa_87(ml.public_key().to_vec()).unwrap();
        assert!(
            phase1
                .add_verify_only_key(again, b"other".to_vec())
                .is_err()
        );
    }

    #[test]
    fn the_cose_keys_entry_of_an_ml_dsa_87_key_is_akp() {
        let (_, _, ml, phase1, _) = two_key_sets();
        let (kid, key) = phase1.iter().nth(1).unwrap();
        let entry = key.cose_key(kid);
        assert_eq!(
            entry.kty,
            coset::KeyType::Assigned(coset::iana::KeyType::AKP)
        );
        assert_eq!(
            entry,
            crate::signer::akp_cose_key(ml.public_key(), &ml.kid())
        );
    }

    #[test]
    fn load_cwt_keys_rejects_mismatched_decoding_key() {
        let (encoding_pem, _) = test_key_pems(0x42);
        let (_, other_decoding_pem) = test_key_pems(0x43);
        let err = load_cwt_keys(&encoding_pem, &other_decoding_pem)
            .expect_err("mismatched decoding key must be rejected");
        assert_eq!(
            err,
            "DECODING_KEY_PATH public key does not match ENCODING_KEY_PATH"
        );
    }
}
