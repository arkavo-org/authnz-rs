//! What signs identity's COSE_Sign1 messages: the algorithm a token's
//! protected header names, and the signature over its `Sig_structure`.
//!
//! [`CoseSigner`] is implemented by today's ES256 key (`p256` [`SigningKey`])
//! and by [`MlDsa87Key`], the ML-DSA-87 key of the post-quantum cutover
//! (RFC 9964: COSE `alg` -50, key type AKP; pure ML-DSA with an empty
//! context, never HashML-DSA). Every mint takes `&impl CoseSigner`, so the
//! same claim builders produce either kind of token.
//!
//! Production still signs with ES256 only. [`MlDsa87Key`] is used by the
//! cross-implementation vectors (`examples/mldsa87_vectors.rs`) until the
//! KMS signer of #208 lands.

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::value::Value;
use coset::{CoseKey, KeyType, Label, iana};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};

/// COSE `alg` of ML-DSA-87 (RFC 9964 §8).
pub const ML_DSA_87_ALG: i64 = -50;
/// JOSE `alg` of ML-DSA-87 (RFC 9964 §8).
pub const ML_DSA_87_JOSE: &str = "ML-DSA-87";
/// ML-DSA-87 public key length (FIPS 204 Table 2).
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;
/// ML-DSA-87 signature length (FIPS 204 Table 2).
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4627;

/// The length of a signature by a key of `alg` (raw r‖s for ES256), for
/// sizing a token before it is signed.
pub fn signature_len(alg: coset::iana::Algorithm) -> Option<usize> {
    match alg {
        coset::iana::Algorithm::ES256 => Some(64),
        coset::iana::Algorithm::ML_DSA_87 => Some(ML_DSA_87_SIGNATURE_BYTES),
        _ => None,
    }
}
/// AKP public-key parameter label (RFC 9964 §4).
pub const AKP_PUB_LABEL: i64 = -1;

/// Signs a COSE `Sig_structure` and names the algorithm for its header.
pub trait CoseSigner {
    /// The protected header's `alg`.
    fn algorithm(&self) -> iana::Algorithm;
    /// The signature over `to_sign` (the encoded `Sig_structure`).
    fn cose_sign(&self, to_sign: &[u8]) -> Vec<u8>;
}

impl<T: CoseSigner + ?Sized> CoseSigner for std::sync::Arc<T> {
    fn algorithm(&self) -> iana::Algorithm {
        (**self).algorithm()
    }

    fn cose_sign(&self, to_sign: &[u8]) -> Vec<u8> {
        (**self).cose_sign(to_sign)
    }
}

/// ES256: raw r‖s (64 bytes), as every released verifier reads it.
impl CoseSigner for SigningKey {
    fn algorithm(&self) -> iana::Algorithm {
        iana::Algorithm::ES256
    }

    fn cose_sign(&self, to_sign: &[u8]) -> Vec<u8> {
        let sig: Signature = Signer::sign(self, to_sign);
        sig.to_bytes().to_vec()
    }
}

/// Why a signature could not be made. No detail: a signer's own error is
/// logged where it happens, never carried into a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The signer could not be reached or refused (KMS down, throttled, a
    /// permission missing).
    #[error("signing key unavailable")]
    Unavailable,
    /// The signer answered, but not with a signature that verifies under its
    /// public key. It is never used.
    #[error("signature did not verify")]
    BadSignature,
}

/// The future [`AsyncCoseSigner::sign`] returns.
pub type SignFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, SignError>> + Send + 'a>>;

/// A signer that may wait (AWS KMS), for the mints a request makes. Every
/// in-process [`CoseSigner`] is one too.
pub trait AsyncCoseSigner: Send + Sync {
    /// The protected header's `alg`.
    fn algorithm(&self) -> iana::Algorithm;
    /// The signature over `to_sign` (the encoded `Sig_structure`).
    fn sign<'a>(&'a self, to_sign: &'a [u8]) -> SignFuture<'a>;
}

impl<T: CoseSigner + Send + Sync> AsyncCoseSigner for T {
    fn algorithm(&self) -> iana::Algorithm {
        CoseSigner::algorithm(self)
    }

    fn sign<'a>(&'a self, to_sign: &'a [u8]) -> SignFuture<'a> {
        let signature = self.cose_sign(to_sign);
        Box::pin(async move { Ok(signature) })
    }
}

/// Sign a COSE_Sign1 built without its signature (the external AAD is
/// empty, as everywhere here).
pub fn sign_now(mut sign1: coset::CoseSign1, key: &impl CoseSigner) -> coset::CoseSign1 {
    sign1.signature = key.cose_sign(&sign1.tbs_data(b""));
    sign1
}

/// [`sign_now`] for a signer that may wait.
pub async fn sign_later(
    mut sign1: coset::CoseSign1,
    key: &dyn AsyncCoseSigner,
) -> Result<coset::CoseSign1, SignError> {
    let to_sign = sign1.tbs_data(b"");
    sign1.signature = key.sign(&to_sign).await?;
    Ok(sign1)
}

/// An ML-DSA-87 key pair held in process.
pub struct MlDsa87Key {
    pair: PqdsaKeyPair,
}

impl MlDsa87Key {
    /// A fresh key from the system RNG.
    pub fn generate() -> Result<Self, String> {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .map_err(|_| "ML-DSA-87 key generation failed".to_string())?;
        Ok(Self { pair })
    }

    /// The key FIPS 204 `ML-DSA.KeyGen_internal` derives from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, String> {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
            .map_err(|e| format!("ML-DSA-87 seed rejected: {e}"))?;
        Ok(Self { pair })
    }

    /// The raw public key (2,592 bytes), as AKP `pub` carries it.
    pub fn public_key(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// The `kid`: the RFC 7638 thumbprint over the AKP members `alg`, `kty`,
    /// `pub` (RFC 9964 §6), as the raw 32-byte SHA-256 hash. `cose-keys` and
    /// the protected header carry these bytes; `jwks.json` their base64url.
    pub fn kid(&self) -> Vec<u8> {
        akp_thumbprint(self.public_key())
    }

    /// The `cose-keys` entry: `{1: 7, 2: kid, 3: -50, -1: pub}`, nothing else.
    pub fn cose_key(&self) -> CoseKey {
        akp_cose_key(self.public_key(), &self.kid())
    }

    /// The `jwks.json` entry: `kty`, `alg`, `kid`, `pub`.
    pub fn jwk(&self) -> serde_json::Value {
        serde_json::json!({
            "kty": "AKP",
            "alg": ML_DSA_87_JOSE,
            "kid": URL_SAFE_NO_PAD.encode(self.kid()),
            "pub": URL_SAFE_NO_PAD.encode(self.public_key()),
        })
    }
}

impl CoseSigner for MlDsa87Key {
    fn algorithm(&self) -> iana::Algorithm {
        iana::Algorithm::ML_DSA_87
    }

    fn cose_sign(&self, to_sign: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_BYTES];
        let n = self
            .pair
            .sign(to_sign, &mut sig)
            .expect("ML-DSA-87 signing into a buffer of the signature length");
        sig.truncate(n);
        sig
    }
}

/// RFC 7638 thumbprint of an ML-DSA-87 AKP key: SHA-256 of
/// `{"alg":"ML-DSA-87","kty":"AKP","pub":"<base64url>"}`, members in
/// lexicographic order, no whitespace.
pub fn akp_thumbprint(public_key: &[u8]) -> Vec<u8> {
    let canonical = format!(
        r#"{{"alg":"{ML_DSA_87_JOSE}","kty":"AKP","pub":"{}"}}"#,
        URL_SAFE_NO_PAD.encode(public_key)
    );
    Sha256::digest(canonical.as_bytes()).to_vec()
}

/// The `cose-keys` entry of an ML-DSA-87 public key.
pub fn akp_cose_key(public_key: &[u8], kid: &[u8]) -> CoseKey {
    CoseKey {
        kty: KeyType::Assigned(iana::KeyType::AKP),
        key_id: kid.to_vec(),
        alg: Some(coset::Algorithm::Assigned(iana::Algorithm::ML_DSA_87)),
        params: vec![(Label::Int(AKP_PUB_LABEL), Value::Bytes(public_key.to_vec()))],
        ..Default::default()
    }
}

/// Verify an ML-DSA-87 signature (pure, empty context) under a raw public key.
pub fn mldsa87_verifies(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    public_key.len() == ML_DSA_87_PUBLIC_KEY_BYTES
        && UnparsedPublicKey::new(&ML_DSA_87, public_key)
            .verify(message, signature)
            .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ml_dsa_87_signature_has_the_fips_204_sizes_and_verifies() {
        let key = MlDsa87Key::generate().unwrap();
        assert_eq!(key.public_key().len(), ML_DSA_87_PUBLIC_KEY_BYTES);
        let sig = key.cose_sign(b"message");
        assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_BYTES);
        assert!(mldsa87_verifies(key.public_key(), b"message", &sig));
        assert!(!mldsa87_verifies(key.public_key(), b"messagf", &sig));
    }

    #[test]
    fn a_seed_always_gives_the_same_key() {
        let seed = [7u8; 32];
        let a = MlDsa87Key::from_seed(&seed).unwrap();
        let b = MlDsa87Key::from_seed(&seed).unwrap();
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.kid(), b.kid());
    }

    #[test]
    fn the_cose_key_carries_exactly_kty_kid_alg_and_pub() {
        let key = MlDsa87Key::generate().unwrap();
        let mut bytes = Vec::new();
        let value = coset::AsCborValue::to_cbor_value(key.cose_key()).unwrap();
        ciborium::ser::into_writer(&value, &mut bytes).unwrap();
        let map: Value = ciborium::de::from_reader(bytes.as_slice()).unwrap();
        let Value::Map(entries) = map else {
            panic!("not a map")
        };
        let labels: Vec<i128> = entries
            .iter()
            .map(|(k, _)| k.as_integer().map(i128::from).unwrap())
            .collect();
        assert_eq!(labels, vec![1, 2, 3, -1]);
        assert_eq!(entries[0].1, Value::Integer(7.into()));
        assert_eq!(entries[1].1, Value::Bytes(key.kid()));
        assert_eq!(entries[2].1, Value::Integer(ML_DSA_87_ALG.into()));
        assert_eq!(entries[3].1, Value::Bytes(key.public_key().to_vec()));
    }

    #[test]
    fn the_kid_is_the_thumbprint_of_the_jwk_members() {
        let key = MlDsa87Key::generate().unwrap();
        let jwk = key.jwk();
        let canonical = format!(
            r#"{{"alg":"{}","kty":"{}","pub":"{}"}}"#,
            jwk["alg"].as_str().unwrap(),
            jwk["kty"].as_str().unwrap(),
            jwk["pub"].as_str().unwrap()
        );
        assert_eq!(Sha256::digest(canonical.as_bytes()).to_vec(), key.kid());
        assert_eq!(jwk["kid"], URL_SAFE_NO_PAD.encode(key.kid()));
        assert_eq!(key.kid().len(), 32);
    }
}
