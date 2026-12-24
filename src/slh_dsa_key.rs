//! SLH-DSA `AKP` key structural checks, research only (#202).
//!
//! Implements the key checks of `draft-ietf-cose-sphincs-plus-13`
//! (Section 4 and Section 7.3), published 2026-12-20, IESG approved, not yet
//! an RFC:
//!
//! - `alg` MUST name one of the draft's two algorithms, and the key's `alg`
//!   decides the algorithm even though both share key lengths. The algorithm
//!   is never inferred from a length.
//! - `pub` MUST be present and MUST be `PK.seed || PK.root`, `2n` bytes.
//! - `priv`, when present, MUST be `SK.seed || SK.prf || PK.seed || PK.root`,
//!   `4n` bytes, and its last `2n` bytes MUST equal `pub` (new in -13).
//! - `priv` MUST NOT be present in a public key.
//! - If any check fails, the key MUST be rejected (new in -13).
//!
//! Not implemented here: recomputing `PK.root` from `SK.seed` and `PK.seed`,
//! which the draft ties to FIPS 205's regeneration path and which needs an
//! SLH-DSA implementation this crate does not depend on. So a key that
//! passes is structurally checked, not proven: it is not signing ready.
//! Before any signing integration, choose a FIPS 205 private-key possession
//! assurance path; if it is regeneration, add a test with an altered
//! `SK.seed` and unchanged embedded public bytes, and test real SHA2 and
//! SHAKE keys against the draft's Appendix B.
//!
//! Nothing calls this module: no verifier, mint or key store. The COSE
//! values are still `TBD1`/`TBD2` (requested -61/-62) and the JOSE names are
//! not in the IANA registry, so this module names the algorithms by their
//! requested JOSE names only and holds no COSE integer. Identity's own
//! verification stays ES256 only (`cwt.rs`). For today's ES256 keys the
//! same "private half must match the public half" rule is already enforced
//! by [`crate::keys::load_cwt_keys`].

use std::fmt;

/// The two parameter sets the draft registers (category 1, "small").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhDsaAlg {
    /// `SLH-DSA-SHA2-128s`
    Sha2_128s,
    /// `SLH-DSA-SHAKE-128s`
    Shake128s,
}

impl SlhDsaAlg {
    /// Exact, case-sensitive match on the draft's requested JOSE names.
    /// Any other value, including other SLH-DSA sets (such as the 256s sets
    /// of `draft-dogru-cose-slh-dsa-256s`) and ML-DSA, is refused.
    pub fn from_jose_name(name: &str) -> Option<Self> {
        match name {
            "SLH-DSA-SHA2-128s" => Some(Self::Sha2_128s),
            "SLH-DSA-SHAKE-128s" => Some(Self::Shake128s),
            _ => None,
        }
    }

    /// The requested JOSE name.
    pub const fn jose_name(self) -> &'static str {
        match self {
            Self::Sha2_128s => "SLH-DSA-SHA2-128s",
            Self::Shake128s => "SLH-DSA-SHAKE-128s",
        }
    }

    /// FIPS 205 security parameter `n`, in bytes.
    pub const fn n(self) -> usize {
        match self {
            Self::Sha2_128s | Self::Shake128s => 16,
        }
    }

    /// `pub` length: `2n`.
    pub const fn public_key_len(self) -> usize {
        2 * self.n()
    }

    /// `priv` length: `4n`.
    pub const fn private_key_len(self) -> usize {
        4 * self.n()
    }
}

/// Why a key was rejected. Every variant means "reject the key".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlhDsaKeyError {
    /// No `alg` parameter.
    MissingAlg,
    /// `alg` is not one of the draft's two algorithms.
    UnsupportedAlg,
    /// No `pub` parameter.
    MissingPublicKey,
    /// `pub` is not `2n` bytes for the key's `alg`.
    PublicKeyLength { expected: usize, actual: usize },
    /// `priv` is not `4n` bytes for the key's `alg`.
    PrivateKeyLength { expected: usize, actual: usize },
    /// The last `2n` bytes of `priv` differ from `pub`.
    PrivateKeyDoesNotMatchPublicKey,
    /// `priv` was present where only a public key is allowed.
    PrivateKeyInPublicKey,
}

impl fmt::Display for SlhDsaKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // No key bytes in messages: a private key must never reach a log.
        match self {
            Self::MissingAlg => write!(f, "SLH-DSA key has no alg"),
            Self::UnsupportedAlg => write!(f, "SLH-DSA key alg is not supported"),
            Self::MissingPublicKey => write!(f, "SLH-DSA key has no pub"),
            Self::PublicKeyLength { expected, actual } => {
                write!(f, "SLH-DSA pub is {actual} bytes, expected {expected}")
            }
            Self::PrivateKeyLength { expected, actual } => {
                write!(f, "SLH-DSA priv is {actual} bytes, expected {expected}")
            }
            Self::PrivateKeyDoesNotMatchPublicKey => {
                write!(f, "SLH-DSA priv does not contain the key's pub")
            }
            Self::PrivateKeyInPublicKey => write!(f, "SLH-DSA public key carries priv"),
        }
    }
}

impl std::error::Error for SlhDsaKeyError {}

/// An `AKP` key's algorithm-related parameters, as parsed from a COSE_Key or
/// JWK by the caller. `alg` is the JOSE name.
#[derive(Clone, Copy)]
pub struct AkpParams<'a> {
    pub alg: Option<&'a str>,
    pub public_key: Option<&'a [u8]>,
    pub private_key: Option<&'a [u8]>,
}

impl fmt::Debug for AkpParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AkpParams")
            .field("alg", &self.alg)
            .field("public_key_len", &self.public_key.map(<[u8]>::len))
            .field("private_key", &self.private_key.map(|_| "<redacted>"))
            .finish()
    }
}

/// A key whose parameters passed the structural checks of Section 4 and
/// Section 7.3: `alg`, lengths, and `priv` carrying `pub`. **Not signing
/// ready**: nothing here shows possession of the private key, because
/// `PK.root` is not recomputed from `SK.seed` and `PK.seed`. Before any
/// signing integration, pick a FIPS 205 private-key possession assurance
/// path and test it against real keys (draft Appendix B).
///
/// Fields are private, so a value of this type can only come from
/// [`validate_key`] or [`validate_public_key`], and cannot be changed after:
///
/// ```compile_fail
/// use authnz_rs::slh_dsa_key::{SlhDsaAlg, StructurallyCheckedSlhDsaKey};
/// let _ = StructurallyCheckedSlhDsaKey {
///     alg: SlhDsaAlg::Sha2_128s,
///     public_key: &[0u8; 5],
///     private_key: None,
/// };
/// ```
///
/// ```compile_fail
/// use authnz_rs::slh_dsa_key::{validate_key, AkpParams, SlhDsaAlg};
/// let pk = [0u8; 32];
/// let mut key = validate_key(AkpParams {
///     alg: Some("SLH-DSA-SHA2-128s"),
///     public_key: Some(&pk),
///     private_key: None,
/// })
/// .unwrap();
/// key.alg = SlhDsaAlg::Shake128s;
/// ```
#[derive(Clone, Copy)]
pub struct StructurallyCheckedSlhDsaKey<'a> {
    alg: SlhDsaAlg,
    public_key: &'a [u8],
    private_key: Option<&'a [u8]>,
}

impl<'a> StructurallyCheckedSlhDsaKey<'a> {
    /// The algorithm, from the key's `alg`.
    pub fn alg(&self) -> SlhDsaAlg {
        self.alg
    }

    /// `pub`: `PK.seed || PK.root`, `2n` bytes.
    pub fn public_key(&self) -> &'a [u8] {
        self.public_key
    }

    /// `priv`, when the key carried one: `4n` bytes ending in `pub`.
    pub fn private_key(&self) -> Option<&'a [u8]> {
        self.private_key
    }
}

impl fmt::Debug for StructurallyCheckedSlhDsaKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StructurallyCheckedSlhDsaKey")
            .field("alg", &self.alg)
            .field("public_key_len", &self.public_key.len())
            .field("private_key", &self.private_key.map(|_| "<redacted>"))
            .finish()
    }
}

/// Check a key pair or a public key (Section 4 and 7.3). Structural only:
/// see [`StructurallyCheckedSlhDsaKey`].
pub fn validate_key(
    params: AkpParams<'_>,
) -> Result<StructurallyCheckedSlhDsaKey<'_>, SlhDsaKeyError> {
    let alg = params.alg.ok_or(SlhDsaKeyError::MissingAlg)?;
    let alg = SlhDsaAlg::from_jose_name(alg).ok_or(SlhDsaKeyError::UnsupportedAlg)?;

    let public_key = params.public_key.ok_or(SlhDsaKeyError::MissingPublicKey)?;
    if public_key.len() != alg.public_key_len() {
        return Err(SlhDsaKeyError::PublicKeyLength {
            expected: alg.public_key_len(),
            actual: public_key.len(),
        });
    }

    if let Some(private_key) = params.private_key {
        if private_key.len() != alg.private_key_len() {
            return Err(SlhDsaKeyError::PrivateKeyLength {
                expected: alg.private_key_len(),
                actual: private_key.len(),
            });
        }
        // `PK.seed || PK.root` is public, so a plain comparison leaks nothing.
        let embedded_public = &private_key[alg.private_key_len() - alg.public_key_len()..];
        if embedded_public != public_key {
            return Err(SlhDsaKeyError::PrivateKeyDoesNotMatchPublicKey);
        }
    }

    Ok(StructurallyCheckedSlhDsaKey {
        alg,
        public_key,
        private_key: params.private_key,
    })
}

/// Validate a key that must be public only: `priv` MUST NOT be present
/// (Section 4), for example a key fetched from a published key set.
pub fn validate_public_key(
    params: AkpParams<'_>,
) -> Result<StructurallyCheckedSlhDsaKey<'_>, SlhDsaKeyError> {
    if params.private_key.is_some() {
        return Err(SlhDsaKeyError::PrivateKeyInPublicKey);
    }
    validate_key(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA2: &str = "SLH-DSA-SHA2-128s";
    const SHAKE: &str = "SLH-DSA-SHAKE-128s";

    /// A structurally consistent 64-byte `priv` and its 32-byte `pub`.
    /// The bytes are not a real SLH-DSA key (PK.root is not derived); these
    /// checks do not depend on it.
    fn key_pair() -> (Vec<u8>, Vec<u8>) {
        let private_key: Vec<u8> = (0u8..64).collect();
        let public_key = private_key[32..].to_vec();
        (private_key, public_key)
    }

    fn params<'a>(
        alg: Option<&'a str>,
        public_key: Option<&'a [u8]>,
        private_key: Option<&'a [u8]>,
    ) -> AkpParams<'a> {
        AkpParams {
            alg,
            public_key,
            private_key,
        }
    }

    #[test]
    fn accepts_consistent_key_pair_for_both_algorithms() {
        let (sk, pk) = key_pair();
        for (name, alg) in [(SHA2, SlhDsaAlg::Sha2_128s), (SHAKE, SlhDsaAlg::Shake128s)] {
            let key = validate_key(params(Some(name), Some(&pk), Some(&sk))).unwrap();
            assert_eq!(key.alg(), alg);
            assert_eq!(key.alg().jose_name(), name);
            assert_eq!(key.public_key(), pk.as_slice());
            assert_eq!(key.private_key(), Some(sk.as_slice()));
        }
    }

    #[test]
    fn accepts_public_key_alone() {
        let (_, pk) = key_pair();
        assert!(validate_key(params(Some(SHA2), Some(&pk), None)).is_ok());
        assert!(validate_public_key(params(Some(SHA2), Some(&pk), None)).is_ok());
    }

    #[test]
    fn algorithm_comes_from_alg_not_from_lengths() {
        // Same bytes, two algs: the key's alg decides, never the length.
        let (sk, pk) = key_pair();
        let a = validate_key(params(Some(SHA2), Some(&pk), Some(&sk))).unwrap();
        let b = validate_key(params(Some(SHAKE), Some(&pk), Some(&sk))).unwrap();
        assert_ne!(a.alg(), b.alg());
    }

    #[test]
    fn rejects_missing_alg() {
        let (sk, pk) = key_pair();
        assert_eq!(
            validate_key(params(None, Some(&pk), Some(&sk))).unwrap_err(),
            SlhDsaKeyError::MissingAlg
        );
    }

    #[test]
    fn rejects_unsupported_alg() {
        let (sk, pk) = key_pair();
        for name in [
            "",
            "slh-dsa-sha2-128s",
            "SLH-DSA-SHA2-128f",
            "SLH-DSA-SHA2-256s",
            "SLH-DSA-SHAKE-256s",
            "HashSLH-DSA-SHA2-128s",
            "ML-DSA-87",
            "ES256",
            "-61",
        ] {
            assert_eq!(
                validate_key(params(Some(name), Some(&pk), Some(&sk))).unwrap_err(),
                SlhDsaKeyError::UnsupportedAlg,
                "alg {name:?} must be refused"
            );
        }
    }

    #[test]
    fn rejects_missing_public_key() {
        let (sk, _) = key_pair();
        assert_eq!(
            validate_key(params(Some(SHA2), None, Some(&sk))).unwrap_err(),
            SlhDsaKeyError::MissingPublicKey
        );
    }

    #[test]
    fn rejects_wrong_public_key_length() {
        for len in [0usize, 31, 33, 64] {
            let pk = vec![1u8; len];
            assert_eq!(
                validate_key(params(Some(SHA2), Some(&pk), None)).unwrap_err(),
                SlhDsaKeyError::PublicKeyLength {
                    expected: 32,
                    actual: len
                }
            );
        }
    }

    #[test]
    fn rejects_wrong_private_key_length() {
        let (sk, pk) = key_pair();
        // Too short, too long, and the 128-byte priv of a 256s key.
        let mut long = sk.clone();
        long.push(0);
        let mut cat5 = vec![0u8; 96];
        cat5.extend_from_slice(&pk);
        for bad in [&sk[..63], &sk[32..], long.as_slice(), cat5.as_slice()] {
            assert_eq!(
                validate_key(params(Some(SHA2), Some(&pk), Some(bad))).unwrap_err(),
                SlhDsaKeyError::PrivateKeyLength {
                    expected: 64,
                    actual: bad.len()
                }
            );
        }
    }

    #[test]
    fn rejects_private_key_whose_pk_seed_differs_from_pub() {
        let (mut sk, pk) = key_pair();
        sk[32] ^= 0x01; // first byte of PK.seed
        assert_eq!(
            validate_key(params(Some(SHA2), Some(&pk), Some(&sk))).unwrap_err(),
            SlhDsaKeyError::PrivateKeyDoesNotMatchPublicKey
        );
    }

    #[test]
    fn rejects_private_key_whose_pk_root_differs_from_pub() {
        let (mut sk, pk) = key_pair();
        sk[63] ^= 0x80; // last byte of PK.root
        assert_eq!(
            validate_key(params(Some(SHAKE), Some(&pk), Some(&sk))).unwrap_err(),
            SlhDsaKeyError::PrivateKeyDoesNotMatchPublicKey
        );
    }

    #[test]
    fn rejects_private_key_from_another_key_pair() {
        let (sk, _) = key_pair();
        let other_pk = vec![0xAAu8; 32];
        assert_eq!(
            validate_key(params(Some(SHA2), Some(&other_pk), Some(&sk))).unwrap_err(),
            SlhDsaKeyError::PrivateKeyDoesNotMatchPublicKey
        );
    }

    #[test]
    fn matching_secret_half_is_not_enough() {
        // Only the embedded PK.seed || PK.root is compared; a pub equal to the
        // secret half (SK.seed || SK.prf) must still be refused.
        let (sk, _) = key_pair();
        let secret_half = sk[..32].to_vec();
        assert_eq!(
            validate_key(params(Some(SHA2), Some(&secret_half), Some(&sk))).unwrap_err(),
            SlhDsaKeyError::PrivateKeyDoesNotMatchPublicKey
        );
    }

    #[test]
    fn public_key_must_not_carry_priv() {
        let (sk, pk) = key_pair();
        assert_eq!(
            validate_public_key(params(Some(SHA2), Some(&pk), Some(&sk))).unwrap_err(),
            SlhDsaKeyError::PrivateKeyInPublicKey
        );
    }

    #[test]
    fn errors_and_debug_never_print_key_bytes() {
        let (sk, pk) = key_pair();
        let key = validate_key(params(Some(SHA2), Some(&pk), Some(&sk))).unwrap();
        let shown = format!("{key:?} {:?}", params(Some(SHA2), Some(&pk), Some(&sk)));
        assert!(shown.contains("<redacted>"));
        assert!(!shown.contains("0, 1, 2"));
        let err = validate_key(params(Some(SHA2), Some(&pk[..31]), None)).unwrap_err();
        assert_eq!(err.to_string(), "SLH-DSA pub is 31 bytes, expected 32");
    }
}
