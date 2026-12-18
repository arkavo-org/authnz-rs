//! The one reader of a WebAuthn credential's public-key algorithm.
//!
//! Registration, the token's `cnf`, the credential attestation and the
//! did:key each matched the library's key type themselves, each with a
//! wildcard arm for "anything else". They now match [`CredentialKey`] with no
//! wildcard: a key that becomes usable beyond sign-in is a new variant, and
//! none of them compiles until it has decided what to do with it.
//!
//! Nothing here changes what the server accepts. Registration stores ES256
//! (P-256) credentials only, as it has since 0.54.1. From the first `cnf`
//! (2026-05-24) until then a credential was stored before its `cnf` was
//! built, so the finish refused an RS256 passkey it had already written, and
//! before that it accepted one outright: an older row may hold an RS256 key.
//! Sign-in verifies whatever the stored key is, through the library.

use webauthn_rs::prelude::{COSEAlgorithm, COSEKey, COSEKeyType, ECDSACurve, EDDSACurve, Passkey};

/// The signature algorithm of a stored credential, as its key declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialAlgorithm {
    /// ECDSA P-256 with SHA-256.
    Es256,
    /// ECDSA P-384 with SHA-384.
    Es384,
    /// ECDSA P-521 with SHA-512.
    Es512,
    Ed25519,
    Ed448,
    /// RSA, PKCS#1 v1.5 or PSS, any SHA-2 hash.
    Rsa,
    /// The key and the algorithm it declares do not belong together (a P-256
    /// point declared ES384, a coordinate of the wrong length). No
    /// consumer accepts one. A stored P-256 key is never one: the library
    /// stores an EC2 key only with coordinates of its curve's length, and
    /// registration has only ever allowed ES256 and RS256 as the declared
    /// algorithm, so every stored P-256 point is declared ES256.
    Mismatched,
}

impl CredentialAlgorithm {
    /// Every algorithm, for tests that must cover each.
    pub const ALL: [Self; 7] = [
        Self::Es256,
        Self::Es384,
        Self::Es512,
        Self::Ed25519,
        Self::Ed448,
        Self::Rsa,
        Self::Mismatched,
    ];

    /// A fixed name for logs.
    pub fn label(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::Rsa => "RSA",
            Self::Mismatched => "mismatched",
        }
    }
}

/// The algorithms `finish_register` stores a new credential for.
///
/// An algorithm joins this list only once every consumer of
/// [`CredentialKey`] binds it: the registration token's `cnf`, the credential
/// attestation and the did:key. Each of those is a wire contract with another
/// team (`docs/passkey-credential-attestation.md`, the platform's `cnf`
/// check), so growing the list is never a change to this file alone.
pub const REGISTRATION_ACCEPTS: &[CredentialAlgorithm] = &[CredentialAlgorithm::Es256];

/// Whether `finish_register` stores a new credential of this algorithm.
pub fn registration_accepts(algorithm: CredentialAlgorithm) -> bool {
    REGISTRATION_ACCEPTS.contains(&algorithm)
}

/// A stored credential's public key, as the rest of the server may use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKey<'a> {
    /// ES256: a P-256 point, 32-byte coordinates.
    P256 { x: &'a [u8; 32], y: &'a [u8; 32] },
    /// A key nothing but sign-in reads: it has no `cnf`, no credential
    /// attestation and no did:key. This says nothing about whether sign-in
    /// works: that is the library's to decide, and webauthn-rs 0.5 verifies
    /// only ES256, RS256 and EdDSA signatures.
    Unbound(CredentialAlgorithm),
}

impl<'a> CredentialKey<'a> {
    pub fn of(passkey: &'a Passkey) -> Self {
        Self::from_cose(passkey.get_public_key())
    }

    /// Classifies the library's key. The key type is matched without a
    /// wildcard, so a key type a later library adds does not compile here
    /// until it is classified.
    pub fn from_cose(key: &'a COSEKey) -> Self {
        let algorithm = match &key.key {
            COSEKeyType::EC_EC2(ec2) => match (&ec2.curve, &key.type_) {
                (ECDSACurve::SECP256R1, COSEAlgorithm::ES256) => {
                    let x: &[u8] = ec2.x.as_ref();
                    let y: &[u8] = ec2.y.as_ref();
                    match (<&[u8; 32]>::try_from(x), <&[u8; 32]>::try_from(y)) {
                        (Ok(x), Ok(y)) => return Self::P256 { x, y },
                        _ => CredentialAlgorithm::Mismatched,
                    }
                }
                (ECDSACurve::SECP384R1, COSEAlgorithm::ES384)
                    if ec2.x.len() == 48 && ec2.y.len() == 48 =>
                {
                    CredentialAlgorithm::Es384
                }
                (ECDSACurve::SECP521R1, COSEAlgorithm::ES512)
                    if ec2.x.len() == 66 && ec2.y.len() == 66 =>
                {
                    CredentialAlgorithm::Es512
                }
                _ => CredentialAlgorithm::Mismatched,
            },
            COSEKeyType::EC_OKP(okp) => match (&okp.curve, &key.type_) {
                (EDDSACurve::ED25519, COSEAlgorithm::EDDSA) if okp.x.len() == 32 => {
                    CredentialAlgorithm::Ed25519
                }
                (EDDSACurve::ED448, COSEAlgorithm::EDDSA) if okp.x.len() == 57 => {
                    CredentialAlgorithm::Ed448
                }
                _ => CredentialAlgorithm::Mismatched,
            },
            COSEKeyType::RSA(_) => match key.type_ {
                COSEAlgorithm::RS256
                | COSEAlgorithm::RS384
                | COSEAlgorithm::RS512
                | COSEAlgorithm::PS256
                | COSEAlgorithm::PS384
                | COSEAlgorithm::PS512 => CredentialAlgorithm::Rsa,
                _ => CredentialAlgorithm::Mismatched,
            },
        };
        Self::Unbound(algorithm)
    }

    pub fn algorithm(&self) -> CredentialAlgorithm {
        match self {
            Self::P256 { .. } => CredentialAlgorithm::Es256,
            Self::Unbound(algorithm) => *algorithm,
        }
    }
}

/// The largest credential public key and signature the request limits are
/// checked against: ML-DSA-87 (FIPS 204), the largest of the lattice
/// signatures. No WebAuthn credential uses it today; the sizes are here so a
/// limit is never lowered, or a format fixed, below what a larger algorithm
/// would need. Hash-based signatures (SLH-DSA, up to 49,856 bytes) are not
/// budgeted for: one does not fit a 64 KiB request body once base64url'd.
pub const BUDGET_PUBLIC_KEY_BYTES: usize = 2592;
pub const BUDGET_SIGNATURE_BYTES: usize = 4627;

/// The length of `bytes` bytes as base64url, padding included.
pub const fn base64url_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

/// The most a WebAuthn finish body needs for its key and signatures: a new
/// credential's key with a self-attestation over it, or an assertion, plus
/// 4 KiB for the client data, the authenticator data, the ids and the JSON
/// around them. The request body limit is asserted against this.
pub const BUDGET_CEREMONY_BODY_BYTES: usize =
    base64url_len(BUDGET_PUBLIC_KEY_BYTES + 2 * BUDGET_SIGNATURE_BYTES) + 4096;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p256::elliptic_curve::Generate;
    use webauthn_rs::prelude::{COSEEC2Key, COSEOKPKey, COSERSAKey};

    fn ec2(curve: ECDSACurve, declared: COSEAlgorithm, coordinate: usize) -> COSEKey {
        COSEKey {
            type_: declared,
            key: COSEKeyType::EC_EC2(COSEEC2Key {
                curve,
                x: vec![7u8; coordinate].into(),
                y: vec![9u8; coordinate].into(),
            }),
        }
    }

    fn okp(curve: EDDSACurve, declared: COSEAlgorithm, coordinate: usize) -> COSEKey {
        COSEKey {
            type_: declared,
            key: COSEKeyType::EC_OKP(COSEOKPKey {
                curve,
                x: vec![7u8; coordinate].into(),
            }),
        }
    }

    fn rsa(declared: COSEAlgorithm) -> COSEKey {
        COSEKey {
            type_: declared,
            key: COSEKeyType::RSA(COSERSAKey {
                n: vec![7u8; 256].into(),
                e: [1, 0, 1],
            }),
        }
    }

    /// A key of each algorithm, shaped as the library stores it. The
    /// P-256 one is a real point, generated here.
    pub(crate) fn sample(algorithm: CredentialAlgorithm) -> COSEKey {
        match algorithm {
            CredentialAlgorithm::Es256 => {
                let secret = p256::ecdsa::SigningKey::generate();
                let point = secret.verifying_key().to_sec1_point(false);
                COSEKey {
                    type_: COSEAlgorithm::ES256,
                    key: COSEKeyType::EC_EC2(COSEEC2Key {
                        curve: ECDSACurve::SECP256R1,
                        x: point.x().expect("x").to_vec().into(),
                        y: point.y().expect("y").to_vec().into(),
                    }),
                }
            }
            CredentialAlgorithm::Es384 => ec2(ECDSACurve::SECP384R1, COSEAlgorithm::ES384, 48),
            CredentialAlgorithm::Es512 => ec2(ECDSACurve::SECP521R1, COSEAlgorithm::ES512, 66),
            CredentialAlgorithm::Ed25519 => okp(EDDSACurve::ED25519, COSEAlgorithm::EDDSA, 32),
            CredentialAlgorithm::Ed448 => okp(EDDSACurve::ED448, COSEAlgorithm::EDDSA, 57),
            CredentialAlgorithm::Rsa => rsa(COSEAlgorithm::RS256),
            CredentialAlgorithm::Mismatched => ec2(ECDSACurve::SECP256R1, COSEAlgorithm::ES384, 32),
        }
    }

    #[test]
    fn every_algorithm_is_read_back_from_its_key() {
        for algorithm in CredentialAlgorithm::ALL {
            let key = sample(algorithm);
            assert_eq!(
                CredentialKey::from_cose(&key).algorithm(),
                algorithm,
                "{}",
                algorithm.label()
            );
        }
    }

    #[test]
    fn a_p256_key_gives_its_own_coordinates() {
        let key = sample(CredentialAlgorithm::Es256);
        let COSEKeyType::EC_EC2(stored) = &key.key else {
            panic!("not EC2");
        };
        let (stored_x, stored_y): (&[u8], &[u8]) = (stored.x.as_ref(), stored.y.as_ref());
        match CredentialKey::from_cose(&key) {
            CredentialKey::P256 { x, y } => {
                assert_eq!(x.as_slice(), stored_x);
                assert_eq!(y.as_slice(), stored_y);
            }
            other => panic!("{other:?}"),
        }
    }

    /// Only ES256 on P-256 with 32-byte coordinates is ever bound.
    #[test]
    fn nothing_but_es256_p256_is_bound() {
        for algorithm in CredentialAlgorithm::ALL {
            let key = sample(algorithm);
            let bound = matches!(CredentialKey::from_cose(&key), CredentialKey::P256 { .. });
            assert_eq!(
                bound,
                algorithm == CredentialAlgorithm::Es256,
                "{}",
                algorithm.label()
            );
        }
    }

    #[test]
    fn a_key_that_disagrees_with_its_algorithm_is_mismatched() {
        let mismatched = [
            ec2(ECDSACurve::SECP256R1, COSEAlgorithm::ES384, 32),
            ec2(ECDSACurve::SECP256R1, COSEAlgorithm::RS256, 32),
            ec2(ECDSACurve::SECP384R1, COSEAlgorithm::ES256, 48),
            ec2(ECDSACurve::SECP521R1, COSEAlgorithm::ES384, 66),
            // A P-256 point with a short or long coordinate.
            ec2(ECDSACurve::SECP256R1, COSEAlgorithm::ES256, 31),
            ec2(ECDSACurve::SECP256R1, COSEAlgorithm::ES256, 33),
            // Any other curve with a coordinate of another curve's length.
            ec2(ECDSACurve::SECP384R1, COSEAlgorithm::ES384, 32),
            ec2(ECDSACurve::SECP521R1, COSEAlgorithm::ES512, 48),
            okp(EDDSACurve::ED25519, COSEAlgorithm::EDDSA, 0),
            okp(EDDSACurve::ED448, COSEAlgorithm::EDDSA, 32),
            okp(EDDSACurve::ED25519, COSEAlgorithm::ES256, 32),
            rsa(COSEAlgorithm::ES256),
            rsa(COSEAlgorithm::EDDSA),
            rsa(COSEAlgorithm::INSECURE_RS1),
        ];
        for key in &mismatched {
            assert_eq!(
                CredentialKey::from_cose(key),
                CredentialKey::Unbound(CredentialAlgorithm::Mismatched),
                "{key:?}"
            );
        }
    }

    #[test]
    fn every_rsa_scheme_reads_as_rsa() {
        for declared in [
            COSEAlgorithm::RS256,
            COSEAlgorithm::RS384,
            COSEAlgorithm::RS512,
            COSEAlgorithm::PS256,
            COSEAlgorithm::PS384,
            COSEAlgorithm::PS512,
        ] {
            assert_eq!(
                CredentialKey::from_cose(&rsa(declared)),
                CredentialKey::Unbound(CredentialAlgorithm::Rsa)
            );
        }
    }

    /// Registration accepts ES256 and nothing else. Changing this list
    /// changes the wire: read [`REGISTRATION_ACCEPTS`] first.
    #[test]
    fn registration_accepts_es256_only() {
        assert_eq!(REGISTRATION_ACCEPTS, &[CredentialAlgorithm::Es256]);
        for algorithm in CredentialAlgorithm::ALL {
            assert_eq!(
                registration_accepts(algorithm),
                algorithm == CredentialAlgorithm::Es256,
                "{}",
                algorithm.label()
            );
        }
    }

    /// An accepted algorithm is never an unbound key here. That each
    /// consumer really converts it is tested beside the consumer:
    /// `every_algorithm_registration_accepts_has_a_cnf` (`cwt.rs`),
    /// `every_algorithm_registration_accepts_is_attestable` (`passkeys.rs`)
    /// and `every_algorithm_registration_accepts_becomes_a_did_key`
    /// (`webvh.rs`).
    #[test]
    fn every_accepted_algorithm_is_bound() {
        for algorithm in REGISTRATION_ACCEPTS {
            let key = sample(*algorithm);
            assert!(
                !matches!(CredentialKey::from_cose(&key), CredentialKey::Unbound(_)),
                "{}",
                algorithm.label()
            );
        }
    }

    #[test]
    fn base64url_len_counts_padding() {
        assert_eq!(base64url_len(0), 0);
        assert_eq!(base64url_len(1), 4);
        assert_eq!(base64url_len(3), 4);
        assert_eq!(base64url_len(4), 8);
        assert_eq!(base64url_len(BUDGET_SIGNATURE_BYTES), 6172);
    }
}
