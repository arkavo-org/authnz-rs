//! Passkey credential attestations (#104): the IdP's signed statement that a
//! passkey credential belonged to an Arkavo account.
//!
//! Catalog v2 (tdf-iroh-s3#27) has a creator sign a catalog pointer with
//! their passkey. Viewers and the node learn which account the passkey
//! belongs to from this record, without trusting the node. The wire format is
//! [docs/passkey-credential-attestation.md](../docs/passkey-credential-attestation.md):
//!
//! - COSE_Sign1 (tag 18, never the CWT tag 61), ES256, empty external AAD.
//! - Protected header: `alg` ES256, `kid` (a key in `/.well-known/cose-keys`),
//!   `content type` (label 3) = [`CONTENT_TYPE`]. CWTs carry no content type.
//! - Payload: a CBOR map with exactly seven text keys: `typ` ([`TYP`]),
//!   `iss`, `sub`, `credentialId` (bytes), `publicKey` (COSE_Key: kty EC2,
//!   crv P-256, x, y), `rpId`, `iat`.
//!
//! - Protected header label 15 (RFC 9597 "CWT Claims", since 0.55.0): a map
//!   with the one text key `arkavo_handle`, the account's permanent handle.
//!   Released readers require exactly the seven payload keys and ignore
//!   unknown protected labels, so the handle rides here, never in the
//!   payload. Omitted for a handle that is not `<username>.arkavo.social`
//!   ([`attestable_handle`]).
//!
//! It has no `exp`: it says the credential belonged to `sub` at `iat`, and a
//! pointer signed later, while the creator is offline, must still verify.
//! Only what never changes may ride in it: the handle is permanent; a
//! changeable display name never goes here.
//! Revocation is the status route's job. It must never verify as a CWT:
//! `cwt::verify` refuses it three ways (no tag 61, a content type, a `typ`
//! claim), and it has no `aud`, `exp` or `scope` besides.

use crate::constants::{HANDLE_SUFFIX, is_valid_username};
use crate::cwt::CwtError;
pub use crate::purpose_token::HANDLE_CLAIM;
use ciborium::value::Value;
use coset::{CborSerializable, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable, iana};
use p256::ecdsa::VerifyingKey;

/// The payload's `typ`. Every CWT verifier refuses a payload carrying it.
pub const TYP: &str = "arkavo-passkey-credential";

/// The protected header's `content type` (label 3).
pub const CONTENT_TYPE: &str = "application/arkavo-passkey-credential+cbor";

/// The protected-header label of RFC 9597 "CWT Claims", which carries
/// [`HANDLE_CLAIM`]. Never listed in `crit`.
pub const CWT_CLAIMS_LABEL: i64 = 15;

/// Readers refuse an attestation longer than this, so identity never mints
/// one.
pub const MAX_ATTESTATION_BYTES: usize = 4096;

/// The cap for an ML-DSA-87 attestation (about 5 KB): the ML-DSA-87 wire
/// contract guarantees at most this, and readers raise their cap to 16,384
/// before the cutover. Released readers refuse anything over
/// [`MAX_ATTESTATION_BYTES`], so no production signer uses it yet.
pub const MAX_ATTESTATION_BYTES_ML_DSA_87: usize = 8192;

/// The most a reader accepts for an ML-DSA-87 attestation (the ML-DSA-87
/// wire contract: every reader's cap is 16,384). Above what identity mints
/// ([`MAX_ATTESTATION_BYTES_ML_DSA_87`]), which is the guarantee bundles are
/// sized on; this is decode headroom, never a reason to mint bigger.
pub const MAX_ATTESTATION_READ_BYTES: usize = 16_384;

/// The payload's keys, in the order they are written.
const KEYS: [&str; 7] = [
    "typ",
    "iss",
    "sub",
    "credentialId",
    "publicKey",
    "rpId",
    "iat",
];

/// A credential attestation's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialAttestation {
    pub iss: String,
    /// The account's `sub`, exactly as in its CWTs (the bare account UUID
    /// of the passkey auth CWT).
    pub sub: String,
    pub credential_id: Vec<u8>,
    /// The credential's P-256 public key, as stored at registration.
    pub x: [u8; 32],
    pub y: [u8; 32],
    pub rp_id: String,
    pub iat: i64,
    /// The account's permanent handle, carried in protected-header label 15
    /// ([`CWT_CLAIMS_LABEL`]), never in the payload. `None` on attestations
    /// from before 0.55.0, and for a handle [`attestable_handle`] refuses.
    pub handle: Option<String>,
}

/// `handle` if it is exactly `<username>.arkavo.social` with a username that
/// passes the registration rule (lowercase ASCII letters, digits and inner
/// hyphens, 1 to 63), the shape readers accept; `None` otherwise.
pub fn attestable_handle(handle: &str) -> Option<String> {
    handle
        .strip_suffix(HANDLE_SUFFIX)
        .filter(|username| is_valid_username(username))
        .map(|_| handle.to_string())
}

/// The credential's public key as a COSE_Key: kty, crv, x and y only.
fn public_key_cbor(x: &[u8; 32], y: &[u8; 32]) -> Value {
    Value::Map(vec![
        (
            Value::Integer((iana::KeyParameter::Kty as i64).into()),
            Value::Integer((iana::KeyType::EC2 as i64).into()),
        ),
        (
            Value::Integer((iana::Ec2KeyParameter::Crv as i64).into()),
            Value::Integer((iana::EllipticCurve::P_256 as i64).into()),
        ),
        (
            Value::Integer((iana::Ec2KeyParameter::X as i64).into()),
            Value::Bytes(x.to_vec()),
        ),
        (
            Value::Integer((iana::Ec2KeyParameter::Y as i64).into()),
            Value::Bytes(y.to_vec()),
        ),
    ])
}

/// Sign `a` with `key` under `kid`: the tagged COSE_Sign1 bytes.
///
/// The protected header is deterministically encoded (RFC 8949 §4.2.1): the
/// labels 1, 3, 4 and, with a handle, 15, all definite-length. A handle that
/// [`attestable_handle`] refuses is an error, never dropped silently.
pub fn mint(
    a: &CredentialAttestation,
    key: &impl crate::signer::CoseSigner,
    kid: &[u8],
) -> Result<Vec<u8>, CwtError> {
    let unsigned = unsigned(a, key.algorithm(), kid)?;
    finish(crate::signer::sign_now(unsigned, key))
}

/// [`mint`] with a signer that may wait (the KMS key, #208).
pub async fn mint_with(
    a: &CredentialAttestation,
    key: &dyn crate::signer::AsyncCoseSigner,
    kid: &[u8],
) -> Result<Vec<u8>, CwtError> {
    let unsigned = unsigned(a, key.algorithm(), kid)?;
    finish(crate::signer::sign_later(unsigned, key).await?)
}

/// The attestation's COSE_Sign1, its signature still empty.
fn unsigned(
    a: &CredentialAttestation,
    alg: iana::Algorithm,
    kid: &[u8],
) -> Result<coset::CoseSign1, CwtError> {
    let mut protected = HeaderBuilder::new()
        .algorithm(alg)
        .key_id(kid.to_vec())
        .content_type(CONTENT_TYPE.to_string());
    if let Some(handle) = &a.handle {
        if attestable_handle(handle).is_none() {
            return Err(CwtError::Malformed);
        }
        protected = protected.value(
            CWT_CLAIMS_LABEL,
            Value::Map(vec![(
                Value::Text(HANDLE_CLAIM.into()),
                Value::Text(handle.clone()),
            )]),
        );
    }
    Ok(CoseSign1Builder::new()
        .protected(protected.build())
        .payload(payload_bytes(a)?)
        .build())
}

/// The signed attestation (tag 18), refused above what readers take.
fn finish(sign1: coset::CoseSign1) -> Result<Vec<u8>, CwtError> {
    let ml_dsa =
        sign1.protected.header.alg == Some(coset::Algorithm::Assigned(iana::Algorithm::ML_DSA_87));
    let bytes = sign1.to_tagged_vec().map_err(|_| CwtError::Malformed)?;
    let cap = if ml_dsa {
        MAX_ATTESTATION_BYTES_ML_DSA_87
    } else {
        MAX_ATTESTATION_BYTES
    };
    if bytes.len() > cap {
        return Err(CwtError::Malformed);
    }
    Ok(bytes)
}

/// The payload: exactly the seven keys, in [`KEYS`] order.
fn payload_bytes(a: &CredentialAttestation) -> Result<Vec<u8>, CwtError> {
    let payload = Value::Map(vec![
        (Value::Text("typ".into()), Value::Text(TYP.into())),
        (Value::Text("iss".into()), Value::Text(a.iss.clone())),
        (Value::Text("sub".into()), Value::Text(a.sub.clone())),
        (
            Value::Text("credentialId".into()),
            Value::Bytes(a.credential_id.clone()),
        ),
        (Value::Text("publicKey".into()), public_key_cbor(&a.x, &a.y)),
        (Value::Text("rpId".into()), Value::Text(a.rp_id.clone())),
        (Value::Text("iat".into()), Value::Integer(a.iat.into())),
    ]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&payload, &mut bytes).map_err(|_| CwtError::Malformed)?;
    Ok(bytes)
}

/// Verify an attestation's signature and shape against the key its `kid`
/// names in `keys`, as a consumer would (tdf-iroh-s3, Creator, arkavo-ios
/// implement the same rules and select the key from `cose-keys` by `kid`;
/// this one pins them in tests). Accepts tag 18 or untagged; refuses the CWT
/// tag. Checking `iss`, `rpId` and `sub` against expectations is the caller's.
///
/// The handle is read as released readers read it ([`handle_of`]): a
/// malformed label 15 is no handle, never a refusal. A label that appears
/// twice in the protected header is refused (coset's parse), as readers do.
pub fn verify(bytes: &[u8], keys: &crate::keys::KeySet) -> Result<CredentialAttestation, CwtError> {
    if bytes.len() > MAX_ATTESTATION_READ_BYTES || bytes.starts_with(&crate::cwt::CWT_TAG_PREFIX) {
        return Err(CwtError::Malformed);
    }
    let sign1 = coset::CoseSign1::from_tagged_slice(bytes)
        .or_else(|_| coset::CoseSign1::from_slice(bytes))
        .map_err(|_| CwtError::Malformed)?;
    let header = &sign1.protected.header;
    let cap = match header.alg {
        Some(coset::Algorithm::Assigned(iana::Algorithm::ES256)) => MAX_ATTESTATION_BYTES,
        Some(coset::Algorithm::Assigned(iana::Algorithm::ML_DSA_87)) => MAX_ATTESTATION_READ_BYTES,
        _ => return Err(CwtError::UnsupportedAlg),
    };
    if bytes.len() > cap {
        return Err(CwtError::Malformed);
    }
    if header.content_type != Some(coset::ContentType::Text(CONTENT_TYPE.into()))
        || !header.crit.is_empty()
        || sign1.unprotected != coset::Header::default()
    {
        return Err(CwtError::Malformed);
    }
    keys.verify_sign1(&sign1)?;
    let payload = sign1.payload.as_ref().ok_or(CwtError::Malformed)?;
    let mut attestation = parse_payload(payload)?;
    attestation.handle = handle_of(header);
    Ok(attestation)
}

/// The handle in protected-header label 15: a map whose text key
/// [`HANDLE_CLAIM`] appears exactly once with a text value that
/// [`attestable_handle`] accepts. Anything else (not a map, the key missing
/// or twice, another type, another shape) is no handle; other keys are
/// ignored.
fn handle_of(header: &coset::Header) -> Option<String> {
    let (_, claims) = header
        .rest
        .iter()
        .find(|(label, _)| *label == coset::Label::Int(CWT_CLAIMS_LABEL))?;
    let Value::Map(entries) = claims else {
        return None;
    };
    let mut found = entries
        .iter()
        .filter(|(k, _)| matches!(k, Value::Text(t) if t == HANDLE_CLAIM));
    match (found.next(), found.next()) {
        (Some((_, Value::Text(handle))), None) => attestable_handle(handle),
        _ => None,
    }
}

fn parse_payload(bytes: &[u8]) -> Result<CredentialAttestation, CwtError> {
    let mut cursor = std::io::Cursor::new(bytes);
    let value: Value = ciborium::de::from_reader(&mut cursor).map_err(|_| CwtError::Malformed)?;
    if cursor.position() as usize != bytes.len() {
        return Err(CwtError::Malformed);
    }
    let Value::Map(entries) = value else {
        return Err(CwtError::Malformed);
    };
    // Exactly the seven keys, each once.
    if entries.len() != KEYS.len() {
        return Err(CwtError::Malformed);
    }
    let get = |name: &str| {
        let mut found = entries
            .iter()
            .filter(|(k, _)| matches!(k, Value::Text(t) if t == name));
        match (found.next(), found.next()) {
            (Some((_, v)), None) => Ok(v),
            _ => Err(CwtError::Malformed),
        }
    };
    let text = |name: &str| match get(name)? {
        Value::Text(t) => Ok(t.clone()),
        _ => Err(CwtError::Malformed),
    };
    if text("typ")? != TYP {
        return Err(CwtError::Malformed);
    }
    let credential_id = match get("credentialId")? {
        Value::Bytes(b) if !b.is_empty() => b.clone(),
        _ => return Err(CwtError::Malformed),
    };
    let iat = match get("iat")? {
        Value::Integer(i) => i64::try_from(i128::from(*i)).map_err(|_| CwtError::Malformed)?,
        _ => return Err(CwtError::Malformed),
    };
    let (x, y) = parse_public_key(get("publicKey")?)?;
    Ok(CredentialAttestation {
        iss: text("iss")?,
        sub: text("sub")?,
        credential_id,
        x,
        y,
        rp_id: text("rpId")?,
        iat,
        handle: None,
    })
}

fn parse_public_key(v: &Value) -> Result<([u8; 32], [u8; 32]), CwtError> {
    let Value::Map(entries) = v else {
        return Err(CwtError::Malformed);
    };
    let get = |label: i64| {
        let mut found = entries
            .iter()
            .filter(|(k, _)| matches!(k, Value::Integer(i) if i128::from(*i) == label as i128));
        match (found.next(), found.next()) {
            (Some((_, v)), None) => Ok(v),
            _ => Err(CwtError::Malformed),
        }
    };
    let int = |label: i64| match get(label)? {
        Value::Integer(i) => Ok(i128::from(*i)),
        _ => Err(CwtError::Malformed),
    };
    let coord = |label: i64| match get(label)? {
        Value::Bytes(b) => <[u8; 32]>::try_from(b.as_slice()).map_err(|_| CwtError::Malformed),
        _ => Err(CwtError::Malformed),
    };
    if int(iana::KeyParameter::Kty as i64)? != iana::KeyType::EC2 as i128
        || int(iana::Ec2KeyParameter::Crv as i64)? != iana::EllipticCurve::P_256 as i128
    {
        return Err(CwtError::UnsupportedKeyType);
    }
    let x = coord(iana::Ec2KeyParameter::X as i64)?;
    let y = coord(iana::Ec2KeyParameter::Y as i64)?;
    // The point must be on the curve.
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x);
    sec1[33..].copy_from_slice(&y);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| CwtError::UnsupportedKeyType)?;
    Ok((x, y))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer};
    use p256::elliptic_curve::Generate;

    fn sample(credential_key: &VerifyingKey) -> CredentialAttestation {
        let point = credential_key.to_sec1_point(false);
        CredentialAttestation {
            iss: "https://identity.arkavo.net".into(),
            sub: "0a1b2c3d-0000-4000-8000-000000000001".into(),
            credential_id: vec![1, 2, 3, 4, 5, 6, 7, 8],
            x: (*point.x().unwrap()).into(),
            y: (*point.y().unwrap()).into(),
            rp_id: "identity.arkavo.net".into(),
            iat: 1_760_000_000,
            handle: None,
        }
    }

    fn keys() -> (SigningKey, VerifyingKey, CredentialAttestation) {
        let sk = SigningKey::generate();
        let vk = *sk.verifying_key();
        let cred = SigningKey::generate();
        (sk, vk, sample(cred.verifying_key()))
    }

    /// The fixed inputs of the golden vector (shared with tdf-iroh-s3's
    /// fixture): IdP key scalar 0x42 * 32, credential key scalar 0x07 * 32.
    fn golden() -> (SigningKey, CredentialAttestation) {
        let sk = SigningKey::from_slice(&[0x42; 32]).unwrap();
        let cred = SigningKey::from_slice(&[0x07; 32]).unwrap();
        let mut a = sample(cred.verifying_key());
        a.credential_id = (0u8..16).collect();
        (sk, a)
    }

    const GOLDEN_KID: &[u8] = b"arkavo-fixture-kid-1";

    /// A one-key set: `vk` under `kid`.
    fn set(vk: &VerifyingKey, kid: &[u8]) -> crate::keys::KeySet {
        crate::keys::KeySet::new(*vk, kid.to_vec())
    }

    /// The exact bytes the encoder produces for [`golden`]: ES256 here is
    /// deterministic (RFC 6979), so any change to the encoding shows up as a
    /// diff. tdf-iroh-s3 verifies this same vector; changing it breaks them.
    const GOLDEN_ATTESTATION: &str = "d2845846a3012603782a6170706c69636174696f6e2f61726b61766f2d706173736b65792d63726564656e7469616c2b63626f72045461726b61766f2d666978747572652d6b69642d31a0590100a763747970781961726b61766f2d706173736b65792d63726564656e7469616c63697373781b68747470733a2f2f6964656e746974792e61726b61766f2e6e657463737562782430613162326333642d303030302d343030302d383030302d3030303030303030303030316c63726564656e7469616c496450000102030405060708090a0b0c0d0e0f697075626c69634b6579a4010220012158201e18532fd4754c02f3041d9c75ceb33b83ffd81ac7ce4fe882ccb1c98bc5896e225820a46c311c4e2ff40dd96a3653e6e45445d32dfe486eced75c7a90c6a18881c0a36472704964736964656e746974792e61726b61766f2e6e6574636961741a68e778005840f568be35ab831986618bee8fc0b863cbb02169a3b8e870cc4a02a96982387707e21a8551a68a3f9c7349042b24bde95cba23692298a8df9760407c49d5821557";

    #[test]
    fn golden_vector() {
        let (sk, a) = golden();
        let bytes = mint(&a, &sk, GOLDEN_KID).unwrap();
        assert_eq!(hex::encode(&bytes), GOLDEN_ATTESTATION);
        let issuer = sk.verifying_key().to_sec1_point(false);
        assert_eq!(
            hex::encode(issuer.as_bytes()),
            "043ad3861a95621392516bb593ef05583ed2e5866f5cb6260a3017237fd89b90af\
             d0961c7e37075a6791a39c61f56295b02b6d26567b615e60aa41ee1c8e83388d"
        );
        let parsed = verify(
            &hex::decode(GOLDEN_ATTESTATION).unwrap(),
            &set(sk.verifying_key(), GOLDEN_KID),
        )
        .unwrap();
        assert_eq!(parsed, a);
        assert_eq!(
            hex::encode(parsed.x),
            "1e18532fd4754c02f3041d9c75ceb33b83ffd81ac7ce4fe882ccb1c98bc5896e"
        );
        assert_eq!(
            hex::encode(parsed.y),
            "a46c311c4e2ff40dd96a3653e6e45445d32dfe486eced75c7a90c6a18881c0a3"
        );
    }

    #[test]
    fn roundtrip() {
        let (sk, vk, a) = keys();
        let bytes = mint(&a, &sk, b"kid").unwrap();
        assert_eq!(verify(&bytes, &set(&vk, b"kid")).unwrap(), a);
    }

    /// The layout tdf-iroh-s3 verifies, byte by byte where it matters.
    #[test]
    fn wire_layout() {
        let (sk, _, a) = keys();
        let bytes = mint(&a, &sk, b"the-kid").unwrap();
        // COSE_Sign1 tag 18 (0xD2), never the CWT tag 61.
        assert_eq!(bytes[0], 0xD2);
        let sign1 = coset::CoseSign1::from_tagged_slice(&bytes).unwrap();
        let h = &sign1.protected.header;
        assert_eq!(
            h.alg,
            Some(coset::Algorithm::Assigned(iana::Algorithm::ES256))
        );
        assert_eq!(h.key_id, b"the-kid");
        assert_eq!(
            h.content_type,
            Some(coset::ContentType::Text(CONTENT_TYPE.into()))
        );
        assert!(h.crit.is_empty());
        assert!(sign1.unprotected.is_empty());

        let payload: Value = ciborium::de::from_reader(sign1.payload.as_deref().unwrap()).unwrap();
        let Value::Map(entries) = payload else {
            panic!("payload is not a map")
        };
        let names: Vec<&str> = entries
            .iter()
            .map(|(k, _)| k.as_text().expect("text key"))
            .collect();
        assert_eq!(names, KEYS);
        let field = |n: &str| {
            &entries
                .iter()
                .find(|(k, _)| k.as_text() == Some(n))
                .unwrap()
                .1
        };
        assert_eq!(field("typ").as_text(), Some(TYP));
        assert_eq!(field("credentialId").as_bytes(), Some(&a.credential_id));
        assert_eq!(
            field("iat").as_integer().map(i128::from),
            Some(1_760_000_000)
        );
        let Value::Map(pk) = field("publicKey") else {
            panic!("publicKey is not a map")
        };
        let labels: Vec<i128> = pk
            .iter()
            .map(|(k, _)| i128::from(k.as_integer().unwrap()))
            .collect();
        // kty, crv, x, y; no alg, no kid.
        assert_eq!(labels, [1, -1, -2, -3]);
        assert_eq!(pk[0].1.as_integer().map(i128::from), Some(2));
        assert_eq!(pk[1].1.as_integer().map(i128::from), Some(1));
    }

    #[test]
    fn untagged_is_accepted() {
        let (sk, vk, a) = keys();
        let tagged = mint(&a, &sk, b"kid").unwrap();
        let untagged = coset::CoseSign1::from_tagged_slice(&tagged)
            .unwrap()
            .to_vec()
            .unwrap();
        assert_eq!(verify(&untagged, &set(&vk, b"kid")).unwrap(), a);
    }

    #[test]
    fn wrong_key_is_refused() {
        let (sk, _, a) = keys();
        let bytes = mint(&a, &sk, b"kid").unwrap();
        let other = *SigningKey::generate().verifying_key();
        assert!(matches!(
            verify(&bytes, &set(&other, b"kid")),
            Err(CwtError::InvalidSignature)
        ));
    }

    /// #107 acceptance: an attestation minted under key A still verifies after
    /// the signer switches to key B while A stays listed as verify-only, and
    /// stops verifying once A is dropped from the set.
    #[test]
    fn verifies_under_a_retired_key_while_it_is_listed() {
        let (sk_a, vk_a, a) = keys();
        let kid_a = crate::keys::thumbprint_kid(&vk_a).unwrap();
        let before = mint(&a, &sk_a, &kid_a).unwrap();

        let sk_b = SigningKey::generate();
        let vk_b = *sk_b.verifying_key();
        let kid_b = crate::keys::thumbprint_kid(&vk_b).unwrap();
        let mut rotated = crate::keys::KeySet::new(vk_b, kid_b.clone());
        rotated.add_verify_only(vk_a, kid_a).unwrap();

        assert_eq!(verify(&before, &rotated).unwrap(), a);
        let after = mint(&a, &sk_b, &kid_b).unwrap();
        assert_eq!(verify(&after, &rotated).unwrap(), a);

        let a_dropped = crate::keys::KeySet::new(vk_b, kid_b);
        assert!(matches!(
            verify(&before, &a_dropped),
            Err(CwtError::UnknownKey)
        ));
    }

    /// The point of the separate format: an attestation is never a token,
    /// even re-wrapped in the CWT tag and fed to the CWT verifier with the
    /// key that signed it.
    #[test]
    fn never_verifies_as_a_cwt() {
        let (sk, vk, a) = keys();
        let bytes = mint(&a, &sk, b"kid").unwrap();
        let opts = crate::cwt::VerifyOptions {
            expected_iss: None,
            expected_aud: None,
            now: a.iat,
            skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
        };
        assert!(crate::cwt::verify(&bytes, &set(&vk, b"kid"), &opts).is_err());

        let untagged = coset::CoseSign1::from_tagged_slice(&bytes)
            .unwrap()
            .to_vec()
            .unwrap();
        let mut as_cwt = crate::cwt::CWT_TAG_PREFIX.to_vec();
        as_cwt.extend_from_slice(&untagged);
        assert!(crate::cwt::verify(&as_cwt, &set(&vk, b"kid"), &opts).is_err());
        // And the verifier here refuses the CWT tag.
        assert!(verify(&as_cwt, &set(&vk, b"kid")).is_err());
    }

    #[test]
    fn a_cwt_never_verifies_as_an_attestation() {
        let sk = SigningKey::generate();
        let vk = *sk.verifying_key();
        let claims = crate::cwt::ArkavoClaims::auth("https://identity.arkavo.net", "u", 1, None);
        let token = crate::cwt::mint(&claims, &sk, b"kid").unwrap();
        let inner = crate::cwt::strip_cwt_tag(&token).unwrap();
        assert!(verify(inner, &set(&vk, b"kid")).is_err());
    }

    /// The handle of the label-15 golden vector.
    const GOLDEN_HANDLE: &str = "alice.arkavo.social";

    /// [`golden`] with [`GOLDEN_HANDLE`]: the same payload as
    /// [`GOLDEN_ATTESTATION`], plus protected-header label 15. ArkavoKit pins
    /// these bytes; changing them breaks its tests.
    const GOLDEN_ATTESTATION_WITH_HANDLE: &str = "d284586aa4012603782a6170706c69636174696f6e2f61726b61766f2d706173736b65792d63726564656e7469616c2b63626f72045461726b61766f2d666978747572652d6b69642d310fa16d61726b61766f5f68616e646c6573616c6963652e61726b61766f2e736f6369616ca0590100a763747970781961726b61766f2d706173736b65792d63726564656e7469616c63697373781b68747470733a2f2f6964656e746974792e61726b61766f2e6e657463737562782430613162326333642d303030302d343030302d383030302d3030303030303030303030316c63726564656e7469616c496450000102030405060708090a0b0c0d0e0f697075626c69634b6579a4010220012158201e18532fd4754c02f3041d9c75ceb33b83ffd81ac7ce4fe882ccb1c98bc5896e225820a46c311c4e2ff40dd96a3653e6e45445d32dfe486eced75c7a90c6a18881c0a36472704964736964656e746974792e61726b61766f2e6e6574636961741a68e778005840c4360b78ec447456d45b5361021e898d910fb21239d153dcfc9b42a2d6f18ebb516e0d879ed8713c00b028c9cab8f2208c231f1cc081b7d8bf52ac639e9c007b";

    fn golden_with_handle() -> (SigningKey, CredentialAttestation) {
        let (sk, mut a) = golden();
        a.handle = Some(GOLDEN_HANDLE.into());
        (sk, a)
    }

    #[test]
    fn golden_vector_with_handle() {
        let (sk, a) = golden_with_handle();
        let bytes = mint(&a, &sk, GOLDEN_KID).unwrap();
        assert_eq!(hex::encode(&bytes), GOLDEN_ATTESTATION_WITH_HANDLE);
        assert_eq!(
            verify(&bytes, &set(sk.verifying_key(), GOLDEN_KID)).unwrap(),
            a
        );
        let payload = |b: &[u8]| coset::CoseSign1::from_tagged_slice(b).unwrap().payload;
        assert_eq!(
            payload(&bytes),
            payload(&hex::decode(GOLDEN_ATTESTATION).unwrap()),
            "only the protected header differs"
        );
    }

    /// The protected header byte for byte, as installed readers parse it:
    /// deterministic encoding (labels 1, 3, 4, 15 in that order, definite
    /// lengths, shortest forms), no tag, float or simple value, two levels
    /// deep, nothing in `crit`, an empty unprotected header.
    #[test]
    fn protected_header_bytes() {
        let (sk, a) = golden_with_handle();
        let bytes = mint(&a, &sk, GOLDEN_KID).unwrap();
        let sign1 = coset::CoseSign1::from_tagged_slice(&bytes).unwrap();
        let mut want = vec![0xa4, 0x01, 0x26, 0x03, 0x78, CONTENT_TYPE.len() as u8];
        want.extend_from_slice(CONTENT_TYPE.as_bytes());
        want.extend_from_slice(&[0x04, 0x40 + GOLDEN_KID.len() as u8]);
        want.extend_from_slice(GOLDEN_KID);
        want.extend_from_slice(&[0x0f, 0xa1, 0x60 + HANDLE_CLAIM.len() as u8]);
        want.extend_from_slice(HANDLE_CLAIM.as_bytes());
        want.push(0x60 + GOLDEN_HANDLE.len() as u8);
        want.extend_from_slice(GOLDEN_HANDLE.as_bytes());
        assert_eq!(
            hex::encode(sign1.protected.original_data.unwrap()),
            hex::encode(want)
        );
        assert!(sign1.unprotected.is_empty());
    }

    /// Released readers require exactly the seven payload keys, so the
    /// handle never enters the payload.
    #[test]
    fn the_handle_never_enters_the_payload() {
        let (sk, vk, mut a) = keys();
        let without = mint(&a, &sk, b"kid").unwrap();
        a.handle = Some("alice.arkavo.social".into());
        let with = mint(&a, &sk, b"kid").unwrap();
        let payload = |b: &[u8]| coset::CoseSign1::from_tagged_slice(b).unwrap().payload;
        assert_eq!(payload(&with), payload(&without));
        assert_eq!(verify(&with, &set(&vk, b"kid")).unwrap(), a);
    }

    #[test]
    fn mint_refuses_a_handle_readers_would_drop() {
        let (sk, _, mut a) = keys();
        let too_long = format!("{}.arkavo.social", "a".repeat(64));
        for bad in [
            "",
            "alice",
            ".arkavo.social",
            "Alice.arkavo.social",
            "alice.example.com",
            "-alice.arkavo.social",
            "alice-.arkavo.social",
            "a.b.arkavo.social",
            "\u{feff}alice.arkavo.social",
            "alice.arkavo.social.",
            too_long.as_str(),
        ] {
            a.handle = Some(bad.to_string());
            assert!(mint(&a, &sk, b"kid").is_err(), "{bad:?}");
            assert_eq!(attestable_handle(bad), None, "{bad:?}");
        }
        for good in [
            "a.arkavo.social",
            "test-creator-00.arkavo.social",
            &format!("{}.arkavo.social", "a".repeat(63)),
        ] {
            a.handle = Some(good.to_string());
            assert!(mint(&a, &sk, b"kid").is_ok(), "{good:?}");
        }
    }

    /// The largest attestation identity can mint stays within the readers'
    /// 4,096 bytes: a 1,023-byte credential id, the longest handle, a
    /// thumbprint kid and the production issuer.
    #[test]
    fn the_largest_attestation_fits() {
        let (sk, vk, mut a) = keys();
        a.credential_id = vec![0xab; 1023];
        a.handle = Some(format!("{}.arkavo.social", "a".repeat(63)));
        let kid = crate::keys::thumbprint_kid(&vk).unwrap();
        let bytes = mint(&a, &sk, &kid).unwrap();
        assert!(bytes.len() <= MAX_ATTESTATION_BYTES, "{}", bytes.len());
        assert_eq!(verify(&bytes, &set(&vk, &kid)).unwrap(), a);
    }

    /// A COSE_Sign1 (tag 18) whose protected header is exactly `protected`:
    /// for headers coset's builder will not write.
    fn sign_raw(protected: &[u8], payload: &[u8], sk: &SigningKey) -> Vec<u8> {
        let tbs = Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected.to_vec()),
            Value::Bytes(vec![]),
            Value::Bytes(payload.to_vec()),
        ]);
        let mut to_sign = Vec::new();
        ciborium::ser::into_writer(&tbs, &mut to_sign).unwrap();
        let sig: p256::ecdsa::Signature = sk.sign(&to_sign);
        let message = Value::Array(vec![
            Value::Bytes(protected.to_vec()),
            Value::Map(vec![]),
            Value::Bytes(payload.to_vec()),
            Value::Bytes(sig.to_bytes().to_vec()),
        ]);
        let mut out = vec![0xD2];
        ciborium::ser::into_writer(&message, &mut out).unwrap();
        out
    }

    /// A protected header: alg, content type and kid, then `extra` in order.
    fn header_with(kid: &[u8], extra: Vec<(Value, Value)>) -> Vec<u8> {
        let mut entries = vec![
            (Value::Integer(1.into()), Value::Integer((-7).into())),
            (Value::Integer(3.into()), Value::Text(CONTENT_TYPE.into())),
            (Value::Integer(4.into()), Value::Bytes(kid.to_vec())),
        ];
        entries.extend(extra);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut out).unwrap();
        out
    }

    /// Label 15 holding a map of `entries`.
    fn label_15(entries: Vec<(&str, Value)>) -> (Value, Value) {
        let map = entries
            .into_iter()
            .map(|(k, v)| (Value::Text(k.into()), v))
            .collect();
        (Value::Integer(15.into()), Value::Map(map))
    }

    #[test]
    fn sign_raw_matches_mint() {
        let (sk, a) = golden();
        let raw = sign_raw(
            &header_with(GOLDEN_KID, vec![]),
            &payload_bytes(&a).unwrap(),
            &sk,
        );
        assert_eq!(hex::encode(raw), GOLDEN_ATTESTATION);
    }

    /// The readers' rule, which `verify` mirrors: a malformed label 15 is no
    /// handle, never a refusal, and other keys and labels are ignored.
    #[test]
    fn a_malformed_label_15_is_no_handle() {
        let (sk, vk, a) = keys();
        let payload = payload_bytes(&a).unwrap();
        let keys = set(&vk, b"kid");
        let text = |s: &str| Value::Text(s.into());
        let read = |extra: Vec<(Value, Value)>| {
            verify(&sign_raw(&header_with(b"kid", extra), &payload, &sk), &keys)
                .expect("the attestation still verifies")
                .handle
        };
        let alice = || text("alice.arkavo.social");
        assert_eq!(
            read(vec![label_15(vec![(HANDLE_CLAIM, alice())])]).as_deref(),
            Some("alice.arkavo.social")
        );
        assert_eq!(
            read(vec![
                (Value::Integer(99.into()), text("x")),
                label_15(vec![
                    ("other", Value::Integer(1.into())),
                    (HANDLE_CLAIM, alice())
                ]),
            ])
            .as_deref(),
            Some("alice.arkavo.social"),
            "other keys and labels are ignored"
        );
        for extra in [
            vec![],
            vec![(Value::Integer(15.into()), alice())],
            vec![label_15(vec![])],
            vec![label_15(vec![("arkavo_label", alice())])],
            vec![label_15(vec![(
                HANDLE_CLAIM,
                Value::Bytes(b"a.arkavo.social".to_vec()),
            )])],
            vec![label_15(vec![
                (HANDLE_CLAIM, alice()),
                (HANDLE_CLAIM, alice()),
            ])],
            vec![label_15(vec![(HANDLE_CLAIM, text("Alice.arkavo.social"))])],
            vec![label_15(vec![(HANDLE_CLAIM, text("alice.example.com"))])],
        ] {
            assert_eq!(read(extra.clone()), None, "{extra:?}");
        }
    }

    /// Every released reader refuses a protected header with label 15 twice;
    /// so does `verify`.
    #[test]
    fn label_15_twice_is_refused() {
        let (sk, vk, a) = keys();
        let claims = label_15(vec![(
            HANDLE_CLAIM,
            Value::Text("alice.arkavo.social".into()),
        )]);
        let header = header_with(b"kid", vec![claims.clone(), claims]);
        let bytes = sign_raw(&header, &payload_bytes(&a).unwrap(), &sk);
        assert!(verify(&bytes, &set(&vk, b"kid")).is_err());
    }

    #[test]
    fn an_ml_dsa_87_attestation_verifies_and_stays_under_the_guarantee() {
        let (_, _, a) = keys();
        let ml = crate::signer::MlDsa87Key::generate().unwrap();
        let key = crate::keys::VerifyKey::ml_dsa_87(ml.public_key().to_vec()).unwrap();
        let set = crate::keys::KeySet::with_current(key, ml.kid());
        let bytes = mint(&a, &ml, &ml.kid()).unwrap();
        assert!(bytes.len() > MAX_ATTESTATION_BYTES, "{}", bytes.len());
        assert!(
            bytes.len() <= MAX_ATTESTATION_BYTES_ML_DSA_87,
            "{}",
            bytes.len()
        );
        let opened = verify(&bytes, &set).unwrap();
        assert_eq!(opened.sub, a.sub);
        assert_eq!(opened.credential_id, a.credential_id);
    }

    #[test]
    fn over_4096_bytes_is_never_minted_nor_accepted() {
        let (sk, vk, mut a) = keys();
        a.credential_id = vec![0xab; MAX_ATTESTATION_BYTES];
        assert!(mint(&a, &sk, b"kid").is_err());
        let bytes = sign_raw(
            &header_with(b"kid", vec![]),
            &payload_bytes(&a).unwrap(),
            &sk,
        );
        assert!(bytes.len() > MAX_ATTESTATION_BYTES);
        assert!(verify(&bytes, &set(&vk, b"kid")).is_err());
    }
}
