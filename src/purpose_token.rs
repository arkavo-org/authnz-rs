//! Purpose tokens (#156): the one format behind every short, typed token
//! identity mints for a single audience. Each kind is a [`Profile`].
//!
//! - CBOR tag 61 (CWT) around a COSE_Sign1, ES256, empty external AAD.
//! - Protected header: `alg` ES256, `kid` (a key in `/.well-known/cose-keys`)
//!   and the profile's `content type` (label 3). `cwt::verify` refuses any
//!   content type, so a purpose token never passes for a sign-in token.
//! - Payload: a CBOR map with exactly the claims the profile lists, in
//!   deterministic order (RFC 8949 §4.2.1).
//!
//! Profiles are defined in code, never by an operator. [`PROFILES`] lists
//! them all.

use crate::cwt::{CWT_TAG_PREFIX, CwtError, strip_cwt_tag};
use ciborium::value::Value;
use coset::{CborSerializable, CoseSign1Builder, HeaderBuilder, iana};
use p256::ecdsa::{Signature, SigningKey, signature::Signer, signature::Verifier};

/// The payload key of the account's permanent handle.
pub const HANDLE_CLAIM: &str = "arkavo_handle";

/// The payload key of the entitlement list, as in every other token.
pub const ENTITLEMENTS_CLAIM: &str = "arkavo_entitlements";

/// The payload key of the 32-byte digest of the one record a token names.
pub const RECORD_CLAIM: &str = "arkavo_record";

/// The payload key of the App Attest key and app a token was minted for.
pub const DEVICE_CLAIM: &str = "arkavo_device";

/// What one kind of purpose token is.
#[derive(Debug)]
pub struct Profile {
    /// Names the token in audit lines.
    pub name: &'static str,
    /// The protected header's `content type`.
    pub content_type: &'static str,
    /// The longest `exp - iat` a verifier accepts.
    pub max_lifetime_seconds: i64,
    /// Whether the token is bound to a key (`cnf`).
    pub bound: bool,
    /// Whether it carries the account's handle.
    pub handle: bool,
    /// Which entitlements it may carry, each only while the account holds it.
    /// `None`: no entitlement.
    pub may_entitle: Option<fn(&str) -> bool>,
    /// Whether it names one record by its digest (`arkavo_record`).
    pub record: bool,
    /// Whether it names the App Attest key and app (`arkavo_device`).
    pub device: bool,
}

/// Every profile.
pub const PROFILES: [&Profile; 4] = [
    &crate::owner_kas_token::PROFILE,
    &crate::game_token::PROFILE,
    &crate::activity_token::PROFILE,
    &crate::assessment_token::PROFILE,
];

/// An entitlement may ride only in a token that expires within an hour.
const MAX_ENTITLED_LIFETIME_SECONDS: i64 = 3600;

const _: () = {
    let mut i = 0;
    while i < PROFILES.len() {
        let p = PROFILES[i];
        assert!(!p.content_type.is_empty());
        assert!(p.may_entitle.is_none() || p.max_lifetime_seconds <= MAX_ENTITLED_LIFETIME_SECONDS);
        i += 1;
    }
};

/// Longest configured audience.
pub const MAX_AUDIENCE_LEN: usize = 128;

/// Whether `s` is shaped like an audience an operator may configure: 1 to
/// [`MAX_AUDIENCE_LEN`] printable ASCII characters with no space and no comma
/// (it is one item of a comma-separated list, and one line of the messages a
/// device signs).
pub fn is_audience(s: &str) -> bool {
    (1..=MAX_AUDIENCE_LEN).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

/// A purpose token's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    /// One audience.
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub cti: [u8; 16],
    /// The P-256 key (x, y) the token is bound to.
    pub cnf: Option<([u8; 32], [u8; 32])>,
    pub handle: Option<String>,
    /// Empty: the claim is absent.
    pub entitlements: Vec<String>,
    /// The digest of the one record the token names.
    pub record: Option<[u8; 32]>,
    /// The App Attest key and app the token was minted for.
    pub device: Option<Device>,
}

/// `arkavo_device`: a map of three text values with text keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// The App Attest key id, as the client sends it (standard base64).
    pub device_id: String,
    /// The app's `rpIdHash`, lowercase hex.
    pub app_id_hash: String,
    /// `production` or `development`.
    pub app_env: String,
}

impl Profile {
    /// Whether `claims` are exactly the kinds of claim this profile lists.
    fn allows(&self, claims: &Claims) -> bool {
        let listed = &claims.entitlements;
        claims.cnf.is_some() == self.bound
            && claims.handle.is_some() == self.handle
            && claims.record.is_some() == self.record
            && claims.device.is_some() == self.device
            && listed.iter().enumerate().all(|(i, e)| {
                self.may_entitle.is_some_and(|may| may(e)) && !listed[..i].contains(e)
            })
    }
}

impl Claims {
    /// Whether the token is in date for `profile`, `skew_secs` either way.
    pub fn check_time(&self, profile: &Profile, now: i64, skew_secs: i64) -> Result<(), CwtError> {
        if self
            .exp
            .checked_sub(self.iat)
            .is_none_or(|d| !(0..=profile.max_lifetime_seconds).contains(&d))
        {
            return Err(CwtError::Malformed);
        }
        if self.exp <= now.saturating_sub(skew_secs) {
            return Err(CwtError::Expired);
        }
        if self.iat > now.saturating_add(skew_secs) {
            return Err(CwtError::NotYetValid);
        }
        Ok(())
    }
}

fn int(n: i64) -> Value {
    Value::Integer(n.into())
}

/// Sign `claims` with `key` under `kid`: the tag-61 CWT bytes. Refuses claims
/// the profile does not list.
pub fn mint(
    profile: &Profile,
    claims: &Claims,
    key: &SigningKey,
    kid: &[u8],
) -> Result<Vec<u8>, CwtError> {
    if !profile.allows(claims) {
        return Err(CwtError::Malformed);
    }
    let text = |s: &str| Value::Text(s.into());
    // Deterministic order: integer keys ascending, then text keys by encoded
    // length, then bytewise. `arkavo_device`, `arkavo_handle` and
    // `arkavo_record` have one length, so they go in that order; all three
    // are shorter than `arkavo_entitlements`.
    let mut entries = vec![
        (int(1), text(&claims.iss)),
        (int(2), text(&claims.sub)),
        (int(3), text(&claims.aud)),
        (int(4), int(claims.exp)),
        (int(6), int(claims.iat)),
        (int(7), Value::Bytes(claims.cti.to_vec())),
    ];
    if let Some((x, y)) = &claims.cnf {
        entries.push((int(8), cnf_cbor(x, y)));
    }
    if let Some(device) = &claims.device {
        entries.push((text(DEVICE_CLAIM), device_cbor(device)));
    }
    if let Some(handle) = &claims.handle {
        entries.push((text(HANDLE_CLAIM), text(handle)));
    }
    if let Some(record) = &claims.record {
        entries.push((text(RECORD_CLAIM), Value::Bytes(record.to_vec())));
    }
    if !claims.entitlements.is_empty() {
        let list = claims.entitlements.iter().map(|e| text(e)).collect();
        entries.push((text(ENTITLEMENTS_CLAIM), Value::Array(list)));
    }
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut bytes)
        .map_err(|_| CwtError::Malformed)?;

    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ES256)
        .key_id(kid.to_vec())
        .content_type(profile.content_type.to_string())
        .build();
    let inner = CoseSign1Builder::new()
        .protected(protected)
        .payload(bytes)
        .create_signature(b"", |to_sign| {
            let sig: Signature = key.sign(to_sign);
            sig.to_bytes().to_vec()
        })
        .build()
        .to_vec()
        .map_err(|_| CwtError::Malformed)?;
    let mut out = Vec::with_capacity(CWT_TAG_PREFIX.len() + inner.len());
    out.extend_from_slice(&CWT_TAG_PREFIX);
    out.extend_from_slice(&inner);
    Ok(out)
}

/// A verifier's first checks, as a reference: the tag, ES256, the content
/// type, a `kid` in `keys`, the signature, and exactly the profile's claims.
/// The caller then checks the issuer, the audience and
/// [`Claims::check_time`]. Identity never accepts a purpose token; this
/// exists to pin the format.
pub fn open(
    profile: &Profile,
    bytes: &[u8],
    keys: &crate::keys::KeySet,
) -> Result<Claims, CwtError> {
    let sign1 =
        coset::CoseSign1::from_slice(strip_cwt_tag(bytes)?).map_err(|_| CwtError::Malformed)?;
    let header = &sign1.protected.header;
    match header.alg {
        Some(coset::Algorithm::Assigned(iana::Algorithm::ES256)) => {}
        _ => return Err(CwtError::UnsupportedAlg),
    }
    if header.content_type != Some(coset::ContentType::Text(profile.content_type.into()))
        || !header.crit.is_empty()
        || sign1.unprotected != coset::Header::default()
    {
        return Err(CwtError::Malformed);
    }
    let key = keys.get(&header.key_id).ok_or(CwtError::UnknownKey)?;
    sign1
        .verify_signature(b"", |sig_bytes, to_verify| {
            let sig = Signature::from_slice(sig_bytes).map_err(|_| ())?;
            key.verify(to_verify, &sig).map_err(|_| ())
        })
        .map_err(|_| CwtError::InvalidSignature)?;
    let claims = parse_payload(sign1.payload.as_deref().ok_or(CwtError::Malformed)?)?;
    if !profile.allows(&claims) {
        return Err(CwtError::Malformed);
    }
    Ok(claims)
}

fn parse_payload(bytes: &[u8]) -> Result<Claims, CwtError> {
    let mut cursor = std::io::Cursor::new(bytes);
    let value: Value = ciborium::de::from_reader(&mut cursor).map_err(|_| CwtError::Malformed)?;
    if cursor.position() as usize != bytes.len() {
        return Err(CwtError::Malformed);
    }
    let Value::Map(entries) = value else {
        return Err(CwtError::Malformed);
    };
    let find = |want: Value| entries.iter().find(|(k, _)| *k == want).map(|(_, v)| v);
    let get = |n: i64| find(int(n)).ok_or(CwtError::Malformed);
    let text = |v: &Value| v.as_text().map(str::to_string).ok_or(CwtError::Malformed);
    let number = |v: &Value| {
        v.as_integer()
            .and_then(|i| i64::try_from(i).ok())
            .ok_or(CwtError::Malformed)
    };

    // Present means at least one: an empty list is not a token identity mints.
    let entitlements = match find(Value::Text(ENTITLEMENTS_CLAIM.into())) {
        None => Vec::new(),
        Some(Value::Array(list)) if !list.is_empty() => {
            list.iter().map(text).collect::<Result<_, _>>()?
        }
        Some(_) => return Err(CwtError::Malformed),
    };
    let claims = Claims {
        iss: text(get(1)?)?,
        sub: text(get(2)?)?,
        aud: text(get(3)?)?,
        exp: number(get(4)?)?,
        iat: number(get(6)?)?,
        cti: get(7)?
            .as_bytes()
            .and_then(|b| b.as_slice().try_into().ok())
            .ok_or(CwtError::Malformed)?,
        cnf: find(int(8)).map(parse_cnf).transpose()?,
        handle: find(Value::Text(HANDLE_CLAIM.into()))
            .map(text)
            .transpose()?,
        entitlements,
        record: find(Value::Text(RECORD_CLAIM.into()))
            .map(|v| {
                v.as_bytes()
                    .and_then(|b| b.as_slice().try_into().ok())
                    .ok_or(CwtError::Malformed)
            })
            .transpose()?,
        device: find(Value::Text(DEVICE_CLAIM.into()))
            .map(parse_device)
            .transpose()?,
    };
    // Every claim was found, so any other count means an extra or repeated one.
    let found = 6
        + usize::from(claims.cnf.is_some())
        + usize::from(claims.handle.is_some())
        + usize::from(!claims.entitlements.is_empty())
        + usize::from(claims.record.is_some())
        + usize::from(claims.device.is_some());
    if entries.len() != found {
        return Err(CwtError::Malformed);
    }
    Ok(claims)
}

/// The keys of `arkavo_device`, in deterministic order: by encoded length.
const DEVICE_APP_ENV: &str = "app_env";
const DEVICE_ID: &str = "device_id";
const DEVICE_APP_ID_HASH: &str = "app_id_hash";

fn device_cbor(device: &Device) -> Value {
    let text = |s: &str| Value::Text(s.into());
    Value::Map(vec![
        (text(DEVICE_APP_ENV), text(&device.app_env)),
        (text(DEVICE_ID), text(&device.device_id)),
        (text(DEVICE_APP_ID_HASH), text(&device.app_id_hash)),
    ])
}

fn parse_device(v: &Value) -> Result<Device, CwtError> {
    let Some(entries) = v.as_map().filter(|m| m.len() == 3) else {
        return Err(CwtError::Malformed);
    };
    let field = |key: &str| {
        entries
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .and_then(|(_, v)| v.as_text())
            .map(str::to_string)
            .ok_or(CwtError::Malformed)
    };
    Ok(Device {
        device_id: field(DEVICE_ID)?,
        app_id_hash: field(DEVICE_APP_ID_HASH)?,
        app_env: field(DEVICE_APP_ENV)?,
    })
}

fn cnf_cbor(x: &[u8; 32], y: &[u8; 32]) -> Value {
    let key = Value::Map(vec![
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
    ]);
    // RFC 8747 §3.2: `cnf` {1 (COSE_Key): key}.
    Value::Map(vec![(Value::Integer(1.into()), key)])
}

fn parse_cnf(v: &Value) -> Result<([u8; 32], [u8; 32]), CwtError> {
    let Some([(k, key)]) = v.as_map().map(Vec::as_slice) else {
        return Err(CwtError::Malformed);
    };
    if *k != Value::Integer(1.into()) {
        return Err(CwtError::Malformed);
    }
    let Some(params) = key.as_map().filter(|m| m.len() == 4) else {
        return Err(CwtError::Malformed);
    };
    let param = |label: i64| {
        params
            .iter()
            .find(|(k, _)| *k == Value::Integer(label.into()))
            .map(|(_, v)| v)
            .ok_or(CwtError::Malformed)
    };
    if *param(iana::KeyParameter::Kty as i64)? != Value::Integer((iana::KeyType::EC2 as i64).into())
        || *param(iana::Ec2KeyParameter::Crv as i64)?
            != Value::Integer((iana::EllipticCurve::P_256 as i64).into())
    {
        return Err(CwtError::UnsupportedKeyType);
    }
    let coord = |label: i64| -> Result<[u8; 32], CwtError> {
        param(label)?
            .as_bytes()
            .and_then(|b| b.as_slice().try_into().ok())
            .ok_or(CwtError::Malformed)
    };
    Ok((
        coord(iana::Ec2KeyParameter::X as i64)?,
        coord(iana::Ec2KeyParameter::Y as i64)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::Generate;

    const KID: &[u8] = b"purpose-test-kid";

    fn claims(profile: &Profile) -> Claims {
        Claims {
            iss: "https://identity.example".into(),
            sub: "subject".into(),
            aud: "audience".into(),
            iat: 1_760_000_000,
            exp: 1_760_000_900,
            cti: [9; 16],
            cnf: profile.bound.then(|| {
                let key = SigningKey::generate();
                let point = key.verifying_key().to_sec1_point(false);
                ((*point.x().unwrap()).into(), (*point.y().unwrap()).into())
            }),
            handle: profile.handle.then(|| "alice.arkavo.social".into()),
            entitlements: Vec::new(),
            record: profile.record.then_some([7; 32]),
            device: profile.device.then(|| Device {
                device_id: "a2V5".into(),
                app_id_hash: "ab".repeat(32),
                app_env: "production".into(),
            }),
        }
    }

    #[test]
    fn each_profile_opens_only_its_own_tokens() {
        let key = SigningKey::generate();
        let keys = crate::keys::KeySet::new(*key.verifying_key(), KID.to_vec());
        for (i, profile) in PROFILES.iter().enumerate() {
            let claims = claims(profile);
            let bytes = mint(profile, &claims, &key, KID).unwrap();
            for (j, other) in PROFILES.iter().enumerate() {
                match open(other, &bytes, &keys) {
                    Ok(opened) => assert!(i == j && opened == claims, "{i} {j}"),
                    Err(e) => assert!(i != j && matches!(e, CwtError::Malformed), "{i} {j}"),
                }
            }
        }
    }

    #[test]
    fn a_claim_the_profile_does_not_list_is_never_signed() {
        const HELD: &str = "https://example.com/attr/a/value/b";
        /// Neither a key nor a handle: a token about no one account.
        const BARE: Profile = Profile {
            name: "bare",
            content_type: "application/bare+cwt",
            max_lifetime_seconds: 900,
            bound: false,
            handle: false,
            may_entitle: Some(|e| e == HELD),
            record: false,
            device: false,
        };
        let key = SigningKey::generate();
        let keys = crate::keys::KeySet::new(*key.verifying_key(), KID.to_vec());
        let mut good = claims(&BARE);
        good.entitlements = vec![HELD.into()];
        let bytes = mint(&BARE, &good, &key, KID).unwrap();
        assert_eq!(open(&BARE, &bytes, &keys).unwrap(), good);

        let changed = |edit: &dyn Fn(&mut Claims)| {
            let mut claims = good.clone();
            edit(&mut claims);
            claims
        };
        for bad in [
            changed(&|c| c.cnf = Some(([1; 32], [2; 32]))),
            changed(&|c| c.handle = Some("alice.arkavo.social".into())),
            changed(&|c| c.entitlements = vec!["https://example.com/attr/a/value/c".into()]),
            changed(&|c| c.entitlements = vec![HELD.into(), HELD.into()]),
            changed(&|c| c.record = Some([1; 32])),
            changed(&|c| {
                c.device = Some(Device {
                    device_id: "a2V5".into(),
                    app_id_hash: "ab".repeat(32),
                    app_env: "production".into(),
                })
            }),
        ] {
            assert!(
                matches!(mint(&BARE, &bad, &key, KID), Err(CwtError::Malformed)),
                "{bad:?}"
            );
        }
        // A claim the profile requires.
        let bound = PROFILES[0];
        let mut unbound = claims(bound);
        unbound.cnf = None;
        assert!(matches!(
            mint(bound, &unbound, &key, KID),
            Err(CwtError::Malformed)
        ));
    }
}
