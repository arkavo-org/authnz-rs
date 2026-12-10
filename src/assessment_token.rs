//! Assessment-record tokens (#195): identity's word that one App Attest key,
//! bound to the account, signed one record.
//!
//! Creator signs `clientDataHash` ([`client_data_hash`]) with its App Attest
//! key over a challenge identity issued and the record's SHA-256 digest.
//! Identity verifies the assertion and mints this token for arks, which keeps
//! only the record and never the token. The format is [`purpose_token`]'s,
//! with exactly `iss`, `sub`, `aud`, `exp`, `iat`, `cti`, `arkavo_device` and
//! `arkavo_record`: no `cnf`, entitlement or handle. Contract:
//! `docs/assessment-record-token.md`.

use crate::cwt::CwtError;
use crate::purpose_token::{self, Claims, Device, Profile};
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};

/// `exp - iat`, exactly, at every mint.
pub const LIFETIME_SECONDS: i64 = 300;

/// The protected header's content type.
pub const CONTENT_TYPE: &str = "application/arkavo-assessment+cwt";

/// The first line of the message whose hash the App Attest key signs. Keeps
/// this assertion apart from every other one the key makes: the DeviceCheck
/// sign-in assertion signs the hash of a bare challenge string.
pub const CONTEXT: &str = "arkavo-assessment-record-v1\n";

pub const PROFILE: Profile = Profile {
    name: "assessment_token",
    content_type: CONTENT_TYPE,
    max_lifetime_seconds: LIFETIME_SECONDS,
    bound: false,
    handle: false,
    may_entitle: None,
    record: true,
    device: true,
};

/// The two App Attest environments, as `app_env` spells them.
pub const APP_ENVS: [&str; 2] = ["production", "development"];

/// `SHA-256(CONTEXT ‖ challenge ‖ record_digest)`: the `clientDataHash`
/// Creator passes to `generateAssertion`.
pub fn client_data_hash(challenge: &[u8; 32], record_digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CONTEXT.as_bytes());
    hasher.update(challenge);
    hasher.update(record_digest);
    hasher.finalize().into()
}

/// An assessment-record token's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssessmentToken {
    pub iss: String,
    /// The account id, a bare UUID.
    pub sub: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub cti: [u8; 16],
    /// The SHA-256 of the record's canonical bytes.
    pub record: [u8; 32],
    /// The App Attest key id, as the client sent it (standard base64).
    pub device_id: String,
    /// The app's `rpIdHash`, 64 lowercase hex characters.
    pub app_id_hash: String,
    /// One of [`APP_ENVS`].
    pub app_env: String,
}

fn is_app_id_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl AssessmentToken {
    /// The payload, as [`PROFILE`] mints it.
    pub fn claims(&self) -> Claims {
        Claims {
            iss: self.iss.clone(),
            sub: self.sub.clone(),
            aud: self.aud.clone(),
            iat: self.iat,
            exp: self.exp,
            cti: self.cti,
            cnf: None,
            handle: None,
            entitlements: Vec::new(),
            record: Some(self.record),
            device: Some(Device {
                device_id: self.device_id.clone(),
                app_id_hash: self.app_id_hash.clone(),
                app_env: self.app_env.clone(),
            }),
        }
    }

    /// Whether the values are ones identity mints: a bare UUID `sub`, a hex
    /// app id, a known environment, a key id, and a lifetime in (0, 300].
    fn well_formed(&self) -> bool {
        uuid::Uuid::parse_str(&self.sub).is_ok_and(|u| u.hyphenated().to_string() == self.sub)
            && !self.device_id.is_empty()
            && is_app_id_hash(&self.app_id_hash)
            && APP_ENVS.contains(&self.app_env.as_str())
            && self
                .exp
                .checked_sub(self.iat)
                .is_some_and(|d| d > 0 && d <= LIFETIME_SECONDS)
    }
}

/// Sign `t` with `key` under `kid`: the tag-61 CWT bytes.
pub fn mint(t: &AssessmentToken, key: &SigningKey, kid: &[u8]) -> Result<Vec<u8>, CwtError> {
    if !t.well_formed() {
        return Err(CwtError::Malformed);
    }
    purpose_token::mint(&PROFILE, &t.claims(), key, kid)
}

/// The checks arks makes, as a reference: [`purpose_token::open`], the
/// values' shapes, `iss` and `aud` as expected, `0 < exp - iat <= 300`, and
/// `iat`/`exp` within `skew_secs` of `now`.
pub fn verify(
    bytes: &[u8],
    keys: &crate::keys::KeySet,
    expected_iss: &str,
    expected_aud: &str,
    now: i64,
    skew_secs: i64,
) -> Result<AssessmentToken, CwtError> {
    let claims = purpose_token::open(&PROFILE, bytes, keys)?;
    let (Some(record), Some(device)) = (claims.record, claims.device) else {
        return Err(CwtError::Malformed);
    };
    let token = AssessmentToken {
        iss: claims.iss,
        sub: claims.sub,
        aud: claims.aud,
        iat: claims.iat,
        exp: claims.exp,
        cti: claims.cti,
        record,
        device_id: device.device_id,
        app_id_hash: device.app_id_hash,
        app_env: device.app_env,
    };
    if !token.well_formed() {
        return Err(CwtError::Malformed);
    }
    if token.iss != expected_iss {
        return Err(CwtError::IssuerMismatch);
    }
    if token.aud != expected_aud {
        return Err(CwtError::AudienceMismatch);
    }
    // `well_formed` bounded the lifetime; this checks the clock.
    if token.exp <= now.saturating_sub(skew_secs) {
        return Err(CwtError::Expired);
    }
    if token.iat > now.saturating_add(skew_secs) {
        return Err(CwtError::NotYetValid);
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeySet;
    use ciborium::value::Value;
    use coset::CborSerializable;
    use p256::elliptic_curve::Generate;

    const KID: &[u8] = b"assessment-test-kid";
    const ISS: &str = "https://identity.example";
    const AUD: &str = "arks:assessment-records";
    const NOW: i64 = 1_760_000_000;
    const SUB: &str = "0a1b2c3d-0000-4000-8000-000000000001";

    fn sample() -> AssessmentToken {
        AssessmentToken {
            iss: ISS.into(),
            sub: SUB.into(),
            aud: AUD.into(),
            iat: NOW,
            exp: NOW + LIFETIME_SECONDS,
            cti: [9; 16],
            record: [0x5a; 32],
            device_id: "c29tZS1rZXktaWQ=".into(),
            app_id_hash: "ea".repeat(32),
            app_env: "production".into(),
        }
    }

    fn signer() -> (SigningKey, KeySet) {
        let key = SigningKey::generate();
        let keys = KeySet::new(*key.verifying_key(), KID.to_vec());
        (key, keys)
    }

    #[test]
    fn the_client_data_hash_is_the_context_line_the_challenge_and_the_digest() {
        let challenge = [1u8; 32];
        let digest = [2u8; 32];
        let mut message = b"arkavo-assessment-record-v1\n".to_vec();
        message.extend_from_slice(&challenge);
        message.extend_from_slice(&digest);
        let expected: [u8; 32] = Sha256::digest(&message).into();
        assert_eq!(client_data_hash(&challenge, &digest), expected);
        // Neither part can stand in for the other.
        assert_ne!(
            client_data_hash(&digest, &challenge),
            client_data_hash(&challenge, &digest)
        );
    }

    #[test]
    fn the_payload_is_exactly_the_contract_in_deterministic_order() {
        let (key, keys) = signer();
        let t = sample();
        let bytes = mint(&t, &key, KID).unwrap();
        assert_eq!(verify(&bytes, &keys, ISS, AUD, NOW, 60).unwrap(), t);

        let sign1 = coset::CoseSign1::from_slice(&bytes[2..]).unwrap();
        assert_eq!(
            sign1.protected.header.content_type,
            Some(coset::ContentType::Text(CONTENT_TYPE.into()))
        );
        let raw = sign1.payload.as_deref().unwrap();
        let payload: Value = ciborium::de::from_reader(raw).unwrap();
        let int = |n: i64| Value::Integer(n.into());
        let text = |s: &str| Value::Text(s.into());
        let expected = Value::Map(vec![
            (int(1), text(ISS)),
            (int(2), text(SUB)),
            (int(3), text(AUD)),
            (int(4), int(t.exp)),
            (int(6), int(t.iat)),
            (int(7), Value::Bytes(vec![9; 16])),
            (
                text("arkavo_device"),
                Value::Map(vec![
                    (text("app_env"), text("production")),
                    (text("device_id"), text("c29tZS1rZXktaWQ=")),
                    (text("app_id_hash"), text(&"ea".repeat(32))),
                ]),
            ),
            (text("arkavo_record"), Value::Bytes(vec![0x5a; 32])),
        ]);
        assert_eq!(payload, expected);
        // Byte for byte: ciborium keeps the map order it was given, so the
        // re-encoding of the expected map is the deterministic encoding.
        let mut want = Vec::new();
        ciborium::ser::into_writer(&expected, &mut want).unwrap();
        assert_eq!(raw, want.as_slice());
    }

    #[test]
    fn only_values_identity_mints_are_signed_or_accepted() {
        let (key, keys) = signer();
        let cases: Vec<Box<dyn Fn(&mut AssessmentToken)>> = vec![
            Box::new(|t| t.sub = "not-a-uuid".into()),
            Box::new(|t| t.sub = SUB.to_uppercase()),
            Box::new(|t| t.device_id = String::new()),
            Box::new(|t| t.app_id_hash = "EA".repeat(32)),
            Box::new(|t| t.app_id_hash = "ea".repeat(31)),
            Box::new(|t| t.app_env = "sandbox".into()),
            Box::new(|t| t.exp = t.iat),
            Box::new(|t| t.exp = t.iat + LIFETIME_SECONDS + 1),
        ];
        for edit in &cases {
            let mut t = sample();
            edit(&mut t);
            assert!(
                matches!(mint(&t, &key, KID), Err(CwtError::Malformed)),
                "{t:?}"
            );
            // Signed past `mint`'s checks, the verifier refuses it too.
            if let Ok(bytes) = purpose_token::mint(&PROFILE, &t.claims(), &key, KID) {
                assert!(
                    verify(&bytes, &keys, ISS, AUD, NOW, 60).is_err(),
                    "{t:?}"
                );
            }
        }
    }

    #[test]
    fn a_verifier_checks_the_issuer_audience_and_time() {
        let (key, keys) = signer();
        let t = sample();
        let bytes = mint(&t, &key, KID).unwrap();
        let at = |iss, aud, now| verify(&bytes, &keys, iss, aud, now, 60);
        assert!(matches!(
            at("https://other.example", AUD, NOW),
            Err(CwtError::IssuerMismatch)
        ));
        assert!(matches!(
            at(ISS, "https://game.example", NOW),
            Err(CwtError::AudienceMismatch)
        ));
        assert!(at(ISS, AUD, t.exp + 59).is_ok());
        assert!(matches!(at(ISS, AUD, t.exp + 60), Err(CwtError::Expired)));
        assert!(matches!(at(ISS, AUD, NOW - 61), Err(CwtError::NotYetValid)));
    }

    #[test]
    fn identity_never_takes_it_for_a_session_token() {
        let (key, keys) = signer();
        let bytes = mint(&sample(), &key, KID).unwrap();
        let opts = crate::cwt::VerifyOptions {
            expected_iss: None,
            expected_aud: None,
            now: NOW,
            skew_secs: 60,
        };
        assert!(matches!(
            crate::cwt::verify(&bytes, &keys, &opts),
            Err(CwtError::Malformed)
        ));
    }
}
