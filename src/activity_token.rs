//! Activity tokens (#172): what a person's app shows the activity service, or
//! the KAS that opens log entries, for one calendar month.
//!
//! The token names the account's pseudonym for that month and nothing else
//! about it: no account ID, handle or key. Any of those would link one month
//! to another, and a service that logged it would keep that link after the
//! account is deleted. The format is [`purpose_token`]'s, with exactly `iss`,
//! `sub`, `aud`, `exp`, `iat`, `cti` and `arkavo_entitlements`. Contract:
//! `docs/activity-pseudonyms.md`.

use crate::constants::LOG_READER_ATTRIBUTE;
use crate::cwt::CwtError;
use crate::purpose_token::{self, Claims, Profile};
use p256::ecdsa::SigningKey;

/// `exp - iat`.
pub const LIFETIME_SECONDS: i64 = 900;

pub const PROFILE: Profile = Profile {
    name: "activity_token",
    content_type: "application/activity+cwt",
    max_lifetime_seconds: LIFETIME_SECONDS,
    bound: false,
    handle: false,
    // Never another value of the attribute, such as an auditor's.
    may_entitle: Some(|e| owner_of(e).is_some()),
    record: false,
    device: false,
};

/// An activity token's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityToken {
    pub iss: String,
    /// The month's pseudonym, `owner-<32 lowercase hex>`: the `sub`, and the
    /// value of the one entitlement.
    pub owner: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub cti: [u8; 16],
}

/// The attribute value that names `owner` in a log entry's policy.
pub fn entitlement(owner: &str) -> String {
    format!("{LOG_READER_ATTRIBUTE}value/{owner}")
}

/// The pseudonym an attribute value names, if it names one.
fn owner_of(entitlement: &str) -> Option<&str> {
    let owner = entitlement
        .strip_prefix(LOG_READER_ATTRIBUTE)?
        .strip_prefix("value/")?;
    let hex = owner.strip_prefix("owner-")?;
    (hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(owner)
}

impl ActivityToken {
    /// The payload, as [`PROFILE`] mints it.
    pub fn claims(&self) -> Claims {
        Claims {
            iss: self.iss.clone(),
            sub: self.owner.clone(),
            aud: self.aud.clone(),
            iat: self.iat,
            exp: self.exp,
            cti: self.cti,
            cnf: None,
            handle: None,
            entitlements: vec![entitlement(&self.owner)],
            record: None,
            device: None,
        }
    }
}

/// Sign `t` with `key` under `kid`: the tag-61 CWT bytes.
pub fn mint(t: &ActivityToken, key: &SigningKey, kid: &[u8]) -> Result<Vec<u8>, CwtError> {
    purpose_token::mint(&PROFILE, &t.claims(), key, kid)
}

/// The checks the activity service and the KAS make, as a reference:
/// [`purpose_token::open`], one entitlement that names `sub`, `iss` and `aud`
/// as expected, and `iat`/`exp` within `skew_secs` of `now`.
pub fn verify(
    bytes: &[u8],
    keys: &crate::keys::KeySet,
    expected_iss: &str,
    expected_aud: &str,
    now: i64,
    skew_secs: i64,
) -> Result<ActivityToken, CwtError> {
    let claims = purpose_token::open(&PROFILE, bytes, keys)?;
    if claims.entitlements != [entitlement(&claims.sub)] {
        return Err(CwtError::Malformed);
    }
    if claims.iss != expected_iss {
        return Err(CwtError::IssuerMismatch);
    }
    if claims.aud != expected_aud {
        return Err(CwtError::AudienceMismatch);
    }
    claims.check_time(&PROFILE, now, skew_secs)?;
    Ok(ActivityToken {
        iss: claims.iss,
        owner: claims.sub,
        aud: claims.aud,
        iat: claims.iat,
        exp: claims.exp,
        cti: claims.cti,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeySet;
    use ciborium::value::Value;
    use coset::CborSerializable;
    use p256::elliptic_curve::Generate;

    const KID: &[u8] = b"activity-test-kid";
    const ISS: &str = "https://identity.example";
    const AUD: &str = "activity:service";
    const NOW: i64 = 1_760_000_000;

    fn sample() -> ActivityToken {
        ActivityToken {
            iss: ISS.into(),
            owner: format!("owner-{}", "0f".repeat(16)),
            aud: AUD.into(),
            iat: NOW,
            exp: NOW + LIFETIME_SECONDS,
            cti: [9; 16],
        }
    }

    fn signer() -> (SigningKey, KeySet) {
        let key = SigningKey::generate();
        let keys = KeySet::new(*key.verifying_key(), KID.to_vec());
        (key, keys)
    }

    #[test]
    fn the_payload_has_the_pseudonym_and_nothing_else_about_the_account() {
        let (key, keys) = signer();
        let t = sample();
        let bytes = mint(&t, &key, KID).unwrap();
        assert_eq!(verify(&bytes, &keys, ISS, AUD, NOW, 60).unwrap(), t);

        let sign1 = coset::CoseSign1::from_slice(&bytes[2..]).unwrap();
        let payload: Value = ciborium::de::from_reader(sign1.payload.as_deref().unwrap()).unwrap();
        let int = |n: i64| Value::Integer(n.into());
        let text = |s: &str| Value::Text(s.into());
        assert_eq!(
            payload,
            Value::Map(vec![
                (int(1), text(ISS)),
                (int(2), text(&t.owner)),
                (int(3), text(AUD)),
                (int(4), int(t.exp)),
                (int(6), int(t.iat)),
                (int(7), Value::Bytes(vec![9; 16])),
                (
                    text("arkavo_entitlements"),
                    Value::Array(vec![text(&format!(
                        "https://arkavo.net/attr/log-reader/value/{}",
                        t.owner
                    ))])
                ),
            ])
        );
    }

    #[test]
    fn only_a_pseudonym_can_be_signed() {
        let (key, _) = signer();
        let hex = "0f".repeat(16);
        for owner in [
            String::new(),
            hex.clone(),
            format!("audit-{hex}"),
            format!("owner-{}", hex.to_uppercase()),
            format!("owner-{}", &hex[1..]),
            format!("owner-{hex}0"),
            "0a1b2c3d-0000-4000-8000-000000000001".into(),
        ] {
            let t = ActivityToken { owner, ..sample() };
            assert!(
                matches!(mint(&t, &key, KID), Err(CwtError::Malformed)),
                "{}",
                t.owner
            );
        }
    }

    #[test]
    fn a_verifier_checks_the_subject_issuer_audience_and_time() {
        let (key, keys) = signer();
        let t = sample();
        let bytes = mint(&t, &key, KID).unwrap();
        let at = |iss, aud, now| verify(&bytes, &keys, iss, aud, now, 60);
        assert!(matches!(
            at("https://other.example", AUD, NOW),
            Err(CwtError::IssuerMismatch)
        ));
        // The service's token does not open entries at the KAS.
        assert!(matches!(
            at(ISS, "activity:kas", NOW),
            Err(CwtError::AudienceMismatch)
        ));
        assert!(at(ISS, AUD, t.exp + 59).is_ok());
        assert!(matches!(at(ISS, AUD, t.exp + 60), Err(CwtError::Expired)));
        assert!(matches!(at(ISS, AUD, NOW - 61), Err(CwtError::NotYetValid)));

        // A subject that is not the entitlement's, or no entitlement at all.
        let mut other = t.claims();
        other.sub = format!("owner-{}", "1e".repeat(16));
        let mut none = t.claims();
        none.entitlements.clear();
        for claims in [other, none] {
            let bytes = purpose_token::mint(&PROFILE, &claims, &key, KID).unwrap();
            assert!(matches!(
                verify(&bytes, &keys, ISS, AUD, NOW, 60),
                Err(CwtError::Malformed)
            ));
        }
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
