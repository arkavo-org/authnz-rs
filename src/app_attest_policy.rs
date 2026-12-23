//! What an App Attest attestation says about the key beyond Apple's chain:
//! the system it was attested on, whether a Mac key carries Apple's Mac key
//! policy, and the build category Apple puts in authData.
//!
//! Apple's guide for Macs requires the key-policy extension
//! (`1.2.840.113635.100.8.6`) to hold one fixed value. iOS keys carry the
//! same extension with another value, so its presence does not identify a
//! Mac: the certificate's system name does (`1.2.840.113635.100.8.7`, tag
//! [1026]). A key passes the Mac checks only when it names `macosx` and
//! carries Apple's exact value. A missing or unknown system is refused once
//! `APP_ATTEST_KEY_POLICY=enforce`; until then it is logged here and the key
//! binds without the flag.

use ciborium::value::Value;
use log::info;
use x509_parser::prelude::{FromDer, X509Certificate};

/// The system name of a Mac key.
pub const SYSTEM_MAC: &str = "macosx";
/// The system name of an iPhone or iPad key.
pub const SYSTEM_IPHONE: &str = "iphoneos";

/// The systems an attestation may name once enforcing.
const KNOWN_SYSTEMS: [&str; 2] = [SYSTEM_MAC, SYSTEM_IPHONE];

/// Apple's OS-information extension: a SEQUENCE of context-tagged values.
const OS_INFO_OID: [u64; 7] = [1, 2, 840, 113635, 100, 8, 7];
/// The tag in [`OS_INFO_OID`] whose OCTET STRING is the system name.
const SYSTEM_NAME_TAG: u32 = 1026;
/// Apple's key-policy extension.
const KEY_POLICY_OID: [u64; 7] = [1, 2, 840, 113635, 100, 8, 6];
/// The whole value a Mac key's key-policy extension must have:
/// `SEQUENCE { [3] EXPLICIT OCTET STRING }` around the 66 bytes Apple's
/// guide gives for macOS, base64
/// `MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB`.
pub(crate) const MAC_KEY_POLICY: [u8; 72] = [
    0x30, 0x46, 0xa3, 0x44, 0x04, 0x42, 0x30, 0x40, 0x0c, 0x02, 0x31, 0x31, 0x30, 0x3a, 0x30, 0x09,
    0x0c, 0x02, 0x6f, 0x6b, 0xa1, 0x03, 0x01, 0x01, 0xff, 0x30, 0x09, 0x0c, 0x02, 0x6f, 0x61, 0xa1,
    0x03, 0x01, 0x01, 0xff, 0x30, 0x0b, 0x0c, 0x04, 0x6f, 0x64, 0x65, 0x6c, 0xa1, 0x03, 0x01, 0x01,
    0xff, 0x30, 0x15, 0x0c, 0x04, 0x6f, 0x73, 0x67, 0x6e, 0xa0, 0x06, 0x0c, 0x04, 0x72, 0x73, 0x65,
    0x63, 0x30, 0x05, 0xa6, 0x03, 0x02, 0x01, 0x01,
];
/// The authData extension holding the build category: a 4-byte byte string,
/// least significant byte first (2 TestFlight, 3 development, 4 App Store).
const VALIDATION_CATEGORY_KEY: &str = "apple_validation_category_01";
/// A system name longer than this is logged as unknown, never stored.
const MAX_SYSTEM_NAME_LEN: usize = 32;

/// `APP_ATTEST_KEY_POLICY`: whether a failed check refuses the attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Log every result; refuse nothing. The default.
    #[default]
    Log,
    /// Refuse a Mac key without Apple's value and a missing or unknown system.
    Enforce,
}

impl Mode {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim) {
            None | Some("") | Some("log") => Ok(Mode::Log),
            Some("enforce") => Ok(Mode::Enforce),
            Some(other) => Err(format!(
                "APP_ATTEST_KEY_POLICY must be log or enforce, not {other:?}"
            )),
        }
    }
}

/// The key-policy extension as found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacPolicy {
    /// Exactly Apple's Mac value.
    Match,
    /// Present with any other value, or more than once.
    Other,
    Absent,
}

/// What one attestation says, before any decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings {
    /// The system name. `None`: no OS-information extension, no name in it,
    /// or a malformed one. A name that is not short printable ASCII is kept
    /// as `0x<hex>`, which no known system matches.
    pub system: Option<String>,
    pub mac_policy: MacPolicy,
    /// Whether authData parsed by structure: the credential key, then at most
    /// one extensions map, then nothing.
    pub auth_data_ok: bool,
    /// The build category. `None` when absent or authData is malformed.
    pub validation_category: Option<u32>,
}

impl Findings {
    /// Read `cert_der` (the credCert) and the attestation's `auth_data`.
    pub fn of(cert_der: &[u8], auth_data: &[u8]) -> Self {
        let (system, mac_policy) = match X509Certificate::from_der(cert_der) {
            Ok((_, cert)) => (system_name(&cert), mac_policy(&cert)),
            Err(_) => (None, MacPolicy::Absent),
        };
        let (auth_data_ok, validation_category) = match attestation_extensions(auth_data) {
            Ok(category) => (true, category),
            Err(_) => (false, None),
        };
        Findings {
            system,
            mac_policy,
            auth_data_ok,
            validation_category,
        }
    }

    /// `Ok(true)`: the key passed the Mac checks. `Ok(false)`: allowed, but
    /// not a Mac key that passed them. `Err`: refused once enforcing.
    pub fn verdict(&self) -> Result<bool, &'static str> {
        if !self.auth_data_ok {
            return Err("authenticator data is malformed after the credential");
        }
        match self.system.as_deref() {
            Some(SYSTEM_MAC) if self.mac_policy == MacPolicy::Match => Ok(true),
            Some(SYSTEM_MAC) => Err("a macOS key without Apple's Mac key policy"),
            Some(s) if KNOWN_SYSTEMS.contains(&s) => Ok(false),
            Some(_) => Err("an unknown system"),
            None => Err("no system name"),
        }
    }

    /// One line per attestation, at info under this module's log target.
    pub fn log(&self, key_id: &str, app_id_hash: &str, verdict: &Result<bool, &str>, mode: Mode) {
        let result = match (verdict, mode) {
            (Ok(true), _) => "verified".to_string(),
            (Ok(false), _) => "allowed, not verified".to_string(),
            (Err(reason), Mode::Enforce) => format!("refused: {reason}"),
            (Err(reason), Mode::Log) => format!("would refuse: {reason}"),
        };
        info!(
            "App Attest key policy: key_id={key_id} app_id_hash={app_id_hash} system={} mac_policy={:?} validation_category={} result={result}",
            self.system.as_deref().unwrap_or("-"),
            self.mac_policy,
            self.validation_category
                .map_or_else(|| "-".to_string(), |c| c.to_string()),
        );
    }
}

fn oid(arcs: &[u64]) -> Option<x509_parser::der_parser::Oid<'static>> {
    x509_parser::der_parser::Oid::from(arcs).ok()
}

fn mac_policy(cert: &X509Certificate<'_>) -> MacPolicy {
    let Some(oid) = oid(&KEY_POLICY_OID) else {
        return MacPolicy::Absent;
    };
    match cert.get_extension_unique(&oid) {
        Ok(Some(ext)) if ext.value == MAC_KEY_POLICY.as_slice() => MacPolicy::Match,
        Ok(Some(_)) | Err(_) => MacPolicy::Other,
        Ok(None) => MacPolicy::Absent,
    }
}

/// The OCTET STRING under tag [1026] of the OS-information extension.
fn system_name(cert: &X509Certificate<'_>) -> Option<String> {
    let oid = oid(&OS_INFO_OID)?;
    let ext = cert.get_extension_unique(&oid).ok()??;
    system_name_from(ext.value)
}

pub(crate) fn system_name_from(value: &[u8]) -> Option<String> {
    let (tag, mut items, rest) = der_any(value).ok()?;
    if tag != Tag::universal(true, 16) || !rest.is_empty() {
        return None;
    }
    let mut found: Option<&[u8]> = None;
    while !items.is_empty() {
        let (tag, contents, next) = der_any(items).ok()?;
        items = next;
        if tag != Tag::context(true, SYSTEM_NAME_TAG) {
            continue;
        }
        let (inner, name, after) = der_any(contents).ok()?;
        if found.is_some() || inner != Tag::universal(false, 4) || !after.is_empty() {
            return None;
        }
        found = Some(name);
    }
    let name = found?;
    if (1..=MAX_SYSTEM_NAME_LEN).contains(&name.len()) && name.iter().all(u8::is_ascii_graphic) {
        Some(String::from_utf8_lossy(name).into_owned())
    } else {
        Some(format!("0x{}", hex::encode(name)))
    }
}

/// The build category from an attestation's authData, read by structure,
/// never by the flags byte: Apple sets the extension-data flag on a Mac
/// assertion that has no credential data, and leaves it clear on an iOS
/// attestation that has extensions.
///
/// Layout: rpIdHash (32), flags (1), counter (4), aaguid (16), credentialId
/// length (2, big endian), credentialId, the credential key (one CBOR map),
/// then at most one CBOR map of extensions, then nothing.
pub(crate) fn attestation_extensions(auth_data: &[u8]) -> Result<Option<u32>, String> {
    let len_bytes = auth_data
        .get(53..55)
        .ok_or("authData has no attested credential data")?;
    let start = 55 + u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let rest = auth_data
        .get(start..)
        .ok_or("credentialId runs past the end of authData")?;
    let mut cursor = std::io::Cursor::new(rest);
    let key: Value =
        ciborium::de::from_reader(&mut cursor).map_err(|e| format!("credential key: {e}"))?;
    if !key.is_map() {
        return Err("the credential key is not a CBOR map".into());
    }
    if cursor.position() as usize == rest.len() {
        return Ok(None);
    }
    let extensions: Value =
        ciborium::de::from_reader(&mut cursor).map_err(|e| format!("extensions: {e}"))?;
    if cursor.position() as usize != rest.len() {
        return Err("bytes follow the extensions".into());
    }
    let Value::Map(entries) = extensions else {
        return Err("the extensions are not a CBOR map".into());
    };
    let mut categories = entries
        .iter()
        .filter(|(k, _)| k.as_text() == Some(VALIDATION_CATEGORY_KEY));
    let category = match (categories.next(), categories.next()) {
        (None, _) => return Ok(None),
        (Some((_, value)), None) => value,
        (Some(_), Some(_)) => return Err("the build category is repeated".into()),
    };
    let bytes: [u8; 4] = category
        .as_bytes()
        .and_then(|b| b.as_slice().try_into().ok())
        .ok_or("the build category is not a 4-byte byte string")?;
    Ok(Some(u32::from_le_bytes(bytes)))
}

/// A DER identifier: class (the top two bits), constructed, tag number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tag {
    class: u8,
    constructed: bool,
    number: u32,
}

impl Tag {
    const fn universal(constructed: bool, number: u32) -> Self {
        Tag {
            class: 0,
            constructed,
            number,
        }
    }

    const fn context(constructed: bool, number: u32) -> Self {
        Tag {
            class: 2,
            constructed,
            number,
        }
    }
}

/// Read one definite-length DER TLV of any tag, high tag numbers included:
/// the tag, the contents and what follows. Non-minimal encodings are refused.
pub(crate) fn der_any(input: &[u8]) -> Result<(Tag, &[u8], &[u8]), &'static str> {
    let first = *input.first().ok_or("truncated DER: no tag")?;
    let mut at = 1;
    let mut number = u32::from(first & 0x1f);
    if number == 0x1f {
        number = 0;
        loop {
            let b = *input.get(at).ok_or("truncated DER: short tag")?;
            if number == 0 && b == 0x80 {
                return Err("non-minimal DER tag");
            }
            if number > (u32::MAX >> 7) {
                return Err("DER tag number too large");
            }
            number = (number << 7) | u32::from(b & 0x7f);
            at += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        if number < 0x1f {
            return Err("non-minimal DER tag");
        }
    }
    let len_first = *input.get(at).ok_or("truncated DER: no length")?;
    at += 1;
    let len = if len_first < 0x80 {
        usize::from(len_first)
    } else {
        let n = usize::from(len_first & 0x7f);
        if n == 0 || n > 4 {
            return Err("unsupported DER length form");
        }
        let bytes = input.get(at..at + n).ok_or("truncated DER: short length")?;
        at += n;
        if bytes[0] == 0 {
            return Err("non-minimal DER length");
        }
        let len = bytes.iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        if len < 0x80 {
            return Err("non-minimal DER length");
        }
        len
    };
    let end = at.checked_add(len).ok_or("DER length overflows")?;
    let contents = input.get(at..end).ok_or("DER length runs past the end")?;
    Ok((
        Tag {
            class: first >> 6,
            constructed: first & 0x20 != 0,
            number,
        },
        contents,
        &input[end..],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `[tag] EXPLICIT OCTET STRING value`, high-tag form.
    fn tagged_octets(tag: u32, value: &[u8]) -> Vec<u8> {
        assert!((128..16384).contains(&tag));
        let mut inner = vec![0x04, value.len() as u8];
        inner.extend_from_slice(value);
        let mut out = vec![0xbf, 0x80 | (tag >> 7) as u8, (tag & 0x7f) as u8];
        out.push(inner.len() as u8);
        out.extend(inner);
        out
    }

    fn sequence(items: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = items.concat();
        assert!(body.len() < 128);
        let mut out = vec![0x30, body.len() as u8];
        out.extend(body);
        out
    }

    #[test]
    fn the_system_name_is_read_by_tag_not_by_searching() {
        // As Apple's iOS sample: another name, "Internal", under [1029].
        let value = sequence(&[
            tagged_octets(1400, b"27.0"),
            tagged_octets(1026, b"iphoneos"),
            tagged_octets(1029, b"Internal"),
        ]);
        assert_eq!(system_name_from(&value).as_deref(), Some("iphoneos"));
        // "macosx" under another tag is not the system name.
        let value = sequence(&[tagged_octets(1029, b"macosx")]);
        assert_eq!(system_name_from(&value), None);
    }

    #[test]
    fn a_repeated_or_malformed_system_name_is_none_and_an_odd_one_is_hex() {
        let twice = sequence(&[
            tagged_octets(1026, b"macosx"),
            tagged_octets(1026, b"macosx"),
        ]);
        assert_eq!(system_name_from(&twice), None);
        let mut trailing = sequence(&[tagged_octets(1026, b"macosx")]);
        trailing.push(0);
        assert_eq!(system_name_from(&trailing), None);
        let odd = sequence(&[tagged_octets(1026, b"mac os")]);
        assert_eq!(system_name_from(&odd).as_deref(), Some("0x6d6163206f73"));
        assert_eq!(system_name_from(&[]), None);
    }

    #[test]
    fn non_minimal_der_is_refused() {
        // Tag 30 in high-tag form, length 0x81 0x05.
        assert!(der_any(&[0xbf, 0x1e, 0x00]).is_err());
        assert!(der_any(&[0xbf, 0x80, 0x82, 0x00]).is_err());
        assert!(der_any(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err());
        assert!(der_any(&[0x04, 0x80]).is_err());
        let (tag, contents, rest) = der_any(&[0xbf, 0x88, 0x02, 0x00, 0xff]).unwrap();
        assert_eq!(tag, Tag::context(true, 1026));
        assert!(contents.is_empty());
        assert_eq!(rest, &[0xff]);
    }

    fn findings(system: Option<&str>, mac_policy: MacPolicy) -> Findings {
        Findings {
            system: system.map(str::to_string),
            mac_policy,
            auth_data_ok: true,
            validation_category: Some(4),
        }
    }

    #[test]
    fn only_a_mac_key_with_apples_exact_policy_passes_the_mac_checks() {
        assert_eq!(
            findings(Some(SYSTEM_MAC), MacPolicy::Match).verdict(),
            Ok(true)
        );
        for policy in [MacPolicy::Other, MacPolicy::Absent] {
            assert!(findings(Some(SYSTEM_MAC), policy).verdict().is_err());
        }
        // iOS carries the extension with another value; it is not compared.
        for policy in [MacPolicy::Match, MacPolicy::Other, MacPolicy::Absent] {
            assert_eq!(findings(Some(SYSTEM_IPHONE), policy).verdict(), Ok(false));
        }
        for system in [None, Some("xros"), Some("MacOSX"), Some("0x6d6163")] {
            assert!(findings(system, MacPolicy::Match).verdict().is_err());
        }
        let mut malformed = findings(Some(SYSTEM_MAC), MacPolicy::Match);
        malformed.auth_data_ok = false;
        assert!(malformed.verdict().is_err());
    }

    #[test]
    fn the_mode_is_log_unless_set_to_enforce() {
        assert_eq!(Mode::parse(None), Ok(Mode::Log));
        assert_eq!(Mode::parse(Some("")), Ok(Mode::Log));
        assert_eq!(Mode::parse(Some("log")), Ok(Mode::Log));
        assert_eq!(Mode::parse(Some(" enforce ")), Ok(Mode::Enforce));
        assert!(Mode::parse(Some("Enforce")).is_err());
        assert!(Mode::parse(Some("on")).is_err());
    }

    /// authData with a 32-byte credential id, a credential key and `tail`.
    fn auth_data(tail: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 37];
        out[32] = 0x40;
        out.extend_from_slice(b"appattest\0\0\0\0\0\0\0");
        out.extend_from_slice(&32u16.to_be_bytes());
        out.extend_from_slice(&[7; 32]);
        let key = Value::Map(vec![(Value::Integer(1.into()), Value::Integer(2.into()))]);
        ciborium::ser::into_writer(&key, &mut out).unwrap();
        out.extend_from_slice(tail);
        out
    }

    fn cbor(v: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(v, &mut out).unwrap();
        out
    }

    fn category_map(value: Value) -> Value {
        Value::Map(vec![(Value::Text(VALIDATION_CATEGORY_KEY.into()), value)])
    }

    #[test]
    fn the_build_category_is_read_by_structure() {
        let ext = cbor(&category_map(Value::Bytes(vec![2, 0, 0, 0])));
        // The flags byte is 0x40 here, without the extension-data bit.
        assert_eq!(attestation_extensions(&auth_data(&ext)), Ok(Some(2)));
        assert_eq!(attestation_extensions(&auth_data(&[])), Ok(None));
        let other = cbor(&Value::Map(vec![(
            Value::Text("other".into()),
            Value::Bool(true),
        )]));
        assert_eq!(attestation_extensions(&auth_data(&other)), Ok(None));
    }

    #[test]
    fn a_malformed_tail_is_refused() {
        let ext = cbor(&category_map(Value::Bytes(vec![2, 0, 0, 0])));
        let mut trailing = ext.clone();
        trailing.push(0);
        assert!(attestation_extensions(&auth_data(&trailing)).is_err());
        for bad in [
            category_map(Value::Integer(2.into())),
            category_map(Value::Bytes(vec![2, 0, 0])),
            Value::Array(vec![]),
            Value::Map(vec![
                (
                    Value::Text(VALIDATION_CATEGORY_KEY.into()),
                    Value::Bytes(vec![2, 0, 0, 0]),
                ),
                (
                    Value::Text(VALIDATION_CATEGORY_KEY.into()),
                    Value::Bytes(vec![4, 0, 0, 0]),
                ),
            ]),
        ] {
            assert!(
                attestation_extensions(&auth_data(&cbor(&bad))).is_err(),
                "{bad:?}"
            );
        }
        assert!(attestation_extensions(&[0u8; 37]).is_err());
        let mut short = auth_data(&[]);
        short.truncate(60);
        assert!(attestation_extensions(&short).is_err());
    }
}
