//! ML-KEM-1024 TDF-CBOR encryption and by-reference retrieval for personal
//! subject facts (`age_range` and `location`).
//!
//! Neither `age_range` nor `location` ever appears in plaintext inside a CWT
//! or in DynamoDB / Redis:
//!
//! - `age_range` is encrypted once at `POST /age-range` as a TDF-CBOR
//!   (`mlkem-wrapped`, ML-KEM-1024) to the OpenTDF platform's KAS public key
//!   and stored as opaque TDF bytes on the device session row (`session#<id>`).
//!   `authnz-rs` never decrypts it.
//! - `location` is resolved from `ConnectInfo<SocketAddr>` at passkey CWT mint
//!   / renewal time and encrypted as a fresh ML-KEM-1024 TDF-CBOR bound to the
//!   token's `facts_id` and `exp`.
//! - The passkey auth CWT carries only `arkavo_facts_id` (an opaque 256-bit
//!   base64url reference, ~43 chars).
//! - `GET /facts/:facts_id` (gated by `ENTITY_CLIENT_IDS` / `ADMIN_CLIENT_IDS`,
//!   matching `GET /entities/:id`) serves the encrypted TDF-CBOR bundle to
//!   `opentdf-platform`'s composite ERS, which unwraps it in-process with its
//!   own KAS ML-KEM-1024 key and caches it by immutable `facts_id`.
//!
//! Contract: [docs/age-range-and-location.md](../docs/age-range-and-location.md).

use crate::AppState;
use crate::entitlements::{EntitlementError, require_service_cwt_for};
use authnz_rs::cwt::{ArkavoAgeRange, ArkavoLocation};
use axum::Json;
use axum::extract::{Extension, Path};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use chrono::Utc;
use hmac::{Hmac, Mac};
use log::{error, warn};
use opentdf_crypto::kem::mlkem::{MLKEM_WRAPPED, mlkem_public_key_from_pem};
use opentdf_crypto::kem::pqc::MlKemLevel;
use opentdf_crypto::{TdfEncryption, calculate_policy_binding, wrap_key_with_mlkem};
use opentdf_protocol::manifest::{
    EncryptionInformation, EncryptionMethod, IntegrityInformation, KeyAccess, PolicyBinding,
    RootSignature, Segment,
};
use opentdf_protocol::tdf_cbor::{CborPayload, TdfCbor, TdfCborManifest};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path as FsPath;
use uuid::Uuid;

pub const ENV_FACTS_KAS_URL: &str = "FACTS_KAS_URL";
pub const ENV_FACTS_KAS_MLKEM_PUBLIC_KEY_PATH: &str = "FACTS_KAS_MLKEM_PUBLIC_KEY_PATH";
pub const ENV_FACTS_KAS_MLKEM_KID: &str = "FACTS_KAS_MLKEM_KID";
pub const ENV_FACTS_POLICY_ATTRIBUTE: &str = "FACTS_POLICY_ATTRIBUTE";

/// Default OpenTDF policy attribute tagging subject-facts TDF-CBOR envelopes.
pub const DEFAULT_FACTS_POLICY_ATTRIBUTE: &str = "https://arkavo.net/attr/subject-facts/value/read";

/// EphemeralStore namespace holding encrypted `FactsBundle` entries keyed by `facts_id`.
pub(crate) const EPH_NS_FACTS: &str = "facts_bundle";

/// TDF-CBOR sealer targeting the OpenTDF platform's ML-KEM-1024 KAS public key.
/// `authnz-rs` holds only the public key and never decrypts what it seals.
#[derive(Clone)]
pub struct FactsSealer {
    kas_url: String,
    kid: String,
    public_key_pem: String,
    policy_attribute: String,
}

impl FactsSealer {
    /// Construct a validated ML-KEM-1024 TDF-CBOR sealer from a KAS URL,
    /// non-empty KAS key ID, SPKI `PUBLIC KEY` PEM, and policy attribute FQN.
    pub fn new(
        kas_url: String,
        kid: String,
        public_key_pem: String,
        policy_attribute: String,
    ) -> Result<Self, String> {
        let kas_url = kas_url.trim().to_string();
        let parsed_url = url::Url::parse(&kas_url)
            .map_err(|e| format!("{ENV_FACTS_KAS_URL} invalid URL: {e}"))?;
        if !matches!(parsed_url.scheme(), "https" | "http") || parsed_url.host_str().is_none() {
            return Err(format!(
                "{ENV_FACTS_KAS_URL} must be an http(s) URL with host"
            ));
        }
        let kid = kid.trim().to_string();
        if kid.is_empty() || kid.len() > 128 {
            return Err(format!(
                "{ENV_FACTS_KAS_MLKEM_KID} must be 1..=128 characters"
            ));
        }
        let (level, _) = mlkem_public_key_from_pem(&public_key_pem).map_err(|e| {
            format!("{ENV_FACTS_KAS_MLKEM_PUBLIC_KEY_PATH} is not a valid ML-KEM SPKI PEM: {e}")
        })?;
        if level != MlKemLevel::Kem1024 {
            return Err(format!(
                "{ENV_FACTS_KAS_MLKEM_PUBLIC_KEY_PATH} must be an ML-KEM-1024 public key (got {level:?})"
            ));
        }
        let policy_attribute = policy_attribute.trim().to_string();
        if !crate::entitlements::is_attribute_fqn(&policy_attribute) {
            return Err(format!(
                "{ENV_FACTS_POLICY_ATTRIBUTE} must be an https://<ns>/attr/<name>/value/<val> FQN"
            ));
        }
        Ok(Self {
            kas_url,
            kid,
            public_key_pem,
            policy_attribute,
        })
    }

    /// Load from environment variables. Returns `Ok(None)` when all three
    /// required variables are unset/blank; fails startup loudly when partially
    /// configured or invalid.
    pub fn from_env() -> Result<Option<Self>, String> {
        let read = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let kas_url = read(ENV_FACTS_KAS_URL);
        let key_path = read(ENV_FACTS_KAS_MLKEM_PUBLIC_KEY_PATH);
        let kid = read(ENV_FACTS_KAS_MLKEM_KID);
        match (kas_url, key_path, kid) {
            (None, None, None) => Ok(None),
            (Some(kas_url), Some(key_path), Some(kid)) => {
                let pem = std::fs::read_to_string(FsPath::new(&key_path)).map_err(|e| {
                    format!(
                        "failed to read {ENV_FACTS_KAS_MLKEM_PUBLIC_KEY_PATH} ({key_path}): {e}"
                    )
                })?;
                let attr = read(ENV_FACTS_POLICY_ATTRIBUTE)
                    .unwrap_or_else(|| DEFAULT_FACTS_POLICY_ATTRIBUTE.to_string());
                Self::new(kas_url, kid, pem, attr).map(Some)
            }
            _ => Err(format!(
                "{ENV_FACTS_KAS_URL}, {ENV_FACTS_KAS_MLKEM_PUBLIC_KEY_PATH}, and {ENV_FACTS_KAS_MLKEM_KID} must all be set together"
            )),
        }
    }

    /// Encrypt an age-range assertion as an ML-KEM-1024 TDF-CBOR document
    /// bound to `(user_id, session_id, session_exp)`.
    pub fn seal_age_range(
        &self,
        user_id: &Uuid,
        session_id: &Uuid,
        session_exp: i64,
        age_range: &ArkavoAgeRange,
    ) -> Result<Vec<u8>, String> {
        #[derive(Serialize)]
        struct AgeRangeEnvelope<'a> {
            v: u8,
            kind: &'static str,
            sub: String,
            session_id: String,
            session_exp: i64,
            age_range: &'a ArkavoAgeRange,
        }
        let plaintext = serde_json::to_vec(&AgeRangeEnvelope {
            v: 1,
            kind: "age_range",
            sub: user_id.to_string(),
            session_id: session_id.to_string(),
            session_exp,
            age_range,
        })
        .map_err(|e| format!("serialize age_range envelope: {e}"))?;
        self.seal_tdf_cbor(&plaintext)
    }

    /// Encrypt coarse location facts as an ML-KEM-1024 TDF-CBOR document
    /// bound to `(user_id, facts_id, exp)`.
    pub fn seal_location(
        &self,
        user_id: &Uuid,
        facts_id: &str,
        exp: i64,
        location: &ArkavoLocation,
    ) -> Result<Vec<u8>, String> {
        #[derive(Serialize)]
        struct LocationEnvelope<'a> {
            v: u8,
            kind: &'static str,
            sub: String,
            facts_id: &'a str,
            exp: i64,
            location: &'a ArkavoLocation,
        }
        let plaintext = serde_json::to_vec(&LocationEnvelope {
            v: 1,
            kind: "location",
            sub: user_id.to_string(),
            facts_id,
            exp,
            location,
        })
        .map_err(|e| format!("serialize location envelope: {e}"))?;
        self.seal_tdf_cbor(&plaintext)
    }

    /// Build a spec-compliant TDF-CBOR draft-01 document (`tdf = "cbor"`,
    /// `version = [1, 0, 0]`, `type = "mlkem-wrapped"`, AES-256-GCM inline
    /// payload, HS256 policy binding and GMAC root signature).
    fn seal_tdf_cbor(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let tdf_enc =
            TdfEncryption::new().map_err(|e| format!("TDF key generation failed: {e}"))?;
        let encrypted = tdf_enc
            .encrypt(plaintext)
            .map_err(|e| format!("TDF payload encryption failed: {e}"))?;
        let payload_key = tdf_enc.payload_key();

        let policy_json = serde_json::json!({
            "uuid": Uuid::new_v4().to_string(),
            "body": {
                "dataAttributes": [{ "attribute": self.policy_attribute }],
                "dissem": [],
            },
        })
        .to_string();
        let policy_b64 = BASE64.encode(policy_json.as_bytes());
        let policy_hash = calculate_policy_binding(&policy_json, payload_key)
            .map_err(|e| format!("TDF policy binding failed: {e}"))?;

        let wrapped_key = wrap_key_with_mlkem(&self.public_key_pem, payload_key)
            .map_err(|e| format!("ML-KEM-1024 key wrap failed: {e}"))?;

        let ciphertext_bytes = BASE64
            .decode(&encrypted.ciphertext)
            .map_err(|e| format!("decode TDF ciphertext: {e}"))?;
        if ciphertext_bytes.len() < 16 {
            return Err("TDF ciphertext shorter than GCM tag".into());
        }
        let gmac_tag = &ciphertext_bytes[ciphertext_bytes.len() - 16..];

        // `TdfEncryption::encrypt` encodes `payload_iv (12) || key_iv (12)` in `encrypted.iv`.
        // Inline TDF-CBOR carries only the 12-byte payload IV in `method.iv`.
        let combined_iv = BASE64
            .decode(&encrypted.iv)
            .map_err(|e| format!("decode TDF iv: {e}"))?;
        if combined_iv.len() < 12 {
            return Err("TDF IV shorter than 12 bytes".into());
        }
        let method_iv = BASE64.encode(&combined_iv[..12]);

        // Root signature: base64(HMAC-SHA256(payload_key, gmac_tag)).
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(payload_key)
            .map_err(|_| "HMAC key error".to_string())?;
        mac.update(gmac_tag);
        let root_sig = BASE64.encode(mac.finalize().into_bytes());

        let key_access = KeyAccess {
            access_type: MLKEM_WRAPPED.to_string(),
            url: self.kas_url.clone(),
            kid: Some(self.kid.clone()),
            sid: None,
            protocol: "kas".to_string(),
            wrapped_key,
            policy_binding: PolicyBinding {
                alg: "HS256".to_string(),
                hash: policy_hash,
            },
            encrypted_metadata: None,
            schema_version: Some("1.0".to_string()),
            ephemeral_public_key: None,
        };

        let integrity_info = IntegrityInformation {
            root_signature: RootSignature {
                alg: "HS256".to_string(),
                sig: root_sig,
            },
            segment_hash_alg: "GMAC".to_string(),
            segments: vec![Segment {
                hash: BASE64.encode(gmac_tag),
                segment_size: Some(plaintext.len() as u64),
                encrypted_segment_size: Some(ciphertext_bytes.len() as u64),
            }],
            segment_size_default: plaintext.len() as u64,
            encrypted_segment_size_default: ciphertext_bytes.len() as u64,
        };

        let doc = TdfCbor {
            tdf: "cbor".to_string(),
            version: [1, 0, 0],
            created: Some(Utc::now().timestamp().max(0) as u64),
            manifest: TdfCborManifest {
                encryption_information: EncryptionInformation {
                    encryption_type: "split".to_string(),
                    key_access: vec![key_access],
                    method: EncryptionMethod {
                        algorithm: "AES-256-GCM".to_string(),
                        is_streamable: true,
                        iv: method_iv,
                    },
                    integrity_information: integrity_info,
                    policy: policy_b64,
                },
                assertions: None,
            },
            payload: CborPayload {
                payload_type: "inline".to_string(),
                protocol: "binary".to_string(),
                mime_type: Some("application/json".to_string()),
                is_encrypted: true,
                value: ciphertext_bytes,
            },
        };

        doc.to_bytes()
            .map_err(|e| format!("TDF-CBOR encoding failed: {e}"))
    }
}

/// Encrypted TDF-CBOR bundle stored in `EphemeralStore` for the lifetime of a
/// passkey auth CWT and fetched by `opentdf-platform` via `GET /facts/:id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FactsBundle {
    pub sub: String,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_range_tdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_tdf: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FactsResponse {
    pub facts_id: String,
    pub sub: String,
    pub exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_range_tdf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location_tdf: Option<String>,
}

fn random_facts_id() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| format!("RNG failure: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Store an encrypted `FactsBundle` for a freshly minted passkey auth CWT and
/// return its opaque `facts_id` (to carry in `arkavo_facts_id`).
///
/// Returns `Ok(None)` when neither `age_range_tdf` nor `location` is present.
/// Fails closed if `location` is present but `facts_sealer` is unconfigured.
pub async fn store_facts_bundle(
    app_state: &AppState,
    user_id: &Uuid,
    exp: i64,
    age_range_tdf: Option<&[u8]>,
    location: Option<&ArkavoLocation>,
) -> Result<Option<String>, String> {
    if age_range_tdf.is_none() && location.is_none() {
        return Ok(None);
    }
    let facts_id = random_facts_id()?;
    let location_tdf = match location {
        Some(loc) => {
            let sealer = app_state
                .facts_sealer
                .as_ref()
                .as_ref()
                .ok_or_else(|| "facts sealer not configured".to_string())?;
            let bytes = sealer.seal_location(user_id, &facts_id, exp, loc)?;
            Some(URL_SAFE_NO_PAD.encode(bytes))
        }
        None => None,
    };
    let bundle = FactsBundle {
        sub: user_id.to_string(),
        exp,
        age_range_tdf: age_range_tdf.map(|b| URL_SAFE_NO_PAD.encode(b)),
        location_tdf,
    };
    let now = Utc::now().timestamp();
    let ttl = (exp - now).max(1);
    app_state
        .ephemeral_store
        .put_keyed(EPH_NS_FACTS, &facts_id, &bundle, ttl)
        .await?;
    Ok(Some(facts_id))
}

#[derive(Debug, thiserror::Error)]
pub enum FactsError {
    #[error(transparent)]
    Auth(#[from] EntitlementError),
    #[error("facts bundle not found")]
    NotFound,
    #[error("internal error")]
    Internal,
}

impl IntoResponse for FactsError {
    fn into_response(self) -> Response {
        match self {
            Self::Auth(e) => e.into_response(),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                [(header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({
                    "error": "not_found",
                    "error_description": "facts bundle not found or expired",
                })),
            )
                .into_response(),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({
                    "error": "server_error",
                    "error_description": "internal error",
                })),
            )
                .into_response(),
        }
    }
}

/// `GET /facts/:facts_id`: return the ML-KEM-1024 TDF-CBOR bundle referenced
/// by a passkey auth CWT's `arkavo_facts_id` claim.
///
/// Authorized exclusively to service CWTs listed in `ENTITY_CLIENT_IDS` or
/// `ADMIN_CLIENT_IDS` (the OpenTDF platform entity resolver). A bundle whose
/// account has been deleted is 404, like an unknown or expired one.
pub async fn get_facts(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    Path(facts_id): Path<String>,
) -> Result<Response, FactsError> {
    let allow: Vec<String> = app_state
        .entity_client_ids
        .iter()
        .chain(app_state.admin_client_ids.iter())
        .cloned()
        .collect();
    require_service_cwt_for(&app_state, &headers, &allow)?;

    if facts_id.is_empty()
        || facts_id.len() > 128
        || !facts_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(FactsError::NotFound);
    }

    let bundle: Option<FactsBundle> = app_state
        .ephemeral_store
        .peek(EPH_NS_FACTS, &facts_id)
        .await
        .map_err(|e| {
            error!("Facts bundle lookup failed: {e}");
            FactsError::Internal
        })?;
    let Some(bundle) = bundle else {
        return Err(FactsError::NotFound);
    };
    let now = Utc::now().timestamp();
    if bundle.exp <= now {
        warn!("Facts bundle expired before eviction");
        return Err(FactsError::NotFound);
    }
    // The bundle lives as long as the token that names it, which outlives a
    // deleted account. The sweep cannot find it (it is keyed by `facts_id`
    // alone), so a deleted account's bundle is refused, and evicted, here.
    let live = match Uuid::parse_str(&bundle.sub) {
        Ok(uid) => app_state
            .db_store
            .is_account_live(&uid)
            .await
            .map_err(|e| {
                error!("Facts bundle account check failed: {e}");
                FactsError::Internal
            })?,
        Err(_) => false,
    };
    if !live {
        app_state
            .ephemeral_store
            .delete(EPH_NS_FACTS, &facts_id)
            .await;
        return Err(FactsError::NotFound);
    }
    let remaining = (bundle.exp - now).max(1);
    let cache_control = HeaderValue::from_str(&format!("private, max-age={remaining}"))
        .unwrap_or_else(|_| HeaderValue::from_static("private, no-store"));

    let resp = FactsResponse {
        facts_id,
        sub: bundle.sub,
        exp: bundle.exp,
        age_range_tdf: bundle.age_range_tdf,
        location_tdf: bundle.location_tdf,
    };
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, cache_control)],
        Json(resp),
    )
        .into_response())
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
    use opentdf_crypto::kem::KeyEncapsulation;
    use opentdf_crypto::kem::mlkem::mlkem_public_key_to_pem;
    use opentdf_crypto::kem::pqc::MlKemWrapper;
    use opentdf_protocol::tdf_cbor::StrictTdfCbor;

    /// An in-memory ML-KEM-1024 KAS keypair + `FactsSealer` for tests.
    pub struct TestFactsKas {
        pub sealer: FactsSealer,
        pub priv_key: Vec<u8>,
        pub kid: String,
    }

    impl TestFactsKas {
        pub fn generate() -> Self {
            let wrapper = MlKemWrapper::default();
            let (pub_raw, priv_raw) = wrapper.generate_keypair().expect("mlkem-1024 keypair");
            let pem = mlkem_public_key_to_pem(MlKemLevel::Kem1024, &pub_raw).expect("spki pem");
            let kid = "test-mlkem-1".to_string();
            let sealer = FactsSealer::new(
                "https://platform.arkavo.net/kas".into(),
                kid.clone(),
                pem,
                DEFAULT_FACTS_POLICY_ATTRIBUTE.into(),
            )
            .expect("facts sealer");
            Self {
                sealer,
                priv_key: priv_raw.to_vec(),
                kid,
            }
        }

        /// Strictly parse, verify policy binding & root signature, decapsulate
        /// ML-KEM-1024, and decrypt a TDF-CBOR envelope produced by `self.sealer`.
        pub fn open_tdf_cbor(&self, tdf_bytes: &[u8]) -> serde_json::Value {
            let strict = StrictTdfCbor::from_bytes(tdf_bytes).expect("valid strict TDF-CBOR");
            let ei = &strict.manifest().encryption_information;
            assert_eq!(ei.key_access.len(), 1);
            let ka = &ei.key_access[0];
            assert_eq!(ka.access_type, MLKEM_WRAPPED);
            assert_eq!(ka.kid.as_deref(), Some(self.kid.as_str()));

            // Unwrap DEK via ML-KEM-1024.
            let wrapped_der = BASE64.decode(&ka.wrapped_key).expect("wrappedKey b64");
            let dek = MlKemWrapper::default()
                .unwrap(&wrapped_der, &self.priv_key)
                .expect("ML-KEM-1024 unwrap");

            // Verify HS256 policy binding over base64(raw_policy).
            let policy_b64 = BASE64.encode(strict.raw_policy());
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&dek).unwrap();
            mac.update(policy_b64.as_bytes());
            let expected_binding = BASE64.encode(mac.finalize().into_bytes());
            assert_eq!(ka.policy_binding.hash, expected_binding);

            // Verify policy attribute FQN.
            let policy: serde_json::Value =
                serde_json::from_slice(strict.raw_policy()).expect("policy json");
            assert_eq!(
                policy["body"]["dataAttributes"][0]["attribute"],
                DEFAULT_FACTS_POLICY_ATTRIBUTE
            );

            // Verify GMAC root signature and decrypt AES-256-GCM payload.
            let ct = strict.ciphertext();
            let tag = &ct[ct.len() - 16..];
            let mut rmac = <Hmac<Sha256> as Mac>::new_from_slice(&dek).unwrap();
            rmac.update(tag);
            assert_eq!(
                ei.integrity_information.root_signature.sig,
                BASE64.encode(rmac.finalize().into_bytes())
            );

            let iv = BASE64.decode(&ei.method.iv).expect("method iv");
            let cipher = Aes256Gcm::new_from_slice(&dek).expect("aes-256-gcm");
            let plaintext = cipher
                .decrypt(Nonce::from_slice(&iv), ct)
                .expect("payload decrypt");
            serde_json::from_slice(&plaintext).expect("json payload")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::TestFactsKas;
    use super::*;

    #[test]
    fn mlkem1024_tdf_cbor_round_trips_age_range_and_location() {
        let kas = TestFactsKas::generate();
        let uid = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let age = ArkavoAgeRange {
            bracket: "18+".into(),
            lower_bound: Some(18),
            upper_bound: None,
            declaration: Some("self_declared".into()),
            verified_at: 1_790_000_000,
        };
        let age_tdf = kas
            .sealer
            .seal_age_range(&uid, &sid, 1_790_086_400, &age)
            .expect("seal age_range");
        assert!(TdfCbor::has_magic_bytes(&age_tdf));

        let opened_age = kas.open_tdf_cbor(&age_tdf);
        assert_eq!(opened_age["v"], 1);
        assert_eq!(opened_age["kind"], "age_range");
        assert_eq!(opened_age["sub"], uid.to_string());
        assert_eq!(opened_age["session_id"], sid.to_string());
        assert_eq!(opened_age["session_exp"], 1_790_086_400);
        assert_eq!(opened_age["age_range"]["bracket"], "18+");
        assert_eq!(opened_age["age_range"]["lower_bound"], 18);
        assert_eq!(opened_age["age_range"]["declaration"], "self_declared");

        let loc = ArkavoLocation {
            country: "US".into(),
            region: Some("US-TX".into()),
        };
        let loc_tdf = kas
            .sealer
            .seal_location(&uid, "facts-123", 1_790_003_600, &loc)
            .expect("seal location");
        let opened_loc = kas.open_tdf_cbor(&loc_tdf);
        assert_eq!(opened_loc["kind"], "location");
        assert_eq!(opened_loc["sub"], uid.to_string());
        assert_eq!(opened_loc["facts_id"], "facts-123");
        assert_eq!(opened_loc["location"]["country"], "US");
        assert_eq!(opened_loc["location"]["region"], "US-TX");
    }

    #[test]
    fn sealer_rejects_non_mlkem1024_key_or_missing_kid() {
        let wrapper768 = opentdf_crypto::kem::pqc::MlKemWrapper::new(MlKemLevel::Kem768);
        let (pub768, _) = wrapper768.generate_keypair().unwrap();
        let pem768 =
            opentdf_crypto::kem::mlkem::mlkem_public_key_to_pem(MlKemLevel::Kem768, &pub768)
                .unwrap();
        assert!(
            FactsSealer::new(
                "https://platform.arkavo.net/kas".into(),
                "k1".into(),
                pem768,
                DEFAULT_FACTS_POLICY_ATTRIBUTE.into(),
            )
            .is_err(),
            "ML-KEM-768 must be rejected; only ML-KEM-1024 is accepted"
        );

        let kas = TestFactsKas::generate();
        assert!(
            FactsSealer::new(
                "https://platform.arkavo.net/kas".into(),
                "".into(),
                kas.sealer.public_key_pem.clone(),
                DEFAULT_FACTS_POLICY_ATTRIBUTE.into(),
            )
            .is_err(),
            "empty kid must be rejected"
        );
    }

    /// `FACTS_POLICY_ATTRIBUTE` must be a canonical attribute value FQN, so a
    /// typo fails startup rather than sealing facts no policy can release.
    #[test]
    fn sealer_rejects_a_policy_attribute_that_is_not_a_value_fqn() {
        let kas = TestFactsKas::generate();
        let sealer = |attr: &str| {
            FactsSealer::new(
                "https://platform.arkavo.net/kas".into(),
                "k1".into(),
                kas.sealer.public_key_pem.clone(),
                attr.into(),
            )
        };
        assert!(sealer(DEFAULT_FACTS_POLICY_ATTRIBUTE).is_ok());
        for bad in [
            "https://arkavo.net/attr/subject-facts",
            "https://arkavo.net/attr/subject-facts/value/",
            "https://arkavo.net/attr/subject-facts/values/read",
            "https://arkavo.net:443/attr/subject-facts/value/read",
            "http://arkavo.net/attr/subject-facts/value/read",
            "https://arkavo.net/attr/subject-facts/value/read?x=1",
        ] {
            assert!(sealer(bad).is_err(), "{bad} must be rejected");
        }
    }
}
