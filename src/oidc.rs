//! OpenID Connect (OIDC) Provider endpoints
//!
//! Implements the OIDC endpoints required to act as an Identity Provider for
//! OpenTDF and other OIDC relying parties:
//!
//! - `GET /.well-known/openid-configuration` - OIDC discovery document
//! - `GET /.well-known/jwks.json`            - JWKS (public signing keys)
//! - `GET /oauth/authorize`                  - Authorization endpoint (code flow)
//! - `POST /oauth/token`                     - Token endpoint
//! - `GET /oauth/userinfo`                   - UserInfo endpoint
//!
//! Token claims include OpenTDF-compatible attributes:
//! `iss`, `sub`, `aud`, `idp`, `arkavo_account_id`, `arkavo_roles`,
//! `arkavo_entitlements`.
//!
//! The authorize step accepts only a passkey: the WebAuthn-issued Arkavo CWT
//! in `X-Auth-Token` (0.48.0; Apple and Google sign-in here were removed).
//! Operators MUST configure allowed clients/redirect URIs via environment
//! variables (see [`OidcConfig`]).

use crate::AppState;
use crate::constants::{
    ACCESS_TOKEN_LIFETIME_SECONDS, AGENTS_DELEGATE_SCOPE, AUTHORIZATION_CODE_LIFETIME_SECONDS,
    DEFAULT_OIDC_ISSUER, DEFAULT_USER_ENTITLEMENTS, ENTITLEMENT_TDF_CREATE,
    ENTITLEMENT_TDF_DECRYPT, ID_TOKEN_LIFETIME_SECONDS, REFRESH_REUSE_GRACE_SECONDS,
    REFRESH_SESSION_MAX_SECONDS, REFRESH_TOKEN_LIFETIME_SECONDS,
};
use axum::Json;
use axum::extract::{Extension, Form, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use chrono::Utc;
use fred::interfaces::{ClientLike, KeysInterface};
use hmac::{Hmac, Mac};
use log::{debug, error, info, warn};
use p256::PublicKey;
use p256::elliptic_curve::sec1::ToSec1Point;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use uuid::Uuid;

/// OIDC provider runtime configuration.
///
/// Loaded once at startup from environment variables.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub clients: HashMap<String, OidcClient>,
    /// The id_token's `alg`: the current key's (`ES256`, or `ML-DSA-87` once
    /// `TOKEN_SIGNER=kms`). The `kid` comes from the signer.
    pub id_token_alg: &'static str,
    /// JWKS keys: the CWT key set as JWKs, current signing key first (#107).
    pub jwks: Vec<Jwk>,
}

#[derive(Debug, Clone)]
pub struct OidcClient {
    pub client_id: String,
    /// Optional client secret. If `None`, the client is public and must use PKCE.
    pub client_secret: Option<String>,
    pub redirect_uris: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    /// EC keys only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    /// AKP (ML-DSA-87) keys only: the public key, base64url (RFC 9964).
    #[serde(default, rename = "pub", skip_serializing_if = "Option::is_none")]
    pub pub_: Option<String>,
    #[serde(rename = "use")]
    pub use_: String,
    pub alg: String,
    pub kid: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Serialize)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub revocation_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub response_types_supported: Vec<&'static str>,
    pub subject_types_supported: Vec<&'static str>,
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
    pub scopes_supported: Vec<&'static str>,
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    pub claims_supported: Vec<&'static str>,
    pub grant_types_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub access_token_format: String,
    pub cose_keys_uri: String,
}

/// OIDC claims issued in ID/access tokens.
///
/// Fields are serialized into JWT payloads. The `arkavo_*` claims are
/// OpenTDF-compatible attributes that are mapped from internal Arkavo state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub idp: String,
    pub arkavo_account_id: String,
    pub arkavo_roles: Vec<String>,
    pub arkavo_entitlements: Vec<String>,
}

/// Information about an authenticated user used to mint OIDC tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedUser {
    /// Stable subject identifier used in the `sub` claim: `arkavo:<uuid>`,
    /// or `client:<id>` for a service account.
    pub subject: String,
    /// Internal Arkavo account id (UUID), mapped into `arkavo_account_id`.
    pub arkavo_account_id: String,
    /// How the user signed in: `webauthn` for every token this endpoint
    /// issues (0.48.0). `apple` on the identity record of
    /// `POST /oauth/apple/idtoken`, and on codes or refresh records written
    /// before 0.48.0, which the token endpoint refuses.
    pub idp: String,
    pub roles: Vec<String>,
    pub entitlements: Vec<String>,
    /// Unix time of the WebAuthn assertion that authenticated this user, set
    /// only when the upstream credential was the 1-hour passkey auth CWT.
    /// `default` so codes parked in Redis across a deploy still decode.
    #[serde(default)]
    pub auth_time: Option<i64>,
    /// `UserCredentials::publishing` of the row this mint read. Never stored
    /// with a code: an exchange reads the row again.
    #[serde(skip)]
    pub publishing: Option<crate::db::PublishingState>,
}

impl AuthenticatedUser {
    /// The user record as seen by every WebAuthn-derived surface: bare-UUID
    /// `arkavo_account_id`, `arkavo:<uuid>` subject, the `user` role, and
    /// the entitlements stored on the credentials row. Shared by the OIDC
    /// `/authorize` path (`X-Auth-Token`) and `POST /authenticate`, so both
    /// tokens are minted from the same record.
    pub fn webauthn(user_id: Uuid, entitlements: Vec<String>) -> Self {
        Self {
            subject: format!("arkavo:{}", user_id),
            arkavo_account_id: user_id.to_string(),
            idp: "webauthn".to_string(),
            roles: person_roles(false),
            entitlements,
            auth_time: None,
            publishing: None,
        }
    }

    /// The person behind a short-lived person token, read from the account
    /// row: [`Self::webauthn`] plus the moderator role while the account
    /// holds it (#182). Every such mint (passkey sign-in, renewal, the
    /// age-range re-mint, `/oauth/authorize`, `/entities`) builds its user
    /// here; a DeviceCheck or registration mint never does.
    pub fn person(record: &crate::db::UserCredentials) -> Self {
        Self::webauthn(record.user_id, record.entitlements.clone())
            .with_moderator(record.moderator)
            .with_publishing(record.publishing.clone())
    }

    /// The state this mint's account row held, so its derived entitlements
    /// need no second read.
    pub fn with_publishing(mut self, publishing: Option<crate::db::PublishingState>) -> Self {
        self.publishing = publishing;
        self
    }

    /// The roles of an account that holds the moderator role or not
    /// (`UserCredentials::moderator`, #182). Only [`Self::person`] and the
    /// token grants that re-read the row call it, so a mint that does not
    /// carries no moderator role.
    pub fn with_moderator(mut self, moderator: bool) -> Self {
        self.roles = person_roles(moderator);
        self
    }

    pub fn with_auth_time(mut self, auth_time: Option<i64>) -> Self {
        self.auth_time = auth_time;
        self
    }
}

/// Stored authorization code metadata, keyed by the random code value.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct AuthorizationCodeRecord {
    client_id: String,
    redirect_uri: String,
    scope: String,
    nonce: Option<String>,
    code_challenge: Option<String>,
    // Only S256 is supported (validated at the authorize endpoint), so the method
    // is stored for diagnostics/audit but not read during verification.
    code_challenge_method: Option<String>,
    user: AuthenticatedUser,
    expires_at: i64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RefreshTokenRecord {
    pub subject: String,
    /// The Arkavo account UUID (as a string). Threaded through refresh-token
    /// rotation so per-user entitlements can be looked up at refresh time.
    pub arkavo_account_id: String,
    pub client_id: String,
    pub scopes: String,
    pub expires_at: i64,
    pub created_at: i64,
    /// How the session signed in. A refresh is granted only for `webauthn`
    /// (0.48.0). `default` for records written before this field existed
    /// (those fall back to deriving it from the subject prefix). Records
    /// written before 0.48.0 may also hold `email`, `email_verified`, `name`
    /// and `upstream_subject`; they are ignored, and such a record is refused
    /// unless it is a passkey one.
    #[serde(default)]
    pub idp: Option<String>,
    /// WebAuthn assertion time from the original sign-in. Carried unchanged
    /// through rotation so a refreshed `agents:delegate` token still ages
    /// from the passkey ceremony, not from the refresh.
    #[serde(default)]
    pub auth_time: Option<i64>,
    /// Immutable Unix timestamp when this refresh-token session was originally
    /// issued (carried unchanged across rotations). The session ends
    /// [`REFRESH_SESSION_MAX_SECONDS`] after it.
    #[serde(default)]
    pub session_created_at: Option<i64>,
    /// Names the session across rotations, so reusing a spent token or
    /// revoking a current one ends every token of it. `None` on records
    /// written before 0.60.0, whose first rotation names them.
    #[serde(default)]
    pub session_id: Option<Uuid>,
}

impl RefreshTokenRecord {
    /// When the session this token belongs to ends, whatever its rotations.
    fn session_ends_at(&self) -> i64 {
        self.session_created_at
            .unwrap_or(self.created_at)
            .saturating_add(REFRESH_SESSION_MAX_SECONDS)
    }
}

/// A refresh session, for as long as it is good: one record however often
/// its token rotates. Ending a session deletes it, and a token whose session
/// is gone is refused.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RefreshSession {
    /// The account, for the audit line.
    account: String,
    client_id: String,
    ends_at: i64,
    /// What its tokens are made with ([`Self::issue`]).
    key: String,
    /// Hash of the current token.
    current: String,
    /// Hashes of tokens rotated within [`REFRESH_REUSE_GRACE_SECONDS`], and
    /// when.
    recent: Vec<(String, i64)>,
}

/// `EphemeralStore` namespace of [`RefreshSession`]s, by session id.
const EPH_NS_REFRESH_SESSION: &str = "oidc-refresh-session";

/// The relying-party-facing parameters of a validated authorize request —
/// everything needed to mint the authorization code once the end user has
/// been authenticated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizeRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

/// Hard cap on local fallback entries when Redis is unavailable.
const MAX_LOCAL_OIDC_ENTRIES: usize = 16_384;

/// Redis-backed (with bounded local in-memory fallback) authorization code store.
///
/// Authorization codes are short-lived (10 minutes) and single-use.
#[derive(Clone)]
pub struct AuthorizationCodeStore {
    redis: fred::clients::RedisClient,
    local_fallback: Arc<Mutex<HashMap<String, AuthorizationCodeRecord>>>,
    /// See [`Self::redis_configured`].
    redis_configured: bool,
}

impl AuthorizationCodeStore {
    pub fn new(redis: fred::clients::RedisClient) -> Self {
        Self {
            redis,
            local_fallback: Arc::new(Mutex::new(HashMap::new())),
            redis_configured: false,
        }
    }

    /// Whether this deployment has a Redis (`REDIS_URL` is set). While it is
    /// unreachable, an item that is not held locally may be there, so a miss
    /// is an error, not an answer.
    pub fn redis_configured(mut self, configured: bool) -> Self {
        self.redis_configured = configured;
        self
    }

    fn lock_local(&self) -> std::sync::MutexGuard<'_, HashMap<String, AuthorizationCodeRecord>> {
        self.local_fallback.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert_local(&self, code: String, record: AuthorizationCodeRecord) {
        let mut map = self.lock_local();
        let now = Utc::now().timestamp();
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= MAX_LOCAL_OIDC_ENTRIES
            && !map.contains_key(&code)
            && let Some(evict) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
        {
            map.remove(&evict);
        }
        map.insert(code, record);
    }

    pub async fn insert(
        &self,
        code: String,
        record: AuthorizationCodeRecord,
    ) -> Result<(), String> {
        let key = format!("oidc:code:{}", code);
        if self.redis.is_connected() {
            let value = serde_json::to_string(&record)
                .map_err(|e| format!("Serialization failed: {}", e))?;
            let ttl_seconds = (record.expires_at - Utc::now().timestamp()).clamp(1, 600);
            // Fail closed on ambiguous Redis SET errors: falling back locally
            // after an attempted Redis write risks dual storage and double redemption.
            self.redis
                .set::<(), _, _>(
                    &key,
                    value,
                    Some(fred::types::Expiration::EX(ttl_seconds)),
                    None,
                    false,
                )
                .await
                .map_err(|e| format!("Redis set failed for authz code: {}", e))?;
            self.lock_local().remove(&code);
            return Ok(());
        }
        offline_miss::<()>(self.redis_configured)?;
        log::warn!("Redis is offline; falling back to in-memory AuthorizationCodeStore");
        self.insert_local(code, record);
        Ok(())
    }

    pub async fn take(&self, code: &str) -> Result<Option<AuthorizationCodeRecord>, String> {
        let live = |r: &AuthorizationCodeRecord| r.expires_at >= Utc::now().timestamp();
        // A code is in one store only, the one in use when it was issued, so
        // whichever holds it redeems it once: the map under its lock, Redis
        // by GETDEL.
        let local = self.lock_local().remove(code);
        if let Some(record) = local {
            return Ok(Some(record).filter(live));
        }
        if !self.redis.is_connected() {
            return offline_miss(self.redis_configured);
        }
        let key = format!("oidc:code:{}", code);
        let val: Option<String> = self
            .redis
            .getdel(&key)
            .await
            .map_err(|e| format!("Redis getdel failed: {}", e))?;
        Ok(from_json::<AuthorizationCodeRecord>(val)?.filter(live))
    }
}

/// The answer for an item held in no local map while Redis is offline:
/// absent when there is no Redis at all, else unknown.
fn offline_miss<T>(redis_configured: bool) -> Result<Option<T>, String> {
    if redis_configured {
        return Err("Redis is offline".to_string());
    }
    Ok(None)
}

fn from_json<T: serde::de::DeserializeOwned>(json: Option<String>) -> Result<Option<T>, String> {
    json.map(|j| serde_json::from_str(&j).map_err(|e| format!("Deserialization failed: {e}")))
        .transpose()
}

/// Redis-backed (with bounded local in-memory fallback) refresh token store.
///
/// Stores the SHA-256 hash of the current refresh token of each session, and
/// the session itself ([`RefreshSession`]), until the session ends.
#[derive(Clone)]
pub struct RefreshTokenStore {
    redis: fred::clients::RedisClient,
    local_fallback: Arc<Mutex<HashMap<String, RefreshTokenRecord>>>,
    sessions: crate::ephemeral::EphemeralStore,
    /// See [`AuthorizationCodeStore::redis_configured`].
    redis_configured: bool,
}

impl RefreshTokenStore {
    pub fn new(redis: fred::clients::RedisClient) -> Self {
        Self {
            sessions: crate::ephemeral::EphemeralStore::new(redis.clone()),
            redis,
            local_fallback: Arc::new(Mutex::new(HashMap::new())),
            redis_configured: false,
        }
    }

    /// See [`AuthorizationCodeStore::redis_configured`].
    pub fn redis_configured(mut self, configured: bool) -> Self {
        self.redis_configured = configured;
        self.sessions = self.sessions.requiring_redis(configured);
        self
    }

    fn lock_local(&self) -> std::sync::MutexGuard<'_, HashMap<String, RefreshTokenRecord>> {
        self.local_fallback.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert_local(&self, token_hash: String, record: RefreshTokenRecord) {
        let mut map = self.lock_local();
        let now = Utc::now().timestamp();
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= MAX_LOCAL_OIDC_ENTRIES
            && !map.contains_key(&token_hash)
            && let Some(evict) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
        {
            map.remove(&evict);
        }
        map.insert(token_hash, record);
    }

    fn hash_token(&self, token: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(token.as_bytes());
        hex::encode(hasher.finalize())
    }

    pub async fn insert(&self, token: &str, record: RefreshTokenRecord) -> Result<(), String> {
        let token_hash = self.hash_token(token);
        let key = format!("oidc:refresh:{}", token_hash);
        let ttl_seconds =
            (record.expires_at - Utc::now().timestamp()).clamp(1, REFRESH_TOKEN_LIFETIME_SECONDS);

        if self.redis.is_connected() {
            let value = serde_json::to_string(&record)
                .map_err(|e| format!("Serialization failed: {}", e))?;
            // Fail closed on ambiguous Redis SET errors: falling back locally
            // risks dual storage and double redemption.
            self.redis
                .set::<(), _, _>(
                    &key,
                    value,
                    Some(fred::types::Expiration::EX(ttl_seconds)),
                    None,
                    false,
                )
                .await
                .map_err(|e| format!("Redis set failed for refresh token: {}", e))?;
            self.lock_local().remove(&token_hash);
            return Ok(());
        }
        offline_miss::<()>(self.redis_configured)?;
        log::warn!("Redis is offline; falling back to in-memory RefreshTokenStore");
        self.insert_local(token_hash, record);
        Ok(())
    }

    /// Store the token hashed `token_hash` again after a failed take, unless
    /// it is still there. Redis only: a take from local memory cannot fail.
    async fn put_back(&self, token_hash: &str, record: &RefreshTokenRecord) -> Result<(), String> {
        let ttl = (record.expires_at - Utc::now().timestamp()).max(1);
        let value = serde_json::to_string(record).map_err(|e| e.to_string())?;
        let _: Option<String> = self
            .redis
            .set(
                format!("oidc:refresh:{token_hash}"),
                value,
                Some(fred::types::Expiration::EX(ttl)),
                Some(fred::types::SetOptions::NX),
                false,
            )
            .await
            .map_err(|e| format!("Redis set failed for refresh token: {e}"))?;
        Ok(())
    }

    /// Read `token` without spending it.
    pub async fn peek(&self, token: &str) -> Result<Option<RefreshTokenRecord>, String> {
        let token_hash = self.hash_token(token);
        let local = self.lock_local().get(&token_hash).cloned();
        if let Some(record) = local {
            return Ok(Some(record).filter(Self::live));
        }
        if !self.redis.is_connected() {
            return offline_miss(self.redis_configured);
        }
        let val: Option<String> = self
            .redis
            .get(format!("oidc:refresh:{token_hash}"))
            .await
            .map_err(|e| format!("Redis get failed: {}", e))?;
        Ok(from_json::<RefreshTokenRecord>(val)?.filter(Self::live))
    }

    /// Spend `token`: exactly one concurrent caller gets the record. A token
    /// is in one store only, the one in use when it was issued.
    pub async fn take(&self, token: &str) -> Result<Option<RefreshTokenRecord>, String> {
        self.take_hash(&self.hash_token(token)).await
    }

    async fn take_hash(&self, token_hash: &str) -> Result<Option<RefreshTokenRecord>, String> {
        let local = self.lock_local().remove(token_hash);
        if let Some(record) = local {
            return Ok(Some(record).filter(Self::live));
        }
        if !self.redis.is_connected() {
            return offline_miss(self.redis_configured);
        }
        let val: Option<String> = self
            .redis
            .getdel(format!("oidc:refresh:{token_hash}"))
            .await
            .map_err(|e| format!("Redis getdel failed: {}", e))?;
        Ok(from_json::<RefreshTokenRecord>(val)?.filter(Self::live))
    }

    fn live(record: &RefreshTokenRecord) -> bool {
        record.expires_at >= Utc::now().timestamp()
    }

    async fn open_session(&self, id: &Uuid, session: &RefreshSession) -> Result<(), String> {
        self.sessions
            .put_keyed(
                EPH_NS_REFRESH_SESSION,
                &id.to_string(),
                session,
                session.ttl(),
            )
            .await
    }

    /// The session, `None` once it has ended.
    async fn session(&self, id: &Uuid) -> Result<Option<RefreshSession>, String> {
        let found: Option<RefreshSession> = self
            .sessions
            .peek_either(EPH_NS_REFRESH_SESSION, &id.to_string())
            .await?;
        Ok(found.filter(|s| s.ttl() > 0))
    }

    /// The session that issued `token` to `client_id`, if it goes on.
    async fn session_of(
        &self,
        token: &str,
        client_id: &str,
    ) -> Result<Option<(Uuid, RefreshSession)>, String> {
        let Some((id, bytes)) = refresh_token_parts(token) else {
            return Ok(None);
        };
        Ok(self
            .session(&id)
            .await?
            .filter(|s| s.client_id == client_id && s.issued(&bytes))
            .map(|s| (id, s)))
    }

    /// Record a rotation. `false` when the session ended meanwhile, which
    /// this never undoes.
    async fn rotate_session(&self, id: &Uuid, session: &RefreshSession) -> Result<bool, String> {
        self.sessions
            .replace(
                EPH_NS_REFRESH_SESSION,
                &id.to_string(),
                session,
                session.ttl(),
            )
            .await
    }

    /// End a session: no token of it, spent or current, is good any more.
    async fn end_session(&self, id: &Uuid) -> Result<(), String> {
        let ended: Option<RefreshSession> = self
            .sessions
            .take(EPH_NS_REFRESH_SESSION, &id.to_string())
            .await?;
        // Of no use without its session; best effort.
        if let Some(session) = ended
            && let Err(e) = self.take_hash(&session.current).await
        {
            warn!("refresh token store: an ended session's token was not deleted: {e}");
        }
        Ok(())
    }
}

impl RefreshSession {
    /// The session `record` belongs to, before its first token.
    fn of(record: &RefreshTokenRecord) -> Self {
        Self {
            account: record.arkavo_account_id.clone(),
            client_id: record.client_id.clone(),
            ends_at: record.session_ends_at(),
            key: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            current: String::new(),
            recent: Vec::new(),
        }
    }

    fn ttl(&self) -> i64 {
        self.ends_at - Utc::now().timestamp()
    }

    /// A new refresh token of this session, which is `id`: the id, 32 random
    /// bytes, and an HMAC over both by the session's key. The id lets a spent
    /// token name its session without a record of its own, and the HMAC
    /// proves that the session issued it.
    fn issue(&self, id: &Uuid) -> String {
        let mut bytes = Vec::with_capacity(REFRESH_TOKEN_BYTES);
        bytes.extend_from_slice(id.as_bytes());
        bytes.extend_from_slice(Uuid::new_v4().as_bytes());
        bytes.extend_from_slice(Uuid::new_v4().as_bytes());
        let mac = self.mac(&bytes).finalize().into_bytes();
        bytes.extend_from_slice(&mac[..REFRESH_TOKEN_MAC_BYTES]);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn issued(&self, token: &[u8; REFRESH_TOKEN_BYTES]) -> bool {
        let (body, mac) = token.split_at(REFRESH_TOKEN_BYTES - REFRESH_TOKEN_MAC_BYTES);
        self.mac(body).verify_truncated_left(mac).is_ok()
    }

    fn mac(&self, body: &[u8]) -> Hmac<Sha256> {
        let mac = Hmac::<Sha256>::new_from_slice(self.key.as_bytes());
        mac.expect("HMAC accepts a key of any length")
            .chain_update(body)
    }

    /// Whether the token hashed `hash` is one to refresh with: the current
    /// one. A stored token that is not was put back or left behind by a
    /// failure. While the current one is listed as spent, its rotation was
    /// not finished, and the token it gave is good too.
    fn accepts(&self, hash: &str) -> bool {
        self.current == hash || self.recent.iter().any(|(h, _)| *h == self.current)
    }

    /// The token hashed `old` is about to be spent.
    fn note_spent(&mut self, old: String) {
        // Now, not when the request came: the grace counts from here.
        let now = Utc::now().timestamp();
        // A duplicate request can leave a spent token named as the current
        // one. While it is, its entry stays: `accepts` goes by it.
        let current = &self.current;
        self.recent
            .retain(|(h, at)| h == current || now - at <= REFRESH_REUSE_GRACE_SECONDS);
        self.recent.push((old, now));
    }
}

const REFRESH_TOKEN_BYTES: usize = 64;
const REFRESH_TOKEN_MAC_BYTES: usize = 16;

/// The parts of a refresh token; `None` for one from before 0.60.0.
fn refresh_token_parts(token: &str) -> Option<(Uuid, [u8; REFRESH_TOKEN_BYTES])> {
    // Before decoding: a caller chose the text.
    if token.len() != (REFRESH_TOKEN_BYTES * 4).div_ceil(3) {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .ok()?;
    let bytes: [u8; REFRESH_TOKEN_BYTES] = bytes.try_into().ok()?;
    let id = Uuid::from_slice(&bytes[..16]).ok()?;
    Some((id, bytes))
}

impl OidcConfig {
    /// `keys` is the CWT key set, so the JWKS and `cose-keys` list the same
    /// keys under the same `kid`s.
    /// `jwks.json`'s keys and the id_token's `alg`, from the key set. The
    /// ML-DSA-87 key joins `jwks.json` only once it signs (`jwks_keys`):
    /// id_tokens are ES256 until `TOKEN_SIGNER=kms` (#208), and then it is the
    /// only key there.
    pub(crate) fn key_documents(
        keys: &crate::keys::KeySet,
    ) -> Result<(Vec<Jwk>, &'static str), String> {
        let jwks = keys
            .jwks_keys()
            .map(|(kid, key)| match key {
                crate::keys::VerifyKey::Es256(vk) => ec_public_key_to_jwk(&PublicKey::from(vk)),
                crate::keys::VerifyKey::MlDsa87(public_key) => {
                    Ok(akp_public_key_to_jwk(public_key, kid))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        // The set's first key is the current one, the signer's.
        let id_token_alg = match keys.iter().next().map(|(_, key)| key) {
            Some(crate::keys::VerifyKey::MlDsa87(_)) => authnz_rs::signer::ML_DSA_87_JOSE,
            _ => "ES256",
        };
        Ok((jwks, id_token_alg))
    }

    pub fn from_env(keys: &crate::keys::KeySet) -> Result<Self, String> {
        let issuer = env::var("OIDC_ISSUER").unwrap_or_else(|_| DEFAULT_OIDC_ISSUER.to_string());

        let (jwks, id_token_alg) = Self::key_documents(keys)?;
        let clients = load_clients_from_env()?;

        Ok(Self {
            issuer,
            clients,
            id_token_alg,
            jwks,
        })
    }
}

fn load_clients_from_env() -> Result<HashMap<String, OidcClient>, String> {
    parse_clients_from_env_vars(env::vars())
}

/// Parse RP registrations from a `(key, value)` env iterator.
///
/// Each registered relying party is configured by a triple of env vars keyed
/// by an operator-chosen `<TAG>` (typically matching the RP's `client_id`,
/// upper-cased):
///
/// ```text
///   OIDC_CLIENT_<TAG>_ID             = the RP's client_id
///   OIDC_CLIENT_<TAG>_SECRET         = optional; omit for public PKCE-only RPs
///   OIDC_CLIENT_<TAG>_REDIRECT_URIS  = comma-separated registered redirect URIs
/// ```
///
/// Returns an empty map (with a warning) when no tags are configured. Errors
/// when a tag has `_ID` but no `_REDIRECT_URIS`, when `_REDIRECT_URIS` is
/// empty after trimming, when two tags resolve to the same `client_id`, or
/// when a `client_id` is [`crate::constants::ARKAVO_CWT_AUDIENCE`].
fn parse_clients_from_env_vars<I>(vars: I) -> Result<HashMap<String, OidcClient>, String>
where
    I: IntoIterator<Item = (String, String)>,
{
    let env_map: HashMap<String, String> = vars.into_iter().collect();

    let tags: Vec<String> = env_map
        .keys()
        .filter_map(|k| {
            k.strip_prefix("OIDC_CLIENT_")
                .and_then(|rest| rest.strip_suffix("_ID"))
                .filter(|tag| !tag.is_empty())
                .map(|s| s.to_string())
        })
        .collect();

    let mut clients: HashMap<String, OidcClient> = HashMap::new();
    for tag in tags {
        let client_id = env_map[&format!("OIDC_CLIENT_{}_ID", tag)].clone();
        if client_id == crate::constants::ARKAVO_CWT_AUDIENCE {
            return Err(format!(
                "OIDC_CLIENT_{}_ID is \"{}\", the audience of passkey auth CWTs; choose another client_id",
                tag,
                crate::constants::ARKAVO_CWT_AUDIENCE
            ));
        }
        let client_secret = env_map
            .get(&format!("OIDC_CLIENT_{}_SECRET", tag))
            .filter(|s| !s.is_empty())
            .cloned();
        let redirects_key = format!("OIDC_CLIENT_{}_REDIRECT_URIS", tag);
        let redirect_uris: Vec<String> = env_map
            .get(&redirects_key)
            .ok_or_else(|| {
                format!(
                    "OIDC_CLIENT_{}_ID is set but {} is missing",
                    tag, redirects_key
                )
            })?
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if redirect_uris.is_empty() {
            return Err(format!("{} has no values", redirects_key));
        }

        if let Some(existing) = clients.get(&client_id) {
            return Err(format!(
                "Duplicate OIDC client_id `{}` configured under multiple tags",
                existing.client_id
            ));
        }

        clients.insert(
            client_id.clone(),
            OidcClient {
                client_id,
                client_secret,
                redirect_uris,
            },
        );
    }

    if clients.is_empty() {
        warn!(
            "No OIDC relying parties configured; /oauth/authorize and /oauth/token will reject all clients. \
             Register at least one RP via OIDC_CLIENT_<TAG>_ID, optional OIDC_CLIENT_<TAG>_SECRET, \
             and OIDC_CLIENT_<TAG>_REDIRECT_URIS."
        );
    }

    Ok(clients)
}

/// Convert a P-256 public key to a JWK (kty=EC, crv=P-256, alg=ES256).
///
/// The `kid` is the SHA-256 thumbprint per RFC 7638, base64url-encoded.
pub fn ec_public_key_to_jwk(pub_key: &PublicKey) -> Result<Jwk, String> {
    let encoded = pub_key.to_sec1_point(false);
    let x_bytes = encoded
        .x()
        .ok_or_else(|| "EC public key missing x coordinate".to_string())?;
    let y_bytes = encoded
        .y()
        .ok_or_else(|| "EC public key missing y coordinate".to_string())?;

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let x = b64.encode(x_bytes);
    let y = b64.encode(y_bytes);

    // RFC 7638 thumbprint: SHA-256 over canonical JSON of required JWK members.
    let thumb_input = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        x, y
    );
    let mut hasher = Sha256::new();
    hasher.update(thumb_input.as_bytes());
    let kid = b64.encode(hasher.finalize());

    Ok(Jwk {
        kty: "EC".to_string(),
        crv: Some("P-256".to_string()),
        x: Some(x),
        y: Some(y),
        pub_: None,
        use_: "sig".to_string(),
        alg: "ES256".to_string(),
        kid,
    })
}

/// An ML-DSA-87 public key as a JWK (RFC 9964): `kty` `AKP`, `alg`
/// `ML-DSA-87`, `pub`, and the `kid` the key set holds (the RFC 9964
/// thumbprint), base64url, with `use` `sig` like the EC key's.
pub fn akp_public_key_to_jwk(public_key: &[u8], kid: &[u8]) -> Jwk {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Jwk {
        kty: "AKP".to_string(),
        crv: None,
        x: None,
        y: None,
        pub_: Some(b64.encode(public_key)),
        use_: "sig".to_string(),
        alg: authnz_rs::signer::ML_DSA_87_JOSE.to_string(),
        kid: b64.encode(kid),
    }
}

// --------- Endpoint handlers ---------

/// The public metadata documents change only with a deployment. Ten minutes,
/// as `cose-keys`: a rotation publishes the next key well before it signs
/// (`docs/key-rotation.md`).
pub(crate) const PUBLIC_METADATA_CACHE: [(http::header::HeaderName, &str); 1] =
    [(http::header::CACHE_CONTROL, "public, max-age=600")];

pub async fn discovery(Extension(oidc): Extension<Arc<OidcConfig>>) -> impl IntoResponse {
    let base = oidc.issuer.trim_end_matches('/');
    let doc = DiscoveryDocument {
        authorization_endpoint: format!("{}/oauth/authorize", base),
        token_endpoint: format!("{}/oauth/token", base),
        revocation_endpoint: format!("{}/oauth/revoke", base),
        userinfo_endpoint: format!("{}/oauth/userinfo", base),
        jwks_uri: format!("{}/.well-known/jwks.json", base),
        issuer: oidc.issuer.clone(),
        response_types_supported: vec!["code"],
        subject_types_supported: vec!["public"],
        id_token_signing_alg_values_supported: vec![oidc.id_token_alg],
        scopes_supported: vec![
            "openid",
            "email",
            "profile",
            "offline_access",
            AGENTS_DELEGATE_SCOPE,
        ],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_post",
            "client_secret_basic",
            "none",
        ],
        claims_supported: vec![
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "nonce",
            "idp",
            "arkavo_account_id",
            "arkavo_roles",
            "arkavo_entitlements",
            "scope",
            "auth_time",
        ],
        grant_types_supported: vec!["authorization_code", "client_credentials", "refresh_token"],
        code_challenge_methods_supported: vec!["S256"],
        access_token_format: "application/cwt".to_string(),
        cose_keys_uri: format!(
            "{}/.well-known/cose-keys",
            oidc.issuer.trim_end_matches('/')
        ),
    };
    (PUBLIC_METADATA_CACHE, Json(doc))
}

pub async fn jwks(Extension(oidc): Extension<Arc<OidcConfig>>) -> impl IntoResponse {
    let keys = Jwks {
        keys: oidc.jwks.clone(),
    };
    (PUBLIC_METADATA_CACHE, Json(keys))
}

/// Serve the key set as a COSE_Key Set (RFC 9052 §7) in CBOR form.
///
/// CWT verifiers (OpenTDF tdf-rs, native arkavo apps) can fetch the P-256
/// keys in their native COSE format instead of converting from JWK.
/// Same physical keys as `/.well-known/jwks.json`, in the same order (current
/// signing key first, then the verify-only keys, #107); same `kid`s (RFC 7638
/// thumbprint bytes).
pub async fn cose_keys(Extension(app_state): Extension<AppState>) -> impl IntoResponse {
    use coset::AsCborValue;
    let mut key_values = Vec::new();
    for (kid, key) in app_state.cwt_keys.iter() {
        match key.cose_key(kid).to_cbor_value() {
            Ok(v) => key_values.push(v),
            Err(e) => {
                error!("cose_keys: CoseKey -> CBOR conversion failed: {:?}", e);
                return (StatusCode::INTERNAL_SERVER_ERROR, "encoding failed").into_response();
            }
        }
    }
    let set = ciborium::value::Value::Array(key_values);

    let mut bytes = Vec::new();
    if let Err(e) = ciborium::ser::into_writer(&set, &mut bytes) {
        error!("cose_keys: CBOR serialization failed: {}", e);
        return (StatusCode::INTERNAL_SERVER_ERROR, "encoding failed").into_response();
    }

    (
        [
            (http::header::CONTENT_TYPE, "application/cose-key-set+cbor"),
            (http::header::CACHE_CONTROL, "public, max-age=600"),
        ],
        bytes,
    )
        .into_response()
}

/// The refusal of every sign-in but a passkey, at `/oauth/authorize` and at
/// the token endpoint for codes and refresh records written before 0.48.0.
const PASSKEY_ONLY: &str = "only passkey sign-in is supported";

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// Identity-source hint. Only `webauthn` (the Arkavo CWT in the
    /// `X-Auth-Token` header), or absent. Any other value is refused
    /// (`invalid_request`) since 0.48.0.
    pub idp: Option<String>,
    /// Read only to refuse it: an upstream id_token is not accepted here.
    pub id_token: Option<String>,
    /// RFC 8707 resource indicator. When present it must name an audience
    /// this server already issues for (the client itself or the configured
    /// `OIDC_PLATFORM_AUDIENCE`); anything else is `invalid_target`.
    pub resource: Option<String>,
    /// OIDC `max_age`: the longest acceptable age, in seconds, of the passkey
    /// assertion behind this sign-in. Clients that need a fresh assertion
    /// (recovery needs `auth_time` ≤ 300 s) send `max_age=300`.
    pub max_age: Option<i64>,
}

/// Authorization endpoint.
///
/// Accepts standard OIDC authorize parameters. The end user must already have
/// signed in with a passkey: the request carries the Arkavo CWT from the
/// WebAuthn flow in `X-Auth-Token`, and this upgrades it into an
/// authorization code. Nothing else signs a user in here (0.48.0): an `idp`
/// other than `webauthn`, an `id_token` parameter or an `X-Apple-Id-Token`
/// header is refused with `invalid_request` on the client's redirect URI.
///
/// With no credential, returns 401 `login_required`: the client runs a
/// passkey ceremony and retries.
pub async fn authorize(
    Extension(app_state): Extension<AppState>,
    Extension(oidc): Extension<Arc<OidcConfig>>,
    Extension(code_store): Extension<AuthorizationCodeStore>,
    headers: HeaderMap,
    Query(params): Query<AuthorizeQuery>,
) -> Response {
    if params.response_type != "code" {
        return oidc_error_response(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "Only response_type=code is supported",
        );
    }

    let client = match oidc.clients.get(&params.client_id) {
        Some(client) => client.clone(),
        None => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "Unknown client_id",
            );
        }
    };

    if !client
        .redirect_uris
        .iter()
        .any(|u| u == &params.redirect_uri)
    {
        return oidc_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uri is not registered for this client",
        );
    }

    // PKCE: if a code_challenge is supplied, the method must be S256.
    if let Some(method) = &params.code_challenge_method
        && method != "S256"
    {
        return oidc_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code_challenge_method must be S256",
        );
    }

    let scope = params.scope.clone().unwrap_or_else(|| "openid".to_string());
    if !scope.split_whitespace().any(|s| s == "openid") {
        return oidc_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "scope must include openid",
        );
    }

    // client_id and redirect_uri are validated above, so from here on
    // failures are reported on the client's redirect URI (RFC 6749 §4.1.2.1)
    // rather than as a JSON page in the user's browser.

    // Passkey sign-in only (0.48.0). Apple and Google sign-in were removed
    // from this endpoint; their inputs are refused, never ignored, so none
    // can fall through to the passkey path alongside an `X-Auth-Token`.
    if params.idp.as_deref().is_some_and(|idp| idp != "webauthn")
        || params.id_token.is_some()
        || headers.contains_key("X-Apple-Id-Token")
    {
        return redirect_error_to_client(
            &params.redirect_uri,
            params.state.as_deref(),
            "invalid_request",
            PASSKEY_ONLY,
        );
    }

    // Public clients must use PKCE. The token endpoint enforces this too;
    // catching it here tells the client before the user signs in.
    if client.client_secret.is_none()
        && params
            .code_challenge
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .is_none()
    {
        return redirect_error_to_client(
            &params.redirect_uri,
            params.state.as_deref(),
            "invalid_request",
            "Public clients must use PKCE (code_challenge with S256)",
        );
    }

    if let Err(resp) = check_resource(&app_state, params.resource.as_deref(), &client.client_id) {
        // RFC 8707 §2: invalid_target goes back to the client.
        return redirect_error_to_client(
            &params.redirect_uri,
            params.state.as_deref(),
            "invalid_target",
            resp.description,
        );
    }

    if params.max_age.is_some_and(|max_age| max_age < 0) {
        return redirect_error_to_client(
            &params.redirect_uri,
            params.state.as_deref(),
            "invalid_request",
            "max_age must not be negative",
        );
    }

    // agents:delegate authorizes agents on the user's behalf. Only
    // allowlisted clients may ask for it, and only over a passkey sign-in
    // (not the ~99-year registration CWT, checked below): there is no consent
    // screen here, so an unlisted RP must not be able to obtain it silently.
    let wants_delegate = has_scope(&scope, AGENTS_DELEGATE_SCOPE);
    if wants_delegate
        && !app_state
            .agent_delegate_client_ids
            .iter()
            .any(|c| c == &client.client_id)
    {
        return redirect_error_to_client(
            &params.redirect_uri,
            params.state.as_deref(),
            "invalid_scope",
            "agents:delegate is not available to this client",
        );
    }

    // Bound optional parameter lengths before storing in AuthorizationCodeStore.
    const MAX_PARAM_LEN: usize = 512;
    if params.scope.as_deref().is_some_and(|s| s.len() > MAX_PARAM_LEN)
        || params.state.as_deref().is_some_and(|s| s.len() > MAX_PARAM_LEN)
        || params.nonce.as_deref().is_some_and(|s| s.len() > MAX_PARAM_LEN)
        || params
            .code_challenge
            .as_deref()
            .is_some_and(|s| s.len() > MAX_PARAM_LEN)
    {
        return redirect_error_to_client(
            &params.redirect_uri,
            None,
            "invalid_request",
            "authorize parameter exceeds maximum length",
        );
    }

    let request = AuthorizeRequest {
        client_id: client.client_id.clone(),
        redirect_uri: params.redirect_uri.clone(),
        scope,
        state: params.state.clone(),
        nonce: params.nonce.clone(),
        code_challenge: params.code_challenge.clone(),
        code_challenge_method: params.code_challenge_method.clone(),
    };

    let user = match resolve_user(&app_state, &oidc, &headers).await {
        Ok(user) => user,
        Err(e) => return e.into_response(),
    };

    // A registration CWT has no `auth_time`, so it gets `login_required` here.
    if let Some(max_age) = params.max_age {
        let fresh = user
            .auth_time
            .is_some_and(|t| within_age(t, Utc::now().timestamp(), max_age));
        if !fresh {
            return AuthorizeError::StaleAuthentication(max_age).into_response();
        }
    }

    if wants_delegate && user.auth_time.is_none() {
        return redirect_error_to_client(
            &params.redirect_uri,
            params.state.as_deref(),
            "invalid_scope",
            "agents:delegate requires a passkey sign-in",
        );
    }

    // The ~99-year registration CWT is not a sign-in: a code for it would
    // turn a token that never expires into a full session.
    if user.auth_time.is_none() {
        return AuthorizeError::LoginRequired.into_response();
    }

    // Each code may open one refresh session, which is kept for 30 days.
    if has_scope(&request.scope, "offline_access")
        && let Some(user_id) = arkavo_user_uuid(&user)
        && let Err(retry_after) = app_state
            .refresh_sessions
            .admit(&user_id, Utc::now().timestamp())
    {
        warn!("audit oidc_session outcome=rate_limited user_id={user_id}");
        let mut response = oidc_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many sign-ins; try again later",
        );
        response
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, retry_after.into());
        return response;
    }

    complete_authorization(&code_store, request, user).await
}

/// Mint a single-use authorization code for `user` and redirect the
/// user-agent back to the relying party with `code` (+ `state`).
async fn complete_authorization(
    code_store: &AuthorizationCodeStore,
    request: AuthorizeRequest,
    user: AuthenticatedUser,
) -> Response {
    let code = generate_authz_code();
    let expires_at = Utc::now().timestamp() + AUTHORIZATION_CODE_LIFETIME_SECONDS;
    if let Err(err) = code_store
        .insert(
            code.clone(),
            AuthorizationCodeRecord {
                client_id: request.client_id.clone(),
                redirect_uri: request.redirect_uri.clone(),
                scope: request.scope,
                nonce: request.nonce,
                code_challenge: request.code_challenge,
                code_challenge_method: request.code_challenge_method,
                user,
                expires_at,
            },
        )
        .await
    {
        error!("Failed to store authorization code: {}", err);
        return oidc_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "authorization code store unavailable",
        );
    }

    let mut pairs = vec![("code", code.as_str())];
    if let Some(state) = request.state.as_deref() {
        pairs.push(("state", state));
    }
    let mut resp = Redirect::temporary(&append_query(&request.redirect_uri, &pairs)).into_response();
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

/// RFC 6749 §4.1.2.1: report an authorization failure to the relying party
/// on its (already validated) redirect URI.
pub(crate) fn redirect_error_to_client(
    redirect_uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> Response {
    let mut pairs = vec![("error", error), ("error_description", description)];
    if let Some(state) = state {
        pairs.push(("state", state));
    }
    let mut resp = Redirect::temporary(&append_query(redirect_uri, &pairs)).into_response();
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

/// Append form-encoded `pairs` to `uri`, using `&` when it already carries a
/// query. Works for custom-scheme URIs (`com.example:/cb`) that `url::Url`
/// would normalise differently from what the RP registered.
fn append_query(uri: &str, pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    let sep = if uri.contains('?') { '&' } else { '?' };
    format!("{}{}{}", uri, sep, ser.finish())
}

/// RFC 8707 resource indicator check. Every access token this server mints
/// already carries `aud = [client_id, OIDC_PLATFORM_AUDIENCE?]`, so a
/// `resource` naming either is honoured as-is; anything else would require
/// an audience we don't issue and is refused with `invalid_target` rather
/// than silently ignored (which would leave the client with a token its
/// resource server rejects).
fn check_resource(
    app_state: &AppState,
    resource: Option<&str>,
    client_id: &str,
) -> Result<(), InvalidTarget> {
    let Some(resource) = resource.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(());
    };
    if resource == client_id || app_state.platform_audience.as_deref() == Some(resource) {
        return Ok(());
    }
    Err(InvalidTarget {
        description: "resource is not an audience this server issues tokens for",
    })
}

/// RFC 8707 `invalid_target`. Rendered as a redirect on the authorize
/// endpoint and as a JSON 400 on the token endpoint.
struct InvalidTarget {
    description: &'static str,
}

impl InvalidTarget {
    fn into_token_response(self) -> Response {
        oidc_error_response(StatusCode::BAD_REQUEST, "invalid_target", self.description)
    }
}

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    /// RFC 8707 resource indicator; see [`AuthorizeQuery::resource`].
    pub resource: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub id_token: String,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// Token endpoint: exchanges an authorization code, client credentials, or refresh token for tokens.
pub async fn token(
    Extension(app_state): Extension<AppState>,
    Extension(oidc): Extension<Arc<OidcConfig>>,
    Extension(code_store): Extension<AuthorizationCodeStore>,
    Extension(refresh_store): Extension<RefreshTokenStore>,
    Extension(patreon): Extension<crate::patreon::PatreonState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    match form.grant_type.as_str() {
        "authorization_code" => {
            handle_authorization_code_grant(
                app_state,
                oidc,
                code_store,
                refresh_store,
                patreon,
                headers,
                form,
            )
            .await
        }
        "client_credentials" => {
            handle_client_credentials_grant(app_state, oidc, headers, form).await
        }
        "refresh_token" => {
            handle_refresh_token_grant(app_state, oidc, refresh_store, patreon, headers, form).await
        }
        _ => oidc_error_response(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Unsupported grant_type. Supported: authorization_code, client_credentials, refresh_token",
        ),
    }
}

async fn handle_authorization_code_grant(
    app_state: AppState,
    oidc: Arc<OidcConfig>,
    code_store: AuthorizationCodeStore,
    refresh_store: RefreshTokenStore,
    patreon: crate::patreon::PatreonState,
    headers: HeaderMap,
    form: TokenForm,
) -> Response {
    let code = match form.code.as_deref() {
        Some(c) if !c.is_empty() => c,
        _ => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "code is required",
            );
        }
    };

    let record = match code_store.take(code).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Authorization code is invalid, expired, or already redeemed",
            );
        }
        Err(e) => {
            error!("authorization_code grant: code store take failed: {}", e);
            return oidc_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "authorization code store unavailable",
            );
        }
    };

    // Authenticate the client. Support either form params or HTTP Basic.
    let (presented_client_id, presented_client_secret) = extract_client_credentials_for(
        &headers,
        form.client_id.clone(),
        form.client_secret.clone(),
        &oidc,
    );
    let presented_client_id = match presented_client_id {
        Some(id) => id,
        None => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "client_id is required",
            );
        }
    };

    if presented_client_id != record.client_id {
        return oidc_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "client_id mismatch",
        );
    }

    if let Err(e) = check_resource(&app_state, form.resource.as_deref(), &record.client_id) {
        return e.into_token_response();
    }

    let client = match oidc.clients.get(&presented_client_id) {
        Some(c) => c,
        None => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "Unknown client_id",
            );
        }
    };

    match (&client.client_secret, &presented_client_secret) {
        (Some(expected), Some(given)) if constant_time_eq(expected, given) => {}
        (Some(_), _) => {
            return oidc_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "Invalid client secret",
            );
        }
        (None, _) => {
            // Public clients must always present PKCE.
            if record.code_challenge.is_none() {
                return oidc_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Public clients must use PKCE (code_challenge)",
                );
            }
        }
    }

    // RFC 7636 §4.6 / OAuth 2.1 §4.1.3: enforce PKCE whenever a
    // code_challenge was bound to the authorization code, for both public
    // AND confidential clients.
    if let Some(challenge) = record.code_challenge.as_deref() {
        let verifier = match form.code_verifier.as_deref() {
            Some(v) => v,
            None => {
                return oidc_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code_verifier is required when code_challenge was used",
                );
            }
        };
        if !verify_pkce_s256(verifier, challenge) {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "PKCE verification failed",
            );
        }
    }

    // RFC 6749 §4.1.3: redirect_uri was required at /oauth/authorize, so it
    // must be present and match identically at /oauth/token.
    if form.redirect_uri.as_deref() != Some(record.redirect_uri.as_str()) {
        return oidc_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri mismatch",
        );
    }

    let mut record = record;

    // Passkey sign-in only (0.48.0): a code an Apple or Google sign-in parked
    // before the upgrade is refused. It stays consumed.
    if record.user.idp != "webauthn" {
        return oidc_error_response(StatusCode::BAD_REQUEST, "invalid_grant", PASSKEY_ONLY);
    }

    // Re-read the account row: verify liveness and refresh stored
    // entitlements. On transient 503 storage errors, restore the
    // authorization code (same expires_at) so a DynamoDB hiccup does not
    // force a full re-login.
    record.user.publishing = None;
    if let Ok(user_id) = Uuid::parse_str(&record.user.arkavo_account_id) {
        let original_record = record.clone();
        match app_state.db_store.get_user_for_mint(&user_id).await {
            Ok(Some(user)) => {
                // Roles too (#182): a removal between authorize and the
                // exchange applies to the tokens it mints.
                record.user.entitlements = user.entitlements;
                record.user.roles = person_roles(user.moderator);
                record.user.publishing = user.publishing;
            }
            Ok(None) => {
                return oidc_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "account does not exist",
                );
            }
            Err(e) => {
                error!("authorization_code grant: account lookup failed: {}", e);
                let _ = code_store.insert(code.to_string(), original_record).await;
                return oidc_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "account lookup failed",
                );
            }
        }
    }

    // Derive the Arkavo custom claims (and materialize Patreon membership,
    // if linked) for embedding in the access_token CWT. Per the architecture
    // statement: "Patreon proves membership, authnz-rs materializes
    // entitlement." Fails closed — the Patreon snapshot is None on any
    // Patreon-side error so the resulting token simply omits the
    // `arkavo_patreon` claim and downstream policy treats that as "no
    // entitlement". Built before the id_token so both tokens carry the same
    // `arkavo_entitlements` (including any derived entitlement, #91).
    let arkavo_user = arkavo_user_claims(&app_state, &patreon, &record.user).await;

    let now = Utc::now().timestamp();
    let id_exp = now + ID_TOKEN_LIFETIME_SECONDS;

    let id_claims = OidcClaims {
        iss: oidc.issuer.clone(),
        sub: record.user.subject.clone(),
        aud: record.client_id.clone(),
        exp: id_exp,
        iat: now,
        auth_time: record.user.auth_time,
        nonce: record.nonce.clone(),
        idp: record.user.idp.clone(),
        arkavo_account_id: record.user.arkavo_account_id.clone(),
        arkavo_roles: record.user.roles.clone(),
        arkavo_entitlements: arkavo_user.effective_entitlements(),
    };
    // ES256 before the switch, ML-DSA-87 after (`TOKEN_SIGNER=kms`, #208).
    let id_token = match app_state.token_signers.mint_jwt(&id_claims).await {
        Ok(t) => t,
        Err(crate::cwt::CwtError::SignerUnavailable) => {
            error!("Failed to sign id_token: the signer is unavailable");
            // The code goes back, with its own expiry, for a retry.
            if let Err(e) = code_store.insert(code.to_string(), record.clone()).await {
                warn!("authorization_code grant: the code was not restored: {e}");
            }
            return id_token_signer_unavailable();
        }
        Err(e) => {
            error!("Failed to sign id_token: {}", e);
            return oidc_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to issue id_token",
            );
        }
    };
    let access_token = {
        let extras = AccessTokenExtras {
            idp: record.user.idp.clone(),
            arkavo_user: Some(arkavo_user),
            scope: Some(record.scope.clone()),
            auth_time: record.user.auth_time,
        };
        match mint_access_token(
            &app_state,
            &record.user.subject,
            &record.client_id,
            Some(extras),
            // TODO: thread cnf through. The WebAuthn passkey's COSE_Key is in
            // DynamoDB at this point, not on the request. Storing it on the
            // AuthorizationCodeRecord at /authorize time (or looking it up via
            // sub here) would let us bind the access token to the credential.
            // Deferred from JWT->CWT migration; access token is currently
            // unbound for WebAuthn flow, same security posture as today's JWT.
            None,
        )
        .await
        {
            Ok(t) => t,
            Err(crate::cwt::CwtError::SignerUnavailable) => {
                error!("authorization_code grant: the access token could not be signed");
                // The code goes back, with its own expiry, for a retry.
                if let Err(e) = code_store.insert(code.to_string(), record.clone()).await {
                    warn!("authorization_code grant: the code was not restored: {e}");
                }
                return access_token_signer_unavailable();
            }
            Err(e) => {
                error!("Failed to mint access_token CWT: {}", e);
                return oidc_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Failed to issue access_token",
                );
            }
        }
    };

    // Issue standard refresh token if offline_access is requested
    let mut refresh_token = None;
    if record
        .scope
        .split_whitespace()
        .any(|s| s == "offline_access")
    {
        let session_id = Uuid::new_v4();
        let refresh_record = RefreshTokenRecord {
            subject: record.user.subject.clone(),
            arkavo_account_id: record.user.arkavo_account_id.clone(),
            client_id: record.client_id.clone(),
            scopes: record.scope.clone(),
            expires_at: now + REFRESH_TOKEN_LIFETIME_SECONDS.min(REFRESH_SESSION_MAX_SECONDS),
            created_at: now,
            idp: Some(record.user.idp.clone()),
            auth_time: record.user.auth_time,
            session_created_at: Some(now),
            session_id: Some(session_id),
        };
        let mut session = RefreshSession::of(&refresh_record);
        let r_token = session.issue(&session_id);
        session.current = refresh_store.hash_token(&r_token);
        let opened = refresh_store.open_session(&session_id, &session).await;
        let stored = match opened {
            Ok(()) => refresh_store.insert(&r_token, refresh_record).await,
            Err(e) => Err(e),
        };
        if let Err(e) = stored {
            // The code goes back, with its own expiry, for a retry.
            if let Err(e) = refresh_store.end_session(&session_id).await {
                warn!("authorization_code grant: an unused session was not deleted: {e}");
            }
            if let Err(e) = code_store.insert(code.to_string(), record).await {
                warn!("authorization_code grant: the code was not restored: {e}");
            }
            return refresh_store_unavailable("store", &e);
        }
        refresh_token = Some(r_token);
    }

    info!(
        "Issued OIDC tokens for client={} sub={} idp={} (refresh={})",
        record.client_id,
        record.user.subject,
        record.user.idp,
        refresh_token.is_some()
    );

    let mut response = Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: ACCESS_TOKEN_LIFETIME_SECONDS,
        id_token,
        scope: record.scope,
        refresh_token,
    })
    .into_response();
    // OAuth2 requires Cache-Control: no-store and Pragma: no-cache on token responses.
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        axum::http::header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    response
}

async fn handle_client_credentials_grant(
    app_state: AppState,
    oidc: Arc<OidcConfig>,
    headers: HeaderMap,
    form: TokenForm,
) -> Response {
    let (presented_client_id, presented_client_secret) = extract_client_credentials_for(
        &headers,
        form.client_id.clone(),
        form.client_secret.clone(),
        &oidc,
    );
    let presented_client_id = match presented_client_id {
        Some(id) => id,
        None => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "client_id is required",
            );
        }
    };

    let client = match oidc.clients.get(&presented_client_id) {
        Some(c) => c,
        None => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "Unknown client_id",
            );
        }
    };

    match (&client.client_secret, &presented_client_secret) {
        (Some(expected), Some(given)) if constant_time_eq(expected, given) => {}
        _ => {
            return oidc_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "Invalid client credentials",
            );
        }
    }

    if let Err(e) = check_resource(&app_state, form.resource.as_deref(), &client.client_id) {
        return e.into_token_response();
    }

    let now = Utc::now().timestamp();
    let exp = now + ACCESS_TOKEN_LIFETIME_SECONDS;
    let client_subject = format!("client:{}", client.client_id);
    let scope = form.scope.unwrap_or_else(|| "openid".to_string());

    let id_claims = OidcClaims {
        iss: oidc.issuer.clone(),
        sub: client_subject.clone(),
        aud: client.client_id.clone(),
        exp,
        iat: now,
        auth_time: None,
        nonce: None,
        idp: "client_credentials".to_string(),
        arkavo_account_id: client_subject.clone(),
        arkavo_roles: vec!["service-account".to_string()],
        // Grant standard entitlements so service accounts can encrypt/decrypt OpenTDF payloads
        arkavo_entitlements: vec![
            ENTITLEMENT_TDF_CREATE.to_string(),
            ENTITLEMENT_TDF_DECRYPT.to_string(),
        ],
    };

    // ES256 before the switch, ML-DSA-87 after (`TOKEN_SIGNER=kms`, #208).
    let id_token = match app_state.token_signers.mint_jwt(&id_claims).await {
        Ok(t) => t,
        Err(crate::cwt::CwtError::SignerUnavailable) => {
            error!("Failed to sign id_token: the signer is unavailable");
            return id_token_signer_unavailable();
        }
        Err(e) => {
            error!("Failed to sign id_token: {}", e);
            return oidc_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to issue id_token",
            );
        }
    };
    let access_token = {
        let extras = AccessTokenExtras {
            idp: id_claims.idp.clone(),
            arkavo_user: Some(crate::cwt::ArkavoUserClaims {
                account_id: id_claims.arkavo_account_id.clone(),
                roles: id_claims.arkavo_roles.clone(),
                entitlements: id_claims.arkavo_entitlements.clone(),
                // Service accounts (client_credentials) have no Patreon link
                // and so no derived entitlement.
                derived_entitlements: vec![],
                patreon: None,
            }),
            scope: None,
            auth_time: None,
        };
        match mint_access_token(
            &app_state,
            &client_subject,
            &client.client_id,
            Some(extras),
            None,
        )
        .await
        {
            Ok(t) => t,
            Err(crate::cwt::CwtError::SignerUnavailable) => {
                error!("Failed to mint access_token CWT: the signer is unavailable");
                return access_token_signer_unavailable();
            }
            Err(e) => {
                error!("Failed to mint access_token CWT: {}", e);
                return oidc_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Failed to issue access_token",
                );
            }
        }
    };

    info!(
        "Issued OIDC client credentials tokens for client_id={}",
        client.client_id
    );

    let mut response = Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: ACCESS_TOKEN_LIFETIME_SECONDS,
        id_token,
        scope,
        refresh_token: None,
    })
    .into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        axum::http::header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    response
}

async fn handle_refresh_token_grant(
    app_state: AppState,
    oidc: Arc<OidcConfig>,
    refresh_store: RefreshTokenStore,
    patreon: crate::patreon::PatreonState,
    headers: HeaderMap,
    form: TokenForm,
) -> Response {
    let r_token = match form.refresh_token.as_deref() {
        Some(t) if !t.is_empty() => t,
        _ => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "refresh_token is required",
            );
        }
    };

    // Authenticate the client (if client_secret exists, must authenticate)
    let (presented_client_id, presented_client_secret) = extract_client_credentials_for(
        &headers,
        form.client_id.clone(),
        form.client_secret.clone(),
        &oidc,
    );
    let presented_client_id = match presented_client_id {
        Some(id) => id,
        None => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "client_id is required",
            );
        }
    };

    let client = match oidc.clients.get(&presented_client_id) {
        Some(c) => c,
        None => {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "Unknown client_id",
            );
        }
    };

    if let Some(expected_secret) = &client.client_secret {
        match &presented_client_secret {
            Some(given) if constant_time_eq(expected_secret, given) => {}
            _ => {
                return oidc_error_response(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "Invalid client credentials",
                );
            }
        }
    }

    // Read, not spent: the token is spent only once everything that can fail
    // is behind us, so a failure or a client that goes away meanwhile leaves
    // it good for a retry.
    let record = match refresh_store.peek(r_token).await {
        Ok(Some(rec)) => rec,
        Ok(None) => return refuse_spent_token(&refresh_store, r_token, &presented_client_id).await,
        Err(e) => return refresh_store_unavailable("read", &e),
    };

    if record.client_id != presented_client_id {
        return oidc_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Client ID mismatch",
        );
    }

    if let Err(e) = check_resource(&app_state, form.resource.as_deref(), &record.client_id) {
        return e.into_token_response();
    }

    let now = Utc::now().timestamp();
    let session_ends_at = record.session_ends_at();
    if record.expires_at < now || session_ends_at <= now {
        return refuse_for_good(
            &refresh_store,
            r_token,
            "Refresh token has expired; sign in again",
        )
        .await;
    }
    let r_hash = refresh_store.hash_token(r_token);
    // `None` for a session from before 0.60.0, which gets one below.
    let session = match &record.session_id {
        None => None,
        Some(id) => match refresh_store.session(id).await {
            Ok(Some(session)) if session.accepts(&r_hash) => Some(session),
            Ok(Some(_)) => {
                discard(&refresh_store, r_token).await;
                return refuse_spent_token(&refresh_store, r_token, &presented_client_id).await;
            }
            Ok(None) => {
                return refuse_for_good(&refresh_store, r_token, INVALID_REFRESH_TOKEN).await;
            }
            Err(e) => return refresh_store_unavailable("session check", &e),
        },
    };

    // Resolve standard roles, entitlements and the `arkavo_account_id` claim
    // based on subject pattern.
    let (roles, entitlements, idp, account_id, publishing) = if record
        .subject
        .starts_with("client:")
    {
        (
            vec!["service-account".to_string()],
            vec![
                ENTITLEMENT_TDF_CREATE.to_string(),
                ENTITLEMENT_TDF_DECRYPT.to_string(),
            ],
            "client_credentials".to_string(),
            // Matches `handle_client_credentials_grant`, which sets
            // `arkavo_account_id` to the `client:<id>` subject.
            record.subject.clone(),
            None,
        )
    } else {
        // Prefer the idp recorded at issuance; derive from the subject
        // prefix only for records that predate the field.
        let auth_idp = record
            .idp
            .clone()
            .unwrap_or_else(|| idp_from_subject(&record.subject).to_string());
        // Passkey sign-in only (0.48.0): an Apple or Google session from
        // before the upgrade gets no new token. Like a deleted account's,
        // its refresh token is discarded.
        if auth_idp != "webauthn" {
            return refuse_for_good(&refresh_store, r_token, PASSKEY_ONLY).await;
        }
        // Nor does a session no passkey sign-in opened. `/oauth/authorize`
        // opens none (0.60.0), but older ones are still stored.
        if record.auth_time.is_none() {
            return refuse_for_good(
                &refresh_store,
                r_token,
                "session has no passkey sign-in; sign in again",
            )
            .await;
        }
        let (entitlements, moderator, publishing) = match Uuid::parse_str(&record.arkavo_account_id)
        {
            // A DB failure here must NOT silently mint an entitlement-free
            // token: the client would get a valid access_token that quietly
            // decrypts nothing for its full lifetime, with no error to react
            // to. Surface it as retryable, the same way the authorize path
            // does, and let the client retry the refresh.
            Ok(user_id) => match app_state.db_store.get_user_for_mint(&user_id).await {
                Ok(Some(user)) => (user.entitlements, user.moderator, user.publishing),
                // Deleted (#88): the refresh token goes too.
                Ok(None) => {
                    return refuse_for_good(&refresh_store, r_token, "account does not exist")
                        .await;
                }
                Err(e) => {
                    error!("refresh_token grant: entitlement lookup failed: {}", e);
                    return oidc_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "temporarily_unavailable",
                        "entitlement lookup failed",
                    );
                }
            },
            Err(_) => {
                warn!(
                    "refresh_token grant: arkavo_account_id {:?} is not a uuid, using default entitlements",
                    record.arkavo_account_id
                );
                (
                    DEFAULT_USER_ENTITLEMENTS
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    false,
                    None,
                )
            }
        };
        // The account id claim is the Arkavo user UUID, which OpenTDF keys
        // off; the subject is `arkavo:<uuid>`.
        (
            person_roles(moderator),
            entitlements,
            auth_idp,
            record.arkavo_account_id.clone(),
            publishing,
        )
    };

    // One shared builder for every human token (#91): re-materialize Patreon
    // membership on refresh so a downgrade/cancel since the original code
    // exchange propagates within the 5-min cache TTL, and derive the
    // creator-publishing entitlement from it exactly as the code exchange,
    // passkey auth and DeviceCheck paths do. The builder keys off
    // `arkavo_account_id` (the Arkavo user UUID). Service-account
    // (`client:<id>`) records have no UUID at all, so they get no Patreon
    // snapshot and no derived entitlement.
    let refreshed_user = AuthenticatedUser {
        subject: record.subject.clone(),
        arkavo_account_id: account_id,
        idp,
        roles,
        entitlements,
        auth_time: record.auth_time,
        publishing,
    };
    let arkavo_user = arkavo_user_claims_rechecking(&app_state, &patreon, &refreshed_user).await;

    let id_exp = now + ID_TOKEN_LIFETIME_SECONDS;

    let id_claims = OidcClaims {
        iss: oidc.issuer.clone(),
        sub: record.subject.clone(),
        aud: record.client_id.clone(),
        exp: id_exp,
        iat: now,
        auth_time: record.auth_time,
        nonce: None,
        idp: refreshed_user.idp.clone(),
        arkavo_account_id: refreshed_user.arkavo_account_id.clone(),
        arkavo_roles: refreshed_user.roles.clone(),
        arkavo_entitlements: arkavo_user.effective_entitlements(),
    };
    // ES256 before the switch, ML-DSA-87 after (`TOKEN_SIGNER=kms`, #208).
    let id_token = match app_state.token_signers.mint_jwt(&id_claims).await {
        Ok(t) => t,
        Err(crate::cwt::CwtError::SignerUnavailable) => {
            error!("Failed to sign id_token: the signer is unavailable");
            return id_token_signer_unavailable();
        }
        Err(e) => {
            error!("Failed to sign id_token: {}", e);
            return oidc_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to issue id_token",
            );
        }
    };
    let access_token = {
        let extras = AccessTokenExtras {
            idp: id_claims.idp.clone(),
            arkavo_user: Some(arkavo_user),
            scope: Some(record.scopes.clone()),
            auth_time: record.auth_time,
        };
        match mint_access_token(
            &app_state,
            &record.subject,
            &record.client_id,
            Some(extras),
            None,
        )
        .await
        {
            Ok(t) => t,
            Err(crate::cwt::CwtError::SignerUnavailable) => {
                error!("Failed to mint access_token CWT: the signer is unavailable");
                return access_token_signer_unavailable();
            }
            Err(e) => {
                error!("Failed to mint access_token CWT: {}", e);
                return oidc_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Failed to issue access_token",
                );
            }
        }
    };

    // Rotate: store the new token, record that the old one is spent, spend
    // it, then record the new one. In this order no failure leaves the client
    // without a good token, the new one is no use to anybody until it is
    // returned below, whoever finds the old one spent also finds when, and
    // only the request that spent it names the new one.
    let opens = session.is_none();
    let session_id = record.session_id.unwrap_or_else(Uuid::new_v4);
    let mut session = session.unwrap_or_else(|| RefreshSession::of(&record));
    let new_refresh_token = session.issue(&session_id);
    let new_refresh_record = RefreshTokenRecord {
        subject: record.subject.clone(),
        arkavo_account_id: record.arkavo_account_id.clone(),
        client_id: record.client_id.clone(),
        scopes: record.scopes.clone(),
        expires_at: (now + REFRESH_TOKEN_LIFETIME_SECONDS).min(session_ends_at),
        created_at: now,
        idp: Some(id_claims.idp.clone()),
        auth_time: record.auth_time,
        session_created_at: Some(record.session_created_at.unwrap_or(record.created_at)),
        session_id: Some(session_id),
    };
    if let Err(err) = refresh_store
        .insert(&new_refresh_token, new_refresh_record)
        .await
    {
        return refresh_store_unavailable("store", &err);
    }
    // Minting can take seconds. Another request may have rotated this token
    // since it was read, and then the session must not be written from what
    // was read before: that would undo its rotation.
    match refresh_store.peek(r_token).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            discard(&refresh_store, &new_refresh_token).await;
            return refuse_spent_token(&refresh_store, r_token, &presented_client_id).await;
        }
        Err(e) => {
            discard(&refresh_store, &new_refresh_token).await;
            return refresh_store_unavailable("read", &e);
        }
    }
    if !opens {
        session = match refresh_store.session(&session_id).await {
            Ok(Some(session)) if session.accepts(&r_hash) => session,
            Ok(Some(_)) => {
                discard(&refresh_store, &new_refresh_token).await;
                discard(&refresh_store, r_token).await;
                return refuse_spent_token(&refresh_store, r_token, &presented_client_id).await;
            }
            // Ended while this request was under way.
            Ok(None) => {
                discard(&refresh_store, &new_refresh_token).await;
                return refuse_for_good(&refresh_store, r_token, INVALID_REFRESH_TOKEN).await;
            }
            Err(e) => {
                discard(&refresh_store, &new_refresh_token).await;
                return refresh_store_unavailable("session check", &e);
            }
        };
    }
    session.note_spent(r_hash.clone());
    let recorded = if opens {
        session.current = refresh_store.hash_token(&new_refresh_token);
        let opened = refresh_store.open_session(&session_id, &session).await;
        opened.map(|()| true)
    } else {
        refresh_store.rotate_session(&session_id, &session).await
    };
    match recorded {
        Ok(true) => {}
        Ok(false) => {
            discard(&refresh_store, &new_refresh_token).await;
            return refuse_for_good(&refresh_store, r_token, INVALID_REFRESH_TOKEN).await;
        }
        Err(e) => {
            discard(&refresh_store, &new_refresh_token).await;
            return refresh_store_unavailable("rotation", &e);
        }
    }
    let spent = refresh_store.take(r_token).await;
    if !matches!(spent, Ok(Some(_))) {
        discard(&refresh_store, &new_refresh_token).await;
        // A session opened for this rotation is nobody's.
        if opens && let Err(e) = refresh_store.end_session(&session_id).await {
            warn!("refresh_token grant: an unused session was not deleted: {e}");
        }
    }
    match spent {
        Ok(Some(_)) => {}
        // Another request spent it first.
        Ok(None) => {
            return refuse_spent_token(&refresh_store, r_token, &presented_client_id).await;
        }
        // It may have been spent and only the reply lost: put it back, so
        // that the client can retry with it. Not when another request has
        // rotated it or ended the session; should one do so just now, the
        // session no longer accepts it.
        Err(e) => {
            let current = refresh_store.session(&session_id).await;
            if matches!(current, Ok(Some(s)) if s.current == r_hash)
                && let Err(e) = refresh_store.put_back(&r_hash, &record).await
            {
                warn!("refresh_token grant: the token was not put back: {e}");
            }
            return refresh_store_unavailable("spend", &e);
        }
    }
    if !opens {
        session.current = refresh_store.hash_token(&new_refresh_token);
        match refresh_store.rotate_session(&session_id, &session).await {
            Ok(true) => {}
            Ok(false) => {
                return refuse_for_good(&refresh_store, &new_refresh_token, INVALID_REFRESH_TOKEN)
                    .await;
            }
            // The new token is good all the same. Only, should the session
            // end before the next rotation, the token's record stays behind.
            Err(e) => warn!("refresh_token grant: the new token was not recorded: {e}"),
        }
    }

    info!(
        "Rotated OIDC refresh tokens for client_id={} sub={}",
        record.client_id, record.subject
    );

    let mut response = Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: ACCESS_TOKEN_LIFETIME_SECONDS,
        id_token,
        scope: record.scopes,
        refresh_token: Some(new_refresh_token),
    })
    .into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        axum::http::header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    response
}

const INVALID_REFRESH_TOKEN: &str = "Invalid, expired, or rotated refresh token";

/// 503: the refresh store could not answer, which says nothing about the
/// token. `invalid_grant` would make the client throw a good one away.
fn refresh_store_unavailable(what: &str, e: &str) -> Response {
    error!("refresh_token grant: refresh store {what} failed: {e}");
    oidc_error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "refresh token store unavailable",
    )
}

/// Delete a refresh token that must not be used. Best effort: it also ends
/// with its own lifetime.
async fn discard(store: &RefreshTokenStore, token: &str) {
    if let Err(e) = store.take(token).await {
        warn!("refresh token store: a refused token was not deleted: {e}");
    }
}

/// `invalid_grant` for a token no retry can make good, which is deleted.
async fn refuse_for_good(store: &RefreshTokenStore, token: &str, why: &str) -> Response {
    discard(store, token).await;
    oidc_error_response(StatusCode::BAD_REQUEST, "invalid_grant", why)
}

/// `invalid_grant` for a token the store does not hold. If its session goes
/// on and it was not rotated within [`REFRESH_REUSE_GRACE_SECONDS`], someone
/// holds a copy of it, and nobody can tell which of the two is the client:
/// the session ends.
async fn refuse_spent_token(store: &RefreshTokenStore, token: &str, client_id: &str) -> Response {
    let session = match store.session_of(token, client_id).await {
        Ok(session) => session,
        Err(e) => return refresh_store_unavailable("session check", &e),
    };
    if let Some((id, session)) = session {
        let hash = store.hash_token(token);
        let now = Utc::now().timestamp();
        let in_grace = session
            .recent
            .iter()
            .any(|(h, at)| *h == hash && now - at <= REFRESH_REUSE_GRACE_SECONDS);
        if !in_grace {
            if let Err(e) = store.end_session(&id).await {
                return refresh_store_unavailable("session end", &e);
            }
            warn!(
                "audit oidc_session outcome=ended reason=refresh_token_reused \
                 user_id={} client_id={client_id}",
                session.account
            );
        }
    }
    oidc_error_response(
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        INVALID_REFRESH_TOKEN,
    )
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    pub token: Option<String>,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

/// `POST /oauth/revoke` (RFC 7009): end the session of a refresh token, spent
/// or current. 200 also for a token this server does not know or that is
/// another client's: there is nothing to revoke. Access tokens cannot be
/// revoked; they expire within the hour.
pub async fn revoke(
    Extension(oidc): Extension<Arc<OidcConfig>>,
    Extension(refresh_store): Extension<RefreshTokenStore>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let Some(token) = form.token.as_deref().filter(|t| !t.is_empty()) else {
        return oidc_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token is required",
        );
    };
    let (client_id, client_secret) =
        extract_client_credentials_for(&headers, form.client_id, form.client_secret, &oidc);
    let client = client_id.and_then(|id| oidc.clients.get(&id));
    let authenticated = client.filter(|c| match (&c.client_secret, &client_secret) {
        (Some(expected), Some(given)) => constant_time_eq(expected, given),
        (Some(_), None) => false,
        (None, _) => true,
    });
    let Some(client) = authenticated else {
        return oidc_error_response(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Invalid client credentials",
        );
    };

    let current = match refresh_store.peek(token).await {
        Ok(record) => record.filter(|r| r.client_id == client.client_id),
        Err(e) => return refresh_store_unavailable("read", &e),
    };
    let session = match &current {
        Some(record) => record.session_id,
        None => match refresh_store.session_of(token, &client.client_id).await {
            Ok(session) => session.map(|(id, _)| id),
            Err(e) => return refresh_store_unavailable("session check", &e),
        },
    };
    if current.is_none() && session.is_none() {
        if form.token_type_hint.as_deref() == Some("access_token") {
            return oidc_error_response(
                StatusCode::BAD_REQUEST,
                "unsupported_token_type",
                "access tokens cannot be revoked; they expire within the hour",
            );
        }
        return StatusCode::OK.into_response();
    }
    // The session first: a token rotated from this one meanwhile ends too.
    if let Some(id) = session
        && let Err(e) = refresh_store.end_session(&id).await
    {
        return refresh_store_unavailable("session end", &e);
    }
    if current.is_some()
        && let Err(e) = refresh_store.take(token).await
    {
        return refresh_store_unavailable("delete", &e);
    }
    info!(
        "audit oidc_session outcome=ended reason=revoked client_id={}",
        client.client_id
    );
    StatusCode::OK.into_response()
}

/// Derive the upstream IdP from a subject prefix. Used only for refresh
/// records written before `idp` was stored. Only `arkavo:…` is a passkey
/// session; anything else (`apple:…`, `google:…`, unknown) is not, and the
/// refresh grant refuses it.
fn idp_from_subject(subject: &str) -> &'static str {
    if subject.starts_with("arkavo:") {
        "webauthn"
    } else if subject.starts_with("apple:") {
        "apple"
    } else if subject.starts_with("google:") {
        "google"
    } else {
        "unknown"
    }
}

#[derive(Debug, Serialize)]
struct UserInfoResponse<'a> {
    sub: &'a str,
    idp: &'a str,
    arkavo_account_id: &'a str,
    arkavo_roles: &'a [String],
    arkavo_entitlements: &'a [String],
}

pub async fn userinfo(
    Extension(app_state): Extension<AppState>,
    Extension(oidc): Extension<Arc<OidcConfig>>,
    headers: HeaderMap,
) -> Response {
    let token = match bearer_token(&headers) {
        Some(t) => t,
        None => {
            return oidc_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Bearer token required",
            );
        }
    };

    // Access tokens are now CWT (COSE_Sign1). Decode from base64url and verify.
    let raw = match crate::cwt::decode_from_header(&token) {
        Ok(b) => b,
        Err(e) => {
            debug!("UserInfo token base64url decode failed: {}", e);
            return oidc_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Access token is invalid or expired",
            );
        }
    };
    let opts = crate::cwt::VerifyOptions {
        expected_iss: Some(oidc.issuer.as_str()),
        // aud is the client_id, which is not known here: checked below.
        expected_aud: None,
        now: chrono::Utc::now().timestamp(),
        skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
    };
    let claims = match crate::cwt::verify(&raw, &app_state.cwt_keys, &opts) {
        Ok(c) => c,
        Err(e) => {
            debug!("UserInfo CWT verification failed: {}", e);
            return oidc_error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Access token is invalid or expired",
            );
        }
    };
    // Only an access token, whose `aud` names the OIDC client it was issued
    // to. Every other identity CWT (passkey `arkavo`, DeviceCheck, an agent
    // token for the platform) is refused (#146).
    if !names_registered_client(&claims.aud, &oidc) {
        debug!("UserInfo token is not an access token for a registered client");
        return oidc_error_response(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "Access token is invalid or expired",
        );
    }

    // A deleted account's access token still verifies until it expires (#88).
    if let Some(user_id) = claims
        .custom
        .arkavo_account_id
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok())
    {
        match app_state.db_store.is_account_live(&user_id).await {
            Ok(true) => {}
            Ok(false) => {
                return oidc_error_response(
                    StatusCode::UNAUTHORIZED,
                    "invalid_token",
                    "Access token is invalid or expired",
                );
            }
            Err(e) => {
                error!("UserInfo account lookup failed: {}", e);
                return oidc_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "account lookup failed",
                );
            }
        }
    }

    let sub = claims.sub.clone();
    let idp = claims.custom.idp.clone().unwrap_or_default();
    let arkavo_account_id = claims.custom.arkavo_account_id.clone().unwrap_or_default();
    let arkavo_roles = claims.custom.arkavo_roles.clone().unwrap_or_default();
    let arkavo_entitlements = claims
        .custom
        .arkavo_entitlements
        .clone()
        .unwrap_or_default();

    Json(UserInfoResponse {
        sub: &sub,
        idp: &idp,
        arkavo_account_id: &arkavo_account_id,
        arkavo_roles: &arkavo_roles,
        arkavo_entitlements: &arkavo_entitlements,
    })
    .into_response()
}

// --------- Helpers ---------

#[derive(Debug, Error)]
pub enum AuthorizeError {
    #[error("login_required: no upstream credential supplied")]
    LoginRequired,
    #[error("invalid Arkavo JWT: {0}")]
    InvalidArkavoJwt(String),
    #[error("database error: {0}")]
    Database(String),
    /// The passkey assertion behind the presented auth CWT is older than the
    /// request's `max_age`: the client must authenticate again.
    #[error("login_required: passkey assertion is older than max_age={0} s; authenticate again")]
    StaleAuthentication(i64),
}

impl IntoResponse for AuthorizeError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            AuthorizeError::LoginRequired => (StatusCode::UNAUTHORIZED, "login_required"),
            AuthorizeError::InvalidArkavoJwt(_) => (StatusCode::UNAUTHORIZED, "invalid_token"),
            AuthorizeError::Database(msg) if msg.starts_with("Table does not exist") => {
                (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
            }
            AuthorizeError::Database(_) => (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
            // Same 401 `login_required` shape a missing credential gets — the
            // path Arkavo Creator already answers with a passkey ceremony.
            AuthorizeError::StaleAuthentication(_) => (StatusCode::UNAUTHORIZED, "login_required"),
        };
        // The details are for the log, never for the caller.
        if let AuthorizeError::Database(e) = &self {
            error!("authorize: account lookup failed: {e}");
            return oidc_error_response(status, code, "account lookup failed");
        }
        oidc_error_response(status, code, &self.to_string())
    }
}

async fn resolve_user(
    app_state: &AppState,
    oidc: &OidcConfig,
    headers: &HeaderMap,
) -> Result<AuthenticatedUser, AuthorizeError> {
    match headers.get("X-Auth-Token").and_then(|h| h.to_str().ok()) {
        Some(arkavo_cwt) => resolve_from_arkavo_jwt(app_state, oidc, arkavo_cwt).await,
        None => Err(AuthorizeError::LoginRequired),
    }
}

/// The WebAuthn assertion time behind an Arkavo CWT, but only for the
/// short-lived auth CWT: `iat` for one `POST /authenticate` minted straight
/// after an assertion, `auth_time` for a renewed one (#108,
/// [`crate::cwt::passkey_assertion_time`]). The ~99-year registration CWT is
/// also `aud = "arkavo"` and `idp = "webauthn"`; its `iat` is not a recent
/// assertion.
pub(crate) fn webauthn_auth_time(claims: &crate::cwt::ArkavoClaims) -> Option<i64> {
    let lifetime = claims.exp.saturating_sub(claims.iat);
    (claims.custom.idp.as_deref() == Some("webauthn")
        && lifetime <= crate::constants::PASSKEY_SESSION_TOKEN_SECONDS)
        .then(|| crate::cwt::passkey_assertion_time(claims))
}

/// Whether `aud` names a registered OIDC client: what an access token's does
/// (`[client_id, platform audience?]`).
fn names_registered_client(aud: &crate::cwt::Audience, oidc: &OidcConfig) -> bool {
    match aud {
        crate::cwt::Audience::Single(a) => oidc.clients.contains_key(a),
        crate::cwt::Audience::Multiple(v) => v.iter().any(|a| oidc.clients.contains_key(a)),
    }
}

/// Whether a space-separated OAuth scope string grants `want`.
pub(crate) fn has_scope(scope: &str, want: &str) -> bool {
    scope.split_whitespace().any(|s| s == want)
}

/// Whether an event timestamped `issued_at` is within `max_age` seconds of
/// `now`, allowing [`crate::cwt::DEFAULT_SKEW_SECS`] of clock skew for an
/// `issued_at` that is slightly in the future. The single freshness check for
/// every `auth_time` / auth-age comparison, including the `agents:delegate`
/// checks at `/agents/authorize`, quarantine and recover.
pub(crate) fn within_age(issued_at: i64, now: i64, max_age: i64) -> bool {
    (-crate::cwt::DEFAULT_SKEW_SECS..=max_age).contains(&(now - issued_at))
}

/// Validates an Arkavo CWT from the `X-Auth-Token` header and returns the
/// authenticated user. Legacy JWT tokens are rejected with
/// [`AuthorizeError::InvalidArkavoJwt`].
///
/// The function name retains the `_jwt` suffix for callsite compatibility but
/// the token format is now CWT (COSE_Sign1, ES256). A future cleanup pass can
/// rename it once all callers are updated.
pub(crate) async fn resolve_from_arkavo_jwt(
    app_state: &AppState,
    _oidc: &OidcConfig,
    token: &str,
) -> Result<AuthenticatedUser, AuthorizeError> {
    let bytes = crate::cwt::decode_from_header(token)
        .map_err(|e| AuthorizeError::InvalidArkavoJwt(e.to_string()))?;
    let opts = crate::cwt::VerifyOptions {
        expected_iss: Some(&app_state.issuer),
        expected_aud: Some("arkavo"),
        now: chrono::Utc::now().timestamp(),
        skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
    };
    let claims = crate::cwt::verify(&bytes, &app_state.cwt_keys, &opts)
        .map_err(|e| AuthorizeError::InvalidArkavoJwt(e.to_string()))?;

    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| AuthorizeError::InvalidArkavoJwt("sub is not a uuid".into()))?;
    // The row, not just the entitlements: a deleted account's tokens still
    // verify, and an empty entitlement list would otherwise pass (#88).
    let account = app_state
        .db_store
        .get_user_by_id(&user_id)
        .await
        .map_err(|e| AuthorizeError::Database(e.to_string()))?
        .ok_or_else(|| AuthorizeError::InvalidArkavoJwt("account does not exist".into()))?;
    Ok(AuthenticatedUser::person(&account).with_auth_time(webauthn_auth_time(&claims)))
}

/// Decode an `application/x-www-form-urlencoded` component per RFC 6749 §2.3.1
/// (`+` -> space, `%XX` -> byte) without splitting on unencoded `&` or `=`.
fn form_url_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_client_credentials_for(
    headers: &HeaderMap,
    form_id: Option<String>,
    form_secret: Option<String>,
    oidc: &OidcConfig,
) -> (Option<String>, Option<String>) {
    if let Some(basic) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))
        && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(basic)
        && let Ok(s) = std::str::from_utf8(&decoded)
        && let Some((raw_id, raw_secret)) = s.split_once(':')
    {
        // Prefer exact match on raw Basic credentials first so clients with
        // unencoded `+` or `%` in base64 secrets keep working, then fall back
        // to RFC 6749 §2.3.1 application/x-www-form-urlencoded decoding.
        if let Some(client) = oidc.clients.get(raw_id)
            && client
                .client_secret
                .as_deref()
                .is_some_and(|exp| constant_time_eq(exp, raw_secret))
        {
            return (Some(raw_id.to_string()), Some(raw_secret.to_string()));
        }
        return (Some(form_url_decode(raw_id)), Some(form_url_decode(raw_secret)));
    }
    (form_id, form_secret)
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.to_string())
}

pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    // RFC 7636 §4.1: code_verifier must be 43..=128 characters from
    // ALPHA / DIGIT / "-" / "." / "_" / "~".
    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize());
    constant_time_eq(&expected, challenge)
}

/// `arkavo_roles` of a person token: `user`, then `moderator` for an account
/// that holds it (#182).
pub(crate) fn person_roles(moderator: bool) -> Vec<String> {
    let mut roles = vec![crate::constants::ROLE_USER.to_string()];
    if moderator {
        roles.push(crate::constants::ROLE_MODERATOR.to_string());
    }
    roles
}

/// The Arkavo custom claims for a user record — the single place a record
/// becomes `arkavo_account_id` / `arkavo_roles` / `arkavo_entitlements` /
/// `arkavo_patreon`. Used for the OIDC access token (code exchange) and the
/// WebAuthn auth token (`authn::finish_authentication`) alike, so the
/// OpenTDF platform sees one claim shape whichever token the client presents.
///
/// Patreon membership is materialized here (cached, fail-closed): "Patreon
/// proves membership, authnz-rs materializes entitlement".
///
/// The derived Patreon campaign entitlements and the creator-publishing
/// entitlement (#91) are computed here too, from that same snapshot (plus,
/// for publishing, the account's suspension state), and carried in
/// `derived_entitlements` — never in `entitlements`, which is the stored
/// list. So is the account's own creator attribute (#117), unconditionally.
/// Every short-lived human token (passkey auth, DeviceCheck assertion,
/// OIDC access token on code exchange *and* refresh) goes through this one
/// builder; the registration token drops the derived part at mint.
pub(crate) async fn arkavo_user_claims(
    app_state: &AppState,
    patreon: &crate::patreon::PatreonState,
    user: &AuthenticatedUser,
) -> crate::cwt::ArkavoUserClaims {
    user_claims(app_state, patreon, user, false).await
}

/// [`arkavo_user_claims`] without the derived publishing and online-play
/// entitlements, for the registration token, which drops every derived one:
/// deciding them would cost a row read and a wait on the market.
pub(crate) async fn registration_user_claims(
    app_state: &AppState,
    patreon: &crate::patreon::PatreonState,
    user: &AuthenticatedUser,
) -> crate::cwt::ArkavoUserClaims {
    let user_id = arkavo_user_uuid(user);
    let snap = match user_id {
        Some(id) => crate::patreon::materialize_for_user_bounded(app_state, patreon, id).await,
        None => None,
    };
    assemble_user_claims(app_state, user, user_id, snap, Vec::new()).stored_only()
}

/// [`arkavo_user_claims`] for a mint the user asked for to pick up a change:
/// a session renewal, a passkey sign-in, the OIDC refresh grant. It may ask
/// the market again about a subscription cached as "none" (within a
/// per-account budget), so the refresh an app makes right after a payment is
/// not answered from before it (#151).
pub(crate) async fn arkavo_user_claims_rechecking(
    app_state: &AppState,
    patreon: &crate::patreon::PatreonState,
    user: &AuthenticatedUser,
) -> crate::cwt::ArkavoUserClaims {
    user_claims(app_state, patreon, user, true).await
}

async fn user_claims(
    app_state: &AppState,
    patreon: &crate::patreon::PatreonState,
    user: &AuthenticatedUser,
    recheck: bool,
) -> crate::cwt::ArkavoUserClaims {
    let user_id = arkavo_user_uuid(user);
    // The market check (and the publishing-state read it needs) runs
    // alongside Patreon's materialization, so a mint waits for the slower of
    // the two deadlines, never both in turn.
    let (snap, sources) = tokio::join!(
        async {
            match user_id {
                Some(id) => {
                    crate::patreon::materialize_for_user_bounded(app_state, patreon, id).await
                }
                None => None,
            }
        },
        crate::publishing::load_sources(
            app_state,
            user_id,
            user.publishing.as_ref(),
            recheck,
            true
        ),
    );
    let publish = match sources {
        // What was granted stands even when the market could not answer: an
        // outage there withholds only what the market would have granted.
        Ok(sources) => crate::publishing::derive(app_state, user_id, snap.as_ref(), sources)
            .await
            .map(|derived| derived.entitlements)
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    assemble_user_claims(app_state, user, user_id, snap, publish)
}

/// [`arkavo_user_claims`] for `GET /entities`, which materializes the Patreon
/// snapshot itself and answers a 5xx where a mint fails closed: no snapshot
/// for a linked account (the caller's 503), a failed publishing-state read,
/// or a market purchase that could not be checked while no other source
/// grants (both returned here). A resolver must not cache any of them as
/// "not entitled".
pub(crate) async fn try_arkavo_user_claims_from(
    app_state: &AppState,
    user: &AuthenticatedUser,
    snap: Option<crate::cwt::ArkavoPatreon>,
) -> Result<crate::cwt::ArkavoUserClaims, crate::publishing::DeriveError> {
    let user_id = arkavo_user_uuid(user);
    let publish = crate::publishing::try_derived_from(
        app_state,
        user_id,
        snap.as_ref(),
        user.publishing.as_ref(),
    )
    .await?;
    Ok(assemble_user_claims(
        app_state, user, user_id, snap, publish,
    ))
}

pub(crate) fn assemble_user_claims(
    app_state: &AppState,
    user: &AuthenticatedUser,
    user_id: Option<Uuid>,
    snap: Option<crate::cwt::ArkavoPatreon>,
    publish: Vec<String>,
) -> crate::cwt::ArkavoUserClaims {
    // The claim and the campaign values derived from it carry the same
    // capped, active-only memberships (#128).
    let publisher = app_state
        .publisher
        .as_ref()
        .as_ref()
        .map(|p| p.campaign_id.as_str());
    let snap = snap.map(|s| crate::patreon::claim_snapshot(s, publisher, user_id));
    let mut derived_entitlements = snap
        .as_ref()
        .map(|s| crate::patreon::campaign_entitlements(s, Utc::now().timestamp()))
        .unwrap_or_default();
    derived_entitlements.extend(publish);
    if let Some(id) = user_id {
        derived_entitlements.push(crate::constants::creator_entitlement(&id));
    }
    crate::cwt::ArkavoUserClaims {
        account_id: user.arkavo_account_id.clone(),
        roles: user.roles.clone(),
        entitlements: user.entitlements.clone(),
        derived_entitlements,
        patreon: snap,
    }
}

/// The arkavo `user_id` UUID of an [`AuthenticatedUser`]. We prefer
/// `arkavo_account_id` (always set for user flows) but fall back to parsing
/// the `arkavo:` subject so this stays resilient to refactors of
/// `AuthenticatedUser`. Service-account subjects (`client:...`) have no
/// UUID — no Patreon link and no derived entitlement by construction.
fn arkavo_user_uuid(user: &AuthenticatedUser) -> Option<Uuid> {
    Uuid::parse_str(&user.arkavo_account_id)
        .ok()
        .or_else(|| parse_uuid_from_subject(&user.subject))
}

/// Strip the `arkavo:` prefix (if present) and parse the remainder as a
/// UUID. Returns None for service-account subjects (`client:<id>`) and any
/// other subject format we don't recognize.
fn parse_uuid_from_subject(subject: &str) -> Option<Uuid> {
    let raw = subject.strip_prefix("arkavo:").unwrap_or(subject);
    Uuid::parse_str(raw).ok()
}

fn generate_authz_code() -> String {
    // 256 bits of randomness, base64url-encoded. UUID v4 supplies 122 bits;
    // combine two for ~244 bits and append a nanosecond-based salt to make
    // collisions practically impossible without pulling in `rand`.
    let part1 = Uuid::new_v4();
    let part2 = Uuid::new_v4();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut bytes = Vec::with_capacity(36);
    bytes.extend_from_slice(part1.as_bytes());
    bytes.extend_from_slice(part2.as_bytes());
    bytes.extend_from_slice(&nanos.to_be_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[derive(Serialize)]
struct OidcErrorBody {
    error: String,
    error_description: String,
}

/// 503 for an access token the signer could not sign (#208): the grant
/// itself is good, so never `invalid_grant`, on which a client throws its
/// session away.
/// The id_token could not be signed: 503 with `Retry-After`, as for the
/// access token.
pub(crate) fn id_token_signer_unavailable() -> Response {
    crate::edge::signer_unavailable(oidc_error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "the id token could not be signed; try again shortly",
    ))
}

pub(crate) fn access_token_signer_unavailable() -> Response {
    crate::edge::signer_unavailable(oidc_error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "the access token could not be signed; try again shortly",
    ))
}

pub(crate) fn oidc_error_response(status: StatusCode, code: &str, description: &str) -> Response {
    (
        status,
        Json(OidcErrorBody {
            error: code.to_string(),
            error_description: description.to_string(),
        }),
    )
        .into_response()
}

/// Additional claims attached to a minted OIDC access token.
#[derive(Debug, Clone, Default)]
pub struct AccessTokenExtras {
    pub idp: String,
    /// Per-user Arkavo custom claims (`arkavo_account_id`, `arkavo_roles`,
    /// `arkavo_entitlements`, `arkavo_patreon`), built by
    /// [`arkavo_user_claims`] for human users. The Patreon snapshot inside is
    /// `None` when the user is unlinked, Patreon support is disabled, or
    /// materialization failed (fail-closed posture per the plan).
    pub arkavo_user: Option<crate::cwt::ArkavoUserClaims>,
    /// Granted scope string → `scope` claim. User grants only; service
    /// (client_credentials) tokens carry none, so they never hold
    /// `agents:delegate`.
    pub scope: Option<String>,
    /// WebAuthn assertion time → `auth_time` claim.
    pub auth_time: Option<i64>,
}

impl AccessTokenExtras {
    #[cfg(test)]
    pub fn with_idp(mut self, idp: &str) -> Self {
        self.idp = idp.into();
        self
    }
}

/// Mint an OIDC access token as a CWT (COSE_Sign1, ES256).
///
/// Returns a base64url-encoded CWT suitable for use as a Bearer token in the
/// `access_token` field of an OAuth2 token response.
pub async fn mint_access_token(
    app_state: &AppState,
    sub: &str,
    audience: &str,
    extras: Option<AccessTokenExtras>,
    cnf: Option<crate::cwt::Cnf>,
) -> Result<String, crate::cwt::CwtError> {
    let mut claims = crate::cwt::ArkavoClaims::oidc_access(&app_state.issuer, sub, audience, 1);

    // RFC 8707-style shared resource audience: a resource server validating
    // one fixed audience (the OpenTDF platform CWT verifier) must accept
    // tokens minted for any RP, so the configured platform audience rides
    // along with the per-client one.
    if let Some(platform_aud) = app_state.platform_audience.as_ref()
        && platform_aud != audience
    {
        claims.aud =
            crate::cwt::Audience::Multiple(vec![audience.to_string(), platform_aud.clone()]);
    }

    if let Some(e) = extras {
        if !e.idp.is_empty() {
            claims = claims.with_idp(&e.idp);
        }
        if let Some(user) = &e.arkavo_user {
            claims = claims.with_arkavo_user(user);
        }
        if let Some(scope) = &e.scope {
            claims = claims.with_scope(scope);
        }
        if let Some(t) = e.auth_time {
            claims = claims.with_auth_time(t);
        }
    }
    if let Some(c) = cnf {
        claims = claims.with_cnf(c);
    }
    let bytes = app_state.token_signers.mint_cwt(&claims).await?;
    Ok(crate::cwt::encode_for_header(&bytes))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::get;
    use p256::SecretKey;
    use tower::ServiceExt;

    /// #128: a patron's token carries at most 75 active memberships, each
    /// with a 64-byte name and a creator, and the campaign values derived
    /// from the same 75; it stays well under the 128 KiB HTTP/2 header limit.
    #[tokio::test]
    async fn a_patron_token_is_capped_at_75_active_memberships() {
        use crate::cwt::{ArkavoPatreon, ArkavoPatreonMembership};
        use p256::pkcs8::EncodePublicKey;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "fake");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let uid = Uuid::new_v4();
        let now = Utc::now().timestamp();
        let member = |i: usize, status: &str| ArkavoPatreonMembership {
            campaign_id: format!("{}", 10_000_000 + i),
            campaign_name: Some("N".repeat(64)),
            creator_sub: Some(Uuid::new_v4().to_string()),
            patron_status: Some(status.into()),
            tier_ids: vec![format!("{}", 20_000_000 + i)],
            tier_slugs: vec!["gold-supporter".into()],
        };
        let mut memberships: Vec<_> = (0..100).map(|i| member(i, "active_patron")).collect();
        memberships.insert(3, member(500, "former_patron"));
        let snap = ArkavoPatreon {
            role: "consumer".into(),
            patreon_user_id: "87654321".into(),
            campaign_id: None,
            memberships,
            owned_tiers: Default::default(),
            verified_at: now,
            cache_expires_at: now + 300,
        };
        let snap_for_size = snap.clone();
        let user = AuthenticatedUser::webauthn(
            uid,
            crate::constants::DEFAULT_USER_ENTITLEMENTS
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        let claims = assemble_user_claims(&app_state, &user, Some(uid), Some(snap), Vec::new());
        let carried = &claims.patreon.as_ref().unwrap().memberships;
        assert_eq!(carried.len(), crate::patreon::MAX_CLAIM_MEMBERSHIPS);
        assert!(
            carried
                .iter()
                .all(|m| m.patron_status.as_deref() == Some("active_patron"))
        );
        assert_eq!(carried[0].campaign_id, "10000000");
        assert_eq!(carried[74].campaign_id, "10000074");
        // The derived campaign values cover exactly the carried memberships.
        let campaigns = claims
            .derived_entitlements
            .iter()
            .filter(|e| e.contains("/attr/campaign/value/"))
            .count();
        assert_eq!(campaigns, 75);

        let spki = p256::ecdsa::SigningKey::from_slice(&[9u8; 32])
            .unwrap()
            .verifying_key()
            .to_public_key_der()
            .unwrap();
        let cnf = crate::cwt::cnf_from_app_attest(spki.as_bytes(), &[7u8; 32]).unwrap();
        let token = crate::authn::mint_auth_token(
            &app_state,
            &uid,
            false,
            Some(&claims),
            Some(cnf.clone()),
        )
        .await
        .unwrap();
        assert!(token.len() < 48 * 1024, "{} bytes", token.len());

        // The worst creator: the same memberships and a 40-tier campaign with
        // 64-byte titles. The ladder lists 25; all 40 tiers keep their
        // entitlement values; the token stays under the 128 KiB header limit
        // with room for the other headers.
        let mut creator = snap_for_size;
        creator.role = "creator".into();
        creator.campaign_id = Some("12345678".into());
        creator.owned_tiers = crate::cwt::OwnedCampaignTiers {
            ids: (0..40).map(|i| format!("{}", 30_000_000 + i)).collect(),
            slugs: (0..40).map(|i| format!("tier-title-{i}")).collect(),
            name: Some("N".repeat(64)),
            ladder: (0..40)
                .map(|i| crate::cwt::OwnedTier {
                    id: format!("{}", 30_000_000 + i),
                    title: Some("T".repeat(64)),
                    amount_cents: Some(500 * i),
                    published: Some(true),
                })
                .collect(),
        };
        let claims = assemble_user_claims(&app_state, &user, Some(uid), Some(creator), Vec::new());
        assert_eq!(
            claims.patreon.as_ref().unwrap().owned_tiers.ladder.len(),
            25
        );
        let owned_tier_values = claims
            .derived_entitlements
            .iter()
            .filter(|e| e.contains("/campaign-tier/value/12345678_"))
            .count();
        assert_eq!(owned_tier_values, 80);
        let token =
            crate::authn::mint_auth_token(&app_state, &uid, false, Some(&claims), Some(cnf))
                .await
                .unwrap();
        assert!(token.len() < 60 * 1024, "{} bytes", token.len());

        // The same creator enrolling a passkey whose key is the largest the
        // server budgets for (`credential_key`, no such algorithm is accepted
        // today). The registration token drops the derived entitlements but
        // keeps the memberships and the ladder, and its `cnf` carries the
        // whole key under the longest credential id. Only the size matters,
        // so the key is opaque bytes.
        let kid = vec![0x5au8; 1023];
        let budget_cnf = crate::cwt::Cnf {
            cose_key: coset::CoseKey {
                kty: coset::KeyType::Assigned(coset::iana::KeyType::OKP),
                key_id: kid.clone(),
                params: vec![(
                    coset::Label::Int(-2),
                    ciborium::value::Value::Bytes(vec![
                        0xa5u8;
                        crate::credential_key::BUDGET_PUBLIC_KEY_BYTES
                    ]),
                )],
                ..Default::default()
            },
            kid,
        };
        let token = crate::authn::mint_registration_token(
            &app_state,
            &uid,
            Some(&claims),
            Some(true),
            budget_cnf,
        )
        .await
        .unwrap();
        // About 34 KiB of the 128 KiB header list. A size for this fixture, not
        // a bound: it holds one tier per membership, as a patron normally
        // does, and the tiers within one membership are not capped.
        assert!(token.len() < 48 * 1024, "{} bytes", token.len());
        assert!(48 * 1024 < crate::MAX_REQUEST_HEADER_LIST_BYTES as usize);
    }

    fn test_jwk() -> Jwk {
        // Deterministic test key derived from a fixed seed.
        let secret = SecretKey::from_slice(&[0x42u8; 32]).unwrap();
        let pub_key = secret.public_key();
        ec_public_key_to_jwk(&pub_key).unwrap()
    }

    /// A client-credentials grant for `test-client` / `test-secret`.
    pub(crate) async fn client_credentials(state: AppState, oidc: Arc<OidcConfig>) -> Response {
        let form = TokenForm {
            grant_type: "client_credentials".to_string(),
            code: None,
            redirect_uri: None,
            client_id: Some("test-client".to_string()),
            client_secret: Some("test-secret".to_string()),
            code_verifier: None,
            refresh_token: None,
            scope: None,
            resource: None,
        };
        handle_client_credentials_grant(state, oidc, HeaderMap::new(), form).await
    }

    pub(crate) fn test_oidc_config() -> Arc<OidcConfig> {
        let jwk = test_jwk();
        Arc::new(OidcConfig {
            issuer: "https://identity.arkavo.net".to_string(),
            clients: HashMap::new(),
            id_token_alg: "ES256",
            jwks: vec![jwk],
        })
    }

    #[test]
    fn test_jwk_serialization_shape() {
        let jwk = test_jwk();
        assert_eq!(jwk.kty, "EC");
        assert_eq!(jwk.crv.as_deref(), Some("P-256"));
        assert_eq!(jwk.alg, "ES256");
        assert_eq!(jwk.use_, "sig");
        assert!(!jwk.x.as_deref().unwrap_or_default().is_empty());
        assert!(!jwk.y.as_deref().unwrap_or_default().is_empty());
        assert!(jwk.pub_.is_none());
        assert!(!jwk.kid.is_empty());

        let json = serde_json::to_string(&jwk).unwrap();
        assert!(json.contains("\"use\":\"sig\""));
        assert!(json.contains("\"kty\":\"EC\""));
        assert!(json.contains("\"crv\":\"P-256\""));
    }

    #[test]
    fn test_jwk_thumbprint_stable() {
        let a = test_jwk();
        let b = test_jwk();
        assert_eq!(a.kid, b.kid);
    }

    #[test]
    fn test_authorize_error_database_is_not_invalid_token() {
        let table_missing = AuthorizeError::Database(
            crate::db::DynamoDBError::TableNotExists("credentials".into()).to_string(),
        )
        .into_response();
        assert_eq!(table_missing.status(), StatusCode::SERVICE_UNAVAILABLE);

        let other = AuthorizeError::Database("Amazon SdkError: throttling".into()).into_response();
        assert_eq!(other.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let invalid = AuthorizeError::InvalidArkavoJwt("nope".into()).into_response();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
    }

    fn env_vars(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn test_parse_clients_multiple_rps() {
        let vars = env_vars(&[
            ("OIDC_CLIENT_OPENTDF_ID", "opentdf"),
            ("OIDC_CLIENT_OPENTDF_SECRET", "shh"),
            (
                "OIDC_CLIENT_OPENTDF_REDIRECT_URIS",
                "https://a/cb,https://b/cb",
            ),
            ("OIDC_CLIENT_NATIVEAPP_ID", "arkavo-ios"),
            ("OIDC_CLIENT_NATIVEAPP_REDIRECT_URIS", "arkavo://oauth/cb"),
            // Unrelated env var must be ignored.
            ("SOME_OTHER_VAR", "ignored"),
        ]);
        let clients = parse_clients_from_env_vars(vars).unwrap();
        assert_eq!(clients.len(), 2);

        let opentdf = clients.get("opentdf").unwrap();
        assert_eq!(opentdf.client_secret.as_deref(), Some("shh"));
        assert_eq!(
            opentdf.redirect_uris,
            vec!["https://a/cb".to_string(), "https://b/cb".to_string()]
        );

        let native = clients.get("arkavo-ios").unwrap();
        // Empty/missing secret → public PKCE-only client.
        assert!(native.client_secret.is_none());
        assert_eq!(native.redirect_uris, vec!["arkavo://oauth/cb".to_string()]);
    }

    #[test]
    fn test_parse_clients_empty_secret_treated_as_public() {
        let vars = env_vars(&[
            ("OIDC_CLIENT_FOO_ID", "foo"),
            ("OIDC_CLIENT_FOO_SECRET", ""),
            ("OIDC_CLIENT_FOO_REDIRECT_URIS", "https://x/cb"),
        ]);
        let clients = parse_clients_from_env_vars(vars).unwrap();
        assert!(clients["foo"].client_secret.is_none());
    }

    #[test]
    fn test_parse_clients_missing_redirects_errors() {
        let vars = env_vars(&[("OIDC_CLIENT_FOO_ID", "foo")]);
        let err = parse_clients_from_env_vars(vars).unwrap_err();
        assert!(err.contains("OIDC_CLIENT_FOO_REDIRECT_URIS"));
    }

    #[test]
    fn test_parse_clients_empty_redirects_errors() {
        let vars = env_vars(&[
            ("OIDC_CLIENT_FOO_ID", "foo"),
            ("OIDC_CLIENT_FOO_REDIRECT_URIS", " , , "),
        ]);
        let err = parse_clients_from_env_vars(vars).unwrap_err();
        assert!(err.contains("has no values"));
    }

    #[test]
    fn test_parse_clients_duplicate_client_id_errors() {
        let vars = env_vars(&[
            ("OIDC_CLIENT_A_ID", "same"),
            ("OIDC_CLIENT_A_REDIRECT_URIS", "https://x/cb"),
            ("OIDC_CLIENT_B_ID", "same"),
            ("OIDC_CLIENT_B_REDIRECT_URIS", "https://y/cb"),
        ]);
        let err = parse_clients_from_env_vars(vars).unwrap_err();
        assert!(err.contains("Duplicate OIDC client_id"));
    }

    #[test]
    fn within_age_bounds_are_inclusive_with_skew_for_the_future() {
        let (now, max_age) = (1_790_000_000, 300);
        let skew = crate::cwt::DEFAULT_SKEW_SECS;
        assert!(within_age(now - max_age, now, max_age), "age == max_age");
        assert!(!within_age(now - max_age - 1, now, max_age), "max_age + 1");
        assert!(within_age(now + skew, now, max_age), "-skew");
        assert!(!within_age(now + skew + 1, now, max_age), "-skew - 1");
    }

    #[test]
    fn test_parse_clients_refuses_the_passkey_cwt_audience() {
        let vars = env_vars(&[
            ("OIDC_CLIENT_EDGE_ID", "arkavo"),
            ("OIDC_CLIENT_EDGE_REDIRECT_URIS", "https://x/cb"),
        ]);
        let err = parse_clients_from_env_vars(vars).unwrap_err();
        assert!(err.contains("OIDC_CLIENT_EDGE_ID"), "{err}");
        assert!(err.contains("\"arkavo\""), "{err}");
    }

    #[test]
    fn test_parse_clients_empty_env_returns_empty_map() {
        let clients = parse_clients_from_env_vars(env_vars(&[])).unwrap();
        assert!(clients.is_empty());
    }

    #[test]
    fn test_pkce_s256_verifier_matches_challenge() {
        let verifier = "verifier-string-with-enough-entropy-1234567890";
        let mut hasher = Sha256::new();
        hasher.update(verifier.as_bytes());
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize());
        assert!(verify_pkce_s256(verifier, &challenge));
        assert!(!verify_pkce_s256("wrong", &challenge));
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq("hello", "hello"));
        assert!(!constant_time_eq("hello", "world"));
        assert!(!constant_time_eq("hello", "hello!"));
    }

    #[test]
    fn test_generate_authz_code_unique() {
        let a = generate_authz_code();
        let b = generate_authz_code();
        assert_ne!(a, b);
        assert!(a.len() >= 40, "authz code too short: {}", a.len());
    }

    fn test_redis() -> fred::clients::RedisClient {
        let config = fred::types::RedisConfig::default();
        fred::clients::RedisClient::new(config, None, None, None)
    }

    /// Patreon disabled by default — tests that don't exercise Patreon
    /// linking get a no-op state so `mint_access_token` simply doesn't emit
    /// the `arkavo_patreon` claim.
    fn test_patreon_state() -> crate::patreon::PatreonState {
        crate::patreon::PatreonState::new(None, None, test_redis())
    }

    /// The WebAuthn user record maps to the same Arkavo custom claims on
    /// both the OIDC access token and the WebAuthn auth token: bare-UUID
    /// `arkavo_account_id` (== the auth token's `sub`), the `["user"]` role
    /// every WebAuthn-derived surface hardcodes, and the row's entitlements.
    /// Patreon is disabled here, so the snapshot is absent (fail-closed).
    #[tokio::test]
    async fn arkavo_user_claims_for_webauthn_user_match_access_token_shape() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let user_id = Uuid::new_v4();
        let entitlements = vec!["https://arkavo.ai/attr/tdf/value/decrypt".to_string()];
        let user = AuthenticatedUser::webauthn(user_id, entitlements.clone());
        assert_eq!(user.subject, format!("arkavo:{}", user_id));
        assert_eq!(user.arkavo_account_id, user_id.to_string());
        assert_eq!(user.idp, "webauthn");

        let claims = arkavo_user_claims(&app_state, &test_patreon_state(), &user).await;
        assert_eq!(claims.account_id, user_id.to_string());
        assert_eq!(claims.roles, vec!["user".to_string()]);
        assert_eq!(claims.entitlements, entitlements);
        assert_eq!(claims.patreon, None);
        // #117: the account's own creator value, derived, never stored.
        let own = crate::constants::creator_entitlement(&user_id);
        assert_eq!(claims.derived_entitlements, vec![own.clone()]);
        assert_eq!(
            claims.effective_entitlements(),
            [entitlements, vec![own]].concat()
        );
    }

    /// #117: a service account has no account, so no creator value.
    #[tokio::test]
    async fn arkavo_user_claims_for_a_service_account_carry_no_creator_value() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let service = AuthenticatedUser {
            subject: "client:arkavo-moderation".into(),
            arkavo_account_id: "client:arkavo-moderation".into(),
            idp: "client_credentials".into(),
            roles: vec!["service-account".into()],
            entitlements: vec![ENTITLEMENT_TDF_CREATE.to_string()],
            auth_time: None,
            publishing: None,
        };
        let claims = arkavo_user_claims(&app_state, &test_patreon_state(), &service).await;
        assert!(claims.derived_entitlements.is_empty());
    }

    #[tokio::test]
    async fn test_authorization_code_store_roundtrip() {
        let store = AuthorizationCodeStore::new(test_redis());
        let code = "abc".to_string();
        let user = AuthenticatedUser {
            subject: "apple:123".into(),
            arkavo_account_id: "uuid".into(),
            idp: "apple".into(),
            roles: vec!["user".into()],
            entitlements: vec![ENTITLEMENT_TDF_CREATE.to_string()],
            auth_time: None,
            publishing: None,
        };
        let record = AuthorizationCodeRecord {
            client_id: "opentdf".into(),
            redirect_uri: "https://opentdf/cb".into(),
            scope: "openid".into(),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            user,
            expires_at: Utc::now().timestamp() + 60,
        };
        store.insert(code.clone(), record).await.unwrap();
        assert!(store.take(&code).await.unwrap().is_some());
        // single-use: second take returns None
        assert!(store.take(&code).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_authorization_code_store_expired_take_returns_none() {
        let store = AuthorizationCodeStore::new(test_redis());
        let code = "expired".to_string();
        let user = AuthenticatedUser {
            subject: "apple:123".into(),
            arkavo_account_id: "uuid".into(),
            idp: "apple".into(),
            roles: vec![],
            entitlements: vec![],
            auth_time: None,
            publishing: None,
        };
        let record = AuthorizationCodeRecord {
            client_id: "opentdf".into(),
            redirect_uri: "https://opentdf/cb".into(),
            scope: "openid".into(),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            user,
            expires_at: Utc::now().timestamp() - 1,
        };
        store.insert(code.clone(), record).await.unwrap();
        assert!(store.take(&code).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_refresh_token_store_roundtrip() {
        let store = RefreshTokenStore::new(test_redis());
        let token = "some-secure-token-value-123456789";
        let record = RefreshTokenRecord {
            subject: "client:opentdf".into(),
            arkavo_account_id: Uuid::nil().to_string(),
            client_id: "opentdf".into(),
            scopes: "openid offline_access".into(),
            idp: Some("apple".into()),
            auth_time: None,
            expires_at: Utc::now().timestamp() + 600,
            created_at: Utc::now().timestamp(),
            session_created_at: Some(Utc::now().timestamp()),
            session_id: None,
        };
        store.insert(token, record).await.unwrap();
        let taken = store.take(token).await.unwrap();
        assert!(taken.is_some());
        let taken = taken.unwrap();
        assert_eq!(taken.client_id, "opentdf");
        assert_eq!(taken.arkavo_account_id, Uuid::nil().to_string());
        // rotated/single-use: second take returns None
        assert!(store.take(token).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_discovery_endpoint_returns_expected_shape() {
        let oidc = test_oidc_config();
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .layer(Extension(oidc));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["issuer"], "https://identity.arkavo.net");
        assert_eq!(
            v["authorization_endpoint"],
            "https://identity.arkavo.net/oauth/authorize"
        );
        assert_eq!(
            v["token_endpoint"],
            "https://identity.arkavo.net/oauth/token"
        );
        assert_eq!(
            v["userinfo_endpoint"],
            "https://identity.arkavo.net/oauth/userinfo"
        );
        assert_eq!(
            v["jwks_uri"],
            "https://identity.arkavo.net/.well-known/jwks.json"
        );
        assert_eq!(v["id_token_signing_alg_values_supported"][0], "ES256");
        assert!(
            v["claims_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "arkavo_account_id")
        );
        assert!(
            v["claims_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "arkavo_roles")
        );
        assert!(
            v["claims_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "arkavo_entitlements")
        );
        // Extension fields for CWT-aware RPs
        assert_eq!(v["access_token_format"], "application/cwt");
        let cose_uri = v["cose_keys_uri"].as_str().expect("string");
        assert!(
            cose_uri.ends_with("/.well-known/cose-keys"),
            "unexpected cose_uri: {}",
            cose_uri
        );
        assert!(
            v["scopes_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s == "agents:delegate")
        );
        assert!(
            v["claims_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "auth_time")
        );
    }

    #[tokio::test]
    async fn discovery_doc_includes_cwt_extensions() {
        let oidc = test_oidc_config();
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .layer(Extension(oidc));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body).expect("valid JSON");

        assert_eq!(body_json["access_token_format"], "application/cwt");
        let uri = body_json["cose_keys_uri"]
            .as_str()
            .expect("cose_keys_uri must be a string");
        assert!(uri.ends_with("/.well-known/cose-keys"), "got {}", uri);
        assert_eq!(uri, "https://identity.arkavo.net/.well-known/cose-keys");
    }

    #[tokio::test]
    async fn test_jwks_endpoint_returns_single_key() {
        let oidc = test_oidc_config();
        let app = Router::new()
            .route("/.well-known/jwks.json", get(jwks))
            .layer(Extension(oidc.clone()));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["keys"].as_array().unwrap().len(), 1);
        assert_eq!(v["keys"][0]["kty"], "EC");
        assert_eq!(v["keys"][0]["crv"], "P-256");
        assert_eq!(v["keys"][0]["alg"], "ES256");
        assert_eq!(v["keys"][0]["use"], "sig");
        assert_eq!(v["keys"][0]["kid"], oidc.jwks[0].kid);
    }

    #[tokio::test]
    async fn cose_keys_endpoint_returns_single_key() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
        }
        unsafe {
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
        }
        unsafe {
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }

        let app_state = crate::test_helpers::build_test_app_state().await;
        let resp = crate::oidc::cose_keys(axum::extract::Extension(app_state.clone()))
            .await
            .into_response();

        assert_eq!(resp.status(), 200);
        let ct = resp.headers().get("content-type").unwrap();
        assert_eq!(ct, "application/cose-key-set+cbor");

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: ciborium::value::Value =
            ciborium::de::from_reader(body.as_ref()).expect("valid CBOR");
        let ciborium::value::Value::Array(arr) = value else {
            panic!("not an array")
        };
        assert_eq!(arr.len(), 1);
    }

    /// #107: with a verify-only key in the set, `cose-keys` and `jwks.json`
    /// both list the two keys, current first, under distinct kids that agree
    /// across the two formats; a token signed by the verify-only key passes a
    /// server verifier, and one under an unknown kid does not.
    #[tokio::test]
    async fn key_endpoints_and_verifiers_use_the_whole_key_set() {
        use base64::Engine;
        use coset::AsCborValue;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let mut app_state = crate::test_helpers::build_test_app_state().await;
        let retired = p256::ecdsa::SigningKey::from_slice(&[0x07; 32]).unwrap();
        let retired_kid = crate::keys::thumbprint_kid(retired.verifying_key()).unwrap();
        let mut set = (*app_state.cwt_keys).clone();
        set.add_verify_only(*retired.verifying_key(), retired_kid.clone())
            .unwrap();
        app_state.cwt_keys = Arc::new(set);
        let current_kid = app_state.cwt_kid.to_vec();
        assert_ne!(current_kid, retired_kid);

        let resp = cose_keys(Extension(app_state.clone()))
            .await
            .into_response();
        assert_eq!(resp.status(), 200);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let ciborium::value::Value::Array(arr) = ciborium::de::from_reader(body.as_ref()).unwrap()
        else {
            panic!("not an array")
        };
        let cose_kids: Vec<Vec<u8>> = arr
            .into_iter()
            .map(|v| coset::CoseKey::from_cbor_value(v).unwrap().key_id)
            .collect();
        assert_eq!(cose_kids, vec![current_kid.clone(), retired_kid.clone()]);

        let oidc = OidcConfig::from_env(&app_state.cwt_keys).unwrap();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let jwk_kids: Vec<&str> = oidc.jwks.iter().map(|j| j.kid.as_str()).collect();
        assert_eq!(
            jwk_kids,
            vec![b64.encode(&current_kid), b64.encode(&retired_kid)]
        );
        assert_eq!(
            oidc.id_token_alg, "ES256",
            "id_tokens are the current key's"
        );

        let claims =
            crate::cwt::ArkavoClaims::auth(&app_state.issuer, &Uuid::new_v4().to_string(), 1, None);
        let header = |kid: &[u8]| {
            let token = crate::cwt::mint(&claims, &retired, kid).unwrap();
            let mut h = HeaderMap::new();
            h.insert(
                "X-Auth-Token",
                crate::cwt::encode_for_header(&token).parse().unwrap(),
            );
            h
        };
        crate::agent::verify_passkey_auth_token(&app_state, &header(&retired_kid))
            .expect("a token signed by a verify-only key verifies");
        assert!(crate::agent::verify_passkey_auth_token(&app_state, &header(b"unknown")).is_err());
    }

    #[test]
    fn test_oidc_claims_serialization_omits_none() {
        let claims = OidcClaims {
            iss: "https://identity.arkavo.net".into(),
            sub: "apple:SUB".into(),
            aud: "opentdf".into(),
            exp: 0,
            iat: 0,
            auth_time: None,
            nonce: None,
            idp: "apple".into(),
            arkavo_account_id: "uuid".into(),
            arkavo_roles: vec!["user".into()],
            arkavo_entitlements: vec![
                ENTITLEMENT_TDF_CREATE.to_string(),
                ENTITLEMENT_TDF_DECRYPT.to_string(),
            ],
        };
        let json = serde_json::to_string(&claims).unwrap();
        assert!(!json.contains("nonce"));
        assert!(!json.contains("\"email\""));
        assert!(json.contains("arkavo_account_id"));
        assert!(json.contains("arkavo_roles"));
        assert!(json.contains("arkavo_entitlements"));
    }

    #[tokio::test]
    async fn test_client_credentials_grant() {
        use p256::pkcs8::EncodePrivateKey;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "fake_access_key");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake_secret_key");
        }
        let secret = SecretKey::from_slice(&[0x42u8; 32]).unwrap();
        let der = secret.to_pkcs8_der().unwrap();
        let encoding_key = jsonwebtoken::EncodingKey::from_ec_der(der.as_bytes());

        let cwt_signing_key = p256::ecdsa::SigningKey::from(&secret);
        let cwt_verifying_key = *cwt_signing_key.verifying_key();
        let cwt_kid: Vec<u8> = {
            use base64::Engine;
            let encoded = cwt_verifying_key.to_sec1_point(false);
            let x = encoded.x().unwrap();
            let y = encoded.y().unwrap();
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let thumb_input = format!(
                "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
                b64.encode(x),
                b64.encode(y)
            );
            let mut hasher = Sha256::new();
            hasher.update(thumb_input.as_bytes());
            hasher.finalize().to_vec()
        };

        let app_state = AppState {
            webauthn: Arc::new(
                webauthn_rs::WebauthnBuilder::new(
                    "identity.arkavo.net",
                    &url::Url::parse("https://identity.arkavo.net").unwrap(),
                )
                .unwrap()
                .build()
                .unwrap(),
            ),
            db_store: Arc::new(
                crate::db::DynamoDBStore::new(
                    "credentials".to_string(),
                    "handles".to_string(),
                    "device_bindings".to_string(),
                    "identity_links".to_string(),
                    "patreon_tokens".to_string(),
                    "agent_delegations".to_string(),
                    "device_attest_keys".to_string(),
                    "guardians".to_string(),
                    crate::constants::DEFAULT_USER_ENTITLEMENTS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                )
                .await
                .unwrap(),
            ),
            signing_key: Some(Arc::new(p256::ecdsa::SigningKey::from(&secret))),
            encoding_key: Arc::new(encoding_key),
            decoding_key: Arc::new(jsonwebtoken::DecodingKey::from_secret(&[])),
            token_signers: Arc::new(authnz_rs::token_signer::TokenSigners::es256(
                Arc::new(cwt_signing_key.clone()),
                cwt_kid.clone(),
            )),
            cwt_signing_key: Arc::new(cwt_signing_key),
            cwt_keys: Arc::new(crate::keys::KeySet::new(cwt_verifying_key, cwt_kid.clone())),
            cwt_kid: Arc::new(cwt_kid),
            issuer: Arc::new("https://identity.arkavo.net".to_string()),
            platform_audience: Arc::new(None),
            webvh_sign_key: Arc::new(None),
            agent_tokens: Arc::new(crate::agent::AgentTokenConfig {
                audiences: vec!["https://platform.arkavo.net".into()],
                authorized_actors: vec!["https://kg.arkavo.net".into()],
                minutes: 15,
            }),
            admin_client_ids: Arc::new(vec!["it".into()]),
            agent_delegate_client_ids: Arc::new(vec!["arkavo-edge".into()]),
            agent_status_client_ids: Arc::new(vec!["platform-status".into()]),
            moderation_client_ids: Arc::new(vec!["moderation".into()]),
            moderator_admin_client_ids: Arc::new(vec!["moderator-admin".into()]),
            publishing_approval_client_ids: Arc::new(vec!["publishing-approver".into()]),
            entity_client_ids: Arc::new(Vec::new()),
            publisher: Arc::new(None),
            app_store: Arc::new(None),
            market: Arc::new(None),
            game: Arc::default(),
            activity: Arc::default(),
            owner_kas_mints: Arc::default(),
            apple_unlinks: Arc::new(crate::edge::AccountLimiter::new(5)),
            patreon_links: Arc::new(crate::edge::AccountLimiter::new(5)),
            refresh_sessions: Arc::new(crate::edge::AccountLimiter::per_hour(
                crate::constants::REFRESH_SESSIONS_PER_HOUR,
            )),
            approval_grants: Arc::new(crate::edge::AccountLimiter::per_hour(
                crate::constants::APPROVALS_PER_ACCOUNT_PER_HOUR,
            )),
            owner_kas_relay_client_ids: Arc::new(vec![]),
            activity_owner_client_ids: Arc::new(vec![]),
            device_key_client_ids: Arc::new(vec![]),
            moderator_push_client_ids: Arc::new(vec![]),
            device_key_lookups: Arc::default(),
            app_attest_key_policy: crate::app_attest_policy::Mode::Log,
            agent_owner_proof: crate::agent_owner::Mode::Log,
            appraisal: crate::agent_state::AppraisalConfig::default(),
            app_attest_app_id: Arc::new(Vec::new()),
            ephemeral_store: crate::ephemeral::EphemeralStore::new(test_redis()),
            geo_ip: Arc::new(None),
            facts_sealer: Arc::new(None),
            reserved_names: Arc::new(Default::default()),
        };

        let mut oidc = (*test_oidc_config()).clone();
        oidc.clients.insert(
            "test-client".to_string(),
            OidcClient {
                client_id: "test-client".to_string(),
                client_secret: Some("test-secret".to_string()),
                redirect_uris: vec![],
            },
        );
        let oidc = Arc::new(oidc);

        let resp = client_credentials(app_state, oidc).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert!(!body["access_token"].as_str().unwrap().is_empty());
        assert!(!body["id_token"].as_str().unwrap().is_empty());
        assert_eq!(body["scope"].as_str().unwrap(), "openid");
    }

    /// Passkey sign-in only (0.48.0): a refresh record of an Apple or Google
    /// session, written by 0.47 with its email and upstream `sub`, is refused
    /// and stays consumed; so is one from before `idp` was stored whose
    /// subject is not `arkavo:`. A passkey session refreshes. DynamoDB Local
    /// only.
    #[tokio::test]
    async fn a_refresh_is_granted_only_for_a_passkey_session() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = Arc::new(store);
        let state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let uid = store
            .create_user(
                &format!("rf-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6Mkrefreshlink",
            )
            .await
            .unwrap()
            .user_id;
        let sub = format!("001234.{}", Uuid::new_v4().simple());
        store.link_identity(uid, "apple", &sub).await.unwrap();

        let mut oidc = (*test_oidc_config()).clone();
        oidc.clients.insert(
            "test-client".to_string(),
            OidcClient {
                client_id: "test-client".to_string(),
                client_secret: Some("test-secret".to_string()),
                redirect_uris: vec![],
            },
        );
        let oidc = Arc::new(oidc);
        let refresh_store = RefreshTokenStore::new(test_redis());
        // A refresh record as 0.47 wrote it: `subject`, `idp` and the
        // identity fields it carried then.
        let issue = |subject: String, idp: Option<&str>| {
            let now = Utc::now().timestamp();
            let token = format!("rt-{}", Uuid::new_v4().simple());
            let record: RefreshTokenRecord = serde_json::from_value(serde_json::json!({
                "subject": subject,
                "arkavo_account_id": uid.to_string(),
                "client_id": "test-client",
                "scopes": "openid offline_access",
                "idp": idp,
                "email": "someone@privaterelay.appleid.com",
                "email_verified": true,
                "name": "Someone",
                "upstream_subject": sub.clone(),
                "expires_at": now + 3600,
                "created_at": now,
                "session_created_at": now,
                "auth_time": now,
            }))
            .expect("a 0.47 refresh record still decodes");
            let store = refresh_store.clone();
            async move {
                store.insert(&token, record).await.unwrap();
                token
            }
        };
        let refresh = |token: String| {
            let (state, oidc, store) = (state.clone(), oidc.clone(), refresh_store.clone());
            async move {
                let form = TokenForm {
                    grant_type: "refresh_token".to_string(),
                    code: None,
                    redirect_uri: None,
                    client_id: Some("test-client".to_string()),
                    client_secret: Some("test-secret".to_string()),
                    code_verifier: None,
                    refresh_token: Some(token),
                    scope: None,
                    resource: None,
                };
                let patreon = crate::account_tests::patreon_off();
                let resp =
                    handle_refresh_token_grant(state, oidc, store, patreon, HeaderMap::new(), form)
                        .await;
                let status = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                (status, String::from_utf8_lossy(&bytes).into_owned())
            }
        };

        for (subject, idp) in [
            (format!("arkavo:{uid}"), Some("apple")),
            (format!("arkavo:{uid}"), Some("google")),
            (format!("apple:{sub}"), None),
            (format!("google:{sub}"), None),
            (format!("other:{uid}"), None),
        ] {
            let token = issue(subject.clone(), idp).await;
            let (status, body) = refresh(token.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{subject} {idp:?}: {body}");
            assert!(body.contains("invalid_grant"), "{body}");
            assert!(body.contains(PASSKEY_ONLY), "{body}");
            // Consumed: a retry finds no record.
            assert!(refresh_store.take(&token).await.unwrap().is_none());
        }

        // A passkey session refreshes, and its new record holds no identity
        // claims however the old one was written.
        for idp in [Some("webauthn"), None] {
            let (status, body) = refresh(issue(format!("arkavo:{uid}"), idp).await).await;
            assert_eq!(status, StatusCode::OK, "{idp:?}: {body}");
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            let next = refresh_store
                .take(json["refresh_token"].as_str().unwrap())
                .await
                .unwrap()
                .expect("rotated");
            let stored = serde_json::to_value(&next).unwrap();
            for field in ["email", "email_verified", "name", "upstream_subject"] {
                assert!(stored.get(field).is_none(), "{field} in {stored}");
            }
            let id_token = json["id_token"].as_str().unwrap();
            let payload = id_token.split('.').nth(1).unwrap();
            let claims: serde_json::Value = serde_json::from_slice(
                &base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    payload,
                )
                .unwrap(),
            )
            .unwrap();
            assert!(claims.get("email").is_none(), "{claims}");
            assert_eq!(claims["idp"], "webauthn");
        }
    }

    /// #182: the refresh grant re-reads the role from the row, so a grant
    /// and a removal reach the next access and id token; the code exchange
    /// does the same for a code parked before either.
    #[tokio::test]
    async fn the_moderator_role_follows_the_row_on_refresh_and_exchange() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = Arc::new(store);
        let state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let uid = store
            .create_user(
                &format!("md-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6Mkmoderatorrefresh",
            )
            .await
            .unwrap()
            .user_id;
        let mut oidc = (*test_oidc_config()).clone();
        oidc.clients.insert(
            "test-client".to_string(),
            OidcClient {
                client_id: "test-client".to_string(),
                client_secret: Some("test-secret".to_string()),
                redirect_uris: vec!["https://rp.example/cb".to_string()],
            },
        );
        let oidc = Arc::new(oidc);
        let refresh_store = RefreshTokenStore::new(test_redis());
        let roles_of = |body: &str| {
            let json: serde_json::Value = serde_json::from_str(body).unwrap();
            let bytes =
                crate::cwt::decode_from_header(json["access_token"].as_str().unwrap()).unwrap();
            let opts = crate::cwt::VerifyOptions {
                expected_iss: Some(&state.issuer),
                expected_aud: None,
                now: Utc::now().timestamp(),
                skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
            };
            let access = crate::cwt::verify(&bytes, &state.cwt_keys, &opts).unwrap();
            let payload = json["id_token"]
                .as_str()
                .unwrap()
                .split('.')
                .nth(1)
                .unwrap();
            let id: serde_json::Value = serde_json::from_slice(
                &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload)
                    .unwrap(),
            )
            .unwrap();
            let id_roles: Vec<String> = serde_json::from_value(id["arkavo_roles"].clone()).unwrap();
            let access_roles = access.custom.arkavo_roles.unwrap();
            assert_eq!(access_roles, id_roles, "access and id token agree");
            access_roles
        };
        let refresh = || {
            let (state, oidc, store) = (state.clone(), oidc.clone(), refresh_store.clone());
            async move {
                let now = Utc::now().timestamp();
                let token = format!("rt-{}", Uuid::new_v4().simple());
                let record: RefreshTokenRecord = serde_json::from_value(serde_json::json!({
                    "subject": format!("arkavo:{uid}"),
                    "arkavo_account_id": uid.to_string(),
                    "client_id": "test-client",
                    "scopes": "openid offline_access",
                    "idp": "webauthn",
                    "expires_at": now + 3600,
                    "created_at": now,
                    "session_created_at": now,
                    "auth_time": now,
                }))
                .unwrap();
                store.insert(&token, record).await.unwrap();
                let form = TokenForm {
                    grant_type: "refresh_token".to_string(),
                    code: None,
                    redirect_uri: None,
                    client_id: Some("test-client".to_string()),
                    client_secret: Some("test-secret".to_string()),
                    code_verifier: None,
                    refresh_token: Some(token),
                    scope: None,
                    resource: None,
                };
                let patreon = crate::account_tests::patreon_off();
                let resp =
                    handle_refresh_token_grant(state, oidc, store, patreon, HeaderMap::new(), form)
                        .await;
                assert_eq!(resp.status(), StatusCode::OK);
                let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                String::from_utf8_lossy(&bytes).into_owned()
            }
        };
        let grant = crate::db::ModeratorRecord {
            reason: "test".into(),
            granted_by: "client:moderator-admin".into(),
            granted_at: Utc::now().timestamp(),
            removed_by: None,
            removed_at: None,
            removal_reason: None,
        };

        assert_eq!(roles_of(&refresh().await), vec!["user"]);
        store.grant_moderator(&uid, &grant).await.unwrap();
        assert_eq!(roles_of(&refresh().await), vec!["user", "moderator"]);

        // A code parked as a moderator's, exchanged after the removal,
        // mints tokens without the role.
        let code_store = AuthorizationCodeStore::new(test_redis());
        let code = format!("code-{}", Uuid::new_v4().simple());
        let parked = AuthenticatedUser::webauthn(uid, vec![]).with_moderator(true);
        assert_eq!(parked.roles, vec!["user", "moderator"]);
        code_store
            .insert(
                code.clone(),
                AuthorizationCodeRecord {
                    client_id: "test-client".to_string(),
                    redirect_uri: "https://rp.example/cb".to_string(),
                    scope: "openid".to_string(),
                    nonce: None,
                    code_challenge: None,
                    code_challenge_method: None,
                    user: parked,
                    expires_at: Utc::now().timestamp() + 300,
                },
            )
            .await
            .unwrap();
        store
            .remove_moderator(
                &uid,
                "client:moderator-admin",
                Utc::now().timestamp(),
                "test",
            )
            .await
            .unwrap();
        let form = TokenForm {
            grant_type: "authorization_code".to_string(),
            code: Some(code),
            redirect_uri: Some("https://rp.example/cb".to_string()),
            client_id: Some("test-client".to_string()),
            client_secret: Some("test-secret".to_string()),
            code_verifier: None,
            refresh_token: None,
            scope: None,
            resource: None,
        };
        let resp = handle_authorization_code_grant(
            state.clone(),
            oidc.clone(),
            code_store,
            refresh_store.clone(),
            crate::account_tests::patreon_off(),
            HeaderMap::new(),
            form,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(roles_of(&String::from_utf8_lossy(&bytes)), vec!["user"]);
        assert_eq!(roles_of(&refresh().await), vec!["user"]);
    }

    /// A token the ML-DSA-87 canary key cannot sign (#208) is 503
    /// `temporarily_unavailable` with `Retry-After` at every grant, and
    /// spends nothing: the same code and refresh token work once it signs.
    #[tokio::test]
    async fn a_signer_failure_at_the_token_endpoint_is_503_and_spends_nothing() {
        use crate::test_helpers::{Canary, ML_DSA_87, alg_and_kid, with_canary};
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = Arc::new(store);
        let state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let uid = store
            .create_user(
                &format!("cn-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6Mkcanarytokenendpoint",
            )
            .await
            .unwrap()
            .user_id;
        let mut oidc = (*test_oidc_config()).clone();
        oidc.clients.insert(
            "test-client".to_string(),
            OidcClient {
                client_id: "test-client".to_string(),
                client_secret: Some("test-secret".to_string()),
                redirect_uris: vec!["https://rp.example/cb".to_string()],
            },
        );
        let oidc = Arc::new(oidc);
        let (down, _) = with_canary(state.clone(), &[uid], &["test-client"], Canary::Down);
        let (up, kid) = with_canary(state, &[uid], &["test-client"], Canary::Up);
        let form = |grant: &str, code: Option<String>, refresh: Option<String>| TokenForm {
            grant_type: grant.to_string(),
            code,
            redirect_uri: Some("https://rp.example/cb".to_string()),
            client_id: Some("test-client".to_string()),
            client_secret: Some("test-secret".to_string()),
            code_verifier: None,
            refresh_token: refresh,
            scope: None,
            resource: None,
        };
        let unavailable = |resp: Response, what: &str| {
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{what}");
            assert_eq!(
                resp.headers()[http::header::RETRY_AFTER],
                crate::edge::SIGNER_RETRY_AFTER_SECONDS.to_string(),
                "{what}"
            );
            resp
        };
        let granted = |resp: Response, what: &'static str| {
            let kid = kid.clone();
            async move {
                assert_eq!(resp.status(), StatusCode::OK, "{what}");
                let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    alg_and_kid(json["access_token"].as_str().unwrap()),
                    (ML_DSA_87, kid),
                    "{what}"
                );
            }
        };
        let error_of = |resp: Response| async move {
            let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"].clone()
        };

        // The code exchange: the code goes back, and redeems once it signs.
        let code_store = AuthorizationCodeStore::new(test_redis());
        let refresh_store = RefreshTokenStore::new(test_redis());
        let code = format!("code-{}", Uuid::new_v4().simple());
        code_store
            .insert(
                code.clone(),
                AuthorizationCodeRecord {
                    client_id: "test-client".to_string(),
                    redirect_uri: "https://rp.example/cb".to_string(),
                    scope: "openid".to_string(),
                    nonce: None,
                    code_challenge: None,
                    code_challenge_method: None,
                    user: AuthenticatedUser::webauthn(uid, vec![]),
                    expires_at: Utc::now().timestamp() + 300,
                },
            )
            .await
            .unwrap();
        let exchange = |state: AppState| {
            handle_authorization_code_grant(
                state,
                oidc.clone(),
                code_store.clone(),
                refresh_store.clone(),
                crate::account_tests::patreon_off(),
                HeaderMap::new(),
                form("authorization_code", Some(code.clone()), None),
            )
        };
        let resp = unavailable(exchange(down.clone()).await, "code exchange");
        assert_eq!(error_of(resp).await, "temporarily_unavailable");
        granted(exchange(up.clone()).await, "code exchange").await;

        // The refresh: the token is kept.
        let now = Utc::now().timestamp();
        let token = format!("rt-{}", Uuid::new_v4().simple());
        let record: RefreshTokenRecord = serde_json::from_value(serde_json::json!({
            "subject": format!("arkavo:{uid}"),
            "arkavo_account_id": uid.to_string(),
            "client_id": "test-client",
            "scopes": "openid offline_access",
            "idp": "webauthn",
            "expires_at": now + 3600,
            "created_at": now,
            "session_created_at": now,
            "auth_time": now,
        }))
        .unwrap();
        refresh_store.insert(&token, record).await.unwrap();
        let refresh = |state: AppState| {
            handle_refresh_token_grant(
                state,
                oidc.clone(),
                refresh_store.clone(),
                crate::account_tests::patreon_off(),
                HeaderMap::new(),
                form("refresh_token", None, Some(token.clone())),
            )
        };
        let resp = unavailable(refresh(down.clone()).await, "refresh");
        assert_eq!(error_of(resp).await, "temporarily_unavailable");
        granted(refresh(up.clone()).await, "refresh").await;

        // A service token for a canary client.
        let service = |state: AppState| {
            handle_client_credentials_grant(
                state,
                oidc.clone(),
                HeaderMap::new(),
                form("client_credentials", None, None),
            )
        };
        let resp = unavailable(service(down).await, "client_credentials");
        assert_eq!(error_of(resp).await, "temporarily_unavailable");
        granted(service(up).await, "client_credentials").await;
    }

    #[tokio::test]
    async fn test_refresh_token_grant() {
        use p256::pkcs8::EncodePrivateKey;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "fake_access_key");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake_secret_key");
            // Force the DynamoDB client to a closed local port so any
            // entitlement lookup fails fast
            // and deterministically instead of depending on real network
            // reachability to AWS.
            std::env::set_var("AWS_ENDPOINT_URL_DYNAMODB", "http://127.0.0.1:1");
        }
        let secret = SecretKey::from_slice(&[0x42u8; 32]).unwrap();
        let der = secret.to_pkcs8_der().unwrap();
        let encoding_key = jsonwebtoken::EncodingKey::from_ec_der(der.as_bytes());

        let cwt_signing_key = p256::ecdsa::SigningKey::from(&secret);
        let cwt_verifying_key = *cwt_signing_key.verifying_key();
        let cwt_kid: Vec<u8> = {
            use base64::Engine;
            let encoded = cwt_verifying_key.to_sec1_point(false);
            let x = encoded.x().unwrap();
            let y = encoded.y().unwrap();
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let thumb_input = format!(
                "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
                b64.encode(x),
                b64.encode(y)
            );
            let mut hasher = Sha256::new();
            hasher.update(thumb_input.as_bytes());
            hasher.finalize().to_vec()
        };

        let app_state = AppState {
            webauthn: Arc::new(
                webauthn_rs::WebauthnBuilder::new(
                    "identity.arkavo.net",
                    &url::Url::parse("https://identity.arkavo.net").unwrap(),
                )
                .unwrap()
                .build()
                .unwrap(),
            ),
            db_store: Arc::new(
                crate::db::DynamoDBStore::new(
                    "credentials".to_string(),
                    "handles".to_string(),
                    "device_bindings".to_string(),
                    "identity_links".to_string(),
                    "patreon_tokens".to_string(),
                    "agent_delegations".to_string(),
                    "device_attest_keys".to_string(),
                    "guardians".to_string(),
                    crate::constants::DEFAULT_USER_ENTITLEMENTS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                )
                .await
                .unwrap(),
            ),
            signing_key: Some(Arc::new(p256::ecdsa::SigningKey::from(&secret))),
            encoding_key: Arc::new(encoding_key),
            decoding_key: Arc::new(jsonwebtoken::DecodingKey::from_secret(&[])),
            token_signers: Arc::new(authnz_rs::token_signer::TokenSigners::es256(
                Arc::new(cwt_signing_key.clone()),
                cwt_kid.clone(),
            )),
            cwt_signing_key: Arc::new(cwt_signing_key),
            cwt_keys: Arc::new(crate::keys::KeySet::new(cwt_verifying_key, cwt_kid.clone())),
            cwt_kid: Arc::new(cwt_kid),
            issuer: Arc::new("https://identity.arkavo.net".to_string()),
            platform_audience: Arc::new(None),
            webvh_sign_key: Arc::new(None),
            agent_tokens: Arc::new(crate::agent::AgentTokenConfig {
                audiences: vec!["https://platform.arkavo.net".into()],
                authorized_actors: vec!["https://kg.arkavo.net".into()],
                minutes: 15,
            }),
            admin_client_ids: Arc::new(vec!["it".into()]),
            agent_delegate_client_ids: Arc::new(vec!["arkavo-edge".into()]),
            agent_status_client_ids: Arc::new(vec!["platform-status".into()]),
            moderation_client_ids: Arc::new(vec!["moderation".into()]),
            moderator_admin_client_ids: Arc::new(vec!["moderator-admin".into()]),
            publishing_approval_client_ids: Arc::new(vec!["publishing-approver".into()]),
            entity_client_ids: Arc::new(Vec::new()),
            publisher: Arc::new(None),
            app_store: Arc::new(None),
            market: Arc::new(None),
            game: Arc::default(),
            activity: Arc::default(),
            owner_kas_mints: Arc::default(),
            apple_unlinks: Arc::new(crate::edge::AccountLimiter::new(5)),
            patreon_links: Arc::new(crate::edge::AccountLimiter::new(5)),
            refresh_sessions: Arc::new(crate::edge::AccountLimiter::per_hour(
                crate::constants::REFRESH_SESSIONS_PER_HOUR,
            )),
            approval_grants: Arc::new(crate::edge::AccountLimiter::per_hour(
                crate::constants::APPROVALS_PER_ACCOUNT_PER_HOUR,
            )),
            owner_kas_relay_client_ids: Arc::new(vec![]),
            activity_owner_client_ids: Arc::new(vec![]),
            device_key_client_ids: Arc::new(vec![]),
            moderator_push_client_ids: Arc::new(vec![]),
            device_key_lookups: Arc::default(),
            app_attest_key_policy: crate::app_attest_policy::Mode::Log,
            agent_owner_proof: crate::agent_owner::Mode::Log,
            appraisal: crate::agent_state::AppraisalConfig::default(),
            app_attest_app_id: Arc::new(Vec::new()),
            ephemeral_store: crate::ephemeral::EphemeralStore::new(test_redis()),
            geo_ip: Arc::new(None),
            facts_sealer: Arc::new(None),
            reserved_names: Arc::new(Default::default()),
        };

        let mut oidc = (*test_oidc_config()).clone();
        oidc.clients.insert(
            "test-client".to_string(),
            OidcClient {
                client_id: "test-client".to_string(),
                client_secret: Some("test-secret".to_string()),
                redirect_uris: vec![],
            },
        );
        let oidc = Arc::new(oidc);

        let refresh_store = RefreshTokenStore::new(test_redis());
        let token = "my-refresh-token-123";
        // A non-uuid `arkavo_account_id` short-circuits the entitlement
        // lookup to the configured defaults *before* any DynamoDB call, which
        // is what lets this test cover the rest of the grant (client auth,
        // minting, rotation, response shape) with no database. The uuid path
        // needs a real store; its failure mode is covered by
        // `test_refresh_token_grant_entitlement_lookup_failure_is_503`.
        let record = RefreshTokenRecord {
            subject: "arkavo:legacy-record-without-uuid".into(),
            arkavo_account_id: "legacy-record-without-uuid".into(),
            client_id: "test-client".into(),
            scopes: "openid offline_access agents:delegate".into(),
            idp: Some("webauthn".into()),
            auth_time: Some(1_790_000_000),
            expires_at: Utc::now().timestamp() + 3600,
            created_at: Utc::now().timestamp(),
            session_created_at: Some(Utc::now().timestamp()),
            session_id: None,
        };
        refresh_store.insert(token, record).await.unwrap();

        let form = TokenForm {
            grant_type: "refresh_token".to_string(),
            code: None,
            redirect_uri: None,
            client_id: Some("test-client".to_string()),
            client_secret: Some("test-secret".to_string()),
            code_verifier: None,
            refresh_token: Some(token.to_string()),
            scope: None,
            resource: None,
        };

        let headers = HeaderMap::new();
        let resp = handle_refresh_token_grant(
            app_state,
            oidc,
            refresh_store.clone(),
            test_patreon_state(),
            headers,
            form,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert!(!body["access_token"].as_str().unwrap().is_empty());
        assert!(!body["id_token"].as_str().unwrap().is_empty());
        let rotated = body["refresh_token"].as_str().unwrap().to_string();
        assert!(!rotated.is_empty());

        // The refreshed tokens keep the session's identity.
        {
            use coset::CborSerializable;
            let raw =
                crate::cwt::decode_from_header(body["access_token"].as_str().unwrap()).unwrap();
            let inner = crate::cwt::strip_cwt_tag(&raw).unwrap();
            let sign1 = coset::CoseSign1::from_slice(inner).unwrap();
            let claims = crate::cwt::claims_from_cbor(sign1.payload.as_ref().unwrap()).unwrap();
            assert_eq!(claims.custom.idp.as_deref(), Some("webauthn"));
            assert_eq!(claims.custom.email, None);
            // `arkavo_account_id` must be the record's account id, NOT the
            // subject: OpenTDF resolves the caller from this claim.
            assert_eq!(
                claims.custom.arkavo_account_id.as_deref(),
                Some("legacy-record-without-uuid")
            );
            // Refresh carries the original assertion time; it never renews it.
            assert_eq!(claims.custom.auth_time, Some(1_790_000_000));
            assert_eq!(
                claims.custom.scope.as_deref(),
                Some("openid offline_access agents:delegate")
            );
        }
        {
            let id_token = body["id_token"].as_str().unwrap();
            let payload = id_token.split('.').nth(1).unwrap();
            let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap();
            let claims: serde_json::Value = serde_json::from_slice(&json).unwrap();
            assert_eq!(claims["idp"], "webauthn");
            assert_eq!(claims["arkavo_account_id"], "legacy-record-without-uuid");
            assert!(claims.get("email").is_none());
            assert!(claims.get("name").is_none());
        }

        // Verification of rotation: original token must be gone, and the
        // rotated record carries the session forward.
        assert!(refresh_store.take(token).await.unwrap().is_none());
        let next = refresh_store.take(&rotated).await.unwrap().unwrap();
        assert_eq!(next.idp.as_deref(), Some("webauthn"));
        assert_eq!(next.auth_time, Some(1_790_000_000));
    }

    /// The refresh grant and `/oauth/revoke` with no database: the records
    /// name an account that is not a UUID, so nothing is looked up.
    struct RefreshGrant {
        state: AppState,
        oidc: Arc<OidcConfig>,
        store: RefreshTokenStore,
    }

    impl RefreshGrant {
        async fn new() -> Self {
            Self::over(test_redis()).await
        }

        async fn over(redis: fred::clients::RedisClient) -> Self {
            let state = crate::test_helpers::build_test_app_state().await;
            let mut oidc = OidcConfig::from_env(&state.cwt_keys).unwrap();
            for (id, secret) in [("rp", Some("rp-secret")), ("other", Some("other-secret"))] {
                oidc.clients.insert(
                    id.into(),
                    OidcClient {
                        client_id: id.into(),
                        client_secret: secret.map(Into::into),
                        redirect_uris: vec![],
                    },
                );
            }
            Self {
                state,
                oidc: Arc::new(oidc),
                store: RefreshTokenStore::new(redis),
            }
        }

        fn record(session_age: i64) -> RefreshTokenRecord {
            let now = Utc::now().timestamp();
            RefreshTokenRecord {
                subject: "arkavo:no-uuid".into(),
                arkavo_account_id: "no-uuid".into(),
                client_id: "rp".into(),
                scopes: "openid offline_access".into(),
                idp: Some("webauthn".into()),
                auth_time: Some(now - session_age),
                expires_at: now + 3600,
                created_at: now,
                session_created_at: Some(now - session_age),
                session_id: Some(Uuid::new_v4()),
            }
        }

        async fn issue(&self, session_age: i64) -> String {
            let record = Self::record(session_age);
            let id = record.session_id.unwrap();
            let mut session = RefreshSession::of(&record);
            let token = session.issue(&id);
            session.current = self.store.hash_token(&token);
            self.store.open_session(&id, &session).await.unwrap();
            self.store.insert(&token, record).await.unwrap();
            token
        }

        async fn session(&self, token: &str) -> Option<RefreshSession> {
            self.store.session(&session_id(token)).await.unwrap()
        }

        /// As if every rotation so far was longer ago than the grace.
        async fn let_the_grace_pass(&self, token: &str) {
            let mut session = self.session(token).await.unwrap();
            for (_, at) in &mut session.recent {
                *at -= REFRESH_REUSE_GRACE_SECONDS + 1;
            }
            let id = session_id(token);
            assert!(self.store.rotate_session(&id, &session).await.unwrap());
        }

        /// The new refresh token, or the status and OAuth error.
        async fn refresh(&self, token: &str) -> Result<String, (StatusCode, String)> {
            let form = TokenForm {
                grant_type: "refresh_token".into(),
                code: None,
                redirect_uri: None,
                client_id: Some("rp".into()),
                client_secret: Some("rp-secret".into()),
                code_verifier: None,
                refresh_token: Some(token.into()),
                scope: None,
                resource: None,
            };
            let resp = handle_refresh_token_grant(
                self.state.clone(),
                self.oidc.clone(),
                self.store.clone(),
                test_patreon_state(),
                HeaderMap::new(),
                form,
            )
            .await;
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            match body["refresh_token"].as_str() {
                Some(token) => Ok(token.to_string()),
                None => Err((status, body["error"].as_str().unwrap().to_string())),
            }
        }

        async fn revoke(&self, client: &str, secret: Option<&str>, token: &str) -> StatusCode {
            revoke(
                Extension(self.oidc.clone()),
                Extension(self.store.clone()),
                HeaderMap::new(),
                Form(RevokeForm {
                    token: Some(token.into()),
                    token_type_hint: None,
                    client_id: Some(client.into()),
                    client_secret: secret.map(Into::into),
                }),
            )
            .await
            .status()
        }
    }

    fn session_id(token: &str) -> Uuid {
        refresh_token_parts(token).unwrap().0
    }

    fn invalid_grant<T>() -> Result<T, (StatusCode, String)> {
        Err((StatusCode::BAD_REQUEST, "invalid_grant".into()))
    }

    /// Two processes with one token file, or a retry after a lost reply,
    /// use a spent token right away: refused, and the session goes on. A use
    /// after the grace ends the session.
    #[tokio::test]
    async fn a_reused_refresh_token_ends_the_session_after_the_grace() {
        let g = RefreshGrant::new().await;
        let first = g.issue(0).await;
        let second = g.refresh(&first).await.unwrap();
        assert_eq!(g.refresh(&first).await, invalid_grant());
        let third = g.refresh(&second).await.unwrap();

        // The same, once `first` was spent longer ago than the grace.
        g.let_the_grace_pass(&first).await;
        // Another client presenting it changes nothing.
        let _ = refuse_spent_token(&g.store, &first, "other").await;
        let fourth = g.refresh(&third).await.unwrap();

        // A rotation forgets those past the grace, so the record stays small.
        assert_eq!(g.session(&first).await.unwrap().recent.len(), 1);
        assert_eq!(g.refresh(&first).await, invalid_grant());
        assert!(g.session(&first).await.is_none());
        assert!(g.store.lock_local().is_empty(), "its token went with it");
        assert_eq!(g.refresh(&fourth).await, invalid_grant());

        // Another session is untouched.
        let other = g.issue(0).await;
        assert!(g.refresh(&other).await.is_ok());
    }

    /// The refresh session over a real Redis, whose access rule in
    /// production allows only `GET`, `SET`, `GETDEL` and `DEL` on the
    /// `authnz:`, `oidc:` and `patreon:` prefixes. Skipped unless
    /// `AUTHNZ_TEST_REDIS_URL` names one.
    #[tokio::test]
    async fn a_refresh_session_over_redis() {
        let Ok(url) = std::env::var("AUTHNZ_TEST_REDIS_URL") else {
            eprintln!("skipping: AUTHNZ_TEST_REDIS_URL not set");
            return;
        };
        let config = fred::types::RedisConfig::from_url(&url).unwrap();
        let redis = fred::clients::RedisClient::new(config, None, None, None);
        redis.connect();
        redis.wait_for_connect().await.unwrap();
        let mut g = RefreshGrant::over(redis.clone()).await;
        g.store = g.store.redis_configured(true);

        let first = g.issue(0).await;
        assert!(g.store.lock_local().is_empty(), "stored in Redis");
        let (a, b) = tokio::join!(g.refresh(&first), g.refresh(&first));
        let second = match (a, b) {
            (Ok(token), Err(refused)) | (Err(refused), Ok(token)) => {
                assert_eq!(Err::<(), _>(refused), invalid_grant());
                token
            }
            both => panic!("one refresh must win: {both:?}"),
        };
        let current = g.session(&second).await.unwrap().current;
        assert_eq!(current, g.store.hash_token(&second), "the winner's token");
        g.let_the_grace_pass(&first).await;
        assert_eq!(g.refresh(&first).await, invalid_grant());
        assert_eq!(g.refresh(&second).await, invalid_grant());

        let revoked = g.issue(0).await;
        assert_eq!(
            g.revoke("rp", Some("rp-secret"), &revoked).await,
            StatusCode::OK
        );
        assert_eq!(g.refresh(&revoked).await, invalid_grant());

        // The other keys this code writes.
        let cache = crate::patreon::PatreonState::new(None, None, redis.clone()).cache;
        let user = Uuid::new_v4();
        cache.mark_unlinked(user).await;
        assert!(cache.is_unlinked(user).await);
        cache.invalidate(user).await;
        assert!(!cache.is_unlinked(user).await);

        // Put back only where it is gone.
        let kept = g.issue(0).await;
        let hash = g.store.hash_token(&kept);
        let mut record = g.store.take(&kept).await.unwrap().unwrap();
        g.store.put_back(&hash, &record).await.unwrap();
        record.scopes = "changed".into();
        g.store.put_back(&hash, &record).await.unwrap();
        let stored = g.store.peek(&kept).await.unwrap().unwrap();
        assert_eq!(stored.scopes, "openid offline_access");
        assert!(g.refresh(&kept).await.is_ok());

        // An outage is 503, and so is a token held here whose session was
        // ended in Redis.
        let kept = g.issue(0).await;
        let held = g.issue(0).await;
        let record = g.store.take(&held).await.unwrap().unwrap();
        g.store.insert_local(g.store.hash_token(&held), record);

        // Without `REDIS_URL`, a session opened while Redis was offline goes
        // on where it is.
        let offline = RefreshGrant::new().await;
        let dev = RefreshGrant::over(redis.clone()).await;
        let mut token = offline.issue(0).await;
        let session = offline.session(&token).await.unwrap();
        let id = session_id(&token).to_string();
        dev.store
            .sessions
            .hold_locally(EPH_NS_REFRESH_SESSION, &id, &session);
        let record = offline.store.peek(&token).await.unwrap().unwrap();
        dev.store.insert_local(dev.store.hash_token(&token), record);
        for _ in 0..2 {
            token = dev.refresh(&token).await.unwrap();
        }
        dev.store.end_session(&session_id(&token)).await.unwrap();
        assert_eq!(dev.refresh(&token).await, invalid_grant());

        redis.quit().await.unwrap();
        assert_eq!(
            g.refresh(&held).await.unwrap_err().0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            g.refresh(&kept).await.unwrap_err().0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// A session from before 0.60.0 that no passkey sign-in opened ends at
    /// its next refresh.
    #[tokio::test]
    async fn a_session_without_a_passkey_sign_in_is_not_renewed() {
        let g = RefreshGrant::new().await;
        let mut record = RefreshGrant::record(0);
        record.auth_time = None;
        record.session_id = None;
        g.store.insert("old", record).await.unwrap();
        assert_eq!(g.refresh("old").await, invalid_grant());
        assert!(g.store.peek("old").await.unwrap().is_none());
    }

    /// However often its token rotates, a session is one token and one
    /// record; ended, it is nothing. A rotation never brings one back.
    #[tokio::test]
    async fn a_session_keeps_no_more_than_its_current_token() {
        let g = RefreshGrant::new().await;
        let mut token = g.issue(0).await;
        for _ in 0..5 {
            token = g.refresh(&token).await.unwrap();
        }
        assert_eq!(g.store.lock_local().len(), 1);
        let id = session_id(&token);
        let session = g.session(&token).await.unwrap();
        assert_eq!(session.current, g.store.hash_token(&token));

        g.store.end_session(&id).await.unwrap();
        assert!(g.store.lock_local().is_empty());
        assert!(!g.store.rotate_session(&id, &session).await.unwrap());
        assert!(g.session(&token).await.is_none());
    }

    /// Uses of spent tokens within the grace leave the session as it is.
    #[tokio::test]
    async fn a_use_within_the_grace_does_not_touch_the_session() {
        let g = RefreshGrant::new().await;
        let first = g.issue(0).await;
        let mut token = first.clone();
        let mut spent = Vec::new();
        for _ in 0..3 {
            spent.push(token.clone());
            token = g.refresh(&token).await.unwrap();
        }
        let session = g.session(&token).await.unwrap();
        assert_eq!(session.current, g.store.hash_token(&token));
        for old in &spent {
            assert_eq!(g.refresh(old).await, invalid_grant());
        }
        assert_eq!(
            serde_json::to_value(g.session(&token).await.unwrap()).unwrap(),
            serde_json::to_value(session).unwrap()
        );
        g.refresh(&token).await.expect("the session goes on");
    }

    /// A stored token is good only while its session says so: one put back
    /// after another request rotated it is not, and the token of a rotation
    /// whose last write failed is.
    #[tokio::test]
    async fn a_stored_token_is_good_only_while_its_session_accepts_it() {
        let g = RefreshGrant::new().await;
        let first = g.issue(0).await;
        let record = g.store.peek(&first).await.unwrap().unwrap();
        let second = g.refresh(&first).await.unwrap();
        g.store.insert(&first, record.clone()).await.unwrap();
        assert_eq!(g.refresh(&first).await, invalid_grant());
        assert!(g.store.peek(&first).await.unwrap().is_none());
        let third = g.refresh(&second).await.expect("the session goes on");

        let mut unfinished = g.session(&third).await.unwrap();
        unfinished.current = g.store.hash_token(&second);
        let id = session_id(&third);
        assert!(g.store.rotate_session(&id, &unfinished).await.unwrap());
        let fourth = g.refresh(&third).await.expect("the new token is good");

        // Named current by a duplicate request, long ago: the token given
        // after it is good until its own rotation is finished.
        let mut overtaken = g.session(&fourth).await.unwrap();
        let (spent, good) = (g.store.hash_token(&third), g.store.hash_token(&fourth));
        overtaken.current = spent.clone();
        overtaken.recent = vec![(spent, 0)];
        overtaken.note_spent(good.clone());
        assert!(overtaken.accepts(&good));

        // Long after the rotation it is reuse, and ends the session.
        g.let_the_grace_pass(&fourth).await;
        g.store.insert(&first, record).await.unwrap();
        assert_eq!(g.refresh(&first).await, invalid_grant());
        assert_eq!(g.refresh(&fourth).await, invalid_grant());
    }

    /// Only a token its session issued says anything about it: one that
    /// merely names the session ends nothing.
    #[tokio::test]
    async fn a_token_nobody_issued_ends_no_session() {
        let g = RefreshGrant::new().await;
        let token = g.issue(0).await;
        let (id, mut bytes) = refresh_token_parts(&token).unwrap();
        bytes[20] ^= 1;
        let altered = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let elsewhere = RefreshSession::of(&RefreshGrant::record(0)).issue(&id);
        for forged in [&altered, &elsewhere] {
            assert_eq!(g.refresh(forged).await, invalid_grant());
            let revoked = g.revoke("rp", Some("rp-secret"), forged).await;
            assert_eq!(revoked, StatusCode::OK);
        }
        g.refresh(&token).await.expect("the session goes on");
    }

    /// Of concurrent uses of one token, one gets a new token, and the loser
    /// leaves no second one behind.
    #[tokio::test]
    async fn concurrent_refreshes_yield_one_token() {
        let g = RefreshGrant::new().await;
        let token = g.issue(0).await;
        let (a, b, c) = tokio::join!(g.refresh(&token), g.refresh(&token), g.refresh(&token));
        assert_eq!([&a, &b, &c].iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(g.store.lock_local().len(), 1);
    }

    /// Rotation never outlives the session: a new token ends with it, and
    /// past its end none is issued.
    #[tokio::test]
    async fn a_refresh_session_ends_whatever_its_rotations() {
        let g = RefreshGrant::new().await;
        let near_end = g.issue(REFRESH_SESSION_MAX_SECONDS - 600).await;
        let next = g.refresh(&near_end).await.unwrap();
        let next = g.store.peek(&next).await.unwrap().unwrap();
        assert!(next.expires_at <= Utc::now().timestamp() + 600);

        let over = g.issue(REFRESH_SESSION_MAX_SECONDS + 1).await;
        assert_eq!(g.refresh(&over).await, invalid_grant());
        assert!(g.store.peek(&over).await.unwrap().is_none());

        // A record from before session ids keeps one from its first
        // rotation on.
        let old = "a-token-from-before-0.60.0";
        let mut record = RefreshGrant::record(0);
        record.session_id = None;
        g.store.insert(old, record).await.unwrap();
        let next = g.refresh(old).await.unwrap();
        let record = g.store.peek(&next).await.unwrap().unwrap();
        assert_eq!(record.session_id, Some(session_id(&next)));
        assert!(g.session(&next).await.is_some());
    }

    /// With a Redis that is configured and offline, a token this process
    /// does not hold may be there: 503, never `invalid_grant`, on which the
    /// client would throw a good token away.
    #[tokio::test]
    async fn an_offline_redis_is_not_an_invalid_token() {
        let mut g = RefreshGrant::new().await;
        g.store = g.store.redis_configured(true);
        assert_eq!(
            g.refresh("rt-unknown").await,
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable".into()
            ))
        );
        // Nothing is kept here instead: another process would not find it.
        let record = RefreshGrant::record(0);
        let (id, session) = (Uuid::new_v4(), RefreshSession::of(&record));
        assert!(g.store.open_session(&id, &session).await.is_err());
        assert!(g.store.insert("new", record).await.is_err());
        assert!(g.store.lock_local().is_empty());

        let code = || AuthorizationCodeRecord {
            client_id: "rp".into(),
            redirect_uri: "https://rp/cb".into(),
            scope: "openid".into(),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            user: AuthenticatedUser::webauthn(Uuid::new_v4(), vec![]),
            expires_at: Utc::now().timestamp() + 60,
        };
        let codes = AuthorizationCodeStore::new(test_redis());
        assert!(codes.take("unknown").await.unwrap().is_none());
        codes.insert("held".into(), code()).await.unwrap();
        assert!(codes.take("held").await.unwrap().is_some());
        let codes = codes.redis_configured(true);
        assert!(codes.take("unknown").await.is_err());
        assert!(codes.insert("new".into(), code()).await.is_err());
    }

    /// RFC 7009: revoking any token of a session, spent or current, ends it;
    /// only its own authenticated client can, and an unknown token is 200.
    #[tokio::test]
    async fn revocation_ends_the_session() {
        let g = RefreshGrant::new().await;
        let current = g.issue(0).await;
        assert_eq!(
            g.revoke("rp", None, &current).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            g.revoke("rp", Some("wrong"), &current).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            g.revoke("other", Some("other-secret"), &current).await,
            StatusCode::OK
        );
        let current = g.refresh(&current).await.expect("still good");

        assert_eq!(
            g.revoke("rp", Some("rp-secret"), &current).await,
            StatusCode::OK
        );
        assert_eq!(g.refresh(&current).await, invalid_grant());

        let spent = g.issue(0).await;
        let next = g.refresh(&spent).await.unwrap();
        assert_eq!(
            g.revoke("rp", Some("rp-secret"), &spent).await,
            StatusCode::OK
        );
        assert_eq!(g.refresh(&next).await, invalid_grant());

        assert_eq!(
            g.revoke("rp", Some("rp-secret"), "rt-unknown").await,
            StatusCode::OK
        );
    }

    #[test]
    fn test_refresh_record_without_identity_fields_still_deserializes() {
        // Records written before idp existed must still decode; the refresh
        // grant then reads the session's sign-in from the subject.
        let legacy = serde_json::json!({
            "subject": "google:42",
            "arkavo_account_id": "x",
            "client_id": "c",
            "scopes": "openid",
            "expires_at": 1,
            "created_at": 0
        });
        let rec: RefreshTokenRecord = serde_json::from_value(legacy).unwrap();
        assert!(rec.idp.is_none());
        assert!(rec.auth_time.is_none());
        assert_eq!(idp_from_subject(&rec.subject), "google");
        assert_eq!(idp_from_subject("apple:1"), "apple");
        assert_eq!(idp_from_subject("arkavo:1"), "webauthn");
        // Anything else is not a passkey session.
        assert_eq!(idp_from_subject("client:1"), "unknown");
        assert_eq!(idp_from_subject("1"), "unknown");
    }

    /// Passkey sign-in only (0.48.0): a code an Apple or Google sign-in
    /// parked under 0.47 (its user record still holding the email) is
    /// refused at the exchange, before any account lookup, and stays
    /// consumed.
    #[tokio::test]
    async fn a_parked_federated_code_is_refused_at_the_exchange() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let mut oidc = (*test_oidc_config()).clone();
        oidc.clients.insert(
            "rp".to_string(),
            OidcClient {
                client_id: "rp".to_string(),
                client_secret: Some("rp-secret".to_string()),
                redirect_uris: vec!["https://rp/cb".into()],
            },
        );
        let oidc = Arc::new(oidc);
        let codes = AuthorizationCodeStore::new(test_redis());
        for idp in ["apple", "google"] {
            let uid = Uuid::new_v4();
            let record: AuthorizationCodeRecord = serde_json::from_value(serde_json::json!({
                "client_id": "rp",
                "redirect_uri": "https://rp/cb",
                "scope": "openid offline_access",
                "nonce": null,
                "code_challenge": null,
                "code_challenge_method": null,
                "user": {
                    "subject": format!("arkavo:{uid}"),
                    "arkavo_account_id": uid.to_string(),
                    "email": "someone@example.com",
                    "email_verified": true,
                    "name": "Someone",
                    "idp": idp,
                    "roles": ["user"],
                    "entitlements": [],
                    "upstream_subject": "001234.abc",
                },
                "expires_at": Utc::now().timestamp() + 600,
            }))
            .expect("a 0.47 code record still decodes");
            let code = format!("code-{idp}");
            codes.insert(code.clone(), record).await.unwrap();
            let form = TokenForm {
                grant_type: "authorization_code".into(),
                code: Some(code.clone()),
                redirect_uri: Some("https://rp/cb".into()),
                client_id: Some("rp".into()),
                client_secret: Some("rp-secret".into()),
                code_verifier: None,
                refresh_token: None,
                scope: None,
                resource: None,
            };
            let resp = handle_authorization_code_grant(
                app_state.clone(),
                oidc.clone(),
                codes.clone(),
                RefreshTokenStore::new(test_redis()),
                test_patreon_state(),
                HeaderMap::new(),
                form,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{idp}");
            let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["error"], "invalid_grant", "{idp}");
            assert_eq!(body["error_description"], PASSKEY_ONLY, "{idp}");
            assert!(codes.take(&code).await.unwrap().is_none(), "{idp}: consumed");
        }
    }

    #[test]
    fn test_append_query_handles_custom_schemes_and_existing_queries() {
        assert_eq!(
            append_query(
                "com.closurekb:/oauth2redirect",
                &[("code", "a b"), ("state", "s&t")]
            ),
            "com.closurekb:/oauth2redirect?code=a+b&state=s%26t"
        );
        assert_eq!(
            append_query("https://rp.example/cb?x=1", &[("error", "access_denied")]),
            "https://rp.example/cb?x=1&error=access_denied"
        );
    }

    #[tokio::test]
    async fn test_check_resource_accepts_known_audiences_only() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let mut app_state = crate::test_helpers::build_test_app_state().await;
        // No platform audience configured: only the client itself is valid.
        assert!(check_resource(&app_state, None, "closurekb-android").is_ok());
        assert!(check_resource(&app_state, Some(""), "closurekb-android").is_ok());
        assert!(check_resource(&app_state, Some("closurekb-android"), "closurekb-android").is_ok());
        let err = check_resource(
            &app_state,
            Some("https://platform.arkavo.net"),
            "closurekb-android",
        )
        .unwrap_err()
        .into_token_response();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(err.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "invalid_target");

        app_state.platform_audience = Arc::new(Some("https://platform.arkavo.net".into()));
        assert!(
            check_resource(
                &app_state,
                Some("https://platform.arkavo.net"),
                "closurekb-android"
            )
            .is_ok()
        );
        assert!(
            check_resource(
                &app_state,
                Some("https://other.example"),
                "closurekb-android"
            )
            .is_err()
        );
    }

    fn public_client_oidc_config() -> Arc<OidcConfig> {
        let mut cfg = (*test_oidc_config()).clone();
        cfg.clients.insert(
            "public-app".into(),
            OidcClient {
                client_id: "public-app".into(),
                client_secret: None,
                redirect_uris: vec!["com.example.app:/oauth2redirect".into()],
            },
        );
        Arc::new(cfg)
    }

    fn public_client_query() -> AuthorizeQuery {
        AuthorizeQuery {
            response_type: "code".into(),
            client_id: "public-app".into(),
            redirect_uri: "com.example.app:/oauth2redirect".into(),
            scope: Some("openid offline_access".into()),
            state: Some("rp-state".into()),
            nonce: Some("rp-nonce".into()),
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            idp: None,
            id_token: None,
            resource: Some("https://platform.arkavo.net".into()),
            max_age: None,
        }
    }

    async fn authorize_public(
        app_state: &AppState,
        headers: HeaderMap,
        query: AuthorizeQuery,
    ) -> Response {
        authorize(
            Extension(app_state.clone()),
            Extension(public_client_oidc_config()),
            Extension(AuthorizationCodeStore::new(test_redis())),
            headers,
            Query(query),
        )
        .await
    }

    /// Passkey sign-in only (0.48.0): every other way in is refused on the
    /// client's redirect URI, before any account lookup, even alongside a
    /// passkey CWT, so none falls through to the passkey path.
    #[tokio::test]
    async fn authorize_refuses_every_sign_in_but_a_passkey() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let mut app_state = crate::test_helpers::build_test_app_state().await;
        app_state.platform_audience = Arc::new(Some("https://platform.arkavo.net".into()));
        let passkey = crate::test_helpers::auth_cwt_aged(&app_state, Uuid::new_v4(), 10);

        let with = |pairs: &[(&'static str, &str)]| {
            let mut h = HeaderMap::new();
            for (k, v) in pairs {
                h.insert(*k, v.parse().unwrap());
            }
            h
        };
        let idp = |v: &str| AuthorizeQuery {
            idp: Some(v.into()),
            ..public_client_query()
        };
        let cases: Vec<(&str, HeaderMap, AuthorizeQuery)> = vec![
            ("idp=google", HeaderMap::new(), idp("google")),
            (
                "idp=google with a passkey",
                with(&[("X-Auth-Token", &passkey)]),
                idp("google"),
            ),
            (
                "idp=apple with an id_token header",
                with(&[("X-Apple-Id-Token", "eyJ.e30.sig")]),
                idp("apple"),
            ),
            (
                "an id_token header with a passkey",
                with(&[("X-Apple-Id-Token", "eyJ.e30.sig"), ("X-Auth-Token", &passkey)]),
                public_client_query(),
            ),
            (
                "an id_token parameter with a passkey",
                with(&[("X-Auth-Token", &passkey)]),
                AuthorizeQuery {
                    id_token: Some("eyJ.e30.sig".into()),
                    ..public_client_query()
                },
            ),
            ("an unknown idp", HeaderMap::new(), idp("github")),
        ];
        for (name, headers, query) in cases {
            let resp = authorize_public(&app_state, headers, query).await;
            assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT, "{name}");
            let loc = resp.headers()["location"].to_str().unwrap().to_string();
            assert!(loc.starts_with("com.example.app:/oauth2redirect?"), "{name}: {loc}");
            assert!(loc.contains("error=invalid_request"), "{name}: {loc}");
            assert!(loc.contains("only+passkey+sign-in"), "{name}: {loc}");
            assert!(loc.contains("state=rp-state"), "{name}: {loc}");
            assert!(!loc.contains("code="), "{name}: {loc}");
        }

        // `idp=webauthn`, or none, is the passkey path: with no credential
        // it asks for a sign-in.
        for query in [idp("webauthn"), public_client_query()] {
            let resp = authorize_public(&app_state, HeaderMap::new(), query).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }

        // Unknown resource: the error rides the client's redirect URI.
        let resp = authorize_public(
            &app_state,
            HeaderMap::new(),
            AuthorizeQuery {
                resource: Some("https://not-ours.example".into()),
                ..public_client_query()
            },
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let loc = resp.headers()["location"].to_str().unwrap().to_string();
        assert!(loc.contains("error=invalid_target"), "{loc}");
        assert!(loc.contains("state=rp-state"), "{loc}");

        // A public client without PKCE is stopped before sign-in.
        let resp = authorize_public(
            &app_state,
            HeaderMap::new(),
            AuthorizeQuery {
                code_challenge: None,
                code_challenge_method: None,
                ..public_client_query()
            },
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let loc = resp.headers()["location"].to_str().unwrap().to_string();
        assert!(loc.contains("error=invalid_request"), "{loc}");
        assert!(loc.contains("PKCE"), "{loc}");

        // An unregistered redirect_uri gets no redirect at all.
        let resp = authorize_public(
            &app_state,
            HeaderMap::new(),
            AuthorizeQuery {
                redirect_uri: "com.example.app:/other".into(),
                ..idp("google")
            },
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    /// A failed entitlement lookup must not mint a token: an access_token
    /// carrying an empty entitlement list would be structurally valid and
    /// silently decrypt nothing for its whole lifetime, giving the client
    /// nothing to retry on. The grant reports the outage instead.
    #[tokio::test]
    async fn test_refresh_token_grant_entitlement_lookup_failure_is_503() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        // The test store points at table names that do not exist, so the
        // uuid path's `get_user_entitlements` call fails.
        let app_state = crate::test_helpers::build_test_app_state().await;

        let mut oidc = (*test_oidc_config()).clone();
        oidc.clients.insert(
            "test-client".to_string(),
            OidcClient {
                client_id: "test-client".to_string(),
                client_secret: Some("test-secret".to_string()),
                redirect_uris: vec![],
            },
        );
        let oidc = Arc::new(oidc);

        let refresh_store = RefreshTokenStore::new(test_redis());
        let token = "refresh-token-db-down";
        refresh_store
            .insert(
                token,
                RefreshTokenRecord {
                    subject: "arkavo:db-down".into(),
                    arkavo_account_id: Uuid::new_v4().to_string(),
                    client_id: "test-client".into(),
                    scopes: "openid offline_access".into(),
                    idp: None,
                    auth_time: Some(Utc::now().timestamp()),
                    expires_at: Utc::now().timestamp() + 3600,
                    created_at: Utc::now().timestamp(),
                    session_created_at: Some(Utc::now().timestamp()),
                    session_id: None,
                },
            )
            .await
            .unwrap();

        let form = TokenForm {
            grant_type: "refresh_token".to_string(),
            code: None,
            redirect_uri: None,
            client_id: Some("test-client".to_string()),
            client_secret: Some("test-secret".to_string()),
            code_verifier: None,
            refresh_token: Some(token.to_string()),
            scope: None,
            resource: None,
        };

        let resp = handle_refresh_token_grant(
            app_state,
            oidc,
            refresh_store.clone(),
            test_patreon_state(),
            HeaderMap::new(),
            form,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // A retryable status has to leave something to retry with: the token
        // was consumed by rotation before the lookup ran, so the grant must
        // put it back rather than stranding the client on invalid_grant.
        let restored = refresh_store.take(token).await.unwrap();
        assert!(
            restored.is_some(),
            "503 must restore the rotated refresh token"
        );
    }

    #[tokio::test]
    async fn access_token_is_cwt_not_jwt() {
        use coset::CborSerializable;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
        }
        unsafe {
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
        }
        unsafe {
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }

        let app_state = crate::test_helpers::build_test_app_state().await;
        let extras = crate::oidc::AccessTokenExtras::default().with_idp("arkavo");
        let token = crate::oidc::mint_access_token(
            &app_state,
            "arkavo:test",
            "opentdf",
            Some(extras),
            None,
        )
        .await
        .expect("mint");

        // CWT bytes start as base64url-encoded CBOR-tag-61(COSE_Sign1).
        let raw = crate::cwt::decode_from_header(&token).unwrap();
        let inner = crate::cwt::strip_cwt_tag(&raw).expect("CWT tag");
        let sign1 = coset::CoseSign1::from_slice(inner).unwrap();
        let claims = crate::cwt::claims_from_cbor(sign1.payload.as_ref().unwrap()).unwrap();
        assert_eq!(claims.aud, crate::cwt::Audience::Single("opentdf".into()));
        assert_eq!(claims.custom.idp.as_deref(), Some("arkavo"));
    }

    #[tokio::test]
    async fn access_token_carries_platform_audience_when_configured() {
        use coset::CborSerializable;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }

        let mut app_state = crate::test_helpers::build_test_app_state().await;
        app_state.platform_audience =
            std::sync::Arc::new(Some("https://platform.arkavo.net".to_string()));

        let token =
            crate::oidc::mint_access_token(&app_state, "arkavo:test", "opentdf", None, None)
                .await
                .expect("mint");
        let raw = crate::cwt::decode_from_header(&token).unwrap();
        let inner = crate::cwt::strip_cwt_tag(&raw).expect("CWT tag");
        let sign1 = coset::CoseSign1::from_slice(inner).unwrap();
        let claims = crate::cwt::claims_from_cbor(sign1.payload.as_ref().unwrap()).unwrap();
        assert_eq!(
            claims.aud,
            crate::cwt::Audience::Multiple(vec![
                "opentdf".to_string(),
                "https://platform.arkavo.net".to_string()
            ])
        );

        // When the client IS the platform audience, no duplicate aud entry.
        let token = crate::oidc::mint_access_token(
            &app_state,
            "arkavo:test",
            "https://platform.arkavo.net",
            None,
            None,
        )
        .await
        .expect("mint");
        let raw = crate::cwt::decode_from_header(&token).unwrap();
        let inner = crate::cwt::strip_cwt_tag(&raw).expect("CWT tag");
        let sign1 = coset::CoseSign1::from_slice(inner).unwrap();
        let claims = crate::cwt::claims_from_cbor(sign1.payload.as_ref().unwrap()).unwrap();
        assert_eq!(
            claims.aud,
            crate::cwt::Audience::Single("https://platform.arkavo.net".into())
        );
    }

    #[tokio::test]
    async fn access_token_apple_omits_cnf() {
        use coset::CborSerializable;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
        }
        unsafe {
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
        }
        unsafe {
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }

        let app_state = crate::test_helpers::build_test_app_state().await;
        let token = crate::oidc::mint_access_token(
            &app_state,
            "apple:abc",
            "opentdf",
            Some(crate::oidc::AccessTokenExtras::default().with_idp("apple")),
            None,
        )
        .await
        .expect("mint");
        let raw = crate::cwt::decode_from_header(&token).unwrap();
        let inner = crate::cwt::strip_cwt_tag(&raw).expect("CWT tag");
        let sign1 = coset::CoseSign1::from_slice(inner).unwrap();
        let claims = crate::cwt::claims_from_cbor(sign1.payload.as_ref().unwrap()).unwrap();
        assert!(claims.cnf.is_none());
    }

    #[tokio::test]
    async fn oidc_authorize_rejects_legacy_jwt_x_auth_token() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
        }
        unsafe {
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
        }
        unsafe {
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }

        let app_state = crate::test_helpers::build_test_app_state().await;
        let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        #[derive(serde::Serialize)]
        struct LegacyClaims {
            sub: String,
            exp: usize,
        }
        let claims = LegacyClaims {
            sub: uuid::Uuid::new_v4().to_string(),
            exp: (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp() as usize,
        };
        let jwt = jsonwebtoken::encode(&header, &claims, &app_state.encoding_key).unwrap();

        let oidc = OidcConfig {
            issuer: "https://identity.arkavo.net".into(),
            id_token_alg: "ES256",
            clients: std::collections::HashMap::new(),
            jwks: vec![test_jwk()],
        };

        let result = crate::oidc::resolve_from_arkavo_jwt(&app_state, &oidc, &jwt).await;
        assert!(result.is_err(), "legacy JWT should be rejected");
    }

    #[tokio::test]
    async fn oidc_authorize_accepts_cwt_x_auth_token() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
        }
        unsafe {
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
        }
        unsafe {
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        // Force the DynamoDB client to a closed local port so the entitlement
        // lookup below fails fast and deterministically (connection refused)
        // instead of depending on real network reachability to AWS.
        unsafe {
            std::env::set_var("AWS_ENDPOINT_URL_DYNAMODB", "http://127.0.0.1:1");
        }

        let app_state = crate::test_helpers::build_test_app_state().await;
        let user_id = uuid::Uuid::new_v4();
        let token = crate::authn::mint_auth_token(&app_state, &user_id, false, None, None)
            .await
            .expect("mint cwt");

        let oidc = OidcConfig {
            issuer: "https://identity.arkavo.net".into(),
            id_token_alg: "ES256",
            clients: std::collections::HashMap::new(),
            jwks: vec![test_jwk()],
        };

        let result = crate::oidc::resolve_from_arkavo_jwt(&app_state, &oidc, &token).await;
        // This test's job is the CWT-vs-JWT discriminator: the token must get
        // past decode + signature verification + sub-parsing before it can
        // even reach the entitlement lookup. The DynamoDB endpoint above is
        // pinned to a closed local port, so the lookup itself always fails
        // deterministically here — a Database error therefore proves the CWT
        // was accepted and the code reached the store; any other outcome
        // means the CWT itself was rejected. The lookup's success path (a
        // real DynamoDB Local backend) is covered by tests/agent_flow.rs.
        match result {
            Ok(_) => {}
            Err(AuthorizeError::Database(_)) => {}
            other => panic!(
                "CWT should be accepted (or fail only at entitlement lookup), got {:?}",
                other
            ),
        }
    }

    #[test]
    fn webauthn_auth_time_only_for_short_lived_auth_cwts() {
        let auth = crate::cwt::ArkavoClaims::auth("https://identity.arkavo.net", "u", 1, None)
            .with_idp("webauthn");
        assert_eq!(webauthn_auth_time(&auth), Some(auth.iat));

        // The ~99-year registration CWT is also aud="arkavo" and idp=webauthn,
        // but its iat is registration time, not a recent assertion.
        let registration =
            crate::cwt::ArkavoClaims::registration("https://identity.arkavo.net", "u", 5148)
                .with_idp("webauthn");
        assert_eq!(webauthn_auth_time(&registration), None);

        // A 1-hour token that is not from the passkey ceremony.
        let other = crate::cwt::ArkavoClaims::auth("https://identity.arkavo.net", "u", 1, None)
            .with_idp("apple");
        assert_eq!(webauthn_auth_time(&other), None);
    }

    #[test]
    fn has_scope_matches_whole_tokens_only() {
        assert!(has_scope("openid agents:delegate", "agents:delegate"));
        assert!(!has_scope("openid agents:delegatex", "agents:delegate"));
        assert!(!has_scope("openid", "agents:delegate"));
    }

    #[tokio::test]
    async fn access_token_carries_scope_and_auth_time() {
        use coset::CborSerializable;
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let token = mint_access_token(
            &app_state,
            "arkavo:00000000-0000-0000-0000-000000000001",
            "arkavo-edge",
            Some(AccessTokenExtras {
                idp: "webauthn".into(),
                scope: Some("openid agents:delegate".into()),
                auth_time: Some(1_790_000_000),
                ..Default::default()
            }),
            None,
        )
        .await
        .unwrap();
        let raw = crate::cwt::decode_from_header(&token).unwrap();
        let sign1 = coset::CoseSign1::from_slice(crate::cwt::strip_cwt_tag(&raw).unwrap()).unwrap();
        let claims = crate::cwt::claims_from_cbor(sign1.payload.as_ref().unwrap()).unwrap();
        assert_eq!(
            claims.custom.scope.as_deref(),
            Some("openid agents:delegate")
        );
        assert_eq!(claims.custom.auth_time, Some(1_790_000_000));
    }

    fn edge_oidc_config() -> Arc<OidcConfig> {
        let mut cfg = (*public_client_oidc_config()).clone();
        cfg.clients.insert(
            "arkavo-edge".into(),
            OidcClient {
                client_id: "arkavo-edge".into(),
                client_secret: None,
                redirect_uris: vec!["http://127.0.0.1:52171/cb".into()],
            },
        );
        Arc::new(cfg)
    }

    fn edge_delegate_query() -> AuthorizeQuery {
        AuthorizeQuery {
            response_type: "code".into(),
            client_id: "arkavo-edge".into(),
            redirect_uri: "http://127.0.0.1:52171/cb".into(),
            scope: Some("openid offline_access agents:delegate".into()),
            state: Some("st".into()),
            nonce: None,
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            code_challenge_method: Some("S256".into()),
            idp: None,
            id_token: None,
            resource: None,
            max_age: None,
        }
    }

    async fn call_authorize(
        app_state: &AppState,
        headers: HeaderMap,
        query: AuthorizeQuery,
        codes: &AuthorizationCodeStore,
    ) -> Response {
        authorize(
            Extension(app_state.clone()),
            Extension(edge_oidc_config()),
            Extension(codes.clone()),
            headers,
            Query(query),
        )
        .await
    }

    fn redirect_error(resp: &Response) -> Option<String> {
        let loc = url::Url::parse(resp.headers()["location"].to_str().unwrap()).unwrap();
        loc.query_pairs()
            .find(|(k, _)| k == "error")
            .map(|(_, v)| v.into_owned())
    }

    fn redirect_error_description(resp: &Response) -> Option<String> {
        let loc = url::Url::parse(resp.headers()["location"].to_str().unwrap()).unwrap();
        loc.query_pairs()
            .find(|(k, _)| k == "error_description")
            .map(|(_, v)| v.into_owned())
    }

    /// Sign-ins that open a refresh session are limited per account; others
    /// are not, and neither is another account.
    #[tokio::test]
    async fn authorize_limits_the_refresh_sessions_of_an_account() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = Arc::new(store);
        let app_state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let codes = AuthorizationCodeStore::new(test_redis());
        let sign_in = async |headers: &HeaderMap, scope: &str| {
            let mut query = edge_delegate_query();
            query.scope = Some(scope.into());
            call_authorize(&app_state, headers.clone(), query, &codes).await
        };
        let mut accounts = Vec::new();
        for _ in 0..2 {
            let name = format!("rs-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let user = store.create_user(&name, "did:key:z6Mkrs").await.unwrap();
            let auth = crate::authn::mint_auth_token(&app_state, &user.user_id, false, None, None)
                .await
                .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert("X-Auth-Token", auth.parse().unwrap());
            accounts.push(headers);
        }
        let redirects = |resp: &Response| resp.headers().contains_key("location");

        for _ in 0..crate::constants::REFRESH_SESSIONS_PER_HOUR {
            assert!(redirects(
                &sign_in(&accounts[0], "openid offline_access").await
            ));
        }
        let refused = sign_in(&accounts[0], "openid offline_access").await;
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        let after: u64 = refused.headers()["retry-after"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((3590..=3600).contains(&after), "{after}");
        assert!(redirects(&sign_in(&accounts[0], "openid").await));
        assert!(redirects(
            &sign_in(&accounts[1], "openid offline_access").await
        ));
    }

    #[tokio::test]
    async fn authorize_refuses_agents_delegate_for_an_unlisted_client() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = Arc::new(store);
        // test_helpers allowlists only "arkavo-edge".
        let app_state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let codes = AuthorizationCodeStore::new(test_redis());

        // An RP that is not on AGENT_DELEGATE_CLIENT_IDS cannot obtain the
        // scope, even over a genuine passkey sign-in: the credential is a
        // real 1-hour auth CWT (so resolve_user succeeds and auth_time is
        // set). Only the allowlist check can produce this refusal.
        let user = store
            .create_user(
                &format!("ul-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6Mkunlisted",
            )
            .await
            .unwrap();
        let auth = crate::authn::mint_auth_token(&app_state, &user.user_id, false, None, None)
            .await
            .unwrap();
        let mut unlisted = public_client_query();
        unlisted.scope = Some("openid agents:delegate".into());
        unlisted.idp = None;
        // build_test_app_state_with_store has no platform audience, so drop
        // `resource` or check_resource answers invalid_target before the
        // scope check.
        unlisted.resource = None;
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Token", auth.parse().unwrap());
        let resp = authorize(
            Extension(app_state.clone()),
            Extension(public_client_oidc_config()),
            Extension(codes.clone()),
            headers,
            Query(unlisted),
        )
        .await;
        assert_eq!(redirect_error(&resp).as_deref(), Some("invalid_scope"));
        assert_eq!(
            redirect_error_description(&resp).as_deref(),
            Some("agents:delegate is not available to this client")
        );
    }

    /// Unlike the unlisted-client case above, this needs no DynamoDB Local
    /// backend: a federated `idp` is refused before `resolve_user` is ever
    /// called, so it must run (not skip) in a plain `cargo test`.
    #[tokio::test]
    async fn authorize_refuses_agents_delegate_through_a_federated_provider() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "test");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        }
        // test_helpers allowlists "arkavo-edge" itself, so only the
        // passkey-only rule can be what refuses this request.
        let app_state = crate::test_helpers::build_test_app_state().await;
        let codes = AuthorizationCodeStore::new(test_redis());

        let mut google = edge_delegate_query();
        google.idp = Some("google".into());
        let resp = call_authorize(&app_state, HeaderMap::new(), google, &codes).await;
        assert_eq!(redirect_error(&resp).as_deref(), Some("invalid_request"));
        assert_eq!(
            redirect_error_description(&resp).as_deref(),
            Some(PASSKEY_ONLY)
        );
    }

    #[tokio::test]
    async fn agents_delegate_code_records_the_passkey_assertion_time() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = Arc::new(store);
        let app_state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let user = store
            .create_user(
                &format!("ad-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6Mkdelegate",
            )
            .await
            .unwrap();
        let codes = AuthorizationCodeStore::new(test_redis());

        // A registration CWT is a WebAuthn token too, but not an assertion.
        let cnf = crate::cwt::cnf_from_ed25519(&[7u8; 32], b"kid");
        let registration =
            crate::authn::mint_registration_token(&app_state, &user.user_id, None, None, cnf)
                .await
                .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Token", registration.parse().unwrap());
        let resp = call_authorize(&app_state, headers, edge_delegate_query(), &codes).await;
        assert_eq!(redirect_error(&resp).as_deref(), Some("invalid_scope"));
        // Nor does it sign anybody in, whatever the scope.
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Token", registration.parse().unwrap());
        let mut plain = edge_delegate_query();
        plain.scope = Some("openid offline_access".into());
        let resp = call_authorize(&app_state, headers, plain, &codes).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // The 1-hour auth CWT from POST /authenticate is.
        let auth = crate::authn::mint_auth_token(&app_state, &user.user_id, false, None, None)
            .await
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Token", auth.parse().unwrap());
        let resp = call_authorize(&app_state, headers, edge_delegate_query(), &codes).await;
        assert_eq!(redirect_error(&resp), None);
        let loc = url::Url::parse(resp.headers()["location"].to_str().unwrap()).unwrap();
        let code = loc
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let record = codes.take(&code).await.unwrap().unwrap();
        let auth_iat = {
            let bytes = crate::cwt::decode_from_header(&auth).unwrap();
            crate::cwt::verify(
                &bytes,
                &app_state.cwt_keys,
                &crate::cwt::VerifyOptions {
                    expected_iss: None,
                    expected_aud: None,
                    now: Utc::now().timestamp(),
                    skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
                },
            )
            .unwrap()
            .iat
        };
        assert_eq!(record.user.auth_time, Some(auth_iat));
    }

    #[tokio::test]
    async fn max_age_forces_a_fresh_passkey_assertion() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = Arc::new(store);
        let app_state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let user = store
            .create_user(
                &format!("ma-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6Mkmaxage",
            )
            .await
            .unwrap();
        let codes = AuthorizationCodeStore::new(test_redis());
        // AuthorizeQuery is not Clone; build one per request.
        let query = || AuthorizeQuery {
            max_age: Some(300),
            ..edge_delegate_query()
        };

        // A still-valid auth CWT from 400 s ago: refused with the same
        // login_required answer as no credential, so the client re-runs the
        // passkey ceremony.
        let mut headers = HeaderMap::new();
        headers.insert(
            "X-Auth-Token",
            crate::test_helpers::auth_cwt_aged(&app_state, user.user_id, 400)
                .parse()
                .unwrap(),
        );
        let resp = call_authorize(&app_state, headers, query(), &codes).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "login_required");

        // Without max_age the same token is accepted (the default is unchanged).
        let mut headers = HeaderMap::new();
        headers.insert(
            "X-Auth-Token",
            crate::test_helpers::auth_cwt_aged(&app_state, user.user_id, 400)
                .parse()
                .unwrap(),
        );
        let resp = call_authorize(&app_state, headers, edge_delegate_query(), &codes).await;
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(redirect_error(&resp), None);

        // A fresh one mints a code, and the exchanged access token's
        // auth_time is within max_age.
        let mut headers = HeaderMap::new();
        headers.insert(
            "X-Auth-Token",
            crate::test_helpers::auth_cwt_aged(&app_state, user.user_id, 10)
                .parse()
                .unwrap(),
        );
        let resp = call_authorize(&app_state, headers, query(), &codes).await;
        assert_eq!(redirect_error(&resp), None);
        let loc = url::Url::parse(resp.headers()["location"].to_str().unwrap()).unwrap();
        let code = loc
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let form = TokenForm {
            grant_type: "authorization_code".into(),
            code: Some(code),
            redirect_uri: Some("http://127.0.0.1:52171/cb".into()),
            client_id: Some("arkavo-edge".into()),
            client_secret: None,
            // RFC 7636 appendix B verifier for the challenge in edge_delegate_query.
            code_verifier: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into()),
            refresh_token: None,
            scope: None,
            resource: None,
        };
        let resp = handle_authorization_code_grant(
            app_state.clone(),
            edge_oidc_config(),
            codes.clone(),
            RefreshTokenStore::new(test_redis()),
            test_patreon_state(),
            HeaderMap::new(),
            form,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let claims = {
            let bytes =
                crate::cwt::decode_from_header(body["access_token"].as_str().unwrap()).unwrap();
            crate::cwt::verify(
                &bytes,
                &app_state.cwt_keys,
                &crate::cwt::VerifyOptions {
                    expected_iss: Some(&app_state.issuer),
                    expected_aud: Some("arkavo-edge"),
                    now: Utc::now().timestamp(),
                    skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
                },
            )
            .unwrap()
        };
        let age = Utc::now().timestamp() - claims.custom.auth_time.unwrap();
        assert!((0..=300).contains(&age), "auth_time is {age} s old");
        assert!(has_scope(
            claims.custom.scope.as_deref().unwrap(),
            "agents:delegate"
        ));

        // max_age cannot be satisfied through Google (no passkey assertion to age).
        let mut google = query();
        google.idp = Some("google".into());
        let resp = call_authorize(&app_state, HeaderMap::new(), google, &codes).await;
        assert_eq!(redirect_error(&resp).as_deref(), Some("invalid_request"));
    }

    /// #91: the derived creator-publishing entitlement rides the code-grant
    /// access token, its id_token and /userinfo, and every refresh — through
    /// the one shared builder — and a suspension removes it at the next
    /// refresh. DynamoDB Local only.
    #[tokio::test]
    async fn publish_entitlement_on_code_grant_userinfo_and_refresh() {
        use crate::publishing_tests::{Fixture, decode, has_publish};
        use base64::Engine;
        let Some(f) = Fixture::new().await else {
            return;
        };
        let publish = crate::constants::ENTITLEMENT_CREATOR_PUBLISH;
        let mut oidc = (*test_oidc_config()).clone();
        oidc.clients.insert(
            "rp".to_string(),
            OidcClient {
                client_id: "rp".to_string(),
                client_secret: Some("rp-secret".to_string()),
                redirect_uris: vec!["https://rp/cb".into()],
            },
        );
        let oidc = Arc::new(oidc);
        let codes = AuthorizationCodeStore::new(test_redis());
        let refresh_store = RefreshTokenStore::new(test_redis());
        codes
            .insert(
                "code-pub".into(),
                AuthorizationCodeRecord {
                    client_id: "rp".into(),
                    redirect_uri: "https://rp/cb".into(),
                    scope: "openid offline_access".into(),
                    nonce: None,
                    code_challenge: None,
                    code_challenge_method: None,
                    user: f
                        .webauthn_user()
                        .with_auth_time(Some(Utc::now().timestamp())),
                    expires_at: Utc::now().timestamp() + 600,
                },
            )
            .await
            .unwrap();
        let form = |grant: &str, code: Option<&str>, refresh: Option<&str>| TokenForm {
            grant_type: grant.into(),
            code: code.map(Into::into),
            redirect_uri: code.map(|_| "https://rp/cb".to_string()),
            client_id: Some("rp".into()),
            client_secret: Some("rp-secret".into()),
            code_verifier: None,
            refresh_token: refresh.map(Into::into),
            scope: None,
            resource: None,
        };
        let id_has_publish = |body: &serde_json::Value| {
            let payload = body["id_token"]
                .as_str()
                .unwrap()
                .split('.')
                .nth(1)
                .unwrap();
            let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap();
            let claims: serde_json::Value = serde_json::from_slice(&json).unwrap();
            claims["arkavo_entitlements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e == publish)
        };
        let json_of = |resp: Response| async move {
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        };

        // Code exchange.
        let body = json_of(
            handle_authorization_code_grant(
                f.state.clone(),
                oidc.clone(),
                codes.clone(),
                refresh_store.clone(),
                f.patreon.clone(),
                HeaderMap::new(),
                form("authorization_code", Some("code-pub"), None),
            )
            .await,
        )
        .await;
        let access = body["access_token"].as_str().unwrap().to_string();
        assert!(has_publish(&decode(&access)), "code-grant access token");
        assert!(id_has_publish(&body), "code-grant id_token");

        // /userinfo reflects the access token it is given.
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {access}").parse().unwrap(),
        );
        let info =
            json_of(userinfo(Extension(f.state.clone()), Extension(oidc.clone()), headers).await)
                .await;
        assert!(
            info["arkavo_entitlements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e == publish),
            "userinfo"
        );

        // Refresh: same shared builder, same answer.
        let rt = body["refresh_token"].as_str().unwrap().to_string();
        let body = json_of(
            handle_refresh_token_grant(
                f.state.clone(),
                oidc.clone(),
                refresh_store.clone(),
                f.patreon.clone(),
                HeaderMap::new(),
                form("refresh_token", None, Some(&rt)),
            )
            .await,
        )
        .await;
        let refreshed = decode(body["access_token"].as_str().unwrap());
        assert!(has_publish(&refreshed), "refreshed access token");
        assert!(id_has_publish(&body), "refreshed id_token");
        // The stored list still precedes it, unchanged.
        assert!(
            refreshed
                .custom
                .arkavo_entitlements
                .as_ref()
                .unwrap()
                .starts_with(&f.stored)
        );

        // Suspended ⇒ the next refresh drops it from both tokens.
        f.suspend().await;
        let rt = body["refresh_token"].as_str().unwrap().to_string();
        let body = json_of(
            handle_refresh_token_grant(
                f.state.clone(),
                oidc.clone(),
                refresh_store.clone(),
                f.patreon.clone(),
                HeaderMap::new(),
                form("refresh_token", None, Some(&rt)),
            )
            .await,
        )
        .await;
        assert!(!has_publish(&decode(
            body["access_token"].as_str().unwrap()
        )));
        assert!(!id_has_publish(&body));
    }
}
