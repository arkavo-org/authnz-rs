//! Bounded session storage and atomic take-once ephemeral challenge/ticket store.
//!
//! `tower-sessions` clones the session `Record` per request and writes it back
//! on handler exit only when `!res.status().is_server_error()`. Storing
//! single-use WebAuthn ceremonies, App Attest challenges/tickets, or OAuth
//! nonces directly inside the `tower-sessions` record therefore breaks
//! single-use semantics under concurrent requests or 5xx responses, and
//! `MemoryStore::default()` grows without bound because nothing evicts expired
//! sessions.
//!
//! This module fixes both:
//! - [`EphemeralStore`]: atomic take-once store backed by Redis (`SET EX` /
//!   `GETDEL` / `SET NX EX`) with a bounded, TTL-enforcing, poison-safe
//!   in-memory fallback that checks local before Redis on `take`/`peek` and
//!   clears both on `delete` (preventing Redis reconnect split-brain).
//! - [`BoundedSessionStore`]: bounded, TTL-evicting `tower_sessions::SessionStore`
//!   replacing `MemoryStore::default()`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use fred::interfaces::{ClientLike, KeysInterface};
use log::warn;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tower_sessions::cookie::time::OffsetDateTime;
use tower_sessions::session::{Id, Record};
use tower_sessions::session_store::{self, SessionStore};

/// Hard cap on in-memory entries for [`EphemeralStore`]'s local fallback.
pub(crate) const MAX_EPHEMERAL_LOCAL_ENTRIES: usize = 16_384;

/// Hard cap on local replay-protection markers held in [`EphemeralStore`] when
/// Redis is offline. Unexpired markers are NEVER evicted; once full, new
/// `mark_consumed_once` calls fail closed.
pub(crate) const MAX_CONSUMED_LOCAL_ENTRIES: usize = 65_536;

/// Hard cap on sessions held in [`BoundedSessionStore`].
pub(crate) const MAX_BOUNDED_SESSIONS: usize = 32_768;

/// Default TTL (seconds) for DeviceCheck / App Attest challenges (non-sliding).
pub(crate) const DEVICE_CHECK_CHALLENGE_TTL_SECONDS: i64 = 300;

/// Default TTL (seconds) for WebAuthn ceremony state (non-sliding).
pub(crate) const WEBAUTHN_CEREMONY_TTL_SECONDS: i64 = 600;

/// The Redis address used when `REDIS_URL` is unset.
pub(crate) const DEFAULT_REDIS_URL: &str = "redis://127.0.0.1:6379";

/// The Redis client configuration from `REDIS_URL` (`value`; `None` when
/// unset). Unset is [`DEFAULT_REDIS_URL`]. A set value that does not parse,
/// an empty one included, is an error, so startup fails rather than talking
/// to some other Redis. The error never contains the value or the parser's
/// detail: the URL may hold a password.
pub(crate) fn redis_config_from_env(
    value: Option<&str>,
) -> Result<fred::types::RedisConfig, String> {
    let url = value.unwrap_or(DEFAULT_REDIS_URL);
    fred::types::RedisConfig::from_url(url)
        .map_err(|_| "REDIS_URL is set but is not a valid Redis URL (value not shown)".to_string())
}

#[derive(Clone)]
struct LocalEntry {
    json: String,
    expires_at: i64,
}

/// Atomic take-once store for single-use challenges, ceremonies, registration
/// tickets, and replay markers.
///
/// Handlers keep only a random opaque handle in the `tower-sessions` cookie and
/// store the actual single-use payload here. `take` consumes the entry
/// immediately (Redis `GETDEL` or `Mutex<HashMap::remove>`), independent of
/// `tower-sessions`' deferred response save.
#[derive(Clone)]
pub struct EphemeralStore {
    redis: fred::clients::RedisClient,
    local: Arc<Mutex<HashMap<String, LocalEntry>>>,
    max_local_entries: usize,
    /// Dedicated replay-marker map when Redis is offline. Isolated from
    /// ceremony entries and never evicts unexpired markers.
    consumed: Arc<Mutex<HashMap<String, i64>>>,
    max_consumed_entries: usize,
    /// See [`Self::requiring_redis`].
    requires_redis: bool,
}

impl std::fmt::Debug for EphemeralStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralStore")
            .field("max_local_entries", &self.max_local_entries)
            .field("max_consumed_entries", &self.max_consumed_entries)
            .finish()
    }
}

impl EphemeralStore {
    pub fn new(redis: fred::clients::RedisClient) -> Self {
        Self::with_capacity(redis, MAX_EPHEMERAL_LOCAL_ENTRIES)
    }

    pub fn with_capacity(redis: fred::clients::RedisClient, max_local_entries: usize) -> Self {
        Self {
            redis,
            local: Arc::new(Mutex::new(HashMap::new())),
            max_local_entries: max_local_entries.max(1),
            consumed: Arc::new(Mutex::new(HashMap::new())),
            max_consumed_entries: MAX_CONSUMED_LOCAL_ENTRIES.min(max_local_entries.max(1) * 4),
            requires_redis: false,
        }
    }

    /// With `true`, [`Self::put_keyed`], [`Self::replace`],
    /// [`Self::peek_either`] and [`Self::take`] are errors while Redis is
    /// offline, and nothing is held in local memory.
    pub(crate) fn requiring_redis(mut self, required: bool) -> Self {
        self.requires_redis = required;
        self
    }

    fn offline(&self, namespace: &str) -> Result<(), String> {
        if self.requires_redis {
            return Err(format!("Redis is offline ({namespace})"));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn with_consumed_capacity(
        redis: fred::clients::RedisClient,
        max_consumed_entries: usize,
    ) -> Self {
        Self {
            redis,
            local: Arc::new(Mutex::new(HashMap::new())),
            max_local_entries: MAX_EPHEMERAL_LOCAL_ENTRIES,
            consumed: Arc::new(Mutex::new(HashMap::new())),
            max_consumed_entries: max_consumed_entries.max(1),
            requires_redis: false,
        }
    }

    /// Local-only store for tests (disconnected Redis client, never dialed).
    pub fn local_only() -> Self {
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        Self::new(redis)
    }

    fn key(namespace: &str, id: &str) -> String {
        format!("authnz:eph:{namespace}:{id}")
    }

    fn random_id() -> Result<String, String> {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).map_err(|e| format!("RNG failure: {e}"))?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    fn lock_local(&self) -> std::sync::MutexGuard<'_, HashMap<String, LocalEntry>> {
        self.local.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_consumed(&self) -> std::sync::MutexGuard<'_, HashMap<String, i64>> {
        self.consumed.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert_local(&self, key: String, json: String, expires_at: i64) {
        let now = Utc::now().timestamp();
        let mut map = self.lock_local();
        map.retain(|_, v| v.expires_at > now);
        if map.len() >= self.max_local_entries && !map.contains_key(&key) {
            // Evict the entry expiring soonest so memory stays bounded.
            if let Some(evict_key) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&evict_key);
            }
        }
        map.insert(key, LocalEntry { json, expires_at });
    }

    /// Store `value` under a fresh random handle with absolute TTL `ttl_secs`.
    pub async fn insert<T: Serialize>(
        &self,
        namespace: &str,
        value: &T,
        ttl_secs: i64,
    ) -> Result<String, String> {
        let id = Self::random_id()?;
        self.put_keyed(namespace, &id, value, ttl_secs).await?;
        Ok(id)
    }

    /// Store `value` under a caller-provided key with absolute TTL `ttl_secs`.
    pub async fn put_keyed<T: Serialize>(
        &self,
        namespace: &str,
        id: &str,
        value: &T,
        ttl_secs: i64,
    ) -> Result<(), String> {
        let now = Utc::now().timestamp();
        let expires_at = now.saturating_add(ttl_secs);
        let wrapper = StoredEnvelope {
            expires_at,
            payload: value,
        };
        let json = serde_json::to_string(&wrapper).map_err(|e| format!("serialize failed: {e}"))?;
        let key = Self::key(namespace, id);
        let redis_ttl = ttl_secs.max(1);

        if self.redis.is_connected() {
            // Fail closed on ambiguous Redis SET errors: writing a local copy
            // after an attempted Redis write could leave the single-use item in
            // both stores and permit double-redemption.
            self.redis
                .set::<(), _, _>(
                    &key,
                    json,
                    Some(fred::types::Expiration::EX(redis_ttl)),
                    None,
                    false,
                )
                .await
                .map_err(|e| format!("Redis SET failed ({namespace}): {e}"))?;
            self.lock_local().remove(&key);
            return Ok(());
        }
        self.offline(namespace)?;
        self.insert_local(key, json, expires_at);
        Ok(())
    }

    /// What [`Self::put_keyed`] does while Redis is offline.
    #[cfg(test)]
    pub(crate) fn hold_locally<T: Serialize>(&self, namespace: &str, id: &str, value: &T) {
        let expires_at = Utc::now().timestamp() + 60;
        let envelope = StoredEnvelope {
            expires_at,
            payload: value,
        };
        let json = serde_json::to_string(&envelope).unwrap();
        self.insert_local(Self::key(namespace, id), json, expires_at);
    }

    /// Overwrite `id`, in the store that holds it, only while it is present:
    /// `false` when it is not, so a value deleted meanwhile is never brought
    /// back.
    pub async fn replace<T: Serialize>(
        &self,
        namespace: &str,
        id: &str,
        value: &T,
        ttl_secs: i64,
    ) -> Result<bool, String> {
        let now = Utc::now().timestamp();
        let expires_at = now.saturating_add(ttl_secs);
        let json = serde_json::to_string(&StoredEnvelope {
            expires_at,
            payload: value,
        })
        .map_err(|e| format!("serialize failed: {e}"))?;
        let key = Self::key(namespace, id);

        if let Some(held) = self.lock_local().get_mut(&key)
            && held.expires_at >= now
        {
            *held = LocalEntry { json, expires_at };
            return Ok(true);
        }
        if !self.redis.is_connected() {
            self.offline(namespace)?;
            return Ok(false);
        }
        let written: Option<String> = self
            .redis
            .set(
                &key,
                json,
                Some(fred::types::Expiration::EX(ttl_secs.max(1))),
                Some(fred::types::SetOptions::XX),
                false,
            )
            .await
            .map_err(|e| format!("Redis SET XX failed ({namespace}): {e}"))?;
        Ok(written.is_some())
    }

    /// Read `id` without consuming it. Returns `None` if absent or expired.
    pub async fn peek<T: DeserializeOwned>(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<T>, String> {
        let key = Self::key(namespace, id);
        let now = Utc::now().timestamp();

        if self.redis.is_connected() {
            let val: Option<String> = self
                .redis
                .get(&key)
                .await
                .map_err(|e| format!("Redis GET failed: {e}"))?;
            if let Some(json) = val {
                let env: OwnedEnvelope<T> =
                    serde_json::from_str(&json).map_err(|e| format!("deserialize failed: {e}"))?;
                return Ok((env.expires_at >= now).then_some(env.payload));
            }
            return Ok(None);
        }

        let mut map = self.lock_local();
        if let Some(entry) = map.get(&key) {
            if entry.expires_at < now {
                map.remove(&key);
                return Ok(None);
            }
            let env: OwnedEnvelope<T> =
                serde_json::from_str(&entry.json).map_err(|e| format!("deserialize failed: {e}"))?;
            return Ok((env.expires_at >= now).then_some(env.payload));
        }
        Ok(None)
    }

    /// Read `id` from the local fallback, then from Redis when connected.
    /// [`Self::peek`] reads only the store in use now, so it misses an item
    /// written to the other one before Redis connected or reconnected. For a
    /// marker whose absence is acted on (`authn`'s pending registration).
    pub async fn peek_either<T: DeserializeOwned>(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<T>, String> {
        let key = Self::key(namespace, id);
        let now = Utc::now().timestamp();
        let local = self
            .lock_local()
            .get(&key)
            .filter(|entry| entry.expires_at >= now)
            .map(|entry| entry.json.clone());
        if let Some(json) = local {
            let env: OwnedEnvelope<T> =
                serde_json::from_str(&json).map_err(|e| format!("deserialize failed: {e}"))?;
            return Ok(Some(env.payload));
        }
        if !self.redis.is_connected() {
            self.offline(namespace)?;
            return Ok(None);
        }
        let val: Option<String> = self
            .redis
            .get(&key)
            .await
            .map_err(|e| format!("Redis GET failed: {e}"))?;
        match val {
            Some(json) => {
                let env: OwnedEnvelope<T> =
                    serde_json::from_str(&json).map_err(|e| format!("deserialize failed: {e}"))?;
                Ok((env.expires_at >= now).then_some(env.payload))
            }
            None => Ok(None),
        }
    }

    /// Atomically fetch and delete `id`. Exactly one concurrent caller wins.
    /// Returns `None` if absent or expired.
    pub async fn take<T: DeserializeOwned>(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<T>, String> {
        let key = Self::key(namespace, id);
        let now = Utc::now().timestamp();
        // An item is in one store only, the one in use when it was put, so
        // whichever holds it redeems it once: the map under its lock, Redis
        // by GETDEL.
        let local = self.lock_local().remove(&key).map(|entry| entry.json);
        let found = match local {
            Some(json) => Some(json),
            None if self.redis.is_connected() => self
                .redis
                .getdel::<Option<String>, _>(&key)
                .await
                .map_err(|e| format!("Redis GETDEL failed: {e}"))?,
            None => {
                self.offline(namespace)?;
                None
            }
        };
        let Some(json) = found else { return Ok(None) };
        let env: OwnedEnvelope<T> =
            serde_json::from_str(&json).map_err(|e| format!("deserialize failed: {e}"))?;
        Ok((env.expires_at >= now).then_some(env.payload))
    }

    /// Delete `id` from both local fallback and Redis (best-effort on Redis).
    pub async fn delete(&self, namespace: &str, id: &str) {
        let key = Self::key(namespace, id);
        self.lock_local().remove(&key);
        if self.redis.is_connected() {
            let _: Result<(), _> = self.redis.del(&key).await;
        }
    }

    /// Record `id` as consumed for `ttl_secs`. Returns `Ok(true)` the first
    /// time `id` is seen (and marks it consumed); returns `Ok(false)` on any
    /// replay within `ttl_secs`.
    pub async fn mark_consumed_once(
        &self,
        namespace: &str,
        id: &str,
        ttl_secs: i64,
    ) -> Result<bool, String> {
        let key = Self::key(namespace, id);
        let now = Utc::now().timestamp();
        let ttl = ttl_secs.max(1);
        let expires_at = now.saturating_add(ttl);

        // If already marked locally (e.g. recorded while Redis was offline),
        // refuse replay immediately.
        {
            let mut map = self.lock_consumed();
            map.retain(|_, exp| *exp > now);
            if map.contains_key(&key) {
                return Ok(false);
            }
        }

        if self.redis.is_connected() {
            // Fail closed on Redis errors: never fall back to local after an
            // ambiguous SET NX.
            let res: Option<String> = self
                .redis
                .set(
                    &key,
                    "1",
                    Some(fred::types::Expiration::EX(ttl)),
                    Some(fred::types::SetOptions::NX),
                    false,
                )
                .await
                .map_err(|e| format!("Redis SET NX failed ({namespace}): {e}"))?;
            // Mirror the replay marker locally so a subsequent Redis
            // disconnect cannot let an already-consumed token be replayed
            // against this process.
            let mut map = self.lock_consumed();
            map.retain(|_, exp| *exp > now);
            if map.len() < self.max_consumed_entries {
                map.insert(key, expires_at);
            }
            return Ok(res.is_some());
        }

        let mut map = self.lock_consumed();
        map.retain(|_, exp| *exp > now);
        if map.contains_key(&key) {
            return Ok(false);
        }
        // Never evict an unexpired replay marker: fail closed if full.
        if map.len() >= self.max_consumed_entries {
            warn!("EphemeralStore replay cache full ({namespace}); failing closed");
            return Err("replay protection cache at capacity".into());
        }
        map.insert(key, expires_at);
        Ok(true)
    }
}

#[derive(Serialize)]
struct StoredEnvelope<'a, T: Serialize> {
    expires_at: i64,
    payload: &'a T,
}

#[derive(serde::Deserialize)]
struct OwnedEnvelope<T> {
    expires_at: i64,
    payload: T,
}

/// Bounded, TTL-evicting in-memory `tower_sessions::SessionStore`.
///
/// Replaces `tower_sessions::MemoryStore::default()`, which has neither a size
/// cap nor expiry eviction.
#[derive(Clone, Debug)]
pub struct BoundedSessionStore {
    records: Arc<Mutex<HashMap<Id, Record>>>,
    max_entries: usize,
}

impl Default for BoundedSessionStore {
    fn default() -> Self {
        Self::new(MAX_BOUNDED_SESSIONS)
    }
}

impl BoundedSessionStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            records: Arc::new(Mutex::new(HashMap::new())),
            max_entries: max_entries.max(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Id, Record>> {
        self.records.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Purge expired sessions. Called on writes and may also be driven by a
    /// periodic background task.
    pub fn purge_expired(&self) -> usize {
        let now = OffsetDateTime::now_utc();
        let mut map = self.lock();
        let before = map.len();
        map.retain(|_, record| record.expiry_date > now);
        before - map.len()
    }

    fn insert_bounded(map: &mut HashMap<Id, Record>, max_entries: usize, record: Record) {
        let now = OffsetDateTime::now_utc();
        map.retain(|_, r| r.expiry_date > now);
        if map.len() >= max_entries
            && !map.contains_key(&record.id)
            && let Some(evict_id) = map
                .iter()
                .min_by_key(|(_, r)| r.expiry_date)
                .map(|(k, _)| *k)
        {
            map.remove(&evict_id);
        }
        map.insert(record.id, record);
    }
}

impl SessionStore for BoundedSessionStore {
    fn create<'life0, 'life1, 'async_trait>(
        &'life0 self,
        record: &'life1 mut Record,
    ) -> Pin<Box<dyn Future<Output = session_store::Result<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let mut map = self.lock();
            while map.contains_key(&record.id) {
                record.id = Id::default();
            }
            Self::insert_bounded(&mut map, self.max_entries, record.clone());
            Ok(())
        })
    }

    fn save<'life0, 'life1, 'async_trait>(
        &'life0 self,
        record: &'life1 Record,
    ) -> Pin<Box<dyn Future<Output = session_store::Result<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let mut map = self.lock();
            Self::insert_bounded(&mut map, self.max_entries, record.clone());
            Ok(())
        })
    }

    fn load<'life0, 'life1, 'async_trait>(
        &'life0 self,
        session_id: &'life1 Id,
    ) -> Pin<Box<dyn Future<Output = session_store::Result<Option<Record>>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let now = OffsetDateTime::now_utc();
            let mut map = self.lock();
            match map.get(session_id) {
                Some(record) if record.expiry_date > now => Ok(Some(record.clone())),
                Some(_) => {
                    map.remove(session_id);
                    Ok(None)
                }
                None => Ok(None),
            }
        })
    }

    fn delete<'life0, 'life1, 'async_trait>(
        &'life0 self,
        session_id: &'life1 Id,
    ) -> Pin<Box<dyn Future<Output = session_store::Result<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.lock().remove(session_id);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_url_unset_is_the_local_default() {
        let config = redis_config_from_env(None).unwrap();
        let default = fred::types::RedisConfig::from_url(DEFAULT_REDIS_URL).unwrap();
        assert_eq!(config.server, default.server);
        assert!(config.password.is_none());
    }

    #[test]
    fn redis_url_with_an_acl_user_parses() {
        let config =
            redis_config_from_env(Some("redis://authnz:Zq9xK2pL7vR4@127.0.0.1:6380")).unwrap();
        assert_eq!(config.username.as_deref(), Some("authnz"));
        assert_eq!(config.password.as_deref(), Some("Zq9xK2pL7vR4"));
        let fred::types::ServerConfig::Centralized { server } = &config.server else {
            panic!("expected one server");
        };
        assert_eq!(server.port, 6380);
    }

    #[test]
    fn an_unparseable_redis_url_fails_without_showing_it() {
        for bad in [
            "",
            "not a url",
            "redis://user:Secret-Pw-123@127.0.0.1:notaport",
            "redis://user:Secret-Pw-123@:x",
        ] {
            let err = redis_config_from_env(Some(bad)).expect_err(bad);
            assert!(!err.contains("Secret-Pw-123"), "{err}");
            assert!(bad.is_empty() || !err.contains(bad), "{err}");
        }
    }

    #[tokio::test]
    async fn take_is_strictly_single_use() {
        let store = EphemeralStore::local_only();
        let id = store.insert("test", &"secret-value", 60).await.unwrap();
        let first: Option<String> = store.take("test", &id).await.unwrap();
        let second: Option<String> = store.take("test", &id).await.unwrap();
        assert_eq!(first.as_deref(), Some("secret-value"));
        assert_eq!(second, None);
    }

    #[tokio::test]
    async fn expired_entries_are_rejected_on_peek_and_take() {
        let store = EphemeralStore::local_only();
        let id = store.insert("test", &"expired", -5).await.unwrap();
        assert_eq!(store.peek::<String>("test", &id).await.unwrap(), None);
        let id2 = store.insert("test", &"expired", -5).await.unwrap();
        assert_eq!(store.take::<String>("test", &id2).await.unwrap(), None);
    }

    #[tokio::test]
    async fn local_store_enforces_capacity_cap() {
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let store = EphemeralStore::with_capacity(redis, 4);
        for i in 0..10 {
            store.insert("cap", &i, 60).await.unwrap();
        }
        assert!(store.lock_local().len() <= 4);
    }

    #[tokio::test]
    async fn mark_consumed_once_blocks_replays() {
        let store = EphemeralStore::local_only();
        assert!(store.mark_consumed_once("replay", "tok1", 60).await.unwrap());
        assert!(!store.mark_consumed_once("replay", "tok1", 60).await.unwrap());
        assert!(store.mark_consumed_once("replay", "tok2", 60).await.unwrap());
    }

    #[tokio::test]
    async fn replay_markers_never_evict_unexpired_entries_when_full() {
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let store = EphemeralStore::with_consumed_capacity(redis, 2);
        assert!(store.mark_consumed_once("replay", "a", 60).await.unwrap());
        assert!(store.mark_consumed_once("replay", "b", 60).await.unwrap());
        // Full of unexpired markers: fail closed instead of evicting "a".
        assert!(store.mark_consumed_once("replay", "c", 60).await.is_err());
        // Original marker is still intact and blocks replay.
        assert!(!store.mark_consumed_once("replay", "a", 60).await.unwrap());
    }

    #[tokio::test]
    async fn bounded_session_store_evicts_expired_and_caps_size() {
        let store = BoundedSessionStore::new(3);
        let future = OffsetDateTime::now_utc() + tower_sessions::cookie::time::Duration::seconds(60);
        let past = OffsetDateTime::now_utc() - tower_sessions::cookie::time::Duration::seconds(10);

        let expired = Record {
            id: Id::default(),
            data: Default::default(),
            expiry_date: past,
        };
        store.save(&expired).await.unwrap();
        assert!(store.load(&expired.id).await.unwrap().is_none());

        for _ in 0..6 {
            let rec = Record {
                id: Id::default(),
                data: Default::default(),
                expiry_date: future,
            };
            store.save(&rec).await.unwrap();
        }
        assert!(store.lock().len() <= 3);
    }
}
