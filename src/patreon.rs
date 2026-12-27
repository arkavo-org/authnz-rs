// `Key::<Aes256Gcm>::from_slice` is the documented constructor on the
// aes-gcm 0.10.x release line but fires a transitive deprecation warning
// from generic-array 0.x. Tracked upstream; until aes-gcm rolls forward to
// generic-array 1.x we suppress at the module level instead of polluting
// each call site.
#![allow(deprecated)]

//! Patreon identity linking + membership materialization.
//!
//! This module mirrors the [`apple_signin`](crate::apple_signin) linking
//! pattern for Patreon as an upstream identity / entitlement source. Unlike
//! Apple, Patreon does not issue an id_token; it uses OAuth2 authorization
//! code flow. The end result is the same shape: the verified Patreon
//! identifier is bound to an arkavo user in the `identity_links` table
//! (per the Apple linking contract — minimum-PII, one-Patreon-account-to-one
//! arkavo-user enforced by a conditional put).
//!
//! # Architecture
//!
//! - **Linking** (`POST /oauth/patreon/link`): auth-required handler that
//!   accepts an OAuth `code` returned from `www.patreon.com/oauth2/authorize`,
//!   exchanges it for Patreon access/refresh tokens server-side, fetches
//!   `/api/oauth2/v2/identity` to discover the Patreon user id (and, for
//!   creators, their campaign id), then persists two rows:
//!
//!   1. `identity_links`: `patreon#<patreon_user_id> → arkavo_user_id`
//!      conditional put — provides per-Patreon-account uniqueness and an
//!      audit-traceable join key. Same shape as Apple linking.
//!   2. `patreon_tokens`: the encrypted access + refresh tokens keyed by
//!      arkavo `user_id`, plus the discovered `patreon_user_id` and (creator
//!      only) `campaign_id`.
//!
//! - **Unlinking** (`DELETE /oauth/patreon/link`, #97): removes both rows
//!   (and a creator's `patreon-campaign#<cid>` row), the `patreon_tokens`
//!   row last, since it is the only pointer to the others. A relink to a
//!   different Patreon account releases the replaced link's rows the same
//!   way before it writes the new token row.
//!
//! - **Token sealing**: KMS envelope encryption. Tokens are AES-256-GCM
//!   encrypted under a fresh per-row 256-bit DEK; the DEK itself is wrapped
//!   by an operator-configured KMS key. This means a DynamoDB compromise
//!   alone is insufficient to recover the Patreon tokens — an attacker also
//!   needs `kms:Decrypt` permission on the key.
//!
//! - **Membership materialization**: there is no separate
//!   `/entitlements/...` endpoint surface. Patreon membership and tier
//!   claims are emitted *only* inside the OIDC access_token CWT, via
//!   [`materialize_for_user`]. The materialization is cached in Redis (with
//!   a fallback in-memory map) for [`crate::constants::PATREON_CACHE_TTL_SECONDS`]
//!   so we don't hammer Patreon on every token mint; the cached snapshot
//!   carries `verified_at` / `cache_expires_at` so RPs can detect stale data.
//!
//! # Failure posture
//!
//! Fail-closed for membership: when Patreon is unreachable, the linked-user
//! lookup fails, or the cached snapshot is past `cache_expires_at`, the
//! mint path omits the `arkavo_patreon` claim entirely. Downstream KAS /
//! policy enforcers must treat absence of the claim as "no entitlement",
//! per the architecture statement "Patreon proves membership."
//!
//! # No new endpoint surface beyond linking
//!
//! The deliberate design constraint here is that the *only* new external
//! endpoints are `POST /oauth/patreon/link` (mirroring `POST
//! /oauth/apple/link`) and its `DELETE`.
//! Status, entitlement, and membership-check endpoints are intentionally
//! omitted — relying parties read everything they need from the
//! access_token CWT.

use crate::AppState;
use crate::constants::{
    PATREON_CACHE_TTL_SECONDS, PATREON_CAMPAIGN_MEMBERS_URL_TEMPLATE, PATREON_CAMPAIGNS_SCOPE,
    PATREON_CAMPAIGNS_URL, PATREON_FAILURE_CACHE_TTL_SECONDS, PATREON_IDENTITY_URL,
    PATREON_MATERIALIZE_DEADLINE_SECONDS, PATREON_MEMBERSHIPS_SCOPE, PATREON_TOKEN_URL,
    PATREON_UNLINKED_CACHE_TTL_SECONDS,
};
use crate::cwt::{ArkavoPatreon, ArkavoPatreonMembership, OwnedCampaignTiers, OwnedTier};
use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use aws_sdk_kms::primitives::Blob;
use axum::Json;
use axum::extract::Extension;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use fred::interfaces::{ClientLike, KeysInterface};
use log::{debug, error, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use uuid::Uuid;

/// One registered Patreon OAuth client (Patreon issues one client per app,
/// so multi-app deployments carry several).
#[derive(Debug, Clone)]
pub struct PatreonClient {
    pub client_id: String,
    pub client_secret: String,
    /// Allow-list of permitted redirect URIs for *this* client. Must contain
    /// whatever the app used at `https://www.patreon.com/oauth2/authorize`.
    pub redirect_uris: Vec<String>,
}

/// Patreon OAuth configuration. Loaded once at startup from env vars.
///
/// Empty/missing config disables every Patreon code path silently — link
/// handler returns 503, membership materialization is skipped. This lets
/// non-Patreon deployments run without forcing operators to set Patreon
/// credentials.
///
/// Two env forms, combinable (mirrors the `OIDC_CLIENT_<TAG>_*` pattern):
///
/// ```text
///   # Legacy single client:
///   PATREON_CLIENT_ID / PATREON_CLIENT_SECRET / PATREON_REDIRECT_URIS
///
///   # Tagged clients (one Patreon client per app):
///   PATREON_CLIENT_<TAG>_ID            = the Patreon client id
///   PATREON_CLIENT_<TAG>_SECRET        = the Patreon client secret
///   PATREON_CLIENT_<TAG>_REDIRECT_URIS = comma-separated redirect URIs
/// ```
///
/// The link request's `redirect_uri` selects which client's credentials are
/// used for the code exchange, so a redirect URI may belong to only one
/// client. Any malformed tag, duplicate client_id, or redirect URI claimed
/// by two clients disables Patreon entirely (loud warn, fail-closed) rather
/// than guessing which credentials to use.
#[derive(Debug, Clone)]
pub struct PatreonOAuthConfig {
    pub clients: Vec<PatreonClient>,
}

impl PatreonOAuthConfig {
    pub fn from_env() -> Option<Self> {
        Self::from_env_vars(env::vars())
    }

    /// Parse from a `(key, value)` iterator (testable without process env).
    fn from_env_vars<I>(vars: I) -> Option<Self>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let env_map: std::collections::HashMap<String, String> =
            vars.into_iter().filter(|(_, v)| !v.is_empty()).collect();
        let mut clients: Vec<PatreonClient> = Vec::new();

        // Legacy untagged trio. (`PATREON_CLIENT_ID` cannot collide with the
        // tag scan below: its post-prefix remainder `ID` has no `_ID` suffix.)
        if let Some(client_id) = env_map.get("PATREON_CLIENT_ID") {
            let Some(client_secret) = env_map.get("PATREON_CLIENT_SECRET") else {
                warn!(
                    "PATREON_CLIENT_ID is set but PATREON_CLIENT_SECRET is missing — Patreon disabled"
                );
                return None;
            };
            let redirect_uris = split_uris(env_map.get("PATREON_REDIRECT_URIS"));
            if redirect_uris.is_empty() {
                warn!(
                    "PATREON_CLIENT_ID is set but PATREON_REDIRECT_URIS is empty — \
                     /oauth/patreon/link would reject all callbacks; Patreon disabled"
                );
                return None;
            }
            clients.push(PatreonClient {
                client_id: client_id.clone(),
                client_secret: client_secret.clone(),
                redirect_uris,
            });
        }

        // Tagged clients: PATREON_CLIENT_<TAG>_ID anchors each registration.
        let mut tags: Vec<String> = env_map
            .keys()
            .filter_map(|k| {
                k.strip_prefix("PATREON_CLIENT_")
                    .and_then(|rest| rest.strip_suffix("_ID"))
                    .filter(|tag| !tag.is_empty())
                    .map(|s| s.to_string())
            })
            .collect();
        tags.sort(); // deterministic order regardless of env iteration
        for tag in tags {
            let client_id = env_map[&format!("PATREON_CLIENT_{}_ID", tag)].clone();
            let Some(client_secret) = env_map
                .get(&format!("PATREON_CLIENT_{}_SECRET", tag))
                .cloned()
            else {
                warn!(
                    "PATREON_CLIENT_{}_ID is set but PATREON_CLIENT_{}_SECRET is missing — Patreon disabled",
                    tag, tag
                );
                return None;
            };
            let redirect_uris =
                split_uris(env_map.get(&format!("PATREON_CLIENT_{}_REDIRECT_URIS", tag)));
            if redirect_uris.is_empty() {
                warn!(
                    "PATREON_CLIENT_{}_ID is set but PATREON_CLIENT_{}_REDIRECT_URIS is empty — Patreon disabled",
                    tag, tag
                );
                return None;
            }
            clients.push(PatreonClient {
                client_id,
                client_secret,
                redirect_uris,
            });
        }

        if clients.is_empty() {
            return None;
        }

        // Reject ambiguity rather than guessing: duplicate client_ids and
        // redirect URIs shared across clients both make credential selection
        // ill-defined.
        let mut seen_ids = std::collections::HashSet::new();
        let mut seen_uris = std::collections::HashSet::new();
        for c in &clients {
            if !seen_ids.insert(c.client_id.clone()) {
                warn!(
                    "Duplicate Patreon client_id configured under multiple tags — Patreon disabled"
                );
                return None;
            }
            for u in &c.redirect_uris {
                if !seen_uris.insert(u.clone()) {
                    warn!(
                        "Patreon redirect URI {} is claimed by more than one client — Patreon disabled",
                        u
                    );
                    return None;
                }
            }
        }

        Some(Self { clients })
    }

    /// The client registered for this redirect URI, if any. Used by the link
    /// endpoint to pick which credentials perform the code exchange.
    pub fn client_for_redirect(&self, redirect_uri: &str) -> Option<&PatreonClient> {
        self.clients
            .iter()
            .find(|c| c.redirect_uris.iter().any(|u| u == redirect_uri))
    }

    /// The client that issued a stored token bundle (refresh needs the same
    /// client's secret). Rows written before multi-client support carry no
    /// client_id; tolerate that only while a single client is configured.
    pub fn client_by_id(&self, client_id: &str) -> Option<&PatreonClient> {
        if client_id.is_empty() && self.clients.len() == 1 {
            return self.clients.first();
        }
        self.clients.iter().find(|c| c.client_id == client_id)
    }
}

fn split_uris(raw: Option<&String>) -> Vec<String> {
    raw.map(|raw| {
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

/// KMS envelope sealer for Patreon access/refresh tokens.
///
/// `Kms` is the production variant. In tests we substitute a plaintext sealer
/// that still produces valid-shape `wrapped_dek` / `nonce` / `ct` bytes so
/// the surrounding DynamoDB CRUD can be exercised without a real KMS call.
#[derive(Clone)]
pub enum TokenSealer {
    Kms {
        client: aws_sdk_kms::Client,
        key_id: String,
    },
    #[cfg(test)]
    Plaintext, // ONLY for tests; stores DEK alongside ciphertext, no wrapping.
}

impl std::fmt::Debug for TokenSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kms { key_id, .. } => f.debug_struct("Kms").field("key_id", key_id).finish(),
            #[cfg(test)]
            Self::Plaintext => write!(f, "Plaintext"),
        }
    }
}

/// One sealed plaintext: (wrapped DEK, nonce, ciphertext).
#[derive(Debug, Clone)]
pub struct SealedToken {
    pub wrapped_dek: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl TokenSealer {
    /// Seal a single plaintext token without caller-specific AAD/context (tests).
    #[cfg(test)]
    pub async fn seal(&self, plaintext: &[u8]) -> Result<SealedToken, PatreonError> {
        self.seal_with_context(plaintext, b"", &[]).await
    }

    /// Seal a single plaintext token bound to AES-GCM `aad` and KMS
    /// `encryption_context` (preventing cross-user/cross-table ciphertext
    /// transplant).
    pub async fn seal_with_context(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        context: &[(&str, &str)],
    ) -> Result<SealedToken, PatreonError> {
        let (first, _) = self
            .seal_pair_with_context(plaintext, aad, None, context)
            .await?;
        Ok(first)
    }

    /// Seal one or two plaintexts under ONE freshly generated 256-bit DEK
    /// with distinct GCM nonces and per-plaintext AAD, wrapping the DEK with
    /// KMS **once** (with `encryption_context`) and zeroizing the DEK before
    /// returning. Eliminates the second KMS decrypt round-trip.
    pub async fn seal_pair_with_context(
        &self,
        first: &[u8],
        first_aad: &[u8],
        second: Option<(&[u8], &[u8])>,
        context: &[(&str, &str)],
    ) -> Result<(SealedToken, Option<SealedToken>), PatreonError> {
        use aes_gcm::aead::Payload;
        use aes_gcm::aead::rand_core::RngCore;

        let mut dek = [0u8; 32];
        match self {
            TokenSealer::Kms { .. } => OsRng.fill_bytes(&mut dek),
            #[cfg(test)]
            TokenSealer::Plaintext => {
                // Deterministic zero key for unit tests so wrapped_dek can be
                // opened without KMS.
            }
        }

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&dek));
        let nonce1 = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct1 = cipher
            .encrypt(
                &nonce1,
                Payload {
                    msg: first,
                    aad: first_aad,
                },
            )
            .map_err(|_| PatreonError::Crypto("AES-256-GCM encrypt failed".into()))?;

        let second_encrypted = match second {
            Some((pt2, aad2)) => {
                let nonce2 = Aes256Gcm::generate_nonce(&mut OsRng);
                let ct2 = cipher
                    .encrypt(
                        &nonce2,
                        Payload {
                            msg: pt2,
                            aad: aad2,
                        },
                    )
                    .map_err(|_| PatreonError::Crypto("AES-256-GCM encrypt failed".into()))?;
                Some((nonce2.to_vec(), ct2))
            }
            None => None,
        };

        let wrapped_dek = match self {
            TokenSealer::Kms { client, key_id } => {
                let mut req = client
                    .encrypt()
                    .key_id(key_id)
                    .plaintext(Blob::new(dek.to_vec()));
                for (k, v) in context {
                    req = req.encryption_context(*k, *v);
                }
                let wrap_resp = req
                    .send()
                    .await
                    .map_err(|e| PatreonError::Kms(format!("Encrypt: {}", e)))?;
                wrap_resp
                    .ciphertext_blob
                    .ok_or_else(|| PatreonError::Kms("missing ciphertext_blob".into()))?
                    .into_inner()
            }
            #[cfg(test)]
            TokenSealer::Plaintext => dek.to_vec(),
        };

        // Zeroize DEK eagerly.
        for b in dek.iter_mut() {
            *b = 0;
        }

        let first_sealed = SealedToken {
            wrapped_dek: wrapped_dek.clone(),
            nonce: nonce1.to_vec(),
            ciphertext: ct1,
        };
        let second_sealed = second_encrypted.map(|(nonce, ciphertext)| SealedToken {
            wrapped_dek,
            nonce,
            ciphertext,
        });
        Ok((first_sealed, second_sealed))
    }

    #[cfg(test)]
    pub async fn open(&self, sealed: &SealedToken) -> Result<Vec<u8>, PatreonError> {
        self.open_with_context(sealed, b"", &[]).await
    }

    /// Open a sealed token, pinning `key_id` and `encryption_context` on KMS
    /// decrypt and verifying AES-GCM `aad`.
    ///
    /// Backward compatibility: pre-0.42.1 rows were sealed with empty AES-GCM
    /// AAD and no KMS `EncryptionContext`. When contextual decrypt fails and
    /// `aad`/`context` are non-empty, fall back once to legacy decrypt (empty
    /// AAD, no KMS `EncryptionContext`, still pinning `key_id` so only the
    /// configured KMS key can unwrap). New contextual ciphertexts cannot be
    /// opened by the legacy path because both KMS and AES-256-GCM authenticate
    /// the original context/AAD.
    pub async fn open_with_context(
        &self,
        sealed: &SealedToken,
        aad: &[u8],
        context: &[(&str, &str)],
    ) -> Result<Vec<u8>, PatreonError> {
        match self.open_once(sealed, aad, context).await {
            Ok(plain) => Ok(plain),
            Err(primary_err) if !aad.is_empty() || !context.is_empty() => {
                match self.open_once(sealed, b"", &[]).await {
                    Ok(plain) => {
                        info!("Opened legacy pre-0.42.1 sealed token via empty-context fallback");
                        Ok(plain)
                    }
                    Err(_) => Err(primary_err),
                }
            }
            Err(err) => Err(err),
        }
    }

    async fn open_once(
        &self,
        sealed: &SealedToken,
        aad: &[u8],
        context: &[(&str, &str)],
    ) -> Result<Vec<u8>, PatreonError> {
        use aes_gcm::aead::Payload;

        let mut dek = match self {
            TokenSealer::Kms { client, key_id } => {
                let mut req = client
                    .decrypt()
                    .key_id(key_id)
                    .ciphertext_blob(Blob::new(sealed.wrapped_dek.clone()));
                for (k, v) in context {
                    req = req.encryption_context(*k, *v);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| PatreonError::Kms(format!("Decrypt: {}", e)))?;
                let bytes = resp
                    .plaintext
                    .ok_or_else(|| PatreonError::Kms("missing plaintext".into()))?
                    .into_inner();
                if bytes.len() != 32 {
                    return Err(PatreonError::Crypto(format!(
                        "DEK length {} != 32",
                        bytes.len()
                    )));
                }
                let mut dek = [0u8; 32];
                dek.copy_from_slice(&bytes);
                dek
            }
            #[cfg(test)]
            TokenSealer::Plaintext => {
                if sealed.wrapped_dek.len() != 32 {
                    return Err(PatreonError::Crypto("test DEK len".into()));
                }
                let mut dek = [0u8; 32];
                dek.copy_from_slice(&sealed.wrapped_dek);
                dek
            }
        };
        if sealed.nonce.len() != 12 {
            for b in dek.iter_mut() {
                *b = 0;
            }
            return Err(PatreonError::Crypto("nonce length != 12".into()));
        }
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&dek));
        let nonce = Nonce::from_slice(&sealed.nonce);
        let result = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: sealed.ciphertext.as_slice(),
                    aad,
                },
            )
            .map_err(|_| PatreonError::Crypto("AES-256-GCM decrypt failed".into()));
        for b in dek.iter_mut() {
            *b = 0;
        }
        result
    }
}

fn patreon_aad(user_id: &Uuid, kind: &str) -> Vec<u8> {
    format!("patreon:{user_id}:{kind}").into_bytes()
}

async fn seal_patreon_pair(
    sealer: &TokenSealer,
    user_id: &Uuid,
    access: &[u8],
    refresh: &[u8],
) -> Result<(SealedToken, SealedToken), PatreonError> {
    let uid = user_id.to_string();
    let ctx = [("purpose", "patreon_tokens"), ("user_id", uid.as_str())];
    let access_aad = patreon_aad(user_id, "access");
    let refresh_aad = patreon_aad(user_id, "refresh");
    let (a, r) = sealer
        .seal_pair_with_context(access, &access_aad, Some((refresh, &refresh_aad)), &ctx)
        .await?;
    Ok((a, r.expect("second plaintext was provided")))
}

async fn open_patreon_token(
    sealer: &TokenSealer,
    user_id: &Uuid,
    kind: &str,
    sealed: &SealedToken,
) -> Result<Vec<u8>, PatreonError> {
    let uid = user_id.to_string();
    let ctx = [("purpose", "patreon_tokens"), ("user_id", uid.as_str())];
    let aad = patreon_aad(user_id, kind);
    sealer.open_with_context(sealed, &aad, &ctx).await
}

/// Build the [`TokenSealer`] from env (`PATREON_KMS_KEY_ID`) + an existing
/// AWS SDK shared config. Returns `None` if Patreon support is disabled
/// (no `PATREON_KMS_KEY_ID`).
pub async fn build_kms_sealer() -> Option<TokenSealer> {
    let key_id = env::var("PATREON_KMS_KEY_ID")
        .ok()
        .filter(|s| !s.is_empty())?;
    let config = crate::db::aws_config().await;
    let client = aws_sdk_kms::Client::new(&config);
    Some(TokenSealer::Kms { client, key_id })
}

/// Holder for Patreon runtime state. Carried as an Axum `Extension` so all
/// patreon handlers + the OIDC mint enrichment can find it.
#[derive(Clone)]
pub struct PatreonState {
    pub oauth: Option<PatreonOAuthConfig>,
    pub sealer: Option<TokenSealer>,
    pub http: reqwest::Client,
    pub cache: MembershipCache,
    /// Patreon OAuth2 token endpoint. Defaults to the production constant;
    /// overridable so tests (and staging) can point at a local/sandbox server.
    pub token_url: String,
    /// Patreon API v2 identity endpoint (base, without query). See `token_url`.
    pub identity_url: String,
    /// Patreon API v2 campaigns collection (base, no id or query). See `token_url`.
    pub campaigns_url: String,
}

impl PatreonState {
    pub fn new(
        oauth: Option<PatreonOAuthConfig>,
        sealer: Option<TokenSealer>,
        redis: fred::clients::RedisClient,
    ) -> Self {
        Self {
            oauth,
            sealer,
            http: crate::pq_tls::http_client_builder()
                .user_agent("authnz-rs/0.6")
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap_or_else(|_| crate::pq_tls::http_client()),
            cache: MembershipCache::new(redis),
            token_url: PATREON_TOKEN_URL.to_string(),
            identity_url: PATREON_IDENTITY_URL.to_string(),
            campaigns_url: PATREON_CAMPAIGNS_URL.to_string(),
        }
    }

    fn is_enabled(&self) -> bool {
        self.oauth.is_some() && self.sealer.is_some()
    }
}

#[derive(Debug, Error)]
pub enum PatreonError {
    #[error("Patreon integration is not configured on this server")]
    NotConfigured,
    #[error("redirect_uri is not in the operator-configured allow list")]
    InvalidRedirectUri,
    #[error("Patreon rejected the authorization code (expired, replayed, or invalid)")]
    InvalidGrant,
    #[error("missing or invalid X-Auth-Token")]
    MissingAuth,
    #[error("Patreon API error: {0}")]
    Api(String),
    #[error("Patreon rejected the access token (expired or revoked)")]
    Unauthorized,
    /// Patreon refused the link's refresh token (`invalid_grant`), or an
    /// earlier refusal already removed the stored tokens: the link needs a
    /// new link. Never a timeout, a 5xx or a rate limit.
    #[error("Patreon refused the link's refresh token; it needs a new link")]
    RefreshRefused,
    #[error("KMS error: {0}")]
    Kms(String),
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("DynamoDB error: {0}")]
    Db(String),
    #[error("Patreon identity already linked to a different arkavo user")]
    LinkConflict,
    /// Another link or unlink of the same account landed first.
    #[error("the account's Patreon link changed meanwhile")]
    Superseded,
    #[allow(dead_code)]
    #[error("Internal error: {0}")]
    Internal(String),
}

impl IntoResponse for PatreonError {
    fn into_response(self) -> Response {
        let status = match &self {
            PatreonError::NotConfigured | PatreonError::Superseded => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            PatreonError::InvalidRedirectUri | PatreonError::InvalidGrant => {
                StatusCode::BAD_REQUEST
            }
            PatreonError::MissingAuth => StatusCode::UNAUTHORIZED,
            // A Patreon-side 401 is an upstream/token problem, not a problem
            // with the *caller's* request to us → surface as BAD_GATEWAY. In
            // the materialization path this is caught and triggers a refresh
            // before it can become a response.
            PatreonError::Api(_) | PatreonError::Unauthorized | PatreonError::RefreshRefused => {
                StatusCode::BAD_GATEWAY
            }
            PatreonError::LinkConflict => StatusCode::CONFLICT,
            PatreonError::Kms(_)
            | PatreonError::Crypto(_)
            | PatreonError::Db(_)
            | PatreonError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        // Only expose safe, pre-defined messages to clients. The `Api`, `Kms`,
        // `Crypto`, and `Db` variants embed raw upstream diagnostics (KMS ARNs,
        // DynamoDB internals, Patreon response bodies) — those stay in the
        // server logs (already emitted via error!/warn! at the call sites) and
        // must never reach the wire.
        let body: &str = match &self {
            PatreonError::NotConfigured => "Patreon integration is not configured",
            PatreonError::InvalidRedirectUri => "redirect_uri is not in the allow list",
            PatreonError::InvalidGrant => {
                "Patreon rejected the authorization code (expired, replayed, or invalid)"
            }
            PatreonError::MissingAuth => "missing or invalid X-Auth-Token",
            PatreonError::LinkConflict => {
                "Patreon identity already linked to a different arkavo user"
            }
            PatreonError::Superseded => "the account's Patreon link changed meanwhile; link again",
            PatreonError::Api(_) => "upstream Patreon request failed",
            PatreonError::Unauthorized => "Patreon rejected the access token",
            PatreonError::RefreshRefused => "Patreon refused the link; link Patreon again",
            PatreonError::Kms(_) | PatreonError::Crypto(_) | PatreonError::Db(_) => {
                "internal error"
            }
            PatreonError::Internal(_) => "internal error",
        };
        (status, body.to_string()).into_response()
    }
}

/// Persisted Patreon token bundle for an arkavo user.
///
/// Keyed by `user_id` in DynamoDB (`patreon_tokens` table). The token bytes
/// are KMS-envelope-encrypted; the same `wrapped_dek` is reused for both
/// access and refresh tokens (one DEK per row, distinct GCM nonces per
/// token — never reuse nonce + key).
#[derive(Debug, Clone)]
pub struct PatreonLink {
    pub user_id: Uuid,
    /// `creator` or `consumer`.
    pub role: String,
    /// The Patreon client_id whose code exchange produced this token bundle.
    /// Refresh must present the same client's secret. Empty on rows written
    /// before multi-client support.
    pub client_id: String,
    pub patreon_user_id: String,
    pub campaign_id: Option<String>,
    pub scopes: String,
    pub access_token_ct: Vec<u8>,
    pub access_token_nonce: Vec<u8>,
    pub refresh_token_ct: Vec<u8>,
    pub refresh_token_nonce: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub token_expires_at: i64,
    pub linked_at: i64,
    /// Last Unix timestamp when Patreon API confirmed this link's live state.
    /// Used by `owner_fallback` so outage fallback reports a real timestamp
    /// and expires after `PATREON_FALLBACK_MAX_STALE_SECONDS`.
    pub last_verified_at: Option<i64>,
    /// Creator only: the owned campaign's tiers as last fetched (#99). What
    /// a creator keeps when a tier fetch fails, and in its fallback snapshot.
    /// Empty until the first fetch after linking.
    pub owned_tiers: OwnedCampaignTiers,
    /// When Patreon refused this link's refresh token and the stored tokens
    /// were removed ([`forget_refused_tokens`]). The token fields are then
    /// empty, the link yields nothing and Patreon is never asked again; only
    /// a new link clears it.
    pub relink_required_at: Option<i64>,
}

// --------- Linking endpoint ---------

#[derive(Debug, Deserialize)]
pub struct LinkRequest {
    /// OAuth authorization code returned by Patreon to the client's redirect
    /// URI.
    pub code: String,
    /// Redirect URI used during the authorize step. Must match an entry in
    /// `PATREON_REDIRECT_URIS`.
    pub redirect_uri: String,
    // A `role` field is still accepted and ignored (#99): the role is
    // whether Patreon says the account owns a campaign.
}

#[derive(Debug, Serialize)]
pub struct LinkResponse {
    pub patreon_user_id: String,
    /// `creator` when Patreon reports an owned campaign (needs the
    /// `campaigns` scope), else `consumer`.
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub campaign_id: Option<String>,
}

/// `POST /oauth/patreon/link`
///
/// Auth-required. Mirrors `POST /oauth/apple/link`:
/// - Caller must present a valid Arkavo CWT in `X-Auth-Token` (this is the
///   arkavo user_id that the Patreon identity will be bound to).
/// - On success, writes both `identity_links` (patreon#sub → user_id,
///   conditional put for uniqueness) and `patreon_tokens` (encrypted tokens
///   keyed by user_id).
/// - 200 on success (or idempotent re-link to the same user).
/// - 409 if this Patreon account is already linked to a *different* arkavo
///   user (cross-account-hijack guard).
/// - 429 with `Retry-After` after [`PATREON_LINKS_PER_MINUTE`] links of one
///   account in a minute.
/// - 502 if Patreon's token / identity endpoint rejects the exchange.
/// - 503 if Patreon support is not configured on this deployment, or if the
///   account's link changed meanwhile. The code is spent: start again.
pub async fn patreon_link_handler(
    Extension(app_state): Extension<AppState>,
    Extension(state): Extension<PatreonState>,
    headers: HeaderMap,
    Json(req): Json<LinkRequest>,
) -> Response {
    let user_id = match extract_authenticated_user_id(&app_state, &headers) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    // The CWT outlives a deleted account; never link onto one (#88).
    match app_state.db_store.is_account_live(&user_id).await {
        Ok(true) => {}
        Ok(false) => return PatreonError::MissingAuth.into_response(),
        Err(e) => return PatreonError::Db(e.to_string()).into_response(),
    }

    if !state.is_enabled() {
        return PatreonError::NotConfigured.into_response();
    }
    let oauth = state.oauth.as_ref().unwrap();
    let sealer = state.sealer.as_ref().unwrap();

    // The redirect_uri selects which registered Patreon client's credentials
    // perform the exchange (Patreon issues one client per app).
    let Some(client) = oauth.client_for_redirect(&req.redirect_uri) else {
        return PatreonError::InvalidRedirectUri.into_response();
    };

    let now = Utc::now().timestamp();
    if let Err(retry_after) = app_state.patreon_links.admit(&user_id, now) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(axum::http::header::RETRY_AFTER, retry_after.to_string())],
            Json(serde_json::json!({ "error": "rate_limited" })),
        )
            .into_response();
    }

    // 1. Exchange the code for tokens.
    let tokens = match exchange_code_for_tokens(
        &state.http,
        client,
        &req.code,
        &req.redirect_uri,
        &state.token_url,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            warn!("Patreon code exchange failed: {}", e);
            return e.into_response();
        }
    };

    // 2. Discover patreon_user_id and, when the grant allows reading it, the
    //    campaign the account owns. That, not anything the client says, makes
    //    the link a creator's (#99).
    let (patreon_user_id, campaign_id) = match fetch_identity(
        &state.http,
        &tokens.access_token,
        scope_granted(&tokens.scope, PATREON_CAMPAIGNS_SCOPE),
        &state.identity_url,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            warn!("Patreon identity fetch failed: {}", e);
            return e.into_response();
        }
    };

    let role = role_for(&campaign_id).to_string();

    // The link this one replaces (#97): its row is the only pointer to the
    // `patreon#` and campaign rows it holds, and the write below replaces
    // exactly this one.
    let previous = match app_state.db_store.get_patreon_link_ref(&user_id).await {
        Ok(p) => p,
        Err(e) => {
            error!("Failed to read the Patreon link of user {}: {}", user_id, e);
            return PatreonError::Db("patreon_tokens_read_failed".into()).into_response();
        }
    };

    // 3. Encrypt both tokens under one DEK in a single KMS round-trip, bound
    //    with per-user AAD and KMS EncryptionContext.
    let (sealed_access, sealed_refresh) = match seal_patreon_pair(
        sealer,
        &user_id,
        tokens.access_token.as_bytes(),
        tokens.refresh_token.as_bytes(),
    )
    .await
    {
        Ok(sealed) => sealed,
        Err(e) => {
            error!("Failed to seal the Patreon tokens of user {user_id}: {e}");
            return e.into_response();
        }
    };
    let now = Utc::now().timestamp();
    let link = PatreonLink {
        user_id,
        role: role.clone(),
        client_id: client.client_id.clone(),
        patreon_user_id: patreon_user_id.clone(),
        campaign_id: campaign_id.clone(),
        scopes: tokens.scope.clone(),
        access_token_ct: sealed_access.ciphertext,
        access_token_nonce: sealed_access.nonce,
        refresh_token_ct: sealed_refresh.ciphertext,
        refresh_token_nonce: sealed_refresh.nonce,
        wrapped_dek: sealed_access.wrapped_dek,
        token_expires_at: now + tokens.expires_in,
        linked_at: previous
            .as_ref()
            .map_or(now, |p| now.max(p.linked_at.saturating_add(1))),
        last_verified_at: Some(now),
        owned_tiers: OwnedCampaignTiers::default(),
        relink_required_at: None,
    };

    // 4. Claim the Patreon account, store the tokens and give up what the
    //    replaced link held, all or nothing.
    let sub_prefix = subject_prefix(&patreon_user_id);
    match app_state
        .db_store
        .write_patreon_link(&link, previous.as_ref())
        .await
    {
        Ok(crate::db::PatreonLinkWrite::Linked) => info!(
            "audit identity_link outcome=linked user_id={} provider=patreon role={} subject_prefix={}",
            user_id, role, sub_prefix
        ),
        Ok(crate::db::PatreonLinkWrite::HeldElsewhere) => {
            warn!(
                "audit identity_link outcome=conflict user_id={} provider=patreon role={} subject_prefix={}",
                user_id, role, sub_prefix
            );
            return PatreonError::LinkConflict.into_response();
        }
        Ok(crate::db::PatreonLinkWrite::Superseded) => {
            warn!("Concurrent Patreon relink or unlink of user {user_id}; aborting link");
            return PatreonError::Superseded.into_response();
        }
        Err(e) => {
            error!("Failed to write the Patreon link of user {user_id}: {e}");
            return PatreonError::Db("patreon_link_write_failed".into()).into_response();
        }
    }

    // The campaign it owns, for its patrons' `creator_sub` (#128). A
    // campaign the replaced link owned was given up above.
    record_campaign_owner(&app_state, user_id, None, link.campaign_id.as_deref()).await;
    // Unlinked or relinked meanwhile: this link's campaign is not the
    // account's to hold any more.
    if let Some(cid) = link.campaign_id.as_deref()
        && let Ok(current) = app_state.db_store.get_patreon_link_ref(&user_id).await
        && current.and_then(|c| c.campaign_id).as_deref() != Some(cid)
        && let Err(e) = app_state
            .db_store
            .delete_patreon_campaign_owner(cid, &user_id)
            .await
    {
        warn!("Failed to give up Patreon campaign {cid} for user {user_id}: {e}");
    }

    // Invalidate any cached materialization so the next access-token mint
    // picks up the freshly-linked memberships.
    state.cache.invalidate(user_id).await;

    Json(LinkResponse {
        patreon_user_id,
        role,
        campaign_id,
    })
    .into_response()
}

/// `DELETE /oauth/patreon/link` (#97)
///
/// Auth-required, no body. Removes the caller's Patreon link, all or
/// nothing: the `patreon#<sub>` row, a creator's `patreon-campaign#<cid>`
/// row and the `patreon_tokens` row holding the sealed tokens (Patreon has
/// no revocation endpoint, so this is the server's whole copy). After a 500
/// the link is whole, and a retry removes it.
/// - 204 when removed, and when nothing was linked.
/// - 401 for a missing or invalid token, or a deleted account.
/// - 503 if Patreon support is not configured on this deployment.
/// - 500 on a storage failure.
///
/// A creator may unlink: its patrons' tokens lose `creator_sub` for that
/// campaign as their cached snapshots expire.
pub async fn patreon_unlink_handler(
    Extension(app_state): Extension<AppState>,
    Extension(state): Extension<PatreonState>,
    headers: HeaderMap,
) -> Response {
    let user_id = match extract_authenticated_user_id(&app_state, &headers) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    // The CWT outlives a deleted account; the deletion sweep removes its
    // link (#88).
    match app_state.db_store.is_account_live(&user_id).await {
        Ok(true) => {}
        Ok(false) => return PatreonError::MissingAuth.into_response(),
        Err(e) => return PatreonError::Db(e.to_string()).into_response(),
    }

    if !state.is_enabled() {
        return PatreonError::NotConfigured.into_response();
    }

    match app_state.db_store.unlink_patreon(&user_id).await {
        Ok(Some(link)) => info!(
            "audit identity_link outcome=unlinked user_id={} provider=patreon role={} subject_prefix={}",
            user_id,
            link.role,
            subject_prefix(&link.patreon_user_id)
        ),
        Ok(None) => info!(
            "audit identity_link outcome=not_linked user_id={} provider=patreon",
            user_id
        ),
        Err(e) => {
            error!("Failed to unlink Patreon for user {}: {}", user_id, e);
            return PatreonError::Db("patreon_unlink_failed".into()).into_response();
        }
    }

    // The next mint finds no link and omits `arkavo_patreon`.
    state.cache.invalidate(user_id).await;
    StatusCode::NO_CONTENT.into_response()
}

/// Seal a second plaintext under the same DEK as a previously-sealed token.
///
/// Used so the access + refresh tokens in a row share one wrapped DEK
/// (saving a second KMS round-trip per link). Distinct GCM nonces are
/// generated per call, so the (key, nonce) pair is never reused.
#[cfg(test)]
async fn seal_under_existing_dek(
    sealer: &TokenSealer,
    wrapped_dek: &[u8],
    plaintext: &[u8],
) -> Result<SealedToken, PatreonError> {
    let dek = match sealer {
        TokenSealer::Kms { client, key_id } => {
            let resp = client
                .decrypt()
                .key_id(key_id)
                .ciphertext_blob(Blob::new(wrapped_dek.to_vec()))
                .send()
                .await
                .map_err(|e| PatreonError::Kms(format!("Decrypt: {}", e)))?;
            resp.plaintext
                .ok_or_else(|| PatreonError::Kms("missing plaintext".into()))?
                .into_inner()
        }
        TokenSealer::Plaintext => wrapped_dek.to_vec(),
    };
    if dek.len() != 32 {
        return Err(PatreonError::Crypto("recovered DEK len != 32".into()));
    }
    let key = Key::<Aes256Gcm>::from_slice(&dek);
    let cipher = Aes256Gcm::new(key);
    let nonce_bytes = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce_bytes, plaintext)
        .map_err(|_| PatreonError::Crypto("AES-256-GCM encrypt failed".into()))?;
    Ok(SealedToken {
        wrapped_dek: wrapped_dek.to_vec(),
        nonce: nonce_bytes.to_vec(),
        ciphertext,
    })
}

// --------- Patreon HTTP client ---------

#[derive(Debug, Clone, Deserialize)]
struct PatreonTokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub token_type: String,
}

/// Classify a non-success Patreon token-endpoint response. Only a 400 reflects
/// a bad `code`/`redirect_uri` (the caller's fault) → InvalidGrant. Other 4xx
/// are *not* the caller's problem — 429 means Patreon is rate-limiting us,
/// 401/403 mean our client credentials are misconfigured — so they route
/// through `Api` (502) with diagnostics preserved for the logs.
fn token_exchange_error(status: reqwest::StatusCode, body: &str) -> PatreonError {
    if status == reqwest::StatusCode::BAD_REQUEST {
        PatreonError::InvalidGrant
    } else {
        PatreonError::Api(format!(
            "token endpoint returned {}: {}",
            status,
            truncate(body, 256)
        ))
    }
}

/// The scopes to record after a refresh. Patreon may answer a refresh with
/// an empty `scope` or a narrower echo; recording that would make a creator
/// silently stop being queried for memberships (see
/// [`scopes_allow`]). A refresh token cannot widen the grant, so
/// an empty or strictly narrower answer keeps the stored scopes; anything
/// else (equal or not a subset) is taken as reported.
fn merged_scopes(stored: &str, refreshed: &str) -> String {
    let new: std::collections::HashSet<&str> = refreshed.split_whitespace().collect();
    let old: std::collections::HashSet<&str> = stored.split_whitespace().collect();
    if new.is_empty() || (new.is_subset(&old) && new.len() < old.len()) {
        stored.to_string()
    } else {
        refreshed.to_string()
    }
}

/// Build the updated [`PatreonLink`] after a successful token refresh. Keeps
/// the immutable identity fields (user, Patreon user/campaign, role,
/// `linked_at`) and swaps in the freshly-sealed access/refresh ciphertexts,
/// new scopes, and recomputed expiry. Patreon rotates the refresh token on
/// every refresh, so both ciphertexts are replaced.
fn merge_refreshed_link(
    old: &PatreonLink,
    new_tokens: &PatreonTokenResponse,
    sealed_access: SealedToken,
    sealed_refresh: SealedToken,
    now: i64,
) -> PatreonLink {
    PatreonLink {
        user_id: old.user_id,
        role: old.role.clone(),
        client_id: old.client_id.clone(),
        patreon_user_id: old.patreon_user_id.clone(),
        campaign_id: old.campaign_id.clone(),
        scopes: merged_scopes(&old.scopes, &new_tokens.scope),
        access_token_ct: sealed_access.ciphertext,
        access_token_nonce: sealed_access.nonce,
        refresh_token_ct: sealed_refresh.ciphertext,
        refresh_token_nonce: sealed_refresh.nonce,
        wrapped_dek: sealed_access.wrapped_dek,
        token_expires_at: now + new_tokens.expires_in,
        linked_at: old.linked_at,
        last_verified_at: old.last_verified_at,
        owned_tiers: old.owned_tiers.clone(),
        // Fresh tokens: a link holding them needs no new link.
        relink_required_at: None,
    }
}

/// Classify a non-success Patreon `/identity` (or membership) response. A 401
/// means our stored access token is stale/revoked and the caller may refresh;
/// everything else is an opaque upstream failure.
fn identity_fetch_error(status: reqwest::StatusCode, body: &str) -> PatreonError {
    if status == reqwest::StatusCode::UNAUTHORIZED {
        PatreonError::Unauthorized
    } else {
        PatreonError::Api(format!(
            "identity endpoint returned {}: {}",
            status,
            truncate(body, 256)
        ))
    }
}

async fn exchange_code_for_tokens(
    http: &reqwest::Client,
    client: &PatreonClient,
    code: &str,
    redirect_uri: &str,
    token_url: &str,
) -> Result<PatreonTokenResponse, PatreonError> {
    let form = [
        ("code", code),
        ("grant_type", "authorization_code"),
        ("client_id", client.client_id.as_str()),
        ("client_secret", client.client_secret.as_str()),
        ("redirect_uri", redirect_uri),
    ];
    let resp = http
        .post(token_url)
        .form(&form)
        .send()
        .await
        .map_err(|e| PatreonError::Api(format!("token POST: {}", e)))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(token_exchange_error(status, &body));
    }
    resp.json::<PatreonTokenResponse>()
        .await
        .map_err(|e| PatreonError::Api(format!("token JSON parse: {}", e)))
}

/// Refresh a Patreon access token using its refresh token. Wired into
/// `materialize_from_link`: a consumer membership fetch that returns 401
/// triggers refresh-and-retry, and the caller persists the rotated tokens.
async fn refresh_access_token(
    http: &reqwest::Client,
    client: &PatreonClient,
    refresh_token: &str,
    token_url: &str,
) -> Result<PatreonTokenResponse, PatreonError> {
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", client.client_id.as_str()),
        ("client_secret", client.client_secret.as_str()),
    ];
    let resp = http
        .post(token_url)
        .form(&form)
        .send()
        .await
        .map_err(|e| PatreonError::Api(format!("refresh POST: {}", e)))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(refresh_error(status, &body));
    }
    resp.json::<PatreonTokenResponse>()
        .await
        .map_err(|e| PatreonError::Api(format!("refresh JSON parse: {}", e)))
}

/// Classify a refused refresh. Only a 400 whose body names `invalid_grant`
/// (RFC 6749 §5.2) is Patreon refusing the refresh token itself
/// ([`PatreonError::RefreshRefused`], which removes the stored tokens). Any
/// other 400 is still permanent but removes nothing; a 401 is about our
/// client's credentials; anything else (429, 5xx) is an outage.
fn refresh_error(status: reqwest::StatusCode, body: &str) -> PatreonError {
    if status == reqwest::StatusCode::BAD_REQUEST {
        return if oauth_error_code(body).as_deref() == Some("invalid_grant") {
            PatreonError::RefreshRefused
        } else {
            PatreonError::InvalidGrant
        };
    }
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return PatreonError::Unauthorized;
    }
    PatreonError::Api(format!(
        "refresh endpoint returned {}: {}",
        status,
        truncate(body, 256)
    ))
}

/// The `error` member of an OAuth error body, if the body is one.
fn oauth_error_code(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("error")?
        .as_str()
        .map(str::to_owned)
}

/// Build the link-time `/identity` URL from a base. With the `campaigns`
/// scope it adds the `campaign` relationship so we can discover the owned
/// campaign id. We never request the `email` field — minimum-PII, never read.
fn build_identity_url(base: &str, include_campaign: bool) -> String {
    if include_campaign {
        format!("{}?include=campaign", base)
    } else {
        base.to_string()
    }
}

/// Fetch the current user's Patreon identity, returning
/// `(patreon_user_id, Option<campaign_id>)`. Campaign discovery only runs
/// with `include_campaign` (and only the first campaign is captured — Patreon
/// gives an account one campaign).
async fn fetch_identity(
    http: &reqwest::Client,
    access_token: &str,
    include_campaign: bool,
    identity_url: &str,
) -> Result<(String, Option<String>), PatreonError> {
    let url = build_identity_url(identity_url, include_campaign);
    let resp = http
        .get(&url)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| PatreonError::Api(format!("identity GET: {}", e)))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(identity_fetch_error(status, &body));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| PatreonError::Api(format!("identity JSON parse: {}", e)))?;
    let patreon_user_id = body
        .get("data")
        .and_then(|d| d.get("id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| PatreonError::Api("identity response missing data.id".into()))?
        .to_string();

    let campaign_id = if include_campaign {
        find_campaign_id(&body)
    } else {
        None
    };

    Ok((patreon_user_id, campaign_id))
}

/// Locate the creator's owned campaign id in a Patreon `/identity` response.
///
/// Patreon's JSON:API response stores relationships under
/// `data.relationships.campaign.data.id`. When the user owns no campaign
/// the field is absent (→ None: the account is not a creator).
fn find_campaign_id(body: &serde_json::Value) -> Option<String> {
    body.get("data")?
        .get("relationships")?
        .get("campaign")?
        .get("data")?
        .get("id")?
        .as_str()
        .map(|s| s.to_string())
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

// --------- Membership materialization (used by OIDC access_token mint) ---------

/// Hard cap on the in-memory fallback map (used only while Redis is down).
/// Bounds memory if Redis stays unreachable under sustained load; once the cap
/// is hit, new users simply re-materialize on each mint instead of being
/// cached. Redis remains the unbounded-by-TTL primary store.
const MAX_LOCAL_CACHE_ENTRIES: usize = 10_000;

#[derive(Clone)]
pub struct MembershipCache {
    redis: fred::clients::RedisClient,
    local: Arc<Mutex<HashMap<String, (ArkavoPatreon, i64)>>>,
    /// In-memory fallback for the "no Patreon link" and "unavailable"
    /// markers ([`MembershipCache::mark`]), by key. Value is the expiry.
    local_markers: Arc<Mutex<HashMap<String, i64>>>,
}

impl MembershipCache {
    pub fn new(redis: fred::clients::RedisClient) -> Self {
        Self {
            redis,
            local: Arc::new(Mutex::new(HashMap::new())),
            local_markers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn key(user_id: Uuid) -> String {
        format!("patreon:materialized:{}", user_id)
    }

    fn unlinked_key(user_id: Uuid) -> String {
        format!("patreon:unlinked:{}", user_id)
    }

    fn unavailable_key(user_id: Uuid) -> String {
        format!("patreon:unavailable:{user_id}")
    }

    pub async fn get(&self, user_id: Uuid) -> Option<ArkavoPatreon> {
        let key = Self::key(user_id);
        if self.redis.is_connected() {
            match self.redis.get::<Option<String>, _>(&key).await {
                Ok(Some(s)) => match serde_json::from_str::<SerializableMaterialized>(&s) {
                    Ok(m) => {
                        let now = Utc::now().timestamp();
                        if m.cache_expires_at < now {
                            None
                        } else {
                            Some(m.into())
                        }
                    }
                    Err(_) => None,
                },
                _ => None,
            }
        } else {
            let mut map = self.local.lock().unwrap_or_else(|e| e.into_inner());
            let now = Utc::now().timestamp();
            map.retain(|_, (_, exp)| *exp > now);
            map.get(&key).map(|(m, _)| m.clone())
        }
    }

    pub async fn put(&self, user_id: Uuid, snap: &ArkavoPatreon) {
        let key = Self::key(user_id);
        let ser: SerializableMaterialized = snap.into();
        if self.redis.is_connected() {
            // Clear any stale local copy so a later Redis flap cannot revive it.
            self.local
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            if let Ok(json) = serde_json::to_string(&ser) {
                let ttl = (snap.cache_expires_at - Utc::now().timestamp()).max(1);
                let _: Result<(), _> = self
                    .redis
                    .set(
                        &key,
                        json,
                        Some(fred::types::Expiration::EX(ttl)),
                        None,
                        false,
                    )
                    .await;
            }
        } else {
            let mut map = self.local.lock().unwrap_or_else(|e| e.into_inner());
            let now = Utc::now().timestamp();
            map.retain(|_, (_, exp)| *exp > now);
            if map.len() < MAX_LOCAL_CACHE_ENTRIES || map.contains_key(&key) {
                map.insert(key, (snap.clone(), snap.cache_expires_at));
            }
        }
    }

    pub async fn put_if_absent(&self, user_id: Uuid, snap: &ArkavoPatreon) {
        let key = Self::key(user_id);
        let ser: SerializableMaterialized = snap.into();
        if self.redis.is_connected() {
            if let Ok(json) = serde_json::to_string(&ser) {
                let ttl = (snap.cache_expires_at - Utc::now().timestamp()).max(1);
                let _: Result<Option<String>, _> = self
                    .redis
                    .set(
                        &key,
                        json,
                        Some(fred::types::Expiration::EX(ttl)),
                        Some(fred::types::SetOptions::NX),
                        false,
                    )
                    .await;
            }
        } else {
            let mut map = self.local.lock().unwrap_or_else(|e| e.into_inner());
            let now = Utc::now().timestamp();
            map.retain(|_, (_, exp)| *exp > now);
            if !map.contains_key(&key) && map.len() < MAX_LOCAL_CACHE_ENTRIES {
                map.insert(key, (snap.clone(), snap.cache_expires_at));
            }
        }
    }

    pub async fn mark_unlinked(&self, user_id: Uuid) {
        self.mark(
            Self::unlinked_key(user_id),
            PATREON_UNLINKED_CACHE_TTL_SECONDS,
        )
        .await;
    }

    pub async fn is_unlinked(&self, user_id: Uuid) -> bool {
        self.is_marked(&Self::unlinked_key(user_id)).await
    }

    /// Remember that the account's link gave no snapshot, so that its next
    /// mints do not each wait for the same failure. Still reported as
    /// unavailable, never as "not linked".
    async fn mark_unavailable(&self, user_id: Uuid) {
        self.mark(
            Self::unavailable_key(user_id),
            PATREON_FAILURE_CACHE_TTL_SECONDS,
        )
        .await;
    }

    async fn is_unavailable(&self, user_id: Uuid) -> bool {
        self.is_marked(&Self::unavailable_key(user_id)).await
    }

    async fn mark(&self, key: String, ttl: i64) {
        if self.redis.is_connected() {
            self.local_markers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            let _: Result<(), _> = self
                .redis
                .set(
                    &key,
                    "1",
                    Some(fred::types::Expiration::EX(ttl)),
                    None,
                    false,
                )
                .await;
        } else {
            let now = Utc::now().timestamp();
            let mut map = self.local_markers.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, exp| *exp > now);
            if map.len() < MAX_LOCAL_CACHE_ENTRIES || map.contains_key(&key) {
                map.insert(key, now + ttl);
            }
        }
    }

    async fn is_marked(&self, key: &str) -> bool {
        if self.redis.is_connected() {
            matches!(self.redis.get::<Option<String>, _>(key).await, Ok(Some(_)))
        } else {
            let now = Utc::now().timestamp();
            let mut map = self.local_markers.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, exp| *exp > now);
            map.contains_key(key)
        }
    }

    /// Clear BOTH local fallback and Redis (when connected) so pre-unlink
    /// entitlements can never reappear across Redis disconnects/reconnects.
    pub async fn invalidate(&self, user_id: Uuid) {
        let key = Self::key(user_id);
        let markers = [Self::unlinked_key(user_id), Self::unavailable_key(user_id)];
        self.local
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
        {
            let mut local = self.local_markers.lock().unwrap_or_else(|e| e.into_inner());
            for marker in &markers {
                local.remove(marker);
            }
        }
        if self.redis.is_connected() {
            let _: Result<(), _> = self.redis.del(&key).await;
            for marker in &markers {
                let _: Result<(), _> = self.redis.del(marker).await;
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SerializableMaterialized {
    role: String,
    patreon_user_id: String,
    campaign_id: Option<String>,
    memberships: Vec<SerializableMembership>,
    #[serde(default)]
    owned_tier_ids: Vec<String>,
    #[serde(default)]
    owned_tier_slugs: Vec<String>,
    #[serde(default)]
    owned_campaign_name: Option<String>,
    #[serde(default)]
    owned_tier_ladder: Vec<SerializableTier>,
    verified_at: i64,
    cache_expires_at: i64,
}

#[derive(Serialize, Deserialize)]
struct SerializableTier {
    id: String,
    title: Option<String>,
    amount_cents: Option<i64>,
    published: Option<bool>,
}

#[derive(Serialize, Deserialize)]
struct SerializableMembership {
    campaign_id: String,
    patron_status: Option<String>,
    tier_ids: Vec<String>,
    #[serde(default)]
    tier_slugs: Vec<String>,
    #[serde(default)]
    campaign_name: Option<String>,
    #[serde(default)]
    creator_sub: Option<String>,
}

impl From<&ArkavoPatreon> for SerializableMaterialized {
    fn from(p: &ArkavoPatreon) -> Self {
        Self {
            role: p.role.clone(),
            patreon_user_id: p.patreon_user_id.clone(),
            campaign_id: p.campaign_id.clone(),
            memberships: p
                .memberships
                .iter()
                .map(|m| SerializableMembership {
                    campaign_id: m.campaign_id.clone(),
                    patron_status: m.patron_status.clone(),
                    tier_ids: m.tier_ids.clone(),
                    tier_slugs: m.tier_slugs.clone(),
                    campaign_name: m.campaign_name.clone(),
                    creator_sub: m.creator_sub.clone(),
                })
                .collect(),
            owned_tier_ids: p.owned_tiers.ids.clone(),
            owned_tier_slugs: p.owned_tiers.slugs.clone(),
            owned_campaign_name: p.owned_tiers.name.clone(),
            owned_tier_ladder: p
                .owned_tiers
                .ladder
                .iter()
                .map(|t| SerializableTier {
                    id: t.id.clone(),
                    title: t.title.clone(),
                    amount_cents: t.amount_cents,
                    published: t.published,
                })
                .collect(),
            verified_at: p.verified_at,
            cache_expires_at: p.cache_expires_at,
        }
    }
}

impl From<SerializableMaterialized> for ArkavoPatreon {
    fn from(s: SerializableMaterialized) -> Self {
        Self {
            role: s.role,
            patreon_user_id: s.patreon_user_id,
            campaign_id: s.campaign_id,
            memberships: s
                .memberships
                .into_iter()
                .map(|m| ArkavoPatreonMembership {
                    creator_sub: m.creator_sub,
                    campaign_name: m.campaign_name,
                    campaign_id: m.campaign_id,
                    patron_status: m.patron_status,
                    tier_ids: m.tier_ids,
                    tier_slugs: m.tier_slugs,
                })
                .collect(),
            owned_tiers: OwnedCampaignTiers {
                ids: s.owned_tier_ids,
                slugs: s.owned_tier_slugs,
                name: s.owned_campaign_name,
                ladder: s
                    .owned_tier_ladder
                    .into_iter()
                    .map(|t| OwnedTier {
                        id: t.id,
                        title: t.title,
                        amount_cents: t.amount_cents,
                        published: t.published,
                    })
                    .collect(),
            },
            verified_at: s.verified_at,
            cache_expires_at: s.cache_expires_at,
        }
    }
}

/// Materialize an [`ArkavoPatreon`] snapshot for the given arkavo user, for
/// embedding in an OIDC access_token. Returns `None` if the user has no
/// Patreon link or Patreon support is disabled; returns `None` (with a
/// warning) if Patreon is unreachable — per the fail-closed posture, the
/// caller must treat absence of the claim as "no entitlement".
///
/// Unbounded: token mints use [`materialize_for_user_bounded`], which runs
/// the same two steps ([`lookup_link`], [`materialize_link`]) under the mint
/// deadline. Kept as the plain form for tests and future non-mint callers.
#[cfg_attr(not(test), allow(dead_code))]
pub async fn materialize_for_user(
    app_state: &AppState,
    state: &PatreonState,
    user_id: Uuid,
) -> Option<ArkavoPatreon> {
    if !state.is_enabled() {
        return None;
    }
    match lookup_link(app_state, state, user_id).await {
        LinkLookup::Cached(snap) => Some(snap),
        LinkLookup::Absent | LinkLookup::Failed | LinkLookup::Unavailable => None,
        LinkLookup::Link(link) => materialize_link(app_state, state, &link).await,
    }
}

/// What a mint knows before any Patreon call: a cached snapshot, no link, a
/// failed lookup, a link that gave nothing a moment ago (a mint fails closed
/// on all three), or the stored link to query.
enum LinkLookup {
    Cached(ArkavoPatreon),
    Absent,
    Failed,
    Unavailable,
    Link(Box<PatreonLink>),
}

/// What [`materialize_for_user_resolved`] produced. A mint needs only the
/// snapshot ([`Materialized::snapshot`]); a resolver reading `GET /entities`
/// must also tell "no link" (a fresh negative it may cache) from "linked,
/// but nothing could be produced" (unavailable: it keeps its last answer).
#[derive(Debug)]
pub enum Materialized {
    /// Patreon is not configured, or the account has no link.
    NotLinked,
    /// Cached, live, or a creator's fallback.
    Snapshot(Box<ArkavoPatreon>),
    /// The link read failed or timed out, or the account is linked and no
    /// snapshot (not even a creator fallback) could be produced in time.
    Unavailable,
}

impl Materialized {
    pub fn snapshot(self) -> Option<ArkavoPatreon> {
        match self {
            Materialized::Snapshot(s) => Some(*s),
            Materialized::NotLinked | Materialized::Unavailable => None,
        }
    }
}

/// The cache and `patreon_tokens` reads that precede any Patreon call.
async fn lookup_link(app_state: &AppState, state: &PatreonState, user_id: Uuid) -> LinkLookup {
    if let Some(cached) = state.cache.get(user_id).await {
        debug!("Patreon materialization cache HIT for user {}", user_id);
        return LinkLookup::Cached(cached);
    }

    // Unlinked users are the common case and every mint would otherwise pay a
    // GetItem for them; the marker is cleared the moment they link.
    if state.cache.is_unlinked(user_id).await {
        debug!("Patreon link cache HIT (unlinked) for user {}", user_id);
        return LinkLookup::Absent;
    }

    if state.cache.is_unavailable(user_id).await {
        debug!("Patreon failure cache HIT for user {user_id}");
        return LinkLookup::Unavailable;
    }

    match app_state.db_store.get_patreon_link(user_id).await {
        Ok(Some(link)) => LinkLookup::Link(Box::new(link)),
        Ok(None) => {
            state.cache.mark_unlinked(user_id).await;
            LinkLookup::Absent
        }
        Err(e) => {
            warn!(
                "Patreon link lookup failed for user {}: {} — failing closed (no claim)",
                user_id, e
            );
            LinkLookup::Failed
        }
    }
}

/// Maximum age (seconds) of `last_verified_at` for which `owner_fallback` may
/// sustain a creator's stored campaign/tiers across transient Patreon outages.
const PATREON_FALLBACK_MAX_STALE_SECONDS: i64 = 24 * 3600;

/// Errors that represent permanent OAuth revocation, removed client config, or
/// corrupt token ciphertext — never transient outages. `owner_fallback` MUST
/// fail closed on these rather than sustaining creator claims indefinitely.
fn is_permanent_auth_or_config_error(err: &PatreonError) -> bool {
    matches!(
        err,
        PatreonError::InvalidGrant
            | PatreonError::RefreshRefused
            | PatreonError::Unauthorized
            | PatreonError::NotConfigured
            | PatreonError::Crypto(_)
    )
}

/// Whether `link` is still the live account's current Patreon link row
/// (same `patreon_user_id` and `linked_at`). Guards detached materialization
/// against resurrecting `patreon-campaign#<cid>` or repopulating
/// `MembershipCache` after an unlink, relink, or account deletion.
async fn link_is_still_current(app_state: &AppState, link: &PatreonLink) -> bool {
    let live = matches!(
        app_state.db_store.is_account_live(&link.user_id).await,
        Ok(true)
    );
    if !live {
        return false;
    }
    matches!(
        app_state.db_store.get_patreon_link_ref(&link.user_id).await,
        Ok(Some(cur)) if cur.patreon_user_id == link.patreon_user_id && cur.linked_at == link.linked_at
    )
}

/// Mark `link` as giving no snapshot for now. A relink or unlink clears the
/// mark once it is written, so one that was written meanwhile is looked for
/// after marking.
async fn remember_unavailable(app_state: &AppState, state: &PatreonState, link: &PatreonLink) {
    state.cache.mark_unavailable(link.user_id).await;
    if !link_is_still_current(app_state, link).await {
        state.cache.invalidate(link.user_id).await;
    }
}

/// The Patreon half of materialization: query, persist any rotated tokens,
/// cache. A creator whose transient query fails gets (and caches, for
/// [`PATREON_FAILURE_CACHE_TTL_SECONDS`]) its fallback snapshot, only while
/// the link is still current and within [`PATREON_FALLBACK_MAX_STALE_SECONDS`].
async fn materialize_link(
    app_state: &AppState,
    state: &PatreonState,
    link: &PatreonLink,
) -> Option<ArkavoPatreon> {
    let user_id = link.user_id;
    let (snap, refreshed) = match materialize_from_link_inner(Some(app_state), state, link).await {
        Ok(v) => v,
        Err(failure) => {
            warn!(
                "Patreon materialization failed for user {}: {} — failing closed ({})",
                user_id,
                failure.error,
                if failure.fallback.is_some() {
                    "creator claim without memberships"
                } else {
                    "no claim"
                }
            );
            // If a refresh succeeded before a later failure and wasn't already
            // persisted immediately, persist now with CAS on prior refresh nonce.
            persist_rotated_tokens(
                app_state,
                user_id,
                failure.refreshed.map(|l| *l),
                Some(link.refresh_token_nonce.as_slice()),
            )
            .await;
            if !link_is_still_current(app_state, link).await {
                return None;
            }
            let Some(fallback) = failure.fallback.map(|f| *f) else {
                remember_unavailable(app_state, state, link).await;
                return None;
            };
            state.cache.put_if_absent(user_id, &fallback).await;
            return Some(fallback);
        }
    };

    persist_rotated_tokens(
        app_state,
        user_id,
        refreshed,
        Some(link.refresh_token_nonce.as_slice()),
    )
    .await;
    if !link_is_still_current(app_state, link).await {
        debug!(
            "Patreon link for user {} changed or account deleted during materialization; discarding",
            user_id
        );
        return None;
    }
    let wrote_ownership = persist_ownership(app_state, link, &snap).await;
    let snap = with_creator_subs(app_state, snap).await;

    if !link_is_still_current(app_state, link).await {
        if wrote_ownership && let Some(cid) = snap.campaign_id.as_deref() {
            let _ = app_state
                .db_store
                .delete_patreon_campaign_owner(cid, &user_id)
                .await;
        }
        return None;
    }
    state.cache.put(user_id, &snap).await;
    Some(snap)
}

/// Each active membership's `creator_sub`: the account that owns its
/// campaign, from the `patreon-campaign#<cid>` rows (#128). Read with the
/// snapshot, so it is cached with it. A failed read leaves them unset: a
/// display field never costs a snapshot.
async fn with_creator_subs(app_state: &AppState, mut snap: ArkavoPatreon) -> ArkavoPatreon {
    let active = |m: &ArkavoPatreonMembership| m.patron_status.as_deref() == Some(ACTIVE_PATRON);
    let campaigns: Vec<String> = snap
        .memberships
        .iter()
        .filter(|m| active(m))
        .map(|m| m.campaign_id.clone())
        .collect();
    if campaigns.is_empty() {
        return snap;
    }
    match app_state.db_store.patreon_campaign_owners(&campaigns).await {
        Ok(owners) => {
            for m in snap.memberships.iter_mut().filter(|m| active(m)) {
                m.creator_sub = owners.get(&m.campaign_id).map(Uuid::to_string);
            }
        }
        Err(e) => {
            warn!(
                "Patreon campaign owners unreadable for {} campaigns: {} — no creator_sub this time",
                campaigns.len(),
                e
            );
            // Cached briefly, so `creator_sub` returns at the next read.
            snap.cache_expires_at = snap
                .cache_expires_at
                .min(Utc::now().timestamp() + PATREON_FAILURE_CACHE_TTL_SECONDS);
        }
    }
    snap
}

/// Most memberships a token carries (#128). A patron's CWT grows by about
/// 580 bytes per active membership and must stay under the 128 KiB HTTP/2
/// request-header limit of identity, iroh and arks; 75 is about 44 KB. Rises
/// once the title-slug tier form is retired (Creator#122).
pub(crate) const MAX_CLAIM_MEMBERSHIPS: usize = 75;

/// Most tiers a creator's token lists in `owned_campaign.tiers` (#128),
/// for the same header budget: about 130 bytes each, so 25 add about 3 KB
/// beside the 75 memberships. Display only: every owned tier still yields
/// its entitlement values.
pub(crate) const MAX_CLAIM_OWNED_TIERS: usize = 25;

/// The snapshot a token carries, and derives its campaign values from:
/// active memberships only, `keep_first` (Arkavo's publisher campaign, so
/// publishing never drops) first, then Patreon's order, at most
/// [`MAX_CLAIM_MEMBERSHIPS`]. The cached snapshot keeps them all.
pub(crate) fn claim_snapshot(
    mut snap: ArkavoPatreon,
    keep_first: Option<&str>,
    user_id: Option<Uuid>,
) -> ArkavoPatreon {
    let mut active: Vec<ArkavoPatreonMembership> = snap
        .memberships
        .into_iter()
        .filter(|m| m.patron_status.as_deref() == Some(ACTIVE_PATRON))
        .collect();
    if let Some(cid) = keep_first
        && let Some(i) = active.iter().position(|m| m.campaign_id == cid)
    {
        let publisher = active.remove(i);
        active.insert(0, publisher);
    }
    if active.len() > MAX_CLAIM_MEMBERSHIPS {
        warn!(
            "Patreon: {} of {} active memberships left out of the token for user {} (cap {})",
            active.len() - MAX_CLAIM_MEMBERSHIPS,
            active.len(),
            user_id.map_or_else(|| "?".into(), |u| u.to_string()),
            MAX_CLAIM_MEMBERSHIPS
        );
        active.truncate(MAX_CLAIM_MEMBERSHIPS);
    }
    snap.memberships = active;
    // The ladder is for display; its tiers' entitlements come from the ids,
    // which stay whole so a creator always opens its own content. A ladder
    // not read since #128 is listed by its ids, under the same cap.
    if snap.owned_tiers.ladder.is_empty() {
        snap.owned_tiers.ladder = snap
            .owned_tiers
            .ids
            .iter()
            .map(|id| OwnedTier {
                id: id.clone(),
                title: None,
                amount_cents: None,
                published: None,
            })
            .collect();
    }
    if snap.owned_tiers.ladder.len() > MAX_CLAIM_OWNED_TIERS {
        warn!(
            "Patreon: {} of {} owned tiers left out of the token's owned_campaign for user {} (cap {})",
            snap.owned_tiers.ladder.len() - MAX_CLAIM_OWNED_TIERS,
            snap.owned_tiers.ladder.len(),
            user_id.map_or_else(|| "?".into(), |u| u.to_string()),
            MAX_CLAIM_OWNED_TIERS
        );
        snap.owned_tiers.ladder.truncate(MAX_CLAIM_OWNED_TIERS);
    }
    snap
}

/// The snapshot an owner's link falls back to when its Patreon read fails or
/// misses the mint deadline: the stored owned campaign and its stored tiers
/// (so the creator can still open its own content), no memberships (so
/// nothing membership-derived qualifies), valid for
/// [`PATREON_FAILURE_CACHE_TTL_SECONDS`]. `None` for a link last seen owning
/// no campaign, which fails closed with no claim at all.
fn owner_fallback(link: &PatreonLink, now: i64) -> Option<ArkavoPatreon> {
    // Refused by Patreon: permanent, so never a fallback.
    if link.relink_required_at.is_some() {
        return None;
    }
    // Enforce the 24h staleness cap whenever `last_verified_at` is recorded.
    // Pre-0.42.1 rows without `last_verified_at` remain eligible until their
    // first post-upgrade materialization records it.
    if let Some(verified_at) = link.last_verified_at
        && now.saturating_sub(verified_at) > PATREON_FALLBACK_MAX_STALE_SECONDS
    {
        return None;
    }
    let verified_at = link.last_verified_at.unwrap_or(link.linked_at);
    link.campaign_id.as_ref().map(|cid| ArkavoPatreon {
        role: ROLE_CREATOR.into(),
        patreon_user_id: link.patreon_user_id.clone(),
        campaign_id: Some(cid.clone()),
        memberships: Vec::new(),
        owned_tiers: link.owned_tiers.clone(),
        verified_at,
        cache_expires_at: now + PATREON_FAILURE_CACHE_TTL_SECONDS,
    })
}

/// [`materialize_for_user`] under a wall-clock deadline, for the token-mint
/// paths that sit on a user-facing critical path (WebAuthn login, OIDC code
/// exchange and refresh).
///
/// The work is spawned rather than wrapped in a plain `timeout`: a successful
/// Patreon token refresh consumes the old refresh token immediately, so
/// cancelling [`materialize_for_user`] mid-flight could strand the user
/// fail-closed until they re-link. Detaching lets it run to completion (and
/// warm the cache for the next mint) while the caller stops waiting after
/// [`PATREON_MATERIALIZE_DEADLINE_SECONDS`] and mints without the claim.
///
/// The cache and link lookup run under the same deadline. Once the link is
/// known, a creator's fallback snapshot is built *before* the Patreon work is
/// spawned, so a creator that misses the deadline still keeps its campaign
/// claim (as it did before creator memberships were fetched), and that
/// fallback is cached briefly so the next mints don't each wait again.
pub async fn materialize_for_user_bounded(
    app_state: &AppState,
    state: &PatreonState,
    user_id: Uuid,
) -> Option<ArkavoPatreon> {
    materialize_for_user_resolved(app_state, state, user_id)
        .await
        .snapshot()
}

/// [`materialize_for_user_bounded`], keeping apart what a mint collapses
/// into "no claim": no link versus nothing available (see [`Materialized`]).
pub async fn materialize_for_user_resolved(
    app_state: &AppState,
    state: &PatreonState,
    user_id: Uuid,
) -> Materialized {
    if !state.is_enabled() {
        return Materialized::NotLinked;
    }
    let deadline = tokio::time::Instant::now()
        + std::time::Duration::from_secs(PATREON_MATERIALIZE_DEADLINE_SECONDS);

    // Cancelling the lookup is safe: it only reads.
    let link = match tokio::time::timeout_at(deadline, lookup_link(app_state, state, user_id)).await
    {
        Ok(LinkLookup::Cached(snap)) => return Materialized::Snapshot(Box::new(snap)),
        Ok(LinkLookup::Absent) => return Materialized::NotLinked,
        Ok(LinkLookup::Failed | LinkLookup::Unavailable) => return Materialized::Unavailable,
        Ok(LinkLookup::Link(link)) => link,
        Err(_) => {
            warn!(
                "Patreon link lookup for user {} exceeded the {}s mint deadline — failing \
                 closed (no claim)",
                user_id, PATREON_MATERIALIZE_DEADLINE_SECONDS
            );
            return Materialized::Unavailable;
        }
    };
    let fallback = owner_fallback(&link, Utc::now().timestamp());

    let link_for_check = link.clone();
    let app = app_state.clone();
    let patreon = state.clone();
    let handle = tokio::spawn(async move { materialize_link(&app, &patreon, &link).await });
    let snap = match tokio::time::timeout_at(deadline, handle).await {
        Ok(Ok(snap)) => snap,
        Ok(Err(e)) => {
            warn!(
                "Patreon materialization task failed for user {}: {} — failing closed",
                user_id, e
            );
            fallback
        }
        Err(_) => {
            warn!(
                "Patreon materialization for user {} exceeded the {}s mint deadline — failing \
                 closed ({}); it continues in the background and will warm the cache",
                user_id,
                PATREON_MATERIALIZE_DEADLINE_SECONDS,
                if fallback.is_some() {
                    "creator claim without memberships"
                } else {
                    "no claim"
                }
            );
            let still_current = tokio::time::timeout(
                std::time::Duration::from_millis(250),
                link_is_still_current(app_state, &link_for_check),
            )
            .await
            .unwrap_or(false);
            match &fallback {
                _ if !still_current => None,
                Some(f) => {
                    state.cache.put_if_absent(user_id, f).await;
                    fallback
                }
                // A snapshot the background work caches is read before this.
                // Not awaited: the mint is past its deadline.
                None => {
                    let (app, patreon) = (app_state.clone(), state.clone());
                    tokio::spawn(async move {
                        remember_unavailable(&app, &patreon, &link_for_check).await;
                    });
                    None
                }
            }
        }
    };
    snap.map_or(Materialized::Unavailable, |s| {
        Materialized::Snapshot(Box::new(s))
    })
}

async fn persist_rotated_tokens(
    app_state: &AppState,
    user_id: Uuid,
    refreshed: Option<PatreonLink>,
    expected_refresh_nonce: Option<&[u8]>,
) {
    let Some(new_link) = refreshed else { return };
    match app_state
        .db_store
        .put_rotated_patreon_link(&new_link, expected_refresh_nonce)
        .await
    {
        Ok(true) => debug!("Persisted refreshed Patreon tokens for user {}", user_id),
        Ok(false) => debug!(
            "Patreon link of user {} was unlinked, replaced, or concurrently rotated; refreshed tokens dropped",
            user_id
        ),
        Err(e) => warn!(
            "Failed to persist refreshed Patreon tokens for user {}: {} — stored refresh token is \
             already consumed; subsequent refreshes will fail until the user re-links",
            user_id, e
        ),
    }
}

/// How long a refusal waits before the stored tokens are removed. A
/// concurrent mint that rotated the refresh token (spending the one this
/// mint sent) has stored its new token by then, and the removal is
/// conditional on the refresh token this mint read, so it removes nothing.
#[cfg(not(test))]
const PATREON_REFUSAL_SETTLE_SECONDS: u64 = 30;
#[cfg(test)]
const PATREON_REFUSAL_SETTLE_SECONDS: u64 = 0;

/// Patreon refused `link`'s refresh token (`invalid_grant`): remove the
/// stored tokens in the background, after [`PATREON_REFUSAL_SETTLE_SECONDS`].
/// A refused token is useless and is personal data kept for no purpose
/// (owner decision 2026-12-27). Access is unchanged: a refused link already
/// yields no claim and no owner fallback, before and after the removal.
fn schedule_forget_refused_tokens(app_state: &AppState, link: &PatreonLink) {
    let app = app_state.clone();
    let link = link.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(
            PATREON_REFUSAL_SETTLE_SECONDS,
        ))
        .await;
        forget_refused_tokens(&app, &link).await;
    });
}

/// Remove `link`'s stored tokens and mark it as needing a new link, if its
/// row still holds the refresh token Patreon refused. `true` when it did.
async fn forget_refused_tokens(app_state: &AppState, link: &PatreonLink) -> bool {
    match app_state
        .db_store
        .forget_patreon_tokens(
            &link.user_id,
            &link.patreon_user_id,
            link.linked_at,
            &link.refresh_token_nonce,
            Utc::now().timestamp(),
        )
        .await
    {
        Ok(true) => {
            info!(
                "Patreon refused the refresh token of patreon_user_id_prefix={}; its stored \
                 tokens are removed and the link needs a new link",
                subject_prefix(&link.patreon_user_id)
            );
            true
        }
        Ok(false) => {
            debug!(
                "Patreon link of user {} was rotated, relinked or unlinked after the refusal; \
                 nothing removed",
                link.user_id
            );
            false
        }
        Err(e) => {
            warn!(
                "Removing the refused Patreon tokens of user {} failed: {}; the next refusal \
                 tries again",
                link.user_id, e
            );
            false
        }
    }
}

async fn persist_ownership(app_state: &AppState, link: &PatreonLink, snap: &ArkavoPatreon) -> bool {
    // Persist ownership + `last_verified_at` conditionally on `(patreon_user_id, linked_at)`
    // FIRST, and only touch `patreon-campaign#<cid>` if the conditional write succeeded.
    let updated = match app_state
        .db_store
        .put_patreon_ownership(
            link.user_id,
            &link.patreon_user_id,
            link.linked_at,
            snap.campaign_id.as_deref(),
            &snap.owned_tiers,
            Some(snap.verified_at),
        )
        .await
    {
        Ok(true) => {
            if snap.campaign_id != link.campaign_id || snap.owned_tiers != link.owned_tiers {
                info!(
                    "Patreon ownership for user {} is now campaign={} with {} tiers",
                    link.user_id,
                    snap.campaign_id.as_deref().unwrap_or("none"),
                    snap.owned_tiers.ids.len()
                );
            }
            true
        }
        Ok(false) => {
            debug!(
                "Patreon link for user {} was re-linked or removed; ownership and campaign owner not stored",
                link.user_id
            );
            false
        }
        Err(e) => {
            warn!(
                "Failed to store Patreon ownership for user {}: {} — skipping campaign owner update",
                link.user_id, e
            );
            false
        }
    };
    if updated {
        record_campaign_owner(
            app_state,
            link.user_id,
            link.campaign_id.as_deref(),
            snap.campaign_id.as_deref(),
        )
        .await;
    }
    updated
}

/// Keep the `patreon-campaign#<cid>` owner row (#128) in step with what
/// Patreon said: give up a campaign the account no longer owns, and claim the
/// one it owns (idempotent, so every live read covers links made before the
/// row existed). Best-effort: it only feeds patrons' `creator_sub`.
async fn record_campaign_owner(
    app_state: &AppState,
    user_id: Uuid,
    old: Option<&str>,
    owned: Option<&str>,
) {
    let db = &app_state.db_store;
    if let Some(old) = old
        && owned != Some(old)
        && let Err(e) = db.delete_patreon_campaign_owner(old, &user_id).await
    {
        warn!(
            "Failed to give up Patreon campaign {} for user {}: {}",
            old, user_id, e
        );
    }
    let Some(cid) = owned else { return };
    match db
        .put_patreon_campaign_owner(cid, &user_id, Utc::now().timestamp())
        .await
    {
        Ok(true) => {}
        Ok(false) => warn!(
            "Patreon campaign {} is recorded for another account; user {}'s patrons get no \
             creator_sub for it",
            cid, user_id
        ),
        Err(e) => warn!(
            "Failed to record Patreon campaign {} for user {}: {}",
            cid, user_id, e
        ),
    }
}

/// A materialization failure that may still carry a successfully rotated
/// token bundle. Patreon consumes the old refresh token the moment a refresh
/// succeeds, so if the post-refresh retry fetch then fails, the rotated link
/// MUST still reach the caller for persistence — otherwise the DB keeps the
/// dead refresh token and the user is stuck fail-closed until they re-link.
#[derive(Debug)]
struct MaterializeFailure {
    error: PatreonError,
    /// Boxed to keep this out of the `Err` variant's inline size: `PatreonLink`
    /// carries the sealed token blobs, which pushed every `Result` in this
    /// module to ~304 bytes on the error path — paid on success too, since the
    /// variants share a layout.
    refreshed: Option<Box<PatreonLink>>,
    /// Owners only: the snapshot to embed despite the failure — the stored
    /// campaign and tiers with an empty membership list ([`owner_fallback`]). Cached (insert-if-absent)
    /// for [`PATREON_FAILURE_CACHE_TTL_SECONDS`], so a recovered creator regains
    /// memberships within that window, not on the very next mint.
    fallback: Option<Box<ArkavoPatreon>>,
}

impl From<PatreonError> for MaterializeFailure {
    fn from(error: PatreonError) -> Self {
        Self {
            error,
            refreshed: None,
            fallback: None,
        }
    }
}

/// Whether a link's granted scopes include `scope`. An empty scope string
/// (not recorded) is given the benefit of the doubt; a recorded list without
/// it skips that part of the read, since Patreon cannot answer it and
/// re-asking on every mint would only add latency. Such a link must re-link.
fn scopes_allow(scopes: &str, scope: &str) -> bool {
    scopes.trim().is_empty() || scope_granted(scopes, scope)
}

/// Whether a recorded scope list names `scope`; an unrecorded one does not.
/// Used for `campaigns`: asking `/identity` for the owned campaign without
/// it could fail the whole read, memberships included, so it is only asked
/// for when known to be granted.
fn scope_granted(scopes: &str, scope: &str) -> bool {
    scopes.split_whitespace().any(|s| s == scope)
}

/// The `role` an [`ArkavoPatreon`] snapshot (and the stored link row) carries:
/// derived from whether the Patreon account owns a campaign, never from the
/// client (#99). One account is often both patron and creator.
const ROLE_CREATOR: &str = "creator";
const ROLE_CONSUMER: &str = "consumer";

fn role_for(campaign_id: &Option<String>) -> &'static str {
    if campaign_id.is_some() {
        ROLE_CREATOR
    } else {
        ROLE_CONSUMER
    }
}

/// Produce the snapshot for a link. The returned `Option<PatreonLink>` is
/// `Some` iff a token refresh happened and the caller should persist the
/// rotated tokens. Any unrecoverable failure propagates — the caller fails
/// closed (omits the claim, doesn't cache) — but the failure still carries a
/// rotated link when the refresh itself succeeded, and an owner's fallback.
///
/// One `/identity` read returns the memberships (the campaigns the account
/// is a patron of — a creator is a patron of Arkavo's campaign to publish,
/// #91) and, with the `campaigns` scope, the campaign the account owns. An
/// owner's snapshot is `role=creator` and carries that campaign and every
/// tier of it (#99: Creator gates each archive on a tier, so the campaign
/// value alone opens none of the creator's own content). Without the
/// `campaigns` scope the stored campaign (from a link made before #99) is
/// kept as it was.
#[cfg(test)]
async fn materialize_from_link(
    state: &PatreonState,
    link: &PatreonLink,
) -> Result<(ArkavoPatreon, Option<PatreonLink>), MaterializeFailure> {
    materialize_from_link_inner(None, state, link).await
}

async fn materialize_from_link_inner(
    app_state: Option<&AppState>,
    state: &PatreonState,
    link: &PatreonLink,
) -> Result<(ArkavoPatreon, Option<PatreonLink>), MaterializeFailure> {
    // The tokens are gone: the same outcome as the refusal that removed them,
    // without asking Patreon again.
    if link.relink_required_at.is_some() {
        return Err(PatreonError::RefreshRefused.into());
    }
    let sealer = state.sealer.as_ref().ok_or(PatreonError::NotConfigured)?;

    let access_plain = open_patreon_token(
        sealer,
        &link.user_id,
        "access",
        &SealedToken {
            wrapped_dek: link.wrapped_dek.clone(),
            nonce: link.access_token_nonce.clone(),
            ciphertext: link.access_token_ct.clone(),
        },
    )
    .await?;
    let access_token = String::from_utf8(access_plain)
        .map_err(|_| PatreonError::Crypto("access token not UTF-8 after decrypt".into()))?;

    let now = Utc::now().timestamp();
    let query = IdentityQuery {
        memberships: scopes_allow(&link.scopes, PATREON_MEMBERSHIPS_SCOPE),
        owned_campaign: scope_granted(&link.scopes, PATREON_CAMPAIGNS_SCOPE),
    };
    if !query.memberships {
        info!(
            "Patreon link for patreon_user_id_prefix={} lacks the {} scope; no memberships \
             (re-link to grant it)",
            subject_prefix(&link.patreon_user_id),
            PATREON_MEMBERSHIPS_SCOPE
        );
    }

    let (read, refreshed, access_token) = if query.memberships || query.owned_campaign {
        match fetch_identity_with_refresh(app_state, state, link, &access_token, query).await {
            Ok(v) => v,
            Err(failure) => {
                // Fail closed on permanent OAuth revocation / config / crypto
                // errors; only transient upstream outages may use owner_fallback.
                let fallback = if is_permanent_auth_or_config_error(&failure.error) {
                    None
                } else {
                    owner_fallback(link, now).map(Box::new)
                };
                return Err(MaterializeFailure {
                    fallback,
                    ..failure
                });
            }
        }
    } else {
        (IdentityRead::default(), None, access_token)
    };

    // `None`: not asked (no `campaigns` scope), so keep the stored campaign.
    let campaign_id = read
        .owned_campaign
        .unwrap_or_else(|| link.campaign_id.clone());
    // A read Patreon answered without the display fields is cached only
    // briefly, so the names come back at the next read rather than in 5 min.
    let mut degraded = read.degraded;
    let owned_tiers = match campaign_id.as_deref() {
        None => OwnedCampaignTiers::default(),
        Some(cid) => {
            // Stored tiers belong to the stored campaign only.
            let stored = if link.campaign_id.as_deref() == Some(cid) {
                link.owned_tiers.clone()
            } else {
                OwnedCampaignTiers::default()
            };
            let stored_name = stored.name.clone();
            let (mut tiers, tiers_degraded) =
                owned_campaign_tiers(state, link, cid, &access_token, stored).await;
            degraded |= tiers_degraded;
            // The name comes from `/identity` (asked only with `campaigns`);
            // without it, the stored one.
            tiers.name = read.campaign_names.get(cid).cloned().or(stored_name);
            tiers
        }
    };
    let snap = ArkavoPatreon {
        role: role_for(&campaign_id).into(),
        patreon_user_id: link.patreon_user_id.clone(),
        campaign_id,
        memberships: read.memberships,
        owned_tiers,
        verified_at: now,
        cache_expires_at: now
            + if degraded {
                PATREON_FAILURE_CACHE_TTL_SECONDS
            } else {
                PATREON_CACHE_TTL_SECONDS
            },
    };
    Ok((snap, refreshed))
}

/// What an `/identity` read asks for.
#[derive(Debug, Clone, Copy)]
struct IdentityQuery {
    memberships: bool,
    owned_campaign: bool,
}

/// What an `/identity` read returned. `owned_campaign` is `None` when it was
/// not asked for, `Some(None)` when Patreon says the account owns none.
#[derive(Debug, Default)]
struct IdentityRead {
    memberships: Vec<ArkavoPatreonMembership>,
    owned_campaign: Option<Option<String>>,
    /// Campaign id to display name, for every campaign the read included.
    campaign_names: HashMap<String, String>,
    /// Patreon refused the name field, so the read was made without it.
    degraded: bool,
}

/// Read the linked identity, transparently refreshing the access token once
/// if Patreon returns 401 (token expired/revoked). Returns the read, the
/// rotated [`PatreonLink`] when a refresh happened (the caller persists it),
/// and the access token that worked (so the tier read after it uses the
/// refreshed one). The retry is authoritative (a second 401 propagates rather
/// than looping). If the retry fails after a successful refresh, the error
/// carries the rotated link — the old refresh token is already consumed, so
/// the caller must still persist.
///
/// Concurrency note: two simultaneous mints for the same user can both refresh.
/// Patreon rotates the refresh token on use, so the slower refresh may fail (it
/// reused an already-consumed refresh token) — that mint just fails closed for
/// that request, and persistence is last-writer-wins. Acceptable for the read
/// path; fully serializing refreshes (distributed lock / conditional update) is
/// intentionally out of scope here (tracked in #36).
async fn fetch_identity_with_refresh(
    app_state: Option<&AppState>,
    state: &PatreonState,
    link: &PatreonLink,
    access_token: &str,
    query: IdentityQuery,
) -> Result<(IdentityRead, Option<PatreonLink>, String), MaterializeFailure> {
    match fetch_identity_read(&state.http, access_token, &state.identity_url, query).await {
        Ok(read) => Ok((read, None, access_token.to_string())),
        Err(PatreonError::Unauthorized) => {
            let sealer = state.sealer.as_ref().ok_or(PatreonError::NotConfigured)?;
            let oauth = state.oauth.as_ref().ok_or(PatreonError::NotConfigured)?;
            let Some(client) = oauth.client_by_id(&link.client_id) else {
                warn!(
                    "Patreon link for patreon_user_id_prefix={} was issued by client_id no longer configured; cannot refresh",
                    subject_prefix(&link.patreon_user_id)
                );
                return Err(PatreonError::NotConfigured.into());
            };
            info!(
                "Patreon access token rejected (401) for patreon_user_id_prefix={}; refreshing",
                subject_prefix(&link.patreon_user_id)
            );

            let refresh_plain = open_patreon_token(
                sealer,
                &link.user_id,
                "refresh",
                &SealedToken {
                    wrapped_dek: link.wrapped_dek.clone(),
                    nonce: link.refresh_token_nonce.clone(),
                    ciphertext: link.refresh_token_ct.clone(),
                },
            )
            .await?;
            let refresh_token = String::from_utf8(refresh_plain).map_err(|_| {
                PatreonError::Crypto("refresh token not UTF-8 after decrypt".into())
            })?;

            let new_tokens =
                match refresh_access_token(&state.http, client, &refresh_token, &state.token_url)
                    .await
                {
                    Ok(t) => t,
                    Err(refused @ (PatreonError::InvalidGrant | PatreonError::RefreshRefused)) => {
                        // A concurrent mint may have already rotated this single-use
                        // refresh token. Re-read `patreon_tokens`: if the same link
                        // now carries a newer `refresh_token_nonce`, retry `/identity`
                        // once with the freshly stored access token instead of
                        // treating the race loser as permanently revoked.
                        if let Some(app) = app_state
                            && let Ok(Some(fresh)) = app.db_store.get_patreon_link(link.user_id).await
                            && fresh.patreon_user_id == link.patreon_user_id
                            && fresh.linked_at == link.linked_at
                            && fresh.refresh_token_nonce != link.refresh_token_nonce
                            && let Ok(fresh_plain) = open_patreon_token(
                                sealer,
                                &fresh.user_id,
                                "access",
                                &SealedToken {
                                    wrapped_dek: fresh.wrapped_dek.clone(),
                                    nonce: fresh.access_token_nonce.clone(),
                                    ciphertext: fresh.access_token_ct.clone(),
                                },
                            )
                            .await
                            && let Ok(fresh_access) = String::from_utf8(fresh_plain)
                        {
                            return match fetch_identity_read(
                                &state.http,
                                &fresh_access,
                                &state.identity_url,
                                query,
                            )
                            .await
                            {
                                Ok(read) => Ok((read, None, fresh_access)),
                                Err(err) => Err(err.into()),
                            };
                        }
                        if matches!(refused, PatreonError::RefreshRefused)
                            && let Some(app) = app_state
                        {
                            schedule_forget_refused_tokens(app, link);
                        }
                        return Err(refused.into());
                    }
                    Err(e) => return Err(e.into()),
                };

            // Re-seal both rotated tokens under ONE fresh DEK in a single KMS
            // round-trip, bound to per-user AAD & EncryptionContext.
            let (sealed_access, sealed_refresh) = seal_patreon_pair(
                sealer,
                &link.user_id,
                new_tokens.access_token.as_bytes(),
                new_tokens.refresh_token.as_bytes(),
            )
            .await?;
            let now = Utc::now().timestamp();
            let refreshed_link =
                merge_refreshed_link(link, &new_tokens, sealed_access, sealed_refresh, now);

            // Persist the single-use rotated refresh token IMMEDIATELY (CAS on
            // the prior refresh_token_nonce) BEFORE making the retry HTTP call
            // so a slow/failing retry or process crash never strands the user.
            let unpersisted = if let Some(app) = app_state {
                persist_rotated_tokens(
                    app,
                    link.user_id,
                    Some(refreshed_link),
                    Some(link.refresh_token_nonce.as_slice()),
                )
                .await;
                None
            } else {
                Some(refreshed_link)
            };

            match fetch_identity_read(
                &state.http,
                &new_tokens.access_token,
                &state.identity_url,
                query,
            )
            .await
            {
                Ok(read) => Ok((read, unpersisted, new_tokens.access_token)),
                Err(error) => Err(MaterializeFailure {
                    error,
                    refreshed: unpersisted.map(Box::new),
                    fallback: None,
                }),
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// The `/identity` URL for a read: the memberships with their campaigns and
/// entitled tiers (needs `identity.memberships`) and/or the owned `campaign`
/// relationship (needs `campaigns`). We never request the `email` field —
/// minimum-PII, never read.
fn identity_read_url(identity_url: &str, query: IdentityQuery, names: bool) -> String {
    let mut include: Vec<&str> = Vec::new();
    if query.memberships {
        include.extend([
            "memberships",
            "memberships.currently_entitled_tiers",
            "memberships.campaign",
        ]);
    }
    if query.owned_campaign {
        include.push("campaign");
    }
    let mut url = format!("{}?include={}", identity_url, include.join(","));
    if query.memberships {
        url.push_str("&fields%5Bmember%5D=patron_status&fields%5Btier%5D=title");
    }
    // Every campaign included (memberships' and the owned one) gets its
    // display name, for the entity view only.
    if names && (query.memberships || query.owned_campaign) {
        url.push_str("&fields%5Bcampaign%5D=name");
    }
    url
}

/// GET a Patreon document as JSON, asking `url` first and, if Patreon
/// answers 400, `without_view_fields` once. Only the first asks for the
/// display fields (campaign names, tier amounts): a refusal of those must
/// never cost a read that entitlements depend on, or every mint would fail
/// closed over a display name. With the document, whether that retry was
/// needed: the snapshot is then cached only briefly, so the names return
/// soon.
async fn get_patreon_json(
    http: &reqwest::Client,
    access_token: &str,
    url: &str,
    without_view_fields: &str,
    what: &str,
) -> Result<(serde_json::Value, bool), PatreonError> {
    let send = |url: &str| http.get(url).bearer_auth(access_token).send();
    let mut resp = send(url)
        .await
        .map_err(|e| PatreonError::Api(format!("{what} GET: {e}")))?;
    let refused = resp.status() == reqwest::StatusCode::BAD_REQUEST && url != without_view_fields;
    if refused {
        warn!(
            "Patreon refused the view-only fields on the {what} read (400); reading without them"
        );
        resp = send(without_view_fields)
            .await
            .map_err(|e| PatreonError::Api(format!("{what} GET: {e}")))?;
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(identity_fetch_error(status, &body));
    }
    let body = resp
        .json()
        .await
        .map_err(|e| PatreonError::Api(format!("{what} JSON parse: {e}")))?;
    Ok((body, refused))
}

/// One `/identity` round-trip for what `query` asks: campaign id +
/// patron_status + tier ids per membership, and the owned campaign.
async fn fetch_identity_read(
    http: &reqwest::Client,
    access_token: &str,
    identity_url: &str,
    query: IdentityQuery,
) -> Result<IdentityRead, PatreonError> {
    let (body, degraded) = get_patreon_json(
        http,
        access_token,
        &identity_read_url(identity_url, query, true),
        &identity_read_url(identity_url, query, false),
        "identity",
    )
    .await?;
    let campaign_names = campaign_names_from_included(&body);
    let mut memberships = if query.memberships {
        parse_memberships_from_identity(&body)
    } else {
        Vec::new()
    };
    for m in &mut memberships {
        m.campaign_name = campaign_names.get(&m.campaign_id).cloned();
    }
    Ok(IdentityRead {
        memberships,
        owned_campaign: query.owned_campaign.then(|| find_campaign_id(&body)),
        campaign_names,
        degraded,
    })
}

/// The owned campaign's tiers: fetched from Patreon, or `stored` when the
/// fetch cannot run (a non-numeric campaign id, a recorded scope list
/// without `campaigns`) or fails. Never an error: a Patreon outage must not
/// lock a creator out of their own content. `true` when Patreon refused the
/// tier amounts and the ladder was read without them.
async fn owned_campaign_tiers(
    state: &PatreonState,
    link: &PatreonLink,
    campaign_id: &str,
    access_token: &str,
    stored: OwnedCampaignTiers,
) -> (OwnedCampaignTiers, bool) {
    if !is_patreon_id(campaign_id) {
        return (stored, false);
    }
    if !scopes_allow(&link.scopes, PATREON_CAMPAIGNS_SCOPE) {
        info!(
            "Patreon link for patreon_user_id_prefix={} lacks the {} scope; keeping its {} \
             stored tiers (re-link to grant it)",
            subject_prefix(&link.patreon_user_id),
            PATREON_CAMPAIGNS_SCOPE,
            stored.ids.len()
        );
        return (stored, false);
    }
    match fetch_campaign_tiers(&state.http, access_token, &state.campaigns_url, campaign_id).await {
        Ok(read) => read,
        Err(e) => {
            warn!(
                "Patreon tier fetch failed for campaign {}: {} — keeping the {} stored tiers",
                campaign_id,
                e,
                stored.ids.len()
            );
            (stored, false)
        }
    }
}

/// Read a campaign's tier ladder: `GET <campaigns_url>/<cid>?include=tiers`
/// with tier titles — the same ladder Creator's protect sheet loads. Needs
/// the `campaigns` scope.
async fn fetch_campaign_tiers(
    http: &reqwest::Client,
    access_token: &str,
    campaigns_url: &str,
    campaign_id: &str,
) -> Result<(OwnedCampaignTiers, bool), PatreonError> {
    let url = format!("{campaigns_url}/{campaign_id}?include=tiers&fields%5Btier%5D=title");
    let (body, degraded) = get_patreon_json(
        http,
        access_token,
        &format!("{url},amount_cents,published"),
        &url,
        "campaign",
    )
    .await?;
    parse_campaign_tiers(&body, campaign_id)
        .map(|tiers| (tiers, degraded))
        .ok_or_else(|| PatreonError::Api("campaign response has no tiers for the campaign".into()))
}

/// Parse a `/campaigns/<cid>?include=tiers` document. The tier list is the
/// campaign's `tiers` relationship; titles come from the `included` tier
/// entries and slugify exactly as a membership's do. `None` when the
/// document is not the requested campaign or has no `tiers` relationship
/// (keep the stored tiers rather than replace them with nothing); a present
/// but empty relationship is a campaign with no tiers.
pub(crate) fn parse_campaign_tiers(
    body: &serde_json::Value,
    campaign_id: &str,
) -> Option<OwnedCampaignTiers> {
    let data = body.get("data")?;
    if data.get("id").and_then(|v| v.as_str()) != Some(campaign_id) {
        return None;
    }
    let listed = data
        .get("relationships")?
        .get("tiers")?
        .get("data")?
        .as_array()?;
    let empty = Vec::new();
    let included = body
        .get("included")
        .and_then(|v| v.as_array())
        .unwrap_or(&empty);
    let slug_by_id = tier_slugs_by_id(included);
    let mut tiers = OwnedCampaignTiers::default();
    for id in listed
        .iter()
        .filter_map(|t| t.get("id").and_then(|v| v.as_str()))
    {
        if !tiers.ids.iter().any(|t| t == id) {
            tiers.ids.push(id.to_string());
            tiers.ladder.push(owned_tier(included, id));
        }
        if let Some(slug) = slug_by_id.get(id)
            && !tiers.slugs.contains(slug)
        {
            tiers.slugs.push(slug.clone());
        }
    }
    Some(tiers)
}

/// A tier of the ladder, with whatever of `title`, `amount_cents` and
/// `published` its `included` entry carries.
fn owned_tier(included: &[serde_json::Value], id: &str) -> OwnedTier {
    let attrs = included
        .iter()
        .find(|e| {
            e.get("type").and_then(|v| v.as_str()) == Some("tier")
                && e.get("id").and_then(|v| v.as_str()) == Some(id)
        })
        .and_then(|e| e.get("attributes"));
    OwnedTier {
        id: id.to_string(),
        title: attrs
            .and_then(|a| a.get("title"))
            .and_then(|v| v.as_str())
            .and_then(display_text),
        amount_cents: attrs
            .and_then(|a| a.get("amount_cents"))
            .and_then(|v| v.as_i64()),
        published: attrs
            .and_then(|a| a.get("published"))
            .and_then(|v| v.as_bool()),
    }
}

/// Campaign id to display name, from the `campaign` entries of a JSON:API
/// `included` array.
fn campaign_names_from_included(body: &serde_json::Value) -> HashMap<String, String> {
    let empty = Vec::new();
    let included = body
        .get("included")
        .and_then(|v| v.as_array())
        .unwrap_or(&empty);
    included
        .iter()
        .filter(|e| e.get("type").and_then(|v| v.as_str()) == Some("campaign"))
        .filter_map(|e| {
            let id = e.get("id").and_then(|v| v.as_str())?;
            let name = e
                .get("attributes")
                .and_then(|a| a.get("name"))
                .and_then(|v| v.as_str())
                .and_then(display_text)?;
            Some((id.to_string(), name))
        })
        .collect()
}

/// Longest a campaign name or tier title is kept, in UTF-8 bytes.
const DISPLAY_TEXT_MAX_BYTES: usize = 64;

/// Creator-supplied display text, trimmed, without control characters, and
/// cut to [`DISPLAY_TEXT_MAX_BYTES`] on a character boundary. Blank is none.
fn display_text(raw: &str) -> Option<String> {
    let mut out = String::new();
    for ch in raw.trim().chars().filter(|c| !c.is_control()) {
        if out.len() + ch.len_utf8() > DISPLAY_TEXT_MAX_BYTES {
            break;
        }
        out.push(ch);
    }
    let out = out.trim_end().to_string();
    (!out.is_empty()).then_some(out)
}

/// Index the `tier` entries of a JSON:API `included` array by id, to the
/// slug each title contributes. Every tier with a (non-blank) title gets a
/// non-empty, stable slug. Latin titles slugify to the creator's vocabulary;
/// a title that is all non-ASCII (e.g. Japanese/emoji) slugifies to empty, so
/// fall back to the numeric tier id — deterministic and unique, so
/// international creators' tiers are still gateable. The Creator app applies
/// the same fallback at tag time.
fn tier_slugs_by_id(included: &[serde_json::Value]) -> HashMap<&str, String> {
    let mut out = HashMap::new();
    for entry in included {
        if entry.get("type").and_then(|v| v.as_str()) != Some("tier") {
            continue;
        }
        let Some(id) = entry.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(title) = entry
            .get("attributes")
            .and_then(|a| a.get("title"))
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        if !title.trim().is_empty() {
            let slug = slugify_tier(title);
            let slug = if slug.is_empty() {
                format!("tier-{id}")
            } else if slug.strip_prefix("tier-").is_some_and(is_patreon_id) {
                // Drop `tier-<digits>` impersonation titles so a tier cannot
                // spoof another tier's id-based slug in `tier_slugs`.
                continue;
            } else {
                slug
            };
            out.insert(id, slug);
        }
    }
    out
}

/// Parse the Patreon JSON:API document into our membership shape.
///
/// JSON:API stores memberships in the `included` array (type=`member`), with
/// each member's relationships pointing at its `campaign` and
/// `currently_entitled_tiers`. We walk the `included` array twice: first to
/// index tiers by id (no embedded attributes we need; tier presence is the
/// signal), then to build the member rows.
pub(crate) fn parse_memberships_from_identity(
    body: &serde_json::Value,
) -> Vec<ArkavoPatreonMembership> {
    let Some(included) = body.get("included").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    // First pass: index tier id -> slugified title so each membership can
    // surface the creator's own tier vocabulary, not just opaque ids.
    let tier_slug_by_id = tier_slugs_by_id(included);

    let mut out = Vec::new();
    for entry in included {
        if entry.get("type").and_then(|v| v.as_str()) != Some("member") {
            continue;
        }
        let campaign_id = entry
            .get("relationships")
            .and_then(|r| r.get("campaign"))
            .and_then(|c| c.get("data"))
            .and_then(|d| d.get("id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let Some(campaign_id) = campaign_id else {
            continue;
        };
        let patron_status = entry
            .get("attributes")
            .and_then(|a| a.get("patron_status"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let entitled_ids: Vec<&str> = entry
            .get("relationships")
            .and_then(|r| r.get("currently_entitled_tiers"))
            .and_then(|t| t.get("data"))
            .and_then(|d| d.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.get("id").and_then(|v| v.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        let tier_ids: Vec<String> = entitled_ids.iter().map(|s| s.to_string()).collect();
        // Deduplicate: slugify is not injective (two distinct titles can
        // collapse to one slug), so the slug set may be smaller than
        // tier_ids — they are an independent set, not a parallel array.
        let mut tier_slugs: Vec<String> = Vec::new();
        for id in &entitled_ids {
            if let Some(slug) = tier_slug_by_id.get(id)
                && !tier_slugs.contains(slug)
            {
                tier_slugs.push(slug.clone());
            }
        }
        out.push(ArkavoPatreonMembership {
            creator_sub: None,
            campaign_name: None,
            campaign_id,
            patron_status,
            tier_ids,
            tier_slugs,
        });
    }
    out
}

// --------- Helpers (copied from apple_signin to avoid cross-module coupling) ---------

/// Maximum length (bytes/ASCII chars) of a slugified tier title, matching
/// `DISPLAY_TEXT_MAX_BYTES` so long Patreon tier titles cannot push CWTs past
/// the 128 KiB HTTP/2 header limit.
const MAX_TIER_SLUG_LEN: usize = 64;

/// Slugify a Patreon tier title to the campaign-qualified entitlement form
/// the platform expects: lowercase ASCII alphanumerics, runs of other
/// characters collapsed to a single '-', trimmed, capped at [`MAX_TIER_SLUG_LEN`].
pub(crate) fn slugify_tier(title: &str) -> String {
    let mut out = String::with_capacity(title.len().min(MAX_TIER_SLUG_LEN));
    let mut prev_dash = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= MAX_TIER_SLUG_LEN {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

// `patron_status` that confers entitlement. `declined_patron` (failed
// payment) and `former_patron` get nothing.
use crate::cwt::ACTIVE_PATRON;

/// The Patreon campaign entitlements for a materialized snapshot — what the
/// platform's arkavo-mode ERS passes through as direct entitlements in place
/// of deriving them from `arkavo_patreon` itself. That ERS only lowercases,
/// so every value here must already be canonical.
///
/// - each `active_patron` membership with a numeric campaign id gets
///   `campaign/value/<cid>` and, per currently entitled tier, both
///   `campaign-tier/value/<cid>_<slug>` (the creator's vocabulary) and
///   `campaign-tier/value/<cid>_tier-<tier_id>` (rename-proof, #42);
/// - a `role=creator` link gets `campaign/value/<cid>` for the campaign it
///   owns and, for every tier of it, the same two `campaign-tier` forms (#99:
///   every archive Creator protects requires a tier).
///
/// A title slug shaped like the id form (`tier-<digits>`) is never emitted
/// as a slug (see [`is_emittable_slug`]). A stale snapshot yields nothing,
/// as does any id or slug that is not in canonical form (it could only come from a corrupt cache row, and would
/// otherwise put a `/` or `_` inside an FQN). Order is stable; no duplicates.
pub(crate) fn campaign_entitlements(snap: &ArkavoPatreon, now: i64) -> Vec<String> {
    use crate::constants::{PATREON_CAMPAIGN_FQN_PREFIX, PATREON_CAMPAIGN_TIER_FQN_PREFIX};
    if snap.cache_expires_at < now {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    let mut push_campaign = |cid: &str, slugs: &[String], ids: &[String]| {
        let values = std::iter::once(format!("{PATREON_CAMPAIGN_FQN_PREFIX}{cid}"))
            .chain(
                slugs
                    .iter()
                    .filter(|s| is_emittable_slug(s))
                    .map(|slug| format!("{PATREON_CAMPAIGN_TIER_FQN_PREFIX}{cid}_{slug}")),
            )
            .chain(
                ids.iter()
                    .filter(|t| is_patreon_id(t))
                    .map(|id| format!("{PATREON_CAMPAIGN_TIER_FQN_PREFIX}{cid}_tier-{id}")),
            );
        for v in values {
            if !out.contains(&v) {
                out.push(v);
            }
        }
    };
    if snap.role == "creator"
        && let Some(cid) = snap.campaign_id.as_deref().filter(|c| is_patreon_id(c))
    {
        push_campaign(cid, &snap.owned_tiers.slugs, &snap.owned_tiers.ids);
    }
    for m in &snap.memberships {
        if m.patron_status.as_deref() != Some(ACTIVE_PATRON) || !is_patreon_id(&m.campaign_id) {
            continue;
        }
        push_campaign(&m.campaign_id, &m.tier_slugs, &m.tier_ids);
    }
    out
}

/// Patreon campaign and tier ids are decimal strings.
fn is_patreon_id(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// A title slug that may be emitted: exactly what [`slugify_tier`] can
/// produce (non-empty), and not shaped like the id form. A tier titled
/// "Tier 10234567" slugifies to `tier-10234567`, which is the id form of
/// tier 10234567 — emitting it would let that tier's patrons open the other
/// tier's id-tagged content. Nothing legitimate is lost: the non-ASCII
/// fallback slug `tier-<own id>` is already emitted by the id form.
fn is_emittable_slug(s: &str) -> bool {
    !s.is_empty() && slugify_tier(s) == s && !s.strip_prefix("tier-").is_some_and(is_patreon_id)
}

fn subject_prefix(sub: &str) -> &str {
    match sub.char_indices().nth(8) {
        Some((byte_idx, _)) => &sub[..byte_idx],
        None => sub,
    }
}

fn extract_authenticated_user_id(
    app_state: &AppState,
    headers: &HeaderMap,
) -> Result<Uuid, PatreonError> {
    let token_header = headers
        .get("X-Auth-Token")
        .ok_or(PatreonError::MissingAuth)?;
    let token_str = token_header
        .to_str()
        .map_err(|_| PatreonError::MissingAuth)?;
    let claims = crate::authn::verify_passkey_sign_in(app_state, token_str)
        .map_err(|_| PatreonError::MissingAuth)?;
    Uuid::parse_str(&claims.sub).map_err(|_| PatreonError::MissingAuth)
}

// Avoid a "PATREON_CAMPAIGN_MEMBERS_URL_TEMPLATE unused" warning: the
// constant is exported for the future creator-side roster query path
// (planned: webhook-driven cache warm-up), and tests reference it.
#[allow(dead_code)]
fn _campaign_members_url_used() -> &'static str {
    PATREON_CAMPAIGN_MEMBERS_URL_TEMPLATE
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_memberships_extracts_active_patron_with_tiers() {
        let body = json!({
            "data": {"id": "user-1", "type": "user"},
            "included": [
                {
                    "type": "member",
                    "id": "m1",
                    "attributes": {"patron_status": "active_patron"},
                    "relationships": {
                        "campaign": {"data": {"id": "camp-gold", "type": "campaign"}},
                        "currently_entitled_tiers": {
                            "data": [
                                {"id": "tier-1", "type": "tier"},
                                {"id": "tier-2", "type": "tier"}
                            ]
                        }
                    }
                },
                {"type": "tier", "id": "tier-1", "attributes": {"title": "Gold Tier"}},
                {"type": "tier", "id": "tier-2", "attributes": {"title": "VIP+ Access!"}}
            ]
        });
        let parsed = parse_memberships_from_identity(&body);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].campaign_id, "camp-gold");
        assert_eq!(parsed[0].patron_status.as_deref(), Some("active_patron"));
        assert_eq!(parsed[0].tier_ids, vec!["tier-1", "tier-2"]);
        // Tier titles are slugified into the creator's vocabulary, in the
        // same order as the entitled tiers.
        assert_eq!(parsed[0].tier_slugs, vec!["gold-tier", "vip-access"]);
    }

    fn campaign_snap(
        role: &str,
        campaign_id: Option<&str>,
        memberships: Vec<ArkavoPatreonMembership>,
    ) -> ArkavoPatreon {
        ArkavoPatreon {
            role: role.into(),
            patreon_user_id: "999".into(),
            campaign_id: campaign_id.map(Into::into),
            memberships,
            owned_tiers: Default::default(),
            verified_at: 1_000,
            cache_expires_at: 2_000,
        }
    }

    fn membership(
        cid: &str,
        status: Option<&str>,
        ids: &[&str],
        slugs: &[&str],
    ) -> ArkavoPatreonMembership {
        ArkavoPatreonMembership {
            creator_sub: None,
            campaign_name: None,
            campaign_id: cid.into(),
            patron_status: status.map(Into::into),
            tier_ids: ids.iter().map(|t| t.to_string()).collect(),
            tier_slugs: slugs.iter().map(|t| t.to_string()).collect(),
        }
    }

    const C: &str = "https://patreon.arkavo.com/attr/campaign/value/";
    const CT: &str = "https://patreon.arkavo.com/attr/campaign-tier/value/";

    #[test]
    fn active_patron_gets_campaign_and_both_tier_forms() {
        let snap = campaign_snap(
            "consumer",
            None,
            vec![membership(
                "123",
                Some("active_patron"),
                &["55"],
                &["gold-tier"],
            )],
        );
        assert_eq!(
            campaign_entitlements(&snap, 1_500),
            vec![
                format!("{C}123"),
                format!("{CT}123_gold-tier"),
                format!("{CT}123_tier-55"),
            ]
        );
    }

    #[test]
    fn free_follower_gets_campaign_only() {
        let snap = campaign_snap(
            "consumer",
            None,
            vec![membership("123", Some("active_patron"), &[], &[])],
        );
        assert_eq!(campaign_entitlements(&snap, 1_500), vec![format!("{C}123")]);
    }

    #[test]
    fn only_active_patrons_qualify() {
        let snap = campaign_snap(
            "consumer",
            None,
            vec![
                membership("1", Some("declined_patron"), &["5"], &["gold"]),
                membership("2", Some("former_patron"), &["6"], &["gold"]),
                membership("3", None, &["7"], &["gold"]),
            ],
        );
        assert!(campaign_entitlements(&snap, 1_500).is_empty());
    }

    #[test]
    fn stale_snapshot_yields_nothing() {
        let snap = campaign_snap(
            "creator",
            Some("42"),
            vec![membership("123", Some("active_patron"), &["55"], &["gold"])],
        );
        assert!(campaign_entitlements(&snap, 2_001).is_empty());
    }

    #[test]
    fn creator_gets_owned_campaign_plus_own_memberships() {
        let snap = campaign_snap(
            "creator",
            Some("42"),
            vec![membership("123", Some("active_patron"), &[], &[])],
        );
        assert_eq!(
            campaign_entitlements(&snap, 1_500),
            vec![format!("{C}42"), format!("{C}123")]
        );
        // A consumer's snapshot never carries an owned campaign, but even a
        // stray one is not honoured without role=creator.
        let consumer = campaign_snap("consumer", Some("42"), vec![]);
        assert!(campaign_entitlements(&consumer, 1_500).is_empty());
    }

    fn owned(ids: &[&str], slugs: &[&str]) -> OwnedCampaignTiers {
        OwnedCampaignTiers {
            name: None,
            ladder: Vec::new(),
            ids: ids.iter().map(|t| t.to_string()).collect(),
            slugs: slugs.iter().map(|t| t.to_string()).collect(),
        }
    }

    #[test]
    fn creator_gets_every_owned_tier_in_both_forms() {
        // #99: Creator gates every archive on campaign + a tier, so the
        // campaign value alone opens none of the creator's own content.
        let snap = ArkavoPatreon {
            owned_tiers: owned(&["10", "11"], &["free", "supporter"]),
            ..campaign_snap(
                "creator",
                Some("42"),
                vec![membership("123", Some("active_patron"), &["55"], &["gold"])],
            )
        };
        assert_eq!(
            campaign_entitlements(&snap, 1_500),
            vec![
                format!("{C}42"),
                format!("{CT}42_free"),
                format!("{CT}42_supporter"),
                format!("{CT}42_tier-10"),
                format!("{CT}42_tier-11"),
                format!("{C}123"),
                format!("{CT}123_gold"),
                format!("{CT}123_tier-55"),
            ]
        );
    }

    #[test]
    fn owned_tiers_need_role_creator_and_a_canonical_campaign() {
        let tiers = owned(&["10"], &["free"]);
        // A stray owned list on a consumer snapshot is not honoured.
        let consumer = ArkavoPatreon {
            owned_tiers: tiers.clone(),
            ..campaign_snap("consumer", Some("42"), vec![])
        };
        assert!(campaign_entitlements(&consumer, 1_500).is_empty());
        // Nor on a creator whose campaign id is not canonical.
        let odd = ArkavoPatreon {
            owned_tiers: tiers.clone(),
            ..campaign_snap("creator", Some("42/x"), vec![])
        };
        assert!(campaign_entitlements(&odd, 1_500).is_empty());
        // Non-canonical ids and slugs, and an id-shaped slug, are dropped as
        // for memberships.
        let creator = ArkavoPatreon {
            owned_tiers: owned(&["10", "x1"], &["free", "Gold", "tier-99", "a_b"]),
            ..campaign_snap("creator", Some("42"), vec![])
        };
        assert_eq!(
            campaign_entitlements(&creator, 1_500),
            vec![
                format!("{C}42"),
                format!("{CT}42_free"),
                format!("{CT}42_tier-10"),
            ]
        );
        // Stale: nothing at all.
        assert!(campaign_entitlements(&creator, 2_001).is_empty());
    }

    #[test]
    fn parse_campaign_tiers_reads_the_ladder() {
        let body = serde_json::json!({
            "data": {
                "id": "42",
                "type": "campaign",
                "relationships": {"tiers": {"data": [
                    {"id": "10", "type": "tier"},
                    {"id": "11", "type": "tier"},
                    {"id": "12", "type": "tier"},
                    {"id": "13", "type": "tier"},
                    {"id": "14", "type": "tier"}
                ]}}
            },
            "included": [
                {"type": "tier", "id": "10", "attributes": {"title": "Free"}},
                {"type": "tier", "id": "11", "attributes": {"title": "Supporter"}},
                // Collides with "Supporter": one slug, both ids.
                {"type": "tier", "id": "12", "attributes": {"title": "supporter!"}},
                // All non-ASCII: the id fallback, as at tag time.
                {"type": "tier", "id": "13", "attributes": {"title": "サポーター"}},
                // No title: id form only.
                {"type": "tier", "id": "14", "attributes": {}},
                {"type": "tier", "id": "99", "attributes": {"title": "Not listed"}}
            ]
        });
        let tiers = parse_campaign_tiers(&body, "42").expect("tiers");
        assert_eq!(tiers.ids, vec!["10", "11", "12", "13", "14"]);
        assert_eq!(tiers.slugs, vec!["free", "supporter", "tier-13"]);
    }

    #[test]
    fn parse_campaign_tiers_refuses_another_campaign_or_no_relationship() {
        let other = serde_json::json!({
            "data": {"id": "43", "relationships": {"tiers": {"data": []}}}
        });
        assert_eq!(parse_campaign_tiers(&other, "42"), None);
        let missing = serde_json::json!({"data": {"id": "42"}});
        assert_eq!(parse_campaign_tiers(&missing, "42"), None);
        let none = serde_json::json!({
            "data": {"id": "42", "relationships": {"tiers": {"data": []}}}
        });
        assert_eq!(
            parse_campaign_tiers(&none, "42"),
            Some(OwnedCampaignTiers::default())
        );
    }

    #[test]
    fn non_canonical_values_are_dropped() {
        let snap = campaign_snap(
            "creator",
            Some("42/x"),
            vec![
                membership("12a", Some("active_patron"), &["5"], &["gold"]),
                membership(
                    "123",
                    Some("active_patron"),
                    &["5/../6", ""],
                    &["Gold", "gold_tier", "-gold", "", "ok"],
                ),
            ],
        );
        assert_eq!(
            campaign_entitlements(&snap, 1_500),
            vec![format!("{C}123"), format!("{CT}123_ok")]
        );
    }

    #[test]
    fn id_fallback_slug_and_id_form_are_not_duplicated() {
        // An all-non-ASCII title slugifies to the `tier-<id>` fallback, which
        // is exactly the id form.
        let snap = campaign_snap(
            "consumer",
            None,
            vec![membership(
                "123",
                Some("active_patron"),
                &["55"],
                &["tier-55"],
            )],
        );
        assert_eq!(
            campaign_entitlements(&snap, 1_500),
            vec![format!("{C}123"), format!("{CT}123_tier-55")]
        );
    }

    #[test]
    fn id_shaped_title_slug_cannot_impersonate_another_tier() {
        // Tier 55 titled "Tier 10234567" must not unlock tier 10234567's
        // id-tagged content.
        let snap = campaign_snap(
            "consumer",
            None,
            vec![membership(
                "123",
                Some("active_patron"),
                &["55"],
                &["tier-10234567", "tier-", "tier-x1", "tiers-9"],
            )],
        );
        assert_eq!(
            campaign_entitlements(&snap, 1_500),
            vec![
                format!("{C}123"),
                format!("{CT}123_tier-x1"),
                format!("{CT}123_tiers-9"),
                format!("{CT}123_tier-55"),
            ]
        );
    }

    #[test]
    fn campaign_entitlements_are_valid_derived_only_fqns() {
        let snap = campaign_snap(
            "creator",
            Some("42"),
            vec![membership("123", Some("active_patron"), &["55"], &["gold"])],
        );
        for f in campaign_entitlements(&snap, 1_500) {
            assert!(crate::constants::is_derived_only(&f), "{f}");
            assert!(
                matches!(
                    crate::entitlements::validate_fqns(std::slice::from_ref(&f)),
                    Err(crate::entitlements::EntitlementError::DerivedOnly(_))
                ),
                "{f} must be a well-formed FQN refused only for being derived"
            );
        }
    }

    #[test]
    fn slugify_tier_normalizes_to_entitlement_form() {
        assert_eq!(slugify_tier("Gold Tier"), "gold-tier");
        assert_eq!(slugify_tier("VIP+ Access!"), "vip-access");
        assert_eq!(slugify_tier("  Early   Birds  "), "early-birds");
        assert_eq!(
            slugify_tier("Tier_With_Underscores"),
            "tier-with-underscores"
        );
        assert_eq!(slugify_tier("!!!"), "");
        // Never contains the platform separator or spaces.
        for raw in ["a_b", "A B C", "x__y"] {
            let slug = slugify_tier(raw);
            assert!(!slug.contains('_') && !slug.contains(' '), "{slug}");
        }
    }

    #[test]
    fn parse_memberships_non_ascii_tier_falls_back_to_id() {
        // A title that slugifies to empty (all non-ASCII) still yields a
        // stable, unique slug from the tier id — international creators'
        // tiers stay gateable.
        let body = json!({
            "included": [
                {
                    "type": "member", "id": "m1",
                    "attributes": {"patron_status": "active_patron"},
                    "relationships": {
                        "campaign": {"data": {"id": "c1", "type": "campaign"}},
                        "currently_entitled_tiers": {"data": [{"id": "55", "type": "tier"}]}
                    }
                },
                {"type": "tier", "id": "55", "attributes": {"title": "ゴールド"}}
            ]
        });
        let parsed = parse_memberships_from_identity(&body);
        assert_eq!(parsed[0].tier_slugs, vec!["tier-55"]);
    }

    #[test]
    fn parse_memberships_dedupes_colliding_slugs() {
        // Two distinct titles that collapse to the same slug yield ONE slug.
        let body = json!({
            "included": [
                {
                    "type": "member", "id": "m1",
                    "attributes": {"patron_status": "active_patron"},
                    "relationships": {
                        "campaign": {"data": {"id": "c1", "type": "campaign"}},
                        "currently_entitled_tiers": {"data": [
                            {"id": "t1", "type": "tier"},
                            {"id": "t2", "type": "tier"}
                        ]}
                    }
                },
                {"type": "tier", "id": "t1", "attributes": {"title": "Gold!"}},
                {"type": "tier", "id": "t2", "attributes": {"title": "Gold?"}}
            ]
        });
        let parsed = parse_memberships_from_identity(&body);
        assert_eq!(parsed[0].tier_ids, vec!["t1", "t2"]);
        assert_eq!(parsed[0].tier_slugs, vec!["gold"]); // deduped
    }

    #[test]
    fn parse_memberships_tier_without_title_yields_no_slug() {
        let body = json!({
            "included": [
                {
                    "type": "member", "id": "m1",
                    "attributes": {"patron_status": "active_patron"},
                    "relationships": {
                        "campaign": {"data": {"id": "c1", "type": "campaign"}},
                        "currently_entitled_tiers": {"data": [{"id": "t1", "type": "tier"}]}
                    }
                }
                // no tier resource in `included` (legacy / missing fields[tier])
            ]
        });
        let parsed = parse_memberships_from_identity(&body);
        assert_eq!(parsed[0].tier_ids, vec!["t1"]);
        assert!(parsed[0].tier_slugs.is_empty());
    }

    #[test]
    fn parse_memberships_ignores_non_member_includes() {
        let body = json!({
            "data": {"id": "user-1"},
            "included": [
                {"type": "campaign", "id": "camp-x"},
                {"type": "tier", "id": "tier-x"},
            ]
        });
        let parsed = parse_memberships_from_identity(&body);
        assert!(parsed.is_empty());
    }

    #[test]
    fn parse_memberships_skips_members_without_campaign_link() {
        let body = json!({
            "data": {"id": "user-1"},
            "included": [
                {
                    "type": "member",
                    "id": "m1",
                    "attributes": {"patron_status": "active_patron"},
                    "relationships": {
                        "currently_entitled_tiers": {"data": []}
                    }
                }
            ]
        });
        let parsed = parse_memberships_from_identity(&body);
        assert!(
            parsed.is_empty(),
            "member without campaign should be skipped"
        );
    }

    #[test]
    fn parse_memberships_handles_no_included() {
        let body = json!({"data": {"id": "user-1"}});
        assert!(parse_memberships_from_identity(&body).is_empty());
    }

    #[test]
    fn find_campaign_id_extracts_creator_campaign() {
        let body = json!({
            "data": {
                "id": "user-1",
                "relationships": {
                    "campaign": {"data": {"id": "camp-z", "type": "campaign"}}
                }
            }
        });
        assert_eq!(find_campaign_id(&body).as_deref(), Some("camp-z"));
    }

    #[test]
    fn find_campaign_id_returns_none_when_no_campaign() {
        let body = json!({"data": {"id": "user-1"}});
        assert!(find_campaign_id(&body).is_none());
    }

    #[test]
    fn identity_url_creator_includes_campaign_but_not_email() {
        // Minimum-PII: we only need data.id + campaign relationship; never
        // request the user's email from Patreon.
        let url = build_identity_url(PATREON_IDENTITY_URL, true);
        assert!(url.contains("include=campaign"), "creator url: {url}");
        assert!(
            !url.to_lowercase().contains("email"),
            "creator url must not request email: {url}"
        );
    }

    #[test]
    fn identity_url_consumer_has_no_query() {
        assert_eq!(
            build_identity_url(PATREON_IDENTITY_URL, false),
            PATREON_IDENTITY_URL
        );
    }

    #[test]
    fn identity_fetch_401_classifies_as_unauthorized() {
        // A 401 on a membership/identity fetch means our access token is
        // stale/revoked → caller can trigger a refresh. Other failures stay Api.
        assert!(matches!(
            identity_fetch_error(reqwest::StatusCode::UNAUTHORIZED, "expired"),
            PatreonError::Unauthorized
        ));
        assert!(matches!(
            identity_fetch_error(reqwest::StatusCode::INTERNAL_SERVER_ERROR, "boom"),
            PatreonError::Api(_)
        ));
    }

    #[test]
    fn token_exchange_client_error_maps_to_invalid_grant() {
        // A bad/expired/replayed auth code is the *client's* fault — surface a
        // 400, not a 502 that implies Patreon is down.
        let err = token_exchange_error(reqwest::StatusCode::BAD_REQUEST, "invalid_grant");
        assert!(matches!(err, PatreonError::InvalidGrant));
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn token_exchange_server_error_maps_to_bad_gateway() {
        let err = token_exchange_error(reqwest::StatusCode::INTERNAL_SERVER_ERROR, "boom");
        assert!(matches!(err, PatreonError::Api(_)));
        assert_eq!(err.into_response().status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn token_exchange_non_400_client_errors_are_upstream_failures() {
        // 429 = Patreon rate-limiting *us*; 401/403 = our client credentials
        // are misconfigured. None of these are the caller's fault — they must
        // not masquerade as InvalidGrant (which invites the client to retry
        // with a fresh code, amplifying load) and must keep diagnostics.
        for status in [
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            reqwest::StatusCode::UNAUTHORIZED,
            reqwest::StatusCode::FORBIDDEN,
        ] {
            let err = token_exchange_error(status, "details");
            assert!(
                matches!(err, PatreonError::Api(ref m) if m.contains(status.as_str())),
                "{status} should map to Api with diagnostics, got: {err:?}"
            );
            assert_eq!(err.into_response().status(), StatusCode::BAD_GATEWAY);
        }
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        let s = "αβγδ"; // 4 chars, 8 bytes
        assert_eq!(truncate(s, 100), s);
        let truncated = truncate(s, 3);
        // 3 bytes lands mid-codepoint; should back off to 2.
        assert!(truncated.len() <= 3);
        assert!(s.starts_with(&truncated));
    }

    #[test]
    fn patreon_error_status_codes() {
        assert_eq!(
            PatreonError::NotConfigured.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            PatreonError::InvalidRedirectUri.into_response().status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            PatreonError::MissingAuth.into_response().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            PatreonError::Api("x".into()).into_response().status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            PatreonError::LinkConflict.into_response().status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            PatreonError::Kms("x".into()).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn into_response_redacts_server_side_error_details() {
        use axum::body::to_bytes;
        // Server-side (5xx) variants must never echo raw upstream diagnostics
        // (KMS ARNs, DynamoDB internals, Patreon bodies) to the client.
        let cases = [
            PatreonError::Kms("arn:aws:kms:us-east-1:123456789012:key/SECRET-KMS-DETAIL".into()),
            PatreonError::Crypto("SECRET-KMS-DETAIL nonce internals".into()),
            PatreonError::Db("SECRET-KMS-DETAIL table scan".into()),
            PatreonError::Internal("SECRET-KMS-DETAIL stack".into()),
        ];
        for err in cases {
            let resp = err.into_response();
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains("SECRET-KMS-DETAIL"),
                "5xx body leaked internal detail: {text}"
            );
        }
    }

    #[tokio::test]
    async fn into_response_keeps_safe_client_facing_messages() {
        use axum::body::to_bytes;
        // 4xx variants carry no sensitive data and may keep their descriptive
        // body so the caller can correct the request.
        let resp = PatreonError::InvalidRedirectUri.into_response();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("redirect_uri"),
            "client-facing 4xx body: {text}"
        );
    }

    #[tokio::test]
    async fn plaintext_sealer_roundtrips_long_token() {
        let sealer = TokenSealer::Plaintext;
        let plaintext = b"patreon-access-token-".repeat(100);
        let sealed = sealer.seal(&plaintext).await.expect("seal");
        assert_ne!(sealed.ciphertext, plaintext);
        let opened = sealer.open(&sealed).await.expect("open");
        assert_eq!(opened, plaintext);
    }

    #[tokio::test]
    async fn plaintext_sealer_seal_under_existing_dek_distinct_nonces() {
        let sealer = TokenSealer::Plaintext;
        let access = sealer.seal(b"access-token").await.expect("seal access");
        let refresh = seal_under_existing_dek(&sealer, &access.wrapped_dek, b"refresh-token")
            .await
            .expect("seal refresh");
        assert_eq!(refresh.wrapped_dek, access.wrapped_dek);
        assert_ne!(refresh.nonce, access.nonce, "nonces must differ");
        let opened_access = sealer.open(&access).await.expect("open access");
        let opened_refresh = sealer.open(&refresh).await.expect("open refresh");
        assert_eq!(opened_access, b"access-token");
        assert_eq!(opened_refresh, b"refresh-token");
    }

    #[tokio::test]
    async fn plaintext_sealer_rejects_tampered_ciphertext() {
        let sealer = TokenSealer::Plaintext;
        let mut sealed = sealer.seal(b"hello").await.expect("seal");
        sealed.ciphertext[0] ^= 0x01;
        let result = sealer.open(&sealed).await;
        assert!(matches!(result, Err(PatreonError::Crypto(_))));
    }

    #[tokio::test]
    async fn membership_cache_in_memory_roundtrip() {
        // Redis isn't connected in unit tests, so we exercise the in-memory
        // fallback path. This is the same code that runs in production when
        // the Redis connection drops mid-session.
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let cache = MembershipCache::new(redis);
        let user_id = Uuid::new_v4();
        let now = Utc::now().timestamp();
        let snap = ArkavoPatreon {
            role: "consumer".into(),
            patreon_user_id: "p-1".into(),
            campaign_id: None,
            memberships: vec![ArkavoPatreonMembership {
                creator_sub: None,
                campaign_name: None,
                campaign_id: "camp-1".into(),
                patron_status: Some("active_patron".into()),
                tier_ids: vec!["tier-1".into()],
                tier_slugs: vec!["tier-1".into()],
            }],
            owned_tiers: Default::default(),
            verified_at: now,
            cache_expires_at: now + 300,
        };
        cache.put(user_id, &snap).await;
        let got = cache.get(user_id).await.expect("cache hit");
        assert_eq!(got, snap);
        cache.invalidate(user_id).await;
        assert!(cache.get(user_id).await.is_none(), "invalidate clears");
    }

    /// The "no Patreon link" marker keeps every mint for an unlinked user
    /// (the common case) off DynamoDB, and must be cleared the moment the
    /// user links — `link` calls `invalidate`, so `invalidate` has to drop it.
    #[tokio::test]
    async fn unlinked_marker_roundtrips_and_is_cleared_by_invalidate() {
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let cache = MembershipCache::new(redis);
        let user_id = Uuid::new_v4();

        assert!(!cache.is_unlinked(user_id).await, "unmarked by default");
        cache.mark_unlinked(user_id).await;
        assert!(cache.is_unlinked(user_id).await, "marker sticks");
        assert!(
            !cache.is_unlinked(Uuid::new_v4()).await,
            "marker is per-user"
        );

        cache.invalidate(user_id).await;
        assert!(
            !cache.is_unlinked(user_id).await,
            "linking must take effect immediately, not after the marker TTL"
        );
    }

    /// reqwest client whose DNS for the Patreon host resolves to a dead local
    /// port, so any outbound Patreon call fails fast and offline.
    fn unreachable_patreon_http() -> reqwest::Client {
        crate::pq_tls::http_client_builder()
            .resolve(
                "www.patreon.com",
                "127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap(),
            )
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap()
    }

    async fn consumer_link_with_token(sealer: &TokenSealer, token: &[u8]) -> PatreonLink {
        let user_id = Uuid::new_v4();
        let (access, refresh) = seal_patreon_pair(sealer, &user_id, token, b"refresh")
            .await
            .expect("seal pair");
        let now = Utc::now().timestamp();
        PatreonLink {
            user_id,
            role: "consumer".into(),
            client_id: "c".into(),
            patreon_user_id: "p-1".into(),
            campaign_id: None,
            scopes: String::new(),
            access_token_ct: access.ciphertext,
            access_token_nonce: access.nonce,
            refresh_token_ct: refresh.ciphertext,
            refresh_token_nonce: refresh.nonce,
            wrapped_dek: access.wrapped_dek,
            token_expires_at: now + 3600,
            owned_tiers: Default::default(),
            linked_at: now,
            last_verified_at: Some(now),
            relink_required_at: None,
        }
    }

    #[tokio::test]
    async fn merge_refreshed_link_preserves_identity_and_updates_tokens() {
        let sealer = TokenSealer::Plaintext;
        let old = consumer_link_with_token(&sealer, b"old-access").await;
        let new_tokens = PatreonTokenResponse {
            access_token: "new-access".into(),
            refresh_token: "new-refresh".into(),
            expires_in: 2_592_000,
            scope: "identity campaigns.members".into(),
            token_type: "Bearer".into(),
        };
        let sealed_access = sealer
            .seal(new_tokens.access_token.as_bytes())
            .await
            .unwrap();
        let sealed_refresh = seal_under_existing_dek(
            &sealer,
            &sealed_access.wrapped_dek,
            new_tokens.refresh_token.as_bytes(),
        )
        .await
        .unwrap();
        let now = 1_000_000;
        let merged = merge_refreshed_link(&old, &new_tokens, sealed_access, sealed_refresh, now);

        // Identity, role, and link timestamp are preserved.
        assert_eq!(merged.user_id, old.user_id);
        assert_eq!(merged.patreon_user_id, old.patreon_user_id);
        assert_eq!(merged.role, old.role);
        assert_eq!(merged.campaign_id, old.campaign_id);
        assert_eq!(merged.linked_at, old.linked_at);
        // Token material + expiry + scopes are refreshed.
        assert_eq!(merged.scopes, "identity campaigns.members");
        assert_eq!(merged.token_expires_at, now + 2_592_000);
        let opened_access = sealer
            .open(&SealedToken {
                wrapped_dek: merged.wrapped_dek.clone(),
                nonce: merged.access_token_nonce.clone(),
                ciphertext: merged.access_token_ct.clone(),
            })
            .await
            .unwrap();
        assert_eq!(opened_access, b"new-access");
        let opened_refresh = sealer
            .open(&SealedToken {
                wrapped_dek: merged.wrapped_dek.clone(),
                nonce: merged.refresh_token_nonce.clone(),
                ciphertext: merged.refresh_token_ct.clone(),
            })
            .await
            .unwrap();
        assert_eq!(opened_refresh, b"new-refresh");
    }

    #[tokio::test]
    async fn consumer_fetch_failure_propagates_does_not_yield_empty_snapshot() {
        // Fail-closed contract: when Patreon is unreachable, materialization
        // must return Err (so materialize_for_user omits the claim and does NOT
        // cache), NOT Ok with an empty membership list that would be cached for
        // the full TTL and read downstream as "no entitlement".
        let sealer = TokenSealer::Plaintext;
        let link = consumer_link_with_token(&sealer, b"access-token").await;
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let state = PatreonState {
            oauth: Some(PatreonOAuthConfig {
                clients: vec![PatreonClient {
                    client_id: "c".into(),
                    client_secret: "s".into(),
                    redirect_uris: vec!["https://x/cb".into()],
                }],
            }),
            sealer: Some(sealer),
            http: unreachable_patreon_http(),
            cache: MembershipCache::new(redis),
            token_url: PATREON_TOKEN_URL.to_string(),
            identity_url: PATREON_IDENTITY_URL.to_string(),
            campaigns_url: PATREON_CAMPAIGNS_URL.to_string(),
        };
        let result = materialize_from_link(&state, &link).await;
        assert!(
            result.is_err(),
            "unreachable Patreon must propagate an error, got: {result:?}"
        );
    }

    /// Minimal localhost Patreon stand-in. Dispatches on method + bearer token:
    /// - POST (token endpoint)            → 200, rotated tokens (new-access/new-refresh)
    /// - GET  with `Bearer old-access`    → 401 (token expired)
    /// - GET  with `Bearer new-access`    → 200, one active membership when
    ///   `retry_ok`, else 500 (post-refresh retry fetch fails)
    ///
    /// Returns `(token_url, identity_url)` pointing at the spawned server.
    async fn spawn_patreon_mock(retry_ok: bool) -> (String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(c) => c,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    // Small localhost requests arrive whole in one read; the
                    // request line + headers are all we dispatch on.
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let is_post = req.starts_with("POST");
                    let has_old = req.contains("Bearer old-access");

                    let (status_line, body) = if is_post {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"access_token":"new-access","refresh_token":"new-refresh","expires_in":2592000,"scope":"identity","token_type":"Bearer"}"#.to_string(),
                        )
                    } else if has_old {
                        ("HTTP/1.1 401 Unauthorized", String::new())
                    } else if retry_ok {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"data":{"id":"p-1"},"included":[{"type":"member","id":"m1","attributes":{"patron_status":"active_patron"},"relationships":{"campaign":{"data":{"id":"camp-1"}},"currently_entitled_tiers":{"data":[{"id":"tier-gold"}]}}}]}"#.to_string(),
                        )
                    } else {
                        ("HTTP/1.1 500 Internal Server Error", String::new())
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        let base = format!("http://{addr}");
        (format!("{base}/token"), format!("{base}/v2/identity"))
    }

    #[tokio::test]
    async fn consumer_membership_refreshes_on_401_and_retries() {
        // End-to-end: stale access token → 401 → refresh → retry → memberships.
        let (token_url, identity_url) = spawn_patreon_mock(true).await;
        let sealer = TokenSealer::Plaintext;
        let link = consumer_link_with_token(&sealer, b"old-access").await;
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let state = PatreonState {
            oauth: Some(PatreonOAuthConfig {
                clients: vec![PatreonClient {
                    client_id: "c".into(),
                    client_secret: "s".into(),
                    redirect_uris: vec!["https://x/cb".into()],
                }],
            }),
            sealer: Some(sealer.clone()),
            http: crate::pq_tls::http_client(),
            cache: MembershipCache::new(redis),
            token_url,
            identity_url,
            campaigns_url: PATREON_CAMPAIGNS_URL.to_string(),
        };

        let (snap, refreshed) = materialize_from_link(&state, &link)
            .await
            .expect("materialization should succeed after refresh");

        // The retried fetch (with new-access) returned the active membership.
        assert_eq!(snap.memberships.len(), 1, "expected one membership");
        assert_eq!(
            snap.memberships[0].patron_status.as_deref(),
            Some("active_patron")
        );
        assert_eq!(snap.memberships[0].tier_ids, vec!["tier-gold"]);

        // A refresh occurred, so a rotated link is handed back for persistence,
        // and its access ciphertext decrypts to the new token.
        let new_link = refreshed.expect("a refresh should have produced a new link");
        assert_eq!(new_link.user_id, link.user_id);
        assert_eq!(new_link.patreon_user_id, link.patreon_user_id);
        let opened = open_patreon_token(
            &sealer,
            &new_link.user_id,
            "access",
            &SealedToken {
                wrapped_dek: new_link.wrapped_dek.clone(),
                nonce: new_link.access_token_nonce.clone(),
                ciphertext: new_link.access_token_ct.clone(),
            },
        )
        .await
        .unwrap();
        assert_eq!(opened, b"new-access");
        // Bound to user_id via AAD: another user's ID cannot open the same blob.
        // Bound to user_id via AAD: another user's ID cannot open a newly sealed blob.
        assert!(
            open_patreon_token(
                &sealer,
                &Uuid::new_v4(),
                "access",
                &SealedToken {
                    wrapped_dek: new_link.wrapped_dek.clone(),
                    nonce: new_link.access_token_nonce.clone(),
                    ciphertext: new_link.access_token_ct.clone(),
                },
            )
            .await
            .is_err()
        );
        // Legacy pre-0.42.1 ciphertext (empty AAD, no KMS context) still opens
        // cleanly for zero-downtime upgrade.
        let legacy_blob = sealer.seal(b"legacy-access").await.unwrap();
        let opened_legacy =
            open_patreon_token(&sealer, &new_link.user_id, "access", &legacy_blob)
                .await
                .unwrap();
        assert_eq!(opened_legacy, b"legacy-access");
    }

    #[tokio::test]
    async fn refresh_survives_failed_retry_fetch() {
        // 401 → refresh succeeds (old refresh token now consumed by Patreon)
        // → retry fetch 500s. The materialization must fail closed AND hand
        // back the rotated link for persistence — dropping it would leave the
        // dead refresh token in the DB and strand the user until re-link.
        let (token_url, identity_url) = spawn_patreon_mock(false).await;
        let sealer = TokenSealer::Plaintext;
        let link = consumer_link_with_token(&sealer, b"old-access").await;
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let state = PatreonState {
            oauth: Some(PatreonOAuthConfig {
                clients: vec![PatreonClient {
                    client_id: "c".into(),
                    client_secret: "s".into(),
                    redirect_uris: vec!["https://x/cb".into()],
                }],
            }),
            sealer: Some(sealer.clone()),
            http: crate::pq_tls::http_client(),
            cache: MembershipCache::new(redis),
            token_url,
            identity_url,
            campaigns_url: PATREON_CAMPAIGNS_URL.to_string(),
        };

        let failure = materialize_from_link(&state, &link)
            .await
            .expect_err("retry 500 must fail the materialization");
        assert!(
            matches!(failure.error, PatreonError::Api(_)),
            "expected Api error from the failed retry, got: {:?}",
            failure.error
        );

        let new_link = failure
            .refreshed
            .expect("rotated link must survive the failed retry fetch");
        let opened = open_patreon_token(
            &sealer,
            &new_link.user_id,
            "refresh",
            &SealedToken {
                wrapped_dek: new_link.wrapped_dek.clone(),
                nonce: new_link.refresh_token_nonce.clone(),
                ciphertext: new_link.refresh_token_ct.clone(),
            },
        )
        .await
        .unwrap();
        assert_eq!(opened, b"new-refresh");
    }

    async fn creator_link_with_token(
        sealer: &TokenSealer,
        token: &[u8],
        scopes: &str,
    ) -> PatreonLink {
        PatreonLink {
            role: "creator".into(),
            campaign_id: Some("creators-own".into()),
            scopes: scopes.into(),
            ..consumer_link_with_token(sealer, token).await
        }
    }

    fn enabled_state(
        sealer: &TokenSealer,
        http: reqwest::Client,
        token_url: String,
        identity_url: String,
    ) -> PatreonState {
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        PatreonState {
            oauth: Some(PatreonOAuthConfig {
                clients: vec![PatreonClient {
                    client_id: "c".into(),
                    client_secret: "s".into(),
                    redirect_uris: vec!["https://x/cb".into()],
                }],
            }),
            sealer: Some(sealer.clone()),
            http,
            cache: MembershipCache::new(redis),
            campaigns_url: identity_url.replace("/identity", "/campaigns"),
            token_url,
            identity_url,
        }
    }

    #[test]
    fn scope_check() {
        let m = PATREON_MEMBERSHIPS_SCOPE;
        assert!(scopes_allow("", m));
        assert!(scopes_allow("identity identity.memberships campaigns", m));
        assert!(!scopes_allow("identity campaigns", m));
        assert!(!scopes_allow("identity.memberships.extra", m));
        let c = PATREON_CAMPAIGNS_SCOPE;
        assert!(scopes_allow("identity campaigns", c));
        assert!(!scopes_allow("identity campaigns.members", c));
        // Ownership is only asked for when the grant is known to hold it.
        assert!(scope_granted("identity campaigns", c));
        assert!(!scope_granted("", c));
    }

    /// The token's memberships: active only, the publisher campaign first,
    /// then Patreon's order, at most 75.
    #[test]
    fn claim_snapshot_keeps_75_active_memberships_publisher_first() {
        let mut memberships: Vec<_> = (0..80)
            .map(|i| membership(&format!("{}", 100 + i), Some(ACTIVE_PATRON), &[], &[]))
            .collect();
        memberships.insert(2, membership("999", Some("declined_patron"), &[], &[]));
        let snap = ArkavoPatreon {
            role: "consumer".into(),
            patreon_user_id: "p".into(),
            campaign_id: None,
            memberships,
            owned_tiers: Default::default(),
            verified_at: 1,
            cache_expires_at: 2,
        };
        let capped = claim_snapshot(snap.clone(), Some("150"), None);
        let ids: Vec<&str> = capped
            .memberships
            .iter()
            .map(|m| m.campaign_id.as_str())
            .collect();
        assert_eq!(ids.len(), MAX_CLAIM_MEMBERSHIPS);
        assert_eq!(ids[0], "150");
        assert_eq!(&ids[1..4], ["100", "101", "102"]);
        assert!(!ids.contains(&"999"));
        // Without a publisher (or one not a member), Patreon's order.
        let plain = claim_snapshot(snap.clone(), Some("4242"), None);
        assert_eq!(plain.memberships[0].campaign_id, "100");
        assert_eq!(plain.memberships[74].campaign_id, "174");

        // A creator's ladder is listed up to 25 tiers (filled from the ids
        // when not read yet); the ids, which feed entitlements, stay whole.
        let ids: Vec<String> = (0..30).map(|i| format!("{}", 500 + i)).collect();
        let creator = ArkavoPatreon {
            role: "creator".into(),
            campaign_id: Some("42".into()),
            owned_tiers: OwnedCampaignTiers {
                ids: ids.clone(),
                ..Default::default()
            },
            ..snap
        };
        let capped = claim_snapshot(creator, None, None);
        assert_eq!(capped.owned_tiers.ids, ids);
        assert_eq!(capped.owned_tiers.ladder.len(), MAX_CLAIM_OWNED_TIERS);
        assert_eq!(capped.owned_tiers.ladder[24].id, "524");
        assert_eq!(capped.owned_tiers.ladder[0].title, None);
    }

    /// An unreadable owner table costs `creator_sub`, never the snapshot,
    /// and the snapshot is cached briefly so it returns soon.
    #[tokio::test]
    async fn unreadable_campaign_owners_shorten_the_cache() {
        let dead = aws_sdk_dynamodb::config::Builder::new()
            .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
            .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                "x", "x", None, None, "dead",
            ))
            .endpoint_url("http://127.0.0.1:1")
            .retry_config(aws_sdk_dynamodb::config::retry::RetryConfig::disabled())
            .build();
        let store = crate::db::DynamoDBStore::with_client(
            aws_sdk_dynamodb::Client::from_conf(dead),
            "credentials".into(),
            "handles".into(),
            "device_bindings".into(),
            "identity_links".into(),
            "patreon_tokens".into(),
            "agent_delegations".into(),
            "device_attest_keys".into(),
            "guardians".into(),
            Vec::new(),
        );
        let app_state =
            crate::test_helpers::build_test_app_state_with_store(std::sync::Arc::new(store));
        let now = Utc::now().timestamp();
        let snap = ArkavoPatreon {
            role: "consumer".into(),
            patreon_user_id: "p".into(),
            campaign_id: None,
            memberships: vec![membership("123", Some(ACTIVE_PATRON), &["9"], &[])],
            owned_tiers: Default::default(),
            verified_at: now,
            cache_expires_at: now + PATREON_CACHE_TTL_SECONDS,
        };
        let filled = with_creator_subs(&app_state, snap).await;
        assert_eq!(filled.memberships.len(), 1);
        assert_eq!(filled.memberships[0].creator_sub, None);
        assert!(
            filled.cache_expires_at <= Utc::now().timestamp() + PATREON_FAILURE_CACHE_TTL_SECONDS
        );
    }

    /// `creator_sub` comes from the campaign-owner rows, on active
    /// memberships only.
    #[tokio::test]
    async fn creator_subs_come_from_the_campaign_owner_rows() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let app_state =
            crate::test_helpers::build_test_app_state_with_store(std::sync::Arc::new(store));
        let owner = Uuid::new_v4();
        let cid = format!("7{}", &Uuid::new_v4().as_u128().to_string()[..9]);
        app_state
            .db_store
            .put_patreon_campaign_owner(&cid, &owner, 1)
            .await
            .unwrap();
        let snap = ArkavoPatreon {
            role: "consumer".into(),
            patreon_user_id: "p".into(),
            campaign_id: None,
            memberships: vec![
                membership(&cid, Some(ACTIVE_PATRON), &[], &[]),
                membership(&cid, Some("former_patron"), &[], &[]),
                membership("123", Some(ACTIVE_PATRON), &[], &[]),
            ],
            owned_tiers: Default::default(),
            verified_at: 1,
            cache_expires_at: 2,
        };
        let filled = with_creator_subs(&app_state, snap).await;
        assert_eq!(
            filled.memberships[0].creator_sub.as_deref(),
            Some(owner.to_string().as_str())
        );
        assert_eq!(filled.memberships[1].creator_sub, None);
        assert_eq!(filled.memberships[2].creator_sub, None);
    }

    #[test]
    fn display_text_is_trimmed_bounded_and_never_blank() {
        assert_eq!(
            display_text("  Gold\u{7} Tier \n"),
            Some("Gold Tier".into())
        );
        assert_eq!(display_text(" \t "), None);
        // Cut on a character boundary at 64 bytes: 21 three-byte chars.
        let long = "\u{65e5}".repeat(100);
        let cut = display_text(&long).unwrap();
        assert_eq!(cut.len(), 63);
        assert!(long.starts_with(&cut));
    }

    #[test]
    fn identity_read_url_asks_only_for_what_the_grant_allows() {
        let url = |memberships, owned_campaign| {
            identity_read_url(
                "https://p/identity",
                IdentityQuery {
                    memberships,
                    owned_campaign,
                },
                true,
            )
        };
        let both = url(true, true);
        assert!(
            both.contains(
                "include=memberships,memberships.currently_entitled_tiers,memberships.campaign,campaign&"
            ),
            "{both}"
        );
        let memberships = url(true, false);
        assert!(!memberships.contains(",campaign&"), "{memberships}");
        let owned = url(false, true);
        assert_eq!(
            owned,
            "https://p/identity?include=campaign&fields%5Bcampaign%5D=name"
        );
        for u in [both, memberships, owned] {
            assert!(!u.contains("email"), "{u}");
            assert!(u.ends_with("&fields%5Bcampaign%5D=name"), "{u}");
        }
        // The retry after Patreon refuses the view-only field.
        let without = identity_read_url(
            "https://p/identity",
            IdentityQuery {
                memberships: true,
                owned_campaign: true,
            },
            false,
        );
        assert!(!without.contains("fields%5Bcampaign%5D"), "{without}");
    }

    #[tokio::test]
    async fn creator_link_fetches_memberships_with_refresh_and_keeps_campaign() {
        // #91: a creator is a patron of Arkavo's campaign to publish, so its
        // memberships are fetched exactly like a consumer's — same identity
        // call, same refresh-on-401. Without the `campaigns` scope Patreon
        // is not asked about ownership, so the stored campaign is kept.
        let (token_url, identity_url) = spawn_patreon_mock(true).await;
        let sealer = TokenSealer::Plaintext;
        let link =
            creator_link_with_token(&sealer, b"old-access", "identity identity.memberships").await;
        let state = enabled_state(&sealer, crate::pq_tls::http_client(), token_url, identity_url);

        let (snap, refreshed) = materialize_from_link(&state, &link)
            .await
            .expect("creator materialization should succeed after refresh");
        assert_eq!(snap.role, "creator");
        assert_eq!(snap.campaign_id.as_deref(), Some("creators-own"));
        assert_eq!(snap.memberships.len(), 1);
        assert_eq!(snap.memberships[0].campaign_id, "camp-1");
        assert_eq!(
            snap.memberships[0].patron_status.as_deref(),
            Some("active_patron")
        );
        assert_eq!(snap.memberships[0].tier_ids, vec!["tier-gold"]);
        let new_link = refreshed.expect("the 401 must have refreshed");
        assert_eq!(new_link.role, "creator");
        assert_eq!(new_link.campaign_id.as_deref(), Some("creators-own"));
    }

    /// A Patreon stand-in for an account that owns `owns` (reported when
    /// `/identity` is asked for `campaign`) and backs campaign 123;
    /// `/campaigns/42` answers a two-tier ladder with `campaign_status`.
    /// Returns `(identity_url, campaign hits)`.
    async fn spawn_creator_mock(
        owns: Option<&'static str>,
        campaign_status: &'static str,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        spawn_creator_mock_refusing(owns, campaign_status, false).await
    }

    /// [`spawn_creator_mock`], answering 400 to any read that asks for the
    /// view-only fields when `refuse_view_fields`.
    async fn spawn_creator_mock_refusing(
        owns: Option<&'static str>,
        campaign_status: &'static str,
        refuse_view_fields: bool,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let request_line = req.lines().next().unwrap_or_default();
                    let refused = refuse_view_fields
                        && (request_line.contains("amount_cents")
                            || request_line.contains("fields%5Bcampaign%5D"));
                    if request_line.starts_with("GET /v2/campaigns/42") {
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    let (status_line, body) = if refused {
                        (
                            "HTTP/1.1 400 Bad Request",
                            r#"{"errors":[{"code_name":"ParameterInvalid"}]}"#.to_string(),
                        )
                    } else if request_line.starts_with("GET /v2/campaigns/42?include=tiers") {
                        // Amounts and publication only when asked for.
                        let (free, supporter) = if request_line
                            .contains("fields%5Btier%5D=title,amount_cents,published")
                        {
                            (
                                r#","amount_cents":0,"published":true"#,
                                r#","amount_cents":500,"published":false"#,
                            )
                        } else {
                            ("", "")
                        };
                        (
                            campaign_status,
                            format!(
                                r#"{{"data":{{"id":"42","type":"campaign","relationships":{{"tiers":{{"data":[{{"id":"10","type":"tier"}},{{"id":"11","type":"tier"}}]}}}}}},"included":[{{"type":"tier","id":"10","attributes":{{"title":"Free"{free}}}}},{{"type":"tier","id":"11","attributes":{{"title":"Supporter"{supporter}}}}}]}}"#
                            ),
                        )
                    } else {
                        let asked = request_line.contains(",campaign&")
                            || request_line.contains("include=campaign&");
                        let owned = match (asked, owns) {
                            (true, Some(cid)) => format!(
                                r#","relationships":{{"campaign":{{"data":{{"id":"{cid}","type":"campaign"}}}}}}"#
                            ),
                            _ => String::new(),
                        };
                        // Campaign names only when asked for.
                        let mut campaigns = String::new();
                        if request_line.contains("fields%5Bcampaign%5D=name") {
                            campaigns.push_str(
                                r#",{"type":"campaign","id":"123","attributes":{"name":"  Backed\u0007 Campaign "}}"#,
                            );
                            if let (true, Some(cid)) = (asked, owns) {
                                campaigns.push_str(&format!(
                                    r#",{{"type":"campaign","id":"{cid}","attributes":{{"name":"Own Campaign"}}}}"#
                                ));
                            }
                        }
                        (
                            "HTTP/1.1 200 OK",
                            format!(
                                r#"{{"data":{{"id":"p-1"{owned}}},"included":[{{"type":"member","id":"m1","attributes":{{"patron_status":"active_patron"}},"relationships":{{"campaign":{{"data":{{"id":"123"}}}},"currently_entitled_tiers":{{"data":[]}}}}}}{campaigns}]}}"#
                            ),
                        )
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}/v2/identity"), hits)
    }

    /// What [`spawn_creator_mock`] reports for campaign 42, with its name
    /// and ladder.
    fn mock_owned_42() -> OwnedCampaignTiers {
        let tier = |id: &str, title: &str, cents, published| OwnedTier {
            id: id.into(),
            title: Some(title.into()),
            amount_cents: Some(cents),
            published: Some(published),
        };
        OwnedCampaignTiers {
            name: Some("Own Campaign".into()),
            ladder: vec![
                tier("10", "Free", 0, true),
                tier("11", "Supporter", 500, false),
            ],
            ..owned(&["10", "11"], &["free", "supporter"])
        }
    }

    async fn owning_creator_link(sealer: &TokenSealer, scopes: &str) -> PatreonLink {
        PatreonLink {
            campaign_id: Some("42".into()),
            owned_tiers: owned(&["9"], &["old"]),
            ..creator_link_with_token(sealer, b"access", scopes).await
        }
    }

    #[tokio::test]
    async fn creator_snapshot_carries_the_owned_campaign_tiers() {
        let sealer = TokenSealer::Plaintext;
        let link = owning_creator_link(&sealer, "identity identity.memberships campaigns").await;
        let (identity_url, hits) = spawn_creator_mock(Some("42"), "HTTP/1.1 200 OK").await;
        let state = enabled_state(
            &sealer,
            crate::pq_tls::http_client(),
            PATREON_TOKEN_URL.into(),
            identity_url,
        );
        let (snap, refreshed) = materialize_from_link(&state, &link).await.unwrap();
        assert!(refreshed.is_none());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(snap.owned_tiers, mock_owned_42());
        assert_eq!(snap.memberships.len(), 1);
        assert_eq!(
            snap.cache_expires_at - snap.verified_at,
            PATREON_CACHE_TTL_SECONDS
        );
        // Trimmed, control characters dropped.
        assert_eq!(
            snap.memberships[0].campaign_name.as_deref(),
            Some("Backed Campaign")
        );
        let ents = campaign_entitlements(&snap, Utc::now().timestamp());
        for want in ["42_free", "42_supporter", "42_tier-10", "42_tier-11"] {
            assert!(ents.contains(&format!("{CT}{want}")), "{want}: {ents:?}");
        }
        // The cache keeps them.
        let cached: ArkavoPatreon = SerializableMaterialized::from(&snap).into();
        assert_eq!(cached, snap);
        // The token carries them, beside the unchanged campaign_id.
        let token = crate::cwt::patreon_to_json(&snap);
        assert_eq!(
            token["owned_campaign"],
            serde_json::json!({
                "id": "42",
                "name": "Own Campaign",
                "tiers": [
                    {"id": "10", "title": "Free", "amount_cents": 0, "published": true},
                    {"id": "11", "title": "Supporter", "amount_cents": 500, "published": false},
                ],
            })
        );
        assert_eq!(token["campaign_id"], "42");
        assert_eq!(token["memberships"][0]["campaign_name"], "Backed Campaign");
    }

    #[tokio::test]
    async fn failed_tier_fetch_keeps_the_stored_tiers() {
        let sealer = TokenSealer::Plaintext;
        let link = owning_creator_link(&sealer, "identity identity.memberships campaigns").await;
        let (identity_url, hits) =
            spawn_creator_mock(Some("42"), "HTTP/1.1 503 Service Unavailable").await;
        let state = enabled_state(
            &sealer,
            crate::pq_tls::http_client(),
            PATREON_TOKEN_URL.into(),
            identity_url,
        );
        let (snap, _) = materialize_from_link(&state, &link).await.unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        // The stored tiers, under the name `/identity` just reported.
        assert_eq!(
            snap.owned_tiers,
            OwnedCampaignTiers {
                name: Some("Own Campaign".into()),
                ..link.owned_tiers.clone()
            }
        );
        // Memberships are unaffected by the tier failure.
        assert_eq!(snap.memberships.len(), 1);
    }

    #[tokio::test]
    async fn a_consumer_link_whose_account_owns_a_campaign_is_a_creator() {
        // #99: the role is Patreon's answer, not the client's. A link made as
        // `consumer` by an account that owns campaign 42 gets the campaign,
        // every tier of it, and role=creator once it holds `campaigns`.
        let sealer = TokenSealer::Plaintext;
        let link = PatreonLink {
            scopes: "identity identity.memberships campaigns".into(),
            ..consumer_link_with_token(&sealer, b"access").await
        };
        let (identity_url, hits) = spawn_creator_mock(Some("42"), "HTTP/1.1 200 OK").await;
        let state = enabled_state(
            &sealer,
            crate::pq_tls::http_client(),
            PATREON_TOKEN_URL.into(),
            identity_url,
        );
        let (snap, _) = materialize_from_link(&state, &link).await.unwrap();
        assert_eq!(snap.role, "creator");
        assert_eq!(snap.campaign_id.as_deref(), Some("42"));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(snap.owned_tiers, mock_owned_42());
        let ents = campaign_entitlements(&snap, Utc::now().timestamp());
        assert!(ents.contains(&format!("{C}42")), "{ents:?}");
        assert!(ents.contains(&format!("{CT}42_free")), "{ents:?}");
        assert!(ents.contains(&format!("{C}123")), "{ents:?}");
    }

    #[tokio::test]
    async fn an_account_that_no_longer_owns_a_campaign_is_a_consumer() {
        let sealer = TokenSealer::Plaintext;
        let link = owning_creator_link(&sealer, "identity identity.memberships campaigns").await;
        let (identity_url, hits) = spawn_creator_mock(None, "HTTP/1.1 200 OK").await;
        let state = enabled_state(
            &sealer,
            crate::pq_tls::http_client(),
            PATREON_TOKEN_URL.into(),
            identity_url,
        );
        let (snap, _) = materialize_from_link(&state, &link).await.unwrap();
        assert_eq!(snap.role, "consumer");
        assert_eq!(snap.campaign_id, None);
        assert_eq!(snap.owned_tiers, OwnedCampaignTiers::default());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        // Memberships are unaffected.
        assert_eq!(snap.memberships.len(), 1);
    }

    /// A Patreon that refuses the view-only fields costs only the view's
    /// extras: both reads are retried without them, so memberships, the
    /// owned tiers and every entitlement survive.
    #[tokio::test]
    async fn refused_view_fields_are_retried_without_them() {
        let sealer = TokenSealer::Plaintext;
        let link = owning_creator_link(&sealer, "identity identity.memberships campaigns").await;
        let (identity_url, hits) =
            spawn_creator_mock_refusing(Some("42"), "HTTP/1.1 200 OK", true).await;
        let state = enabled_state(
            &sealer,
            crate::pq_tls::http_client(),
            PATREON_TOKEN_URL.into(),
            identity_url,
        );
        let (snap, _) = materialize_from_link(&state, &link).await.unwrap();
        // The refused tier read and its retry.
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Cached briefly, so the names come back at the next read.
        assert_eq!(
            snap.cache_expires_at - snap.verified_at,
            PATREON_FAILURE_CACHE_TTL_SECONDS
        );
        assert_eq!(snap.role, "creator");
        assert_eq!(snap.memberships.len(), 1);
        assert_eq!(snap.memberships[0].campaign_name, None);
        let titled = |id: &str, title: &str| OwnedTier {
            id: id.into(),
            title: Some(title.into()),
            amount_cents: None,
            published: None,
        };
        assert_eq!(
            snap.owned_tiers,
            OwnedCampaignTiers {
                ladder: vec![titled("10", "Free"), titled("11", "Supporter")],
                ..owned(&["10", "11"], &["free", "supporter"])
            }
        );
        let ents = campaign_entitlements(&snap, Utc::now().timestamp());
        assert!(ents.contains(&format!("{CT}42_tier-11")), "{ents:?}");
        assert!(ents.contains(&format!("{C}123")), "{ents:?}");
    }

    #[tokio::test]
    async fn a_newly_owned_campaign_does_not_inherit_the_stored_tiers() {
        // Stored tiers belong to the stored campaign; if the tier read for a
        // different campaign fails, the snapshot has none rather than those.
        let sealer = TokenSealer::Plaintext;
        let link = PatreonLink {
            campaign_id: Some("7".into()),
            ..owning_creator_link(&sealer, "identity identity.memberships campaigns").await
        };
        let (identity_url, _) =
            spawn_creator_mock(Some("42"), "HTTP/1.1 503 Service Unavailable").await;
        let state = enabled_state(
            &sealer,
            crate::pq_tls::http_client(),
            PATREON_TOKEN_URL.into(),
            identity_url,
        );
        let (snap, _) = materialize_from_link(&state, &link).await.unwrap();
        assert_eq!(snap.campaign_id.as_deref(), Some("42"));
        assert_eq!(
            snap.owned_tiers,
            OwnedCampaignTiers {
                name: Some("Own Campaign".into()),
                ..Default::default()
            }
        );
    }

    #[tokio::test]
    async fn a_consumer_link_has_no_fallback() {
        let sealer = TokenSealer::Plaintext;
        let link = consumer_link_with_token(&sealer, b"access").await;
        assert!(owner_fallback(&link, 1_000).is_none());
    }

    #[tokio::test]
    async fn creator_without_campaigns_scope_skips_the_tier_fetch() {
        let sealer = TokenSealer::Plaintext;
        let link = owning_creator_link(&sealer, "identity identity.memberships").await;
        let (identity_url, hits) = spawn_creator_mock(Some("42"), "HTTP/1.1 200 OK").await;
        let state = enabled_state(
            &sealer,
            crate::pq_tls::http_client(),
            PATREON_TOKEN_URL.into(),
            identity_url,
        );
        let (snap, _) = materialize_from_link(&state, &link).await.unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(snap.owned_tiers, link.owned_tiers);
    }

    #[tokio::test]
    async fn creator_fallback_keeps_the_stored_tiers() {
        let sealer = TokenSealer::Plaintext;
        let link = owning_creator_link(&sealer, "").await;
        let fallback = owner_fallback(&link, 1_000).expect("owner fallback");
        assert_eq!(fallback.owned_tiers, link.owned_tiers);
        assert!(fallback.memberships.is_empty());
        // And a membership failure falls back with whatever the tier read
        // produced (here: unreachable, so the stored ones).
        let state = enabled_state(
            &sealer,
            unreachable_patreon_http(),
            PATREON_TOKEN_URL.into(),
            PATREON_IDENTITY_URL.into(),
        );
        let failure = materialize_from_link(&state, &link).await.unwrap_err();
        assert_eq!(
            failure.fallback.expect("creator fallback").owned_tiers,
            link.owned_tiers
        );
    }

    #[test]
    fn cached_snapshot_without_owned_tiers_still_reads() {
        // Cache rows written before #99 have no owned_tier_* keys.
        let old = r#"{"role":"creator","patreon_user_id":"p","campaign_id":"42","memberships":[],"verified_at":1,"cache_expires_at":2}"#;
        let snap: ArkavoPatreon = serde_json::from_str::<SerializableMaterialized>(old)
            .unwrap()
            .into();
        assert_eq!(snap.owned_tiers, OwnedCampaignTiers::default());
    }

    #[tokio::test]
    async fn creator_link_without_memberships_scope_skips_the_call() {
        // Linked before either scope was requested: no Patreon call (the
        // unreachable client would fail it), the campaign claim as before,
        // no memberships — so nothing membership-derived. Re-link to fix.
        let sealer = TokenSealer::Plaintext;
        let link = creator_link_with_token(&sealer, b"access", "identity").await;
        let state = enabled_state(
            &sealer,
            unreachable_patreon_http(),
            PATREON_TOKEN_URL.into(),
            PATREON_IDENTITY_URL.into(),
        );
        let (snap, refreshed) = materialize_from_link(&state, &link).await.unwrap();
        assert_eq!(snap.campaign_id.as_deref(), Some("creators-own"));
        assert!(snap.memberships.is_empty());
        assert!(refreshed.is_none());
    }

    #[tokio::test]
    async fn creator_fetch_failure_fails_closed_but_keeps_the_campaign_claim() {
        let sealer = TokenSealer::Plaintext;
        let link = creator_link_with_token(&sealer, b"access", "").await;
        let state = enabled_state(
            &sealer,
            unreachable_patreon_http(),
            PATREON_TOKEN_URL.into(),
            PATREON_IDENTITY_URL.into(),
        );
        let failure = materialize_from_link(&state, &link)
            .await
            .expect_err("unreachable Patreon must fail the fetch");
        let fallback = failure.fallback.expect("creator fallback snapshot");
        assert_eq!(fallback.role, "creator");
        assert_eq!(fallback.campaign_id.as_deref(), Some("creators-own"));
        assert!(fallback.memberships.is_empty());
    }

    #[tokio::test]
    async fn creator_fetch_failure_is_cached_briefly_without_memberships() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let app_state =
            crate::test_helpers::build_test_app_state_with_store(std::sync::Arc::new(store));
        let sealer = TokenSealer::Plaintext;
        let user = app_state
            .db_store
            .create_user(
                &format!("pat-{}", Uuid::new_v4().simple()),
                "did:key:z6MkPatreonTest",
            )
            .await
            .unwrap();
        let (access, refresh) = seal_patreon_pair(&sealer, &user.user_id, b"access", b"refresh")
            .await
            .unwrap();
        let now = Utc::now().timestamp();
        let link = PatreonLink {
            user_id: user.user_id,
            access_token_ct: access.ciphertext,
            access_token_nonce: access.nonce,
            refresh_token_ct: refresh.ciphertext,
            refresh_token_nonce: refresh.nonce,
            wrapped_dek: access.wrapped_dek,
            linked_at: now,
            last_verified_at: Some(now),
            ..creator_link_with_token(&sealer, b"access", "").await
        };
        app_state.db_store.put_patreon_link(&link).await.unwrap();
        let state = enabled_state(
            &sealer,
            unreachable_patreon_http(),
            PATREON_TOKEN_URL.into(),
            PATREON_IDENTITY_URL.into(),
        );
        let snap = materialize_for_user(&app_state, &state, link.user_id)
            .await
            .expect("creator keeps its claim");
        assert_eq!(snap.campaign_id.as_deref(), Some("creators-own"));
        assert!(snap.memberships.is_empty());
        // Cached, but only for the short failure TTL, and with no memberships
        // (so nothing membership-derived can qualify from it).
        let cached = state
            .cache
            .get(link.user_id)
            .await
            .expect("cached fallback");
        assert!(cached.memberships.is_empty());
        assert!(
            cached.cache_expires_at <= Utc::now().timestamp() + PATREON_FAILURE_CACHE_TTL_SECONDS
        );
    }

    /// A Patreon stand-in that answers every request only after `delay`,
    /// counting requests.
    async fn spawn_slow_patreon_mock(
        delay: std::time::Duration,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(delay).await;
                    let body = r#"{"data":{"id":"p-1"},"included":[]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}/v2/identity"), hits)
    }

    #[tokio::test]
    async fn creator_past_the_mint_deadline_keeps_campaign_and_is_not_requeried() {
        // Review finding on #92: before creator memberships were fetched a
        // creator always had its campaign claim; a slow Patreon must not take
        // it away, and must not cost every following mint another wait.
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let app_state =
            crate::test_helpers::build_test_app_state_with_store(std::sync::Arc::new(store));
        let (identity_url, hits) = spawn_slow_patreon_mock(std::time::Duration::from_secs(
            PATREON_MATERIALIZE_DEADLINE_SECONDS + 3,
        ))
        .await;
        let sealer = TokenSealer::Plaintext;
        let user = app_state
            .db_store
            .create_user(
                &format!("pat-{}", Uuid::new_v4().simple()),
                "did:key:z6MkPatreonTest",
            )
            .await
            .unwrap();
        let (access, refresh) = seal_patreon_pair(&sealer, &user.user_id, b"access", b"refresh")
            .await
            .unwrap();
        let now = Utc::now().timestamp();
        let link = PatreonLink {
            user_id: user.user_id,
            access_token_ct: access.ciphertext,
            access_token_nonce: access.nonce,
            refresh_token_ct: refresh.ciphertext,
            refresh_token_nonce: refresh.nonce,
            wrapped_dek: access.wrapped_dek,
            linked_at: now,
            last_verified_at: Some(now),
            ..creator_link_with_token(&sealer, b"access", "identity identity.memberships").await
        };
        app_state.db_store.put_patreon_link(&link).await.unwrap();
        let state = enabled_state(
            &sealer,
            crate::pq_tls::http_client(),
            PATREON_TOKEN_URL.into(),
            identity_url,
        );

        let started = std::time::Instant::now();
        let snap = materialize_for_user_bounded(&app_state, &state, link.user_id)
            .await
            .expect("a creator keeps its claim past the deadline");
        assert!(
            started.elapsed()
                < std::time::Duration::from_secs(PATREON_MATERIALIZE_DEADLINE_SECONDS + 2)
        );
        assert_eq!(snap.role, "creator");
        assert_eq!(snap.campaign_id.as_deref(), Some("creators-own"));
        assert!(snap.memberships.is_empty());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // A second mint within the TTL is answered from the cache: no call.
        let again = materialize_for_user_bounded(&app_state, &state, link.user_id)
            .await
            .expect("cached creator fallback");
        assert_eq!(again.campaign_id.as_deref(), Some("creators-own"));
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the second mint must not query Patreon"
        );
    }

    #[tokio::test]
    async fn resolved_materialization_with_patreon_off_is_not_linked() {
        let app_state = crate::test_helpers::build_test_app_state().await;
        let sealer = TokenSealer::Plaintext;
        let state = PatreonState {
            oauth: None,
            ..enabled_state(
                &sealer,
                unreachable_patreon_http(),
                PATREON_TOKEN_URL.into(),
                PATREON_IDENTITY_URL.into(),
            )
        };
        assert!(matches!(
            materialize_for_user_resolved(&app_state, &state, Uuid::new_v4()).await,
            Materialized::NotLinked
        ));
    }

    /// A mint omits the claim both for no link and for a link whose Patreon
    /// read failed; `/entities` must tell them apart.
    #[tokio::test]
    async fn resolved_materialization_tells_no_link_from_unavailable() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let app_state =
            crate::test_helpers::build_test_app_state_with_store(std::sync::Arc::new(store));
        let sealer = TokenSealer::Plaintext;
        let state = enabled_state(
            &sealer,
            unreachable_patreon_http(),
            PATREON_TOKEN_URL.into(),
            PATREON_IDENTITY_URL.into(),
        );

        assert!(matches!(
            materialize_for_user_resolved(&app_state, &state, Uuid::new_v4()).await,
            Materialized::NotLinked
        ));

        let consumer = consumer_link_with_token(&sealer, b"access").await;
        app_state
            .db_store
            .put_patreon_link(&consumer)
            .await
            .unwrap();
        assert!(matches!(
            materialize_for_user_resolved(&app_state, &state, consumer.user_id).await,
            Materialized::Unavailable
        ));
        assert!(
            materialize_for_user_bounded(&app_state, &state, consumer.user_id)
                .await
                .is_none()
        );

        let creator_user = app_state
            .db_store
            .create_user(
                &format!("pat-{}", Uuid::new_v4().simple()),
                "did:key:z6MkPatreonTest",
            )
            .await
            .unwrap();
        let (access, refresh) =
            seal_patreon_pair(&sealer, &creator_user.user_id, b"access", b"refresh")
                .await
                .unwrap();
        let now = Utc::now().timestamp();
        let creator = PatreonLink {
            user_id: creator_user.user_id,
            access_token_ct: access.ciphertext,
            access_token_nonce: access.nonce,
            refresh_token_ct: refresh.ciphertext,
            refresh_token_nonce: refresh.nonce,
            wrapped_dek: access.wrapped_dek,
            linked_at: now,
            last_verified_at: Some(now),
            ..creator_link_with_token(&sealer, b"access", "").await
        };
        app_state.db_store.put_patreon_link(&creator).await.unwrap();
        match materialize_for_user_resolved(&app_state, &state, creator.user_id).await {
            Materialized::Snapshot(s) => {
                assert_eq!(s.campaign_id.as_deref(), Some("creators-own"));
                assert!(s.memberships.is_empty());
            }
            other => panic!("creator fallback expected, got {other:?}"),
        }
    }

    #[test]
    fn refresh_keeps_stored_scopes_when_patreon_echoes_less() {
        let stored = "identity identity.memberships campaigns";
        assert_eq!(merged_scopes(stored, ""), stored);
        assert_eq!(merged_scopes(stored, "identity"), stored);
        assert_eq!(merged_scopes(stored, "identity campaigns"), stored);
        assert_eq!(
            merged_scopes(stored, "campaigns identity identity.memberships"),
            "campaigns identity identity.memberships"
        );
        assert_eq!(
            merged_scopes(stored, "identity identity.memberships campaigns w"),
            "identity identity.memberships campaigns w"
        );
        // Not a subset: taken as reported.
        assert_eq!(merged_scopes("identity", "campaigns"), "campaigns");
        assert_eq!(merged_scopes("", "identity"), "identity");
    }

    #[tokio::test]
    async fn in_memory_cache_fallback_is_bounded() {
        // Redis disconnected → local fallback. Inserting more distinct,
        // non-expired users than the cap must not grow the map past the cap.
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let cache = MembershipCache::new(redis);
        let now = Utc::now().timestamp();
        let snap = ArkavoPatreon {
            role: "consumer".into(),
            patreon_user_id: "p".into(),
            campaign_id: None,
            memberships: vec![],
            owned_tiers: Default::default(),
            verified_at: now,
            cache_expires_at: now + 3600, // not expired, so retain can't reclaim
        };
        for _ in 0..(MAX_LOCAL_CACHE_ENTRIES + 25) {
            cache.put(Uuid::new_v4(), &snap).await;
        }
        let len = cache.local.lock().unwrap().len();
        assert!(
            len <= MAX_LOCAL_CACHE_ENTRIES,
            "local cache grew to {len}, exceeding cap {MAX_LOCAL_CACHE_ENTRIES}"
        );
    }

    #[tokio::test]
    async fn membership_cache_drops_expired_entries() {
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let cache = MembershipCache::new(redis);
        let user_id = Uuid::new_v4();
        let snap = ArkavoPatreon {
            role: "consumer".into(),
            patreon_user_id: "p-1".into(),
            campaign_id: None,
            memberships: vec![],
            owned_tiers: Default::default(),
            verified_at: 0,
            cache_expires_at: 1, // already expired
        };
        cache.put(user_id, &snap).await;
        // The retain-on-read sweep should drop the expired row.
        assert!(cache.get(user_id).await.is_none());
    }

    #[tokio::test]
    async fn membership_cache_fallback_never_overwrites_real_snapshot() {
        let redis =
            fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
        let cache = MembershipCache::new(redis);
        let user_id = Uuid::new_v4();
        let now = Utc::now().timestamp();
        let real = ArkavoPatreon {
            role: "creator".into(),
            patreon_user_id: "p-1".into(),
            campaign_id: Some("c-1".into()),
            memberships: vec![],
            owned_tiers: Default::default(),
            verified_at: now,
            cache_expires_at: now + 3600,
        };
        let fallback = ArkavoPatreon {
            verified_at: now + 1,
            cache_expires_at: now + PATREON_FAILURE_CACHE_TTL_SECONDS,
            ..real.clone()
        };
        // The background task cached the real answer first: the fallback loses.
        cache.put(user_id, &real).await;
        cache.put_if_absent(user_id, &fallback).await;
        assert_eq!(cache.get(user_id).await.unwrap().verified_at, now);
        // Nothing cached: the fallback is written.
        let other = Uuid::new_v4();
        cache.put_if_absent(other, &fallback).await;
        assert_eq!(cache.get(other).await.unwrap().verified_at, now + 1);
    }

    #[test]
    fn subject_prefix_caps_at_eight_chars() {
        assert_eq!(subject_prefix("0123456789abc"), "01234567");
        assert_eq!(subject_prefix("short"), "short");
        assert_eq!(subject_prefix(""), "");
    }

    #[test]
    fn role_is_campaign_ownership() {
        assert_eq!(role_for(&Some("42".into())), "creator");
        assert_eq!(role_for(&None), "consumer");
    }

    #[test]
    fn link_request_deserializes_minimal_shape() {
        let body = serde_json::json!({
            "code": "abc123",
            "redirect_uri": "https://identity.arkavo.net/oauth/patreon/cb",
            "role": "consumer",
        });
        // `role` is still accepted from older clients, and ignored (#99).
        let req: LinkRequest = serde_json::from_value(body).expect("parse");
        assert_eq!(req.code, "abc123");
        let without_role = serde_json::json!({
            "code": "abc123",
            "redirect_uri": "https://identity.arkavo.net/oauth/patreon/cb",
        });
        serde_json::from_value::<LinkRequest>(without_role).expect("role is optional");
    }

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn patreon_oauth_config_requires_redirect_uris() {
        assert!(
            PatreonOAuthConfig::from_env_vars(env(&[
                ("PATREON_CLIENT_ID", "test-client"),
                ("PATREON_CLIENT_SECRET", "test-secret"),
            ]))
            .is_none()
        );

        let cfg = PatreonOAuthConfig::from_env_vars(env(&[
            ("PATREON_CLIENT_ID", "test-client"),
            ("PATREON_CLIENT_SECRET", "test-secret"),
            ("PATREON_REDIRECT_URIS", "https://a/cb, https://b/cb"),
        ]))
        .expect("config builds");
        assert_eq!(cfg.clients.len(), 1);
        assert_eq!(cfg.clients[0].client_id, "test-client");
        assert_eq!(cfg.clients[0].client_secret, "test-secret");
        assert_eq!(
            cfg.clients[0].redirect_uris,
            vec!["https://a/cb".to_string(), "https://b/cb".to_string()]
        );
    }

    #[test]
    fn patreon_oauth_config_parses_tagged_clients() {
        let cfg = PatreonOAuthConfig::from_env_vars(env(&[
            ("PATREON_CLIENT_ARKAVO_ID", "id-arkavo"),
            ("PATREON_CLIENT_ARKAVO_SECRET", "sec-arkavo"),
            (
                "PATREON_CLIENT_ARKAVO_REDIRECT_URIS",
                "https://identity.arkavo.net/oauth/arkavo/patreon",
            ),
            ("PATREON_CLIENT_CREATOR_ID", "id-creator"),
            ("PATREON_CLIENT_CREATOR_SECRET", "sec-creator"),
            (
                "PATREON_CLIENT_CREATOR_REDIRECT_URIS",
                "https://identity.arkavo.net/oauth/arkavocreator/patreon, https://webauthn.arkavo.net/oauth/arkavocreator/patreon",
            ),
        ]))
        .expect("config builds");
        assert_eq!(cfg.clients.len(), 2);

        // redirect_uri → the client registered for it.
        let by_redirect = cfg
            .client_for_redirect("https://webauthn.arkavo.net/oauth/arkavocreator/patreon")
            .expect("creator client");
        assert_eq!(by_redirect.client_id, "id-creator");
        assert!(cfg.client_for_redirect("https://evil.example/cb").is_none());

        // client_id → stored-bundle lookup for refresh.
        assert_eq!(
            cfg.client_by_id("id-arkavo").expect("arkavo").client_secret,
            "sec-arkavo"
        );
        assert!(cfg.client_by_id("unknown").is_none());
        // Empty client_id (pre-multi-client row) is ambiguous with 2 clients.
        assert!(cfg.client_by_id("").is_none());
    }

    #[test]
    fn patreon_oauth_config_combines_legacy_and_tagged() {
        let cfg = PatreonOAuthConfig::from_env_vars(env(&[
            ("PATREON_CLIENT_ID", "legacy-id"),
            ("PATREON_CLIENT_SECRET", "legacy-sec"),
            ("PATREON_REDIRECT_URIS", "https://legacy/cb"),
            ("PATREON_CLIENT_ARKAVO_ID", "id-arkavo"),
            ("PATREON_CLIENT_ARKAVO_SECRET", "sec-arkavo"),
            ("PATREON_CLIENT_ARKAVO_REDIRECT_URIS", "https://arkavo/cb"),
        ]))
        .expect("config builds");
        assert_eq!(cfg.clients.len(), 2);
        assert_eq!(
            cfg.client_for_redirect("https://legacy/cb")
                .expect("legacy")
                .client_id,
            "legacy-id"
        );
    }

    #[test]
    fn patreon_oauth_config_single_client_tolerates_empty_client_id() {
        let cfg = PatreonOAuthConfig::from_env_vars(env(&[
            ("PATREON_CLIENT_ID", "only-id"),
            ("PATREON_CLIENT_SECRET", "only-sec"),
            ("PATREON_REDIRECT_URIS", "https://only/cb"),
        ]))
        .expect("config builds");
        // Rows written before multi-client support carry client_id="".
        assert_eq!(cfg.client_by_id("").expect("fallback").client_id, "only-id");
    }

    #[test]
    fn patreon_oauth_config_rejects_ambiguity() {
        // Same redirect URI claimed by two clients → disabled.
        assert!(
            PatreonOAuthConfig::from_env_vars(env(&[
                ("PATREON_CLIENT_A_ID", "id-a"),
                ("PATREON_CLIENT_A_SECRET", "sec-a"),
                ("PATREON_CLIENT_A_REDIRECT_URIS", "https://shared/cb"),
                ("PATREON_CLIENT_B_ID", "id-b"),
                ("PATREON_CLIENT_B_SECRET", "sec-b"),
                ("PATREON_CLIENT_B_REDIRECT_URIS", "https://shared/cb"),
            ]))
            .is_none()
        );
        // Duplicate client_id across tags → disabled.
        assert!(
            PatreonOAuthConfig::from_env_vars(env(&[
                ("PATREON_CLIENT_A_ID", "same"),
                ("PATREON_CLIENT_A_SECRET", "sec-a"),
                ("PATREON_CLIENT_A_REDIRECT_URIS", "https://a/cb"),
                ("PATREON_CLIENT_B_ID", "same"),
                ("PATREON_CLIENT_B_SECRET", "sec-b"),
                ("PATREON_CLIENT_B_REDIRECT_URIS", "https://b/cb"),
            ]))
            .is_none()
        );
        // Tag missing its secret → disabled (not silently skipped).
        assert!(
            PatreonOAuthConfig::from_env_vars(env(&[
                ("PATREON_CLIENT_A_ID", "id-a"),
                ("PATREON_CLIENT_A_REDIRECT_URIS", "https://a/cb"),
            ]))
            .is_none()
        );
    }

    /// `DELETE /oauth/patreon/link` through the real handler (#97).
    async fn unlink_request(
        app_state: &AppState,
        state: &PatreonState,
        token: Option<&str>,
    ) -> StatusCode {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;
        let app = axum::Router::new()
            .route(
                "/oauth/patreon/link",
                axum::routing::delete(patreon_unlink_handler),
            )
            .layer(Extension(app_state.clone()))
            .layer(Extension(state.clone()));
        let mut req = Request::delete("/oauth/patreon/link");
        if let Some(t) = token {
            req = req.header("X-Auth-Token", t);
        }
        app.oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    fn unreachable_state() -> PatreonState {
        enabled_state(
            &TokenSealer::Plaintext,
            unreachable_patreon_http(),
            PATREON_TOKEN_URL.into(),
            PATREON_IDENTITY_URL.into(),
        )
    }

    #[tokio::test]
    async fn unlink_needs_an_account_token() {
        let app_state = crate::test_helpers::build_test_app_state().await;
        let state = unreachable_state();
        assert_eq!(
            unlink_request(&app_state, &state, None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            unlink_request(&app_state, &state, Some("not-a-cwt")).await,
            StatusCode::UNAUTHORIZED
        );
    }

    /// A consumer unlinks: 204, the rows are gone, the next mint finds no
    /// link, and a repeat is 204 too. With Patreon off it is 503 and nothing
    /// is removed.
    #[tokio::test]
    async fn unlink_removes_the_link_and_is_idempotent() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = std::sync::Arc::new(store);
        let app_state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let name = format!("pu-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let user = store
            .create_user(&name, "did:key:z6Mkpatreonunlink")
            .await
            .unwrap();
        let token = crate::test_helpers::auth_cwt_aged(&app_state, user.user_id, 0);
        let mut link = consumer_link_with_token(&TokenSealer::Plaintext, b"access").await;
        link.user_id = user.user_id;
        link.patreon_user_id = format!("7{}", &Uuid::new_v4().as_u128().to_string()[..9]);
        store
            .link_identity(
                user.user_id,
                crate::db::PATREON_PROVIDER,
                &link.patreon_user_id,
            )
            .await
            .unwrap();
        store.put_patreon_link(&link).await.unwrap();

        let state = unreachable_state();
        // Linked, Patreon unreachable: the read fails, which is not "no link".
        // Remembered for the next mints, as unavailable.
        assert!(!state.cache.is_unavailable(user.user_id).await);
        for _ in 0..2 {
            assert!(matches!(
                materialize_for_user_resolved(&app_state, &state, user.user_id).await,
                Materialized::Unavailable
            ));
            assert!(state.cache.is_unavailable(user.user_id).await);
        }

        let off = PatreonState {
            oauth: None,
            ..unreachable_state()
        };
        assert_eq!(
            unlink_request(&app_state, &off, Some(&token)).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            store
                .get_patreon_link(user.user_id)
                .await
                .unwrap()
                .is_some()
        );

        assert_eq!(
            unlink_request(&app_state, &state, Some(&token)).await,
            StatusCode::NO_CONTENT
        );
        assert!(
            store
                .get_patreon_link(user.user_id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .get_identity_link(crate::db::PATREON_PROVIDER, &link.patreon_user_id)
                .await
                .unwrap(),
            None
        );
        assert!(matches!(
            materialize_for_user_resolved(&app_state, &state, user.user_id).await,
            Materialized::NotLinked
        ));

        assert_eq!(
            unlink_request(&app_state, &state, Some(&token)).await,
            StatusCode::NO_CONTENT
        );
    }

    /// A Patreon stand-in for the link flow: the token endpoint answers a
    /// code `<pid>` with access token `access-<pid>`, and `/identity` with
    /// that token names Patreon user `<pid>`. Returns `(token_url,
    /// identity_url)`.
    async fn spawn_link_mock() -> (String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    // Read the whole request: the form body may arrive in a
                    // later read than the headers.
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        raw.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&raw).to_string();
                        let Some((head, body)) = text.split_once("\r\n\r\n") else {
                            if n == 0 {
                                break;
                            }
                            continue;
                        };
                        let length = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if n == 0 || body.len() >= length {
                            break;
                        }
                    }
                    let req = String::from_utf8_lossy(&raw).to_string();
                    let after = |marker: &str, stop: &[char]| {
                        req.split_once(marker)
                            .map(|(_, rest)| rest.split(stop).next().unwrap_or("").to_string())
                    };
                    let body = if req.starts_with("POST") {
                        let pid = after("code=", &['&', '\r', '\n']).unwrap_or_default();
                        format!(
                            r#"{{"access_token":"access-{pid}","refresh_token":"refresh-{pid}","expires_in":2592000,"scope":"identity","token_type":"Bearer"}}"#
                        )
                    } else {
                        let pid = after("Bearer access-", &['\r', '\n']).unwrap_or_default();
                        format!(r#"{{"data":{{"id":"{pid}"}}}}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        let base = format!("http://{addr}");
        (format!("{base}/token"), format!("{base}/v2/identity"))
    }

    /// The link mock answers each code with its own Patreon user (so the
    /// DB-backed relink test below exercises what it means to).
    #[tokio::test]
    async fn link_mock_names_the_patreon_user_of_each_code() {
        let (token_url, identity_url) = spawn_link_mock().await;
        let http = crate::pq_tls::http_client();
        let client = PatreonClient {
            client_id: "c".into(),
            client_secret: "s".into(),
            redirect_uris: vec!["https://x/cb".into()],
        };
        for pid in ["7123", "7456"] {
            let tokens = exchange_code_for_tokens(&http, &client, pid, "https://x/cb", &token_url)
                .await
                .unwrap();
            let (got, campaign) = fetch_identity(&http, &tokens.access_token, false, &identity_url)
                .await
                .unwrap();
            assert_eq!(got, pid);
            assert_eq!(campaign, None);
        }
    }

    /// A relink to another Patreon account through the real handler frees
    /// the old one (#97): its `patreon#` row is gone, so another Arkavo
    /// account can link it.
    #[tokio::test]
    async fn a_relink_through_the_handler_frees_the_old_patreon_account() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = std::sync::Arc::new(store);
        let app_state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let (token_url, identity_url) = spawn_link_mock().await;
        let state = enabled_state(
            &TokenSealer::Plaintext,
            crate::pq_tls::http_client(),
            token_url,
            identity_url,
        );
        let link = |user: Uuid, pid: String| {
            use axum::body::Body;
            use axum::http::Request;
            use tower::ServiceExt;
            let app = axum::Router::new()
                .route(
                    "/oauth/patreon/link",
                    axum::routing::post(patreon_link_handler),
                )
                .layer(Extension(app_state.clone()))
                .layer(Extension(state.clone()));
            let token = crate::test_helpers::auth_cwt_aged(&app_state, user, 0);
            async move {
                let req = Request::post("/oauth/patreon/link")
                    .header("content-type", "application/json")
                    .header("X-Auth-Token", token)
                    .body(Body::from(
                        serde_json::json!({ "code": pid, "redirect_uri": "https://x/cb" })
                            .to_string(),
                    ))
                    .unwrap();
                app.oneshot(req).await.unwrap().status()
            }
        };
        let mut users = Vec::new();
        for _ in 0..2 {
            let name = format!("pr-{}", &Uuid::new_v4().simple().to_string()[..12]);
            users.push(
                store
                    .create_user(&name, "did:key:z6Mkpatreonrelink")
                    .await
                    .unwrap()
                    .user_id,
            );
        }
        let (me, other) = (users[0], users[1]);
        let pid = || format!("7{}", &Uuid::new_v4().as_u128().to_string()[..9]);
        let (old, new) = (pid(), pid());

        assert_eq!(link(me, old.clone()).await, StatusCode::OK);
        // Same account again: idempotent, the row stays.
        assert_eq!(link(me, old.clone()).await, StatusCode::OK);
        assert_eq!(
            store
                .get_identity_link(crate::db::PATREON_PROVIDER, &old)
                .await
                .unwrap(),
            Some(me)
        );
        assert_eq!(link(other, old.clone()).await, StatusCode::CONFLICT);

        assert_eq!(link(me, new.clone()).await, StatusCode::OK);
        assert_eq!(
            store
                .get_identity_link(crate::db::PATREON_PROVIDER, &old)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .get_identity_link(crate::db::PATREON_PROVIDER, &new)
                .await
                .unwrap(),
            Some(me)
        );
        assert_eq!(
            store
                .get_patreon_link(me)
                .await
                .unwrap()
                .unwrap()
                .patreon_user_id,
            new
        );
        // The old Patreon account is free for another Arkavo account.
        assert_eq!(link(other, old.clone()).await, StatusCode::OK);
    }

    // ---- A refused refresh removes the stored tokens (owner decision 2026-12-27)

    const INVALID_GRANT: &str =
        r#"{"error":"invalid_grant","error_description":"refresh token is invalid"}"#;

    #[test]
    fn only_invalid_grant_in_a_400_is_a_refusal_of_the_refresh_token() {
        use reqwest::StatusCode as S;
        let other = r#"{"error":"invalid_request"}"#;
        let look_alike = r#"{"error":"invalid_grant_type"}"#;
        assert!(matches!(
            refresh_error(S::BAD_REQUEST, INVALID_GRANT),
            PatreonError::RefreshRefused
        ));
        for body in [other, look_alike, "not json", "", r#"{"error":7}"#] {
            assert!(
                matches!(
                    refresh_error(S::BAD_REQUEST, body),
                    PatreonError::InvalidGrant
                ),
                "{body}"
            );
        }
        // About our client, a rate limit or an outage: never a refusal of
        // the link's token, whatever the body says.
        assert!(matches!(
            refresh_error(S::UNAUTHORIZED, INVALID_GRANT),
            PatreonError::Unauthorized
        ));
        for status in [
            S::TOO_MANY_REQUESTS,
            S::INTERNAL_SERVER_ERROR,
            S::SERVICE_UNAVAILABLE,
        ] {
            assert!(matches!(
                refresh_error(status, INVALID_GRANT),
                PatreonError::Api(_)
            ));
        }
        assert!(is_permanent_auth_or_config_error(
            &PatreonError::RefreshRefused
        ));
    }

    /// A Patreon that refuses the stored access token (`Bearer old-access`)
    /// at `/identity`, answers any other token, and answers a refresh with
    /// `status_line` and `body` after `token_delay_ms`. Counts every
    /// request. Returns `(token_url, identity_url, hits)`.
    async fn spawn_refusing_patreon(
        status_line: &'static str,
        body: &'static str,
        token_delay_ms: u64,
    ) -> (String, String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let (status_line, body) = if req.starts_with("POST") {
                        tokio::time::sleep(std::time::Duration::from_millis(token_delay_ms)).await;
                        (status_line, body)
                    } else if req.contains("Bearer old-access") {
                        ("HTTP/1.1 401 Unauthorized", "")
                    } else {
                        ("HTTP/1.1 200 OK", r#"{"data":{"id":"p"}}"#)
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        let base = format!("http://{addr}");
        (format!("{base}/token"), format!("{base}/v2/identity"), hits)
    }

    struct RefusalCase {
        store: Arc<crate::db::DynamoDBStore>,
        app_state: AppState,
        state: PatreonState,
        /// A creator's link, stored, with its account link.
        link: PatreonLink,
        hits: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// A stored creator link whose access token Patreon refuses, and a
    /// Patreon answering its refresh as given (`timeout_ms` is the client's).
    /// `None` without a local DynamoDB.
    async fn refusal_case(
        status_line: &'static str,
        body: &'static str,
        token_delay_ms: u64,
        timeout_ms: u64,
    ) -> Option<RefusalCase> {
        let store = Arc::new(crate::db::tests::local_store()?);
        let app_state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        let sealer = TokenSealer::Plaintext;
        let mut link = creator_link_with_token(&sealer, b"old-access", "").await;
        link.patreon_user_id = format!("p-{}", Uuid::new_v4().simple());
        link.owned_tiers.ids = vec!["11".into()];
        store.put_patreon_link(&link).await.unwrap();
        store
            .link_identity(link.user_id, "patreon", &link.patreon_user_id)
            .await
            .unwrap();
        let (token_url, identity_url, hits) =
            spawn_refusing_patreon(status_line, body, token_delay_ms).await;
        let http = crate::pq_tls::http_client_builder()
            .timeout(std::time::Duration::from_millis(timeout_ms))
            .build()
            .unwrap();
        let state = enabled_state(&sealer, http, token_url, identity_url);
        Some(RefusalCase {
            store,
            app_state,
            state,
            link,
            hits,
        })
    }

    impl RefusalCase {
        /// Materialize the link as stored when the case began; it must fail.
        async fn materialize_fails(&self) -> MaterializeFailure {
            materialize_from_link_inner(Some(&self.app_state), &self.state, &self.link)
                .await
                .err()
                .expect("the refresh fails")
        }

        /// The stored row once a removal has had time to run (at once in
        /// tests: [`PATREON_REFUSAL_SETTLE_SECONDS`] is 0).
        async fn stored(&self) -> PatreonLink {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            self.store
                .get_patreon_link(self.link.user_id)
                .await
                .unwrap()
                .unwrap()
        }

        /// Nothing was removed: the row holds the tokens it held.
        async fn assert_tokens_kept(&self) {
            let row = self.stored().await;
            assert_eq!(row.relink_required_at, None);
            assert_eq!(row.access_token_ct, self.link.access_token_ct);
            assert_eq!(row.refresh_token_ct, self.link.refresh_token_ct);
            assert_eq!(row.refresh_token_nonce, self.link.refresh_token_nonce);
            assert_eq!(row.wrapped_dek, self.link.wrapped_dek);
        }

        fn patreon_calls(&self) -> usize {
            self.hits.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// Patreon refuses the refresh token (`invalid_grant`): the tokens are
    /// removed and the link marked, its campaign and account link kept, and
    /// it yields what a refusal yielded before: nothing, no owner fallback.
    /// After that Patreon is never asked again.
    #[tokio::test]
    async fn a_refused_refresh_removes_the_stored_tokens() {
        let Some(case) = refusal_case("HTTP/1.1 400 Bad Request", INVALID_GRANT, 0, 2000).await
        else {
            return;
        };
        let failure = case.materialize_fails().await;
        assert!(matches!(failure.error, PatreonError::RefreshRefused));
        assert!(failure.fallback.is_none());
        assert_eq!(case.patreon_calls(), 2, "identity 401, then the refresh");

        let row = case.stored().await;
        assert!(row.relink_required_at.is_some());
        assert!(row.access_token_ct.is_empty() && row.refresh_token_ct.is_empty());
        assert!(row.wrapped_dek.is_empty() && row.refresh_token_nonce.is_empty());
        assert_eq!(row.campaign_id, case.link.campaign_id);
        assert_eq!(row.owned_tiers.ids, case.link.owned_tiers.ids);
        assert_eq!(row.role, "creator");
        assert_eq!(
            case.store
                .get_identity_link("patreon", &case.link.patreon_user_id)
                .await
                .unwrap(),
            Some(case.link.user_id)
        );

        // The marked link: no fallback, no claim, and no call to Patreon.
        assert!(owner_fallback(&row, Utc::now().timestamp()).is_none());
        let again = materialize_from_link_inner(Some(&case.app_state), &case.state, &row)
            .await
            .err()
            .expect("a refused link yields nothing");
        assert!(matches!(again.error, PatreonError::RefreshRefused));
        assert!(again.fallback.is_none());
        assert!(matches!(
            materialize_for_user_resolved(&case.app_state, &case.state, case.link.user_id).await,
            Materialized::Unavailable
        ));
        assert_eq!(case.patreon_calls(), 2);
    }

    /// Any other 400 from the token endpoint is still permanent (no claim,
    /// no fallback, as before) but removes nothing.
    #[tokio::test]
    async fn another_refusal_of_the_refresh_keeps_the_tokens() {
        let Some(case) = refusal_case(
            "HTTP/1.1 400 Bad Request",
            r#"{"error":"invalid_request"}"#,
            0,
            2000,
        )
        .await
        else {
            return;
        };
        let failure = case.materialize_fails().await;
        assert!(matches!(failure.error, PatreonError::InvalidGrant));
        assert!(failure.fallback.is_none());
        case.assert_tokens_kept().await;
    }

    /// A 401 from the token endpoint is about our client's credentials, not
    /// the link's token, even when the body names `invalid_grant`.
    #[tokio::test]
    async fn a_401_from_the_token_endpoint_keeps_the_tokens() {
        let Some(case) = refusal_case("HTTP/1.1 401 Unauthorized", INVALID_GRANT, 0, 2000).await
        else {
            return;
        };
        let failure = case.materialize_fails().await;
        assert!(matches!(failure.error, PatreonError::Unauthorized));
        assert!(failure.fallback.is_none());
        case.assert_tokens_kept().await;
    }

    /// A rate limit is an outage: the creator keeps its fallback, as before,
    /// and nothing is removed.
    #[tokio::test]
    async fn a_rate_limited_refresh_keeps_the_tokens() {
        let Some(case) =
            refusal_case("HTTP/1.1 429 Too Many Requests", INVALID_GRANT, 0, 2000).await
        else {
            return;
        };
        let failure = case.materialize_fails().await;
        assert!(matches!(failure.error, PatreonError::Api(_)));
        assert!(failure.fallback.is_some());
        case.assert_tokens_kept().await;
    }

    /// A 5xx is an outage too.
    #[tokio::test]
    async fn a_failing_token_endpoint_keeps_the_tokens() {
        for status_line in [
            "HTTP/1.1 500 Internal Server Error",
            "HTTP/1.1 503 Service Unavailable",
        ] {
            let Some(case) = refusal_case(status_line, INVALID_GRANT, 0, 2000).await else {
                return;
            };
            let failure = case.materialize_fails().await;
            assert!(
                matches!(failure.error, PatreonError::Api(_)),
                "{status_line}"
            );
            assert!(failure.fallback.is_some(), "{status_line}");
            case.assert_tokens_kept().await;
        }
    }

    /// A refresh that times out removes nothing.
    #[tokio::test]
    async fn a_timed_out_refresh_keeps_the_tokens() {
        let Some(case) = refusal_case("HTTP/1.1 400 Bad Request", INVALID_GRANT, 3000, 300).await
        else {
            return;
        };
        let failure = case.materialize_fails().await;
        assert!(matches!(failure.error, PatreonError::Api(_)));
        assert!(failure.fallback.is_some());
        case.assert_tokens_kept().await;
    }

    /// The refresh token this mint sent was spent by another mint that
    /// rotated it first: Patreon refuses it, but the row holds newer tokens,
    /// which this mint uses. Nothing is removed, then or by a removal that
    /// was scheduled before the rotation landed.
    #[tokio::test]
    async fn a_refusal_after_another_mint_rotated_the_token_removes_nothing() {
        let Some(case) = refusal_case("HTTP/1.1 400 Bad Request", INVALID_GRANT, 0, 2000).await
        else {
            return;
        };
        let (access, refresh) = seal_patreon_pair(
            &TokenSealer::Plaintext,
            &case.link.user_id,
            b"new-access",
            b"new-refresh",
        )
        .await
        .unwrap();
        let mut rotated = case.link.clone();
        rotated.access_token_ct = access.ciphertext;
        rotated.access_token_nonce = access.nonce;
        rotated.refresh_token_ct = refresh.ciphertext;
        rotated.refresh_token_nonce = refresh.nonce;
        rotated.wrapped_dek = access.wrapped_dek;
        assert!(
            case.store
                .put_rotated_patreon_link(&rotated, Some(&case.link.refresh_token_nonce))
                .await
                .unwrap()
        );

        let read =
            materialize_from_link_inner(Some(&case.app_state), &case.state, &case.link).await;
        assert!(read.is_ok(), "the newer tokens answer");
        assert!(!forget_refused_tokens(&case.app_state, &case.link).await);
        let row = case.stored().await;
        assert_eq!(row.relink_required_at, None);
        assert_eq!(row.refresh_token_nonce, rotated.refresh_token_nonce);
    }
}
