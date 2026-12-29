use fred::interfaces::ClientLike;
use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::Read;
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Request};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Router};
use ecdsa::SigningKey;
use http::Uri;
#[cfg(test)]
use jsonwebtoken::{DecodingKey, EncodingKey};
use log::{debug, error, warn};
use p256::{NistP256, SecretKey};
#[cfg(feature = "http3")]
use quinn::crypto::rustls::QuicServerConfig;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::sync::RwLock;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tower::ServiceBuilder;
#[cfg(feature = "http3")]
use tower::ServiceExt; // Router::oneshot in the HTTP/3 → Axum bridge
use tower_sessions::cookie::SameSite;
use tower_sessions::cookie::time::Duration;
use tower_sessions::{Expiry, SessionManagerLayer};
use webauthn_rs::prelude::*;

use crate::apple_signin::{
    AppleJwksCache, apple_callback_handler, apple_idtoken_handler, apple_link_handler,
    apple_nonce_handler, apple_unlink_handler,
};
use crate::authn::{finish_authentication, finish_register, start_authentication, start_register};
use crate::constants::SESSION_TIMEOUT_SECONDS;
use crate::db::DynamoDBStore;
use crate::device_check::{
    finish_assertion, finish_attestation, generate_assertion_challenge, generate_challenge,
};
use crate::oidc::{
    AuthorizationCodeStore, OidcConfig, RefreshTokenStore, authorize as oidc_authorize,
    cose_keys as oidc_cose_keys, discovery as oidc_discovery, jwks as oidc_jwks,
    revoke as oidc_revoke, token as oidc_token, userinfo as oidc_userinfo,
};
use crate::patreon::{
    PatreonOAuthConfig, PatreonState, build_kms_sealer, patreon_link_handler,
    patreon_unlink_handler,
};
use authnz_rs::{constants, credential_key, cwt, keys};

mod account;
#[cfg(test)]
mod account_tests;
mod activity;
mod age_range;
mod app_attest_policy;
#[cfg(test)]
mod age_range_tests;
mod agent;
mod agent_owner;
#[cfg(test)]
mod agent_owner_tests;
#[cfg(test)]
mod agent_plane_tests;
mod agent_state;
mod app_store;
#[cfg(test)]
mod app_store_tests;
mod apple_signin;
mod apple_tokens;
#[cfg(test)]
mod apple_tokens_tests;
#[cfg(test)]
mod authentication_tests;
mod authn;
#[cfg(test)]
mod canary_tests;
mod creator_access;
mod db;
mod device_check;
mod device_keys;
mod moderator_push;
mod edge;
mod entities;
mod entitlements;
mod ephemeral;
mod facts;
mod game;
mod geo;
mod guardian;
mod health;
mod identity;
#[cfg(test)]
mod kms_mode_tests;
mod listeners;
mod market;
mod mint;
mod moderator;
mod oidc;
mod owner_kas;
mod owner_kas_routes;
mod passkeys;
#[cfg(test)]
mod passkeys_tests;
mod patreon;
mod pq_tls;
mod publishing;
mod publishing_approval;
#[cfg(test)]
mod publishing_tests;
#[cfg(test)]
mod registration_gate_tests;
mod reserved_names;
mod session;
#[cfg(test)]
mod session_tests;
mod site;
mod webvh;

// HTTP/3 server function (feature-gated)
#[cfg(feature = "http3")]
async fn run_h3_server(
    addr: &str,
    inherited: Option<std::net::UdpSocket>,
    app: Router,
    cert_path: &str,
    key_path: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Load certificates for QUIC
    let certs = CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_path)?;

    let socket = match inherited {
        Some(socket) => socket,
        None => std::net::UdpSocket::bind(addr)?,
    };
    serve_h3(socket, app, certs, key).await
}

/// Serve HTTP/3 on `socket` until the endpoint closes.
#[cfg(feature = "http3")]
async fn serve_h3(
    socket: std::net::UdpSocket,
    app: Router,
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Build rustls ServerConfig for QUIC: TLS 1.3, ML-KEM-1024 first (pq_tls).
    let mut server_config = ServerConfig::builder_with_provider(Arc::new(pq_tls::server_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    // Disable QUIC/TLS 1.3 0-RTT (early data). 0-RTT data is replayable by a
    // network attacker (RFC 9001 §9.2, RFC 8470), and this service's endpoints
    // are overwhelmingly non-idempotent (token exchange, registration,
    // authentication, identity linking) with no per-request replay protection.
    // The only cost is one extra round trip on session resumption; correctness
    // and replay safety win for an auth/OIDC server. (0 = disabled per rustls.)
    server_config.max_early_data_size = 0;
    server_config.alpn_protocols = vec![b"h3".to_vec()];

    // Create Quinn server config
    let mut quinn_server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_config)?));

    // Connections still in their handshake: bounded, so a flood of
    // Initial packets cannot grow memory without limit.
    quinn_server_config.max_incoming(edge::MAX_CONNECTIONS);
    let transport_config = Arc::get_mut(&mut quinn_server_config.transport).unwrap();
    // HTTP/3 needs 3 unidirectional streams per side (control, QPACK
    // encoder and decoder); the rest is room for grease.
    transport_config.max_concurrent_uni_streams(10_u8.into());
    transport_config.max_concurrent_bidi_streams(edge::MAX_CONCURRENT_STREAMS.into());
    transport_config.max_idle_timeout(Some(edge::QUIC_IDLE_TIMEOUT.try_into()?));

    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quinn_server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;

    // Accept connections. A peer is counted once its handshake completes
    // (the handshake validates its address), so a spoofed source cannot use
    // up a real peer's share.
    let limits = edge::ConnectionLimits::new(
        edge::MAX_CONNECTIONS,
        edge::peer_share(edge::MAX_CONNECTIONS),
    );
    while let Some(incoming) = endpoint.accept().await {
        let app = app.clone();
        let limits = limits.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    let peer = conn.remote_address();
                    let Some(_guard) = limits
                        .try_place()
                        .and_then(|place| limits.admit(peer.ip(), place))
                    else {
                        conn.close(0u32.into(), b"busy");
                        return;
                    };
                    if let Err(e) = handle_h3_connection(conn, peer, app).await {
                        debug!("HTTP/3 connection error: {}", e);
                    }
                }
                Err(e) => debug!("HTTP/3 connection failed: {}", e),
            }
        });
    }

    Ok(())
}

#[cfg(feature = "http3")]
async fn handle_h3_connection(
    conn: quinn::Connection,
    peer: std::net::SocketAddr,
    app: Router,
) -> Result<(), Box<dyn std::error::Error>> {
    // The same request header cap as HTTP/2 (h3's default is unbounded).
    let mut h3_conn = h3::server::builder()
        .max_field_section_size(u64::from(MAX_REQUEST_HEADER_LIST_BYTES))
        .build(h3_quinn::Connection::new(conn))
        .await?;

    // Track per-stream tasks in a JoinSet tied to this connection's
    // `ConnectionGuard`, so closing the QUIC connection cancels/drains
    // in-flight stream tasks before releasing the peer's connection slot.
    let mut stream_tasks = tokio::task::JoinSet::new();
    let activity = edge::ConnectionActivity::new();

    loop {
        // Cancel safe: `accept` waits only on a `poll_fn` until it has a
        // stream. QUIC's own idle timeout does not see an unused connection
        // that a client keeps alive with pings.
        let accepted = tokio::select! {
            accepted = h3_conn.accept() => accepted,
            () = activity.idle_for(edge::CONNECTION_IDLE_TIMEOUT) => {
                debug!("idle HTTP/3 connection closed");
                break;
            }
        };
        while stream_tasks.try_join_next().is_some() {}
        match accepted {
            // h3 0.0.8: accept() yields a RequestResolver; resolve_request()
            // awaits the headers and produces the (Request, RequestStream) pair.
            Ok(Some(resolver)) => {
                let app = app.clone();
                let active = activity.begin();
                stream_tasks.spawn(async move {
                    let _active = active;
                    let resolved =
                        tokio::time::timeout(edge::HEADER_READ_TIMEOUT, resolver.resolve_request())
                            .await;
                    match resolved {
                        Ok(Ok((req, stream))) => {
                            let deadline = edge::REQUEST_TIMEOUT;
                            match tokio::time::timeout(
                                deadline,
                                handle_h3_request(req, stream, peer, app),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => debug!("HTTP/3 request error: {}", e),
                                Err(_) => debug!("HTTP/3 request timed out"),
                            }
                        }
                        Ok(Err(e)) => debug!("HTTP/3 request resolve error: {}", e),
                        Err(_) => debug!("HTTP/3 header read timed out"),
                    }
                });
            }
            Ok(None) => break,
            Err(e) => {
                debug!("HTTP/3 connection accept loop ended: {}", e);
                break;
            }
        }
    }

    // Abort and reap any remaining stream tasks before returning so the
    // caller's `ConnectionGuard` is never released while tasks keep running.
    stream_tasks.shutdown().await;
    Ok(())
}

#[cfg(feature = "http3")]
struct H3ChannelBody {
    rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>,
    _pump: AbortOnDrop,
}

#[cfg(feature = "http3")]
struct AbortOnDrop(tokio::task::JoinHandle<()>);

#[cfg(feature = "http3")]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(feature = "http3")]
impl http_body::Body for H3ChannelBody {
    type Data = bytes::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(Ok(bytes))) => {
                std::task::Poll::Ready(Some(Ok(http_body::Frame::data(bytes))))
            }
            std::task::Poll::Ready(Some(Err(e))) => std::task::Poll::Ready(Some(Err(e))),
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[cfg(feature = "http3")]
async fn handle_h3_request(
    req: http::Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>,
    peer: std::net::SocketAddr,
    app: Router,
) -> Result<(), Box<dyn std::error::Error>> {
    use bytes::Buf;

    // 1. Stream the H3 request body into Axum via a small bounded channel so
    //    routing, rate-limiting, and each route's `DefaultBodyLimit` run
    //    before buffering any request payload.
    let (mut send_stream, mut recv_stream) = stream.split();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(2);
    let pump = tokio::spawn(async move {
        let mut total = 0usize;
        loop {
            match recv_stream.recv_data().await {
                Ok(Some(mut chunk)) => {
                    let remaining = chunk.remaining();
                    total = total.saturating_add(remaining);
                    if total > edge::MAX_BUFFERED_BODY_BYTES {
                        let _ = tx
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "request body exceeds maximum size",
                            )))
                            .await;
                        break;
                    }
                    let data = chunk.copy_to_bytes(remaining);
                    if tx.send(Ok(data)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx
                        .send(Err(std::io::Error::other(format!("h3 recv error: {e}"))))
                        .await;
                    break;
                }
            }
        }
    });

    // A response to HEAD must carry the same headers as the GET-equivalent
    // (including Content-Length) but no message body.
    let is_head = req.method() == Method::HEAD;

    let (mut parts, _) = req.into_parts();
    parts.extensions.insert(ConnectInfo(peer));
    let axum_req = http::Request::from_parts(
        parts,
        axum::body::Body::new(H3ChannelBody {
            rx,
            _pump: AbortOnDrop(pump),
        }),
    );

    // 2. Drive the Axum router as a tower::Service (its error type is Infallible).
    let response = app
        .oneshot(axum_req)
        .await
        .map_err(|e| format!("router error: {e}"))?;

    // 3. Send status + headers, then forward the response body frame by frame.
    let (mut resp_parts, mut resp_body) = response.into_parts();

    if !resp_parts
        .headers
        .contains_key(http::header::CONTENT_LENGTH)
        && let Some(len) = http_body::Body::size_hint(&resp_body).exact()
        && let Ok(value) = http::HeaderValue::from_str(&len.to_string())
    {
        resp_parts
            .headers
            .insert(http::header::CONTENT_LENGTH, value);
    }

    send_stream
        .send_response(http::Response::from_parts(resp_parts, ()))
        .await?;

    if !is_head {
        use http_body_util::BodyExt;
        while let Some(frame) = resp_body.frame().await {
            if let Ok(data) = frame?.into_data()
                && !data.is_empty()
            {
                send_stream.send_data(data).await?;
            }
        }
    }
    send_stream.finish().await?;

    Ok(())
}

#[derive(Clone)]
pub struct AppState {
    pub webauthn: Arc<Webauthn>,
    pub db_store: Arc<DynamoDBStore>,
    /// The registration envelope's key (`SIGN_KEY_PATH`); `None` under
    /// `TOKEN_SIGNER=kms`, where the KMS key signs the envelope.
    pub signing_key: Option<Arc<SigningKey<NistP256>>>,
    /// The ES256 key as a JWT key, for tests that build JWTs by hand. Test
    /// builds only: every id_token goes through [`AppState::token_signers`].
    #[cfg(test)]
    pub encoding_key: Arc<EncodingKey>,
    #[cfg(test)]
    pub decoding_key: Arc<DecodingKey>,
    /// The ES256 token key, for tests that build tokens by hand. Only test
    /// builds have it, so a handler that signs without
    /// [`AppState::token_signers`] does not build (#208).
    #[cfg(test)]
    pub cwt_signing_key: Arc<p256::ecdsa::SigningKey>,
    /// What signs each token (#208): the ES256 key from `ENCODING_KEY_PATH`,
    /// or for the ML-DSA-87 canary the KMS key (`authnz_rs::token_signer`).
    /// Every mint goes through it.
    pub token_signers: Arc<authnz_rs::token_signer::TokenSigners>,
    /// Every key inbound CWTs are verified against, by `kid`: the current
    /// signing key first, then the `VERIFY_ONLY_KEY_PATHS` keys (#107).
    /// `cose-keys` and `jwks.json` publish this set.
    pub cwt_keys: Arc<keys::KeySet>,
    /// RFC 7638 JWK thumbprint as raw 32-byte SHA-256 hash.
    /// JWKS advertises the base64url-encoded form of the same bytes
    /// (see oidc::ec_public_key_to_jwk), so CWT and JWT share the same kid.
    /// Test builds only, beside [`AppState::cwt_signing_key`].
    #[cfg(test)]
    pub cwt_kid: Arc<Vec<u8>>,
    /// CWT/OIDC issuer string. Resolved once at startup from `OIDC_ISSUER`
    /// (falling back to [`crate::constants::DEFAULT_OIDC_ISSUER`]) so mint
    /// and verify always agree on a single value within a process.
    pub issuer: Arc<String>,
    /// Optional shared audience appended to every OIDC access token
    /// (`OIDC_PLATFORM_AUDIENCE`, e.g. "https://platform.arkavo.net").
    /// Access tokens normally carry `aud = client_id`, but a resource server
    /// validating one fixed audience (the OpenTDF platform's CWT verifier)
    /// must accept tokens minted for any RP — RFC 8707-style. None ⇒
    /// single-audience tokens, unchanged.
    pub platform_audience: Arc<Option<String>>,
    /// did:webvh Ed25519 update-signing key (crate `Secret` JSON), loaded from
    /// `WEBVH_SIGN_KEY_PATH`. `None` when unset — the passport DID document is
    /// still built and served as a legacy did:web view, but no signed
    /// `did.jsonl` log is emitted.
    pub webvh_sign_key: Arc<Option<String>>,
    /// Agent access token issuance config, parsed once at startup from
    /// `AGENT_TOKEN_AUDIENCES` / `AGENT_AUTHORIZED_ACTORS` / `AGENT_TOKEN_MINUTES`.
    pub agent_tokens: Arc<agent::AgentTokenConfig>,
    /// OIDC client_ids allowed to call PUT /admin/users/:id/entitlements and
    /// GET /entities/:id (`ADMIN_CLIENT_IDS`). Empty ⇒ no client is authorized.
    pub admin_client_ids: Arc<Vec<String>>,
    /// client_ids whose service CWTs may read `GET /entities/:id` and nothing
    /// else (`ENTITY_CLIENT_IDS`): the platform ERS's live source. Kept off
    /// the admin list, which also grants `PUT` entitlements.
    pub entity_client_ids: Arc<Vec<String>>,
    /// OIDC client_ids that may request the `agents:delegate` scope and whose
    /// access tokens `POST /agents/authorize` accepts
    /// (`AGENT_DELEGATE_CLIENT_IDS`). Empty ⇒ the scope is refused everywhere.
    pub agent_delegate_client_ids: Arc<Vec<String>>,
    /// client_ids whose service CWTs may read
    /// `GET /agents/:did/status` (`AGENT_STATUS_CLIENT_IDS`) — the
    /// platform KAS's `agent_status` client. Empty ⇒ 403.
    pub agent_status_client_ids: Arc<Vec<String>>,
    /// client_ids whose service CWTs may set, lift and read publishing
    /// suspensions at `/admin/users/:id/publishing-suspension`
    /// (`MODERATION_CLIENT_IDS`). Empty ⇒ 403.
    pub moderation_client_ids: Arc<Vec<String>>,
    /// client_ids whose service CWTs may grant, remove and read the
    /// `moderator` role at `/admin/users/:id/moderator`
    /// (`MODERATOR_ADMIN_CLIENT_IDS`, #182). Never one of
    /// `moderation_client_ids` (startup fails). Empty ⇒ 403.
    pub moderator_admin_client_ids: Arc<Vec<String>>,
    /// client_ids whose service CWTs may approve, revoke and read publishing
    /// approvals at `/admin/users/:id/publishing-approval` and resolve
    /// `/admin/handles/:handle` (`PUBLISHING_APPROVAL_CLIENT_IDS`). May hold
    /// a moderation client (0.68.0). Empty ⇒ 403, and recorded approvals
    /// grant nothing.
    pub publishing_approval_client_ids: Arc<Vec<String>>,
    /// Arkavo's Patreon campaign + qualifying tier IDs for the derived
    /// creator-publishing entitlement (`PATREON_PUBLISHER_CAMPAIGN_ID`,
    /// `PATREON_PUBLISHER_TIER_IDS`). `None` ⇒ never granted.
    pub publisher: Arc<Option<publishing::PublisherConfig>>,
    /// App Store purchases (`APP_STORE_BUNDLE_ID`, `APP_STORE_APP_APPLE_ID`,
    /// `APP_STORE_PUBLISH_PRODUCT_IDS`, `APP_STORE_ENVIRONMENTS`). `None` ⇒
    /// the feature is off.
    pub app_store: Arc<Option<app_store::AppStoreConfig>>,
    /// market.arkavo.com lifetime membership (`MARKET_ISSUER`,
    /// `MARKET_CLAIM_KEYS_PATH`, `MARKET_ACCEPT_TEST_MODE`; #141): the pinned
    /// claim keys, an HTTP client and the claim cache. `None` ⇒ off.
    pub market: Arc<Option<market::MarketSource>>,
    /// Game-server tokens (`POST /game/token`, #151): the audiences, the
    /// lifetime and the per-account mint count.
    pub game: Arc<game::GameTokens>,
    /// Activity tokens (`POST /activity/tokens`, #172): the audiences and the
    /// per-account count.
    pub activity: Arc<activity::ActivityTokens>,
    /// `POST /owner-kas/token` mints per account in the current minute (#146).
    pub owner_kas_mints: Arc<owner_kas::MintLimiter>,
    /// `DELETE /oauth/apple/link` per account per minute (each one scans).
    pub apple_unlinks: Arc<edge::AccountLimiter>,
    /// `POST /oauth/patreon/link` per account ([`constants::PATREON_LINKS_PER_MINUTE`]).
    pub patreon_links: Arc<edge::AccountLimiter>,
    /// Refresh sessions per account ([`constants::REFRESH_SESSIONS_PER_HOUR`]).
    pub refresh_sessions: Arc<edge::AccountLimiter>,
    /// Publishing approvals per account (`PUT …/publishing-approval`,
    /// [`constants::APPROVALS_PER_ACCOUNT_PER_HOUR`]).
    pub approval_grants: Arc<edge::AccountLimiter>,
    /// client_ids whose service CWTs may read owner-KAS routes and remove
    /// unregistered push tokens (`OWNER_KAS_RELAY_CLIENT_IDS`, #148): the
    /// relay's `owner-kas-relay` client. Empty ⇒ 403.
    pub owner_kas_relay_client_ids: Arc<Vec<String>>,
    /// client_ids whose service CWTs may ask for an account's activity-log
    /// pseudonym (`ACTIVITY_OWNER_CLIENT_IDS`, #172): the KASes. Empty ⇒ 403.
    pub activity_owner_client_ids: Arc<Vec<String>>,
    /// client_ids whose service CWTs may read App Attest keys
    /// (`DEVICE_KEY_CLIENT_IDS`, `GET /device-keys/:key_id`): arks. Empty ⇒ 403.
    pub device_key_client_ids: Arc<Vec<String>>,
    /// `MODERATOR_PUSH_CLIENT_IDS`: service clients that may read and prune
    /// moderators' alert phones (`GET`/`DELETE /moderators/push`).
    pub moderator_push_client_ids: Arc<Vec<String>>,
    /// `GET /device-keys/:key_id` per client per minute.
    pub device_key_lookups: Arc<device_keys::LookupLimiter>,
    /// Whether a failed App Attest key-policy check refuses the attestation
    /// (`APP_ATTEST_KEY_POLICY`: `log`, the default, or `enforce`).
    pub app_attest_key_policy: app_attest_policy::Mode,
    /// Whether an authorize waits for the agent's key to agree to the owner
    /// (`AGENT_OWNER_PROOF`: `enforce`, the default, or `log`).
    pub agent_owner_proof: agent_owner::Mode,
    /// Appraisal lifetimes (`AGENT_OWNER_APPRAISAL_TTL_SECONDS`,
    /// `AGENT_GUARDIAN_APPRAISAL_MAX_SECONDS`), validated at startup.
    pub appraisal: agent_state::AppraisalConfig,
    /// Expected App Attest App ID hashes (`APP_ATTEST_APP_ID`), each the
    /// hex-encoded SHA-256 of "<TeamID>.<BundleID>", lower-cased.
    ///
    /// A **set**, because more than one app registers users: an attestation is
    /// accepted when its `rpIdHash` matches any member. Parsed from a
    /// comma-separated list — a single value is simply a one-element set.
    /// Empty ⇒ unset: the value is recorded on the binding but not enforced
    /// (logged as a warning at attestation time).
    pub app_attest_app_id: Arc<Vec<String>>,
    /// Atomic take-once store for single-use WebAuthn ceremonies, App Attest
    /// challenges/tickets, OAuth nonces, and id_token replay tracking.
    pub ephemeral_store: ephemeral::EphemeralStore,
    /// Optional local `.mmdb` GeoIP reader (`GEOIP_MMDB_PATH`) for resolving
    /// coarse location facts from the socket peer IP at passkey CWT
    /// mint/renewal time. `None` when unset.
    pub geo_ip: Arc<Option<geo::GeoIp>>,
    /// Optional ML-KEM-1024 TDF-CBOR sealer (`FACTS_KAS_URL`,
    /// `FACTS_KAS_MLKEM_PUBLIC_KEY_PATH`, `FACTS_KAS_MLKEM_KID`) targeting
    /// `opentdf-platform`'s KAS key. Required for `POST /age-range` and
    /// `GEOIP_MMDB_PATH`; unset fails closed (no plaintext facts).
    pub facts_sealer: Arc<Option<facts::FactsSealer>>,
    /// Usernames the operator reserves (`RESERVED_USERNAME_WORDS`,
    /// `RESERVED_USERNAME_SUBSTRINGS`), refused for a name no account with a
    /// passkey holds. Empty ⇒ none.
    pub reserved_names: Arc<reserved_names::ReservedNames>,
}

impl AppState {
    /// Resolve coarse geographic facts for `peer` using the configured local
    /// GeoIP database. Returns `None` when GeoIP is unconfigured, no socket
    /// peer address is present, or the IP does not map to a country.
    pub fn lookup_location(
        &self,
        peer: Option<std::net::SocketAddr>,
    ) -> Option<authnz_rs::cwt::ArkavoLocation> {
        let geo = self.geo_ip.as_ref().as_ref()?;
        let addr = peer?;
        geo.lookup(addr.ip())
    }
}

/// The key material loaded at boot: attestation-envelope signing key, the
/// JWT encode/decode pair, the CWT sign/verify pair, and the `kid` bytes.
/// The PEM token keys: the ES256 signing key, the key set it heads, and its
/// `kid`.
type LoadedKeys = (p256::ecdsa::SigningKey, keys::KeySet, Vec<u8>);

/// Parse `APP_ATTEST_APP_ID` into the set of accepted app-id hashes.
///
/// Comma-separated because more than one app registers users, and a gate that
/// accepts only one of them refuses the others outright. Entries are trimmed
/// and lower-cased (the comparison against `rpIdHash` is on lowercase hex) and
/// blanks are dropped, so `"a,,b,"` is `["a", "b"]` and `""` is empty.
///
/// An empty result means unset — enforcement is off and attestation logs an
/// unverified `rpIdHash` instead.
pub fn parse_app_attest_app_ids(raw: Option<&str>) -> Vec<String> {
    raw.map(|v| {
        v.split(',')
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

/// A comma-separated client id list from an env var, blanks dropped.
fn parse_id_list(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// `OIDC_PLATFORM_AUDIENCE`, unset when blank. Refuses the passkey CWT
/// audience: every access token carries the platform audience, so each one
/// would otherwise verify as a passkey auth CWT.
fn parse_platform_audience(raw: Option<String>) -> Result<Option<String>, String> {
    match raw.filter(|v| !v.is_empty()) {
        Some(v) if v == crate::constants::ARKAVO_CWT_AUDIENCE => Err(format!(
            "OIDC_PLATFORM_AUDIENCE is \"{v}\", the audience of passkey auth CWTs; choose another audience"
        )),
        other => Ok(other),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    // The process-wide rustls default serves outbound clients (reqwest is built
    // without a provider of its own): aws-lc-rs, X25519MLKEM768 first. The
    // listeners use `pq_tls::server_provider()`, ML-KEM-1024 first.
    pq_tls::install_client_default();

    // Load configuration
    let settings = load_config()?;

    // The registration envelope's key, then the token keys: the PEM pair, or
    // under TOKEN_SIGNER=kms the KMS key alone (#208).
    let signer_config = authnz_rs::token_signer::SignerConfig::parse(|k| env::var(k).ok())
        .map_err(|e| format!("Token signer config: {e}"))?;
    let signing_key = match (signer_config.mode, &settings.sign_key_path) {
        (authnz_rs::token_signer::Mode::Pem, Some(path)) => {
            debug!("Loading EC signing key from: {}", path);
            Some(Arc::new(load_single_ec_key(path)?))
        }
        (authnz_rs::token_signer::Mode::Pem, None) => {
            return Err("SIGN_KEY_PATH is required unless TOKEN_SIGNER=kms".into());
        }
        (authnz_rs::token_signer::Mode::Kms, path) => {
            if path.is_some() {
                log::info!(target: authnz_rs::token_signer::LOG_TARGET,
                    "SIGN_KEY_PATH is not read under TOKEN_SIGNER=kms: the KMS key signs \
                     the registration envelope"
                );
            }
            None
        }
    };
    let (token_signers, cwt_keys) = token_signers(&settings, &signer_config).await?;
    #[cfg(test)]
    let (encoding_key, decoding_key, cwt_signing_key, cwt_kid) = test_only_token_keys();

    // Load and cache the apple-app-site-association.json file
    let apple_app_site_association = load_apple_app_site_association().await?;

    // The operator's home page and site icons (#138): SITE_ASSETS_DIR, read
    // once here. A directory that cannot be read, or holds none of the files,
    // fails boot.
    let site_assets = site::SiteAssets::from_env()?;
    match &site_assets {
        Some(assets) => log::info!("Site assets: serving {}", assets.served_paths().join(", ")),
        None => log::info!(
            "{} unset: / and the site icons answer 404",
            site::SITE_ASSETS_DIR_ENV
        ),
    }

    // Set up TLS if enabled
    let tls_acceptor = if settings.tls_enabled {
        let certs = CertificateDer::pem_file_iter(&settings.tls_cert_path)
            .map_err(|e| format!("Failed to open cert file {}: {}", settings.tls_cert_path, e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Failed to parse certificates: {}", e))?;

        let key = PrivateKeyDer::from_pem_file(&settings.tls_key_path)
            .map_err(|e| format!("Failed to load private key {}: {}", settings.tls_key_path, e))?;

        // ML-KEM-1024 first, then the X25519MLKEM768 hybrid (pq_tls).
        let mut server_config =
            ServerConfig::builder_with_provider(Arc::new(pq_tls::server_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("Failed to build TLS config: {}", e))?
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| format!("Failed to build TLS config: {}", e))?;

        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        Some(TlsAcceptor::from(Arc::new(server_config)))
    } else {
        None
    };

    // Create the Webauthn instance
    let rp_id = crate::constants::WEBAUTHN_RP_ID;
    let rp_origin = Url::parse(crate::constants::WEBAUTHN_RP_ORIGIN)
        .map_err(|e| format!("Failed to parse RP origin URL: {}", e))?;
    let builder = WebauthnBuilder::new(rp_id, &rp_origin)
        .map_err(|e| format!("Failed to create WebAuthn builder: {}", e))?;
    let builder = builder.rp_name("Arkavo");
    let webauthn = Arc::new(
        builder
            .build()
            .map_err(|e| format!("Failed to build WebAuthn instance: {}", e))?,
    );

    let default_entitlements = entitlements::parse_user_default_entitlements(
        env::var("USER_DEFAULT_ENTITLEMENTS").ok().as_deref(),
    )
    .map_err(|e| format!("USER_DEFAULT_ENTITLEMENTS: {e}"))?;

    // Initialize DynamoDB store
    let db_store = DynamoDBStore::new(
        env::var("DYNAMODB_CREDENTIALS_TABLE").unwrap_or_else(|_| "credentials".to_string()),
        env::var("DYNAMODB_HANDLES_TABLE").unwrap_or_else(|_| "handles".to_string()),
        env::var("DYNAMODB_DEVICE_BINDINGS_TABLE")
            .unwrap_or_else(|_| "device_bindings".to_string()),
        env::var("DYNAMODB_IDENTITY_LINKS_TABLE").unwrap_or_else(|_| "identity_links".to_string()),
        env::var("DYNAMODB_PATREON_TOKENS_TABLE").unwrap_or_else(|_| "patreon_tokens".to_string()),
        env::var("DYNAMODB_AGENT_DELEGATIONS_TABLE")
            .unwrap_or_else(|_| "agent_delegations".to_string()),
        env::var("DYNAMODB_DEVICE_ATTEST_KEYS_TABLE")
            .unwrap_or_else(|_| "device_attest_keys".to_string()),
        env::var("DYNAMODB_GUARDIANS_TABLE").unwrap_or_else(|_| "guardians".to_string()),
        default_entitlements,
    )
    .await
    .map_err(|e| format!("Failed to initialize DynamoDB store: {}", e))?;

    // Resolve the issuer once so mint and verify in every handler agree on a
    // single value (eliminates per-request env reads and runtime-mutation
    // footguns).
    let issuer = env::var("OIDC_ISSUER")
        .unwrap_or_else(|_| crate::constants::DEFAULT_OIDC_ISSUER.to_string());

    // did:webvh Ed25519 update-signing key (fail-open: None when WEBVH_SIGN_KEY_PATH unset)
    let webvh_sign_key = webvh::load_sign_key();

    let agent_tokens = agent::AgentTokenConfig::parse(
        env::var("AGENT_TOKEN_AUDIENCES").ok(),
        env::var("AGENT_AUTHORIZED_ACTORS").ok(),
        env::var("AGENT_TOKEN_MINUTES").ok(),
    )
    .map_err(|e| format!("agent token config: {e}"))?;

    let platform_audience = parse_platform_audience(env::var("OIDC_PLATFORM_AUDIENCE").ok())?;
    // A purpose token's audience must be no other token's: some verifiers
    // check the audience and not the content type.
    let mut taken: Vec<&str> = vec![crate::constants::ARKAVO_CWT_AUDIENCE];
    taken.extend(platform_audience.as_deref());
    taken.extend(agent_tokens.audiences.iter().map(String::as_str));
    let game = game::GameTokens::parse(
        env::var("GAME_TOKEN_AUDIENCES").ok().as_deref(),
        env::var("GAME_TOKEN_SECONDS").ok().as_deref(),
        &taken,
    )
    .map_err(|e| format!("game token config: {e}"))?;
    game.log_state();
    taken.extend(game.audiences.iter().map(String::as_str));
    let activity = activity::ActivityTokens::parse(
        env::var("ACTIVITY_TOKEN_AUDIENCES").ok().as_deref(),
        &taken,
    )
    .map_err(|e| format!("activity token config: {e}"))?;
    log::info!(
        "Activity token audiences (none: off): {}",
        activity.audiences.join(",")
    );

    let admin_client_ids = parse_id_list(env::var("ADMIN_CLIENT_IDS").ok());
    if admin_client_ids.is_empty() {
        log::warn!(
            "ADMIN_CLIENT_IDS is empty: PUT /admin/users/:id/entitlements and GET /entities/:id will 403"
        );
    }
    let entity_client_ids = parse_id_list(env::var("ENTITY_CLIENT_IDS").ok());
    let agent_delegate_client_ids = parse_id_list(env::var("AGENT_DELEGATE_CLIENT_IDS").ok());
    if agent_delegate_client_ids.is_empty() {
        log::warn!(
            "AGENT_DELEGATE_CLIENT_IDS is empty: the agents:delegate scope is refused for every client"
        );
    }
    let appraisal = agent_state::AppraisalConfig::parse(
        env::var("AGENT_OWNER_APPRAISAL_TTL_SECONDS").ok(),
        env::var("AGENT_GUARDIAN_APPRAISAL_MAX_SECONDS").ok(),
    )?;
    let agent_status_client_ids = parse_id_list(env::var("AGENT_STATUS_CLIENT_IDS").ok());
    let owner_kas_relay_client_ids = parse_id_list(env::var("OWNER_KAS_RELAY_CLIENT_IDS").ok());
    if owner_kas_relay_client_ids.is_empty() {
        log::warn!("OWNER_KAS_RELAY_CLIENT_IDS is empty: the owner-KAS relay read will 403");
    }
    let activity_owner_client_ids = parse_id_list(env::var("ACTIVITY_OWNER_CLIENT_IDS").ok());
    let device_key_client_ids = parse_id_list(env::var("DEVICE_KEY_CLIENT_IDS").ok());
    if device_key_client_ids.is_empty() {
        log::warn!("DEVICE_KEY_CLIENT_IDS is empty: GET /device-keys/:key_id will 403");
    }
    let moderator_push_client_ids = parse_id_list(env::var("MODERATOR_PUSH_CLIENT_IDS").ok());
    if moderator_push_client_ids.is_empty() {
        log::warn!("MODERATOR_PUSH_CLIENT_IDS is empty: /moderators/push will 403");
    }
    let app_attest_key_policy =
        app_attest_policy::Mode::parse(env::var("APP_ATTEST_KEY_POLICY").ok().as_deref())?;
    log::info!("App Attest key policy: {app_attest_key_policy:?}");
    let agent_owner_proof =
        agent_owner::Mode::parse(env::var("AGENT_OWNER_PROOF").ok().as_deref())?;
    // Printed, not logged: `RUST_LOG` must not hide it.
    println!("Agent owner proof: {agent_owner_proof:?}");
    if agent_status_client_ids.is_empty() {
        log::warn!(
            "AGENT_STATUS_CLIENT_IDS is empty: GET /agents/:did/status will 403 and the platform will withhold every agent's entitlements"
        );
    }

    let moderation_client_ids = parse_id_list(env::var("MODERATION_CLIENT_IDS").ok());
    if moderation_client_ids.is_empty() {
        log::warn!(
            "MODERATION_CLIENT_IDS is empty: /admin/users/:id/publishing-suspension will 403"
        );
    }
    let moderator_admin_client_ids = moderator::admin_client_ids(
        env::var("MODERATOR_ADMIN_CLIENT_IDS").ok(),
        &moderation_client_ids,
    )?;
    let publishing_approval_client_ids =
        publishing_approval::approval_client_ids(env::var("PUBLISHING_APPROVAL_CLIENT_IDS").ok());
    let publisher = publishing::PublisherConfig::from_env();
    let app_store = app_store::AppStoreConfig::from_env();
    // The claims' audience is this identity's issuer.
    let market = market::MarketSource::from_env(&issuer);

    // Set up Redis Client using fred (created before AppState so
    // `ephemeral_store` shares the same connection pool).
    // Unset is the local default; a set value that does not parse fails
    // startup, and is never logged (it may hold a password).
    let redis_url = env::var("REDIS_URL").ok();
    let redis_config = ephemeral::redis_config_from_env(redis_url.as_deref())?;
    let redis_configured = redis_url.is_some_and(|url| !url.trim().is_empty());
    let reconnect_policy = fred::types::ReconnectPolicy::new_exponential(0, 100, 5_000, 2);
    // fred waits for ever by default, so a Redis that accepts commands and
    // never answers would hold every request to its 60 s deadline.
    let redis_performance = fred::types::PerformanceConfig {
        default_command_timeout: std::time::Duration::from_secs(3),
        ..Default::default()
    };
    let redis_client = fred::clients::RedisClient::new(
        redis_config,
        Some(redis_performance),
        None,
        Some(reconnect_policy),
    );

    // Spawn connection in the background so a connection failure doesn't crash app startup
    let redis_conn_client = redis_client.clone();
    tokio::spawn(async move {
        let _conn_handle = redis_conn_client.connect();
        if let Err(err) = redis_conn_client.wait_for_connect().await {
            log::warn!("Failed to connect to Redis: {:?}", err);
        } else {
            log::info!("Successfully connected to Redis");
        }
    });

    let facts_sealer =
        facts::FactsSealer::from_env().map_err(|e| format!("Facts TDF config: {e}"))?;
    let geo_ip = geo::GeoIp::from_env().map_err(|e| format!("GeoIP config: {e}"))?;
    if geo_ip.is_some() && facts_sealer.is_none() {
        return Err(format!(
            "{} requires {}, {}, and {} so location facts are always TDF-CBOR encrypted",
            geo::ENV_GEOIP_MMDB_PATH,
            facts::ENV_FACTS_KAS_URL,
            facts::ENV_FACTS_KAS_MLKEM_PUBLIC_KEY_PATH,
            facts::ENV_FACTS_KAS_MLKEM_KID,
        )
        .into());
    }
    if facts_sealer.is_some() {
        log::info!("ML-KEM-1024 TDF-CBOR facts sealer enabled");
    }
    if geo_ip.is_some() {
        log::info!(
            "GeoIP database loaded from {}; passkey auth CWTs will carry arkavo_facts_id",
            geo::ENV_GEOIP_MMDB_PATH
        );
    }

    let reserved_names = reserved_names::ReservedNames::parse(
        env::var("RESERVED_USERNAME_WORDS").ok().as_deref(),
        env::var("RESERVED_USERNAME_SUBSTRINGS").ok().as_deref(),
    )?;
    reserved_names.log_state();

    // Create the app state
    let app_state = AppState {
        webauthn,
        db_store: Arc::new(db_store),
        signing_key,
        #[cfg(test)]
        encoding_key: Arc::new(encoding_key),
        #[cfg(test)]
        decoding_key: Arc::new(decoding_key),
        #[cfg(test)]
        cwt_signing_key,
        token_signers,
        cwt_keys: Arc::new(cwt_keys),
        #[cfg(test)]
        cwt_kid: Arc::new(cwt_kid),
        issuer: Arc::new(issuer),
        platform_audience: Arc::new(platform_audience),
        webvh_sign_key: Arc::new(webvh_sign_key),
        agent_tokens: Arc::new(agent_tokens),
        admin_client_ids: Arc::new(admin_client_ids),
        entity_client_ids: Arc::new(entity_client_ids),
        agent_delegate_client_ids: Arc::new(agent_delegate_client_ids),
        agent_status_client_ids: Arc::new(agent_status_client_ids),
        moderation_client_ids: Arc::new(moderation_client_ids),
        moderator_admin_client_ids: Arc::new(moderator_admin_client_ids),
        publishing_approval_client_ids: Arc::new(publishing_approval_client_ids),
        publisher: Arc::new(publisher),
        app_store: Arc::new(app_store),
        market: Arc::new(market),
        game: Arc::new(game),
        activity: Arc::new(activity),
        owner_kas_mints: Arc::default(),
        apple_unlinks: Arc::new(edge::AccountLimiter::new(
            constants::APPLE_UNLINKS_PER_MINUTE,
        )),
        patreon_links: Arc::new(edge::AccountLimiter::new(
            constants::PATREON_LINKS_PER_MINUTE,
        )),
        refresh_sessions: Arc::new(edge::AccountLimiter::per_hour(
            constants::REFRESH_SESSIONS_PER_HOUR,
        )),
        approval_grants: Arc::new(edge::AccountLimiter::per_hour(
            constants::APPROVALS_PER_ACCOUNT_PER_HOUR,
        )),
        owner_kas_relay_client_ids: Arc::new(owner_kas_relay_client_ids),
        activity_owner_client_ids: Arc::new(activity_owner_client_ids),
        device_key_client_ids: Arc::new(device_key_client_ids),
        moderator_push_client_ids: Arc::new(moderator_push_client_ids),
        device_key_lookups: Arc::default(),
        app_attest_key_policy,
        agent_owner_proof,
        appraisal,
        app_attest_app_id: Arc::new(parse_app_attest_app_ids(
            env::var("APP_ATTEST_APP_ID").ok().as_deref(),
        )),
        ephemeral_store: ephemeral::EphemeralStore::new(redis_client.clone()),
        geo_ip: Arc::new(geo_ip),
        facts_sealer: Arc::new(facts_sealer),
        reserved_names: Arc::new(reserved_names),
    };

    // OIDC provider configuration (issuer, JWKS, registered clients).
    let oidc_config = Arc::new(
        OidcConfig::from_env(&app_state.cwt_keys)
            .map_err(|e| format!("Failed to load OIDC configuration: {}", e))?,
    );
    let client_ids = oidc_config.clients.keys().map(String::as_str);
    // A canary client that is no registered client is a typo: no token of it
    // would ever be signed.
    if let Some(unknown) = signer_config
        .canary_clients
        .iter()
        .find(|c| !oidc_config.clients.contains_key(c.as_str()))
    {
        return Err(format!(
            "{}: {} is no registered OIDC client",
            authnz_rs::token_signer::ENV_CANARY_CLIENT_IDS,
            unknown.escape_default()
        )
        .into());
    }
    app_state
        .game
        .refuse_client_ids(client_ids.clone())
        .map_err(|e| format!("game token config: {e}"))?;
    app_state
        .activity
        .refuse_client_ids(client_ids)
        .map_err(|e| format!("activity token config: {e}"))?;
    let oidc_code_store =
        AuthorizationCodeStore::new(redis_client.clone()).redis_configured(redis_configured);
    let oidc_refresh_store =
        RefreshTokenStore::new(redis_client.clone()).redis_configured(redis_configured);
    let apple_jwks_cache = Arc::new(AppleJwksCache::new());

    // Patreon support is optional; if PATREON_CLIENT_ID isn't set, every
    // Patreon code path (link handler + access_token enrichment) is silently
    // disabled. This lets non-Patreon deployments run without forced config.
    let patreon_oauth = PatreonOAuthConfig::from_env();
    let patreon_sealer = build_kms_sealer().await;
    if patreon_oauth.is_some() && patreon_sealer.is_none() {
        log::warn!(
            "PATREON_CLIENT_ID is set but PATREON_KMS_KEY_ID is not — \
             /oauth/patreon/link will reject with 503 (NotConfigured)"
        );
    }
    let patreon_state = PatreonState::new(patreon_oauth, patreon_sealer, redis_client);

    // Sign in with Apple token revocation (TN3194): needs the Sign in with
    // Apple key and the Patreon KMS sealer, which seals the refresh tokens.
    // Logs why it is off when it is.
    let apple_tokens = apple_tokens::from_env(patreon_state.sealer.clone());

    // Account deletions whose sweep never completed (#88): the process
    // stopped during the grace or the retries. Background; boot does not wait.
    tokio::spawn(account::resume_unfinished(
        app_state.db_store.clone(),
        patreon_state.clone(),
        apple_tokens.clone(),
    ));
    // Deletions the market has not been told of yet (its Game Pass record).
    tokio::spawn(account::resume_market_signals(
        app_state.db_store.clone(),
        app_state.market.clone(),
        account::MARKET_SIGNAL_TIMING,
    ));

    let session_store = ephemeral::BoundedSessionStore::default();
    let sweep_store = session_store.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            let removed = sweep_store.purge_expired();
            if removed > 0 {
                debug!("Purged {removed} expired sessions");
            }
        }
    });
    let session_service = ServiceBuilder::new().layer(
        SessionManagerLayer::new(session_store)
            .with_name("authnz-rs")
            .with_same_site(SameSite::Strict)
            .with_secure(settings.tls_enabled)
            .with_expiry(Expiry::OnInactivity(Duration::seconds(
                SESSION_TIMEOUT_SECONDS,
            ))),
    );

    // Per-peer rate limits (edge.rs), one bucket per group of routes.
    let ceremony_limit = axum::middleware::from_fn_with_state(
        edge::PeerRateLimiter::new("ceremony", edge::CEREMONY_LIMIT),
        edge::limit_peer,
    );
    let oauth_limit = axum::middleware::from_fn_with_state(
        edge::PeerRateLimiter::new("oauth", edge::OAUTH_LIMIT),
        edge::limit_peer,
    );
    let mint_limit = axum::middleware::from_fn_with_state(
        edge::PeerRateLimiter::new("mint", edge::MINT_LIMIT),
        edge::limit_peer,
    );
    // Its own bucket, so a client checking names as the user types never
    // spends the registration's ceremony budget (#193).
    let name_check_limit = axum::middleware::from_fn_with_state(
        edge::PeerRateLimiter::new("name_check", edge::NAME_CHECK_LIMIT),
        edge::limit_peer,
    );

    let public_read_limit = axum::middleware::from_fn_with_state(
        edge::PeerRateLimiter::new("public_read", edge::PUBLIC_READ_LIMIT),
        edge::limit_peer,
    );
    let notification_limit = axum::middleware::from_fn_with_state(
        edge::PeerRateLimiter::new("notification", edge::NOTIFICATION_LIMIT),
        edge::limit_peer,
    );
    let costly_limit = axum::middleware::from_fn_with_state(
        edge::PeerRateLimiter::new("costly", edge::COSTLY_LIMIT),
        edge::limit_peer,
    );

    // build our application with routes
    // For the edge's check on tokens the unread KMS key may have signed.
    let edge_keys = app_state.cwt_keys.clone();
    let app = Router::<()>::new()
        // The operator's home page and site icons (#138); see site.rs.
        .merge(site::routes(site_assets.as_ref()))
        // 200 only while the session store takes a write (health.rs).
        .merge(health::routes(app_state.ephemeral_store.clone()))
        .route(
            "/.well-known/apple-app-site-association",
            get(serve_apple_app_site_association),
        )
        // OIDC discovery + JWKS (advertise this server as an OIDC provider)
        .route("/.well-known/openid-configuration", get(oidc_discovery))
        .route("/.well-known/jwks.json", get(oidc_jwks))
        .route("/.well-known/cose-keys", get(oidc_cose_keys))
        // OIDC endpoints
        .route(
            "/oauth/authorize",
            get(oidc_authorize).layer(oauth_limit.clone()),
        )
        .route("/oauth/token", post(oidc_token).layer(oauth_limit.clone()))
        .route("/oauth/revoke", post(oidc_revoke).layer(oauth_limit))
        .route("/oauth/userinfo", get(oidc_userinfo))
        // Sign in with Apple
        .route(
            "/oauth/apple/nonce",
            get(apple_nonce_handler).layer(ceremony_limit.clone()),
        )
        .route(
            "/oauth/apple/idtoken",
            post(apple_idtoken_handler).layer(ceremony_limit.clone()),
        )
        .route(
            "/oauth/apple/link",
            post(apple_link_handler).delete(apple_unlink_handler),
        )
        .route("/oauth/apple/callback", post(apple_callback_handler))
        // Patreon linking (mirrors /oauth/apple/link — same auth-required,
        // identity_links-write contract). Membership + tier are surfaced
        // only on the resulting OIDC access_token CWT; there is deliberately
        // no /me/patreon or /entitlements endpoint surface.
        .route(
            "/oauth/patreon/link",
            post(patreon_link_handler)
                .layer(costly_limit.clone())
                .delete(patreon_unlink_handler),
        )
        // Admin: per-user entitlement FQNs (service CWT required). Spec §2.3.
        .route(
            "/admin/users/:id/entitlements",
            axum::routing::put(entitlements::put_user_entitlements),
        )
        // Admin: moderator override of the derived creator-publishing
        // entitlement (#91). Service CWT on MODERATION_CLIENT_IDS.
        .route(
            "/admin/users/:id/publishing-suspension",
            get(publishing::get_publishing_suspension)
                .put(publishing::put_publishing_suspension)
                .delete(publishing::delete_publishing_suspension),
        )
        // Admin: the moderator role (#182). Service CWT on
        // MODERATOR_ADMIN_CLIENT_IDS, an operator's client only.
        .route(
            "/admin/users/:id/moderator",
            get(moderator::get_moderator)
                .put(moderator::put_moderator)
                .delete(moderator::delete_moderator),
        )
        // Admin: an operator's publishing approval, a source of the derived
        // creator-publishing entitlement. Service CWT on
        // PUBLISHING_APPROVAL_CLIENT_IDS (the moderation client may be on it).
        .route(
            "/admin/users/:id/publishing-approval",
            get(publishing_approval::get_publishing_approval)
                .put(publishing_approval::put_publishing_approval)
                .delete(publishing_approval::delete_publishing_approval),
        )
        .route(
            "/admin/handles/:handle",
            get(publishing_approval::get_handle_owner),
        )
        // App Store Creator Membership: bind a purchased subscription to the
        // caller and report its state. Auth CWT required.
        .route(
            "/app-store/transactions",
            post(app_store::transactions_handler),
        )
        // App Store Server Notifications V2: renewals, lapses, refunds and
        // grace. No auth header; the Apple-signed payload is the only trust.
        .route(
            "/app-store/notifications",
            post(app_store::notifications_handler)
                .layer(DefaultBodyLimit::max(
                    edge::MAX_APP_STORE_NOTIFICATION_BYTES,
                ))
                .layer(notification_limit),
        )
        // market.arkavo.com lifetime membership (#141): link the purchase a
        // pasted claim names to the caller. Auth CWT required.
        .route("/market/link", post(market::link_handler))
        // The account a handle names, for the market only (0.71.0): its
        // own bearer secret, MARKET_ACCOUNT_TOKEN.
        .route(
            "/market/accounts/:handle",
            get(market::account::account_handler),
        )
        // Owner KAS (#146): a token for one owner route, bound to
        // the receiver's request key, so the session token never reaches the
        // owner's phone. Passkey auth CWT required.
        .route(
            "/game/token",
            post(game::token_handler).layer(mint_limit.clone()),
        )
        // A game session: the passkey session's device key, good for 30
        // days for the game-token mint and nothing else.
        .route(
            "/game/session",
            post(game::open_session_handler).layer(mint_limit.clone()),
        )
        .route(
            "/game/session/end",
            post(game::end_session_handler).layer(ceremony_limit.clone()),
        )
        .route("/owner-kas/token", post(owner_kas::token_handler))
        // The pseudonym a KAS names in the activity log (#172).
        .route("/activity/owner", post(activity::owner_handler))
        // A person's tokens for their own log entries, one per month.
        .route("/activity/tokens", post(activity::tokens_handler))
        // Owner-KAS routes (#148): the owner's passkey-signed route record
        // and push token live here so account deletion reaches them; the
        // relay reads them with its service client. Retired, never deleted.
        .route(
            "/owner-kas/routes/:route_id",
            put(owner_kas_routes::put_route).delete(owner_kas_routes::delete_route),
        )
        .route(
            "/owner-kas/routes/:route_id/push",
            put(owner_kas_routes::put_push).delete(owner_kas_routes::delete_push),
        )
        // Moderators' phones for report alerts: the app's own, then the
        // service read and prune (docs/moderator-push.md).
        .route(
            "/me/moderator-push",
            put(moderator_push::put_own).delete(moderator_push::delete_own),
        )
        .route(
            "/moderators/push",
            get(moderator_push::list).delete(moderator_push::unregister),
        )
        .route(
            "/owner-kas/routes/:route_id/relay",
            get(owner_kas_routes::relay_read),
        )
        .route(
            "/owner-kas/routes/:route_id/relay/push",
            delete(owner_kas_routes::relay_delete_push),
        )
        // Account deletion (#88): fresh passkey auth CWT; status by the
        // unguessable deletion id, no token (the account's tokens are dead).
        // Passkey credential attestations (#104): the IdP vouches that a
        // passkey belongs to an account (catalog v2 pointer signing), and
        // says publicly whether it has been revoked.
        .route(
            "/passkeys/credential-attestation",
            post(passkeys::issue_credential_attestation),
        )
        .route(
            "/passkeys/credentials/:credential_id/status",
            get(passkeys::credential_status).layer(public_read_limit.clone()),
        )
        // Passkey session renewal (#108): open with a fresh passkey auth CWT
        // and a device key; renew and sign out with that key's signature.
        .route("/session", post(session::open_session))
        .route(
            "/session/refresh",
            post(session::refresh_session).layer(mint_limit.clone()),
        )
        .route(
            "/session/signout",
            post(session::signout_session).layer(ceremony_limit.clone()),
        )
        .route("/account", axum::routing::delete(account::delete_account))
        .route(
            "/account/deletions/:id",
            get(account::get_deletion_status).layer(ceremony_limit.clone()),
        )
        // Entity lookup (service CWT required). Spec §2.4.
        .route("/entities/:id", get(entities::get_entity))
        // App Attest keys for the services that verify their signatures
        // (arks). Service CWT on DEVICE_KEY_CLIENT_IDS; limited per client,
        // never per peer. A wildcard, so a key id with a `/` (the standard
        // alphabet) reaches the handler and is a 400, not the router's 404.
        .route("/device-keys/*key_id", get(device_keys::get_device_key))
        // Creator-subscription lookup for the platform (#189; service CWT,
        // ENTITY_CLIENT_IDS / ADMIN_CLIENT_IDS). Never rate-limited: one
        // service client speaks for every decision.
        .route(
            "/accounts/:buyer/purchases/:creator",
            get(creator_access::purchase_lookup_handler),
        )
        // A viewer's own creator subscriptions (#189; passkey auth CWT).
        .route(
            "/creator-access/purchases",
            get(creator_access::own_purchases_handler),
        )
        // Encrypted ML-KEM-1024 TDF-CBOR subject-facts bundle lookup
        // (service CWT required, ENTITY_CLIENT_IDS / ADMIN_CLIENT_IDS).
        .route("/facts/:facts_id", get(facts::get_facts))
        // Existing OAuth callback for native-app deep links (Patreon/Twitch/Discord/Reddit)
        .route("/oauth/:client/:provider", get(handle_oauth_callback))
        .route(
            "/register/:username",
            get(start_register).layer(ceremony_limit.clone()),
        )
        .route(
            "/register",
            post(finish_register).layer(ceremony_limit.clone()),
        )
        .route(
            "/register/available/:username",
            get(authn::username_availability).layer(name_check_limit.clone()),
        )
        .route(
            "/authenticate",
            get(start_authentication)
                .post(finish_authentication)
                .layer(ceremony_limit.clone()),
        )
        // Apple DeviceCheck / App Attest endpoints
        // Unauthenticated registration preflight (Task 5). These issue a
        // ticket; they do NOT gate /register — that is Task 6. A 200 from
        // register-attest is not evidence that registration is protected.
        .route(
            "/device-check/register-challenge",
            get(device_check::register_challenge).layer(ceremony_limit.clone()),
        )
        .route(
            "/device-check/register-attest",
            post(device_check::register_attest).layer(ceremony_limit.clone()),
        )
        .route(
            "/device-check/challenge/:username",
            get(generate_challenge).layer(ceremony_limit.clone()),
        )
        .route("/device-check/attest", post(finish_attestation))
        .route(
            "/device-check/assert-challenge/:username",
            get(generate_assertion_challenge).layer(ceremony_limit.clone()),
        )
        .route("/device-check/assert", post(finish_assertion))
        // App Attest–bound Declared Age Range assertions: sealed as ML-KEM-1024
        // TDF-CBOR on the device session row, referenced by `arkavo_facts_id`.
        .route(
            "/age-range/challenge",
            get(age_range::issue_challenge).layer(ceremony_limit.clone()),
        )
        .route(
            "/age-range",
            post(age_range::submit_age_range).layer(ceremony_limit.clone()),
        )
        // Agent delegation: a human (PE) delegates to an agent NPE (did:key).
        // Contract per arkavo-edge `arkavo-agent-auth` (issue #54).
        .route(
            "/.well-known/agent-configuration",
            get(agent::serve_agent_configuration),
        )
        .route("/agents/authorize", post(agent::authorize_agent))
        .route("/agents/delegations", get(agent::list_delegations))
        .route(
            "/agents/delegations/:did",
            axum::routing::delete(agent::revoke_delegation),
        )
        .route(
            "/agents/challenge",
            get(agent::generate_agent_challenge).layer(ceremony_limit),
        )
        .route(
            "/agents/token",
            post(agent::issue_agent_token).layer(mint_limit.clone()),
        )
        // The agent's key asks who claims it, and agrees to its owner. Contract v3.
        .route(
            "/agents/claim",
            post(agent_owner::read_claim).layer(mint_limit.clone()),
        )
        .route(
            "/agents/confirm",
            post(agent_owner::confirm_owner).layer(mint_limit),
        )
        // Agent identity quarantine (owner or enrolled Guardian). Contract v2.
        .route(
            "/agents/:did/quarantine",
            post(agent_state::quarantine_agent),
        )
        // Status lease for the platform's entity resolver. Contract v2.
        .route("/agents/:did/status", get(agent_state::agent_status))
        // Owner recovery of a quarantined identity. Contract v2.
        .route("/agents/:did/recover", post(agent_state::recover_agent))
        // Appraisal by an enrolled Guardian or the owner. Contract v2.
        .route("/agents/:did/appraisal", post(agent_state::appraise_agent))
        // Guardian enrollment (owner). A Guardian may only quarantine and appraise.
        .route(
            "/guardians",
            get(guardian::list_guardians)
                .layer(costly_limit)
                .post(guardian::enroll_guardian),
        )
        .route(
            "/guardians/:guardian_id",
            axum::routing::delete(guardian::revoke_guardian),
        )
        // did:webvh passport resolution. did.json is a legacy did:web view
        // (resolvable today); did.jsonl is the signed verifiable-history log
        // (populated when the `webvh` feature signs one).
        .route(
            "/handles/:label/did.json",
            get(webvh::handle_did_json).layer(public_read_limit.clone()),
        )
        .route(
            "/dids/:id/did.json",
            get(webvh::well_known_did_json).layer(public_read_limit.clone()),
        )
        .route(
            "/dids/:id/did.jsonl",
            get(webvh::well_known_did_jsonl).layer(public_read_limit),
        )
        .layer(Extension(app_state))
        .layer(Extension(oidc_config))
        .layer(Extension(oidc_code_store))
        .layer(Extension(oidc_refresh_store))
        .layer(Extension(apple_jwks_cache))
        .layer(Extension(apple_tokens.clone()))
        .layer(Extension(patreon_state))
        .layer(session_service)
        .layer(Extension(apple_app_site_association))
        .fallback(handler_fallback);
    // The edge, after the fallback so a 404 has it too, and before the
    // HTTP/3 copy below so both transports do.
    let app = edge_layers(app, edge_keys, settings.tls_enabled);

    // The H3 server serves the base router (without the Alt-Svc layer added
    // below), so HTTP/3 responses don't redundantly advertise h3 to themselves —
    // Alt-Svc is only meaningful to upgrade a TCP (HTTP/1.1/2) client to H3.
    #[cfg(feature = "http3")]
    let h3_app_base = app.clone();

    // Advertise HTTP/3 via Alt-Svc on the TCP (HTTP/1.1 + HTTP/2) responses, but
    // only when H3 is actually serving: the feature is compiled in, the runtime
    // toggle is on, and TLS is enabled (H3 is only spawned in the TLS branch).
    // This is a no-op for the default build, keeping the non-http3 path
    // byte-for-byte unchanged.
    let advertise_h3 = cfg!(feature = "http3")
        && settings.tls_enabled
        && env::var("ENABLE_HTTP3").unwrap_or_else(|_| "true".to_string()) == "true";
    let app = if advertise_h3 {
        let alt_svc = alt_svc_header_value(settings.port);
        app.layer(axum::middleware::from_fn(
            move |req: Request, next: axum::middleware::Next| {
                let alt_svc = alt_svc.clone();
                async move {
                    let mut res = next.run(req).await;
                    res.headers_mut().insert(http::header::ALT_SVC, alt_svc);
                    res
                }
            },
        ))
    } else {
        app
    };

    let addr = format!("{}:{}", settings.bind_address, settings.port);
    let (inherited_tcp, inherited_udp) = match listeners::inherited(&addr)? {
        Some(sockets) => (Some(sockets.tcp), Some(sockets.udp)),
        None => (None, None),
    };
    #[cfg(not(feature = "http3"))]
    drop(inherited_udp);
    println!("Listening on: {} (HTTP/1.1, HTTP/2, HTTP/3)", addr);

    if let Some(tls_acceptor) = tls_acceptor {
        // HTTPS mode with TLS - spawn both HTTP/2 and HTTP/3 servers

        // Spawn HTTP/3 (QUIC) server on UDP
        #[cfg(feature = "http3")]
        if env::var("ENABLE_HTTP3").unwrap_or_else(|_| "true".to_string()) == "true" {
            let h3_addr = format!("{}:{}", settings.bind_address, settings.port);
            let h3_app = h3_app_base;
            let h3_cert_path = settings.tls_cert_path.clone();
            let h3_key_path = settings.tls_key_path.clone();

            let log_addr = h3_addr.clone();
            tokio::spawn(async move {
                if let Err(e) =
                    run_h3_server(&h3_addr, inherited_udp, h3_app, &h3_cert_path, &h3_key_path)
                        .await
                {
                    eprintln!("HTTP/3 server error: {}", e);
                }
            });
            println!("HTTP/3 (QUIC) enabled on UDP {}", log_addr);
        }

        #[cfg(not(feature = "http3"))]
        {
            println!("HTTP/3 not enabled (compile with --features http3 to enable)");
        }

        // HTTP/2 server on TCP
        let listener = tcp_listener(inherited_tcp, &addr).await?;
        serve_tcp(listener, app, Some(tls_acceptor), tcp_limits()).await;
    } else {
        // HTTP mode without TLS
        let listener = tcp_listener(inherited_tcp, &addr).await?;
        serve_tcp(listener, app, None, tcp_limits()).await;
    }

    Ok(())
}

/// Largest HTTP/2 and HTTP/3 request header list accepted (RFC 9113 §6.5.2:
/// names + values + 32 per field). hyper's default is 16 KiB, but a patron's
/// passkey CWT in `X-Auth-Token` grows by about 400 bytes per active Patreon
/// membership. Signed with ML-DSA-87 (#208), a person token is at most
/// 65,536 characters, and one request may carry it with a DeviceCheck token
/// (8,192) and a post-quantum DPoP proof (about 11,129): 128 KiB (the
/// ML-DSA-87 contract, §4.1). HTTP/1.1 (hyper's ~400 KB read buffer)
/// already accepts more.
const MAX_REQUEST_HEADER_LIST_BYTES: u32 = 128 * 1024;

/// The HTTP/1.1 + HTTP/2 connection builder for both TCP listeners. hyper
/// applies its timeouts only with a timer.
fn connection_builder() -> hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor> {
    use hyper_util::rt::TokioTimer;
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(edge::HEADER_READ_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_REQUEST_HEADER_LIST_BYTES)
        .max_concurrent_streams(edge::MAX_CONCURRENT_STREAMS)
        .keep_alive_interval(Some(std::time::Duration::from_secs(30)))
        .keep_alive_timeout(std::time::Duration::from_secs(20));
    builder
}

/// The inherited TCP listener, or a new one on `addr`.
async fn tcp_listener(
    inherited: Option<std::net::TcpListener>,
    addr: &str,
) -> Result<tokio::net::TcpListener, String> {
    match inherited {
        Some(listener) => tokio::net::TcpListener::from_std(listener),
        None => tokio::net::TcpListener::bind(addr).await,
    }
    .map_err(|e| format!("Failed to bind to {}: {}", addr, e))
}

/// The TCP connection limits, sized to the open-file limit (edge.rs).
fn tcp_limits() -> Arc<edge::ConnectionLimits> {
    let (cap, share, open_files) = edge::tcp_connection_cap();
    match open_files {
        Some(open_files) => println!(
            "TCP connections: at most {cap} ({share} per peer; open-file limit {open_files})"
        ),
        None => println!("TCP connections: at most {cap} ({share} per peer)"),
    }
    edge::ConnectionLimits::new(cap, share)
}

/// Serve TCP connections (TLS when `tls` is set; plain HTTP is for
/// development) until the process ends. A connection waits for a place
/// under the total before `accept`, is dropped at once when its peer holds
/// its share, and gets [`edge::TLS_HANDSHAKE_TIMEOUT`] for the handshake.
/// An `accept` error never stops the loop. Every request carries its peer
/// as `ConnectInfo<SocketAddr>` for the rate limits. `axum::serve` cannot
/// set these limits, so both listeners come here.
async fn serve_tcp(
    listener: tokio::net::TcpListener,
    app: Router,
    tls: Option<TlsAcceptor>,
    limits: Arc<edge::ConnectionLimits>,
) {
    loop {
        let place = limits.place().await;
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                edge::accept_failed(&err).await;
                continue;
            }
        };
        let Some(guard) = limits.admit(peer.ip(), place) else {
            debug!("connection refused: its peer holds its share");
            continue;
        };
        let app = app.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _guard = guard;
            match tls {
                Some(tls) => {
                    match tokio::time::timeout(edge::TLS_HANDSHAKE_TIMEOUT, tls.accept(stream))
                        .await
                    {
                        Ok(Ok(stream)) => {
                            serve_connection(stream, peer, app, edge::CONNECTION_IDLE_TIMEOUT).await
                        }
                        Ok(Err(err)) => debug!("TLS handshake failed: {err}"),
                        Err(_) => debug!("TLS handshake timed out"),
                    }
                }
                None => serve_connection(stream, peer, app, edge::CONNECTION_IDLE_TIMEOUT).await,
            }
        });
    }
}

/// Serve one connection's requests, each carrying `peer`, until it has been
/// idle for `idle_limit` ([`edge::CONNECTION_IDLE_TIMEOUT`]). It is closed
/// gracefully then (HTTP/2: GOAWAY), and dropped if the peer does not let it
/// close within a request's own deadline.
async fn serve_connection<I>(
    io: I,
    peer: std::net::SocketAddr,
    app: Router,
    idle_limit: std::time::Duration,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let activity = edge::ConnectionActivity::new();
    let requests = activity.clone();
    let hyper_service =
        hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
            request.extensions_mut().insert(ConnectInfo(peer));
            let active = requests.begin();
            let response = app.clone().call(request);
            async move {
                let _active = active;
                response.await
            }
        });
    let builder = connection_builder();
    let connection = builder.serve_connection(hyper_util::rt::TokioIo::new(io), hyper_service);
    tokio::pin!(connection);
    let ended = tokio::select! {
        ended = connection.as_mut() => ended,
        () = activity.idle_for(idle_limit) => {
            connection.as_mut().graceful_shutdown();
            match tokio::time::timeout(edge::REQUEST_TIMEOUT, connection).await {
                Ok(ended) => ended,
                Err(_) => {
                    debug!("idle connection dropped: it did not close");
                    return;
                }
            }
        }
    };
    if let Err(err) = ended {
        debug!("connection ended: {err:?}");
    }
}

/// Build the `Alt-Svc` header value advertising HTTP/3 availability on `port`.
/// `ma` (max-age, seconds) is advisory; 86400s = 24h is a conservative default.
fn alt_svc_header_value(port: u16) -> http::HeaderValue {
    http::HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", port))
        .expect("alt-svc header value is always valid ASCII")
}

// Fallback handler - properly handle HEAD requests without body
async fn handler_fallback(request: Request) -> Response {
    if request.method() == Method::HEAD {
        // HEAD must return no body, only status code
        StatusCode::NOT_FOUND.into_response()
    } else {
        // GET and other methods can return a body
        (
            StatusCode::NOT_FOUND,
            StatusCode::NOT_FOUND.canonical_reason().unwrap(),
        )
            .into_response()
    }
}

#[derive(Debug, Clone)]
struct ServerSettings {
    bind_address: String,
    port: u16,
    tls_enabled: bool,
    tls_cert_path: String,
    tls_key_path: String,
    /// The envelope key and the PEM token key pair; required unless
    /// `TOKEN_SIGNER=kms`.
    sign_key_path: Option<String>,
    encoding_key_path: Option<String>,
    decoding_key_path: Option<String>,
    _enable_timing_logs: bool,
}

fn load_config() -> Result<ServerSettings, Box<dyn std::error::Error>> {
    let current_dir = env::current_dir()?;

    Ok(ServerSettings {
        bind_address: env::var("BIND_ADDRESS").unwrap_or_else(|_| "0.0.0.0".to_string()),
        port: env::var("PORT")
            .unwrap_or_else(|_| "8080".to_string())
            .parse()?,
        tls_enabled: env::var("TLS_CERT_PATH").is_ok() || env::var("TLS_KEY_PATH").is_ok(),
        tls_cert_path: env::var("TLS_CERT_PATH").unwrap_or_else(|_| {
            current_dir
                .join("fullchain.pem")
                .to_str()
                .unwrap()
                .to_string()
        }),
        tls_key_path: env::var("TLS_KEY_PATH").unwrap_or_else(|_| {
            current_dir
                .join("privkey.pem")
                .to_str()
                .unwrap()
                .to_string()
        }),
        sign_key_path: env::var("SIGN_KEY_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        encoding_key_path: env::var("ENCODING_KEY_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        decoding_key_path: env::var("DECODING_KEY_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        _enable_timing_logs: env::var("ENABLE_TIMING_LOGS")
            .unwrap_or_else(|_| "false".to_string())
            .parse()
            .unwrap_or(false),
    })
}

/// The PEM token keys (`TOKEN_SIGNER=pem`): the ES256 pair and the key set
/// it heads, with the `VERIFY_ONLY_KEY_PATHS` keys.
fn load_pem_token_keys(
    encoding_key_path: &str,
    decoding_key_path: &str,
    verify_only_key_paths: Option<&str>,
) -> Result<LoadedKeys, Box<dyn std::error::Error>> {
    debug!("Loading EC encoding key from: {}", encoding_key_path);
    let encoding_pem = std::fs::read_to_string(encoding_key_path)
        .map_err(|e| format!("ENCODING_KEY_PATH: cannot read {encoding_key_path}: {e}"))?;
    debug!("Loading EC decoding key from: {}", decoding_key_path);
    let decoding_pem = std::fs::read_to_string(decoding_key_path)
        .map_err(|e| format!("DECODING_KEY_PATH: cannot read {decoding_key_path}: {e}"))?;
    // Shared with `src/bin/seed-test-user.rs` via `authnz_rs::keys::load_cwt_keys`
    // so both binaries derive identical CWT keys/kid from the same PEMs. The
    // verifying key comes from the decoding PEM (not derived from the signing
    // key) and is checked against it: a mismatched pair errors out here rather
    // than silently minting tokens nothing can verify.
    let (cwt_signing_key, cwt_verifying_key, cwt_kid) =
        keys::load_cwt_keys(&encoding_pem, &decoding_pem)?;
    let cwt_keys = load_key_set(cwt_verifying_key, cwt_kid.clone(), verify_only_key_paths)?;
    debug!("Successfully loaded EC keys");
    Ok((cwt_signing_key, cwt_keys, cwt_kid))
}

/// The key fields only test builds carry (`AppState::encoding_key` and
/// the rest): a fresh key, since a test build's `main` never runs.
#[cfg(test)]
fn test_only_token_keys() -> (
    EncodingKey,
    DecodingKey,
    Arc<p256::ecdsa::SigningKey>,
    Vec<u8>,
) {
    use p256::elliptic_curve::Generate;
    use p256::pkcs8::EncodePrivateKey;
    let key = p256::ecdsa::SigningKey::generate();
    let der = key.to_pkcs8_der().expect("a fresh key encodes");
    let kid = keys::thumbprint_kid(key.verifying_key()).expect("a fresh key has a kid");
    (
        EncodingKey::from_ec_der(der.as_bytes()),
        DecodingKey::from_secret(&[]),
        Arc::new(key),
        kid,
    )
}

/// The CWT key set (#107): the current key, plus one verify-only key per
/// comma-separated SPKI PEM path in `VERIFY_ONLY_KEY_PATHS`. An unreadable or
/// unparsable file, the current key again, or a duplicate fails startup:
/// a key silently missing from the set would refuse every token it signed.
///
/// [`token_signers`] adds the ML-DSA-87 KMS key to this set when one is
/// configured.
fn load_key_set(
    current: p256::ecdsa::VerifyingKey,
    current_kid: Vec<u8>,
    verify_only_key_paths: Option<&str>,
) -> Result<keys::KeySet, Box<dyn std::error::Error>> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    log::info!("CWT signing key kid={}", b64.encode(&current_kid));
    let mut set = keys::KeySet::new(current, current_kid);
    for path in verify_only_key_paths
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let pem = std::fs::read_to_string(path)
            .map_err(|e| format!("VERIFY_ONLY_KEY_PATHS: cannot read {path}: {e}"))?;
        let (vk, kid) = keys::load_verify_only_key(&pem)
            .map_err(|e| format!("VERIFY_ONLY_KEY_PATHS: {path}: {e}"))?;
        log::info!("CWT verify-only key kid={} ({path})", b64.encode(&kid));
        set.add_verify_only(vk, kid)
            .map_err(|e| format!("VERIFY_ONLY_KEY_PATHS: {path}: {e}"))?;
    }
    Ok(set)
}

/// The token signers (#208) from `TOKEN_SIGNER`, `TOKEN_SIGNER_KMS_KEY_ARN`
/// and the canary lists, and the key set they publish. `pem`: the ES256 pair
/// signs and heads the set; with a KMS key, its public half joins the set
/// verify-only (Phase 1) and a self-test signature is made. Neither a key
/// that cannot be read nor a failed self-test stops startup in `pem` mode:
/// the first publishes nothing and turns the canary off, the second leaves
/// the key published and fails only the canary's mints. Both log an error.
/// `kms`: [`build_kms_signers`].
async fn token_signers(
    settings: &ServerSettings,
    config: &authnz_rs::token_signer::SignerConfig,
) -> Result<(Arc<authnz_rs::token_signer::TokenSigners>, keys::KeySet), Box<dyn std::error::Error>>
{
    use authnz_rs::token_signer::{LOG_TARGET, Mode};
    let connect = |arn: String| async move {
        let client = aws_sdk_kms::Client::new(&db::aws_config().await);
        authnz_rs::kms_signer::MlDsa87KmsSigner::connect(client, &arn)
            .await
            .map(|signer| Arc::new(signer) as Arc<dyn authnz_rs::token_signer::CanaryKey>)
    };
    let verify_only = env::var("VERIFY_ONLY_KEY_PATHS").ok();
    match config.mode {
        Mode::Pem => {
            let (Some(encoding), Some(decoding)) =
                (&settings.encoding_key_path, &settings.decoding_key_path)
            else {
                return Err("ENCODING_KEY_PATH and DECODING_KEY_PATH are required \
                            unless TOKEN_SIGNER=kms"
                    .into());
            };
            let (es256, mut cwt_keys, kid) =
                load_pem_token_keys(encoding, decoding, verify_only.as_deref())?;
            let signers = build_token_signers(
                config,
                &Arc::new(es256),
                &kid,
                &mut cwt_keys,
                connect,
                canary_key_backoff,
                late_key_hold(),
            )
            .await?;
            Ok((signers, cwt_keys))
        }
        Mode::Kms => {
            if settings.encoding_key_path.is_some() || settings.decoding_key_path.is_some() {
                log::info!(target: LOG_TARGET,
                    "ENCODING_KEY_PATH / DECODING_KEY_PATH are not read under TOKEN_SIGNER=kms"
                );
            }
            build_kms_signers(config, verify_only.as_deref(), connect).await
        }
    }
}

/// `TOKEN_SIGNER=kms` (the switch, Phase 2): the KMS key signs every token
/// and is the only key in the set, so no ES256 token verifies (the hard
/// cutover). Startup fails when `VERIFY_ONLY_KEY_PATHS` is set (each is an
/// ES256 key), when the key cannot be read, and when its self-test
/// signature fails: there is no other key to sign with.
async fn build_kms_signers<C, F>(
    config: &authnz_rs::token_signer::SignerConfig,
    verify_only_key_paths: Option<&str>,
    connect: C,
) -> Result<(Arc<authnz_rs::token_signer::TokenSigners>, keys::KeySet), Box<dyn std::error::Error>>
where
    C: Fn(String) -> F,
    F: std::future::Future<Output = Result<Arc<dyn authnz_rs::token_signer::CanaryKey>, String>>,
{
    use authnz_rs::token_signer::{LOG_TARGET, TokenSigners};
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if verify_only_key_paths.is_some_and(|v| !v.trim().is_empty()) {
        return Err(
            "VERIFY_ONLY_KEY_PATHS: no ES256 key verifies under TOKEN_SIGNER=kms \
                    (the hard cutover); unset it"
                .into(),
        );
    }
    let arn = config
        .kms_key_arn
        .clone()
        .ok_or("TOKEN_SIGNER=kms needs TOKEN_SIGNER_KMS_KEY_ARN")?;
    let key = connect(arn).await.map_err(|e| {
        log::error!(target: LOG_TARGET,
            "ML-DSA-87 KMS key unavailable ({e}): TOKEN_SIGNER=kms does not start without it"
        );
        format!("TOKEN_SIGNER=kms: the KMS key could not be read ({e})")
    })?;
    match key.self_test().await {
        Ok(took) => log::info!(target: LOG_TARGET,
            "ML-DSA-87 KMS self-test passed in {} ms",
            took.as_millis()
        ),
        Err(e) => {
            log::error!(target: LOG_TARGET,
                "ML-DSA-87 KMS self-test failed ({e}): TOKEN_SIGNER=kms does not start"
            );
            return Err(format!("TOKEN_SIGNER=kms: the KMS key's self-test failed ({e})").into());
        }
    }
    let set = keys::KeySet::with_current(
        keys::VerifyKey::ml_dsa_87(key.public_key().to_vec())?,
        key.kid().to_vec(),
    );
    log::info!(target: LOG_TARGET,
        "Token signer: kms; ML-DSA-87 KMS key kid={} signs every token",
        b64.encode(key.kid())
    );
    Ok((Arc::new(TokenSigners::kms(key)), set))
}

/// The edge (edge.rs) around `app`. Outermost last: response headers go on
/// every response, the timeout's too.
fn edge_layers(app: Router, keys: Arc<keys::KeySet>, tls: bool) -> Router {
    app.layer(DefaultBodyLimit::max(edge::MAX_REQUEST_BODY_BYTES))
        .layer(axum::middleware::from_fn_with_state(
            keys,
            edge::late_key_tokens,
        ))
        .layer(axum::middleware::from_fn(edge::request_timeout))
        .layer(axum::middleware::from_fn_with_state(
            tls,
            edge::response_headers,
        ))
}

/// How long a KMS key read after startup waits, published, before it signs.
fn late_key_hold() -> std::time::Duration {
    std::time::Duration::from_secs(authnz_rs::token_signer::LATE_KEY_HOLD_SECONDS)
}

/// How long the KMS key's retry waits before attempt `n` (from 0): 5 s,
/// doubling, at most 300 s. It never gives up.
fn canary_key_backoff(n: u32) -> std::time::Duration {
    std::time::Duration::from_secs((5u64 << n.min(6)).min(300))
}

/// Log the KMS key's self-test signature.
async fn self_test_canary_key(key: &dyn authnz_rs::token_signer::CanaryKey) {
    match key.self_test().await {
        Ok(took) => {
            log::info!(target: authnz_rs::token_signer::LOG_TARGET, "ML-DSA-87 KMS self-test passed in {} ms", took.as_millis())
        }
        Err(e) => {
            log::error!(target: authnz_rs::token_signer::LOG_TARGET, "ML-DSA-87 KMS self-test failed ({e}): the canary's mints will fail")
        }
    }
}

/// Read the KMS key until it answers, then publish it in the key set, wait
/// `hold` for verifiers to fetch it, and hand it to the signer. Until it is
/// published every ML-DSA-87 token the key may have signed before this
/// start gets 503 with `Retry-After`; until it is handed over, every canary
/// mint does. A key that cannot be published ends the retry: a restart is
/// needed.
async fn retry_canary_key<C, F>(
    signers: Arc<authnz_rs::token_signer::TokenSigners>,
    late: keys::LateKey,
    arn: String,
    connect: C,
    backoff: fn(u32) -> std::time::Duration,
    hold: std::time::Duration,
) where
    C: Fn(String) -> F,
    F: std::future::Future<Output = Result<Arc<dyn authnz_rs::token_signer::CanaryKey>, String>>,
{
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut attempt = 0;
    loop {
        let wait = backoff(attempt);
        tokio::time::sleep(wait).await;
        attempt += 1;
        let key = match connect(arn.clone()).await {
            Ok(key) => key,
            Err(e) => {
                log::warn!(target: authnz_rs::token_signer::LOG_TARGET,
                    "ML-DSA-87 KMS key still unavailable on retry {attempt} ({e}); next in {} s",
                    backoff(attempt).as_secs()
                );
                continue;
            }
        };
        let published = keys::VerifyKey::ml_dsa_87(key.public_key().to_vec())
            .and_then(|vk| late.publish(vk, key.kid().to_vec()));
        if let Err(e) = published {
            log::error!(target: authnz_rs::token_signer::LOG_TARGET,
                "ML-DSA-87 KMS key read on retry {attempt} but not published ({e}); \
                 retries stop and the canary stays off until a restart"
            );
            return;
        }
        log::info!(target: authnz_rs::token_signer::LOG_TARGET,
            "ML-DSA-87 KMS key kid={} read on retry {attempt}, published verify-only; \
             the canary signs in {} s, once verifiers have it",
            b64.encode(key.kid()),
            hold.as_secs()
        );
        self_test_canary_key(key.as_ref()).await;
        tokio::time::sleep(hold).await;
        signers.install_canary_key(key);
        log::info!(target: authnz_rs::token_signer::LOG_TARGET, "ML-DSA-87 canary signs again");
        return;
    }
}

/// The token signers `config` describes. `connect` reads the KMS key named
/// by its ARN. A key it cannot read is not published yet: a background task
/// ([`retry_canary_key`]) reads it again after each `backoff`, and until it
/// does every canary mint fails (503), never an ES256 fallback, and every
/// ML-DSA-87 token the key may have signed is "try again" (503), never 401.
async fn build_token_signers<C, F>(
    config: &authnz_rs::token_signer::SignerConfig,
    es256: &Arc<p256::ecdsa::SigningKey>,
    kid: &[u8],
    cwt_keys: &mut keys::KeySet,
    connect: C,
    backoff: fn(u32) -> std::time::Duration,
    hold: std::time::Duration,
) -> Result<Arc<authnz_rs::token_signer::TokenSigners>, Box<dyn std::error::Error>>
where
    C: Fn(String) -> F + Send + 'static,
    F: std::future::Future<Output = Result<Arc<dyn authnz_rs::token_signer::CanaryKey>, String>>
        + Send
        + 'static,
{
    use authnz_rs::token_signer::{Mode, TokenSigners};
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if config.mode == Mode::Kms {
        return Err("TOKEN_SIGNER=kms: the key set and signers are build_kms_signers'".into());
    }
    let Some(arn) = &config.kms_key_arn else {
        log::info!(target: authnz_rs::token_signer::LOG_TARGET, "Token signer: pem, no ML-DSA-87 key");
        return Ok(Arc::new(TokenSigners::es256(es256.clone(), kid.to_vec())));
    };
    let mut late = None;
    let kms = match connect(arn.clone()).await {
        Ok(signer) => {
            let key = keys::VerifyKey::ml_dsa_87(signer.public_key().to_vec())?;
            cwt_keys
                .add_verify_only_key(key, signer.kid().to_vec())
                .map_err(|e| format!("{}: {e}", authnz_rs::token_signer::ENV_KMS_KEY_ARN))?;
            log::info!(target: authnz_rs::token_signer::LOG_TARGET,
                "Token signer: pem; ML-DSA-87 KMS key kid={} published verify-only",
                b64.encode(signer.kid())
            );
            self_test_canary_key(signer.as_ref()).await;
            Some(signer)
        }
        Err(e) => {
            log::error!(target: authnz_rs::token_signer::LOG_TARGET,
                "ML-DSA-87 KMS key unavailable ({e}): not published, retrying in {} s{}",
                backoff(0).as_secs(),
                if config.has_canary() {
                    "; until then every canary mint and ML-DSA-87 token gets 503"
                } else {
                    ""
                }
            );
            late = Some(cwt_keys.expect_late_key());
            None
        }
    };
    if config.has_canary() {
        log::info!(target: authnz_rs::token_signer::LOG_TARGET,
            "ML-DSA-87 canary: {} accounts, {} clients{}",
            config.canary_accounts.len(),
            config.canary_clients.len(),
            if kms.is_some() {
                ""
            } else {
                " (failing: no KMS key)"
            }
        );
    }
    let signers = Arc::new(TokenSigners::with_canary(
        es256.clone(),
        kid.to_vec(),
        kms,
        config.canary_accounts.clone(),
        config.canary_clients.clone(),
    ));
    if let Some(late) = late {
        tokio::spawn(retry_canary_key(
            signers.clone(),
            late,
            arn.clone(),
            connect,
            backoff,
            hold,
        ));
    }
    Ok(signers)
}

fn load_single_ec_key(key_path: &str) -> Result<SigningKey<NistP256>, Box<dyn std::error::Error>> {
    let mut file = File::open(key_path)?;
    let mut pem_contents = String::new();
    file.read_to_string(&mut pem_contents)?;

    debug!("Parsing PEM contents");
    let pem = pem::parse(pem_contents)?;

    if pem.tag() != "EC PRIVATE KEY" {
        error!("PEM file does not contain an EC PRIVATE KEY");
        return Err(Box::new(LoadKeysError::InvalidKeyType));
    }

    debug!("Attempting to create SigningKey from PEM contents");
    let secret_key = SecretKey::from_sec1_der(pem.contents()).map_err(|e| {
        error!("Failed to parse EC PRIVATE KEY: {:?}", e);
        LoadKeysError::InvalidKeyFormat
    })?;
    Ok(SigningKey::from(secret_key))
}

async fn load_apple_app_site_association()
-> Result<Arc<RwLock<serde_json::Value>>, Box<dyn std::error::Error>> {
    let content = tokio::fs::read_to_string("apple-app-site-association.json")
        .await
        .map_err(|e| format!("Failed to read apple-app-site-association.json: {}", e))?;
    let json: serde_json::Value = serde_json::from_str(&content)
        .map_err(|e| format!("Failed to parse apple-app-site-association.json: {}", e))?;
    Ok(Arc::new(RwLock::new(json)))
}

async fn serve_apple_app_site_association(
    Extension(apple_app_site_association): Extension<Arc<RwLock<serde_json::Value>>>,
) -> impl IntoResponse {
    let json = apple_app_site_association.read().await;
    (oidc::PUBLIC_METADATA_CACHE, axum::Json(json.clone()))
}

#[derive(Debug, Clone, Copy)]
enum OAuthClient {
    Arkavo,
    ArkavoCreator,
}

impl FromStr for OAuthClient {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let sanitized = s.trim().to_lowercase();
        match sanitized.as_str() {
            "arkavo" => Ok(OAuthClient::Arkavo),
            "arkavocreator" => Ok(OAuthClient::ArkavoCreator),
            _ => Err(format!("Unknown OAuth client: {}", s)),
        }
    }
}

impl OAuthClient {
    fn as_scheme(&self) -> &'static str {
        match self {
            OAuthClient::Arkavo => "arkavo",
            OAuthClient::ArkavoCreator => "arkavocreator",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum OAuthProvider {
    Patreon,
    Twitch,
    Discord,
    Reddit,
}

impl FromStr for OAuthProvider {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Sanitize input: trim whitespace, convert to lowercase, remove any special characters
        let sanitized = s.trim().to_lowercase();

        match sanitized.as_str() {
            "patreon" => Ok(OAuthProvider::Patreon),
            "twitch" => Ok(OAuthProvider::Twitch),
            "discord" => Ok(OAuthProvider::Discord),
            "reddit" => Ok(OAuthProvider::Reddit),
            _ => Err(format!("Unknown OAuth provider: {}", s)),
        }
    }
}

// Sanitize the OAuth code
fn sanitize_code(code: &str) -> String {
    // OAuth codes are typically alphanumeric with possibly some special characters
    // Remove any characters that aren't ASCII alphanumeric, '-', or '_'
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(1024) // Reasonable length limit for OAuth codes
        .collect()
}

// Sanitize error messages
fn sanitize_error(error: &str) -> String {
    // Only allow ASCII alphanumeric characters and underscores in error messages
    error
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(100) // Reasonable length limit for error messages
        .collect()
}

impl OAuthProvider {
    fn as_str(&self) -> &'static str {
        match self {
            OAuthProvider::Patreon => "patreon",
            OAuthProvider::Twitch => "twitch",
            OAuthProvider::Discord => "discord",
            OAuthProvider::Reddit => "reddit",
        }
    }

    fn get_redirect_uri(&self, code: &str, client: OAuthClient, state: Option<&str>) -> String {
        with_state(
            format!(
                "{}://oauth/{}?code={}",
                client.as_scheme(),
                self.as_str(),
                sanitize_code(code)
            ),
            state,
        )
    }

    fn get_error_uri(&self, error: &str, client: OAuthClient, state: Option<&str>) -> String {
        with_state(
            format!(
                "{}://oauth/{}?error={}",
                client.as_scheme(),
                self.as_str(),
                sanitize_error(error)
            ),
            state,
        )
    }
}

// Forward the provider's `state` so the app can compare it with the one it
// sent (#129); the server holds none and never verifies it. Callers pass
// only a value that passed `validate_oauth_state`, which is URL-safe as is.
fn with_state(uri: String, state: Option<&str>) -> String {
    match state {
        Some(state) => format!("{uri}&state={state}"),
        None => uri,
    }
}

fn no_store_redirect(uri: &str) -> Response {
    let mut resp = Redirect::temporary(uri).into_response();
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    resp
}

async fn handle_oauth_callback(
    uri: Uri,
    axum::extract::Path((client, provider)): axum::extract::Path<(String, String)>,
) -> Response {
    debug!(
        "Received OAuth callback for client: {} and provider: {}",
        edge::loggable(&client),
        edge::loggable(&provider)
    );

    // Validate and parse the client first
    let client = match OAuthClient::from_str(&client) {
        Ok(client) => client,
        Err(e) => {
            warn!("Invalid OAuth client: {}", edge::loggable(&e.to_string()));
            return no_store_redirect("arkavo://oauth/error?error=invalid_client");
        }
    };

    // Validate and parse the provider
    let provider = match OAuthProvider::from_str(&provider) {
        Ok(provider) => provider,
        Err(e) => {
            warn!("Invalid OAuth provider: {}", edge::loggable(&e.to_string()));
            return no_store_redirect(&format!(
                "{}://oauth/error?error=invalid_provider",
                client.as_scheme()
            ));
        }
    };

    // Parse and validate query parameters
    let query = uri.query().unwrap_or_default();
    let params: HashMap<_, _> = form_urlencoded::parse(query.as_bytes()).collect();

    // A malformed state is refused and never echoed; a valid one is
    // forwarded on every redirect below for the app to verify.
    let state = match params.get("state").map(|s| s.as_ref()) {
        Some(state) if !validate_oauth_state(state) => {
            warn!("Invalid OAuth state parameter for {:?}", provider);
            return no_store_redirect(&provider.get_error_uri("invalid_state", client, None));
        }
        state => state,
    };

    // Handle the authorization code
    match params.get("code").map(|s| s.as_ref()) {
        Some(code) if !code.is_empty() => {
            debug!("Processing OAuth code for {:?}", provider);
            no_store_redirect(&provider.get_redirect_uri(code, client, state))
        }
        _ => {
            // Check for error parameters from OAuth provider
            if let Some(error) = params.get("error").map(|s| s.as_ref()) {
                warn!("OAuth error from provider: {}", edge::loggable(error));
                return no_store_redirect(&provider.get_error_uri(error, client, state));
            }

            warn!("No code provided in OAuth callback for {:?}", provider);
            no_store_redirect(&provider.get_error_uri("no_code", client, state))
        }
    }
}

// Validate OAuth state parameter
fn validate_oauth_state(state: &str) -> bool {
    // State should be ASCII alphanumeric and reasonable length: it is
    // forwarded into the redirect's query unencoded (`with_state`).
    if state.len() > 100 || state.is_empty() {
        return false;
    }

    state
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[derive(Debug, thiserror::Error)]
enum LoadKeysError {
    #[error("Invalid key format")]
    InvalidKeyFormat,
    #[error("Invalid key type")]
    InvalidKeyType,
}

#[cfg(test)]
mod tests {

    use super::parse_app_attest_app_ids;

    #[tokio::test]
    async fn startup_publishes_the_kms_key_and_never_falls_back_when_it_is_unread() {
        use authnz_rs::token_signer::{
            CanaryKey, ENV_CANARY_ACCOUNTS, ENV_KMS_KEY_ARN, ENV_TOKEN_SIGNER, LocalCanaryKey,
            SignerConfig,
        };
        use std::sync::Arc;
        const ARN: &str =
            "arn:aws:kms:us-east-1:000000000000:key/00000000-0000-0000-0000-000000000000";
        let es = Arc::new(p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap());
        let kid = super::keys::thumbprint_kid(es.verifying_key()).unwrap();
        let fresh_set = || super::keys::KeySet::new(*es.verifying_key(), kid.clone());
        let config = |pairs: &[(&str, &str)]| {
            SignerConfig::parse(|k| {
                pairs
                    .iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.to_string())
            })
            .unwrap()
        };
        let canary = uuid::Uuid::new_v4();
        let claims = |sub: &str| {
            authnz_rs::cwt::ArkavoClaims::auth("https://identity.example", sub, 1, None)
        };
        let alg = |token: &[u8]| {
            use coset::CborSerializable;
            let inner = authnz_rs::cwt::strip_cwt_tag(token).unwrap();
            coset::CoseSign1::from_slice(inner)
                .unwrap()
                .protected
                .header
                .alg
        };
        let ml = Some(coset::Algorithm::Assigned(
            coset::iana::Algorithm::ML_DSA_87,
        ));
        let es256 = Some(coset::Algorithm::Assigned(coset::iana::Algorithm::ES256));

        // This is the `pem` builder: `kms` mode is refused, before any
        // connection (build_kms_signers builds it).
        let mut set = fresh_set();
        let kms_mode = config(&[(ENV_TOKEN_SIGNER, "kms"), (ENV_KMS_KEY_ARN, ARN)]);
        assert!(
            super::build_token_signers(
                &kms_mode,
                &es,
                &kid,
                &mut set,
                |_: String| async { panic!("kms mode connects to nothing") },
                super::canary_key_backoff,
                std::time::Duration::ZERO,
            )
            .await
            .is_err()
        );

        // No key ARN: ES256 alone, nothing to connect to.
        let mut set = fresh_set();
        let signers = super::build_token_signers(
            &config(&[]),
            &es,
            &kid,
            &mut set,
            |_: String| async { panic!("no ARN, no connection") },
            super::canary_key_backoff,
            std::time::Duration::ZERO,
        )
        .await
        .unwrap();
        assert_eq!(set.iter().count(), 1);
        assert_eq!(
            alg(&signers
                .mint_cwt(&claims(&canary.to_string()))
                .await
                .unwrap()),
            es256
        );
        let opts = authnz_rs::cwt::VerifyOptions {
            expected_iss: None,
            expected_aud: None,
            now: claims("x").iat,
            skew_secs: authnz_rs::cwt::DEFAULT_SKEW_SECS,
        };
        // An ML-DSA-87 token from a key identity never had is unknown (401)
        // when no KMS key is configured, and once the key is read.
        let stranger = LocalCanaryKey::generate();
        let stray_ml = authnz_rs::cwt::mint_with(&claims("x"), &stranger, stranger.kid())
            .await
            .unwrap();
        assert!(!set.awaits_late_key());
        assert!(matches!(
            authnz_rs::cwt::verify(&stray_ml, &set, &opts),
            Err(authnz_rs::cwt::CwtError::UnknownKey)
        ));

        let with_canary = config(&[
            (ENV_KMS_KEY_ARN, ARN),
            (ENV_CANARY_ACCOUNTS, &canary.to_string()),
        ]);
        // The key read: published under its own kid, and the canary's.
        let local = Arc::new(LocalCanaryKey::generate());
        let key_kid = local.kid().to_vec();
        let mut set = fresh_set();
        let signers = super::build_token_signers(
            &with_canary,
            &es,
            &kid,
            &mut set,
            {
                let local = local.clone();
                move |arn: String| {
                    let local = local.clone();
                    async move {
                        assert_eq!(arn, ARN);
                        Ok(local as Arc<dyn CanaryKey>)
                    }
                }
            },
            super::canary_key_backoff,
            std::time::Duration::ZERO,
        )
        .await
        .unwrap();
        assert!(set.get(&key_kid).is_some());
        let c = claims(&canary.to_string());
        let token = signers.mint_cwt(&c).await.unwrap();
        assert_eq!(alg(&token), ml);
        assert!(authnz_rs::cwt::verify(&token, &set, &opts).is_ok());
        assert!(!set.awaits_late_key());
        assert!(matches!(
            authnz_rs::cwt::verify(&stray_ml, &set, &opts),
            Err(authnz_rs::cwt::CwtError::UnknownKey)
        ));

        // The key unread at startup: not published, every canary mint
        // fails, and a token the key signed before this start is "try again"
        // (503), never "unknown key" (401). The retry reads it later.
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
        let reachable = Arc::new(AtomicBool::new(false));
        let attempts = Arc::new(AtomicU32::new(0));
        let mut set = fresh_set();
        let signers = super::build_token_signers(
            &with_canary,
            &es,
            &kid,
            &mut set,
            {
                let (local, reachable, attempts) =
                    (local.clone(), reachable.clone(), attempts.clone());
                move |_: String| {
                    let (local, reachable, attempts) =
                        (local.clone(), reachable.clone(), attempts.clone());
                    async move {
                        attempts.fetch_add(1, SeqCst);
                        if reachable.load(SeqCst) {
                            Ok(local as Arc<dyn CanaryKey>)
                        } else {
                            Err("KMS unreachable".to_string())
                        }
                    }
                }
            },
            |_| std::time::Duration::from_millis(5),
            std::time::Duration::ZERO,
        )
        .await
        .unwrap();
        assert_eq!(set.iter().count(), 1);
        assert!(!signers.has_canary_key());
        assert!(matches!(
            signers.mint_cwt(&claims(&canary.to_string())).await,
            Err(authnz_rs::cwt::CwtError::SignerUnavailable)
        ));
        assert!(matches!(
            authnz_rs::cwt::verify(&token, &set, &opts),
            Err(authnz_rs::cwt::CwtError::SignerUnavailable)
        ));
        let other = uuid::Uuid::new_v4().to_string();
        let es_token = signers.mint_cwt(&claims(&other)).await.unwrap();
        assert_eq!(alg(&es_token), es256);
        // An ES256 token under a kid the set does not hold is still unknown.
        let stranger = p256::ecdsa::SigningKey::from_slice(&[0x43; 32]).unwrap();
        let stray = authnz_rs::cwt::mint(&claims(&other), &stranger, b"stray").unwrap();
        assert!(matches!(
            authnz_rs::cwt::verify(&stray, &set, &opts),
            Err(authnz_rs::cwt::CwtError::UnknownKey)
        ));

        // KMS answers again, after the startup read and two retries failed:
        // the retry publishes the key, then signs with it.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while attempts.load(SeqCst) < 3 {
            assert!(std::time::Instant::now() < deadline, "the retry stopped");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(!signers.has_canary_key());
        reachable.store(true, SeqCst);
        while !signers.has_canary_key() {
            assert!(
                std::time::Instant::now() < deadline,
                "the retry never read the key"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            attempts.load(SeqCst) >= 4,
            "startup, two failed retries, then one read"
        );
        assert!(set.get(&key_kid).is_some());
        assert!(!set.awaits_late_key());
        assert!(authnz_rs::cwt::verify(&token, &set, &opts).is_ok());
        assert_eq!(
            alg(&signers
                .mint_cwt(&claims(&canary.to_string()))
                .await
                .unwrap()),
            ml
        );
        assert_eq!(
            alg(&signers.mint_cwt(&claims(&other)).await.unwrap()),
            es256
        );
    }

    #[test]
    fn the_kms_key_retry_waits_5_s_doubling_to_at_most_300_s() {
        let secs: Vec<u64> = (0..9)
            .map(|n| super::canary_key_backoff(n).as_secs())
            .collect();
        assert_eq!(secs, [5, 10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(super::canary_key_backoff(u32::MAX).as_secs(), 300);
    }

    /// Runs the ready tasks until `done`, without moving the paused clock.
    async fn until(done: impl Fn() -> bool) -> bool {
        for _ in 0..1000 {
            if done() {
                return true;
            }
            tokio::task::yield_now().await;
        }
        done()
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_kms_key_is_published_at_once_and_signs_after_the_verifier_cache() {
        use authnz_rs::token_signer::{
            CanaryKey, ENV_CANARY_ACCOUNTS, ENV_KMS_KEY_ARN, LATE_KEY_HOLD_SECONDS, LocalCanaryKey,
            SignerConfig, VERIFIER_KEY_CACHE_SECONDS,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        use std::time::Duration;
        // The hold outlasts what a verifier may cache of cose-keys: the
        // max-age the route itself answers.
        {
            use axum::response::IntoResponse;
            let response = super::oidc::cose_keys(axum::Extension(
                crate::test_helpers::build_test_app_state().await,
            ))
            .await
            .into_response();
            assert_eq!(
                response.headers()[http::header::CACHE_CONTROL],
                format!("public, max-age={VERIFIER_KEY_CACHE_SECONDS}").as_str()
            );
        }
        const { assert!(LATE_KEY_HOLD_SECONDS > VERIFIER_KEY_CACHE_SECONDS) };

        let es = Arc::new(p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap());
        let kid = super::keys::thumbprint_kid(es.verifying_key()).unwrap();
        let mut set = super::keys::KeySet::new(*es.verifying_key(), kid.clone());
        let canary = uuid::Uuid::new_v4().to_string();
        let config = SignerConfig::parse(|k| match k {
            ENV_KMS_KEY_ARN => Some(
                "arn:aws:kms:us-east-1:000000000000:key/00000000-0000-0000-0000-000000000000"
                    .to_string(),
            ),
            ENV_CANARY_ACCOUNTS => Some(canary.clone()),
            _ => None,
        })
        .unwrap();
        let local = Arc::new(LocalCanaryKey::generate());
        let claims =
            authnz_rs::cwt::ArkavoClaims::auth("https://identity.example", &canary, 1, None);
        // A token the key signed before this start.
        let earlier = authnz_rs::cwt::mint_with(&claims, local.as_ref(), local.kid())
            .await
            .unwrap();
        let opts = authnz_rs::cwt::VerifyOptions {
            expected_iss: None,
            expected_aud: None,
            now: claims.iat,
            skew_secs: authnz_rs::cwt::DEFAULT_SKEW_SECS,
        };
        let attempts = Arc::new(AtomicU32::new(0));
        let signers = super::build_token_signers(
            &config,
            &es,
            &kid,
            &mut set,
            {
                let (local, attempts) = (local.clone(), attempts.clone());
                move |_: String| {
                    let (local, attempts) = (local.clone(), attempts.clone());
                    async move {
                        // Unread at startup, read by the first retry.
                        if attempts.fetch_add(1, SeqCst) == 0 {
                            Err("KMS unreachable".to_string())
                        } else {
                            Ok(local as Arc<dyn CanaryKey>)
                        }
                    }
                }
            },
            |_| Duration::from_secs(5),
            super::late_key_hold(),
        )
        .await
        .unwrap();
        assert!(set.awaits_late_key());

        // The retry reads the key: published at once, so a token it signed
        // earlier verifies, but it does not sign yet. (The retry runs first,
        // so its wait starts before the clock moves.)
        until(|| false).await;
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(
            until(|| set.get(local.kid()).is_some()).await,
            "never published"
        );
        assert!(authnz_rs::cwt::verify(&earlier, &set, &opts).is_ok());
        assert!(!signers.has_canary_key());
        assert!(matches!(
            signers.mint_cwt(&claims).await,
            Err(authnz_rs::cwt::CwtError::SignerUnavailable)
        ));

        // Not before every verifier can have fetched the key.
        until(|| false).await;
        tokio::time::advance(Duration::from_secs(LATE_KEY_HOLD_SECONDS - 1)).await;
        assert!(
            !until(|| signers.has_canary_key()).await,
            "signed before the hold ended"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(until(|| signers.has_canary_key()).await, "never signed");
        let fresh = signers.mint_cwt(&claims).await.unwrap();
        assert!(authnz_rs::cwt::verify(&fresh, &set, &opts).is_ok());
        assert_eq!(attempts.load(SeqCst), 2);
    }

    /// A canary key whose `kid` is chosen.
    struct SameKid(authnz_rs::token_signer::LocalCanaryKey, Vec<u8>);

    impl authnz_rs::signer::AsyncCoseSigner for SameKid {
        fn algorithm(&self) -> coset::iana::Algorithm {
            authnz_rs::signer::AsyncCoseSigner::algorithm(&self.0)
        }

        fn sign<'a>(&'a self, message: &'a [u8]) -> authnz_rs::signer::SignFuture<'a> {
            authnz_rs::signer::AsyncCoseSigner::sign(&self.0, message)
        }
    }

    impl authnz_rs::token_signer::CanaryKey for SameKid {
        fn kid(&self) -> &[u8] {
            &self.1
        }

        fn public_key(&self) -> &[u8] {
            authnz_rs::token_signer::CanaryKey::public_key(&self.0)
        }

        fn self_test(&self) -> authnz_rs::token_signer::SelfTestFuture<'_> {
            authnz_rs::token_signer::CanaryKey::self_test(&self.0)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_kms_key_read_but_not_publishable_stops_the_retry() {
        use authnz_rs::token_signer::{CanaryKey, LocalCanaryKey, TokenSigners};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        use std::time::Duration;
        let es = Arc::new(p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap());
        let kid = super::keys::thumbprint_kid(es.verifying_key()).unwrap();
        let mut set = super::keys::KeySet::new(*es.verifying_key(), kid.clone());
        let late = set.expect_late_key();
        let canary = uuid::Uuid::new_v4();
        let signers = Arc::new(TokenSigners::with_canary(
            es.clone(),
            kid.clone(),
            None,
            [canary].into(),
            Default::default(),
        ));
        let attempts = Arc::new(AtomicU32::new(0));
        // KMS answers with a key under the current key's kid: refused.
        let retry = super::retry_canary_key(
            signers.clone(),
            late,
            "arn".to_string(),
            {
                let (kid, attempts) = (kid.clone(), attempts.clone());
                move |_: String| {
                    let (kid, attempts) = (kid.clone(), attempts.clone());
                    async move {
                        attempts.fetch_add(1, SeqCst);
                        Ok(Arc::new(SameKid(LocalCanaryKey::generate(), kid))
                            as Arc<dyn CanaryKey>)
                    }
                }
            },
            |_| Duration::from_secs(5),
            Duration::ZERO,
        );
        tokio::time::timeout(Duration::from_secs(60), retry)
            .await
            .expect("the retry stops");
        assert_eq!(attempts.load(SeqCst), 1);
        assert!(!signers.has_canary_key());
        // Still awaited: the canary stays off until a restart.
        assert!(set.awaits_late_key());
        assert_eq!(set.iter().count(), 1);
    }

    #[tokio::test]
    async fn the_edge_answers_503_for_a_token_the_unread_key_may_have_signed() {
        use authnz_rs::token_signer::{CanaryKey, LocalCanaryKey};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use std::sync::Arc;
        use tower::ServiceExt;
        let es = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let kid = super::keys::thumbprint_kid(es.verifying_key()).unwrap();
        let mut set = super::keys::KeySet::new(*es.verifying_key(), kid.clone());
        let late = set.expect_late_key();
        let set = Arc::new(set);
        let claims = authnz_rs::cwt::ArkavoClaims::auth("https://identity.example", "u", 1, None);
        let key = LocalCanaryKey::generate();
        let ml = authnz_rs::cwt::encode_for_header(
            &authnz_rs::cwt::mint_with(&claims, &key, key.kid())
                .await
                .unwrap(),
        );
        let es_token =
            authnz_rs::cwt::encode_for_header(&authnz_rs::cwt::mint(&claims, &es, &kid).unwrap());
        let app = super::edge_layers(
            axum::Router::new().route(
                "/probe",
                axum::routing::get(|| async { StatusCode::UNAUTHORIZED }),
            ),
            set.clone(),
            false,
        );
        let call = |name: &'static str, value: String| {
            let app = app.clone();
            async move {
                app.oneshot(
                    Request::get("/probe")
                        .header(name, value)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        };
        for response in [
            call("x-auth-token", ml.clone()).await,
            call("authorization", format!("Bearer {ml}")).await,
        ] {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()["retry-after"], "5");
            // The edge's other layers answer it too.
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        }
        assert_eq!(
            call("x-auth-token", es_token).await.status(),
            StatusCode::UNAUTHORIZED
        );
        late.publish(
            authnz_rs::keys::VerifyKey::ml_dsa_87(key.public_key().to_vec()).unwrap(),
            key.kid().to_vec(),
        )
        .unwrap();
        assert_eq!(
            call("x-auth-token", ml).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    /// `VERIFY_ONLY_KEY_PATHS` (#107): each listed PEM joins the set after
    /// the current key; an unreadable path, a non-SPKI file, the current key
    /// again or a duplicate fails startup.
    #[test]
    fn verify_only_key_paths_build_the_key_set() {
        use p256::pkcs8::{EncodePublicKey, LineEnding};
        let dir = std::env::temp_dir().join(format!("authnz-keyset-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, scalar: u8| {
            let vk = *p256::ecdsa::SigningKey::from_slice(&[scalar; 32])
                .unwrap()
                .verifying_key();
            let path = dir.join(name);
            std::fs::write(&path, vk.to_public_key_pem(LineEnding::LF).unwrap()).unwrap();
            (vk, path.to_str().unwrap().to_string())
        };
        let (current, current_path) = write("current.pem", 0x42);
        let (_, a) = write("a.pem", 0x07);
        let (_, b) = write("b.pem", 0x08);
        let garbage = dir.join("garbage.pem");
        std::fs::write(&garbage, "not a pem").unwrap();
        let kid = authnz_rs::keys::thumbprint_kid(&current).unwrap();
        let load = |paths: Option<&str>| super::load_key_set(current, kid.clone(), paths);

        assert_eq!(load(None).unwrap().iter().count(), 1);
        assert_eq!(load(Some(" , ")).unwrap().iter().count(), 1);
        let set = load(Some(&format!("{a}, {b}"))).unwrap();
        let kids: Vec<Vec<u8>> = set.iter().map(|(k, _)| k.to_vec()).collect();
        assert_eq!(kids.len(), 3);
        assert_eq!(kids[0], kid, "current key first");

        for bad in [
            dir.join("missing.pem").to_str().unwrap().to_string(),
            garbage.to_str().unwrap().to_string(),
            current_path,
            format!("{a},{a}"),
        ] {
            assert!(load(Some(&bad)).is_err(), "{bad} must fail startup");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn app_attest_app_id_parses_a_comma_separated_set() {
        assert_eq!(
            parse_app_attest_app_ids(Some("aaa,bbb")),
            vec!["aaa".to_string(), "bbb".to_string()]
        );
    }

    #[test]
    fn app_attest_app_id_single_value_is_a_one_element_set() {
        // The pre-set behaviour must survive: deployments configuring one app
        // keep working without touching their config.
        assert_eq!(
            parse_app_attest_app_ids(Some("  AAA  ")),
            vec!["aaa".to_string()]
        );
    }

    #[test]
    fn app_attest_app_id_trims_lowercases_and_drops_blanks() {
        assert_eq!(
            parse_app_attest_app_ids(Some(" AAA , ,bBb,, ")),
            vec!["aaa".to_string(), "bbb".to_string()]
        );
    }

    #[test]
    fn app_attest_app_id_unset_or_blank_is_empty() {
        assert!(parse_app_attest_app_ids(None).is_empty());
        assert!(parse_app_attest_app_ids(Some("")).is_empty());
        assert!(parse_app_attest_app_ids(Some("  ,  , ")).is_empty());
    }

    #[test]
    fn platform_audience_refuses_the_passkey_cwt_audience() {
        assert_eq!(super::parse_platform_audience(None), Ok(None));
        assert_eq!(
            super::parse_platform_audience(Some(String::new())),
            Ok(None)
        );
        assert_eq!(
            super::parse_platform_audience(Some("https://platform.arkavo.net".into())),
            Ok(Some("https://platform.arkavo.net".to_string()))
        );
        let err = super::parse_platform_audience(Some("arkavo".into())).unwrap_err();
        assert!(err.contains("OIDC_PLATFORM_AUDIENCE"), "{err}");
    }

    #[test]
    fn parse_id_list_trims_and_drops_blanks() {
        assert_eq!(
            super::parse_id_list(Some(" arkavo-edge, ,platform-status ".into())),
            vec!["arkavo-edge".to_string(), "platform-status".to_string()]
        );
        assert!(super::parse_id_list(None).is_empty());
        assert!(super::parse_id_list(Some("".into())).is_empty());
    }

    #[test]
    fn comma_separated_value_is_not_treated_as_one_string() {
        // Regression for a configuration that took registration down: the old
        // parser lower-cased the whole value and compared it whole, so
        // "<64 hex>,<64 hex>" became one 129-char string that matched no
        // rpIdHash at all. On the fail-closed gate path that refuses every
        // attestation — and the deployment runbook instructed exactly this.
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let parsed = parse_app_attest_app_ids(Some(&format!("{a},{b}")));
        assert_eq!(parsed, vec![a.clone(), b.clone()]);
        assert!(
            parsed.iter().all(|e| e.len() == 64),
            "each entry must be one hash, never the joined string"
        );
    }

    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http::StatusCode;
    use tower::ServiceExt;

    // Helper function to create test app
    fn create_test_app() -> Router {
        Router::new().route("/oauth/:client/:provider", get(handle_oauth_callback))
    }

    #[test]
    fn alt_svc_header_advertises_h3_on_port() {
        assert_eq!(
            alt_svc_header_value(443).to_str().unwrap(),
            "h3=\":443\"; ma=86400"
        );
        assert_eq!(
            alt_svc_header_value(8443).to_str().unwrap(),
            "h3=\":8443\"; ma=86400"
        );
    }

    /// An HTTP/2 request whose headers total 112 KiB is served; one past the
    /// 128 KiB limit is not (hyper's default would refuse both).
    #[tokio::test]
    async fn http2_accepts_header_lists_up_to_128_kib() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/health", get(|| async { "ok" }));
        tokio::spawn(serve_tcp(
            listener,
            app,
            None,
            edge::ConnectionLimits::new(16, 16),
        ));

        let status = |header_bytes: usize| async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (client, conn) = h2::client::handshake(tcp).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let request = http::Request::get(format!("http://{addr}/health"))
                .header("x-auth-token", "a".repeat(header_bytes))
                .body(())
                .unwrap();
            let mut client = client.ready().await.ok()?;
            let (response, _) = client.send_request(request, true).ok()?;
            Some(response.await.ok()?.status())
        };
        assert_eq!(status(112 * 1024).await, Some(StatusCode::OK));
        assert_ne!(status(129 * 1024).await, Some(StatusCode::OK));
    }

    /// A client that sends nothing, or stops inside its first line (which
    /// may still become HTTP/2's preface), is closed at the header deadline.
    /// hyper-util before 0.1.22 waited for ever to learn the protocol.
    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_is_closed_at_the_header_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for first in ["", "GET / HT", "PRI * HT"] {
            let (mut client, server) = tokio::io::duplex(1024);
            let started = tokio::time::Instant::now();
            tokio::spawn(serve_connection(
                server,
                ([127, 0, 0, 1], 1).into(),
                Router::new(),
                std::time::Duration::from_secs(86_400),
            ));
            client.write_all(first.as_bytes()).await.unwrap();
            let _ = client.read_to_end(&mut Vec::new()).await;
            let held = started.elapsed();
            assert!(
                held >= edge::HEADER_READ_TIMEOUT
                    && held <= edge::HEADER_READ_TIMEOUT + std::time::Duration::from_secs(1),
                "{first:?}: {held:?}"
            );
        }
    }

    /// An HTTP/2 connection that answers every ping but sends no request is
    /// closed after the idle limit, counted from its last request; one in
    /// the middle of a request is not.
    #[tokio::test(start_paused = true)]
    async fn an_unused_http2_connection_is_closed() {
        let idle = edge::CONNECTION_IDLE_TIMEOUT;
        let slow = idle / 2 * 3;
        let app = Router::new().route(
            "/slow",
            get(move || async move {
                tokio::time::sleep(slow).await;
                "ok"
            }),
        );
        let (client, server) = tokio::io::duplex(64 * 1024);
        let peer = ([127, 0, 0, 1], 1).into();
        tokio::spawn(serve_connection(server, peer, app, idle));
        let (mut requests, connection) = h2::client::handshake(client).await.unwrap();
        // Driving the connection answers the server's pings.
        let ended = tokio::spawn(async move {
            let _ = connection.await;
            tokio::time::Instant::now()
        });
        let request = http::Request::get("http://t/slow").body(()).unwrap();
        let (response, _) = requests.send_request(request, true).unwrap();
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);
        let answered = tokio::time::Instant::now();

        let ended = ended.await.unwrap().duration_since(answered);
        assert!(
            ended >= idle - std::time::Duration::from_secs(1)
                && ended <= idle * 2 + std::time::Duration::from_secs(1),
            "closed {ended:?} after the last request"
        );
    }

    /// Send one HTTP/1.1 request on a fresh connection and read the reply
    /// to the end (empty when the server drops the connection).
    async fn http1_exchange(stream: &mut tokio::net::TcpStream, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let request = format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        if stream.write_all(request.as_bytes()).await.is_err() {
            return String::new();
        }
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply).await;
        String::from_utf8_lossy(&reply).into_owned()
    }

    /// The listener records each request's peer for the rate limits.
    #[tokio::test]
    async fn the_tcp_listener_records_each_requests_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/peer",
            get(
                |ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>| async move {
                    peer.ip().to_string()
                },
            ),
        );
        tokio::spawn(serve_tcp(
            listener,
            app,
            None,
            edge::ConnectionLimits::new(16, 16),
        ));
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let reply = http1_exchange(&mut stream, "/peer").await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(reply.ends_with("127.0.0.1"), "{reply}");
    }

    /// A peer that holds its share of connections has the next one closed
    /// unanswered; its open one, and other peers, are served.
    #[tokio::test]
    async fn a_connection_past_the_peers_share_is_closed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/health", get(|| async { "ok" }));
        tokio::spawn(serve_tcp(
            listener,
            app,
            None,
            edge::ConnectionLimits::new(16, 1),
        ));
        let mut held = tokio::net::TcpStream::connect(addr).await.unwrap();
        // Let the server admit the held connection before the second one.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut refused = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert_eq!(http1_exchange(&mut refused, "/health").await, "");
        let reply = http1_exchange(&mut held, "/health").await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }

    /// Over HTTP/3, a request carries its peer (so the rate limits apply)
    /// and the response has the edge headers.
    #[cfg(feature = "http3")]
    #[tokio::test]
    async fn http3_requests_carry_their_peer_and_the_edge_headers() {
        use bytes::Buf;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let limit = axum::middleware::from_fn_with_state(
            edge::PeerRateLimiter::new(
                "test",
                edge::RateLimit {
                    burst: 1,
                    refill: std::time::Duration::from_secs(60),
                },
            ),
            edge::limit_peer,
        );
        let app = Router::new()
            .route("/health", get(|| async { "ok" }))
            .route(
                "/peer",
                get(
                    |ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>| async move {
                        peer.ip().to_string()
                    },
                )
                .layer(limit),
            )
            .layer(axum::middleware::from_fn_with_state(
                true,
                edge::response_headers,
            ));
        let server_cert = cert.clone();
        tokio::spawn(async move {
            serve_h3(socket, app, vec![server_cert], key).await.unwrap();
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        )));
        let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut replies = Vec::new();
        for _ in 0..2 {
            let request = http::Request::get("https://localhost/peer")
                .body(())
                .unwrap();
            let mut stream = send_request.send_request(request).await.unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            replies.push((response, String::from_utf8(body).unwrap()));
        }
        let (first, body) = &replies[0];
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(body, "127.0.0.1");
        assert_eq!(first.headers()["x-content-type-options"], "nosniff");
        assert_eq!(
            first.headers()["strict-transport-security"],
            "max-age=31536000"
        );
        let (second, body) = &replies[1];
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(body.contains("rate_limited"), "{body}");

        // The request header cap matches HTTP/2's (#135, #208): 112 KiB is
        // served, past 128 KiB is not.
        for (header_bytes, served) in [(112 * 1024, true), (129 * 1024, false)] {
            let request = http::Request::get("https://localhost/health")
                .header("x-auth-token", "a".repeat(header_bytes))
                .body(())
                .unwrap();
            let status = async {
                let mut stream = send_request.send_request(request).await.ok()?;
                stream.finish().await.ok()?;
                Some(stream.recv_response().await.ok()?.status())
            }
            .await;
            assert_eq!(
                status == Some(StatusCode::OK),
                served,
                "{header_bytes}: {status:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_valid_oauth_providers() {
        let app = create_test_app();
        let providers = vec!["patreon", "twitch", "discord", "reddit"];
        let clients = vec!["arkavo", "arkavocreator"];

        for client in clients {
            for provider in providers.clone() {
                let code = "test_auth_code_123";
                let uri = format!("/oauth/{}/{}?code={}", client, provider, code);
                let response = app
                    .clone()
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();

                assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
                let location = response
                    .headers()
                    .get("location")
                    .unwrap()
                    .to_str()
                    .unwrap();
                assert_eq!(
                    location,
                    format!("{}://oauth/{}?code=test_auth_code_123", client, provider)
                );
            }
        }
    }

    #[tokio::test]
    async fn test_invalid_oauth_provider() {
        let app = create_test_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/oauth/arkavo/invalid_provider?code=123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(location, "arkavo://oauth/error?error=invalid_provider");
    }

    #[tokio::test]
    async fn test_missing_code() {
        let app = create_test_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/oauth/arkavo/patreon")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(location, "arkavo://oauth/patreon?error=no_code");
    }

    #[tokio::test]
    async fn test_provider_case_insensitivity() {
        let app = create_test_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/oauth/arkavo/PATREON?code=123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(location, "arkavo://oauth/patreon?code=123");
    }

    #[tokio::test]
    async fn test_error_parameter_handling() {
        let app = create_test_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/oauth/arkavo/patreon?error=access_denied")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(location, "arkavo://oauth/patreon?error=access_denied");
    }

    async fn bounce(uri: &str) -> String {
        let response = create_test_app()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    }

    /// #129: the provider's `state` reaches the app on every redirect, so the
    /// app can refuse a callback it did not start before posting the code.
    #[tokio::test]
    async fn bounce_forwards_state() {
        assert_eq!(
            bounce("/oauth/arkavocreator/patreon?code=X&state=S-1_a").await,
            "arkavocreator://oauth/patreon?code=X&state=S-1_a"
        );
        assert_eq!(
            bounce("/oauth/arkavocreator/patreon?state=S&code=X").await,
            "arkavocreator://oauth/patreon?code=X&state=S"
        );
        assert_eq!(
            bounce("/oauth/arkavo/patreon?error=access_denied&state=S").await,
            "arkavo://oauth/patreon?error=access_denied&state=S"
        );
        assert_eq!(
            bounce("/oauth/arkavo/patreon?state=S").await,
            "arkavo://oauth/patreon?error=no_code&state=S"
        );
    }

    /// A malformed `state` is refused and never echoed into the redirect.
    #[tokio::test]
    async fn bounce_refuses_a_malformed_state_without_echoing_it() {
        for state in ["", "a%26code%3DY", "%3Cx%3E", "%C3%A9t%C3%A9"] {
            assert_eq!(
                bounce(&format!(
                    "/oauth/arkavocreator/patreon?code=X&state={state}"
                ))
                .await,
                "arkavocreator://oauth/patreon?error=invalid_state",
                "state {state:?}"
            );
        }
        let long = "a".repeat(101);
        assert_eq!(
            bounce(&format!("/oauth/arkavo/patreon?code=X&state={long}")).await,
            "arkavo://oauth/patreon?error=invalid_state"
        );
    }

    /// Non-ASCII in `code` or `error` is dropped, never put in `Location`.
    #[tokio::test]
    async fn bounce_keeps_the_redirect_ascii() {
        assert_eq!(
            bounce("/oauth/arkavo/patreon?code=a%C3%A9b").await,
            "arkavo://oauth/patreon?code=ab"
        );
        assert_eq!(
            bounce("/oauth/arkavo/patreon?error=den%C3%AFed").await,
            "arkavo://oauth/patreon?error=dened"
        );
    }

    #[test]
    fn test_provider_from_str() {
        assert!(matches!(
            OAuthProvider::from_str("patreon"),
            Ok(OAuthProvider::Patreon)
        ));
        assert!(matches!(
            OAuthProvider::from_str("PATREON"),
            Ok(OAuthProvider::Patreon)
        ));
        assert!(matches!(
            OAuthProvider::from_str(" patreon "),
            Ok(OAuthProvider::Patreon)
        ));
        assert!(OAuthProvider::from_str("unknown").is_err());
    }

    #[test]
    fn test_sanitize_code() {
        assert_eq!(sanitize_code("abc123"), "abc123");
        assert_eq!(sanitize_code("abc<script>123"), "abcscript123");
        assert_eq!(sanitize_code("abc-123_456"), "abc-123_456");

        // Test length limit
        let long_code = "a".repeat(2000);
        assert_eq!(sanitize_code(&long_code).len(), 1024);
    }

    #[test]
    fn test_sanitize_error() {
        assert_eq!(sanitize_error("access_denied"), "access_denied");
        assert_eq!(sanitize_error("error<script>"), "errorscript");

        // Test length limit
        let long_error = "e".repeat(200);
        assert_eq!(sanitize_error(&long_error).len(), 100);
    }

    #[test]
    fn test_validate_oauth_state() {
        assert!(validate_oauth_state("valid_state_123"));
        assert!(!validate_oauth_state(""));
        assert!(!validate_oauth_state("invalid<script>state"));
        assert!(!validate_oauth_state(&"a".repeat(101)));
        assert!(!validate_oauth_state("\u{e9}t\u{e9}"));
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use sha2::{Digest, Sha256};

    /// The value of the top-level text key `key` in the payload of an
    /// `X-Auth-Token` CWT, read from the raw CBOR as a client would, without
    /// the server's claim decoder.
    pub(crate) fn raw_claim(header_token: &str, key: &str) -> Option<ciborium::value::Value> {
        use ciborium::value::Value;
        let bytes = cwt::decode_from_header(header_token).expect("base64url");
        let mut v: Value = ciborium::de::from_reader(bytes.as_slice()).expect("CBOR");
        // CWT tag 61, then COSE_Sign1 tag 18 (or an untagged array).
        while let Value::Tag(_, inner) = v {
            v = *inner;
        }
        let Value::Array(parts) = v else {
            panic!("not a COSE_Sign1");
        };
        let Some(Value::Bytes(payload)) = parts.get(2) else {
            panic!("no payload");
        };
        let Value::Map(entries) =
            ciborium::de::from_reader::<Value, _>(payload.as_slice()).expect("payload CBOR")
        else {
            panic!("the payload is not a map");
        };
        entries.into_iter().find_map(|(k, v)| match k {
            Value::Text(t) if t == key => Some(v),
            _ => None,
        })
    }

    /// A passkey auth CWT for `user` whose assertion happened `age` seconds ago.
    pub(crate) fn auth_cwt_aged(app_state: &AppState, user: uuid::Uuid, age: i64) -> String {
        let hours = crate::constants::AUTH_TOKEN_HOURS;
        let mut claims =
            crate::cwt::ArkavoClaims::auth(&app_state.issuer, &user.to_string(), hours, None)
                .with_idp("webauthn");
        claims.iat = chrono::Utc::now().timestamp() - age;
        claims.exp = claims.iat + hours * 3600;
        crate::cwt::encode_for_header(
            &crate::cwt::mint(&claims, &app_state.cwt_signing_key, &app_state.cwt_kid).unwrap(),
        )
    }

    /// A registration CWT for `user` minted `age` seconds ago.
    pub(crate) fn registration_cwt_aged(
        app_state: &AppState,
        user: uuid::Uuid,
        age: i64,
    ) -> String {
        let mut claims = crate::cwt::ArkavoClaims::registration(
            &app_state.issuer,
            &user.to_string(),
            crate::constants::REGISTRATION_TOKEN_WEEKS,
        )
        .with_idp("webauthn");
        let lifetime = claims.exp - claims.iat;
        claims.iat = chrono::Utc::now().timestamp() - age;
        claims.exp = claims.iat + lifetime;
        crate::cwt::encode_for_header(
            &crate::cwt::mint(&claims, &app_state.cwt_signing_key, &app_state.cwt_kid).unwrap(),
        )
    }

    /// A passkey-auth-shaped CWT for `user`, minted now, that lives `lifetime`
    /// seconds.
    pub(crate) fn auth_cwt_lasting(
        app_state: &AppState,
        user: uuid::Uuid,
        lifetime: i64,
    ) -> String {
        let mut claims =
            crate::cwt::ArkavoClaims::auth(&app_state.issuer, &user.to_string(), 1, None)
                .with_idp("webauthn");
        claims.exp = claims.iat + lifetime;
        crate::cwt::encode_for_header(
            &crate::cwt::mint(&claims, &app_state.cwt_signing_key, &app_state.cwt_kid).unwrap(),
        )
    }

    /// Build an AppState suitable for unit tests. Uses a fixed scalar
    /// so signatures are reproducible. Requires AWS env vars to be set
    /// (fake values are fine) before calling, as DynamoDBStore::new is async.
    pub async fn build_test_app_state() -> AppState {
        let db_store = Arc::new(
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
        );
        build_test_app_state_with_store(db_store)
    }

    /// As [`build_test_app_state`], over a caller-supplied store — normally
    /// `crate::db::tests::local_store()`, for tests that need real writes.
    pub fn build_test_app_state_with_store(db_store: Arc<crate::db::DynamoDBStore>) -> AppState {
        use base64::Engine;
        use p256::pkcs8::EncodePrivateKey;

        // Use a fixed [0x42u8; 32] scalar so test signatures are stable.
        let secret = p256::SecretKey::from_slice(&[0x42u8; 32]).unwrap();

        // SigningKey for attestation envelope.
        let signing_key: ecdsa::SigningKey<p256::NistP256> = (&secret).into();

        // JWT EncodingKey from the PKCS8 DER form.
        let pkcs8_der = secret.to_pkcs8_der().expect("encode pkcs8");
        let encoding_key = jsonwebtoken::EncodingKey::from_ec_der(pkcs8_der.as_bytes());

        // Decoding key — use a placeholder (tests using JWT decoding should use their own key).
        let decoding_key = jsonwebtoken::DecodingKey::from_secret(&[]);

        // CWT keys (same scalar).
        let cwt_signing_key: p256::ecdsa::SigningKey = (&secret).into();
        let cwt_verifying_key = *cwt_signing_key.verifying_key();

        // CWT kid: RFC 7638 thumbprint (raw 32 bytes).
        let cwt_kid: Vec<u8> = {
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

        let webauthn = Arc::new(
            webauthn_rs::WebauthnBuilder::new(
                "identity.arkavo.net",
                &url::Url::parse("https://identity.arkavo.net").unwrap(),
            )
            .unwrap()
            .build()
            .unwrap(),
        );

        AppState {
            webauthn,
            db_store,
            signing_key: Some(Arc::new(signing_key)),
            encoding_key: Arc::new(encoding_key),
            decoding_key: Arc::new(decoding_key),
            token_signers: Arc::new(authnz_rs::token_signer::TokenSigners::es256(
                Arc::new(cwt_signing_key.clone()),
                cwt_kid.clone(),
            )),
            cwt_signing_key: Arc::new(cwt_signing_key),
            cwt_keys: Arc::new(keys::KeySet::new(cwt_verifying_key, cwt_kid.clone())),
            cwt_kid: Arc::new(cwt_kid),
            issuer: Arc::new(crate::constants::DEFAULT_OIDC_ISSUER.to_string()),
            platform_audience: Arc::new(None),
            webvh_sign_key: Arc::new(None),
            agent_tokens: Arc::new(agent::AgentTokenConfig {
                audiences: vec!["https://platform.arkavo.net".into()],
                authorized_actors: vec!["https://kg.arkavo.net".into()],
                minutes: 15,
            }),
            admin_client_ids: Arc::new(vec!["it".into()]),
            entity_client_ids: Arc::new(vec!["entity-reader".into()]),
            agent_delegate_client_ids: Arc::new(vec!["arkavo-edge".into()]),
            agent_status_client_ids: Arc::new(vec!["platform-status".into()]),
            moderation_client_ids: Arc::new(vec!["moderation".into()]),
            moderator_admin_client_ids: Arc::new(vec!["moderator-admin".into()]),
            publishing_approval_client_ids: Arc::new(vec!["publishing-approver".into()]),
            publisher: Arc::new(None),
            app_store: Arc::new(None),
            market: Arc::new(None),
            game: Arc::default(),
            activity: Arc::default(),
            owner_kas_mints: Arc::default(),
            apple_unlinks: Arc::new(crate::edge::AccountLimiter::new(
                crate::constants::APPLE_UNLINKS_PER_MINUTE,
            )),
            patreon_links: Arc::new(crate::edge::AccountLimiter::new(
                crate::constants::PATREON_LINKS_PER_MINUTE,
            )),
            refresh_sessions: Arc::new(crate::edge::AccountLimiter::per_hour(
                crate::constants::REFRESH_SESSIONS_PER_HOUR,
            )),
            approval_grants: Arc::new(crate::edge::AccountLimiter::per_hour(
                crate::constants::APPROVALS_PER_ACCOUNT_PER_HOUR,
            )),
            owner_kas_relay_client_ids: Arc::new(vec!["owner-kas-relay".into()]),
            activity_owner_client_ids: Arc::new(vec!["activity-kas".into()]),
            device_key_client_ids: Arc::new(vec!["arks".into()]),
            moderator_push_client_ids: Arc::new(vec!["owner-kas-relay".into()]),
            device_key_lookups: Arc::default(),
            app_attest_key_policy: app_attest_policy::Mode::Log,
            agent_owner_proof: agent_owner::Mode::Log,
            appraisal: crate::agent_state::AppraisalConfig::default(),
            app_attest_app_id: Arc::new(Vec::new()),
            ephemeral_store: crate::ephemeral::EphemeralStore::local_only(),
            geo_ip: Arc::new(None),
            facts_sealer: Arc::new(None),
            reserved_names: Arc::new(Default::default()),
        }
    }

    /// How the canary's key behaves in [`with_canary`].
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum Canary {
        /// An in-process ML-DSA-87 key in KMS's place, published.
        Up,
        /// Published, but every signature fails (KMS down or refusing).
        Down,
        /// Never read (KMS unreachable at startup), so not published.
        Unread,
    }

    struct DownKey(authnz_rs::token_signer::LocalCanaryKey);

    impl authnz_rs::signer::AsyncCoseSigner for DownKey {
        fn algorithm(&self) -> coset::iana::Algorithm {
            coset::iana::Algorithm::ML_DSA_87
        }

        fn sign<'a>(&'a self, _: &'a [u8]) -> authnz_rs::signer::SignFuture<'a> {
            Box::pin(async { Err(authnz_rs::signer::SignError::Unavailable) })
        }
    }

    impl authnz_rs::token_signer::CanaryKey for DownKey {
        fn kid(&self) -> &[u8] {
            authnz_rs::token_signer::CanaryKey::kid(&self.0)
        }

        fn public_key(&self) -> &[u8] {
            authnz_rs::token_signer::CanaryKey::public_key(&self.0)
        }

        fn self_test(&self) -> authnz_rs::token_signer::SelfTestFuture<'_> {
            Box::pin(async { Err(authnz_rs::signer::SignError::Unavailable) })
        }
    }

    /// `state` with the ML-DSA-87 canary on for `accounts` and `clients`,
    /// and the canary key's `kid`. Its key is published in `cwt_keys`
    /// unless `Unread`.
    pub(crate) fn with_canary(
        mut state: AppState,
        accounts: &[uuid::Uuid],
        clients: &[&str],
        canary: Canary,
    ) -> (AppState, Vec<u8>) {
        use authnz_rs::token_signer::{CanaryKey, LocalCanaryKey, TokenSigners};
        let local = LocalCanaryKey::generate();
        let kid = local.kid().to_vec();
        let key: Option<Arc<dyn CanaryKey>> = match canary {
            Canary::Up => Some(Arc::new(local)),
            Canary::Down => Some(Arc::new(DownKey(local))),
            Canary::Unread => None,
        };
        if let Some(k) = &key {
            let mut set = (*state.cwt_keys).clone();
            set.add_verify_only_key(
                keys::VerifyKey::ml_dsa_87(k.public_key().to_vec()).unwrap(),
                kid.clone(),
            )
            .unwrap();
            state.cwt_keys = Arc::new(set);
        }
        state.token_signers = Arc::new(TokenSigners::with_canary(
            state.cwt_signing_key.clone(),
            state.cwt_kid.to_vec(),
            key,
            accounts.iter().copied().collect(),
            clients.iter().map(|c| c.to_string()).collect(),
        ));
        (state, kid)
    }

    /// The protected header's `alg` and `kid` of a token as a header carries
    /// it (unpadded base64url): a CWT (tag 61) or a tagged COSE_Sign1.
    pub(crate) fn alg_and_kid(token: &str) -> (Option<coset::Algorithm>, Vec<u8>) {
        use coset::{CborSerializable, TaggedCborSerializable};
        let raw = crate::cwt::decode_from_header(token).expect("base64url");
        let inner = crate::cwt::strip_cwt_tag(&raw).unwrap_or(&raw);
        let sign1 = coset::CoseSign1::from_tagged_slice(inner)
            .or_else(|_| coset::CoseSign1::from_slice(inner))
            .expect("a COSE_Sign1");
        (sign1.protected.header.alg, sign1.protected.header.key_id)
    }

    pub(crate) const ML_DSA_87: Option<coset::Algorithm> = Some(coset::Algorithm::Assigned(
        coset::iana::Algorithm::ML_DSA_87,
    ));
    pub(crate) const ES256: Option<coset::Algorithm> =
        Some(coset::Algorithm::Assigned(coset::iana::Algorithm::ES256));
}
