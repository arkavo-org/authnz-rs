//! The registration gate, end to end (Task 7).
//!
//! A software WebAuthn authenticator is exactly the attacker's tool: it
//! produces a ceremony indistinguishable from a real one without any hardware.
//! The gate must refuse it on the grounds that it **never attested**, not on
//! the grounds that its passkey looked wrong — nothing downstream can tell a
//! synthetic passkey from a real one.
//!
//! Two layers. The start-side tests check the refusals; since #193 the name
//! is decided before the ticket, so they read a store too. The ceremony
//! tests at the bottom drive a real
//! software authenticator (`webauthn-authenticator-rs` `SoftPasskey`) through
//! `GET /register/:username` and `POST /register` against DynamoDB Local, and
//! cover what only the finish side does — the ticket re-check, the budget
//! charge, consuming the ticket, and refusing a replay. They skip unless
//! `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set, as CI's `test` job sets it.
//!
//! These live in the binary target rather than `tests/registration_gate.rs`
//! because `AppState` is bin-local (see the note at the top of `src/lib.rs`).
//! Moving it into the library to satisfy a test layout would drag `db`,
//! `patreon` and `device_check` along with it.

use crate::AppState;
use crate::device_check::{RegistrationTicket, store_registration_ticket};
use axum::body::Body;
use axum::extract::Query;
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Router};
use std::sync::Arc;
use tower::ServiceExt;
use tower_sessions::{MemoryStore, SessionManagerLayer};

/// The registration surface, wired exactly as `main()` wires it.
async fn gate_router() -> Router {
    unsafe {
        std::env::set_var("AWS_REGION", "us-east-1");
        std::env::set_var("AWS_ACCESS_KEY_ID", "fake_access_key");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake_secret_key");
    }
    let app_state: AppState = crate::test_helpers::build_test_app_state().await;

    // POST /register is left out: it needs a live DynamoDB. See
    // `ceremony_router` for the finish side.
    Router::new()
        .route("/register/:username", get(crate::authn::start_register))
        .route(
            "/device-check/register-challenge",
            get(crate::device_check::register_challenge),
        )
        // Test-only: stands in for a successful attestation, which needs
        // hardware. It writes the same ticket `register_attest` writes, into
        // the same session key, so `start_register` cannot tell the
        // difference — which is the point.
        .route("/test-only/seed-ticket", get(seed_ticket))
        .layer(Extension(app_state))
        .layer(SessionManagerLayer::new(MemoryStore::default()))
}

#[derive(serde::Deserialize)]
struct SeedParams {
    key_id: Option<String>,
    /// Seconds from now; negative seeds an already-expired ticket.
    expires_in: Option<i64>,
    /// Whether the ticket carries the attested key, as tickets do since #195.
    #[serde(default)]
    bound: bool,
}

/// The app and key a bound seeded ticket names.
pub(super) const SEEDED_APP_ID: &str =
    "5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed";
pub(super) const SEEDED_PUBLIC_KEY: &[u8] = b"seeded-public-key";

/// Writes a [`RegistrationTicket`] into the caller's session — live and for
/// `attested-key` unless the query says otherwise.
async fn seed_ticket(
    Extension(app_state): Extension<AppState>,
    session: tower_sessions::Session,
    Query(params): Query<SeedParams>,
) -> StatusCode {
    let now = chrono::Utc::now().timestamp();
    let ticket = RegistrationTicket {
        key_id: params.key_id.unwrap_or_else(|| "attested-key".into()),
        issued_at: now,
        expires_at: now + params.expires_in.unwrap_or(300),
        binding: params.bound.then(|| crate::device_check::TicketBinding {
            public_key: SEEDED_PUBLIC_KEY.to_vec(),
            app_id: SEEDED_APP_ID.into(),
            app_env: crate::device_check::AppEnv::Production,
            key_policy_verified: false,
            validation_category: None,
        }),
    };
    store_registration_ticket(&app_state, &session, &ticket)
        .await
        .unwrap();
    StatusCode::OK
}

/// The `Set-Cookie` value a response establishes, reduced to a `Cookie` header.
fn session_cookie(response: &axum::response::Response) -> String {
    response
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .expect("a session must be established")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

fn register_uri(username: &str) -> String {
    format!("/register/{username}?handle={username}.arkavo.social&did=did:key:z6MkTest")
}

/// The 403 body's `error` code, and the whole body.
async fn refusal_code(response: axum::response::Response) -> (StatusCode, String, String) {
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&body).to_string();
    let code = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_owned))
        .unwrap_or_default();
    (status, code, text)
}

#[tokio::test]
async fn registration_without_a_ticket_is_refused() {
    let Some(store) = crate::db::tests::local_store() else {
        return;
    };
    let app = ceremony_router(Arc::new(store));
    let name = format!("gate-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);

    let response = app
        .oneshot(
            Request::builder()
                .uri(register_uri(&name))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let (status, code, text) = refusal_code(response).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an unattested caller must be refused before the ceremony begins"
    );
    assert_eq!(code, "ticket_missing");
    // No WebAuthn credential-creation options come back.
    assert!(
        !text.contains("publicKey"),
        "no WebAuthn challenge may leak to an unattested caller: {text}"
    );
}

/// #193 reverses the ticket-first rule: a name a live account holds answers
/// 409 before the ticket, so a taken name costs no attestation. Without a
/// token only; a token is still a claim to be the account (401).
#[tokio::test]
async fn a_held_name_answers_409_before_the_ticket() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    c.register().await;

    // Another client: no cookie, so no ticket, and no token.
    let response = c.app.clone().oneshot(
        Request::builder()
            .uri(register_uri(&c.username))
            .body(Body::empty())
            .unwrap(),
    );
    let (status, _, text) = refusal_code(response.await.unwrap()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(text, "Username is not available");

    let available = c.availability(&c.username).await;
    assert_eq!(
        available,
        serde_json::json!({ "available": false, "reason": "taken" })
    );
}

#[tokio::test]
async fn availability_answers_without_a_ticket() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    assert_eq!(
        c.availability(&c.username).await,
        serde_json::json!({ "available": true })
    );
    assert_eq!(
        c.availability("Not-Valid").await,
        serde_json::json!({ "available": false, "reason": "invalid" })
    );
    assert_eq!(
        c.availability("apple-000123").await,
        serde_json::json!({ "available": false, "reason": "reserved" })
    );
    let handle = crate::db::handle_for_new_account(&c.username);
    let other = uuid::Uuid::new_v4();
    c.store
        .claim_handle_row(&handle, &other, "did:key:z6Mkother")
        .await
        .unwrap();
    c.store
        .retire_handle_if_owned(&handle, &other, 1)
        .await
        .unwrap();
    assert_eq!(
        c.availability(&c.username).await,
        serde_json::json!({ "available": false, "reason": "retired" })
    );
}

/// Names the operator reserves answer `reserved` from the name check and
/// 403 "Username is reserved" from the start, before the ticket; an account
/// that already holds such a name keeps it (owner decision 2026-12-08).
#[tokio::test]
async fn operator_reserved_names_are_refused_but_held_names_are_kept() {
    // An account registered before the reservation.
    let Some(before) = Ceremony::begin().await else {
        return;
    };
    before.register().await;

    let reserved =
        crate::reserved_names::ReservedNames::parse(Some("gate,support"), Some("arkavo")).unwrap();
    let Some(c) = Ceremony::begin_with(|s| s.reserved_names = Arc::new(reserved)).await else {
        return;
    };
    let refused = json_reserved();
    for name in ["support", "team-support", "arkav0-fan", c.username.as_str()] {
        assert_eq!(c.availability(name).await, refused, "{name}");
        let (status, _, text) = refusal_code(c.get(&register_uri(name)).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}");
        assert_eq!(text, "Username is reserved", "{name}");
    }
    assert_eq!(
        c.availability("supportive-sam").await,
        serde_json::json!({ "available": true })
    );

    // `before.username` is `gate-…`, now reserved, but its account keeps it:
    // taken, and a start without the account's token is the usual 409.
    assert_eq!(
        c.availability(&before.username).await,
        serde_json::json!({ "available": false, "reason": "taken" })
    );
    let response = c.app.clone().oneshot(
        Request::builder()
            .uri(register_uri(&before.username))
            .body(Body::empty())
            .unwrap(),
    );
    let (status, _, text) = refusal_code(response.await.unwrap()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(text, "Username is not available");
}

fn json_reserved() -> serde_json::Value {
    serde_json::json!({ "available": false, "reason": "reserved" })
}

#[tokio::test]
async fn a_lapsed_ticket_is_ticket_expired() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    c.seed(-1).await;
    let (status, code, _) = refusal_code(c.get(&register_uri(&c.username)).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code, "ticket_expired");
}

#[tokio::test]
async fn the_preflight_challenge_itself_needs_no_attestation() {
    // The way in must stay open, or the gate is a lockout rather than a gate.
    let app = gate_router().await;
    let response = app
        .oneshot(
            Request::builder()
                .uri("/device-check/register-challenge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// The finish side, driven by a real software authenticator
// ---------------------------------------------------------------------------

use crate::db::DynamoDBStore;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RegisterPublicKeyCredential};

/// The whole registration surface, including `POST /register`, over a real
/// store, plus the sign-in routes so a registered session can sign in.
pub(super) fn ceremony_router(store: Arc<DynamoDBStore>) -> Router {
    ceremony_router_with(
        crate::test_helpers::build_test_app_state_with_store(store),
        MemoryStore::default(),
    )
}

/// [`ceremony_router`] over `app_state`, which the test keeps to reach the
/// same ephemeral store, and `sessions`, so a second router can serve the
/// same session.
fn ceremony_router_with(app_state: crate::AppState, sessions: MemoryStore) -> Router {
    // Patreon disabled: `materialize_for_user` returns before touching Redis,
    // so the unreachable client below is never dialled.
    let redis =
        fred::clients::RedisClient::new(fred::types::RedisConfig::default(), None, None, None);
    let patreon = crate::patreon::PatreonState::new(None, None, redis);
    Router::new()
        .route("/register/:username", get(crate::authn::start_register))
        .route("/register", post(crate::authn::finish_register))
        .route(
            "/register/available/:username",
            get(crate::authn::username_availability),
        )
        .route(
            "/device-check/challenge/:username",
            get(crate::device_check::generate_challenge),
        )
        .route(
            "/authenticate",
            get(crate::authn::start_authentication).post(crate::authn::finish_authentication),
        )
        .route("/test-only/seed-ticket", get(seed_ticket))
        .layer(Extension(app_state))
        .layer(Extension(patreon))
        .layer(SessionManagerLayer::new(sessions))
}

/// One client session: a fresh username and a fresh attested `key_id`, so
/// runs never collide in a DynamoDB Local that outlives them.
pub(super) struct Ceremony {
    app: Router,
    pub(super) store: Arc<DynamoDBStore>,
    /// The router's state: its ephemeral store holds the ceremonies.
    pub(super) state: crate::AppState,
    /// The router's session store.
    sessions: MemoryStore,
    cookie: String,
    pub(super) username: String,
    key_id: String,
}

impl Ceremony {
    /// A session holding a live ticket, or `None` without DynamoDB Local.
    pub(super) async fn begin() -> Option<Self> {
        Self::begin_with(|_| {}).await
    }

    /// [`Ceremony::begin`] with the router's state changed by `configure`.
    pub(super) async fn begin_with(configure: impl FnOnce(&mut crate::AppState)) -> Option<Self> {
        let store = Arc::new(crate::db::tests::local_store()?);
        let id = uuid::Uuid::new_v4().simple().to_string();
        let mut state = crate::test_helpers::build_test_app_state_with_store(store.clone());
        configure(&mut state);
        let sessions = MemoryStore::default();
        let mut c = Ceremony {
            app: ceremony_router_with(state.clone(), sessions.clone()),
            store,
            state,
            sessions,
            cookie: String::new(),
            username: format!("gate-{}", &id[..12]),
            key_id: format!("gate-test-{id}"),
        };
        let seeded = c.seed(300).await;
        c.cookie = session_cookie(&seeded);
        Some(c)
    }

    /// The same session and store, served from `state` from now on: a
    /// test that needs a setting naming the new account sets it here.
    pub(super) fn with_state(&mut self, state: crate::AppState) {
        self.app = ceremony_router_with(state.clone(), self.sessions.clone());
        self.state = state;
    }

    pub(super) async fn send(
        &self,
        request: axum::http::request::Builder,
        body: Body,
    ) -> axum::response::Response {
        let request = if self.cookie.is_empty() {
            request
        } else {
            request.header("cookie", &self.cookie)
        };
        self.app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    pub(super) async fn get(&self, uri: &str) -> axum::response::Response {
        self.send(Request::builder().uri(uri), Body::empty()).await
    }

    /// (Re)write this session's ticket as one carrying its attested key.
    pub(super) async fn seed_bound(&self) {
        let response = self
            .get(&format!(
                "/test-only/seed-ticket?key_id={}&bound=true",
                self.key_id
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// (Re)write this session's ticket, `expires_in` seconds from now.
    pub(super) async fn seed(&self, expires_in: i64) -> axum::response::Response {
        let response = self
            .get(&format!(
                "/test-only/seed-ticket?key_id={}&expires_in={expires_in}",
                self.key_id
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        response
    }

    /// `GET /register/:username`, which must admit this ticketed session.
    pub(super) async fn options(&self) -> CreationChallengeResponse {
        let response = self.get(&register_uri(&self.username)).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "start_register must admit a ticket"
        );
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&body).expect("start_register returns WebAuthn creation options")
    }

    pub(super) async fn finish(
        &self,
        credential: &RegisterPublicKeyCredential,
    ) -> axum::response::Response {
        self.send(
            Request::builder()
                .method("POST")
                .uri("/register")
                .header("content-type", "application/json"),
            Body::from(serde_json::to_vec(credential).unwrap()),
        )
        .await
    }

    /// `POST /register` on this session, served over `state` instead of the
    /// ceremony's own: the same sessions and ceremonies, another store.
    pub(super) async fn finish_over(
        &self,
        state: crate::AppState,
        credential: &RegisterPublicKeyCredential,
    ) -> axum::response::Response {
        ceremony_router_with(state, self.sessions.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/register")
                    .header("content-type", "application/json")
                    .header("cookie", &self.cookie)
                    .body(Body::from(serde_json::to_vec(credential).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// Another client session on the same server (router, state, sessions),
    /// with a ticket of its own, for the same username.
    pub(super) async fn another_session(&self) -> Ceremony {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let mut other = Ceremony {
            app: self.app.clone(),
            store: self.store.clone(),
            state: self.state.clone(),
            sessions: self.sessions.clone(),
            cookie: String::new(),
            username: self.username.clone(),
            key_id: format!("gate-test-{id}"),
        };
        let seeded = other.seed(300).await;
        other.cookie = session_cookie(&seeded);
        other
    }

    pub(super) async fn credential_count(&self) -> usize {
        self.store
            .get_user_by_name(&self.username)
            .await
            .unwrap()
            .map_or(0, |u| u.credentials.len())
    }

    /// The whole flow: options, a soft passkey, finish. The account token.
    pub(super) async fn register(&self) -> String {
        let response = self
            .finish(&soft_authenticator_signs(self.options().await))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        response.headers()["x-auth-token"]
            .to_str()
            .unwrap()
            .to_string()
    }

    /// `GET /register/available/:username`, from no session.
    pub(super) async fn availability(&self, username: &str) -> serde_json::Value {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/register/available/{username}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// Slots this key has spent; `None` if it was never charged.
    pub(super) async fn registrations(&self) -> Option<u32> {
        self.store
            .get_attest_key_record(&self.key_id)
            .await
            .unwrap()
            .map(|r| r.registrations)
    }
}

/// Answer the creation options with a software passkey — the attacker's tool,
/// and indistinguishable from a real one to everything after the gate.
fn soft_authenticator_signs(options: CreationChallengeResponse) -> RegisterPublicKeyCredential {
    WebauthnAuthenticator::new(SoftPasskey::new(true))
        .do_registration(
            url::Url::parse("https://identity.arkavo.net").unwrap(),
            options,
        )
        .expect("the soft authenticator must produce a registration")
}

#[tokio::test]
async fn a_soft_authenticator_with_a_ticket_registers_and_spends_it() {
    // The gate in the other direction, end to end: a legitimate ceremony must
    // still complete. A soft authenticator stands in for the platform passkey
    // because nothing after the gate can tell them apart.
    let Some(c) = Ceremony::begin().await else {
        return;
    };

    let response = c.finish(&soft_authenticator_signs(c.options().await)).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key("x-auth-token"));
    assert_eq!(c.credential_count().await, 1);
    // The handle is stored, not re-derived from the username later (#132).
    let user = c
        .store
        .get_user_by_name(&c.username)
        .await
        .unwrap()
        .unwrap();
    let row = c.store.raw_credentials_item(&user.user_id).await.unwrap();
    assert_eq!(
        row.get("handle").and_then(|v| v.as_s().ok()),
        Some(&format!("{}.arkavo.social", c.username))
    );
    assert_eq!(
        c.registrations().await,
        Some(1),
        "finish charges exactly one slot"
    );

    // The ticket was consumed: the same session cannot start a second account.
    let again = c.get(&register_uri(&format!("{}-2", c.username))).await;
    assert_eq!(
        again.status(),
        StatusCode::FORBIDDEN,
        "one ticket buys one account"
    );
}

/// A handle is issued once (#132), so a new account whose username's handle
/// has a row of any kind is refused, before `create_user`.
#[tokio::test]
async fn a_username_whose_handle_was_issued_is_refused() {
    for retired in [true, false] {
        let Some(c) = Ceremony::begin().await else {
            return;
        };
        let handle = crate::db::handle_for_new_account(&c.username);
        let other = uuid::Uuid::new_v4();
        if retired {
            c.store
                .claim_handle_row(&handle, &other, "did:key:z6Mkother")
                .await
                .unwrap();
            c.store
                .retire_handle_if_owned(&handle, &other, 1)
                .await
                .unwrap();
        } else {
            c.store
                .put_handle(&handle, "did:webvh:other", &other)
                .await
                .unwrap();
        }

        let response = c.get(&register_uri(&c.username)).await;

        assert_eq!(response.status(), StatusCode::CONFLICT, "retired={retired}");
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], b"Username is not available");
        let row = c.store.get_user_by_name(&c.username).await.unwrap();
        assert!(row.is_none(), "a refused registrant leaves no row");
    }
}

#[tokio::test]
async fn a_ticket_that_expires_mid_ceremony_is_refused_at_finish() {
    // start_register only proves the ceremony *began* under a valid ticket.
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let options = c.options().await;
    c.seed(-1).await;

    let response = c.finish(&soft_authenticator_signs(options)).await;

    let (status, code, _) = refusal_code(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code, "ticket_expired");
    assert_eq!(c.credential_count().await, 0, "no credential may be stored");
    assert_eq!(
        c.registrations().await,
        None,
        "a refused finish is not billed"
    );
}

#[tokio::test]
async fn a_replayed_finish_does_not_mint_a_second_credential() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let credential = soft_authenticator_signs(c.options().await);
    assert_eq!(c.finish(&credential).await.status(), StatusCode::OK);

    let replay = c.finish(&credential).await;

    assert_ne!(replay.status(), StatusCode::OK);
    assert_eq!(c.credential_count().await, 1);
    assert_eq!(c.registrations().await, Some(1), "a replay spends nothing");
}

#[tokio::test]
async fn an_exhausted_budget_refuses_at_finish() {
    // The preflight's budget check is advisory. If a concurrent registration
    // spends the key's last slot between attest and finish, finish must refuse
    // rather than overdraw.
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let options = c.options().await;
    let mut spent = 0;
    while c.store.reserve_attest_registration(&c.key_id).await.is_ok() {
        spent += 1;
        assert!(spent < 100, "the budget never ran out");
    }

    let response = c.finish(&soft_authenticator_signs(options)).await;

    let retry_after = response.headers().get("retry-after").cloned();
    let (status, code, _) = refusal_code(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code, "attest_rate_limited");
    assert!(retry_after.is_some(), "a window refusal says when to retry");
    assert_eq!(c.credential_count().await, 0, "no credential may be stored");
    assert_eq!(
        c.registrations().await,
        Some(spent),
        "no slot beyond the budget"
    );
    // Nothing was charged, so the ticket went back (#193): the session can
    // start again without a new attestation.
    c.options().await;
}

/// #193: a finish that fails before the account is written gives the ticket
/// back, so the retry needs no new attestation (no new device key).
#[tokio::test]
async fn a_lost_handle_race_gives_the_ticket_and_the_slot_back() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let options = c.options().await;
    // Another account takes the handle between start and finish.
    let handle = crate::db::handle_for_new_account(&c.username);
    c.store
        .put_handle(&handle, "did:webvh:other", &uuid::Uuid::new_v4())
        .await
        .unwrap();

    let registration = soft_authenticator_signs(options);
    let response = c.finish(&registration).await;

    let (status, _, text) = refusal_code(response).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(text, "Username is not available");
    assert_eq!(c.credential_count().await, 0);
    // ArkavoKit#109: nothing was written, so a sign-in with the passkey is a 404 at
    // once, not a 503 `registration_pending`.
    assert_eq!(
        crate::authn::registration_mark(&c.state, registration.raw_id.as_ref()).await,
        Ok(None),
        "a refused write removes the pending-registration marker"
    );
    assert_eq!(
        c.registrations().await,
        Some(0),
        "the slot charged for the lost race is released"
    );

    // The same session registers another name with the same ticket.
    let other = Ceremony {
        app: c.app.clone(),
        store: c.store.clone(),
        state: c.state.clone(),
        sessions: c.sessions.clone(),
        cookie: c.cookie.clone(),
        username: format!("{}-b", c.username),
        key_id: c.key_id.clone(),
    };
    other.register().await;
    assert_eq!(other.registrations().await, Some(1));
}

/// ArkavoKit#109: a repeated delivery of the same `POST /register` (a client or
/// transport retry) answers what the first did, never a bare `Corrupt
/// Session` that hides it: 500 `registered` once the first wrote the account,
/// 503 `registration_pending` while it may still write.
#[tokio::test]
async fn a_repeated_register_post_answers_what_the_first_did() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let registration = soft_authenticator_signs(c.options().await);
    assert_eq!(c.finish(&registration).await.status(), StatusCode::OK);

    let (status, code, text) = refusal_code(c.finish(&registration).await).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(code, "registered", "{text}");

    // A second passkey on the same session, whose POST arrives where no
    // ceremony is open (another delivery took it).
    let other = Ceremony {
        app: c.app.clone(),
        store: c.store.clone(),
        state: c.state.clone(),
        sessions: c.sessions.clone(),
        cookie: c.cookie.clone(),
        username: format!("{}-b", c.username),
        key_id: c.key_id.clone(),
    };
    other.seed(300).await;
    let second = soft_authenticator_signs(other.options().await);
    let elsewhere = Ceremony {
        cookie: String::new(),
        ..other
    };
    let (status, _, text) = refusal_code(elsewhere.finish(&second).await).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        text, "Corrupt Session",
        "no marker: nothing of it was written"
    );

    crate::authn::mark_registration_pending(&elsewhere.state, second.raw_id.as_ref())
        .await
        .unwrap();
    let response = elsewhere.finish(&second).await;
    let retry_after: i64 = response.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (crate::authn::REGISTRATION_PENDING_MIN_RETRY_SECONDS
            ..=crate::authn::REGISTRATION_PENDING_MAX_RETRY_SECONDS)
            .contains(&retry_after),
        "Retry-After {retry_after}"
    );
    let (status, code, _) = refusal_code(response).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(code, "registration_pending");
}

/// ArkavoKit#109: an account write that fails without saying whether it landed
/// keeps the passkey's marker and the open-registration mark (a sign-in with
/// it answers 503 until they lapse, never 404) and keeps the ticket spent:
/// the account may exist.
#[tokio::test]
async fn an_ambiguous_account_write_keeps_the_marker_and_the_ticket_spent() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let faulty =
        crate::db::tests::local_store_with_credentials_table("no-such-credentials-table").unwrap();
    let options = c.options().await;
    let user_id = uuid::Uuid::from_slice(options.public_key.user.id.as_ref()).unwrap();
    let registration = soft_authenticator_signs(options);
    let mut state = c.state.clone();
    state.db_store = Arc::new(faulty);

    let response = c.finish_over(state, &registration).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(matches!(
        crate::authn::registration_mark(&c.state, registration.raw_id.as_ref()).await,
        Ok(Some(crate::authn::RegistrationMark::Writing { .. }))
    ));
    assert!(
        matches!(
            crate::authn::registration_open(&c.state, &user_id).await,
            Ok(Some(_))
        ),
        "an ambiguous write keeps the open-registration mark"
    );
    assert_eq!(c.registrations().await, Some(1), "the charge stands");
    let (status, code, text) =
        refusal_code(c.get(&register_uri(&format!("{}-b", c.username))).await).await;
    // The session may still name the taken ticket (`ticket_expired`); either
    // way it admits nothing.
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        code == "ticket_missing" || code == "ticket_expired",
        "{text}"
    );
}

/// ArkavoKit#109: `add_credential_if_empty` is idempotent. An `UpdateItem` has no
/// idempotency token, so an SDK retry of an applied write fails its condition
/// on that write; that must not read as a refusal (401, ticket given back)
/// while the passkey is stored. Another passkey is still refused.
#[tokio::test]
async fn an_initial_credential_written_twice_is_written_once() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let user = c
        .store
        .create_user(&c.username, "did:key:z6MkLegacyEmptyRow")
        .await
        .unwrap();
    let passkey = || {
        let (options, state) = c
            .state
            .webauthn
            .start_passkey_registration(user.user_id, &c.username, &c.username, None)
            .unwrap();
        c.state
            .webauthn
            .finish_passkey_registration(&soft_authenticator_signs(options), &state)
            .unwrap()
    };
    let first = passkey();
    c.store
        .add_credential_if_empty(user.user_id, first.clone())
        .await
        .unwrap();
    c.store
        .add_credential_if_empty(user.user_id, first)
        .await
        .expect("the same credential again is that write, not a refusal");
    assert_eq!(c.credential_count().await, 1);
    assert!(matches!(
        c.store
            .add_credential_if_empty(user.user_id, passkey())
            .await,
        Err(crate::db::DynamoDBError::ConditionalConflict)
    ));
}

#[tokio::test]
async fn a_failed_ceremony_keeps_the_ticket() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let first = c.options().await;
    // A second start replaces the ceremony; an answer to the first fails.
    let _second = c.options().await;
    let response = c.finish(&soft_authenticator_signs(first)).await;
    assert_ne!(response.status(), StatusCode::OK);
    assert_eq!(c.registrations().await, None);

    c.register().await;
    assert_eq!(c.registrations().await, Some(1));
}

/// #193: the DeviceCheck challenge reads the account by the token's `sub`
/// (consistent), not by name through the lagging index, and the path must
/// still name that account.
#[tokio::test]
async fn a_device_check_challenge_reads_the_account_by_the_token() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let registration = c.register().await;
    let user = c
        .store
        .get_user_by_name(&c.username)
        .await
        .unwrap()
        .unwrap();
    let token = crate::test_helpers::auth_cwt_aged(&c.state, user.user_id, 0);
    let challenge = |name: String, token: &str| {
        c.send(
            Request::builder()
                .uri(format!("/device-check/challenge/{name}"))
                .header("x-auth-token", token),
            Body::empty(),
        )
    };

    // The registration CWT (99 years) is not a sign-in.
    let refused = challenge(c.username.clone(), &registration).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

    let named = challenge(c.username.clone(), &token).await;
    assert_eq!(named.status(), StatusCode::OK);
    let other = challenge(format!("{}-x", c.username), &token).await;
    assert_eq!(other.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(other.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"User Not Found");
}

// ---------------------------------------------------------------------------
// The registration key is bound to the new account (#195)
// ---------------------------------------------------------------------------

/// Register `c.username` with a soft passkey: the new account's id.
pub(super) async fn register(c: &Ceremony) -> uuid::Uuid {
    let mut auth = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let registration = auth
        .do_registration(
            url::Url::parse(crate::authentication_tests::ORIGIN).unwrap(),
            c.options().await,
        )
        .expect("the soft authenticator must produce a registration");
    let response = c.finish(&registration).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "registration must succeed"
    );
    c.store
        .get_user_by_name(&c.username)
        .await
        .unwrap()
        .expect("the registered account exists")
        .user_id
}

#[tokio::test]
async fn a_registration_binds_its_attested_key_to_the_new_account() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    c.seed_bound().await;
    let user_id = register(&c).await;
    let binding = c
        .store
        .get_device_binding(&c.key_id)
        .await
        .unwrap()
        .expect("the registration key is bound");
    assert_eq!(binding.user_id, user_id);
    assert_eq!(binding.counter, 0);
    assert_eq!(binding.public_key, SEEDED_PUBLIC_KEY);
    assert_eq!(binding.app_id, SEEDED_APP_ID);
    assert_eq!(
        binding.app_env,
        Some(crate::device_check::AppEnv::Production)
    );
}

#[tokio::test]
async fn a_ticket_from_before_the_binding_creates_an_unbound_account() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    register(&c).await;
    assert!(
        c.store
            .get_device_binding(&c.key_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_registration_key_bound_already_never_refuses_the_registration() {
    let Some(c) = Ceremony::begin().await else {
        return;
    };
    let holder = uuid::Uuid::new_v4();
    let now = chrono::Utc::now().timestamp();
    c.store
        .create_device_binding(&crate::device_check::DeviceBinding {
            device_id: c.key_id.clone(),
            user_id: holder,
            public_key: b"another-key".to_vec(),
            counter: 7,
            app_id: SEEDED_APP_ID.into(),
            app_env: None,
            key_policy_verified: false,
            validation_category: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    c.seed_bound().await;
    let user_id = register(&c).await;
    assert_ne!(user_id, holder);
    let binding = c
        .store
        .get_device_binding(&c.key_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((binding.user_id, binding.counter), (holder, 7));
}
