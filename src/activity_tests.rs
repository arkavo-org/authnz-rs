//! Activity-log pseudonyms (#172). Tests that read or write an account return
//! early unless `AUTHNZ_TEST_DYNAMODB_ENDPOINT` is set, as CI's `test` job
//! sets it.

use super::*;
use crate::publishing_tests::{patreon_with, qualifying_snapshot};
use crate::test_helpers::{auth_cwt_aged, build_test_app_state, build_test_app_state_with_store};
use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum::routing::post;
use chrono::TimeZone;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const KAS: &str = "activity-kas";

/// Enabled Patreon state with the plaintext test sealer.
async fn sealing() -> PatreonState {
    patreon_with(Uuid::new_v4(), &qualifying_snapshot("consumer")).await
}

fn service_cwt(state: &AppState, client: &str) -> String {
    let claims =
        authnz_rs::cwt::ArkavoClaims::auth(&state.issuer, &format!("client:{client}"), 1, None)
            .with_arkavo_roles(vec!["service-account".into()]);
    authnz_rs::cwt::encode_for_header(
        &authnz_rs::cwt::mint(&claims, &state.cwt_signing_key, &state.cwt_kid).unwrap(),
    )
}

async fn ask(
    state: &AppState,
    patreon: &PatreonState,
    token: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    post_to("/activity/owner", state, patreon, token, body).await
}

async fn post_to(
    path: &str,
    state: &AppState,
    patreon: &PatreonState,
    token: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let app = Router::new()
        .route("/activity/owner", post(owner_handler))
        .route("/activity/tokens", post(tokens_handler))
        .layer(Extension(state.clone()))
        .layer(Extension(patreon.clone()));
    let mut req = Request::post(path);
    if let Some(token) = token {
        req = req.header("X-Auth-Token", token);
    }
    let resp = app
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// The vectors in `docs/activity-pseudonyms.md`.
#[test]
fn pseudonyms_match_the_contract() {
    let secret = [1u8; SECRET_LEN];
    assert_eq!(
        owner_value(&secret, "2026-12"),
        "https://arkavo.net/attr/log-reader/value/owner-3af1029a32ed1ce5bcff543ab88c7631"
    );
    assert_eq!(
        owner_value(&secret, "2027-01"),
        "https://arkavo.net/attr/log-reader/value/owner-edd9f8aac5ae5776334f56f9b7a16397"
    );
    assert_ne!(
        owner_value(&secret, "2026-12"),
        owner_value(&[2u8; SECRET_LEN], "2026-12")
    );
}

#[test]
fn an_answer_lasts_an_hour_but_never_past_its_month() {
    let at = |y, mo, d, h, mi| Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap();
    let mid = at(2026, 12, 4, 10, 0);
    assert_eq!(
        month_and_expiry(mid),
        ("2026-12".into(), mid.timestamp() + 3600)
    );
    assert_eq!(
        month_and_expiry(at(2026, 12, 31, 23, 30)),
        ("2026-12".into(), at(2027, 1, 1, 0, 0).timestamp())
    );
    assert_eq!(month_and_expiry(at(2027, 1, 1, 0, 0)).0, "2027-01");
}

#[tokio::test]
async fn only_a_listed_service_may_ask() {
    let state = build_test_app_state().await;
    let patreon = sealing().await;
    let body = json!({ "account": Uuid::new_v4() }).to_string();

    let (status, answer) = ask(&state, &patreon, None, &body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer, json!({ "error": "unauthorized" }));

    // Not another service, and not a person.
    for token in [
        service_cwt(&state, "arks-media"),
        auth_cwt_aged(&state, Uuid::new_v4(), 0),
    ] {
        let (status, answer) = ask(&state, &patreon, Some(&token), &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(answer, json!({ "error": "forbidden" }));
    }
}

#[tokio::test]
async fn a_malformed_request_or_missing_sealer_is_refused_before_any_read() {
    let state = build_test_app_state().await;
    let mut patreon = sealing().await;
    let kas = service_cwt(&state, KAS);
    let account = Uuid::new_v4();
    for body in [
        String::new(),
        json!({ "account": "someone" }).to_string(),
        // Only the current month can be asked for.
        json!({ "account": account, "month": "2026-11" }).to_string(),
    ] {
        let (status, answer) = ask(&state, &patreon, Some(&kas), &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer, json!({ "error": "invalid_request" }));
    }

    patreon.sealer = None;
    let body = json!({ "account": account }).to_string();
    let (status, answer) = ask(&state, &patreon, Some(&kas), &body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, json!({ "error": "activity_unavailable" }));
}

#[tokio::test]
async fn the_pseudonym_is_stable_until_the_account_is_deleted() {
    let Some(store) = crate::db::tests::local_store().map(Arc::new) else {
        return;
    };
    let state = build_test_app_state_with_store(store.clone());
    let patreon = sealing().await;
    let kas = service_cwt(&state, KAS);
    let mut owners = Vec::new();
    for _ in 0..2 {
        let name = format!("act-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let user = store.create_user(&name, "did:key:z6Mkactivity").await;
        let id = user.unwrap().user_id;
        let body = json!({ "account": id }).to_string();

        // First requests at the same moment agree on one secret.
        let (a, b) = tokio::join!(
            ask(&state, &patreon, Some(&kas), &body),
            ask(&state, &patreon, Some(&kas), &body)
        );
        assert_eq!(a.0, StatusCode::OK, "{}", a.1);
        assert_eq!(a.1["owner"], b.1["owner"]);
        let again = ask(&state, &patreon, Some(&kas), &body).await;
        assert_eq!(a.1["owner"], again.1["owner"]);
        owners.push((id, a.1["owner"].clone()));
    }
    assert_ne!(owners[0].1, owners[1].1);

    // Deleting the account deletes the secret with the row, at once.
    let id = owners[0].0;
    store
        .tombstone_account(&id, &format!("{id}.00"), None, Utc::now().timestamp())
        .await
        .unwrap();
    let body = json!({ "account": id }).to_string();
    let (status, answer) = ask(&state, &patreon, Some(&kas), &body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(answer, json!({ "error": "unknown_account" }));

    // And nothing can give a deleted account a new one.
    let sealed = TokenSealer::Plaintext.seal(&[9; SECRET_LEN]).await.unwrap();
    assert!(!store.set_activity_secret(&id, &sealed).await.unwrap());
}

// --------- Tokens ---------

const SERVICE: &str = "activity:service";
const OPENING_KAS: &str = "activity:kas";

fn offering_tokens(mut state: AppState) -> AppState {
    let list = format!("{SERVICE},{OPENING_KAS}");
    state.activity = Arc::new(ActivityTokens::parse(Some(&list), &[]).unwrap());
    state
}

async fn mint_tokens(
    state: &AppState,
    patreon: &PatreonState,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    post_to("/activity/tokens", state, patreon, token, &body.to_string()).await
}

fn this_month() -> String {
    Utc::now().format("%Y-%m").to_string()
}

#[test]
fn an_audience_another_token_carries_fails_startup() {
    let taken = ["arkavo", "https://platform.example", "https://game.example"];
    let parse = |list| ActivityTokens::parse(Some(list), &taken);
    assert!(
        ActivityTokens::parse(None, &taken)
            .unwrap()
            .audiences
            .is_empty()
    );
    let on = parse("activity:service, activity:kas").unwrap();
    assert_eq!(on.audiences, [SERVICE, OPENING_KAS]);
    for bad in [
        "arkavo",
        "https://Platform.example/",
        "https://game.example",
        "arkavo:devicecheck",
        "owner-kas:x",
        "has space",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    assert!(on.refuse_client_ids(["opentdf"].into_iter()).is_ok());
    assert!(on.refuse_client_ids([OPENING_KAS].into_iter()).is_err());
}

#[test]
fn months_have_one_spelling_and_none_is_in_the_future() {
    let ok = |months: &[&str]| {
        let months: Vec<String> = months.iter().map(|m| m.to_string()).collect();
        are_months(&months, "2026-12")
    };
    assert!(ok(&["2026-12"]));
    assert!(ok(&["2026-01", "2025-12"]));
    let year: Vec<String> = (1..=12).map(|m| format!("2026-{m:02}")).collect();
    assert!(are_months(&year, "2026-12"));

    assert!(!ok(&[]));
    assert!(!ok(&["2026-11", "2026-11"]));
    assert!(!ok(&["2026-12", "2027-01"]));
    let more = [year, vec!["2025-12".into()]].concat();
    assert!(!are_months(&more, "2026-12"));
    for bad in [
        "",
        "2026",
        "2026-1",
        "2026-00",
        "2026-13",
        "2026/01",
        "+026-01",
        "2026-01 ",
        "2026-0１",
    ] {
        assert!(!ok(&[bad]), "{bad:?}");
    }
}

#[tokio::test]
async fn tokens_are_off_until_they_are_configured() {
    let patreon = sealing().await;
    let off = build_test_app_state().await;
    let mut no_sealer = patreon.clone();
    no_sealer.sealer = None;
    let on = offering_tokens(off.clone());
    for (state, patreon) in [(&off, &patreon), (&on, &no_sealer)] {
        let token = auth_cwt_aged(state, Uuid::new_v4(), 0);
        let body = json!({ "audience": SERVICE, "months": [this_month()] });
        let (status, answer) = mint_tokens(state, patreon, Some(&token), body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer, json!({ "error": "activity_tokens_unavailable" }));
    }
}

#[tokio::test]
async fn a_bad_token_request_is_refused_before_any_read() {
    // No database here, so each refusal must be decided without one.
    let state = offering_tokens(build_test_app_state().await);
    let patreon = sealing().await;
    let person = Uuid::new_v4();
    let cwt = auth_cwt_aged(&state, person, 0);
    let good = json!({ "audience": SERVICE, "months": [this_month()] });

    // Not a service, and not another purpose token.
    let purpose = ActivityToken {
        iss: state.issuer.to_string(),
        owner: owner_name(&[1; SECRET_LEN], "2026-12"),
        aud: SERVICE.into(),
        iat: Utc::now().timestamp(),
        exp: Utc::now().timestamp() + activity_token::LIFETIME_SECONDS,
        cti: [1; 16],
    };
    let purpose = mint::sign(&state, &activity_token::PROFILE, &purpose.claims(), &person)
        .await
        .unwrap();
    let service = service_cwt(&state, KAS);
    for token in [None, Some(service.as_str()), Some(purpose.as_str())] {
        let (status, answer) = mint_tokens(&state, &patreon, token, good.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer, json!({ "error": "unauthorized" }));
    }

    for (body, error) in [
        (json!({ "audience": SERVICE }), "invalid_request"),
        (
            json!({ "audience": SERVICE, "months": [this_month()], "account": person }),
            "invalid_request",
        ),
        (
            json!({ "audience": "activity:other", "months": [this_month()] }),
            "invalid_audience",
        ),
        (
            json!({ "audience": SERVICE, "months": [] }),
            "invalid_month",
        ),
        (
            json!({ "audience": SERVICE, "months": ["9999-12"] }),
            "invalid_month",
        ),
    ] {
        let (status, answer) = mint_tokens(&state, &patreon, Some(&cwt), body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer, json!({ "error": error }), "{body}");
    }

    let now = Utc::now().timestamp();
    let limit = ACTIVITY_TOKEN_MINTS_PER_MINUTE;
    for _ in 0..limit {
        mint::admit(&state.activity.mints, limit, &person, now).unwrap();
    }
    let (status, answer) = mint_tokens(&state, &patreon, Some(&cwt), good).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answer, json!({ "error": "rate_limited" }));
}

#[tokio::test]
async fn each_month_gets_its_own_token_without_the_account() {
    let Some(store) = crate::db::tests::local_store().map(Arc::new) else {
        return;
    };
    let state = offering_tokens(build_test_app_state_with_store(store.clone()));
    let patreon = sealing().await;
    let name = format!("act-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let user = store.create_user(&name, "did:key:z6Mkactivity").await;
    let id = user.unwrap().user_id;
    let cwt = auth_cwt_aged(&state, id, 0);
    let months = [this_month(), "2020-01".to_string()];
    let body = json!({ "audience": OPENING_KAS, "months": months });

    let before = Utc::now().timestamp();
    let (status, answer) = mint_tokens(&state, &patreon, Some(&cwt), body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let tokens = answer["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), months.len());
    let mut seen = Vec::new();
    for (month, entry) in months.iter().zip(tokens) {
        assert_eq!(entry["month"], json!(month));
        let bytes = authnz_rs::cwt::decode_from_header(entry["token"].as_str().unwrap()).unwrap();
        let t = activity_token::verify(
            &bytes,
            &state.cwt_keys,
            &state.issuer,
            OPENING_KAS,
            before,
            60,
        )
        .unwrap();
        assert_eq!(entry["owner"], json!(activity_token::entitlement(&t.owner)));
        assert_eq!(t.exp - t.iat, activity_token::LIFETIME_SECONDS);
        assert_eq!(answer["expires_at"], json!(t.exp));
        // Nothing that is the same in both tokens names the account.
        for account in [id.to_string().as_bytes(), id.as_bytes(), name.as_bytes()] {
            assert!(!bytes.windows(account.len()).any(|w| w == account));
        }
        seen.push((t.owner, t.cti));
    }
    assert_ne!(seen[0].0, seen[1].0);
    assert_ne!(seen[0].1, seen[1].1);

    // The same pseudonym a KAS names in this month's entries.
    let kas = service_cwt(&state, KAS);
    let asked = json!({ "account": id }).to_string();
    let (status, owner) = ask(&state, &patreon, Some(&kas), &asked).await;
    assert_eq!(status, StatusCode::OK, "{owner}");
    if owner["month"] == json!(months[0]) {
        assert_eq!(owner["owner"], tokens[0]["owner"]);
    }

    // A token outlives its account; the account's sign-in token mints no more.
    store
        .tombstone_account(&id, &format!("{id}.00"), None, Utc::now().timestamp())
        .await
        .unwrap();
    let (status, answer) = mint_tokens(&state, &patreon, Some(&cwt), body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer, json!({ "error": "unauthorized" }));
}
