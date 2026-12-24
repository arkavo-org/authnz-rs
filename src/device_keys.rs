//! `GET /device-keys/:key_id`: what identity holds for one App Attest key,
//! for the services that verify that key's signatures themselves (arks, at
//! key release). Contract: `docs/device-keys.md`.
//!
//! Answers the public key, the app, the environment, whether the key passed
//! the Mac checks and its build category, never the account. A key whose
//! account is deleted or being deleted is 404, as is an unknown one.

use crate::AppState;
use crate::device_check::{DeviceBinding, device_app_claims};
use crate::entitlements::{EntitlementError, require_service_cwt_for};
use crate::mint::{Windows, admit, answer, rate_limited, refuse};
use axum::{
    extract::{Extension, Path, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use log::{error, info};
use std::sync::Mutex;

/// Lookups per client per minute (429 beyond it, in process). arks asks once
/// per key and keeps the answer for an hour.
pub const DEVICE_KEY_LOOKUPS_PER_MINUTE: u32 = 600;

/// The path's key id: 32 bytes as unpadded base64url.
const KEY_ID_PATH_LEN: usize = 43;

/// Lookups per client in the current minute. Only listed clients reach it,
/// so it holds a handful of entries.
#[derive(Debug, Default)]
pub struct LookupLimiter {
    windows: Mutex<Windows<String>>,
}

impl LookupLimiter {
    fn admit(&self, client: &str, now: i64) -> Result<(), u64> {
        admit(
            &self.windows,
            DEVICE_KEY_LOOKUPS_PER_MINUTE,
            &client.to_string(),
            now,
        )
    }
}

/// The binding's key (`device_id`, padded standard base64, as the client
/// sent it at attest) for a path key id, or `None` when it is not exactly
/// 43 characters of unpadded base64url naming 32 bytes.
pub(crate) fn device_id_of(path_key_id: &str) -> Option<String> {
    if path_key_id.len() != KEY_ID_PATH_LEN {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(path_key_id).ok()?;
    (bytes.len() == 32).then(|| STANDARD.encode(bytes))
}

/// The 200 body: camelCase members, the optional ones left out when absent.
pub(crate) fn key_body(
    app_state: &AppState,
    path_key_id: &str,
    binding: &DeviceBinding,
) -> serde_json::Value {
    let (app_id_hash, app_env) = device_app_claims(app_state, binding);
    let mut body = serde_json::json!({
        "keyId": path_key_id,
        "publicKey": STANDARD.encode(&binding.public_key),
    });
    if let Some(v) = app_id_hash {
        body["appIdHash"] = v.into();
    }
    if let Some(v) = app_env {
        body["appEnv"] = v.into();
    }
    if binding.key_policy_verified {
        body["keyPolicyVerified"] = true.into();
    }
    if let Some(v) = binding.validation_category {
        body["validationCategory"] = v.into();
    }
    body
}

/// GET /device-keys/:key_id
pub async fn get_device_key(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    // A path that does not decode (`%FF`) is the contract's 400 after the
    // token is checked, never axum's plain-text rejection before it.
    key_id: Result<Path<String>, PathRejection>,
) -> Response {
    let claims = match require_service_cwt_for(&app_state, &headers, &app_state.device_key_client_ids)
    {
        Ok(claims) => claims,
        Err(EntitlementError::MissingToken | EntitlementError::InvalidToken) => {
            return refuse(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        Err(_) => return refuse(StatusCode::FORBIDDEN, "forbidden"),
    };
    let now = chrono::Utc::now().timestamp();
    if let Err(retry_after) = app_state.device_key_lookups.admit(&claims.sub, now) {
        return rate_limited(retry_after);
    }
    let Ok(Path(key_id)) = key_id else {
        return refuse(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(device_id) = device_id_of(&key_id) else {
        return refuse(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let db = &app_state.db_store;
    let binding = match db.get_device_binding(&device_id).await {
        Ok(Some(binding)) => binding,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => {
            error!("Device key lookup failed for {device_id}: {e}");
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    };
    // Tokens and bindings outlive the account (#88): the row is the
    // authority. A tombstone, pending or complete, reads as not live.
    match db.is_account_live(&binding.user_id).await {
        Ok(true) => {}
        Ok(false) => return refuse(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => {
            error!("Device key lookup could not read the account of {device_id}: {e}");
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    }
    info!("Device key {device_id} read by {}", claims.sub);
    answer(StatusCode::OK, key_body(&app_state, &key_id, &binding))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::{auth_cwt_aged, build_test_app_state, build_test_app_state_with_store};
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::get;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use tower::ServiceExt;
    use uuid::Uuid;

    /// The client `build_test_app_state` lists in `DEVICE_KEY_CLIENT_IDS`.
    const CLIENT: &str = "arks";

    fn service_cwt(state: &AppState, client: &str) -> String {
        let claims =
            crate::cwt::ArkavoClaims::auth(&state.issuer, &format!("client:{client}"), 1, None)
                .with_arkavo_roles(vec!["service-account".into()]);
        crate::cwt::encode_for_header(
            &crate::cwt::mint(&claims, &state.cwt_signing_key, &state.cwt_kid).unwrap(),
        )
    }

    async fn get_key(
        state: &AppState,
        key_id: &str,
        token: Option<&str>,
    ) -> (StatusCode, Option<String>, Value) {
        let app = Router::new()
            .route("/device-keys/*key_id", get(get_device_key))
            .layer(Extension(state.clone()));
        let mut req = Request::get(format!("/device-keys/{key_id}"));
        if let Some(t) = token {
            req = req.header("X-Auth-Token", t);
        }
        let resp = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let cache = resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .map(|v| v.to_str().unwrap().to_string());
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            cache,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn key_id() -> String {
        URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes().repeat(2))
    }

    #[tokio::test]
    async fn only_a_listed_service_client_may_ask_and_a_bad_key_id_is_400() {
        let state = build_test_app_state().await;
        let key = key_id();
        let (st, _, body) = get_key(&state, &key, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "unauthorized" }));
        let (st, _, body) = get_key(&state, &key, Some("not-a-token")).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "unauthorized" }));

        // Another service, and a person's token: forbidden, before the path
        // is looked at.
        // A path that does not decode is 401 too, before it is read.
        let (st, _, body) = get_key(&state, "%FF", None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "unauthorized" }));

        let other = service_cwt(&state, "opentdf-platform");
        let person = auth_cwt_aged(&state, Uuid::new_v4(), 0);
        for token in [&other, &person] {
            for path in [key.as_str(), "not-a-key"] {
                let (st, _, body) = get_key(&state, path, Some(token)).await;
                assert_eq!(st, StatusCode::FORBIDDEN, "{path}");
                assert_eq!(body, json!({ "error": "forbidden" }));
            }
        }

        let arks = service_cwt(&state, CLIENT);
        // 0xfb bytes encode as "+/v7…" in the standard alphabet, so the
        // 43 characters always hold `+` and `/`: never valid base64url.
        let standard = STANDARD.encode([0xfb; 32]);
        let standard = standard.trim_end_matches('=');
        assert_eq!(standard.len(), 43);
        assert!(standard.contains('/') && standard.contains('+'));
        for bad in ["not-a-key", standard, &key[..42], "%FF"] {
            let (st, cache, body) = get_key(&state, bad, Some(&arks)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(body, json!({ "error": "invalid_request" }));
            assert_eq!(cache.as_deref(), Some("no-store"));
        }
    }

    #[test]
    fn a_client_is_limited_per_minute_and_others_are_not() {
        let limiter = LookupLimiter::default();
        for _ in 0..DEVICE_KEY_LOOKUPS_PER_MINUTE {
            limiter.admit("client:arks", 1_000).unwrap();
        }
        assert_eq!(limiter.admit("client:arks", 1_030), Err(30));
        limiter.admit("client:other", 1_030).unwrap();
        limiter.admit("client:arks", 1_060).unwrap();
    }

    fn binding(device_id: &str, user_id: Uuid) -> DeviceBinding {
        DeviceBinding {
            device_id: device_id.to_string(),
            user_id,
            public_key: vec![0x30, 0x59, 0x30, 0x13],
            counter: 0,
            app_id: "ab".repeat(32),
            app_env: Some(crate::device_check::AppEnv::Production),
            key_policy_verified: true,
            validation_category: Some(2),
            created_at: 1,
            updated_at: 1,
        }
    }

    /// Needs `AUTHNZ_TEST_DYNAMODB_ENDPOINT`; returns early without it.
    #[tokio::test]
    async fn a_bound_key_is_answered_until_its_account_is_deleted() {
        let Some(store) = crate::db::tests::local_store() else {
            return;
        };
        let store = Arc::new(store);
        let mut state = build_test_app_state_with_store(store.clone());
        state.app_attest_app_id = Arc::new(vec!["AB".repeat(32)]);
        let arks = service_cwt(&state, CLIENT);
        let user = store
            .create_user(
                &format!("dk-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "did:key:z6Mkdevicekeys",
            )
            .await
            .unwrap();

        let verified = key_id();
        let device_id = device_id_of(&verified).unwrap();
        store
            .create_device_binding(&binding(&device_id, user.user_id))
            .await
            .unwrap();
        let (st, cache, body) = get_key(&state, &verified, Some(&arks)).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(cache.as_deref(), Some("no-store"));
        assert_eq!(
            body,
            json!({
                "keyId": verified,
                "publicKey": "MFkwEw==",
                "appIdHash": "ab".repeat(32),
                "appEnv": "production",
                "keyPolicyVerified": true,
                "validationCategory": 2,
            })
        );

        // A key bound before the checks, for an app no longer accepted: only
        // what is known and still vouched for.
        let older = key_id();
        let older_id = device_id_of(&older).unwrap();
        let mut old = binding(&older_id, user.user_id);
        old.key_policy_verified = false;
        old.validation_category = None;
        old.app_env = None;
        old.app_id = "cd".repeat(32);
        store.create_device_binding(&old).await.unwrap();
        let (st, _, body) = get_key(&state, &older, Some(&arks)).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, json!({ "keyId": older, "publicKey": "MFkwEw==" }));

        let (st, _, body) = get_key(&state, &key_id(), Some(&arks)).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(body, json!({ "error": "not_found" }));

        // Deleted (the tombstone is written before the bindings go): 404.
        store
            .tombstone_account(&user.user_id, &format!("{}.{}", user.user_id, "0".repeat(32)), None, 2)
            .await
            .unwrap();
        for key in [&verified, &older] {
            let (st, _, body) = get_key(&state, key, Some(&arks)).await;
            assert_eq!(st, StatusCode::NOT_FOUND);
            assert_eq!(body, json!({ "error": "not_found" }));
        }
    }

    #[test]
    fn the_path_key_id_is_exactly_43_characters_of_base64url() {
        // 0xfb 0xff encodes as "+/" in the standard alphabet, "-_" in base64url.
        let mut bytes = vec![0xfb, 0xff, 0xff];
        bytes.extend((3..32).map(|i| (i * 8 + 3) as u8));
        let url = URL_SAFE_NO_PAD.encode(&bytes);
        let std = STANDARD.encode(&bytes);
        assert_eq!(url.len(), 43);
        // A key id with both of the characters the two alphabets disagree on.
        assert!(std.contains('+') && std.contains('/'), "{std}");
        assert_eq!(device_id_of(&url).as_deref(), Some(std.as_str()));

        for bad in [
            std.clone(),                     // standard alphabet, padded
            std.trim_end_matches('=').into(), // standard alphabet
            format!("{url}="),
            url[..42].to_string(),
            format!("{url}A"),
            URL_SAFE_NO_PAD.encode([0u8; 31]),
            String::new(),
        ] {
            assert_eq!(device_id_of(&bad), None, "{bad}");
        }
        // The last character carries 2 unused bits, which must be zero.
        let mut noncanonical = url.clone();
        let last = noncanonical.pop().unwrap();
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let i = alphabet.find(last).unwrap();
        assert_eq!(i % 4, 0);
        noncanonical.push(alphabet.as_bytes()[i | 1] as char);
        assert_eq!(device_id_of(&noncanonical), None);
    }
}
