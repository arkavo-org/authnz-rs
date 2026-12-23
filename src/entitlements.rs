//! Admin entitlement management (spec §2.3).
//!
//! `PUT /admin/users/:id/entitlements` replaces a user's attribute-FQN list.
//! Gated by a service CWT (`arkavo_roles` contains `service-account`), the
//! same credential class that runs `scripts/mint-pep-cwt.py`.

use crate::AppState;
use crate::cwt;
use crate::db::DynamoDBError;
use axum::http::HeaderMap;
use axum::{
    extract::{Extension, Json, Path},
    http::StatusCode,
    response::IntoResponse,
};
use chrono::Utc;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct PutEntitlementsRequest {
    pub entitlements: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PutEntitlementsResponse {
    pub user_id: Uuid,
    pub entitlements: Vec<String>,
}

/// Verify the `X-Auth-Token` CWT and require the service-account role and an
/// `ADMIN_CLIENT_IDS` client. Audience is not pinned: service CWTs carry
/// `aud = client_id` (+ platform).
pub fn require_service_cwt(
    app_state: &AppState,
    headers: &HeaderMap,
) -> Result<cwt::ArkavoClaims, EntitlementError> {
    require_service_cwt_for(app_state, headers, &app_state.admin_client_ids)
}

/// The service-CWT gate with an explicit client allowlist, so a service that
/// needs one endpoint (the KAS reading workload status) is not also granted
/// the admin endpoints.
pub fn require_service_cwt_for(
    app_state: &AppState,
    headers: &HeaderMap,
    allow: &[String],
) -> Result<cwt::ArkavoClaims, EntitlementError> {
    let token = headers
        .get("X-Auth-Token")
        .ok_or(EntitlementError::MissingToken)?
        .to_str()
        .map_err(|_| EntitlementError::InvalidToken)?;
    let bytes = cwt::decode_from_header(token).map_err(|_| EntitlementError::InvalidToken)?;
    let opts = cwt::VerifyOptions {
        expected_iss: Some(&app_state.issuer),
        expected_aud: None,
        now: Utc::now().timestamp(),
        skew_secs: cwt::DEFAULT_SKEW_SECS,
    };
    let claims = cwt::verify(&bytes, &app_state.cwt_keys, &opts).map_err(|e| {
        warn!("Rejected service token: {}", e);
        EntitlementError::InvalidToken
    })?;
    if !is_service_claims(&claims) {
        return Err(EntitlementError::Forbidden);
    }
    if !is_admin_client(&claims.sub, allow) {
        return Err(EntitlementError::Forbidden);
    }
    Ok(claims)
}

pub(crate) fn is_service_claims(claims: &cwt::ArkavoClaims) -> bool {
    claims
        .custom
        .arkavo_roles
        .as_ref()
        .is_some_and(|r| r.iter().any(|x| x == "service-account"))
}

/// Attribute FQN shape: `https://<host>/attr/<name>/value/<value>` with no
/// empty path segments and nothing after `/value/<value>`.
pub(crate) fn validate_fqns(list: &[String]) -> Result<(), EntitlementError> {
    if list.is_empty() {
        return Err(EntitlementError::Empty);
    }
    for f in list {
        if !is_attribute_fqn(f) {
            return Err(EntitlementError::InvalidFqn(f.clone()));
        }
        // Derived at mint, never stored (#91, and every Patreon campaign
        // value): a stored copy would be delegable to agents, visible in
        // /entities, and immune to both a membership lapse and a moderator's
        // suspension.
        if crate::constants::is_derived_only(f) {
            return Err(EntitlementError::DerivedOnly(f.clone()));
        }
        // Held by every account without a stored copy (the market request
        // entitlement): a stored copy would put it in the account's own
        // tokens, which the platform reads.
        if crate::constants::is_never_stored(f) {
            return Err(EntitlementError::NeverStored(f.clone()));
        }
    }
    Ok(())
}

pub(crate) fn is_attribute_fqn(f: &str) -> bool {
    // Require exact canonical HTTPS URL with no userinfo, no port (including
    // `:443`), no query/fragment, no trailing DNS dot, and no percent-encoding.
    let Some(rest) = f.strip_prefix("https://") else {
        return false;
    };
    if f.contains('%') || f.contains('?') || f.contains('#') || f.contains('@') {
        return false;
    }
    let Ok(parsed) = url::Url::parse(f) else {
        return false;
    };
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let Some(url::Host::Domain(host)) = parsed.host() else {
        return false;
    };
    if host.is_empty() || host.ends_with('.') {
        return false;
    }
    // Reject explicit default port `:443` or non-canonical authority/path
    // encodings that `url::Url` silently normalizes away.
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 5
        || parts.iter().any(|p| p.is_empty())
        || parts[0].contains(':')
        || parts[0].ends_with('.')
        || parts[1] != "attr"
        || parts[3] != "value"
    {
        return false;
    }
    parsed.as_str().eq_ignore_ascii_case(f)
}

/// `USER_DEFAULT_ENTITLEMENTS` — comma-separated FQNs. Unset/empty uses
/// [`crate::constants::DEFAULT_USER_ENTITLEMENTS`].
pub fn parse_user_default_entitlements(raw: Option<&str>) -> Result<Vec<String>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(crate::constants::DEFAULT_USER_ENTITLEMENTS
            .iter()
            .map(|s| (*s).to_string())
            .collect()),
        Some(s) => {
            let list: Vec<String> = s
                .split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect();
            validate_fqns(&list).map_err(|e| e.to_string())?;
            Ok(list)
        }
    }
}

/// Service CWTs mint `sub = "client:<client_id>"`. Accept either form in
/// `ADMIN_CLIENT_IDS`.
pub(crate) fn is_admin_client(sub: &str, allow: &[String]) -> bool {
    let id = sub.strip_prefix("client:").unwrap_or(sub);
    allow.iter().any(|a| a == id || a == sub)
}

/// What replacing `before` with `after` adds and removes.
fn changes<'a>(before: &'a [String], after: &'a [String]) -> (Vec<&'a str>, Vec<&'a str>) {
    let missing_from = |have: &'a [String], from: &'a [String]| {
        have.iter()
            .filter(|f| !from.contains(f))
            .map(String::as_str)
            .collect()
    };
    (missing_from(after, before), missing_from(before, after))
}

/// The first of `fqns`, for the audit line, which has their count beside it.
fn loggable_list(fqns: &[&str]) -> String {
    const MAX_SHOWN: usize = 20;
    let shown: Vec<_> = fqns
        .iter()
        .take(MAX_SHOWN)
        .map(|f| crate::edge::loggable(f))
        .collect();
    let more = if fqns.len() > MAX_SHOWN { ",…" } else { "" };
    format!("{}{more}", shown.join(","))
}

/// PUT /admin/users/:id/entitlements. Every change leaves an audit line.
pub async fn put_user_entitlements(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(req): Json<PutEntitlementsRequest>,
) -> Result<impl IntoResponse, EntitlementError> {
    let caller = require_service_cwt(&app_state, &headers)?;
    validate_fqns(&req.entitlements)?;
    let before = app_state
        .db_store
        .put_user_entitlements(&user_id, &req.entitlements)
        .await
        .map_err(|e| match e {
            // The write is conditioned on a live row.
            DynamoDBError::ConditionalConflict => EntitlementError::UserNotFound,
            other => EntitlementError::Database(Box::new(other)),
        })?;
    let (added, removed) = changes(&before, &req.entitlements);
    info!(
        "audit entitlements outcome=replaced user_id={user_id} by={} added={}[{}] removed={}[{}]",
        caller.sub,
        added.len(),
        loggable_list(&added),
        removed.len(),
        loggable_list(&removed)
    );
    Ok(Json(PutEntitlementsResponse {
        user_id,
        entitlements: req.entitlements,
    }))
}

#[derive(Error, Debug)]
pub enum EntitlementError {
    #[error("Missing token")]
    MissingToken,
    #[error("Invalid token")]
    InvalidToken,
    #[error("Forbidden")]
    Forbidden,
    #[error("Entitlement list is empty")]
    Empty,
    #[error("Invalid attribute FQN: {0}")]
    InvalidFqn(String),
    #[error("Entitlement is derived at token mint and cannot be stored: {0}")]
    DerivedOnly(String),
    #[error("Entitlement is held by every account and cannot be stored: {0}")]
    NeverStored(String),
    #[error("User not found")]
    UserNotFound,
    #[error("Database error: {0}")]
    Database(#[from] Box<DynamoDBError>),
}

impl IntoResponse for EntitlementError {
    fn into_response(self) -> axum::response::Response {
        let (status, body) = match &self {
            EntitlementError::MissingToken | EntitlementError::InvalidToken => {
                (StatusCode::UNAUTHORIZED, self.to_string())
            }
            EntitlementError::Forbidden => (StatusCode::FORBIDDEN, self.to_string()),
            EntitlementError::Empty
            | EntitlementError::InvalidFqn(_)
            | EntitlementError::DerivedOnly(_)
            | EntitlementError::NeverStored(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            EntitlementError::UserNotFound => (StatusCode::NOT_FOUND, self.to_string()),
            EntitlementError::Database(e) => match e.as_ref() {
                DynamoDBError::TableNotExists(table) => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("Service setup incomplete: {} table not configured", table),
                ),
                // The details are for the log, never for the caller.
                e => {
                    log::error!("storage failure: {e}");
                    (StatusCode::INTERNAL_SERVER_ERROR, "Database error".into())
                }
            },
        };
        (status, body).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    #[test]
    fn validate_fqns_rejects_non_https_and_non_attr() {
        assert!(validate_fqns(&["https://arkavo.ai/attr/action/value/read".into()]).is_ok());
        assert!(matches!(
            validate_fqns(&["tdf:create".into()]),
            Err(EntitlementError::InvalidFqn(_))
        ));
        assert!(matches!(
            validate_fqns(&["https://x/attr/a/notvalue/b".into()]),
            Err(EntitlementError::InvalidFqn(_))
        ));
        assert!(matches!(validate_fqns(&[]), Err(EntitlementError::Empty)));
        assert!(matches!(
            validate_fqns(&["https://arkavo.ai/attr//value/read".into()]),
            Err(EntitlementError::InvalidFqn(_))
        ));
        assert!(matches!(
            validate_fqns(&["https://arkavo.ai/attr/action/value/read/extra".into()]),
            Err(EntitlementError::InvalidFqn(_))
        ));
        assert!(matches!(
            validate_fqns(&["https://arkavo.ai/attr/action/value/".into()]),
            Err(EntitlementError::InvalidFqn(_))
        ));
    }

    #[test]
    fn creator_publish_entitlement_can_never_be_stored() {
        let publish = crate::constants::ENTITLEMENT_CREATOR_PUBLISH.to_string();
        assert!(matches!(
            validate_fqns(&[ENTITLEMENT_READ.into(), publish.clone()]),
            Err(EntitlementError::DerivedOnly(_))
        ));
        assert_eq!(
            EntitlementError::DerivedOnly(publish.clone())
                .into_response()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(parse_user_default_entitlements(Some(&publish)).is_err());
        let campaign = "https://patreon.arkavo.com/attr/campaign/value/123".to_string();
        assert!(matches!(
            validate_fqns(&[ENTITLEMENT_READ.into(), campaign.clone()]),
            Err(EntitlementError::DerivedOnly(_))
        ));
        assert!(parse_user_default_entitlements(Some(&campaign)).is_err());
    }

    /// The market request entitlement is held by every account and never
    /// stored, in any letter case of the host; it is not derived-only, so a
    /// delegation keeps it.
    #[test]
    fn market_request_entitlement_can_never_be_stored() {
        let request = crate::constants::ENTITLEMENT_MARKET_REQUEST.to_string();
        assert!(crate::constants::is_held_by_every_account(&request));
        for refused in [
            request.clone(),
            request.replacen("arkavo.net", "Arkavo.NET", 1),
            "https://arkavo.net/attr/market/value/anything".to_string(),
        ] {
            assert!(
                matches!(
                    validate_fqns(&[ENTITLEMENT_READ.into(), refused.clone()]),
                    Err(EntitlementError::NeverStored(_))
                ),
                "{refused}"
            );
            assert!(parse_user_default_entitlements(Some(&refused)).is_err());
            assert!(!crate::constants::is_derived_only(&refused), "{refused}");
        }
        assert_eq!(
            EntitlementError::NeverStored(request.clone())
                .into_response()
                .status(),
            StatusCode::BAD_REQUEST
        );
        // Only the exact name is delegable.
        for other in [
            request.replacen("arkavo.net", "Arkavo.NET", 1),
            "https://arkavo.net/attr/market/value/anything".to_string(),
            "https://arkavo.net/attr/markets/value/request".to_string(),
        ] {
            assert!(
                !crate::constants::is_held_by_every_account(&other),
                "{other}"
            );
        }
        assert!(!crate::constants::is_never_stored(
            "https://arkavo.net/attr/markets/value/request"
        ));
        // A delegation row holding it is shown as it is.
        assert_eq!(
            crate::db::strip_derived_only(vec![request.clone()], &"test"),
            vec![request]
        );
    }

    /// #117: the creator attribute is derived-only whatever the host's letter
    /// case, and so is every Patreon value; neighbouring attributes are not.
    #[test]
    fn creator_attribute_can_never_be_stored() {
        let own = crate::constants::creator_entitlement(&uuid::Uuid::new_v4());
        assert!(own.starts_with("https://arkavo.net/attr/creator/value/"));
        for derived in [
            own.clone(),
            own.replacen("arkavo.net", "ARKAVO.NET", 1),
            "https://Arkavo.Net/attr/creator/value/x".to_string(),
            "https://Patreon.arkavo.com/attr/campaign/value/123".to_string(),
            crate::constants::ENTITLEMENT_ONLINE_PLAY.to_string(),
            "https://ARKAVO.net/attr/network/value/anything".to_string(),
            "https://arkavo.net/attr/log-reader/value/owner-00".to_string(),
            "https://arkavo.net/attr/log-reader/value/audit-x".to_string(),
        ] {
            assert!(crate::constants::is_derived_only(&derived), "{derived}");
            assert!(
                matches!(
                    validate_fqns(&[ENTITLEMENT_READ.into(), derived.clone()]),
                    Err(EntitlementError::DerivedOnly(_))
                ),
                "{derived}"
            );
            assert!(parse_user_default_entitlements(Some(&derived)).is_err());
        }
        for stored in [
            "https://arkavo.net/attr/creators/value/x",
            "https://arkavo.net/attr/other/value/x",
            "https://arkavo.net/attr/networks/value/online-play",
            "https://arkavo.ai/attr/tdf/value/decrypt",
        ] {
            assert!(!crate::constants::is_derived_only(stored), "{stored}");
        }
        assert_eq!(
            crate::db::strip_derived_only(vec![ENTITLEMENT_READ.into(), own], &"test"),
            vec![ENTITLEMENT_READ.to_string()]
        );
    }

    #[test]
    fn creator_value_is_the_bare_lowercase_uuid() {
        let id = uuid::Uuid::parse_str("5C1F0E7A-2B8D-4C0F-9A51-3F2B6D8E4A10").unwrap();
        assert_eq!(
            crate::constants::creator_entitlement(&id),
            "https://arkavo.net/attr/creator/value/5c1f0e7a-2b8d-4c0f-9a51-3f2b6d8e4a10"
        );
    }

    /// Identity never stores, emits or delegates the official attribute: the
    /// platform grants it from its own source (#191).
    #[test]
    fn the_official_attribute_is_never_stored_emitted_or_delegated() {
        let fqn = format!(
            "{}value/{}",
            crate::constants::OFFICIAL_ATTRIBUTE,
            uuid::Uuid::new_v4()
        );
        for variant in [
            fqn.clone(),
            fqn.replace("arkavo.net", "Arkavo.NET"),
            fqn.replace("arkavo.net", "arkavo.net:443"),
        ] {
            assert!(crate::constants::is_never_stored(&variant), "{variant}");
        }
        assert!(!crate::constants::is_derived_only(&fqn));
        assert!(!crate::constants::is_never_stored(
            "https://arkavo.net/attr/officials/value/x"
        ));
        assert!(matches!(
            validate_fqns(&[ENTITLEMENT_READ.into(), fqn.clone()]),
            Err(EntitlementError::NeverStored(f)) if f == fqn
        ));
        // A copy stored before this refusal reaches no token...
        let claims = crate::cwt::ArkavoUserClaims {
            account_id: uuid::Uuid::new_v4().to_string(),
            roles: vec!["user".into()],
            entitlements: vec![ENTITLEMENT_READ.into(), fqn.clone()],
            derived_entitlements: vec![],
            patreon: None,
        };
        assert_eq!(
            claims.effective_entitlements(),
            vec![ENTITLEMENT_READ.to_string()]
        );
        // ...and no delegation: the credentials read drops it.
        assert_eq!(
            crate::db::strip_never_stored(vec![ENTITLEMENT_READ.into(), fqn], &"test"),
            vec![ENTITLEMENT_READ.to_string()]
        );
    }

    const ENTITLEMENT_READ: &str = "https://arkavo.ai/attr/action/value/read";

    #[test]
    fn parse_user_default_entitlements_unset_uses_constant() {
        let got = parse_user_default_entitlements(None).unwrap();
        assert_eq!(got.len(), crate::constants::DEFAULT_USER_ENTITLEMENTS.len());
        assert!(
            !parse_user_default_entitlements(Some(""))
                .unwrap()
                .is_empty()
        );
        assert!(parse_user_default_entitlements(Some("not-an-fqn")).is_err());
        let one = parse_user_default_entitlements(Some("https://arkavo.ai/attr/tdf/value/decrypt"))
            .unwrap();
        assert_eq!(one, vec!["https://arkavo.ai/attr/tdf/value/decrypt"]);
    }

    #[test]
    fn admin_client_matches_bare_or_client_prefixed_sub() {
        let allow = vec!["ops".into(), "catalog-node".into()];
        assert!(is_admin_client("client:ops", &allow));
        assert!(is_admin_client("ops", &allow));
        assert!(!is_admin_client("client:mcp-edge", &allow));
        assert!(!is_admin_client("client:ops", &[]));
    }

    #[tokio::test]
    async fn require_service_cwt_rejects_service_account_not_on_allowlist() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "fake");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let outsider =
            crate::cwt::ArkavoClaims::auth(&app_state.issuer, "client:mcp-edge", 1, None)
                .with_arkavo_roles(vec!["service-account".into()]);
        let token = crate::cwt::encode_for_header(
            &crate::cwt::mint(&outsider, &app_state.cwt_signing_key, &app_state.cwt_kid).unwrap(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Token", token.parse().unwrap());
        assert!(matches!(
            require_service_cwt(&app_state, &headers),
            Err(EntitlementError::Forbidden)
        ));

        let admin = crate::cwt::ArkavoClaims::auth(&app_state.issuer, "client:it", 1, None)
            .with_arkavo_roles(vec!["service-account".into()]);
        let token = crate::cwt::encode_for_header(
            &crate::cwt::mint(&admin, &app_state.cwt_signing_key, &app_state.cwt_kid).unwrap(),
        );
        headers.insert("X-Auth-Token", token.parse().unwrap());
        assert!(require_service_cwt(&app_state, &headers).is_ok());
    }

    #[test]
    fn service_cwt_rule_requires_service_account_role() {
        let svc =
            crate::cwt::ArkavoClaims::auth("https://identity.arkavo.net", "client:ops", 1, None)
                .with_arkavo_roles(vec!["service-account".into()]);
        assert!(is_service_claims(&svc));
        let user =
            crate::cwt::ArkavoClaims::auth("https://identity.arkavo.net", "arkavo:abc", 1, None)
                .with_arkavo_roles(vec!["user".into()]);
        assert!(!is_service_claims(&user));
    }

    #[test]
    fn error_status_codes() {
        assert_eq!(
            EntitlementError::Forbidden.into_response().status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            EntitlementError::InvalidFqn("x".into())
                .into_response()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            EntitlementError::UserNotFound.into_response().status(),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn table_not_exists_maps_to_service_unavailable_like_agent_errors() {
        let err = EntitlementError::Database(Box::new(crate::db::DynamoDBError::TableNotExists(
            "credentials".into(),
        )));
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let other =
            EntitlementError::Database(Box::new(crate::db::DynamoDBError::SdkError("boom".into())));
        assert_eq!(
            other.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn require_service_cwt_for_checks_the_given_allowlist() {
        unsafe {
            std::env::set_var("AWS_REGION", "us-east-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "fake_access_key");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake_secret_key");
        }
        let app_state = crate::test_helpers::build_test_app_state().await;
        let claims = cwt::ArkavoClaims::auth(&app_state.issuer, "client:platform-status", 1, None)
            .with_arkavo_roles(vec!["service-account".into()]);
        let token = cwt::encode_for_header(
            &cwt::mint(&claims, &app_state.cwt_signing_key, &app_state.cwt_kid).unwrap(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Token", token.parse().unwrap());
        assert!(require_service_cwt_for(&app_state, &headers, &["platform-status".into()]).is_ok());
        assert!(
            matches!(
                require_service_cwt(&app_state, &headers),
                Err(EntitlementError::Forbidden)
            ),
            "ADMIN_CLIENT_IDS (\"it\") does not include the status client"
        );
    }

    #[test]
    fn fqn_rejects_url_smuggling_variants() {
        for bad in [
            "https://patreon.arkavo.com:443/attr/arkavo-creator/value/publish",
            "https://patreon.arkavo.com./attr/arkavo-creator/value/publish",
            "https://patreon.arkavo.com/attr/arkavo-creator/value/%70ublish",
            "https://user@arkavo.net/attr/role/value/admin",
            "https://arkavo.net/attr/role/value/admin?x=1",
            "https://arkavo.net/attr/role/value/admin#frag",
            "https://arkavo.net:443/attr/network/value/online-play",
            "https://arkavo.net./attr/market/value/request",
        ] {
            assert!(
                !is_attribute_fqn(bad),
                "expected is_attribute_fqn to reject {bad}"
            );
        }
        assert!(crate::constants::is_derived_only(
            "https://patreon.arkavo.com:443/attr/arkavo-creator/value/publish"
        ));
        assert!(crate::constants::is_derived_only(
            "https://arkavo.net./attr/network/value/online-play"
        ));
        assert!(crate::constants::is_never_stored(
            "https://arkavo.net:443/attr/market/value/request"
        ));
    }

    #[test]
    fn an_audit_line_names_what_changed() {
        let list = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (before, after) = (list(&["a", "b"]), list(&["b", "c", "d"]));
        assert_eq!(changes(&before, &after), (vec!["c", "d"], vec!["a"]));
        assert_eq!(changes(&after, &after), (vec![], vec![]));
    }
}
