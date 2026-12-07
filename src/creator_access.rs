//! Creator subscriptions (#189): a viewer subscribes to one creator's
//! catalog in a viewer app. Identity records the subscription and states it;
//! the OpenTDF platform decides access. Content a creator sells is sealed to
//! `https://arkavo.net/attr/purchase/value/<creator>`
//! ([`crate::constants::PURCHASE_ATTRIBUTE`]), which the platform grants
//! after asking identity, and which identity never emits, stores or
//! delegates. Contract: `docs/creator-access-purchase.md`.
//!
//! - **The product**: an auto-renewable subscription per creator, in its own
//!   subscription group, whose id is the app's creator-access prefix and the
//!   creator's account id ([`crate::app_store::AppStoreApp::creator_of`]).
//!   Apple signs the product id into every transaction, so the creator is
//!   Apple-signed; `appAccountToken` names the buyer, as for the Creator
//!   membership.
//! - **Recording** (`POST /app-store/transactions`, and Apple's
//!   notifications): exactly the membership's path. The subscription is
//!   bound to the buyer and its state kept in the buyer's `app_store` map;
//!   Apple's `expiresDate`, renewals, billing-retry grace, lapse, refund and
//!   revocation all apply as they do there. A creator record never counts
//!   toward an entitlement ([`crate::app_store::AppStoreConfig::grant_of`]).
//! - **The lookup** (`GET /accounts/:buyer/purchases/:creator`): a service
//!   client asks whether the buyer's subscription to that creator is active.
//! - **The buyer's own read** (`GET /creator-access/purchases`): every
//!   creator the caller subscribes to, or did until recently.

use crate::AppState;
use crate::app_store::{AppStoreConfig, Environment};
use crate::constants::CREATOR_ACCESS_LISTED_SECONDS;
use crate::db::{AppStoreRecord, DynamoDBError};
use crate::entitlements::require_service_cwt_for;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use log::error;
use serde::Serialize;
use std::collections::BTreeMap;
use uuid::Uuid;

const BODY_UNAVAILABLE: &str = "app store purchases unavailable";

/// When a record's access ends: Apple's `expiresDate`, or the end of a
/// billing-retry grace a notification recorded, whichever is later.
pub(crate) fn ends_at(record: &AppStoreRecord) -> i64 {
    record
        .expires_at
        .max(record.grace_expires_at.unwrap_or(i64::MIN))
}

/// The buyer's access to one creator: when it ends, and whether the
/// subscription that gives that end renews then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Access {
    ends_at: i64,
    /// From the record that gives [`Access::ends_at`]; `None` until a
    /// notification's renewal info has said.
    will_renew: Option<bool>,
}

/// When the buyer's access to each creator ends, over the records that still
/// count: an unrevoked record of a creator product, in an app that still has
/// the creator-access prefix and accepts its environment. The latest end per
/// creator, with that record's `will_renew`.
fn access_by_creator(cfg: &AppStoreConfig, records: &[AppStoreRecord]) -> BTreeMap<Uuid, Access> {
    let mut access: BTreeMap<Uuid, Access> = BTreeMap::new();
    for record in records.iter().filter(|r| r.revoked_at.is_none()) {
        if let Some(creator) = cfg.creator_of(record) {
            let this = Access {
                ends_at: ends_at(record),
                will_renew: record.will_renew,
            };
            access
                .entry(creator)
                .and_modify(|best| {
                    if this.ends_at > best.ends_at {
                        *best = this;
                    }
                })
                .or_insert(this);
        }
    }
    access
}

fn internal(what: &str, e: &DynamoDBError) -> Response {
    error!("creator access: {what} failed: {e}");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// `POST /app-store/transactions`'s answer for a creator subscription.
#[derive(Serialize)]
pub(crate) struct SubscriptionResponse {
    pub active: bool,
    /// When this subscription's access ends, grace included.
    pub expires_at: i64,
    pub environment: Environment,
    pub creator: Uuid,
}

// --------- GET /creator-access/purchases ---------

#[derive(Serialize)]
struct OwnPurchase {
    creator: Uuid,
    expires_at: i64,
    active: bool,
    /// Whether the subscription renews at `expires_at`: Apple's
    /// `autoRenewStatus` from the last notification with renewal info;
    /// `null` until one has arrived. The app shows "Renews", "Ends" or
    /// "Active until" from it.
    will_renew: Option<bool>,
    /// `false` once the creator's account is deleted: Apple keeps billing
    /// until the buyer cancels, and the platform grants nothing, so the app
    /// tells the buyer.
    creator_live: bool,
}

#[derive(Serialize)]
struct OwnPurchases {
    purchases: Vec<OwnPurchase>,
}

/// `GET /creator-access/purchases`: every creator the caller subscribes to,
/// or did until [`CREATOR_ACCESS_LISTED_SECONDS`] ago, with when the access
/// ends and whether the creator's account is live, sorted by creator id. A
/// creator whose subscriptions were all refunded or revoked is left out.
pub(crate) async fn own_purchases_handler(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
) -> Response {
    let caller = match crate::authn::authenticated_live_account(&app_state, &headers).await {
        Ok(account) => account,
        Err(status) => return status.into_response(),
    };
    let Some(cfg) = app_state.app_store.as_ref() else {
        return (StatusCode::SERVICE_UNAVAILABLE, BODY_UNAVAILABLE).into_response();
    };
    let state = match app_state
        .db_store
        .get_publishing_state(&caller.user_id)
        .await
    {
        Ok(Some(state)) => state,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(e) => return internal("own read", &e),
    };
    let now = chrono::Utc::now().timestamp();
    let listed_from = now.saturating_sub(CREATOR_ACCESS_LISTED_SECONDS);
    let mut purchases = Vec::new();
    for (creator, access) in access_by_creator(cfg, &state.app_store) {
        let expires_at = access.ends_at;
        if expires_at < listed_from {
            continue;
        }
        let creator_live = match app_state.db_store.is_account_live(&creator).await {
            Ok(live) => live,
            Err(e) => return internal("creator lookup", &e),
        };
        purchases.push(OwnPurchase {
            creator,
            expires_at,
            active: now < expires_at,
            will_renew: access.will_renew,
            creator_live,
        });
    }
    Json(OwnPurchases { purchases }).into_response()
}

// --------- GET /accounts/:buyer/purchases/:creator ---------

#[derive(Serialize)]
struct LookupResponse {
    expires_at: i64,
}

/// `GET /accounts/:buyer/purchases/:creator` (#189): whether `buyer`'s
/// subscription to `creator` is active.
///
/// A service CWT of a client on `ENTITY_CLIENT_IDS` or `ADMIN_CLIENT_IDS`
/// (the `/entities` gate). `200 {"expires_at"}` is the only yes: both
/// accounts are live and the access lasts past now. `404` is the only no:
/// no subscription, lapsed, refunded, revoked, either account deleted or
/// unknown, or buyer = creator. `401` is a missing or invalid service token,
/// `403` a client not allowed, `400` an id that is not a UUID, `503` App
/// Store purchases not configured, `500` a storage fault. Strongly
/// consistent; nothing is cached here.
pub async fn purchase_lookup_handler(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    Path((buyer, creator)): Path<(String, String)>,
) -> Response {
    let allow: Vec<String> = app_state
        .entity_client_ids
        .iter()
        .chain(app_state.admin_client_ids.iter())
        .cloned()
        .collect();
    if let Err(e) = require_service_cwt_for(&app_state, &headers, &allow) {
        return e.into_response();
    }
    let (Ok(buyer), Ok(creator)) = (Uuid::parse_str(&buyer), Uuid::parse_str(&creator)) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(cfg) = app_state.app_store.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if buyer == creator {
        return StatusCode::NOT_FOUND.into_response();
    }
    let store = &app_state.db_store;
    let state = match store.get_publishing_state(&buyer).await {
        Ok(Some(state)) => state,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return internal("lookup read", &e),
    };
    let now = chrono::Utc::now().timestamp();
    let Some(expires_at) = access_by_creator(cfg, &state.app_store)
        .get(&creator)
        .map(|access| access.ends_at)
        .filter(|end| now < *end)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // A deleted creator's subscribers are granted nothing.
    match store.is_account_live(&creator).await {
        Ok(true) => Json(LookupResponse { expires_at }).into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal("creator lookup", &e),
    }
}
