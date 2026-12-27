//! `GET`/`HEAD /health`: 200 only while the session store takes a write and
//! reads it back.
//!
//! Every sign-in starts by writing its ceremony to the ephemeral store
//! (Redis). A store that refuses writes (one whose disk is full, say) fails
//! every sign-in while a `/health` that only answered "ok" stayed 200, so a
//! check from outside saw nothing. The probe writes one fixed key and reads
//! it back, at most once per [`PROBE_INTERVAL_SECONDS`] per process whatever
//! the request rate, so the route holds one short-lived key and costs the
//! store at most one SET and one GET every few seconds: it needs no per-peer
//! limit.

use crate::ephemeral::EphemeralStore;
use axum::Router;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::Utc;
use log::{error, info};
use std::sync::{Arc, Mutex};

/// The probe's namespace in the ephemeral store
/// (`authnz:eph:health:probe-<random>`, one key per process, so two
/// processes sharing one Redis, as during a deploy, never read each other's
/// value).
const NAMESPACE: &str = "health";
/// The probe key's lifetime: it outlives no interval by much.
const PROBE_TTL_SECONDS: i64 = 30;
/// A probe's result answers every request for this long.
const PROBE_INTERVAL_SECONDS: i64 = 5;
/// A probe that takes longer than this fails: a sign-in would be stuck too.
const PROBE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// The routes, answering from `store`.
pub fn routes(store: EphemeralStore) -> Router {
    let probe = Probe::new(store);
    let (get_probe, head_probe) = (probe.clone(), probe);
    Router::new().route(
        "/health",
        get(move || {
            let probe = get_probe.clone();
            async move { answer(probe.healthy().await, true) }
        })
        .head(move || {
            let probe = head_probe.clone();
            async move { answer(probe.healthy().await, false) }
        }),
    )
}

fn answer(healthy: bool, with_body: bool) -> Response {
    let (status, body) = if healthy {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "session store unavailable")
    };
    if with_body {
        (status, body).into_response()
    } else {
        status.into_response()
    }
}

/// The last probe's result, shared by every request of the process.
#[derive(Clone)]
struct Probe {
    store: EphemeralStore,
    /// This process's key, `probe-<random>`.
    id: Arc<str>,
    /// `(when, healthy)` of the last probe.
    last: Arc<Mutex<Option<(i64, bool)>>>,
    /// One probe at a time; the others wait for its answer.
    running: Arc<tokio::sync::Mutex<()>>,
}

impl Probe {
    fn new(store: EphemeralStore) -> Self {
        let mut bytes = [0u8; 8];
        // Without randomness, a fixed key: only another process's write could
        // then make a probe fail, never a working store look healthy.
        let suffix = match getrandom::getrandom(&mut bytes) {
            Ok(()) => hex::encode(bytes),
            Err(_) => "fixed".to_string(),
        };
        Self {
            store,
            id: format!("probe-{suffix}").into(),
            last: Arc::new(Mutex::new(None)),
            running: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn recent(&self) -> Option<bool> {
        let last = *self.last.lock().unwrap_or_else(|e| e.into_inner());
        last.filter(|(at, _)| Utc::now().timestamp() - at < PROBE_INTERVAL_SECONDS)
            .map(|(_, healthy)| healthy)
    }

    async fn healthy(&self) -> bool {
        if let Some(healthy) = self.recent() {
            return healthy;
        }
        let _running = self.running.lock().await;
        // Another request may have probed while this one waited.
        if let Some(healthy) = self.recent() {
            return healthy;
        }
        let outcome = match tokio::time::timeout(PROBE_DEADLINE, probe(&self.store, &self.id)).await
        {
            Ok(outcome) => outcome,
            Err(_) => Err(format!("no answer within {} s", PROBE_DEADLINE.as_secs())),
        };
        let healthy = outcome.is_ok();
        let previous = self
            .last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace((Utc::now().timestamp(), healthy))
            .map(|(_, was)| was);
        // A line when the answer changes, not one per probe.
        match (&outcome, previous) {
            (Err(e), None | Some(true)) => {
                error!("Health check: the session store failed a write and read back: {e}")
            }
            (Ok(()), Some(false)) => info!("Health check: the session store answers again"),
            _ => {}
        }
        healthy
    }
}

/// Write a fresh random value under the probe key `id` and read it back.
async fn probe(store: &EphemeralStore, id: &str) -> Result<(), String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|e| format!("RNG failure: {e}"))?;
    let value = hex::encode(bytes);
    store
        .put_keyed(NAMESPACE, id, &value, PROBE_TTL_SECONDS)
        .await?;
    match store.peek::<String>(NAMESPACE, id).await? {
        Some(read) if read == value => Ok(()),
        Some(_) => Err("read back another value".into()),
        None => Err("read back nothing".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use tower::ServiceExt;

    async fn status_of(router: &Router, method: Method) -> (StatusCode, String) {
        let reply = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = reply.status();
        let body = axum::body::to_bytes(reply.into_body(), 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// A store that takes the write and reads it back is healthy.
    #[tokio::test]
    async fn a_working_session_store_is_healthy() {
        let router = routes(EphemeralStore::local_only());
        assert_eq!(
            status_of(&router, Method::GET).await,
            (StatusCode::OK, "ok".into())
        );
        assert_eq!(
            status_of(&router, Method::HEAD).await,
            (StatusCode::OK, String::new())
        );
    }

    /// A store that refuses writes (here: Redis required and offline) is
    /// 503, on GET and HEAD.
    #[tokio::test]
    async fn a_session_store_that_refuses_writes_is_unavailable() {
        let router = routes(EphemeralStore::local_only().requiring_redis(true));
        assert_eq!(
            status_of(&router, Method::GET).await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "session store unavailable".into()
            )
        );
        assert_eq!(
            status_of(&router, Method::HEAD).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// Two processes sharing one store (a deploy's overlap) probe their own
    /// keys, so one's write never fails the other's read.
    #[tokio::test]
    async fn two_processes_on_one_store_probe_their_own_keys() {
        let store = EphemeralStore::local_only();
        let (a, b) = (Probe::new(store.clone()), Probe::new(store.clone()));
        assert_ne!(a.id, b.id);
        let a_value = "a".to_string();
        store
            .put_keyed(NAMESPACE, &a.id, &a_value, PROBE_TTL_SECONDS)
            .await
            .unwrap();
        assert!(b.healthy().await);
        let still: String = store.peek(NAMESPACE, &a.id).await.unwrap().unwrap();
        assert_eq!(still, a_value, "b never wrote a's key");
        assert!(a.healthy().await);
    }

    /// One probe answers every request for the interval: a flood of checks
    /// costs the store one write.
    #[tokio::test]
    async fn one_probe_answers_the_requests_of_its_interval() {
        let store = EphemeralStore::local_only();
        let probe = Probe::new(store.clone());
        assert!(probe.healthy().await);
        let first: String = store.peek(NAMESPACE, &probe.id).await.unwrap().unwrap();
        for _ in 0..20 {
            assert!(probe.healthy().await);
        }
        let still: String = store.peek(NAMESPACE, &probe.id).await.unwrap().unwrap();
        assert_eq!(first, still, "no second write within the interval");

        // Once the interval has passed, the next request probes again.
        *probe.last.lock().unwrap() = Some((Utc::now().timestamp() - PROBE_INTERVAL_SECONDS, true));
        assert!(probe.healthy().await);
        let next: String = store.peek(NAMESPACE, &probe.id).await.unwrap().unwrap();
        assert_ne!(first, next);
    }
}
