//! The agent key's agreement to its owner (contract v3), driven through the
//! real handlers against DynamoDB Local like `agent_plane_tests`, whose
//! helpers it uses.

use crate::agent_owner::{Mode, claim_message, owner_message};
use crate::agent_plane_tests::{
    DECRYPT, DELEGATE_CLIENT, Plane, READ, STATUS_CLIENT, authorize_body, b64url, did_key,
    fresh_agent, guardian_header, json_of, router, service_cwt, verify_token,
};
use crate::db::{AgentState, agent_state_test_support::delegation};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Extension, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const OK: StatusCode = StatusCode::OK;
const UNCONFIRMED: &str = "Forbidden: agent has not confirmed its owner";

fn signed(sk: &SigningKey, ts: i64, message: Vec<u8>) -> String {
    format!("{ts}.{}", b64url(&sk.sign(&message).to_bytes()))
}

/// `sk`'s agreement to act for `owner`, signed now.
fn agreement(sk: &SigningKey, owner: Uuid) -> String {
    let now = Utc::now().timestamp();
    signed(sk, now, owner_message(owner, &did_key(sk), now))
}

fn with_proof(mut body: Value, proof: &str) -> Value {
    body["proof"] = json!(proof);
    body
}

fn body(sk: &SigningKey) -> Value {
    authorize_body(sk, "kit-1", false)
}

/// Request bodies of the two routes the agent itself calls.
fn claim_body(sk: &SigningKey) -> Value {
    let now = Utc::now().timestamp();
    let did = did_key(sk);
    json!({"proof": signed(sk, now, claim_message(&did, now)), "agent_did": did})
}

fn confirm_body(sk: &SigningKey, owner: Uuid) -> Value {
    json!({"agent_did": did_key(sk), "owner": owner, "proof": agreement(sk, owner)})
}

impl Plane {
    /// A plane whose authorize waits for the agent's key.
    async fn enforcing() -> Option<Self> {
        let mut p = Self::new().await?;
        p.set_mode(Mode::Enforce);
        Some(p)
    }

    fn set_mode(&mut self, mode: Mode) {
        self.state.agent_owner_proof = mode;
        self.app = router(self.state.clone());
    }

    async fn authorize_as(&self, cwt: &str, body: Value) -> (StatusCode, Value) {
        self.authorize(("X-Auth-Token", cwt), body).await
    }

    /// A call the agent makes: no credential but the proof in its body.
    async fn agent_post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(
            Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn claim(&self, sk: &SigningKey) -> (StatusCode, Value) {
        self.agent_post("/agents/claim", claim_body(sk)).await
    }

    async fn confirm(&self, sk: &SigningKey, owner: Uuid) -> (StatusCode, Value) {
        self.agent_post("/agents/confirm", confirm_body(sk, owner))
            .await
    }

    /// The account the token minted for `sk` acts for, and its version.
    async fn minted_for(&self, sk: &SigningKey) -> (String, u64) {
        let (st, tok) = self.mint(sk).await;
        assert_eq!(st, OK, "{tok}");
        let claims = verify_token(self, tok["token"].as_str().unwrap());
        (
            claims.custom.arkavo_account_id.unwrap(),
            claims.custom.arkavo_state_version.unwrap(),
        )
    }

    async fn status_of(&self, sk: &SigningKey) -> (StatusCode, Value) {
        let resp = self
            .status(&did_key(sk), Some(&service_cwt(self, STATUS_CLIENT)))
            .await;
        (resp.status(), json_of(resp).await)
    }

    /// `GET /entities/{did}` for `sk`.
    async fn entity_of(&self, sk: &SigningKey) -> StatusCode {
        Router::new()
            .route("/entities/:id", get(crate::entities::get_entity))
            .layer(Extension(crate::account_tests::patreon_off()))
            .layer(Extension(self.state.clone()))
            .oneshot(
                Request::get(format!("/entities/{}", did_key(sk)))
                    .header("X-Auth-Token", service_cwt(self, "entity-reader"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    async fn root_of(&self, sk: &SigningKey) -> Uuid {
        self.store
            .get_agent_delegation(&did_key(sk))
            .await
            .unwrap()
            .expect("agent row")
            .root_user_id
    }

    async fn revoke(&self, cwt: &str, sk: &SigningKey) -> StatusCode {
        self.send(
            Request::delete(format!("/agents/delegations/{}", did_key(sk)))
                .header("X-Auth-Token", cwt)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .0
    }

    /// The owner's list entry for `sk`.
    async fn listed(&self, cwt: &str, sk: &SigningKey) -> Option<Value> {
        let (st, list) = self
            .send(
                Request::get("/agents/delegations")
                    .header("X-Auth-Token", cwt)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(st, OK);
        list["delegations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["agent_did"] == json!(did_key(sk)))
            .cloned()
    }

    /// Rewrite `sk`'s stored delegation as already over.
    async fn expire(&self, sk: &SigningKey) {
        let mut row = self
            .store
            .get_agent_delegation(&did_key(sk))
            .await
            .unwrap()
            .unwrap();
        row.expires_at = Some(Utc::now().timestamp() - 1);
        self.store.put_agent_row(&row).await.unwrap();
    }
}

#[tokio::test]
async fn an_authorize_with_the_keys_agreement_is_in_force_at_once() {
    let Some(mut p) = Plane::new().await else {
        return;
    };
    for mode in [Mode::Log, Mode::Enforce] {
        p.set_mode(mode);
        let (owner, cwt) = p.user(&[READ]).await;
        let a = fresh_agent();
        let (st, answer) = p
            .authorize_as(&cwt, with_proof(body(&a), &agreement(&a, owner)))
            .await;
        assert_eq!(st, OK, "{answer}");
        assert_eq!(
            (&answer["state"], &answer["confirmed"]),
            (&json!("eligible"), &json!(true)),
            "{mode:?}"
        );
        assert_eq!(p.trust(&did_key(&a)).await.proved_owner, Some(owner));
        assert_eq!(p.minted_for(&a).await, (owner.to_string(), 1));
        assert_eq!(p.listed(&cwt, &a).await.unwrap()["confirmed"], json!(true));

        // The CLI's own shape: an `agents:delegate` Bearer token, whose `sub`
        // is `arkavo:<uuid>`; the message names the bare UUID.
        let b = fresh_agent();
        let bearer = p
            .delegate_token(
                owner,
                DELEGATE_CLIENT,
                "openid agents:delegate",
                "webauthn",
                Some(Utc::now().timestamp()),
            )
            .await;
        let (st, answer) = p
            .authorize(
                ("Authorization", &format!("Bearer {bearer}")),
                with_proof(body(&b), &agreement(&b, owner)),
            )
            .await;
        assert_eq!((st, &answer["confirmed"]), (OK, &json!(true)), "{answer}");
    }
}

#[tokio::test]
async fn a_proof_that_does_not_hold_is_refused_whatever_the_mode() {
    let Some(mut p) = Plane::new().await else {
        return;
    };
    let (owner, cwt) = p.user(&[READ]).await;
    let (stranger, strangers) = p.user(&[READ]).await;
    let (a, other) = (fresh_agent(), fresh_agent());
    let did = did_key(&a);
    let now = Utc::now().timestamp();
    for mode in [Mode::Log, Mode::Enforce] {
        p.set_mode(mode);
        for (case, cwt, proof) in [
            (
                "another key",
                &cwt,
                signed(&other, now, owner_message(owner, &did, now)),
            ),
            ("another owner", &cwt, agreement(&a, stranger)),
            (
                "replayed by another owner",
                &strangers,
                agreement(&a, owner),
            ),
            (
                "another agent",
                &cwt,
                signed(&a, now, owner_message(owner, &did_key(&other), now)),
            ),
            (
                "another purpose",
                &cwt,
                signed(&a, now, claim_message(&did, now)),
            ),
            (
                "too old",
                &cwt,
                signed(&a, now - 400, owner_message(owner, &did, now - 400)),
            ),
            ("malformed", &cwt, "proof".to_string()),
            ("empty", &cwt, String::new()),
        ] {
            let (st, answer) = p.authorize_as(cwt, with_proof(body(&a), &proof)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{case} {mode:?}: {answer}");
            assert!(
                answer
                    .as_str()
                    .unwrap()
                    .starts_with("Invalid request: proof"),
                "{answer}"
            );
        }
        assert!(
            p.store.get_agent_delegation(&did).await.unwrap().is_none(),
            "nothing is written"
        );
    }
}

/// `log`: an authorize without a proof is what it was before contract v3.
#[tokio::test]
async fn without_a_proof_log_mode_authorizes_as_before() {
    let Some(p) = Plane::new().await else { return };
    let (owner, cwt) = p.user(&[READ]).await;
    let a = fresh_agent();
    for null in [false, true] {
        let mut body = body(&a);
        if null {
            body["proof"] = Value::Null;
        }
        let (st, answer) = p.authorize_as(&cwt, body).await;
        assert_eq!(st, OK, "{answer}");
        assert_eq!(answer["message"], "Agent authorized successfully");
        assert_eq!(
            (&answer["state"], &answer["state_version"]),
            (&json!("eligible"), &json!(1))
        );
        assert_eq!(answer["confirmed"], json!(false));
    }
    assert_eq!(p.trust(&did_key(&a)).await.proved_owner, None);
    assert_eq!(p.minted_for(&a).await, (owner.to_string(), 1));
    assert_eq!(p.quarantine(&cwt, &did_key(&a), "inc-1").await.0, OK);
}

/// `enforce`: without a proof the authorize is a claim that waits. It mints
/// nothing, is nobody's agent to the platform, and leaves no mark on the key.
#[tokio::test]
async fn without_a_proof_an_enforced_authorize_waits_and_marks_nothing() {
    let Some(p) = Plane::enforcing().await else {
        return;
    };
    let (owner, cwt) = p.user(&[READ]).await;
    let a = fresh_agent();
    let did = did_key(&a);
    let (st, answer) = p.authorize_as(&cwt, body(&a)).await;
    assert_eq!(st, OK, "{answer}");
    assert_eq!(
        (&answer["state"], &answer["confirmed"], &answer["success"]),
        (&json!("unassessed"), &json!(false), &json!(true))
    );
    assert_eq!(
        answer["message"],
        "Waiting for the agent to confirm its owner"
    );
    assert!(answer["appraised_until"].as_i64().unwrap() > Utc::now().timestamp());

    let refused = (StatusCode::FORBIDDEN, json!(UNCONFIRMED));
    assert_eq!(p.mint(&a).await, refused, "no challenge");
    p.store
        .plant_agent_challenge(&did, "AA==", "n", Utc::now().timestamp())
        .await
        .unwrap();
    let (st, answer) = p
        .agent_post(
            "/agents/token",
            json!({"did": did, "challenge": "AA==", "nonce": "n",
                   "signature": STANDARD.encode(a.sign(&[0]).to_bytes())}),
        )
        .await;
    assert_eq!((st, answer), refused, "no token either");

    assert_eq!(p.status_of(&a).await.0, StatusCode::NOT_FOUND);
    assert_eq!(p.entity_of(&a).await, StatusCode::NOT_FOUND);

    // Neither the claimant nor their Guardian can appraise or latch it, also
    // once the claim is revoked.
    let gsk = fresh_agent();
    let gid = p.enroll_guardian(owner, &cwt, &gsk).await;
    let mut ts = Utc::now().timestamp();
    for revoked in [false, true] {
        if revoked {
            assert_eq!(p.revoke(&cwt, &a).await, StatusCode::NO_CONTENT);
        }
        assert_eq!(p.quarantine(&cwt, &did, "inc-1").await, refused);
        assert_eq!(
            p.recover(("X-Auth-Token", &cwt), &did, "inc-1").await,
            refused
        );
        let appraisal = format!("/agents/{did}/appraisal");
        assert_eq!(
            p.post_json(&appraisal, ("X-Auth-Token", &cwt), json!({}))
                .await,
            refused
        );
        for (path, body) in [
            (appraisal, "{}".to_string()),
            (
                format!("/agents/{did}/quarantine"),
                json!({"incident": "g-1"}).to_string(),
            ),
        ] {
            let hdr = guardian_header(&gid, &gsk, "POST", &path, ts, body.as_bytes());
            assert_eq!(p.signed("POST", &path, &hdr, Some(&body)).await, refused);
            ts += 1;
        }
        let trust = p.trust(&did).await;
        assert_eq!(
            (trust.state, trust.recovered_at, trust.incident),
            (AgentState::Unassessed, None, None)
        );
        let listed = p.listed(&cwt, &a).await.unwrap();
        assert_eq!(
            (&listed["state"], &listed["confirmed"], &listed["revoked"]),
            (&json!("unassessed"), &json!(false), &json!(revoked))
        );
        assert_eq!(listed["appraised_until"], Value::Null);
    }
}

#[tokio::test]
async fn a_waiting_claim_blocks_nobody() {
    let Some(p) = Plane::enforcing().await else {
        return;
    };
    let (_, first) = p.user(&[READ]).await;
    let (second, seconds) = p.user(&[READ]).await;
    let (owner, cwt) = p.user(&[READ]).await;
    let a = fresh_agent();
    assert_eq!(p.authorize_as(&first, body(&a)).await.0, OK);
    // Another claim takes its place, and the version moves.
    let (st, answer) = p.authorize_as(&seconds, body(&a)).await;
    assert_eq!((st, &answer["state_version"]), (OK, &json!(2)), "{answer}");
    assert_eq!(p.root_of(&a).await, second);
    assert_eq!(p.listed(&first, &a).await, None);
    // The key's agreement settles it.
    let (st, answer) = p
        .authorize_as(&cwt, with_proof(body(&a), &agreement(&a, owner)))
        .await;
    assert_eq!((st, &answer["state"]), (OK, &json!("eligible")), "{answer}");
    assert_eq!(p.minted_for(&a).await, (owner.to_string(), 3));
    for other in [&first, &seconds] {
        assert_eq!(
            p.authorize_as(other, body(&a)).await.0,
            StatusCode::CONFLICT
        );
    }
}

/// The QR code's order: the owner authorizes, the agent learns who, and
/// agrees.
#[tokio::test]
async fn the_agent_reads_its_claim_and_confirms_the_owner() {
    let Some(p) = Plane::enforcing().await else {
        return;
    };
    let (owner, cwt) = p.user(&[READ, DECRYPT]).await;
    let (stranger, _) = p.user(&[READ]).await;
    let a = fresh_agent();
    let not_found = (StatusCode::NOT_FOUND, json!("Delegation not found"));
    assert_eq!(p.claim(&a).await, not_found, "nobody has claimed it");
    assert_eq!(p.confirm(&a, owner).await, not_found);

    let (_, authorized) = p.authorize_as(&cwt, body(&a)).await;
    let username = p
        .store
        .get_user_by_id(&owner)
        .await
        .unwrap()
        .unwrap()
        .username;
    let expected = |state: &str, confirmed: bool| {
        json!({
            "agent": did_key(&a), "owner": owner, "owner_username": username,
            "name": "plane-agent", "entitlements": [READ], "state": state,
            "appraised_until": authorized["appraised_until"], "confirmed": confirmed,
        })
    };
    assert_eq!(p.claim(&a).await, (OK, expected("unassessed", false)));

    // Agreeing to somebody else is no agreement to this claim.
    assert_eq!(p.confirm(&a, stranger).await, not_found);
    assert_eq!(p.mint(&a).await.0, StatusCode::FORBIDDEN);

    assert_eq!(p.confirm(&a, owner).await, (OK, expected("eligible", true)));
    assert_eq!(p.minted_for(&a).await, (owner.to_string(), 2));
    let (st, status) = p.status_of(&a).await;
    assert_eq!((st, &status["state"]), (OK, &json!("eligible")));
    assert_eq!(p.entity_of(&a).await, OK);
    assert_eq!(p.claim(&a).await, (OK, expected("eligible", true)));

    // Repeating it changes nothing, and an owner's renewal needs no proof.
    assert_eq!(p.confirm(&a, owner).await.0, OK);
    let (st, renewed) = p.authorize_as(&cwt, body(&a)).await;
    assert_eq!(
        (st, &renewed["state_version"], &renewed["confirmed"]),
        (OK, &json!(2), &json!(true))
    );
    // It is the owner's to latch now.
    assert_eq!(p.quarantine(&cwt, &did_key(&a), "inc-1").await.0, OK);
    assert_eq!(
        p.confirm(&a, owner).await,
        (StatusCode::FORBIDDEN, json!("Workload quarantined"))
    );
}

#[tokio::test]
async fn claim_and_confirm_answer_only_the_keys_holder() {
    let Some(p) = Plane::enforcing().await else {
        return;
    };
    let (owner, cwt) = p.user(&[READ]).await;
    let (a, other) = (fresh_agent(), fresh_agent());
    let did = did_key(&a);
    assert_eq!(p.authorize_as(&cwt, body(&a)).await.0, OK);
    let now = Utc::now().timestamp();
    let old = now - 400;

    for (case, proof) in [
        ("another key", signed(&other, now, claim_message(&did, now))),
        ("another purpose", agreement(&a, owner)),
        ("too old", signed(&a, old, claim_message(&did, old))),
        ("malformed", "x".into()),
    ] {
        let (st, answer) = p
            .agent_post("/agents/claim", json!({"agent_did": did, "proof": proof}))
            .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{case}: {answer}");
        assert!(!answer.to_string().contains(&owner.to_string()));
    }
    for (case, proof) in [
        (
            "another key",
            signed(&other, now, owner_message(owner, &did, now)),
        ),
        ("another purpose", signed(&a, now, claim_message(&did, now))),
        ("another owner", agreement(&a, Uuid::new_v4())),
    ] {
        let (st, answer) = p
            .agent_post(
                "/agents/confirm",
                json!({"agent_did": did, "owner": owner, "proof": proof}),
            )
            .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{case}: {answer}");
    }
    let (st, _) = p
        .agent_post(
            "/agents/confirm",
            json!({"agent_did": did, "owner": "alice", "proof": agreement(&a, owner)}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(p.trust(&did).await.pending(), "still waiting");
}

/// A delegation from before the rule: in force without the key's agreement,
/// and enforcing changes neither its minting, its renewal nor its latch.
#[tokio::test]
async fn a_delegation_from_before_the_rule_keeps_working_when_enforcing() {
    let Some(p) = Plane::enforcing().await else {
        return;
    };
    let (owner, cwt) = p.user(&[READ]).await;
    let a = fresh_agent();
    let did = did_key(&a);
    let mut row = delegation(&did, owner);
    row.trust.state = AgentState::Eligible;
    row.trust.state_version = 4;
    row.trust.appraised_until = Some(Utc::now().timestamp() + 600);
    p.store.put_agent_row(&row).await.unwrap();

    assert_eq!(p.minted_for(&a).await, (owner.to_string(), 4));
    let (st, renewed) = p.authorize_as(&cwt, authorize_body(&a, "", false)).await;
    assert_eq!(st, OK, "{renewed}");
    assert_eq!(
        (
            &renewed["state"],
            &renewed["state_version"],
            &renewed["confirmed"]
        ),
        (&json!("eligible"), &json!(4), &json!(false))
    );
    assert_eq!(p.minted_for(&a).await, (owner.to_string(), 4));

    // The key agrees: recorded, with the state and version as they are.
    let (st, answer) = p.confirm(&a, owner).await;
    assert_eq!((st, &answer["confirmed"]), (OK, &json!(true)));
    let trust = p.trust(&did).await;
    assert_eq!((trust.state_version, trust.proved_owner), (4, Some(owner)));

    // A pre-v2 row, which has no state: its owner's authorize still upgrades it.
    let b = fresh_agent();
    p.store
        .put_agent_row(&delegation(&did_key(&b), owner))
        .await
        .unwrap();
    let (st, answer) = p.authorize_as(&cwt, body(&b)).await;
    assert_eq!((st, &answer["state"]), (OK, &json!("eligible")), "{answer}");
    assert_eq!(p.quarantine(&cwt, &did_key(&b), "inc-1").await.0, OK);
}

/// A revoked or expired delegation of another owner.
#[tokio::test]
async fn a_dead_delegation_is_taken_over_by_the_keys_agreement() {
    let Some(mut p) = Plane::new().await else {
        return;
    };
    for (mode, expired) in [
        (Mode::Log, false),
        (Mode::Log, true),
        (Mode::Enforce, false),
        (Mode::Enforce, true),
    ] {
        p.set_mode(mode);
        let (former, formers) = p.user(&[READ]).await;
        let (owner, cwt) = p.user(&[READ]).await;
        let (a, b) = (fresh_agent(), fresh_agent());
        for sk in [&a, &b] {
            let (st, _) = p
                .authorize_as(&formers, with_proof(body(sk), &agreement(sk, former)))
                .await;
            assert_eq!(st, OK);
            if expired {
                p.expire(sk).await;
            } else {
                assert_eq!(p.revoke(&formers, sk).await, StatusCode::NO_CONTENT);
            }
        }
        // With the agreement: in force at once.
        let (st, answer) = p
            .authorize_as(&cwt, with_proof(body(&a), &agreement(&a, owner)))
            .await;
        assert_eq!((st, &answer["state"]), (OK, &json!("eligible")), "{answer}");
        assert_eq!(p.minted_for(&a).await.0, owner.to_string());

        // Without it: as before in log mode, waiting when enforcing.
        let (st, answer) = p.authorize_as(&cwt, body(&b)).await;
        assert_eq!(st, OK, "{answer}");
        assert_eq!(answer["confirmed"], json!(false));
        assert_eq!(p.root_of(&b).await, owner);
        if mode == Mode::Log {
            assert_eq!(p.minted_for(&b).await.0, owner.to_string());
            continue;
        }
        assert_eq!(
            p.mint(&b).await,
            (StatusCode::FORBIDDEN, json!(UNCONFIRMED))
        );
        // The key's last agreement was to its former owner, who needs no new
        // one and finds nothing in the way.
        let (st, answer) = p.authorize_as(&formers, body(&b)).await;
        assert_eq!(
            (st, &answer["state"], &answer["confirmed"]),
            (OK, &json!("eligible"), &json!(true)),
            "{answer}"
        );
        assert_eq!(p.minted_for(&b).await.0, former.to_string());
        assert_eq!(p.confirm(&b, owner).await.0, StatusCode::NOT_FOUND);
    }
}

/// A live delegation the key never agreed to gives way to an owner it agrees
/// to, and to nobody else.
#[tokio::test]
async fn an_unproved_live_delegation_gives_way_only_to_the_keys_agreement() {
    let Some(p) = Plane::new().await else { return };
    let (_, claimants) = p.user(&[READ]).await;
    let (owner, cwt) = p.user(&[READ]).await;
    let a = fresh_agent();
    let did = did_key(&a);
    assert_eq!(p.authorize_as(&claimants, body(&a)).await.0, OK);
    let (_, before) = p.minted_for(&a).await;

    let conflict = (StatusCode::CONFLICT, json!("Delegation already exists"));
    assert_eq!(p.authorize_as(&cwt, body(&a)).await, conflict);
    let (st, answer) = p
        .authorize_as(&cwt, with_proof(body(&a), &agreement(&a, owner)))
        .await;
    assert_eq!(st, OK, "{answer}");
    let (account, after) = p.minted_for(&a).await;
    assert_eq!(account, owner.to_string());
    assert!(after > before, "the claimant's tokens no longer match");
    assert_eq!(
        p.quarantine(&claimants, &did, "inc-1").await.0,
        StatusCode::FORBIDDEN
    );

    // Agreed to, it stands: a second agreement moves nothing while it is live.
    let (stranger, strangers) = p.user(&[READ]).await;
    assert_eq!(
        p.authorize_as(&strangers, with_proof(body(&a), &agreement(&a, stranger)))
            .await,
        conflict
    );
    assert_eq!(p.root_of(&a).await, owner);
}

/// The latch and a recovery are on the key: its own signature lifts neither.
#[tokio::test]
async fn the_keys_agreement_is_no_way_out_of_quarantine() {
    let Some(p) = Plane::new().await else { return };
    let (_, first) = p.user(&[READ]).await;
    let (owner, cwt) = p.user(&[READ]).await;
    let a = fresh_agent();
    let did = did_key(&a);
    assert_eq!(p.authorize_as(&first, body(&a)).await.0, OK);
    assert_eq!(p.quarantine(&first, &did, "inc-1").await.0, OK);
    assert_eq!(
        p.authorize_as(&cwt, with_proof(body(&a), &agreement(&a, owner)))
            .await,
        (StatusCode::FORBIDDEN, json!("Workload quarantined"))
    );
    assert_eq!(
        p.recover(("X-Auth-Token", &first), &did, "inc-1").await.0,
        OK
    );
    assert_eq!(
        p.authorize_as(&cwt, with_proof(body(&a), &agreement(&a, owner)))
            .await,
        (
            StatusCode::FORBIDDEN,
            json!("Forbidden: agent was recovered; only a Guardian may appraise it")
        )
    );
}

/// The agreement is stored as the account it names, so a row whose owner was
/// changed by a release that does not know the attribute is not agreed to.
#[tokio::test]
async fn an_agreement_never_carries_over_to_another_owner() {
    let Some(mut p) = Plane::new().await else {
        return;
    };
    let (former, formers) = p.user(&[READ]).await;
    let (_, cwt) = p.user(&[READ]).await;
    let a = fresh_agent();
    let (st, _) = p
        .authorize_as(&formers, with_proof(body(&a), &agreement(&a, former)))
        .await;
    assert_eq!(st, OK);
    assert_eq!(p.revoke(&formers, &a).await, StatusCode::NO_CONTENT);
    // Log mode writes the attributes 0.60.0 wrote.
    assert_eq!(p.authorize_as(&cwt, body(&a)).await.0, OK);
    assert_eq!(p.trust(&did_key(&a)).await.proved_owner, Some(former));
    p.set_mode(Mode::Enforce);
    let listed = p.listed(&cwt, &a).await.unwrap();
    assert_eq!(
        (&listed["state"], &listed["confirmed"]),
        (&json!("eligible"), &json!(false))
    );
}

/// Back in log mode, a claim that waited still waits for the key, or for its
/// owner to authorize again.
#[tokio::test]
async fn a_claim_that_waits_survives_a_change_of_mode() {
    let Some(mut p) = Plane::enforcing().await else {
        return;
    };
    let (owner, cwt) = p.user(&[READ]).await;
    let (a, b) = (fresh_agent(), fresh_agent());
    for sk in [&a, &b] {
        assert_eq!(p.authorize_as(&cwt, body(sk)).await.0, OK);
    }
    p.set_mode(Mode::Log);
    assert_eq!(
        p.mint(&a).await,
        (StatusCode::FORBIDDEN, json!(UNCONFIRMED))
    );
    assert_eq!(p.confirm(&a, owner).await.0, OK);
    assert_eq!(p.minted_for(&a).await.0, owner.to_string());
    let (st, answer) = p.authorize_as(&cwt, body(&b)).await;
    assert_eq!((st, &answer["state"]), (OK, &json!("eligible")));
    assert_eq!(p.minted_for(&b).await.0, owner.to_string());
}

/// A claim of a deleted account is no claim.
#[tokio::test]
async fn a_deleted_owners_claim_cannot_be_confirmed() {
    let Some(p) = Plane::enforcing().await else {
        return;
    };
    let a = fresh_agent();
    // An owner without a `credentials` row, as after a deletion.
    let gone = Uuid::new_v4();
    let mut row = delegation(&did_key(&a), gone);
    row.trust.state_version = 1;
    row.trust.appraised_until = Some(Utc::now().timestamp() + 600);
    assert!(row.trust.pending());
    p.store.put_agent_row(&row).await.unwrap();
    assert_eq!(p.claim(&a).await.0, StatusCode::NOT_FOUND);
    assert_eq!(p.confirm(&a, gone).await.0, StatusCode::NOT_FOUND);
    assert!(p.trust(&did_key(&a)).await.pending());
}

/// The platform refuses an agent whose `state_version` is below the highest
/// it has seen for the DID, so no way a DID changes hands may lower it.
#[tokio::test]
async fn the_version_never_goes_down_whoever_claims_the_key() {
    let Some(mut p) = Plane::enforcing().await else {
        return;
    };
    for same_owner in [true, false] {
        for end in ["revoked", "expired", "account deleted"] {
            if same_owner && end == "account deleted" {
                continue; // That owner is gone.
            }
            let case = format!("{end}, same owner: {same_owner}");
            let (first, firsts) = p.user(&[READ]).await;
            let (other, others) = p.user(&[READ]).await;
            let (_, passer_by) = p.user(&[READ]).await;
            let a = fresh_agent();
            let did = did_key(&a);

            // A delegation from before the rule, some versions old.
            p.set_mode(Mode::Log);
            for swarm in ["kit-1", "kit-2", "kit-3"] {
                let body = authorize_body(&a, swarm, false);
                assert_eq!(p.authorize_as(&firsts, body).await.0, OK, "{case}");
            }
            let mut seen = p.state_version(&did).await;
            assert_eq!(p.minted_for(&a).await, (first.to_string(), seen));
            p.set_mode(Mode::Enforce);
            match end {
                "revoked" => assert_eq!(p.revoke(&firsts, &a).await, StatusCode::NO_CONTENT),
                "expired" => p.expire(&a).await,
                _ => {
                    let now = Utc::now().timestamp();
                    let deletion = format!("{first}.{}", "a".repeat(32));
                    p.store
                        .tombstone_account(&first, &deletion, None, now)
                        .await
                        .unwrap();
                    // Twice, as the sweep repeats.
                    for now in [now, now + 1] {
                        let swept = p.store.revoke_and_scrub_delegations_of(&first, now).await;
                        assert_eq!(swept.unwrap(), 1, "{case}");
                    }
                }
            }
            let ended = p.state_version(&did).await;
            assert!(ended >= seen, "{case}: {ended} after {seen}");
            seen = ended;

            // Claimed, claimed over by another account, claimed back.
            let (owner, cwt) = if same_owner {
                (first, &firsts)
            } else {
                (other, &others)
            };
            for claimant in [cwt, &passer_by, cwt] {
                let (st, answer) = p.authorize_as(claimant, body(&a)).await;
                assert_eq!((st, &answer["confirmed"]), (OK, &json!(false)), "{case}");
                let version = p.state_version(&did).await;
                assert!(version > seen, "{case}: {version} after {seen}");
                seen = version;
            }
            let (st, answer) = p.confirm(&a, owner).await;
            assert_eq!((st, &answer["confirmed"]), (OK, &json!(true)), "{case}");
            let version = p.state_version(&did).await;
            assert!(version > seen, "{case}: {version} after {seen}");
            // What the token says is what the platform is told.
            assert_eq!(p.minted_for(&a).await, (owner.to_string(), version));
            let (_, status) = p.status_of(&a).await;
            assert_eq!(status["state_version"], json!(version), "{case}");
        }
    }
}
