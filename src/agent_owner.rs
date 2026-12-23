//! The agent key's agreement to act for an owner (contract v3).
//!
//! `POST /agents/authorize` is the owner's word. The agent gives its own by
//! signing a message that names the owner ([`owner_message`]), and that
//! signature reaches identity in one of two ways:
//!
//! - as `proof` in the authorize itself, when the agent knows its owner by
//!   then (`arkavo agent authorize` holds both the key and the sign-in);
//! - from the agent afterwards, when it learns its owner only from the
//!   authorize (a scanned QR code): `POST /agents/claim` tells the key's
//!   holder who claims it, and `POST /agents/confirm` carries the agreement.
//!
//! An authorize the key has not agreed to is written as a claim that waits
//! (`AgentTrust::pending`): it mints nothing, gives way to any other owner,
//! and can be neither appraised nor quarantined. `AGENT_OWNER_PROOF=log`
//! writes it as an ordinary delegation instead and logs it.

use crate::AppState;
use crate::agent::{AgentError, db_err, extract_ed25519_pubkey, is_live, key_of, validate_did_key};
use crate::constants::AGENT_OWNER_PROOF_MAX_AGE_SECONDS;
use crate::db::{AgentDelegation, AgentState, DynamoDBError};
use crate::guardian::refuse_guardian;
use axum::Json;
use axum::extract::Extension;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::Signature;
use log::info;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// `AGENT_OWNER_PROOF`: what an authorize the agent's key has not agreed to
/// becomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// A delegation, as before contract v3, and a log line. The default.
    #[default]
    Log,
    /// A claim that waits for the key to agree.
    Enforce,
}

impl Mode {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim) {
            None | Some("") | Some("log") => Ok(Mode::Log),
            Some("enforce") => Ok(Mode::Enforce),
            Some(other) => Err(format!(
                "AGENT_OWNER_PROOF must be log or enforce, not {other:?}"
            )),
        }
    }
}

/// The bytes an agent key signs to agree to act for `owner`:
/// `arkavo-agent-owner \n owner_uuid \n agent_did \n unix_ts`. The time
/// keeps an old agreement from counting again once the key has moved on.
pub(crate) fn owner_message(owner: Uuid, agent_did: &str, unix_ts: i64) -> Vec<u8> {
    format!(
        "arkavo-agent-owner\n{}\n{agent_did}\n{unix_ts}",
        owner.hyphenated()
    )
    .into_bytes()
}

/// The bytes an agent key signs to ask who claims it:
/// `arkavo-agent-claim \n agent_did \n unix_ts`.
pub(crate) fn claim_message(agent_did: &str, unix_ts: i64) -> Vec<u8> {
    format!("arkavo-agent-claim\n{agent_did}\n{unix_ts}").into_bytes()
}

/// Check that `proof` (`<unix_ts>.<base64url, no padding, Ed25519
/// signature>`) is a recent signature by `agent_did`'s key over
/// `message(unix_ts)`. The error is the reason, for the caller's answer.
fn verify_key_proof(
    agent_did: &str,
    proof: &str,
    now: i64,
    message: impl FnOnce(i64) -> Vec<u8>,
) -> Result<(), String> {
    let malformed = || "proof must be <unix seconds>.<base64url signature>".to_string();
    let (unix_ts, signature) = proof.split_once('.').ok_or_else(malformed)?;
    let unix_ts: i64 = unix_ts.parse().map_err(|_| malformed())?;
    let signature: [u8; 64] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| malformed())?
        .try_into()
        .map_err(|_| malformed())?;
    if unix_ts.abs_diff(now) > AGENT_OWNER_PROOF_MAX_AGE_SECONDS {
        return Err(format!(
            "proof was signed more than {AGENT_OWNER_PROOF_MAX_AGE_SECONDS} s from now"
        ));
    }
    let does_not_verify = || "proof is not the agent key's signature over this request".to_string();
    let key = extract_ed25519_pubkey(agent_did).map_err(|_| does_not_verify())?;
    key_of(&key)
        .map_err(|_| does_not_verify())?
        .verify_strict(&message(unix_ts), &Signature::from_bytes(&signature))
        .map_err(|_| does_not_verify())
}

/// Check an owner agreement: `proof` is `agent_did`'s own, recent, and names
/// `owner`.
pub(crate) fn verify_owner_proof(
    owner: Uuid,
    agent_did: &str,
    proof: &str,
    now: i64,
) -> Result<(), String> {
    verify_key_proof(agent_did, proof, now, |ts| {
        owner_message(owner, agent_did, ts)
    })
}

#[derive(Debug, Deserialize)]
pub struct ClaimRequest {
    pub agent_did: String,
    /// The agent key's signature over [`claim_message`].
    pub proof: String,
}

#[derive(Debug, Deserialize)]
pub struct ConfirmRequest {
    pub agent_did: String,
    /// The account UUID the agent agrees to act for.
    pub owner: String,
    /// The agent key's signature over [`owner_message`].
    pub proof: String,
}

/// Who claims an agent and for what; the answer to both routes.
#[derive(Debug, Serialize)]
pub struct AgentClaim {
    pub agent: String,
    pub owner: String,
    /// The owner's username now: a label for the person to read. `owner` is
    /// what the agent agrees to.
    pub owner_username: String,
    pub name: String,
    pub entitlements: Vec<String>,
    /// `unassessed` while the claim waits.
    pub state: &'static str,
    /// When the owner's appraisal ends, waiting or not.
    pub appraised_until: Option<i64>,
    /// The agent's key has agreed to `owner`.
    pub confirmed: bool,
}

impl AgentClaim {
    fn of(d: AgentDelegation, owner_username: String, now: i64) -> Self {
        Self {
            confirmed: d.owner_proved(),
            state: d.trust.effective(now).as_str(),
            appraised_until: d.trust.appraised_until,
            owner: d.root_user_id.to_string(),
            owner_username,
            agent: d.agent_did,
            name: d.name,
            entitlements: d.entitlements,
        }
    }
}

/// The live delegation or claim on `did` and its owner's username. An
/// unknown DID, a dead delegation and one of a deleted account are all 404.
async fn live_claim(
    app_state: &AppState,
    did: &str,
    now: i64,
) -> Result<(AgentDelegation, String), AgentError> {
    let d = app_state
        .db_store
        .get_agent_delegation(did)
        .await
        .map_err(db_err)?
        .filter(|d| is_live(d, now))
        .ok_or(AgentError::DelegationNotFound)?;
    let owner = app_state
        .db_store
        .get_user_by_id(&d.root_user_id)
        .await
        .map_err(db_err)?
        .ok_or(AgentError::DelegationNotFound)?;
    Ok((d, owner.username))
}

/// POST /agents/claim — the agent asks who claims it. The proof is the only
/// credential, so only the key's holder learns the owner's account.
pub async fn read_claim(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    Json(req): Json<ClaimRequest>,
) -> Result<impl IntoResponse, AgentError> {
    refuse_guardian(&headers)?;
    validate_did_key(&req.agent_did)?;
    let now = Utc::now().timestamp();
    verify_key_proof(&req.agent_did, &req.proof, now, |ts| {
        claim_message(&req.agent_did, ts)
    })
    .map_err(AgentError::InvalidProof)?;
    let (d, username) = live_claim(&app_state, &req.agent_did, now).await?;
    Ok(Json(AgentClaim::of(d, username, now)))
}

/// POST /agents/confirm — the agent agrees to act for `owner`. A claim that
/// waited for it becomes `eligible` until the appraisal it holds ends; a
/// delegation already in force only has the agreement recorded. It never
/// touches another account's claim: when `owner` is not the one on the row
/// the answer is 404, as for no claim at all. Repeating it changes nothing.
pub async fn confirm_owner(
    Extension(app_state): Extension<AppState>,
    headers: HeaderMap,
    Json(req): Json<ConfirmRequest>,
) -> Result<impl IntoResponse, AgentError> {
    refuse_guardian(&headers)?;
    validate_did_key(&req.agent_did)?;
    let owner = Uuid::parse_str(&req.owner)
        .map_err(|_| AgentError::InvalidRequest("owner must be an account UUID".into()))?;
    let now = Utc::now().timestamp();
    verify_owner_proof(owner, &req.agent_did, &req.proof, now).map_err(AgentError::InvalidProof)?;
    // Conditioned on the version read; on a conflict, read and decide again.
    for _ in 0..3 {
        let (d, username) = live_claim(&app_state, &req.agent_did, now).await?;
        if d.root_user_id != owner {
            return Err(AgentError::DelegationNotFound);
        }
        if d.trust.state == AgentState::Quarantined {
            return Err(AgentError::WorkloadQuarantined);
        }
        let pending = d.trust.pending();
        if d.owner_proved() && !pending {
            return Ok(Json(AgentClaim::of(d, username, now)));
        }
        match app_state
            .db_store
            .confirm_agent_owner(&req.agent_did, owner, d.trust.state_version, pending, now)
            .await
        {
            Ok(confirmed) => {
                info!(
                    "Agent {} agreed to act for owner {} (state_version {})",
                    req.agent_did, owner, confirmed.trust.state_version
                );
                return Ok(Json(AgentClaim::of(confirmed, username, now)));
            }
            Err(DynamoDBError::ConditionalConflict) => continue,
            Err(e) => return Err(db_err(e)),
        }
    }
    Err(AgentError::Conflict(
        "agent changed concurrently; retry".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_plane_tests::{b64url, did_key, fresh_agent};
    use ed25519_dalek::Signer;

    const NOW: i64 = 1_790_000_000;

    #[test]
    fn owner_proof_mode_is_log_or_enforce() {
        for log in [None, Some(""), Some(" log ")] {
            assert_eq!(Mode::parse(log), Ok(Mode::Log), "{log:?}");
        }
        assert_eq!(Mode::parse(Some("enforce")), Ok(Mode::Enforce));
        for bad in ["on", "Enforce", "true"] {
            assert!(Mode::parse(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_signed_messages_are_contract_v3() {
        let owner = Uuid::parse_str("0f0e0d0c-0b0a-4908-8706-050403020100").unwrap();
        assert_eq!(
            owner_message(owner, "did:key:z6Mkexample", NOW),
            b"arkavo-agent-owner\n0f0e0d0c-0b0a-4908-8706-050403020100\n\
did:key:z6Mkexample\n1790000000"
                .to_vec()
        );
        assert_eq!(
            claim_message("did:key:z6Mkexample", NOW),
            b"arkavo-agent-claim\ndid:key:z6Mkexample\n1790000000".to_vec()
        );
    }

    #[test]
    fn an_owner_proof_is_the_keys_own_recent_and_names_the_owner() {
        let (agent, other) = (fresh_agent(), fresh_agent());
        let (owner, stranger) = (Uuid::new_v4(), Uuid::new_v4());
        let did = did_key(&agent);
        let sign = |sk: &ed25519_dalek::SigningKey, message: Vec<u8>, ts: i64| {
            format!("{ts}.{}", b64url(&sk.sign(&message).to_bytes()))
        };
        let good = sign(&agent, owner_message(owner, &did, NOW), NOW);
        let check = |owner, proof: &str, now| verify_owner_proof(owner, &did, proof, now);
        assert_eq!(check(owner, &good, NOW), Ok(()));
        assert_eq!(check(owner, &good, NOW + 300), Ok(()));
        assert_eq!(check(owner, &good, NOW - 300), Ok(()));
        for now in [NOW + 301, NOW - 301] {
            let err = check(owner, &good, now).unwrap_err();
            assert!(err.contains("more than 300 s"), "{err}");
        }

        let not_the_keys = "proof is not the agent key's signature over this request";
        for (case, proof) in [
            ("another owner", good.clone()),
            (
                "another key",
                sign(&other, owner_message(stranger, &did, NOW), NOW),
            ),
            (
                "another agent",
                sign(&agent, owner_message(stranger, &did_key(&other), NOW), NOW),
            ),
            (
                "another purpose",
                sign(&agent, claim_message(&did, NOW), NOW),
            ),
            (
                "another time",
                sign(&agent, owner_message(stranger, &did, NOW - 1), NOW),
            ),
        ] {
            assert_eq!(
                check(stranger, &proof, NOW).unwrap_err(),
                not_the_keys,
                "{case}"
            );
        }

        let signature = good.split_once('.').unwrap().1;
        for bad in [
            String::new(),
            NOW.to_string(),
            format!("{NOW}."),
            format!(".{signature}"),
            format!("soon.{signature}"),
            format!("{NOW}.{}", &signature[1..]),
            format!("{NOW}.{signature}="),
            signature.to_string(),
        ] {
            let err = check(owner, &bad, NOW).unwrap_err();
            assert!(err.contains("<unix seconds>"), "{bad:?}: {err}");
        }
    }
}
