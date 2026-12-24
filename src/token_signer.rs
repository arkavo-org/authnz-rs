//! Which key signs each token (#208): the ES256 key from the PEM files, or
//! the ML-DSA-87 key in AWS KMS.
//!
//! - `TOKEN_SIGNER` = `pem` (default) or `kms`; anything else fails startup.
//!   This build signs in `pem` mode only: `kms` (the switch, Phase 2) also
//!   needs ML-DSA-87 id_tokens and fails startup until those are built.
//! - `TOKEN_SIGNER_KMS_KEY_ARN`: the KMS key, by ARN. In `pem` mode it is
//!   optional (Phase 1): its public key is published verify-only in
//!   `cose-keys` (never `jwks.json`, see [`crate::keys::KeySet::jwks_keys`])
//!   and it signs only the canary's tokens.
//! - `MLDSA_CANARY_ACCOUNTS` (account UUIDs) and `MLDSA_CANARY_CLIENT_IDS`
//!   (OIDC client ids, for service tokens): whose tokens the KMS key signs in
//!   `pem` mode, so a real ML-DSA-87 token reaches the running verifiers
//!   before the switch. Empty by default. A malformed entry, or a list
//!   without the key ARN, fails startup. A failed KMS signature fails that
//!   token's mint (never an ES256 fallback, so the canary stays honest) and
//!   touches no one else's sign-in. Each canary signature is logged with the
//!   `kid` and the time it took, never the token.
//! - Everything for a canary account is ML-DSA-87: its passkey and renewed
//!   tokens, OIDC access tokens, DeviceCheck tokens, agent tokens whose root
//!   it is, purpose tokens and passkey credential attestations. Its
//!   id_tokens stay ES256 in Phase 1: `jwks.json` lists no ML-DSA key yet.

use crate::cwt::{ArkavoClaims, CwtError};
use crate::kms_signer::MlDsa87KmsSigner;
use crate::signer::AsyncCoseSigner;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use log::info;
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

pub const ENV_TOKEN_SIGNER: &str = "TOKEN_SIGNER";
pub const ENV_KMS_KEY_ARN: &str = "TOKEN_SIGNER_KMS_KEY_ARN";
pub const ENV_CANARY_ACCOUNTS: &str = "MLDSA_CANARY_ACCOUNTS";
pub const ENV_CANARY_CLIENT_IDS: &str = "MLDSA_CANARY_CLIENT_IDS";

/// Which key signs every token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The ES256 key from `ENCODING_KEY_PATH` (and the canary's KMS key).
    Pem,
    /// The KMS key, for every token. Not in this build.
    Kms,
}

/// The parsed settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerConfig {
    pub mode: Mode,
    pub kms_key_arn: Option<String>,
    pub canary_accounts: HashSet<Uuid>,
    pub canary_clients: HashSet<String>,
}

fn list(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

impl SignerConfig {
    /// Read the four settings through `get` (the environment in `main`).
    pub fn parse(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mode = match get(ENV_TOKEN_SIGNER).as_deref().map(str::trim) {
            None | Some("") | Some("pem") => Mode::Pem,
            Some("kms") => Mode::Kms,
            Some(other) => {
                return Err(format!(
                    "{ENV_TOKEN_SIGNER} must be pem or kms, not {}",
                    other.escape_default()
                ));
            }
        };
        let kms_key_arn = get(ENV_KMS_KEY_ARN)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(arn) = &kms_key_arn
            && !(arn.starts_with("arn:") && arn.contains(":key/"))
        {
            return Err(format!(
                "{ENV_KMS_KEY_ARN} must be a KMS key ARN (arn:…:key/…), not an alias"
            ));
        }
        let canary_accounts = list(get(ENV_CANARY_ACCOUNTS))
            .iter()
            .map(|s| {
                Uuid::parse_str(s).map_err(|_| {
                    format!(
                        "{ENV_CANARY_ACCOUNTS}: {} is not an account id",
                        s.escape_default()
                    )
                })
            })
            .collect::<Result<HashSet<_>, _>>()?;
        let canary_clients: HashSet<String> =
            list(get(ENV_CANARY_CLIENT_IDS)).into_iter().collect();
        if let Some(bad) = canary_clients
            .iter()
            .find(|c| c.len() > 128 || !c.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(format!(
                "{ENV_CANARY_CLIENT_IDS}: {} is not a client id",
                bad.escape_default()
            ));
        }
        let has_canary = !canary_accounts.is_empty() || !canary_clients.is_empty();
        match mode {
            Mode::Pem if has_canary && kms_key_arn.is_none() => {
                return Err(format!(
                    "{ENV_CANARY_ACCOUNTS} / {ENV_CANARY_CLIENT_IDS} need {ENV_KMS_KEY_ARN}"
                ));
            }
            Mode::Kms if kms_key_arn.is_none() => {
                return Err(format!("{ENV_TOKEN_SIGNER}=kms needs {ENV_KMS_KEY_ARN}"));
            }
            _ => {}
        }
        Ok(Self {
            mode,
            kms_key_arn,
            canary_accounts,
            canary_clients,
        })
    }

    /// Whether any canary is listed.
    pub fn has_canary(&self) -> bool {
        !self.canary_accounts.is_empty() || !self.canary_clients.is_empty()
    }
}

/// Whom a token is for, which decides whether the canary key signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signee {
    Account(Uuid),
    Client(String),
    Nobody,
}

/// The account (or service client) a CWT is for: the `client:` subject of
/// a service token; else the account the claims name (`arkavo_account_id`);
/// else a bare or `arkavo:` UUID subject; else an agent's root account (the
/// first entry of its `chain`).
pub fn signee_of(claims: &ArkavoClaims) -> Signee {
    if let Some(client) = claims.sub.strip_prefix("client:") {
        return Signee::Client(client.to_string());
    }
    let account = |s: &str| Uuid::parse_str(s.strip_prefix("arkavo:").unwrap_or(s)).ok();
    if let Some(id) = claims.custom.arkavo_account_id.as_deref().and_then(account) {
        return Signee::Account(id);
    }
    if let Some(id) = account(&claims.sub) {
        return Signee::Account(id);
    }
    claims
        .custom
        .arkavo_npe
        .as_ref()
        .and_then(|npe| npe.chain.as_ref())
        .and_then(|chain| chain.first())
        .and_then(|root| account(root))
        .map_or(Signee::Nobody, Signee::Account)
}

/// The signer of every token identity mints.
pub struct TokenSigners {
    es256: Arc<p256::ecdsa::SigningKey>,
    es256_kid: Vec<u8>,
    kms: Option<Arc<MlDsa87KmsSigner>>,
    canary_accounts: HashSet<Uuid>,
    canary_clients: HashSet<String>,
}

/// The key a token is signed with.
struct Pick<'a> {
    key: &'a dyn AsyncCoseSigner,
    kid: &'a [u8],
    canary: bool,
}

impl TokenSigners {
    /// ES256 for everyone.
    pub fn es256(key: Arc<p256::ecdsa::SigningKey>, kid: Vec<u8>) -> Self {
        Self {
            es256: key,
            es256_kid: kid,
            kms: None,
            canary_accounts: HashSet::new(),
            canary_clients: HashSet::new(),
        }
    }

    /// ES256 for everyone but the canary, whose tokens `kms` signs. Without
    /// `kms` (its key could not be read at startup) the canary is off.
    pub fn with_canary(
        key: Arc<p256::ecdsa::SigningKey>,
        kid: Vec<u8>,
        kms: Option<Arc<MlDsa87KmsSigner>>,
        canary_accounts: HashSet<Uuid>,
        canary_clients: HashSet<String>,
    ) -> Self {
        let on = kms.is_some();
        Self {
            es256: key,
            es256_kid: kid,
            kms,
            canary_accounts: if on { canary_accounts } else { HashSet::new() },
            canary_clients: if on { canary_clients } else { HashSet::new() },
        }
    }

    fn pick(&self, who: &Signee) -> Pick<'_> {
        let canary = match who {
            Signee::Account(id) => self.canary_accounts.contains(id),
            Signee::Client(id) => self.canary_clients.contains(id),
            Signee::Nobody => false,
        };
        match (&self.kms, canary) {
            (Some(kms), true) => Pick {
                key: kms.as_ref(),
                kid: kms.kid(),
                canary: true,
            },
            _ => Pick {
                key: self.es256.as_ref(),
                kid: &self.es256_kid,
                canary: false,
            },
        }
    }

    fn log_canary(pick: &Pick<'_>, what: &str, who: &Signee, started: std::time::Instant) {
        if pick.canary {
            let who = match who {
                Signee::Account(id) => format!("user_id={id}"),
                Signee::Client(id) => format!("client_id={}", id.escape_default()),
                Signee::Nobody => "nobody".to_string(),
            };
            info!(
                "mldsa87_canary signed={what} {who} kid={} ms={}",
                URL_SAFE_NO_PAD.encode(pick.kid),
                started.elapsed().as_millis()
            );
        }
    }

    /// Sign a CWT with the key [`signee_of`] its claims picks.
    pub async fn mint_cwt(&self, claims: &ArkavoClaims) -> Result<Vec<u8>, CwtError> {
        let who = signee_of(claims);
        let pick = self.pick(&who);
        let started = std::time::Instant::now();
        let bytes = crate::cwt::mint_with(claims, pick.key, pick.kid).await?;
        Self::log_canary(&pick, "cwt", &who, started);
        Ok(bytes)
    }

    /// Sign a purpose token for `account`.
    pub async fn mint_purpose(
        &self,
        profile: &crate::purpose_token::Profile,
        claims: &crate::purpose_token::Claims,
        account: &Uuid,
    ) -> Result<Vec<u8>, CwtError> {
        let who = Signee::Account(*account);
        let pick = self.pick(&who);
        let started = std::time::Instant::now();
        let bytes = crate::purpose_token::mint_with(profile, claims, pick.key, pick.kid).await?;
        Self::log_canary(&pick, profile.name, &who, started);
        Ok(bytes)
    }

    /// Sign a passkey credential attestation for `account`.
    pub async fn mint_attestation(
        &self,
        attestation: &crate::credential_attestation::CredentialAttestation,
        account: &Uuid,
    ) -> Result<Vec<u8>, CwtError> {
        let who = Signee::Account(*account);
        let pick = self.pick(&who);
        let started = std::time::Instant::now();
        let bytes =
            crate::credential_attestation::mint_with(attestation, pick.key, pick.kid).await?;
        Self::log_canary(&pick, "credential_attestation", &who, started);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms_signer::LocalMu;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    const ARN: &str = "arn:aws:kms:us-east-1:000000000000:key/00000000-0000-0000-0000-000000000000";
    const ACCOUNT: &str = "5c1f0e7a-2b8d-4c0f-9a51-3f2b6d8e4a10";

    #[test]
    fn the_default_is_pem_with_no_canary() {
        let c = SignerConfig::parse(env(&[])).unwrap();
        assert_eq!(c.mode, Mode::Pem);
        assert!(c.kms_key_arn.is_none() && !c.has_canary());
    }

    #[test]
    fn bad_settings_fail_startup() {
        for bad in [
            vec![(ENV_TOKEN_SIGNER, "hsm")],
            vec![(ENV_TOKEN_SIGNER, "kms")],
            vec![(ENV_KMS_KEY_ARN, "alias/token-key")],
            vec![(ENV_CANARY_ACCOUNTS, ACCOUNT)],
            vec![(ENV_KMS_KEY_ARN, ARN), (ENV_CANARY_ACCOUNTS, "not-a-uuid")],
            vec![(ENV_KMS_KEY_ARN, ARN), (ENV_CANARY_CLIENT_IDS, "has space")],
            vec![(ENV_CANARY_CLIENT_IDS, "catalog-node")],
        ] {
            assert!(SignerConfig::parse(env(&bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_canary_needs_the_key_and_reads_both_lists() {
        let c = SignerConfig::parse(env(&[
            (ENV_KMS_KEY_ARN, ARN),
            (ENV_CANARY_ACCOUNTS, &format!(" {ACCOUNT} ,")),
            (ENV_CANARY_CLIENT_IDS, "test-client"),
        ]))
        .unwrap();
        assert!(c.canary_accounts.contains(&ACCOUNT.parse().unwrap()));
        assert!(c.canary_clients.contains("test-client"));
    }

    fn claims(sub: &str) -> ArkavoClaims {
        ArkavoClaims::auth("https://identity.example", sub, 1, None)
    }

    #[test]
    fn the_signee_is_the_account_the_token_is_for() {
        let id: Uuid = ACCOUNT.parse().unwrap();
        assert_eq!(signee_of(&claims(ACCOUNT)), Signee::Account(id));
        assert_eq!(
            signee_of(&claims(&format!("arkavo:{ACCOUNT}"))),
            Signee::Account(id)
        );
        assert_eq!(
            signee_of(&claims("client:catalog-node")),
            Signee::Client("catalog-node".into())
        );
        assert_eq!(signee_of(&claims("did:key:z6Mk")), Signee::Nobody);
        let mut agent = claims("did:key:z6Mk");
        agent.custom.arkavo_npe = Some(crate::cwt::ArkavoNpe {
            npe_type: "agent".into(),
            class: None,
            attestation_expiry: None,
            device_id: None,
            app_id_hash: None,
            app_env: None,
            key_policy_verified: None,
            delegation_id: None,
            depth: Some(1),
            chain: Some(vec![format!("arkavo:{ACCOUNT}"), "did:key:z6Mk".into()]),
        });
        assert_eq!(signee_of(&agent), Signee::Account(id));
    }

    fn signers(accounts: &[Uuid], clients: &[&str]) -> (TokenSigners, crate::keys::KeySet) {
        let es = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let es_kid = crate::keys::thumbprint_kid(es.verifying_key()).unwrap();
        let (mu, public_key) = LocalMu::generate();
        let kms = MlDsa87KmsSigner::with_mu_signer(public_key.clone(), Box::new(mu)).unwrap();
        let mut set = crate::keys::KeySet::new(*es.verifying_key(), es_kid.clone());
        set.add_verify_only_key(
            crate::keys::VerifyKey::ml_dsa_87(public_key).unwrap(),
            kms.kid().to_vec(),
        )
        .unwrap();
        let signers = TokenSigners::with_canary(
            Arc::new(es),
            es_kid,
            Some(Arc::new(kms)),
            accounts.iter().copied().collect(),
            clients.iter().map(|c| c.to_string()).collect(),
        );
        (signers, set)
    }

    fn alg_of(token: &[u8]) -> Option<coset::Algorithm> {
        use coset::CborSerializable;
        let inner = token.strip_prefix(&crate::cwt::CWT_TAG_PREFIX[..]).unwrap();
        coset::CoseSign1::from_slice(inner)
            .unwrap()
            .protected
            .header
            .alg
    }

    #[tokio::test]
    async fn only_the_canary_is_signed_with_ml_dsa_87_and_both_verify() {
        let canary: Uuid = ACCOUNT.parse().unwrap();
        let other = Uuid::new_v4();
        let (signers, set) = signers(&[canary], &["test-client"]);
        let ml = Some(coset::Algorithm::Assigned(
            coset::iana::Algorithm::ML_DSA_87,
        ));
        let es = Some(coset::Algorithm::Assigned(coset::iana::Algorithm::ES256));
        for (sub, want) in [
            (canary.to_string(), &ml),
            (format!("arkavo:{canary}"), &ml),
            ("client:test-client".to_string(), &ml),
            (other.to_string(), &es),
            ("client:catalog-node".to_string(), &es),
        ] {
            let c = claims(&sub);
            let token = signers.mint_cwt(&c).await.unwrap();
            assert_eq!(&alg_of(&token), want, "{sub}");
            let opts = crate::cwt::VerifyOptions {
                expected_iss: None,
                expected_aud: None,
                now: c.iat,
                skew_secs: crate::cwt::DEFAULT_SKEW_SECS,
            };
            assert!(crate::cwt::verify(&token, &set, &opts).is_ok(), "{sub}");
        }
    }

    #[tokio::test]
    async fn without_the_kms_key_the_canary_is_off() {
        let canary: Uuid = ACCOUNT.parse().unwrap();
        let es = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let signers = TokenSigners::with_canary(
            Arc::new(es),
            b"kid".to_vec(),
            None,
            [canary].into_iter().collect(),
            HashSet::new(),
        );
        let token = signers.mint_cwt(&claims(ACCOUNT)).await.unwrap();
        assert_eq!(
            alg_of(&token),
            Some(coset::Algorithm::Assigned(coset::iana::Algorithm::ES256))
        );
    }

    #[tokio::test]
    async fn a_failed_kms_signature_fails_only_the_canary_mint() {
        let canary: Uuid = ACCOUNT.parse().unwrap();
        let es = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        // KMS signs with one key, identity holds another's public half.
        let (mu, _) = LocalMu::generate();
        let (_, wrong_public_key) = LocalMu::generate();
        let kms = MlDsa87KmsSigner::with_mu_signer(wrong_public_key, Box::new(mu)).unwrap();
        let signers = TokenSigners::with_canary(
            Arc::new(es),
            b"kid".to_vec(),
            Some(Arc::new(kms)),
            [canary].into_iter().collect(),
            HashSet::new(),
        );
        assert!(matches!(
            signers.mint_cwt(&claims(ACCOUNT)).await,
            Err(CwtError::SignerUnavailable)
        ));
        assert!(
            signers
                .mint_cwt(&claims(&Uuid::new_v4().to_string()))
                .await
                .is_ok()
        );
    }
}
