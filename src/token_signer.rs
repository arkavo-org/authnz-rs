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
//!   without the key ARN, fails startup. **The canary never falls back to
//!   ES256**: a failed KMS signature fails that token's mint, and a key that
//!   could not be read at startup fails every canary mint until a
//!   background retry reads it (5 s, doubling to 5 min, never giving up)
//!   and [`LATE_KEY_HOLD_SECONDS`] more have passed, so the canary stays
//!   honest. Until then an ML-DSA-87 token the key may
//!   have signed before this start is "try again" too, not "unknown key"
//!   ([`crate::keys::KeySet::expect_late_key`]). Either touches no one
//!   else's sign-in, and the routes answer 503 with `Retry-After`, never
//!   401: a client signs the person out on a 401. Each
//!   canary signature is logged with the `kid` and the time it took, never
//!   the token.
//! - Everything for a canary account is ML-DSA-87: its passkey and renewed
//!   tokens, OIDC access tokens, DeviceCheck tokens, agent tokens whose root
//!   it is, purpose tokens and passkey credential attestations. Two
//!   exceptions: its id_tokens stay ES256 in Phase 1 (`jwks.json` lists no
//!   ML-DSA key yet), and so do its pseudonymous tokens
//!   ([`crate::purpose_token::Profile::pseudonymous`], the activity token):
//!   a key only the canary's tokens carry would tie the pseudonym to the
//!   canary list.
//! - A key read late is published at once and signs only after
//!   [`LATE_KEY_HOLD_SECONDS`], for the same reason as the runbook below.
//!   Do not restart identity in those 11 minutes: the new process reads the
//!   key at startup and signs at once, and a verifier that cached a key list
//!   without it refuses those tokens for up to 10 minutes. A
//!   key read but not publishable (a `kid` or key already in the set; it
//!   cannot happen with today's key types) ends the retry with an error: the
//!   canary then stays off until a restart.
//! - List the canary in a second deploy, after the key's: a verifier caches
//!   `cose-keys` (identity answers `max-age=600`, the platform refreshes
//!   every 10 minutes and does not refetch on an unknown `kid`), so a canary
//!   token minted before every verifier has loaded the key is refused there.
//!   The first deploy sets `TOKEN_SIGNER_KMS_KEY_ARN` alone; the canary
//!   lists follow once every verifier's refresh shows the key's `kid`.

use crate::cwt::{ArkavoClaims, CwtError};
use crate::kms_signer::MlDsa87KmsSigner;
use crate::signer::{AsyncCoseSigner, CoseSigner, MlDsa87Key, SignError};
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

/// The log target of every canary line: this module's signatures, and the
/// startup choice, self-test and background retry in `main.rs`. Production
/// shows them with `authnz_rs::token_signer=info` in `RUST_LOG`.
pub const LOG_TARGET: &str = "authnz_rs::token_signer";

/// How long a verifier may keep a `cose-keys` it fetched: identity's
/// `max-age`, and the platform's refresh period.
pub const VERIFIER_KEY_CACHE_SECONDS: u64 = 600;

/// How long a key read after startup waits, published, before it signs:
/// long enough for every verifier to have fetched a `cose-keys` that lists
/// it, so its first canary token is not refused there. Meanwhile canary
/// mints answer 503 and tokens the key signed earlier verify.
pub const LATE_KEY_HOLD_SECONDS: u64 = VERIFIER_KEY_CACHE_SECONDS + 60;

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

/// The future [`CanaryKey::self_test`] returns.
pub type SelfTestFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<std::time::Duration, SignError>> + Send + 'a>,
>;

/// The canary's ML-DSA-87 key: the KMS key ([`MlDsa87KmsSigner`]), or in
/// tests an in-process one ([`LocalCanaryKey`]).
pub trait CanaryKey: AsyncCoseSigner {
    /// RFC 7638 thumbprint of the key's AKP JWK, raw 32 bytes: its `kid`.
    fn kid(&self) -> &[u8];
    /// The raw 2,592-byte public key.
    fn public_key(&self) -> &[u8];
    /// One signature over a fixed message that can't parse as a token,
    /// checked; how long it took.
    fn self_test(&self) -> SelfTestFuture<'_>;
}

impl CanaryKey for MlDsa87KmsSigner {
    fn kid(&self) -> &[u8] {
        MlDsa87KmsSigner::kid(self)
    }

    fn public_key(&self) -> &[u8] {
        MlDsa87KmsSigner::public_key(self)
    }

    fn self_test(&self) -> SelfTestFuture<'_> {
        Box::pin(MlDsa87KmsSigner::self_test(self))
    }
}

/// An in-process ML-DSA-87 key in the canary's place, for tests. No setting
/// selects it: startup only ever connects to KMS.
pub struct LocalCanaryKey {
    key: MlDsa87Key,
    kid: Vec<u8>,
}

impl LocalCanaryKey {
    /// A fresh key.
    pub fn generate() -> Self {
        let key = MlDsa87Key::generate().expect("an ML-DSA-87 key");
        let kid = key.kid();
        Self { key, kid }
    }
}

impl CoseSigner for LocalCanaryKey {
    fn algorithm(&self) -> coset::iana::Algorithm {
        CoseSigner::algorithm(&self.key)
    }

    fn cose_sign(&self, to_sign: &[u8]) -> Vec<u8> {
        self.key.cose_sign(to_sign)
    }
}

impl CanaryKey for LocalCanaryKey {
    fn kid(&self) -> &[u8] {
        &self.kid
    }

    fn public_key(&self) -> &[u8] {
        self.key.public_key()
    }

    fn self_test(&self) -> SelfTestFuture<'_> {
        Box::pin(async { Ok(std::time::Duration::ZERO) })
    }
}

/// The signer of every token identity mints.
pub struct TokenSigners {
    es256: Arc<p256::ecdsa::SigningKey>,
    es256_kid: Vec<u8>,
    /// The KMS key, once read: at startup, or later by the retry that a
    /// failed read starts ([`TokenSigners::install_canary_key`]).
    kms: std::sync::OnceLock<Arc<dyn CanaryKey>>,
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
            kms: std::sync::OnceLock::new(),
            canary_accounts: HashSet::new(),
            canary_clients: HashSet::new(),
        }
    }

    /// ES256 for everyone but the canary, whose tokens `kms` signs. Without
    /// `kms` (its key not read yet) every canary mint fails,
    /// never falling back to ES256, until [`TokenSigners::install_canary_key`].
    pub fn with_canary(
        key: Arc<p256::ecdsa::SigningKey>,
        kid: Vec<u8>,
        kms: Option<Arc<dyn CanaryKey>>,
        canary_accounts: HashSet<Uuid>,
        canary_clients: HashSet<String>,
    ) -> Self {
        let cell = std::sync::OnceLock::new();
        if let Some(kms) = kms {
            let _ = cell.set(kms);
        }
        Self {
            es256: key,
            es256_kid: kid,
            kms: cell,
            canary_accounts,
            canary_clients,
        }
    }

    /// The KMS key, read after startup: the canary's mints sign with it from
    /// now on. Publish it in the key set first, so what it signs verifies.
    /// False when a key is already installed (it is kept).
    pub fn install_canary_key(&self, key: Arc<dyn CanaryKey>) -> bool {
        self.kms.set(key).is_ok()
    }

    /// Whether the KMS key is installed.
    pub fn has_canary_key(&self) -> bool {
        self.kms.get().is_some()
    }

    /// Whether `who` is on a canary list.
    fn is_canary(&self, who: &Signee) -> bool {
        match who {
            Signee::Account(id) => self.canary_accounts.contains(id),
            Signee::Client(id) => self.canary_clients.contains(id),
            Signee::Nobody => false,
        }
    }

    fn pick(&self, who: &Signee) -> Result<Pick<'_>, CwtError> {
        if !self.is_canary(who) {
            return Ok(Pick {
                key: self.es256.as_ref(),
                kid: &self.es256_kid,
                canary: false,
            });
        }
        let kms = self.kms.get().ok_or(CwtError::SignerUnavailable)?;
        Ok(Pick {
            key: kms.as_ref(),
            kid: kms.kid(),
            canary: true,
        })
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
        let pick = self.pick(&who)?;
        let started = std::time::Instant::now();
        let bytes = crate::cwt::mint_with(claims, pick.key, pick.kid).await?;
        Self::log_canary(&pick, "cwt", &who, started);
        Ok(bytes)
    }

    /// Sign a purpose token for `account`. A pseudonymous profile's token is
    /// never a canary token.
    pub async fn mint_purpose(
        &self,
        profile: &crate::purpose_token::Profile,
        claims: &crate::purpose_token::Claims,
        account: &Uuid,
    ) -> Result<Vec<u8>, CwtError> {
        let who = if profile.pseudonymous {
            Signee::Nobody
        } else {
            Signee::Account(*account)
        };
        let pick = self.pick(&who)?;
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
        let pick = self.pick(&who)?;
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

    #[test]
    fn canary_lines_log_under_this_module() {
        assert_eq!(format!("{LOG_TARGET}::tests"), module_path!());
    }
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
            Some(Arc::new(kms) as Arc<dyn CanaryKey>),
            accounts.iter().copied().collect(),
            clients.iter().map(|c| c.to_string()).collect(),
        );
        (signers, set)
    }

    fn header_of(token: &[u8]) -> coset::Header {
        use coset::{CborSerializable, TaggedCborSerializable};
        let inner = token
            .strip_prefix(&crate::cwt::CWT_TAG_PREFIX[..])
            .unwrap_or(token);
        // A CWT is tag 61 around an untagged COSE_Sign1; a purpose token or
        // an attestation may carry the COSE_Sign1 tag (18) itself.
        coset::CoseSign1::from_tagged_slice(inner)
            .or_else(|_| coset::CoseSign1::from_slice(inner))
            .unwrap()
            .protected
            .header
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
    async fn without_the_kms_key_every_canary_mint_fails_and_never_falls_back() {
        let canary: Uuid = ACCOUNT.parse().unwrap();
        let es = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let signers = TokenSigners::with_canary(
            Arc::new(es),
            b"kid".to_vec(),
            None,
            [canary].into_iter().collect(),
            ["test-client".to_string()].into_iter().collect(),
        );
        for sub in [ACCOUNT, "client:test-client"] {
            assert!(
                matches!(
                    signers.mint_cwt(&claims(sub)).await,
                    Err(CwtError::SignerUnavailable)
                ),
                "{sub}"
            );
        }
        let profile = &crate::game_token::PROFILE;
        assert!(matches!(
            signers
                .mint_purpose(profile, &claims_for(profile), &canary)
                .await,
            Err(CwtError::SignerUnavailable)
        ));
        let other = signers
            .mint_cwt(&claims(&Uuid::new_v4().to_string()))
            .await
            .unwrap();
        assert_eq!(
            alg_of(&other),
            Some(coset::Algorithm::Assigned(coset::iana::Algorithm::ES256))
        );
    }

    /// Claims `profile` accepts: `cnf` and the handle exactly when it binds
    /// or names them, no entitlement.
    fn claims_for(profile: &crate::purpose_token::Profile) -> crate::purpose_token::Claims {
        crate::purpose_token::Claims {
            iss: "https://identity.example".into(),
            sub: ACCOUNT.into(),
            aud: "https://purpose.example".into(),
            iat: 1,
            exp: 2,
            cti: [7; 16],
            handle: profile.handle.then(|| "someone.arkavo.social".to_string()),
            entitlements: Vec::new(),
            cnf: profile.bound.then_some(([2; 32], [3; 32])),
        }
    }

    #[tokio::test]
    async fn purpose_tokens_and_attestations_follow_the_canary_except_pseudonymous_ones() {
        let canary: Uuid = ACCOUNT.parse().unwrap();
        let (signers, _) = signers(&[canary], &[]);
        let ml = Some(coset::Algorithm::Assigned(
            coset::iana::Algorithm::ML_DSA_87,
        ));
        let es = Some(coset::Algorithm::Assigned(coset::iana::Algorithm::ES256));
        for (profile, want) in [
            (&crate::owner_kas_token::PROFILE, &ml),
            (&crate::game_token::PROFILE, &ml),
            (&crate::activity_token::PROFILE, &es),
        ] {
            let token = signers
                .mint_purpose(profile, &claims_for(profile), &canary)
                .await
                .unwrap();
            assert_eq!(&header_of(&token).alg, want, "{}", profile.name);
            let other = signers
                .mint_purpose(profile, &claims_for(profile), &Uuid::new_v4())
                .await
                .unwrap();
            assert_eq!(&header_of(&other).alg, &es, "{}", profile.name);
        }
        const { assert!(crate::activity_token::PROFILE.pseudonymous) };
        let attestation = crate::credential_attestation::CredentialAttestation {
            iss: "https://identity.example".into(),
            sub: ACCOUNT.into(),
            credential_id: vec![1; 16],
            x: [2; 32],
            y: [3; 32],
            rp_id: "identity.example".into(),
            iat: 1,
            handle: None,
        };
        let token = signers
            .mint_attestation(&attestation, &canary)
            .await
            .unwrap();
        assert_eq!(header_of(&token).alg, ml);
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
            Some(Arc::new(kms) as Arc<dyn CanaryKey>),
            [canary].into_iter().collect(),
            HashSet::new(),
        );
        assert!(matches!(
            signers.mint_cwt(&claims(ACCOUNT)).await,
            Err(CwtError::SignerUnavailable)
        ));
        // No ES256 fallback on any path.
        assert!(matches!(
            signers
                .mint_purpose(
                    &crate::owner_kas_token::PROFILE,
                    &claims_for(&crate::owner_kas_token::PROFILE),
                    &canary,
                )
                .await,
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
