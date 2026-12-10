//! Tiered encryption at rest for agent secrets (identity, network PSK, tickets, auth).
//!
//! Layout:
//! - `state.enc` - AES-256-GCM ciphertext of [`SensitivePayload`]
//! - `state.enc.meta` - seal tier + wrapped DEK / salt
//!
//! Tiers (best available wins unless plaintext forced):
//! 1. `tpm` - Windows DPAPI (TPM-backed when present); Linux falls through today
//! 2. `keystore` - Android Keystore AES-256-GCM wrapping key (non-exportable)
//! 3. `keychain` - macOS System/login Keychain
//! 4. `derived` - HKDF from stable machine identity + random per-state salt
//!    (offline-copy protection). Not used on Android.
//! 5. `plaintext` - explicit `--no-encrypt-state` / `TUNNET_NO_ENCRYPT_STATE`

mod derived;
mod persist;
mod platform;
mod sealer;

pub use persist::{load_agent, persist_agent};
pub use sealer::{
    PlatformSealer, SealError, SealErrorKind, clear_platform_sealer, set_platform_sealer,
};

use aes_gcm::aead::{Aead, Generate, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use std::collections::BTreeMap;

use uuid::Uuid;

use crate::identity::AgentIdentity;
use crate::state::{CliAuthTokens, StatePaths};

const PAYLOAD_VERSION: u32 = 2;
const META_VERSION: u32 = 2;

/// Seal metadata version the loader will not open.
///
/// Versions 1 and [`META_VERSION`] decrypt in place. Anything else, including 0
/// and every version above [`META_VERSION`], is this error. The meta file is
/// not rewritten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedSealMetaVersion {
    pub version: u32,
}

impl std::fmt::Display for UnsupportedSealMetaVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unsupported seal metadata version {} (supported: 1 and {META_VERSION}); reset or re-enroll to create new sealed state",
            self.version
        )
    }
}

impl std::error::Error for UnsupportedSealMetaVersion {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SealTier {
    Tpm,
    Keystore,
    Keychain,
    Derived,
    Plaintext,
}

impl SealTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tpm => "tpm",
            Self::Keystore => "keystore",
            Self::Keychain => "keychain",
            Self::Derived => "derived",
            Self::Plaintext => "plaintext",
        }
    }
}

/// Per-network sealed fields.
#[derive(Clone, Serialize, Deserialize)]
pub struct NetworkSecrets {
    /// Join/bootstrap secret (hex). Not used for ongoing transport auth.
    pub join_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_ticket: Option<String>,
    /// Coordinator ed25519 signing key seed (hex). Present only on coordinator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_signing_key: Option<String>,
    /// Serialized [`crate::direct::NetworkGrant`] JSON for this endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_grant: Option<String>,
    /// Network content encryption key (32-byte hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_key: Option<String>,
}

/// In-memory secrets held after unlock.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AgentSecrets {
    pub identity_seed: [u8; 32],
    #[zeroize(skip)]
    pub networks: BTreeMap<Uuid, NetworkSecrets>,
    #[zeroize(skip)]
    pub auth: Option<CliAuthTokens>,
    /// Custom Direct relay auth tokens keyed by relay URL. Never written to
    /// `tunnet.toml` or `state.json`.
    #[zeroize(skip)]
    pub relay_auth: BTreeMap<String, String>,
}

impl AgentSecrets {
    pub fn identity(&self) -> AgentIdentity {
        AgentIdentity::from_bytes(self.identity_seed)
    }

    pub fn from_identity(identity: &AgentIdentity) -> Self {
        Self {
            identity_seed: identity.secret_bytes,
            networks: BTreeMap::new(),
            auth: None,
            relay_auth: BTreeMap::new(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SensitivePayload {
    version: u32,
    identity_seed_hex: String,
    #[serde(default)]
    networks: BTreeMap<Uuid, NetworkSecrets>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth: Option<CliAuthTokens>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    relay_auth: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct SealMeta {
    version: u32,
    tier: SealTier,
    /// Hex salt for derived tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt_hex: Option<String>,
    /// Wrapped DEK (hex). Absent for keychain (DEK lives in Keychain) and plaintext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wrapped_dek_hex: Option<String>,
    /// Plaintext DEK hex - only for tier `plaintext`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dek_hex: Option<String>,
}

/// Policy for selecting a seal tier when writing.
#[derive(Debug, Clone, Copy)]
pub struct SealPolicy {
    pub allow_encrypt: bool,
}

impl SealPolicy {
    pub fn from_env_and_flag(no_encrypt: bool) -> Self {
        let env_off = std::env::var("TUNNET_NO_ENCRYPT_STATE")
            .ok()
            .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
        Self {
            allow_encrypt: !(no_encrypt || env_off),
        }
    }

    pub fn pick_tier(self) -> SealTier {
        if !self.allow_encrypt {
            return SealTier::Plaintext;
        }
        platform::best_tier()
    }
}

pub fn secrets_exist(paths: &StatePaths) -> bool {
    paths.secrets_file().exists()
}

/// Save secrets using the best available tier (or plaintext if policy says so).
pub fn save_secrets(
    paths: &StatePaths,
    secrets: &AgentSecrets,
    policy: SealPolicy,
) -> anyhow::Result<SealTier> {
    paths.ensure()?;
    let tier = policy.pick_tier();
    seal_secrets(paths, secrets, tier)
}

fn seal_secrets(
    paths: &StatePaths,
    secrets: &AgentSecrets,
    tier: SealTier,
) -> anyhow::Result<SealTier> {
    let payload = SensitivePayload {
        version: PAYLOAD_VERSION,
        identity_seed_hex: hex::encode(secrets.identity_seed),
        networks: secrets.networks.clone(),
        auth: secrets.auth.clone(),
        relay_auth: secrets.relay_auth.clone(),
    };
    write_sensitive(paths, &payload, tier)
}

fn write_sensitive(
    paths: &StatePaths,
    payload: &SensitivePayload,
    tier: SealTier,
) -> anyhow::Result<SealTier> {
    paths.ensure()?;
    let plain = serde_json::to_vec(payload).context("serialize sensitive payload")?;

    let mut dek = Key::<Aes256Gcm>::generate();
    let meta = dek_meta(tier, dek.as_slice())?;
    let cipher = Aes256Gcm::new(&dek);
    let nonce = Nonce::generate();
    let ciphertext = cipher
        .encrypt(&nonce, plain.as_ref())
        .map_err(|_| anyhow::anyhow!("AES-GCM encrypt failed"))?;

    // state.enc = nonce(12) || ciphertext+tag
    let mut blob = Vec::with_capacity(12 + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    tunnet_common::persistence::atomic_write_private(paths.secrets_file(), &blob)
        .with_context(|| format!("write {}", paths.secrets_file().display()))?;

    let meta_json = serde_json::to_vec_pretty(&meta).context("serialize seal meta")?;
    tunnet_common::persistence::atomic_write_private(paths.secrets_meta_file(), &meta_json)
        .with_context(|| format!("write {}", paths.secrets_meta_file().display()))?;

    dek.zeroize();
    tracing::info!(tier = %tier.as_str(), "agent secrets sealed");
    Ok(tier)
}

/// Load and decrypt secrets from `state.enc`.
pub fn load_secrets(paths: &StatePaths) -> anyhow::Result<(AgentSecrets, SealTier)> {
    let meta: SealMeta =
        crate::de_error::read_json(&paths.secrets_meta_file(), "failed to parse state.enc.meta")?;
    let enc_path = paths.secrets_file();
    let blob = std::fs::read(&enc_path)
        .with_context(|| format!("failed to read {}", enc_path.display()))?;
    if blob.len() < 12 + 16 {
        bail!(
            "failed to decrypt {}: ciphertext too short",
            enc_path.display()
        );
    }

    // Versions 1 and 2 both unwrap in place. A successful load does not rewrite
    // `state.enc.meta`, so a v1 file stays readable by the writer that produced it.
    validate_meta(&meta)?;
    refuse_android_derived(meta.tier)?;
    let dek = resolve_dek(&meta).with_context(|| {
        format!(
            "failed to unwrap DEK for {}",
            paths.secrets_meta_file().display()
        )
    })?;
    let dek = Zeroizing::new(dek);
    let cipher =
        Aes256Gcm::new_from_slice(dek.as_slice()).map_err(|_| anyhow::anyhow!("invalid DEK"))?;
    let nonce = nonce_from_bytes(&blob[..12])?;
    let plain = cipher.decrypt(&nonce, &blob[12..]).map_err(|_| {
        anyhow::anyhow!(
            "failed to decrypt {}: wrong key or corrupt ciphertext",
            enc_path.display()
        )
    })?;
    let payload: SensitivePayload =
        crate::de_error::parse_slice(&plain, &enc_path, "failed to parse decrypted state.enc")?;
    if payload.version != PAYLOAD_VERSION {
        bail!(
            "unsupported sensitive payload version {} (expected {PAYLOAD_VERSION}) in {}",
            payload.version,
            enc_path.display()
        );
    }
    let seed = hex::decode(&payload.identity_seed_hex)
        .map_err(|_| anyhow::anyhow!("identity seed is not valid hex in {}", enc_path.display()))?;
    if seed.len() != 32 {
        bail!(
            "identity seed must be 32 bytes, found {} bytes, in {}",
            seed.len(),
            enc_path.display()
        );
    }
    let identity_seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| anyhow::anyhow!("identity seed must be 32 bytes, found a different length"))?;

    Ok((
        AgentSecrets {
            identity_seed,
            networks: payload.networks,
            auth: payload.auth,
            relay_auth: payload.relay_auth,
        },
        meta.tier,
    ))
}

fn dek_meta(tier: SealTier, dek: &[u8]) -> anyhow::Result<SealMeta> {
    Ok(match tier {
        SealTier::Plaintext => SealMeta {
            version: META_VERSION,
            tier,
            salt_hex: None,
            wrapped_dek_hex: None,
            dek_hex: Some(hex::encode(dek)),
        },
        SealTier::Derived => {
            let salt = random_salt();
            let wrap_key = derived::derive_wrap_key(&salt)?;
            let wrapped = wrap_dek(&wrap_key, dek)?;
            SealMeta {
                version: META_VERSION,
                tier,
                salt_hex: Some(hex::encode(salt)),
                wrapped_dek_hex: Some(hex::encode(wrapped)),
                dek_hex: None,
            }
        }
        SealTier::Keystore => {
            let wrapped = sealer::wrap_with_platform(dek).map_err(anyhow::Error::new)?;
            SealMeta {
                version: META_VERSION,
                tier,
                salt_hex: None,
                wrapped_dek_hex: Some(hex::encode(wrapped)),
                dek_hex: None,
            }
        }
        SealTier::Keychain => {
            platform::store_dek_keychain(dek)?;
            SealMeta {
                version: META_VERSION,
                tier,
                salt_hex: None,
                wrapped_dek_hex: None,
                dek_hex: None,
            }
        }
        SealTier::Tpm => {
            let wrapped = platform::wrap_dek_tpm(dek)?;
            SealMeta {
                version: META_VERSION,
                tier,
                salt_hex: None,
                wrapped_dek_hex: Some(hex::encode(wrapped)),
                dek_hex: None,
            }
        }
    })
}

fn refuse_android_derived(tier: SealTier) -> anyhow::Result<()> {
    if cfg!(target_os = "android") {
        android_refuses_derived_tier(tier).map_err(anyhow::Error::new)?;
    }
    Ok(())
}

fn android_refuses_derived_tier(tier: SealTier) -> Result<(), SealError> {
    if tier == SealTier::Derived {
        return Err(SealError::new(
            SealErrorKind::Unsupported,
            "derived sealing is not used on Android; clear app storage and rejoin",
        ));
    }
    Ok(())
}

fn validate_meta(meta: &SealMeta) -> Result<(), UnsupportedSealMetaVersion> {
    if meta.version == 1 || meta.version == META_VERSION {
        Ok(())
    } else {
        Err(UnsupportedSealMetaVersion {
            version: meta.version,
        })
    }
}

fn resolve_dek(meta: &SealMeta) -> anyhow::Result<[u8; 32]> {
    match meta.tier {
        SealTier::Plaintext => {
            let hex = meta
                .dek_hex
                .as_deref()
                .context("plaintext tier missing dek_hex")?;
            decode_dek32(hex)
        }
        SealTier::Derived => {
            let salt_hex = meta
                .salt_hex
                .as_deref()
                .context("derived tier missing salt")?;
            let salt = hex::decode(salt_hex).map_err(|_| anyhow::anyhow!("salt hex is invalid"))?;
            let wrapped_hex = meta
                .wrapped_dek_hex
                .as_deref()
                .context("derived tier missing wrapped_dek")?;
            let wrapped = hex::decode(wrapped_hex)
                .map_err(|_| anyhow::anyhow!("wrapped dek hex is invalid"))?;
            let wrap_key = derived::derive_wrap_key(&salt)?;
            unwrap_dek(&wrap_key, &wrapped)
        }
        SealTier::Keystore => {
            let wrapped_hex = meta
                .wrapped_dek_hex
                .as_deref()
                .context("keystore tier missing wrapped_dek")?;
            let wrapped = hex::decode(wrapped_hex).context("wrapped dek hex")?;
            let plain = sealer::unwrap_with_platform(&wrapped).map_err(anyhow::Error::new)?;
            if plain.len() != 32 {
                bail!("unwrapped DEK wrong length");
            }
            let mut dek = [0u8; 32];
            dek.copy_from_slice(&plain);
            Ok(dek)
        }
        SealTier::Keychain => platform::load_dek_keychain(),
        SealTier::Tpm => {
            let wrapped_hex = meta
                .wrapped_dek_hex
                .as_deref()
                .context("tpm tier missing wrapped_dek")?;
            let wrapped = hex::decode(wrapped_hex)
                .map_err(|_| anyhow::anyhow!("wrapped dek hex is invalid"))?;
            platform::unwrap_dek_tpm(&wrapped)
        }
    }
}

fn decode_dek32(hex_str: &str) -> anyhow::Result<[u8; 32]> {
    let v = hex::decode(hex_str).map_err(|_| anyhow::anyhow!("dek hex is invalid"))?;
    if v.len() != 32 {
        bail!("dek must be 32 bytes, found {} bytes", v.len());
    }
    v.try_into()
        .map_err(|_| anyhow::anyhow!("dek must be 32 bytes"))
}

fn wrap_dek(wrap_key: &[u8; 32], dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher =
        Aes256Gcm::new_from_slice(wrap_key).map_err(|_| anyhow::anyhow!("invalid wrap key"))?;
    let nonce = Nonce::generate();
    let ct = cipher
        .encrypt(&nonce, dek)
        .map_err(|_| anyhow::anyhow!("wrap DEK failed"))?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unwrap_dek(wrap_key: &[u8; 32], wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
    if wrapped.len() < 12 + 16 {
        bail!("wrapped DEK too short");
    }
    let cipher =
        Aes256Gcm::new_from_slice(wrap_key).map_err(|_| anyhow::anyhow!("invalid wrap key"))?;
    let nonce = nonce_from_bytes(&wrapped[..12])?;
    let plain = cipher
        .decrypt(&nonce, &wrapped[12..])
        .map_err(|_| anyhow::anyhow!("unwrap DEK failed"))?;
    if plain.len() != 32 {
        bail!("unwrapped DEK wrong length");
    }
    plain
        .try_into()
        .map_err(|_| anyhow::anyhow!("unwrapped DEK wrong length"))
}

fn random_salt() -> [u8; 16] {
    rand::random()
}

fn nonce_from_bytes(bytes: &[u8]) -> anyhow::Result<Nonce<aes_gcm::aead::consts::U12>> {
    let arr: [u8; 12] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("nonce must be 12 bytes"))?;
    Ok(Nonce::from(arr))
}

/// Delete sealed secret files.
pub fn clear_secrets(paths: &StatePaths) -> anyhow::Result<()> {
    for p in [paths.secrets_file(), paths.secrets_meta_file()] {
        if p.exists() {
            std::fs::remove_file(&p).with_context(|| format!("remove {}", p.display()))?;
        }
    }
    let _ = platform::delete_dek_keychain();
    Ok(())
}

pub fn load_or_create_secrets(
    paths: &StatePaths,
    policy: SealPolicy,
) -> anyhow::Result<(AgentSecrets, SealTier)> {
    if secrets_exist(paths) {
        return load_secrets(paths);
    }
    let identity = AgentIdentity::generate();
    let secrets = AgentSecrets::from_identity(&identity);
    let tier = save_secrets(paths, &secrets, policy)?;
    Ok((secrets, tier))
}

/// Store management OAuth tokens in `state.enc`.
pub fn store_auth(paths: &StatePaths, auth: CliAuthTokens) -> anyhow::Result<()> {
    let policy = SealPolicy::from_env_and_flag(false);
    let (mut secrets, _) = if secrets_exist(paths) {
        load_secrets(paths)?
    } else {
        load_or_create_secrets(paths, policy)?
    };
    secrets.auth = Some(auth);
    save_secrets(paths, &secrets, policy)?;
    Ok(())
}

pub fn load_auth(paths: &StatePaths) -> anyhow::Result<Option<CliAuthTokens>> {
    if !secrets_exist(paths) {
        return Ok(None);
    }
    let (secrets, _) = load_secrets(paths)?;
    Ok(secrets.auth.clone())
}

pub fn clear_auth(paths: &StatePaths) -> anyhow::Result<()> {
    if !secrets_exist(paths) {
        return Ok(());
    }
    let policy = SealPolicy::from_env_and_flag(false);
    let (mut secrets, _) = load_secrets(paths)?;
    secrets.auth = None;
    save_secrets(paths, &secrets, policy)?;
    Ok(())
}

pub fn load_relay_auth(paths: &StatePaths) -> anyhow::Result<BTreeMap<String, String>> {
    if !secrets_exist(paths) {
        return Ok(BTreeMap::new());
    }
    let (secrets, _) = load_secrets(paths)?;
    Ok(secrets.relay_auth.clone())
}

/// Persist a Direct custom-relay auth token in `state.enc`, keyed by URL.
pub fn store_relay_auth(paths: &StatePaths, url: &str, token: &str) -> anyhow::Result<()> {
    let policy = SealPolicy::from_env_and_flag(false);
    let (mut secrets, _) = if secrets_exist(paths) {
        load_secrets(paths)?
    } else {
        load_or_create_secrets(paths, policy)?
    };
    if token.is_empty() {
        secrets.relay_auth.remove(url);
    } else {
        secrets
            .relay_auth
            .insert(url.to_string(), token.to_string());
    }
    save_secrets(paths, &secrets, policy)?;
    Ok(())
}

pub fn clear_relay_auth(paths: &StatePaths) -> anyhow::Result<()> {
    if !secrets_exist(paths) {
        return Ok(());
    }
    let policy = SealPolicy::from_env_and_flag(false);
    let (mut secrets, _) = load_secrets(paths)?;
    secrets.relay_auth.clear();
    save_secrets(paths, &secrets, policy)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_paths() -> (TempDir, StatePaths) {
        let dir = TempDir::new().unwrap();
        let paths = StatePaths::from_dir(dir.path().to_path_buf());
        (dir, paths)
    }

    #[test]
    fn roundtrip_derived() {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        let id = AgentIdentity::generate();
        let nid = Uuid::from_u128(42);
        let secrets = AgentSecrets {
            identity_seed: id.secret_bytes,
            networks: BTreeMap::from([(
                nid,
                NetworkSecrets {
                    join_secret: "deadbeef".into(),
                    doc_ticket: Some("ticket".into()),
                    coordinator_signing_key: None,
                    network_grant: None,
                    content_key: None,
                },
            )]),
            auth: None,
            relay_auth: BTreeMap::from([(
                "https://relay.example.com".into(),
                "relay-secret".into(),
            )]),
        };
        let policy = SealPolicy {
            allow_encrypt: true,
        };
        let tier = save_secrets(
            &paths,
            &secrets,
            SealPolicy {
                allow_encrypt: false,
            },
        )
        .unwrap();
        assert_eq!(tier, SealTier::Plaintext);
        let (loaded, t) = load_secrets(&paths).unwrap();
        assert_eq!(t, SealTier::Plaintext);
        assert_eq!(loaded.identity_seed, secrets.identity_seed);
        let ns = loaded.networks.get(&nid).unwrap();
        assert_eq!(ns.join_secret, "deadbeef");
        assert_eq!(ns.doc_ticket.as_deref(), Some("ticket"));
        assert_eq!(
            loaded
                .relay_auth
                .get("https://relay.example.com")
                .map(String::as_str),
            Some("relay-secret")
        );
        let public = std::fs::read_to_string(paths.state_file())
            .ok()
            .unwrap_or_default();
        assert!(!public.contains("relay-secret"));
        let toml_path = paths.config_toml_file();
        if toml_path.exists() {
            let toml = std::fs::read_to_string(toml_path).unwrap();
            assert!(!toml.contains("relay-secret"));
        }
        let _ = policy;
    }

    #[cfg(unix)]
    #[test]
    fn sealed_files_replace_symlinks_without_following_them() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        let victim = paths.root().join("victim");
        std::fs::write(&victim, b"do not overwrite").unwrap();
        symlink(&victim, paths.secrets_file()).unwrap();
        symlink(&victim, paths.secrets_meta_file()).unwrap();

        seal_secrets(&paths, &sample_secrets(), SealTier::Plaintext).unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"do not overwrite");
        for path in [paths.secrets_file(), paths.secrets_meta_file()] {
            let metadata = std::fs::symlink_metadata(path).unwrap();
            assert!(metadata.file_type().is_file());
            assert_eq!(metadata.mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn derived_wrap_roundtrip() {
        let salt = random_salt();
        let key = derived::derive_wrap_key(&salt).unwrap();
        let dek = Key::<Aes256Gcm>::generate();
        let wrapped = wrap_dek(&key, dek.as_slice()).unwrap();
        let out = unwrap_dek(&key, &wrapped).unwrap();
        assert_eq!(out.as_slice(), dek.as_slice());
    }

    #[test]
    fn derived_wrap_remains_decryptable_after_simulated_reboot() {
        let machine_id_before_reboot = derived::StableMachineId::new("stable-machine-id");
        let salt = random_salt();
        let key_before =
            derived::derive_wrap_key_for_machine(&machine_id_before_reboot, &salt).unwrap();
        let dek = Key::<Aes256Gcm>::generate();
        let wrapped = wrap_dek(&key_before, dek.as_slice()).unwrap();

        let machine_id_after_reboot = machine_id_before_reboot.clone();
        let key_after =
            derived::derive_wrap_key_for_machine(&machine_id_after_reboot, &salt).unwrap();
        let unwrapped = unwrap_dek(&key_after, &wrapped).unwrap();

        assert_eq!(unwrapped.as_slice(), dek.as_slice());
    }

    #[test]
    fn seal_meta_v1_and_v2_pass_the_version_gate() {
        for version in [1, META_VERSION] {
            let meta = SealMeta {
                version,
                tier: SealTier::Plaintext,
                salt_hex: None,
                wrapped_dek_hex: None,
                dek_hex: Some("22".repeat(32)),
            };
            validate_meta(&meta).unwrap();
        }
    }

    #[test]
    fn unknown_seal_meta_versions_are_typed_errors() {
        let dek = "11".repeat(32);
        for version in [0, 3, 99] {
            let meta = SealMeta {
                version,
                tier: SealTier::Plaintext,
                salt_hex: None,
                wrapped_dek_hex: None,
                dek_hex: Some(dek.clone()),
            };
            let err = validate_meta(&meta).unwrap_err();
            assert_eq!(err.version, version);
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("unsupported seal metadata version {version}")),
                "{msg}"
            );
            assert!(msg.contains("supported: 1 and 2"), "{msg}");
            assert!(msg.contains("reset or re-enroll"), "{msg}");
            assert_public(&msg, &[&dek]);
        }
    }

    static SEALER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct MemorySealer {
        key: [u8; 32],
    }

    impl PlatformSealer for MemorySealer {
        fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
            wrap_dek(&self.key, plaintext)
                .map_err(|e| SealError::new(SealErrorKind::OperationFailed, e.to_string()))
        }

        fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, SealError> {
            if wrapped.len() < 12 + 16 {
                return Err(SealError::new(
                    SealErrorKind::CiphertextInvalid,
                    "wrapped DEK too short",
                ));
            }
            unwrap_dek(&self.key, wrapped)
                .map(|dek| dek.to_vec())
                .map_err(|_| SealError::new(SealErrorKind::DecryptFailed, "unwrap DEK failed"))
        }
    }

    struct FailSealer(SealError);

    impl PlatformSealer for FailSealer {
        fn wrap(&self, _plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
            Err(self.0.clone())
        }

        fn unwrap(&self, _wrapped: &[u8]) -> Result<Vec<u8>, SealError> {
            Err(self.0.clone())
        }
    }

    fn sample_secrets() -> AgentSecrets {
        AgentSecrets::from_identity(&AgentIdentity::generate())
    }

    fn with_sealer<T>(sealer: std::sync::Arc<dyn PlatformSealer>, body: impl FnOnce() -> T) -> T {
        let _guard = SEALER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_platform_sealer(sealer);
        let result = body();
        clear_platform_sealer();
        result
    }

    fn seal_kind(err: anyhow::Error) -> SealErrorKind {
        err.downcast_ref::<SealError>()
            .unwrap_or_else(|| panic!("expected SealError, got {err:#}"))
            .kind
    }

    #[test]
    fn keystore_seal_open_roundtrip_and_restart() {
        let sealer = std::sync::Arc::new(MemorySealer { key: [9u8; 32] });
        with_sealer(sealer, || {
            let (_tmp, paths) = test_paths();
            let secrets = sample_secrets();
            let tier = seal_secrets(&paths, &secrets, SealTier::Keystore).unwrap();
            assert_eq!(tier, SealTier::Keystore);
            let (loaded, loaded_tier) = load_secrets(&paths).unwrap();
            assert_eq!(loaded_tier, SealTier::Keystore);
            assert_eq!(loaded.identity_seed, secrets.identity_seed);
            let (again, _) = load_secrets(&paths).unwrap();
            assert_eq!(again.identity_seed, secrets.identity_seed);
        });
    }

    #[test]
    fn keystore_wrong_key_fails_open() {
        let a = std::sync::Arc::new(MemorySealer { key: [1u8; 32] });
        let (_tmp, paths) = test_paths();
        let secrets = sample_secrets();
        with_sealer(a, || {
            seal_secrets(&paths, &secrets, SealTier::Keystore).unwrap();
        });
        let b = std::sync::Arc::new(MemorySealer { key: [2u8; 32] });
        with_sealer(b, || match load_secrets(&paths) {
            Ok(_) => panic!("wrong key must not open secrets"),
            Err(err) => assert_eq!(seal_kind(err), SealErrorKind::DecryptFailed),
        });
    }

    #[test]
    fn keystore_corrupt_wrapped_dek_fails() {
        let sealer = std::sync::Arc::new(MemorySealer { key: [3u8; 32] });
        with_sealer(sealer, || {
            let (_tmp, paths) = test_paths();
            seal_secrets(&paths, &sample_secrets(), SealTier::Keystore).unwrap();
            let mut meta: SealMeta =
                serde_json::from_slice(&std::fs::read(paths.secrets_meta_file()).unwrap()).unwrap();
            let mut wrapped = hex::decode(meta.wrapped_dek_hex.as_ref().unwrap()).unwrap();
            *wrapped.last_mut().unwrap() ^= 0xff;
            meta.wrapped_dek_hex = Some(hex::encode(wrapped));
            std::fs::write(
                paths.secrets_meta_file(),
                serde_json::to_vec_pretty(&meta).unwrap(),
            )
            .unwrap();
            match load_secrets(&paths) {
                Ok(_) => panic!("corrupt wrapped DEK must not open"),
                Err(err) => assert_eq!(seal_kind(err), SealErrorKind::DecryptFailed),
            }
        });
    }

    #[test]
    fn keystore_missing_sealer_fails_structurally() {
        let _guard = SEALER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_platform_sealer();
        let (_tmp, paths) = test_paths();
        let err = seal_secrets(&paths, &sample_secrets(), SealTier::Keystore).unwrap_err();
        assert_eq!(seal_kind(err), SealErrorKind::NotInstalled);
        assert!(!paths.secrets_file().exists());
    }

    #[test]
    fn keystore_platform_failure_on_open() {
        let sealer = std::sync::Arc::new(MemorySealer { key: [4u8; 32] });
        let (_tmp, paths) = test_paths();
        with_sealer(sealer, || {
            seal_secrets(&paths, &sample_secrets(), SealTier::Keystore).unwrap();
        });
        let fail = std::sync::Arc::new(FailSealer(SealError::new(
            SealErrorKind::KeyInvalidated,
            "wrapping key invalidated",
        )));
        with_sealer(fail, || {
            match load_secrets(&paths) {
                Ok(_) => panic!("invalidated key must not open"),
                Err(err) => assert_eq!(seal_kind(err), SealErrorKind::KeyInvalidated),
            }
            assert!(paths.secrets_file().is_file());
        });
    }

    #[test]
    fn keystore_inaccessible_on_startup_leaves_files() {
        let sealer = std::sync::Arc::new(MemorySealer { key: [5u8; 32] });
        let (_tmp, paths) = test_paths();
        with_sealer(sealer, || {
            seal_secrets(&paths, &sample_secrets(), SealTier::Keystore).unwrap();
        });
        let fail = std::sync::Arc::new(FailSealer(SealError::new(
            SealErrorKind::KeyUnavailable,
            "wrapping key missing",
        )));
        with_sealer(fail, || match load_secrets(&paths) {
            Ok(_) => panic!("missing wrapping key must not open"),
            Err(err) => assert_eq!(seal_kind(err), SealErrorKind::KeyUnavailable),
        });
        assert!(paths.secrets_file().is_file());
        assert!(paths.secrets_meta_file().is_file());
    }

    #[test]
    fn android_does_not_open_legacy_derived_state() {
        let err = android_refuses_derived_tier(SealTier::Derived).unwrap_err();
        assert_eq!(err.kind, SealErrorKind::Unsupported);
        assert!(android_refuses_derived_tier(SealTier::Keystore).is_ok());
    }

    #[test]
    fn partial_enc_without_meta_fails_cleanly() {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        std::fs::write(paths.secrets_file(), [0u8; 40]).unwrap();
        let err = match load_secrets(&paths) {
            Ok(_) => panic!("enc without meta must not open"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("state.enc.meta") || err.contains("read"));
    }

    const SENTINEL: &str = "SentinelSecretValue";

    fn assert_public(msg: &str, banned: &[&str]) {
        for secret in banned {
            assert!(!msg.contains(secret), "error text contains a secret value");
        }
        let mut run = 0usize;
        for c in msg.chars() {
            if c.is_ascii_hexdigit() {
                run += 1;
                assert!(run < 16, "error text contains a hex run");
            } else {
                run = 0;
            }
        }
    }

    fn plain_policy() -> SealPolicy {
        SealPolicy {
            allow_encrypt: false,
        }
    }

    fn managed(name: &str) -> crate::state::PersistedState {
        use crate::state::{ManagedState, PersistedState};
        PersistedState::Managed(ManagedState {
            control_url: "http://127.0.0.1:9".into(),
            network_name: name.into(),
            network_id: Uuid::nil(),
            organization_id: "org".into(),
            enrolled_at: jiff::Timestamp::from_second(1_700_000_000).unwrap(),
            management_url: None,
            dashboard_url: None,
            local_ui: Default::default(),
        })
    }

    fn err_of(paths: &StatePaths) -> String {
        match load_agent(paths, plain_policy()) {
            Ok(_) => panic!("expected load_agent to fail"),
            Err(err) => format!("{err:#}"),
        }
    }

    #[test]
    fn missing_network_id_names_the_field() {
        let (_tmp, paths) = test_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed(SENTINEL), plain_policy()).unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(paths.state_file()).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("network_id");
        std::fs::write(paths.state_file(), serde_json::to_vec(&value).unwrap()).unwrap();
        let msg = err_of(&paths);
        assert!(msg.contains("does not match PersistedState"), "{msg}");
        assert!(msg.contains("state.json"), "{msg}");
        assert!(msg.contains("missing field `network_id`"), "{msg}");
        assert_public(&msg, &[SENTINEL, &hex::encode(id.secret_bytes)]);
    }

    #[test]
    fn invalid_field_value_is_not_echoed() {
        let (_tmp, paths) = test_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed("lab"), plain_policy()).unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(paths.state_file()).unwrap()).unwrap();
        value["enrolled_at"] = serde_json::Value::String(SENTINEL.into());
        std::fs::write(paths.state_file(), serde_json::to_vec(&value).unwrap()).unwrap();
        let msg = err_of(&paths);
        assert!(msg.contains("does not match PersistedState"), "{msg}");
        assert!(msg.contains("enrolled_at"), "{msg}");
        assert_public(&msg, &[SENTINEL, &hex::encode(id.secret_bytes)]);
    }

    #[test]
    fn payload_version_reports_the_found_version() {
        let (_tmp, paths) = test_paths();
        let seed_hex = "ab".repeat(32);
        let payload = SensitivePayload {
            version: 3,
            identity_seed_hex: seed_hex.clone(),
            networks: BTreeMap::new(),
            auth: None,
            relay_auth: BTreeMap::new(),
        };
        write_sensitive(&paths, &payload, SealTier::Plaintext).unwrap();
        std::fs::write(
            paths.state_file(),
            serde_json::to_vec(&managed("lab")).unwrap(),
        )
        .unwrap();
        let msg = err_of(&paths);
        assert!(
            msg.contains("unsupported sensitive payload version 3"),
            "{msg}"
        );
        assert!(msg.contains("expected 2"), "{msg}");
        assert!(msg.contains("state.enc"), "{msg}");
        assert_public(&msg, &[&seed_hex]);
    }

    #[test]
    fn short_seed_reports_length_only() {
        let (_tmp, paths) = test_paths();
        let seed_hex = "cd".repeat(31);
        let payload = SensitivePayload {
            version: PAYLOAD_VERSION,
            identity_seed_hex: seed_hex.clone(),
            networks: BTreeMap::new(),
            auth: None,
            relay_auth: BTreeMap::new(),
        };
        write_sensitive(&paths, &payload, SealTier::Plaintext).unwrap();
        std::fs::write(
            paths.state_file(),
            serde_json::to_vec(&managed("lab")).unwrap(),
        )
        .unwrap();
        let msg = err_of(&paths);
        assert!(msg.contains("found 31 bytes"), "{msg}");
        assert!(msg.contains("32 bytes"), "{msg}");
        assert_public(&msg, &[&seed_hex]);
    }

    #[test]
    fn corrupt_ciphertext_is_a_decrypt_error() {
        let (_tmp, paths) = test_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed("lab"), plain_policy()).unwrap();
        let mut blob = std::fs::read(paths.secrets_file()).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xff;
        std::fs::write(paths.secrets_file(), &blob).unwrap();
        let msg = err_of(&paths);
        assert!(msg.contains("failed to decrypt"), "{msg}");
        assert!(msg.contains("state.enc"), "{msg}");
        assert!(!msg.contains("state.enc.meta"), "{msg}");
        assert_public(&msg, &[&hex::encode(id.secret_bytes), &hex::encode(&blob)]);
    }

    #[test]
    fn unknown_tier_names_the_token() {
        let (_tmp, paths) = test_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed("lab"), plain_policy()).unwrap();
        let meta = r#"{"version":1,"tier":"qwerty"}"#;
        std::fs::write(paths.secrets_meta_file(), meta).unwrap();
        let msg = err_of(&paths);
        assert!(msg.contains("failed to parse state.enc.meta"), "{msg}");
        assert!(msg.contains("unknown tier `qwerty`"), "{msg}");
        assert_public(&msg, &[&hex::encode(id.secret_bytes)]);
    }

    #[test]
    fn unknown_tier_hex_is_redacted() {
        let (_tmp, paths) = test_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed("lab"), plain_policy()).unwrap();
        let dek = "ab".repeat(32);
        let meta = format!(r#"{{"version":1,"tier":"{dek}"}}"#);
        std::fs::write(paths.secrets_meta_file(), &meta).unwrap();
        let msg = err_of(&paths);
        assert!(msg.contains("unknown tier (redacted)"), "{msg}");
        assert_public(&msg, &[&dek, &hex::encode(id.secret_bytes)]);
    }

    #[test]
    fn meta_syntax_error_does_not_echo_the_body() {
        let (_tmp, paths) = test_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed("lab"), plain_policy()).unwrap();
        std::fs::write(paths.secrets_meta_file(), format!("not-json {SENTINEL}")).unwrap();
        let msg = err_of(&paths);
        assert!(msg.contains("failed to parse state.enc.meta"), "{msg}");
        assert!(msg.contains("invalid JSON"), "{msg}");
        assert_public(&msg, &[SENTINEL, &hex::encode(id.secret_bytes)]);
    }

    #[test]
    fn missing_meta_is_a_read_error() {
        let (_tmp, paths) = test_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed("lab"), plain_policy()).unwrap();
        std::fs::remove_file(paths.secrets_meta_file()).unwrap();
        let msg = err_of(&paths);
        assert!(msg.contains("failed to read"), "{msg}");
        assert!(msg.contains("state.enc.meta"), "{msg}");
        assert_public(&msg, &[&hex::encode(id.secret_bytes)]);
    }

    #[test]
    fn bad_derived_wrap_names_wrapped_dek() {
        let (_tmp, paths) = test_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed("lab"), plain_policy()).unwrap();
        let meta = format!(
            r#"{{"version":{META_VERSION},"tier":"derived","salt_hex":"00112233445566778899aabbccddeeff","wrapped_dek_hex":"00"}}"#
        );
        std::fs::write(paths.secrets_meta_file(), meta).unwrap();
        let msg = err_of(&paths);
        assert!(msg.contains("wrapped DEK"), "{msg}");
        assert!(msg.contains("state.enc.meta"), "{msg}");
        assert_public(
            &msg,
            &[
                &hex::encode(id.secret_bytes),
                "00112233445566778899aabbccddeeff",
            ],
        );
    }
}
