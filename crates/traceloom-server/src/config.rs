use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use clap::Parser;
use seallink_sdk::{
    ChainInfo, Clock, IdentityResolver, ResolverConfig, SdkError, SdkResult, SigAlg, SsoConfig,
    StaticResolver, SystemClock, new_resolver,
    seallink_wire::{hash::sha256_hex, storage::ensure_private_dir_0700},
};
use serde::Deserialize;
use traceloom_store::StoreConfig;

#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("Local identity, cookie and webhook options require a loopback listener.")]
    LoopbackOnly,
    #[error("A non-loopback listener requires a SealLink registry URL.")]
    RegistryRequired,
    #[error("A non-loopback listener requires --allowed-hosts.")]
    AllowedHostsRequired,
    #[error("Expected a host or host:port in --allowed-hosts.")]
    InvalidAllowedHost,
    #[error("Select only one SealLink identity source.")]
    ConflictingResolvers,
    #[error("Invalid loopback identity file.")]
    Identities,
    #[error("Cannot initialize private storage.")]
    Storage,
    #[error("SealLink initialization failed.")]
    SealLink(#[from] SdkError),
    #[error("Collector initialization failed: {0}")]
    Collector(#[from] traceloom_core::CoreError),
}

#[derive(Clone, Parser)]
#[command(name = "traceloom-server", version)]
pub struct ServerConfig {
    #[arg(long, env = "TRACELOOM_LISTEN", default_value = "127.0.0.1:8080")]
    pub listen: SocketAddr,
    /// Public hostnames or IPs, optionally restricted to a port. Defaults to loopback only.
    #[arg(long, env = "TRACELOOM_ALLOWED_HOSTS", value_delimiter = ',')]
    pub allowed_hosts: Vec<String>,
    #[arg(long, env = "TRACELOOM_DATA_DIR", default_value = "traceloom-data")]
    pub data_dir: PathBuf,
    #[arg(
        long,
        env = "TRACELOOM_SEALLINK_SERVICE_ID",
        default_value = "traceloom"
    )]
    pub seallink_service_id: String,
    /// The seallink-mainnet alias selects the SDK's main network.
    #[arg(
        long,
        env = "TRACELOOM_SEALLINK_NETWORK",
        default_value = "seallink-mainnet"
    )]
    pub seallink_network: String,
    /// Trusted genesis pin in hexadecimal (64 digits).
    #[arg(long, env = "TRACELOOM_SEALLINK_GENESIS")]
    pub seallink_genesis: String,
    #[arg(long, env = "TRACELOOM_SEALLINK_REGISTRY_URL", hide_env_values = true)]
    pub seallink_registry_url: Option<String>,
    #[arg(long, env = "TRACELOOM_BOOTSTRAP_ADMIN", value_delimiter = ',')]
    pub bootstrap_admin: Vec<String>,
    /// Public Ed25519 identities for loopback use only.
    #[arg(long, env = "TRACELOOM_LOOPBACK_STATIC_IDENTITIES_FILE")]
    pub loopback_static_identities_file: Option<PathBuf>,
    #[arg(long, env = "TRACELOOM_ALLOW_INSECURE_COOKIES")]
    pub allow_insecure_cookies: bool,
    /// Permit HTTP webhook receivers on loopback for testing.
    #[arg(long, env = "TRACELOOM_ALLOW_LOOPBACK_WEBHOOK_HTTP")]
    pub allow_loopback_webhook_http: bool,
    #[arg(long, env = "TRACELOOM_PUBLIC_BASE_URL")]
    pub public_base_url: Option<String>,
    /// Per product, with two seconds of burst credit.
    #[arg(long, env = "TRACELOOM_RATE_EVENTS_PER_SEC", default_value_t = 2000)]
    pub rate_events_per_sec: u64,
    /// Per product, with two seconds of burst credit.
    #[arg(
        long,
        env = "TRACELOOM_RATE_BYTES_PER_SEC",
        default_value_t = 33_554_432
    )]
    pub rate_bytes_per_sec: u64,
    #[arg(long, env = "TRACELOOM_MAX_EVENT_ROWS", default_value_t = 50_000)]
    pub max_event_rows: u64,
    #[arg(long, env = "TRACELOOM_MIN_FREE_DISK_MB", default_value_t = 64)]
    pub min_free_disk_mb: u64,
}

impl ServerConfig {
    pub fn store_config(&self) -> Result<StoreConfig, StartupError> {
        let mut config = StoreConfig {
            data_dir: storage_path(&self.data_dir),
            max_event_rows_per_product: self.max_event_rows,
            allow_loopback_webhook_http: self.allow_loopback_webhook_http,
            public_base_url: self.public_base_url.clone(),
            ..StoreConfig::default()
        };
        config.min_free_disk_bytes = self
            .min_free_disk_mb
            .checked_mul(1024 * 1024)
            .ok_or(StartupError::Storage)?;
        Ok(config)
    }

    pub(crate) fn identity_provider(
        &self,
    ) -> Result<(SsoConfig, Arc<dyn IdentityResolver>), StartupError> {
        let file = self.loopback_static_identities_file.as_deref();
        let registry = self.seallink_registry_url.as_deref();
        if !self.listen.ip().is_loopback() {
            if file.is_some() || self.allow_insecure_cookies || self.allow_loopback_webhook_http {
                return Err(StartupError::LoopbackOnly);
            }
            if registry.is_none_or(str::is_empty) {
                return Err(StartupError::RegistryRequired);
            }
            if self.allowed_hosts.is_empty() {
                return Err(StartupError::AllowedHostsRequired);
            }
        }
        if self
            .allowed_hosts
            .iter()
            .any(|h| !crate::webui::valid_allowed_host(h))
        {
            return Err(StartupError::InvalidAllowedHost);
        }
        let network = match self.seallink_network.as_str() {
            "seallink-mainnet" => "main",
            other => other,
        };
        let mut cfg = SsoConfig::new(
            network,
            self.seallink_genesis.to_ascii_lowercase(),
            self.seallink_service_id.as_str(),
        );
        cfg.cookie_secure = !self.allow_insecure_cookies;
        cfg.bootstrap_admins.clone_from(&self.bootstrap_admin);
        let cfg = cfg.validated()?;
        let resolver: Arc<dyn IdentityResolver> = match (registry, file) {
            (Some(_), Some(_)) => return Err(StartupError::ConflictingResolvers),
            (Some(url), None) => new_resolver(ResolverConfig::centralized(
                url,
                cfg.network.as_str(),
                cfg.genesis.as_str(),
            ))?,
            (None, path) => Arc::new(static_resolver(&cfg, path)?),
        };
        Ok((cfg, resolver))
    }

    pub(crate) async fn auth_store(
        &self,
        data_dir: &Path,
    ) -> Result<seallink_sdk::Store, StartupError> {
        ensure_private_dir_0700(data_dir).map_err(|_| StartupError::Storage)?;
        let dir = data_dir.join("seallink-auth");
        let store = seallink_sdk::Store::open_async(&dir).await?;
        // The SDK accepts persisted sessions without resolving the identity again.
        // Never carry a loopback session into a registry-backed deployment.
        let local = self.seallink_registry_url.is_none();
        store
            .mutate(|state| {
                let unused = state.records.is_empty() && state.sessions.is_empty();
                let binding = state
                    .system_state
                    .entry("traceloom.loopback".to_owned())
                    .or_insert(serde_json::Value::Bool(local));
                if unused {
                    *binding = serde_json::Value::Bool(local);
                } else if binding.as_bool() != Some(local) {
                    return Err(SdkError::bad_request(
                        "identity source changed for this data directory",
                    ));
                }
                Ok(())
            })
            .await?;
        Ok(store)
    }
}

fn storage_path(path: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    for prefix in ["/tmp", "/var"] {
        if let Ok(rest) = path.strip_prefix(prefix) {
            return Path::new("/private").join(&prefix[1..]).join(rest);
        }
    }
    path.to_owned()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityFile {
    identities: Vec<Identity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    name: String,
    alg: String,
    public_key_hex: String,
}

fn static_resolver(cfg: &SsoConfig, path: Option<&Path>) -> Result<StaticResolver, StartupError> {
    let resolver = StaticResolver::new(ChainInfo {
        network: cfg.network.clone(),
        genesis: cfg.genesis.clone(),
        tip_height: 10,
        tip_hash: cfg.genesis.clone(),
        now: SystemClock.now_unix().max(0) as u64,
    });
    let Some(path) = path else {
        return Ok(resolver);
    };
    const MAX_FILE: u64 = 1024 * 1024;
    let file = File::open(path).map_err(|_| StartupError::Identities)?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| StartupError::Identities)?;
    if bytes.len() > MAX_FILE as usize {
        return Err(StartupError::Identities);
    }
    let input: IdentityFile =
        serde_json::from_slice(&bytes).map_err(|_| StartupError::Identities)?;
    let mut names = HashSet::new();
    let mut keys = HashSet::new();
    for identity in input.identities {
        if !names.insert(identity.name.clone()) || !keys.insert(identity.public_key_hex.clone()) {
            return Err(StartupError::Identities);
        }
        pin_identity(&resolver, cfg, identity).map_err(|_| StartupError::Identities)?;
    }
    Ok(resolver)
}

// Synthetic registration metadata is stable across restarts. Only the configured
// verification key can sign a challenge. No private keys are loaded here.
fn pin_identity(resolver: &StaticResolver, cfg: &SsoConfig, identity: Identity) -> SdkResult<()> {
    use seallink_sdk::{
        ResolvedIdentity, SealObservation,
        model::seal_key,
        seallink_wire::{
            crypto::validate_public_key,
            merkle::{AUTH_SET_DEPTH, build_sparse_masked_tree},
            schema::{
                AuthEntry, AuthEntryProof, Card, Manifest, ManifestSets, NameValue,
                NameValueManifestPin, Seal, SetHead, SetPin, TYPE_AUTH_ENTRY, TYPE_CARD,
                TYPE_MANIFEST, TYPE_SET_HEAD, WireObject, jcs_of,
            },
            script::{Outpoint, OwnerScriptPolicy, derive_sub, validate_name_str},
        },
    };
    let Identity {
        name,
        alg,
        public_key_hex,
    } = identity;
    validate_name_str(&name)?;
    if alg != SigAlg::Ed25519.as_str() {
        return Err(SdkError::bad_request("expected ed25519"));
    }
    validate_public_key(SigAlg::Ed25519, &public_key_hex)?;
    let digest = |label: &str| {
        sha256_hex(
            format!(
                "traceloom/loopback/{label}/{}/{name}/{public_key_hex}",
                cfg.genesis
            )
            .as_bytes(),
        )
    };
    let registration = Outpoint {
        txid: digest("registration"),
        vout: 0,
    };
    // Pick a valid compressed public point for the offline owner script.
    let policy = (0..=255)
        .map(|n| OwnerScriptPolicy::key(format!("02{}", digest(&format!("owner/{n}")))))
        .find(|policy| policy.validate_owner().is_ok())
        .ok_or_else(|| SdkError::bad_request("invalid owner"))?;
    let seal = Seal {
        txid: digest("seal"),
        vout: 0,
        script_policy: policy.clone(),
    };
    let entry = AuthEntry {
        type_: TYPE_AUTH_ENTRY.into(),
        network: cfg.network.clone(),
        owner: name.clone(),
        salt: digest("salt"),
        label: "primary".into(),
        alg: Some(alg),
        key: public_key_hex,
        seal: seal.clone(),
    };
    let (merkle_root, mut proofs) =
        build_sparse_masked_tree(AUTH_SET_DEPTH, TYPE_AUTH_ENTRY, &[jcs_of(&entry)?], None)?;
    let proof = proofs
        .pop()
        .ok_or_else(|| SdkError::bad_request("missing proof"))?;
    let head = SetHead {
        type_: TYPE_SET_HEAD.into(),
        network: cfg.network.clone(),
        owner: name.clone(),
        set_kind: "auth".into(),
        seq: 1,
        merkle_root,
    };
    let card = Card {
        type_: TYPE_CARD.into(),
        network: cfg.network.clone(),
        name: name.clone(),
        seq: 1,
        kind: "person".into(),
        display: name.clone(),
        operator: None,
        avatar: None,
        avatars: None,
        links: None,
        transports: vec![],
        relays: vec![],
        role: String::new(),
        contact: String::new(),
        replaces: 0,
    };
    let card_sha256 = sha256_hex(&card.to_jcs()?);
    let manifest = Manifest {
        type_: TYPE_MANIFEST.into(),
        network: cfg.network.clone(),
        owner: name.clone(),
        seq: 1,
        sets: Some(ManifestSets {
            auth: Some(SetPin {
                seq: 1,
                sha256: sha256_hex(&head.to_jcs()?),
            }),
            card: Some(SetPin {
                seq: 1,
                sha256: card_sha256.clone(),
            }),
            members: None,
        }),
        pq_root: None,
    };
    let observation = SealObservation {
        state: "unspent".into(),
        confirmed_height: 10,
        tip_height: 10,
        script_pubkey_hex: policy.script_pubkey_hex()?,
        ..Default::default()
    };
    resolver.insert_seal(&seal.txid, seal.vout, observation.clone());
    resolver.insert_identity(ResolvedIdentity {
        sub: derive_sub(&cfg.network, &name, &registration, &policy)?,
        name,
        network: cfg.network.clone(),
        genesis: cfg.genesis.clone(),
        tip_height: 10,
        registration,
        owner_policy: policy,
        name_value: NameValue {
            m: Some(NameValueManifestPin {
                h: sha256_hex(&manifest.to_jcs()?),
                s: 1,
            }),
            ..Default::default()
        },
        manifest,
        card,
        card_sha256,
        auth_set_head: head.clone(),
        auth_proofs: vec![AuthEntryProof { head, entry, proof }],
        member_set_head: None,
        member_proofs: vec![],
        seals: [(seal_key(&seal.txid, seal.vout), observation)].into(),
    });
    Ok(())
}
