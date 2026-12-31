//! `rackhand hub init`, `hub run` and `hub detect replay` (7.7.3): the hub's composition root (7.2).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rackhand_hub::audit::Audit;
use rackhand_hub::bus::Bus;
use rackhand_hub::ingest::probe_server::{ProbeDirectory, ProbeServer, ServerSettings};
use rackhand_hub::ingest::{DiskSpace, Ingest};
use rackhand_hub::vault::master_key::{MasterKey, recovery_code};
use rackhand_hub::vault::{Secret, Vault};
use rackhand_store::Db;
use rackhand_store::ids::now_ms;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// `/etc/rackhand/hub.toml` (7.8): listen addresses, data directory, key paths, trusted proxies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubConfig {
    pub web: SocketAddr,
    pub quic: SocketAddr,
    pub data_dir: PathBuf,
    pub master_key: PathBuf,
    pub node_key: PathBuf,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Names the dashboard's certificate is issued for.
    pub names: Vec<String>,
    /// The hub's own relays, in order (7.3.10): joins hand them to probes, and they carry tunnels to remote-mode probes.
    #[serde(default)]
    pub relays: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
}

impl HubConfig {
    pub fn defaults(config_dir: &Path, data_dir: &Path) -> HubConfig {
        HubConfig {
            web: SocketAddr::from(([0, 0, 0, 0], rackhand_hub::library::config::DASHBOARD_PORT)),
            quic: SocketAddr::from(([0, 0, 0, 0], rackhand_hub::library::config::QUIC_PORT)),
            data_dir: data_dir.to_path_buf(),
            master_key: config_dir.join("master.key"),
            node_key: config_dir.join("node.key"),
            trusted_proxies: Vec::new(),
            names: vec!["localhost".into()],
            relays: Vec::new(),
            tls_cert: None,
            tls_key: None,
            public_url: None,
        }
    }

    pub fn load(path: &Path) -> Result<HubConfig, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let config: HubConfig = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if config.tls_cert.is_some() != config.tls_key.is_some() {
            return Err(format!("{}: tls_cert and tls_key go together: set both or neither", path.display()));
        }
        Ok(config)
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("hub.db")
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Ok(())
}

/// What `hub init` made, to print once.
#[derive(Debug)]
pub struct Initialized {
    pub setup_code: String,
    pub recovery_code: String,
    pub config: PathBuf,
}

const SETUP_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

fn setup_code() -> Result<String, String> {
    let mut raw = [0u8; 12];
    getrandom::fill(&mut raw).map_err(|e| e.to_string())?;
    let chars: String = raw.iter().map(|b| SETUP_ALPHABET[(*b as usize) % SETUP_ALPHABET.len()] as char).collect();
    Ok(format!("SETUP-{}-{}-{}", &chars[..4], &chars[4..8], &chars[8..]))
}

/// `rackhand hub init`: the master key (0600), the node key (0600), `hub.toml` (0640), the database with the
/// automation and assistant keys, the dashboard's CSRF key and the hash of a one-time setup code (7.7.4). It refuses
/// to replace an existing master key.
pub async fn init(config_dir: &Path, data_dir: &Path) -> Result<Initialized, String> {
    std::fs::create_dir_all(config_dir).map_err(|e| format!("{}: {e}", config_dir.display()))?;
    std::fs::create_dir_all(data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))?;
    let config = HubConfig::defaults(config_dir, data_dir);
    if config.master_key.exists() {
        return Err(format!("{} already exists; the hub is already initialized", config.master_key.display()));
    }
    let key = MasterKey::generate();
    key.save(&config.master_key).map_err(|e| format!("{}: {e}", config.master_key.display()))?;
    rackhand_net::key::load_or_create(&config.node_key).map_err(|e| format!("{}: {e}", config.node_key.display()))?;
    set_mode(&config.node_key, 0o600)?;
    let toml_path = config_dir.join("hub.toml");
    let text = toml::to_string(&config).map_err(|e| e.to_string())?;
    std::fs::write(&toml_path, text).map_err(|e| format!("{}: {e}", toml_path.display()))?;
    set_mode(&toml_path, 0o640)?;
    let recovery = recovery_code(&key);
    let db = Arc::new(Db::open(&config.db_path()).map_err(|e| e.to_string())?);
    let vault = Vault::new(key, db.clone());
    for id in [rackhand_hub::ssh::keys::Identity::Automation, rackhand_hub::ssh::keys::Identity::Assistant] {
        rackhand_hub::ssh::keys::load_or_create(&vault, id).await.map_err(|e| e.to_string())?;
    }
    let code = setup_code()?;
    let hash: [u8; 32] = Sha256::digest(code.as_bytes()).into();
    vault.put("setup_code_hash", &Secret::new(hash.to_vec())).await.map_err(|e| e.to_string())?;
    let mut csrf = [0u8; 32];
    getrandom::fill(&mut csrf).map_err(|e| e.to_string())?;
    vault.put("csrf_key", &Secret::new(csrf.to_vec())).await.map_err(|e| e.to_string())?;
    let mut metrics = [0u8; 24];
    getrandom::fill(&mut metrics).map_err(|e| e.to_string())?;
    let token: String = metrics.iter().map(|b| format!("{b:02x}")).collect();
    vault.put("metrics_token", &Secret::from(token.as_str())).await.map_err(|e| e.to_string())?;
    Ok(Initialized { setup_code: code, recovery_code: recovery, config: toml_path })
}

/// Free space on the database's filesystem.
#[derive(Debug)]
struct Statvfs(PathBuf);

impl DiskSpace for Statvfs {
    #[cfg(unix)]
    fn free_fraction(&self) -> f64 {
        match rustix::fs::statvfs(&self.0) {
            Ok(s) if s.f_blocks > 0 => s.f_bavail as f64 / s.f_blocks as f64,
            _ => 1.0,
        }
    }

    #[cfg(not(unix))]
    fn free_fraction(&self) -> f64 {
        1.0
    }
}

/// The probe server's directory: the Registry's machines and their probe endpoints (7.3.2). A joined machine reports
/// while it is pending the hub's SSH test (D84).
#[derive(Debug)]
pub struct MachinesDirectory(pub Arc<Db>);

impl ProbeDirectory for MachinesDirectory {
    fn machine_of(&self, endpoint: &iroh::EndpointId) -> Option<[u8; 16]> {
        let id: Option<String> = self
            .0
            .readers()
            .with(|c| {
                c.query_row(
                    "SELECT id FROM machines WHERE probe_endpoint_id = ?1 AND state IN ('pending', 'enrolled')",
                    [endpoint.to_string()],
                    |r| r.get(0),
                )
            })
            .ok();
        id.and_then(|s| s.parse::<ulid::Ulid>().ok()).map(|u| u.to_bytes())
    }
}

/// The site passkeys are offered for (7.7.2), as the WebAuthn relying party id and origin: `public_url`'s host and
/// origin, when that host is a name and the browser trusts the certificate it sees (a provided one, or a trusted
/// reverse proxy's). On the hub's own self-signed certificate, or reached by address, the dashboard offers TOTP only.
pub fn passkey_site(config: &HubConfig) -> Result<Option<(String, String)>, String> {
    let Some((host, origin)) = public_site(config)? else { return Ok(None) };
    let by_name = !host.starts_with('[') && host.parse::<std::net::IpAddr>().is_err();
    let trusted = config.tls_cert.is_some() || !config.trusted_proxies.is_empty();
    Ok((by_name && trusted).then_some((host, origin)))
}

/// `public_url` as its host (in lower case, an IPv6 address in brackets) and origin: `https://`, a host and an
/// optional port, and nothing after them.
fn public_site(config: &HubConfig) -> Result<Option<(String, String)>, String> {
    let Some(url) = config.public_url.as_deref() else { return Ok(None) };
    let bad = || format!("public_url {url:?} must be https://<name>[:<port>], with nothing after it");
    let rest = url.strip_prefix("https://").ok_or_else(bad)?;
    let authority = rest.strip_suffix('/').unwrap_or(rest).to_ascii_lowercase();
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return Err(bad());
    }
    let (host, port) = match authority.rfind(':') {
        Some(i) if !authority[i..].contains(']') => (&authority[..i], Some(&authority[i + 1..])),
        _ => (authority.as_str(), None),
    };
    if port.is_some_and(|p| p.parse::<u16>().is_err()) {
        return Err(bad());
    }
    let valid = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(ip) => ip.parse::<std::net::Ipv6Addr>().is_ok(),
        None => !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'),
    };
    if !valid {
        return Err(bad());
    }
    Ok(Some((host.to_string(), format!("https://{authority}"))))
}

/// The dashboard's certificate and key (7.7.2): the files `tls_cert` and `tls_key` name, checked against each other and
/// against `public_url`'s host, or else the hub's own self-signed certificate for `names`.
async fn dashboard_certificate(config: &HubConfig, vault: &Vault) -> Result<(String, String), String> {
    match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => {
            let host =
                public_site(config)?.map(|(host, _)| host.trim_start_matches('[').trim_end_matches(']').to_string());
            rackhand_hub::web::tls::provided(cert, key, host.as_deref()).map_err(|e| e.to_string())
        }
        (None, None) => rackhand_hub::web::tls::load_or_create(vault, &config.names).await.map_err(|e| e.to_string()),
        _ => Err("tls_cert and tls_key go together: set both or neither".into()),
    }
}

/// `addr` or `addr/prefix`, as `trusted_proxies` lists them.
fn cidr(text: &str) -> Option<(std::net::IpAddr, u8)> {
    let (addr, prefix) = text.split_once('/').unwrap_or((text, ""));
    let ip: std::net::IpAddr = addr.trim().parse().ok()?;
    let full = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = if prefix.is_empty() { full } else { prefix.trim().parse().ok().filter(|p| *p <= full)? };
    Some((ip, prefix))
}

fn secret(vault: &Vault, name: &str) -> Result<Vec<u8>, String> {
    vault
        .get(name)
        .map(|s| s.expose().to_vec())
        .map_err(|_| format!("the Vault has no {name}; run `rackhand hub init`"))
}

/// How long a rebooted machine has to report again (7.5.3).
const REBOOT_WAIT: Duration = Duration::from_secs(15 * 60);

/// `rackhand hub run`: opens everything the config names and serves until stopped.
pub async fn run(config: &HubConfig) -> Result<(), String> {
    let key = MasterKey::load(Some(&config.master_key))
        .map_err(|_| format!("the master key {} can't be read (or isn't 32 bytes)", config.master_key.display()))?;
    let recovery = recovery_code(&key);
    let db = Arc::new(Db::open(&config.db_path()).map_err(|e| format!("{}: {e}", config.db_path().display()))?);
    let vault = Arc::new(Vault::new(key, db.clone()));
    // the dashboard's certificate and where passkeys apply (7.7.2), settled first so a wrong one stops the hub here
    let site = passkey_site(config)?;
    match &site {
        Some((rp_id, _)) => tracing::info!(rp_id, "passkeys offered"),
        None if config.public_url.is_some() => tracing::warn!(
            "public_url is set, but passkeys need a host name and a certificate browsers trust (tls_cert, or a              reverse proxy in trusted_proxies); the dashboard offers TOTP only"
        ),
        None => {}
    }
    let (cert, key_pem) = dashboard_certificate(config, &vault).await?;
    let dashboard_tls = rackhand_hub::web::tls::server_config(&cert, &key_pem).map_err(|e| e.to_string())?;
    let setup_hash: [u8; 32] =
        secret(&vault, "setup_code_hash")?.try_into().map_err(|_| "setup_code_hash is malformed")?;
    let csrf_key: [u8; 32] = secret(&vault, "csrf_key")?.try_into().map_err(|_| "csrf_key is malformed")?;
    let audit = Audit::new(db.writer());
    // what an update did since the hub last ran (7.5.7): a rollback is the first entry after the database it put back
    #[cfg(unix)]
    let updated = crate::update::ask::outcomes(&config.data_dir.join("update"));
    #[cfg(not(unix))]
    let updated: Vec<(&str, serde_json::Value)> = Vec::new();
    for (action, data) in &updated {
        if let Err(e) = audit.append("updater", action, Some("hub"), &data.to_string()).await {
            tracing::warn!(error = %e, action, "recording the update");
        }
    }
    let bus = Bus::new();
    // the outside lists (7.8.5): the last good downloads at once, then refreshed on their schedules from the settings as they
    // are at the time (a source turned off, or air-gapped mode, makes no request)
    let intel = rackhand_hub::intel::Intel::new(Some(config.data_dir.join("intel")));
    intel.load_cache(now_ms());
    let ingest =
        Ingest::new(db.clone(), bus.clone(), Arc::new(Statvfs(config.data_dir.clone()))).with_intel(intel.clone());
    ingest.start(now_ms()).await.map_err(|e| e.to_string())?;
    for (action, data) in updated {
        let severity = match action {
            "hub.update_rolled_back" => rackhand_hub::ingest::Severity::Critical,
            "hub.update_refused" => rackhand_hub::ingest::Severity::Warning,
            _ => rackhand_hub::ingest::Severity::Info,
        };
        let _ = ingest.raise_event(rackhand_hub::ingest::Event::hub(action, severity, data)).await;
    }
    let incidents = rackhand_hub::incidents::Incidents::new(db.clone(), ingest.clone(), bus.clone());
    let transports = notifiers(&db, &vault, None).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "notifiers not started");
        Vec::new()
    });
    let notify = rackhand_hub::notify::Notify::new(db.clone(), ingest.clone(), transports);
    let registry = rackhand_hub::registry::Registry::load(db.clone()).map_err(|e| e.to_string())?;
    let (library, changes) = rackhand_hub::library::items::Library::new(db.clone(), audit.clone());
    // The built-in runbooks (7.8.7): added, or brought up to date where nobody edited them.
    match library.seed(rackhand_runbook::builtin::runbooks(), now_ms()).await {
        Ok(seeded) if !seeded.is_empty() => tracing::info!(?seeded, "built-in runbooks"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "built-in runbooks not seeded"),
    }
    // and the built-in playbooks (7.8.8)
    match library.seed_playbooks(rackhand_runbook::builtin::playbooks(), now_ms()).await {
        Ok(seeded) if !seeded.is_empty() => tracing::info!(?seeded, "built-in playbooks"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "built-in playbooks not seeded"),
    }
    let sources_db = db.clone();
    rackhand_hub::intel::spawn_refresh(
        intel.clone(),
        Arc::new(rackhand_hub::intel::fetch::Https),
        Arc::new(move || rackhand_hub::library::config::hub(&sources_db).map(|c| c.sources).unwrap_or_default()),
    );
    let (host_keys, host_alerts) = rackhand_hub::ssh::hostkeys::HostKeys::new(db.clone());
    let mirror = rackhand_hub::library::mirror::Mirror {
        db: db.clone(),
        vault: vault.clone(),
        audit: audit.clone(),
        workdir: config.data_dir.join("mirror"),
        target: rackhand_hub::library::mirror::target_from_settings(db.clone()),
        debounce_ms: 30_000,
        clock: Arc::new(now_ms),
    };
    let mirror_alerts = mirror.spawn(changes);
    // guest binding (7.3.12): the probes' MACs from their Hellos, the Proxmox hosts' guests from their polls
    let bindings = Arc::new(rackhand_hub::registry::guest_binding::GuestBindings::new(db.clone(), ingest.clone()));
    // the hub's SSH test after a managed machine's first report (7.3.12)
    let (greeted, greeted_rx) = tokio::sync::mpsc::unbounded_channel();
    let probe_server =
        ProbeServer::new(ingest.clone(), Arc::new(MachinesDirectory(db.clone())), probe_server_settings(&db))
            .with_bindings(bindings.clone())
            .with_greeted(greeted)
            .with_revocations(registry.revocations());
    // tunnels: devices open them, and the hub's own SSH to a remote-mode machine goes through one (7.3.11); the endpoint is
    // bound further down
    let relay_urls: Vec<iroh::RelayUrl> = config.relays.iter().filter_map(|r| r.parse().ok()).collect();
    let network = Arc::new(rackhand_hub::peers::tunnel::Network::deferred(relay_urls));
    let forwards = Arc::new(rackhand_hub::peers::tunnel::Forwards::new(db.clone(), network.clone()));
    let pinned = rackhand_hub::ssh::enroll_test::Pinned { vault: vault.clone(), host_keys: host_keys.clone() };
    let enroll_test = Arc::new(
        rackhand_hub::ssh::enroll_test::EnrollTest::new(db.clone(), Arc::new(pinned)).with_remote(forwards.clone()),
    );
    joins::spawn_enroll_tests(ingest.clone(), enroll_test.clone(), greeted_rx, joins::SSH_RETRY);
    let machines = Arc::new(patching::Machines { db: db.clone(), ingest: ingest.clone() });
    let node_key = rackhand_net::key::load_or_create(&config.node_key)
        .map_err(|e| format!("{}: {e}", config.node_key.display()))?;
    // the hub's endpoint id and addresses, set when it is bound
    let ticket_addrs: Arc<std::sync::OnceLock<(String, joins::HubAddrs)>> = Arc::default();
    let hypervisor = Arc::new(
        rackhand_hub::checks::steps::Hypervisor::new(db.clone(), vault.clone())
            .with_driver(Arc::new(rackhand_drivers::Proxmox::new())),
    );
    let signer = Arc::new(joins::CommandSigner {
        db: db.clone(),
        signing: ed25519_dalek::SigningKey::from_bytes(&node_key.to_bytes()),
        addrs: ticket_addrs.clone(),
        registry: registry.clone(),
        provisioning: joins::Provisioning {
            hosts: Some(hypervisor.clone()),
            hypervisor: Some(hypervisor),
            release_dir: Some(config.data_dir.join("release")),
            web_port: config.web.port(),
            ..Default::default()
        },
    });
    let transfer = Arc::new(rackhand_hub::executor::transfer_step::TransferStep::new(db.clone(), network.clone()));
    let executor = rackhand_hub::executor::Executor::new(vault.clone(), host_keys.clone())
        .with_other(Arc::new(steps(&db, &vault, &notify, &ingest, &probe_server, network.clone(), transfer.clone())))
        .with_remote(forwards)
        .with_hub(signer.clone())
        .with_reboot(machines.clone(), REBOOT_WAIT);
    let executor = Arc::new(executor);
    let actions = rackhand_hub::actions::Actions::new(db.clone(), audit.clone(), bus.clone(), executor.clone())
        .with_gate(Arc::new(ingest.clone()));
    // a job the hub's own reboot interrupted goes on (7.5.3 step 8)
    if let Err(e) = actions.resume().await {
        tracing::error!(error = %e, "resuming jobs");
    }
    incidents.set_quiet(Arc::new(patching::Expected { machines: machines.clone(), actions: actions.clone() }));
    let hosts = rackhand_hub::checks::steps::Hypervisor::new(db.clone(), vault.clone())
        .with_driver(Arc::new(rackhand_drivers::Proxmox::new()));
    let windows = rackhand_hub::actions::patching::driver::Driver::with_hosts(
        db.clone(),
        machines,
        Arc::new(actions.clone()),
        Arc::new(hosts),
    );
    // incidents start runbooks through StartJob and hear back on the bus (7.5.2)
    let starter = Arc::new(ActionsStarter(actions.clone()));
    // an incident no runbook takes, or whose runbook failed, goes to an assistant job through Assist (7.5.2)
    let assist =
        rackhand_hub::assist::Assist::new(db.clone(), audit.clone(), actions.clone()).with_hub_version(crate::VERSION);
    // linked hubs (7.3.4): their summaries, queries and requests
    let site_name: String = db
        .readers()
        .with(|c| c.query_row("SELECT name FROM sites WHERE is_local = 1", [], |r| r.get(0)))
        .unwrap_or_else(|_| "hub".to_string());
    let peers = rackhand_hub::peers::Peers::new(
        db.clone(),
        audit.clone(),
        actions.clone(),
        ingest.clone(),
        &site_name,
        crate::VERSION,
    )
    .with_registry(registry.clone())
    .with_network(network.clone());
    peers.clone().spawn(bus.subscribe("peers"));
    rackhand_hub::incidents::routing::Routing::new(incidents.clone(), starter)
        .with_assist(Arc::new(AssistStarter(assist.clone())))
        .spawn(bus.subscribe("routing"));
    // an assistant job whose operator never reports ends a while after its deadline
    assist.clone().spawn_sweep();
    let web_config = rackhand_hub::web::WebConfig {
        setup_code_hash: setup_hash,
        csrf_key,
        trusted_proxies: config.trusted_proxies.iter().filter_map(|p| cidr(p)).collect(),
    };
    // the hub's ticket for install commands and invites, once the endpoint is up
    let slot = ticket_addrs.clone();
    let ticket_relays = config.relays.clone();
    let ticket = Arc::new(move || {
        let (id, addrs) = slot.get()?;
        let addrs = addrs();
        // a hub behind a NAT is reached through its relays, so an invite names them (7.3.1)
        let relays = if ticket_relays.is_empty() { String::new() } else { format!("!{}", ticket_relays.join(",")) };
        (!addrs.is_empty() || !ticket_relays.is_empty()).then(|| format!("rackhand1:{id}@{}{relays}", addrs.join(",")))
    });
    // the relay lists this hub follows, and how each fetch went (7.3.10)
    let relay_lists = Arc::new(std::sync::Mutex::new(rackhand_hub::peers::relay_lists::RelayLists::new(
        rackhand_hub::library::config::hub(&db).map(|c| c.relay_list_urls).unwrap_or_default(),
    )));
    let web = rackhand_hub::web::Web::new(db.clone(), vault.clone(), audit.clone(), recovery, web_config);
    let web = match &site {
        Some((rp_id, origin)) => web.with_passkeys(rp_id, origin)?,
        None => web,
    };
    let web = web
        .with_ticket(ticket)
        .with_release_dir(config.data_dir.join("release"))
        .with_bindings(bindings.clone())
        .with_drivers(api_drivers())
        .with_registry(registry.clone())
        .with_library(library.clone())
        .with_host_keys(host_keys.clone())
        .with_ingest(ingest.clone())
        .with_incidents(incidents.clone())
        .with_intel(intel.clone())
        .with_assist(assist.clone())
        .with_notify(notify.clone())
        .with_bus(bus.clone())
        .with_peer_reach(Arc::new(peers.clone()))
        .with_relay_lists(relay_lists.clone());
    // the hub's own update (7.5.7), asked for from the Settings page
    #[cfg(unix)]
    let web = web.with_updates(Arc::new(HubUpdates { config: config.clone() }));
    // the mesh: probes and MCP clients
    let setup = Arc::new(joins::HubSetup {
        db: db.clone(),
        automation: ssh_public(&vault, rackhand_hub::ssh::keys::Identity::Automation).await?,
        assistant: ssh_public(&vault, rackhand_hub::ssh::keys::Identity::Assistant).await?,
        signing: ed25519_dalek::SigningKey::from_bytes(&node_key.to_bytes()),
    });
    let (joined_tx, joined) = tokio::sync::mpsc::unbounded_channel();
    joins::spawn_events(ingest.clone(), host_keys, joined, host_alerts, mirror_alerts, enroll_test);
    let alpns = vec![
        rackhand_proto::alpn::PROBE.to_vec(),
        rackhand_proto::alpn::MCP.to_vec(),
        rackhand_proto::alpn::OPERATOR.to_vec(),
        rackhand_proto::alpn::PEER.to_vec(),
        rackhand_proto::alpn::TUNNEL.to_vec(),
        rackhand_proto::alpn::XFER.to_vec(),
        rackhand_proto::alpn::JOIN.to_vec(),
    ];
    let relays = rackhand_net::relays::RelayConfig { relays: config.relays.clone(), ..Default::default() };
    let endpoint_config = rackhand_net::endpoint::EndpointConfig { relays, alpns, bind: Some(config.quic) };
    let endpoint = rackhand_net::endpoint::bind(node_key, &endpoint_config).await.map_err(|e| e.to_string())?;
    network.bind(endpoint.clone());
    let tunnels = rackhand_hub::peers::tunnel::Tunnels::new(db.clone(), audit.clone(), network);
    // the CLI's tunnels, transfers and MCP sessions carry its version, which the hub checks as a probe's (D213)
    tunnels.require_versions(rackhand_hub::version::rule(crate::VERSION));
    // transfers: a device's files and streams go to a machine, a peer's backup is kept here (7.3.11, D58)
    let devices =
        Arc::new(rackhand_hub::peers::xfer_machine::MachineOpener::new(db.clone(), audit.clone(), executor.clone()));
    transfer.bind(executor, devices.clone());
    let kept = rackhand_hub::backup::peer::PeerBackups::new(
        db.clone(),
        audit.clone(),
        rackhand_hub::backup::peer::dir(&config.data_dir),
    );
    let xfer = rackhand_hub::peers::xfer::Xfer::new(Arc::new(rackhand_hub::peers::xfer::ByCaller::new(
        db.clone(),
        Arc::new(kept),
        devices,
    )));
    xfer.require_versions(db.clone(), rackhand_hub::version::rule(crate::VERSION));
    let (ep, quic) = (endpoint.clone(), config.clone());
    let addrs: joins::HubAddrs = Arc::new(move || hub_addrs(&quic, &ep.addr().ip_addrs().copied().collect::<Vec<_>>()));
    let id_hex: String = endpoint.id().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let _ = ticket_addrs.set((id_hex, addrs.clone()));
    // the hub's addresses can change (E35): every connected probe is told, and each Welcome carries the current ones
    let change = rackhand_hub::actions::address_change::AddressChange::new(
        db.clone(),
        vault.clone(),
        signer.clone(),
        probe_server.clone(),
    );
    let (current, relays) = (addrs.clone(), config.relays.clone());
    tokio::spawn(async move {
        let mut last: Option<Vec<String>> = None;
        loop {
            let now = current();
            if last.as_ref() != Some(&now) {
                if last.is_some() {
                    let told = change.announce(&now, &relays).await;
                    tracing::info!(configs = told.configs.len(), keys = told.keys.len(), addrs = ?now, "the hub's addresses changed");
                } else {
                    change.learn(&now, &relays);
                }
                last = Some(now);
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
    let join = joins::LazyJoin::with_relays(
        db.clone(),
        registry.clone(),
        setup,
        addrs.clone(),
        joined_tx,
        config.relays.clone(),
    );
    let observations = Arc::new(crate::observations::FromIngest(ingest.clone()));
    let mcp = rackhand_hub::mcp::Mcp::new(db.clone(), audit.clone(), observations)
        .with_actions(actions)
        .with_library(library)
        .with_client_versions(rackhand_hub::version::rule(crate::VERSION));
    let router = rackhand_net::router::Router::new(endpoint.clone(), registry.clone())
        .route(rackhand_proto::alpn::PROBE, probe_server.handler())
        .route(rackhand_proto::alpn::MCP, mcp.handler())
        .route(rackhand_proto::alpn::OPERATOR, assist.handler())
        .route(rackhand_proto::alpn::PEER, peers.handler())
        .route(rackhand_proto::alpn::TUNNEL, tunnels.handler())
        .route(rackhand_proto::alpn::XFER, xfer.handler())
        .route(rackhand_proto::alpn::JOIN, join.handler());
    tokio::spawn(router.serve());
    let watch = Arc::new(self_watch(config, &db, &ingest, &notify));
    // each hub tells its peers how it is every 30 s (7.3.4)
    peers.clone().spawn_push();
    // relay lists, when turned on: fetched daily, and what they list is added to the endpoint's relays (7.3.10)
    let (lists_db, ep, own_relays) = (db.clone(), endpoint.clone(), config.relays.clone());
    tokio::spawn(async move {
        let mut added = std::collections::HashSet::new();
        loop {
            let settings = rackhand_hub::library::config::hub(&lists_db).unwrap_or_default();
            let https = rackhand_hub::peers::relay_lists::Https;
            let listed = rackhand_hub::peers::relay_lists::follow(&relay_lists, &settings, now_ms(), &https).await;
            for relay in listed {
                // a relay the operator named keeps its key; a listed one is added once, as a public relay
                if own_relays.contains(&relay.url) || !added.insert(relay.url.clone()) {
                    continue;
                }
                if let Ok(url) = relay.url.parse::<iroh::RelayUrl>() {
                    ep.insert_relay(url.clone(), Arc::new(iroh::RelayConfig::from(url))).await;
                }
            }
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
    });
    // the peers watch each other every 30 s, and a hub with none calls its dead-man URL (7.5.5)
    let deadman_db = db.clone();
    peers.clone().spawn_watch(
        incidents.clone(),
        Arc::new(move || rackhand_hub::library::config::hub(&deadman_db).ok().and_then(|c| c.deadman_url)),
        Arc::new(rackhand_hub::peers::deadman::Https),
    );
    spawn_loops(
        ingest.clone(),
        incidents,
        notify,
        db.clone(),
        Nightly {
            config: config.clone(),
            watch,
            peers: Some(PeerSend {
                endpoint: endpoint.clone(),
                audit: audit.clone(),
                relays: config.relays.iter().filter_map(|r| r.parse().ok()).collect(),
            }),
        },
    );
    // probe updates (13, 7.3.3): the release in the release directory goes to the probes, a canary per site first
    {
        use rackhand_hub::actions::rollout_service::{FsReleases, HubFleet, RolloutService};
        let settings = db.clone();
        let channel = Arc::new(move || {
            rackhand_hub::library::config::hub(&settings).map(|c| c.release_channel).unwrap_or_default()
        });
        let saved = rackhand_hub::scheduler::tasks::load_state(db.readers()).unwrap_or_default();
        // probes are offered only the hub's own version (FR-22)
        let hub_version = rackhand_release::binary::Version::parse(crate::VERSION)
            .unwrap_or(rackhand_release::binary::Version(0, 0, 0));
        let fleet = Arc::new(HubFleet { db: db.clone(), ingest: ingest.clone(), probes: probe_server.clone() });
        let (current, web_port) = (addrs.clone(), config.web.port());
        // where a probe fetches a release: this hub's first address, on the dashboard's port, where `/release/<file>` is served
        let base = Arc::new(move || {
            let first: SocketAddr = current().first()?.parse().ok()?;
            Some(match first.ip() {
                std::net::IpAddr::V4(ip) => format!("https://{ip}:{web_port}"),
                std::net::IpAddr::V6(ip) => format!("https://[{ip}]:{web_port}"),
            })
        });
        let releases = Arc::new(FsReleases::new(config.data_dir.join("release")));
        let service = RolloutService::new(hub_version, channel, &saved, fleet, releases, base);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                service.tick(now_ms()).await;
            }
        });
    }
    patching::spawn(db.clone(), windows, patching::WINDOW_POLL);
    // the service checks of config/checks.toml, each at its interval (FR-9), and the agentless machines' polls (FR-10)
    rackhand_hub::checks::Checks::new(db.clone(), ingest.clone())
        .with_agentless(vault.clone(), api_drivers())
        .with_bindings(bindings)
        .spawn();
    // the dashboard over TLS
    let listener = tokio::net::TcpListener::bind(config.web).await.map_err(|e| format!("{}: {e}", config.web))?;
    tracing::info!(web = %config.web, quic = %config.quic, "hub running");
    tokio::select! {
        () = rackhand_hub::web::tls::serve(listener, web.router(), dashboard_tls) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    // on shutdown, staged reports go into chunk rows (7.3.2)
    ingest.compact().await.map_err(|e| e.to_string())?;
    endpoint.close().await;
    Ok(())
}

/// Incident routing's `StartJob`, run by Actions; the job's end also comes back as `JobFinished`.
#[derive(Debug)]
struct ActionsStarter(rackhand_hub::actions::Actions);

impl rackhand_hub::incidents::routing::JobStarter for ActionsStarter {
    fn start(
        &self,
        job: rackhand_hub::actions::StartJob,
    ) -> rackhand_hub::incidents::routing::BoxFuture<Result<(), String>> {
        let actions = self.0.clone();
        Box::pin(async move { actions.run(job).await.map(|_| ()).map_err(|e| e.to_string()) })
    }
}

/// Incident routing's ask for an assistant job, through Assist.
#[derive(Debug)]
struct AssistStarter(rackhand_hub::assist::Assist);

impl rackhand_hub::incidents::routing::playbook_routing::AssistStarter for AssistStarter {
    fn start(
        &self,
        req: rackhand_hub::incidents::routing::playbook_routing::PlaybookRequest,
    ) -> rackhand_hub::incidents::routing::BoxFuture<rackhand_hub::incidents::routing::playbook_routing::PlaybookStart>
    {
        use rackhand_hub::assist::{AssistRequest, AssistResult};
        use rackhand_hub::incidents::routing::playbook_routing::PlaybookStart;
        let assist = self.0.clone();
        Box::pin(async move {
            let request = AssistRequest {
                incident_id: req.incident_id,
                playbook: req.playbook,
                brief: req.brief,
                hosts: req.hosts,
                deadline_ms: Some(req.deadline_ms),
                max_turns: None,
            };
            match assist.start(request).await {
                AssistResult::Accepted { job_id, .. } => PlaybookStart::Accepted { job_id },
                AssistResult::ToPerson { reason, .. } => PlaybookStart::ToPerson { reason: reason.to_string() },
            }
        })
    }
}

/// What the probe server's Welcome tells probes: the probe settings of `config/hub.toml`, or their defaults (7.8.1).
pub fn probe_server_settings(db: &Db) -> ServerSettings {
    let config = joins::probe_config(db);
    let hub_version = crate::VERSION.to_string();
    let rule = hub_version.clone();
    ServerSettings {
        hub_version,
        supports: Arc::new(move |probe: &str| rackhand_hub::version::accepts(&rule, probe)),
        config,
        ..ServerSettings::default()
    }
}

/// The systems that run the step kinds other than `ssh` (7.8.7): `notify` by Notify, `wait_report` by Ingest.
pub fn steps(
    db: &Arc<Db>,
    vault: &Arc<Vault>,
    notify: &rackhand_hub::notify::Notify,
    ingest: &Ingest,
    probes: &ProbeServer,
    network: Arc<rackhand_hub::peers::tunnel::Network>,
    transfer: Arc<rackhand_hub::executor::transfer_step::TransferStep>,
) -> rackhand_hub::executor::ByKind {
    use rackhand_hub::checks::steps::{Api, Hypervisor, Verify};
    use rackhand_runbook::runbook::StepKind;
    let proxmox: Arc<dyn rackhand_drivers::Driver> = Arc::new(rackhand_drivers::Proxmox::new());
    let hypervisor = Arc::new(Hypervisor::new(db.clone(), vault.clone()).with_driver(proxmox.clone()));
    rackhand_hub::executor::ByKind::default()
        .with(StepKind::Notify, Arc::new(notify.clone()))
        .with(StepKind::WaitReport, Arc::new(ingest.clone()))
        .with(StepKind::Verify, Arc::new(Verify::new(db.clone(), ingest.clone())))
        .with(StepKind::Api, Arc::new(Api::new(db.clone()).with_driver(proxmox.clone()).with_vault(vault.clone())))
        .with(StepKind::Snapshot, hypervisor.clone())
        .with(StepKind::Rollback, hypervisor)
        .with(StepKind::ProbeCheck, Arc::new(probes.probe_checks()))
        .with(StepKind::Tunnel, Arc::new(rackhand_hub::executor::tunnel_step::TunnelStep::new(db.clone(), network)))
        .with(StepKind::Transfer, transfer)
}

/// The drivers of the agentless machines' APIs (7.3.12): the appliance forms poll with them.
fn api_drivers() -> Vec<Arc<dyn rackhand_drivers::Driver>> {
    vec![
        Arc::new(rackhand_drivers::Proxmox::new()),
        Arc::new(rackhand_drivers::TrueNas::new()),
        Arc::new(rackhand_drivers::Redfish::new()),
        Arc::new(rackhand_drivers::Snmp::new()),
    ]
}

/// The public half of one of the hub's SSH identities, as an `authorized_keys` key (made the first time).
async fn ssh_public(vault: &Vault, id: rackhand_hub::ssh::keys::Identity) -> Result<String, String> {
    let key = rackhand_hub::ssh::keys::load_or_create(vault, id).await.map_err(|e| e.to_string())?;
    key.public_key().to_openssh().map_err(|e| e.to_string())
}

/// The addresses a joining machine is told to reach the hub at: the QUIC endpoint's direct addresses (its interfaces,
/// or the one address it is bound to) other than loopback and link-local, then each certificate name that is an IP
/// address, on the QUIC port; each once.
pub fn hub_addrs(config: &HubConfig, endpoint: &[SocketAddr]) -> Vec<String> {
    let port = config.quic.port();
    let named =
        config.names.iter().filter_map(|n| n.parse::<std::net::IpAddr>().ok()).map(|ip| SocketAddr::new(ip, port));
    let mut addrs: Vec<String> = Vec::new();
    for a in endpoint.iter().copied().filter(|a| reachable(a.ip())).chain(named) {
        let a = a.to_string();
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    addrs
}

/// Whether another machine could reach this address: not unspecified, loopback or link-local.
fn reachable(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_loopback() || v4.is_link_local()),
        std::net::IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_loopback() || v6.is_unicast_link_local()),
    }
}

/// The hub's periodic work: evaluation and callouts every 15 s, compaction every 5 minutes, rollups every minute
/// and hour, retention hourly.
/// The nightly work (9, 10): a backup at 02:00 site time and the self-watch at 02:30.
struct Nightly {
    config: HubConfig,
    watch: Arc<rackhand_hub::selfwatch::SelfWatch>,
    /// What sends the new backup to the peers that gave this hub space.
    peers: Option<PeerSend>,
}

struct PeerSend {
    endpoint: iroh::Endpoint,
    audit: rackhand_hub::audit::Audit,
    relays: Vec<iroh::RelayUrl>,
}

/// The self-watch's checks for this hub: its database, its binary against the release manifest beside `hub.toml`
/// (`release-manifest.json` and its `.minisig`, installed with the release), and its key and config files.
fn self_watch(
    config: &HubConfig,
    db: &Arc<Db>,
    ingest: &Ingest,
    notify: &rackhand_hub::notify::Notify,
) -> rackhand_hub::selfwatch::SelfWatch {
    use rackhand_hub::selfwatch::{Manifest, SelfWatch, quick_check};
    let config_dir = config.master_key.parent().map(Path::to_path_buf).unwrap_or_default();
    let manifest = config_dir.join("release-manifest.json");
    let manifest =
        manifest.exists().then(|| Manifest { signature: manifest.with_extension("json.minisig"), path: manifest });
    SelfWatch {
        ingest: ingest.clone(),
        notify: notify.clone(),
        db: db.clone(),
        integrity: quick_check(config.db_path()),
        exe: std::env::current_exe().unwrap_or_default(),
        exe_name: format!("rackhand-{}-unknown-linux-musl", std::env::consts::ARCH),
        manifest,
        configs: vec![(config.master_key.clone(), 0o600), (config_dir.join("hub.toml"), 0o640)],
    }
}

fn spawn_loops(
    ingest: Ingest,
    incidents: rackhand_hub::incidents::Incidents,
    notify: rackhand_hub::notify::Notify,
    db: Arc<Db>,
    nightly: Nightly,
) {
    let (i, n, g) = (incidents.clone(), notify, ingest.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            let now = now_ms();
            let _ = g.check_disk().await;
            if let Err(e) = i.evaluate(now).await {
                tracing::warn!(error = %e, "evaluating rules");
            }
            if let Err(e) = n.tick(now).await {
                tracing::warn!(error = %e, "notifying");
            }
        }
    });
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let now = now_ms();
            every_minute(&ingest, &incidents, &db, now, &rackhand_store::retention::TokioSleeper).await;
            let (backup, watch) = backups::site_minute(&db, now).map(backups::nightly).unwrap_or_default();
            if backup && !ingest.integrity_failed() {
                let config = nightly.config.clone();
                match tokio::task::spawn_blocking(move || backups::backup_now(&config, now)).await {
                    Ok(Ok(path)) => {
                        tracing::info!(path = %path.display(), "nightly backup");
                        if let Some(p) = nightly.peers.as_ref() {
                            let (endpoint, audit, relays) = (p.endpoint.clone(), p.audit.clone(), p.relays.clone());
                            let (db, dir) = (db.clone(), backups::backups_dir(&nightly.config));
                            // direct paths only, as bulk transfers are (E29): a peer reached only through a relay waits
                            tokio::spawn(async move {
                                let sent = rackhand_hub::backup::peer::send_to_peers(
                                    &endpoint, &db, &audit, &relays, &dir, false,
                                )
                                .await;
                                for (site, result) in sent {
                                    tracing::info!(%site, result = ?result, "backup sent to a peer");
                                }
                            });
                        }
                    }
                    Ok(Err(e)) => tracing::error!(error = %e, "nightly backup"),
                    Err(e) => tracing::error!(error = %e, "nightly backup"),
                }
            }
            if watch {
                for f in nightly.watch.daily(now).await {
                    tracing::warn!(kind = f.kind, detail = %f.detail, "self-watch");
                }
            }
        }
    });
}

/// The minute's work (7.4.1, 7.3.8): the last completed minute rolled up, reconciliation, compaction every 5 minutes,
/// and in the first minute of an hour the last hour rolled up, the baselines updated and retention run.
pub async fn every_minute(
    ingest: &Ingest,
    incidents: &rackhand_hub::incidents::Incidents,
    db: &Db,
    now: i64,
    sleeper: &dyn rackhand_store::retention::Sleeper,
) {
    let minute = now - now.rem_euclid(60_000) - 60_000;
    if let Err(e) = ingest.rollup_minute(minute).await {
        tracing::warn!(error = %e, "minute rollup");
    }
    let _ = incidents.reconcile(now).await;
    if (now / 60_000) % 5 == 0 {
        let _ = ingest.compact().await;
    }
    if now.rem_euclid(3_600_000) < 60_000 {
        let hour = now - now.rem_euclid(3_600_000) - 3_600_000;
        if let Err(e) = ingest.rollup_hour(hour).await {
            tracing::warn!(error = %e, "hour rollup");
        }
        let _ = incidents.baseline_hourly(hour, now).await;
        // the retention tiers and the output budget of `config/hub.toml` (7.8.1), read for each run
        let hub = rackhand_hub::library::config::hub_or_default(db);
        if let Err(e) = rackhand_store::retention::run(&db.writer(), &hub.retention.store(), now, sleeper).await {
            tracing::warn!(error = %e, "retention");
        }
        if let Err(e) = rackhand_hub::actions::output_budget::enforce(db, hub.jobs.output_budget_bytes()).await {
            tracing::warn!(error = %e, "job output budget");
        }
    }
}

/// The hub as an install command names it (7.3.12): `rackhand1:<endpoint id hex>@<addr>:<quic port>,...`, the
/// endpoint id from the node key. Used by `hub lab-token` until the Add page issues tickets (T49).
#[cfg(any(test, feature = "lab-build"))]
pub fn ticket(config: &HubConfig, addrs: &[std::net::IpAddr]) -> Result<String, String> {
    if addrs.is_empty() {
        return Err("a ticket needs at least one address of the hub".into());
    }
    let key = rackhand_net::key::load_or_create(&config.node_key)
        .map_err(|e| format!("{}: {e}", config.node_key.display()))?;
    let id: String = key.public().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let port = config.quic.port();
    let addrs: Vec<String> = addrs.iter().map(|ip| SocketAddr::new(*ip, port).to_string()).collect();
    Ok(format!("rackhand1:{id}@{}", addrs.join(",")))
}

/// `rackhand hub metrics-token`: the bearer token `/metrics` checks, read from the Vault with the master key, so only
/// root can read it. The database is opened read-only, so it is safe while the hub runs.
pub fn metrics_token(config: &HubConfig) -> Result<String, String> {
    use rackhand_hub::vault::master_key::Sealed;
    const NAME: &str = "metrics_token";
    let key = MasterKey::load(Some(&config.master_key))
        .map_err(|_| format!("the master key {} can't be read", config.master_key.display()))?;
    let path = config.db_path();
    let conn = rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = conn
        .query_row("SELECT nonce, ciphertext FROM secrets WHERE name = ?1", [NAME], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|_| "no metrics token: run `rackhand hub init` first".to_string())?;
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| "the stored token is damaged".to_string())?;
    let token = key
        .open(NAME, &Sealed { nonce, ciphertext })
        .map_err(|_| "the token doesn't open with this master key".to_string())?;
    Ok(String::from_utf8_lossy(token.expose()).into_owned())
}

/// The notifiers of `config/notifiers.toml`, their secrets from the Vault (none when the file doesn't exist yet).
pub fn notifiers(
    db: &Db,
    vault: &Vault,
    dashboard_url: Option<&str>,
) -> Result<Vec<Arc<dyn rackhand_hub::notify::Transport>>, String> {
    use rackhand_hub::library::items::{Kind, Library};
    use rackhand_hub::notify::config;
    let Some((_, text)) = Library::current_in(db, Kind::Config, "notifiers").map_err(|e| e.to_string())? else {
        return Ok(Vec::new());
    };
    let file = config::parse(&text).map_err(|e| e.to_string())?;
    let secret = |name: &str| vault.get(name).ok().map(|s| String::from_utf8_lossy(s.expose()).into_owned());
    config::build(&file, &secret, dashboard_url).map_err(|e| e.to_string())
}

/// `rackhand hub detect replay`: what the rules would have opened over stored data; writes nothing.
pub fn detect_replay(db_path: &Path, machine: &str, from_ms: i64, to_ms: i64) -> Result<Vec<String>, String> {
    let db = Db::open(db_path).map_err(|e| format!("{}: {e}", db_path.display()))?;
    rackhand_hub::incidents::replay::replay(&db, machine, from_ms, to_ms, 15)
}

pub mod backups;
pub mod joins;
pub mod patching;

#[cfg(test)]
mod tests;

/// The hub's own update as the Settings page shows and asks for it (7.5.7).
#[cfg(unix)]
struct HubUpdates {
    config: HubConfig,
}

#[cfg(unix)]
impl rackhand_hub::web::Updates for HubUpdates {
    fn status(&self) -> rackhand_hub::web::UpdateStatus {
        rackhand_hub::web::UpdateStatus {
            running: crate::VERSION.to_string(),
            available: crate::update::ask::available(&self.config.data_dir.join("release")).map(|v| v.to_string()),
            last: crate::update::ask::last(&self.config.data_dir.join("update")),
        }
    }

    fn ask(&self, now_ms: i64) -> Result<String, String> {
        crate::update::ask::ask_hub(&self.config, &self.config.data_dir.join("release"), now_ms).map(|v| v.to_string())
    }
}
