use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    str::FromStr,
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use ipnet::IpNet;
use xlink_core::{
    XlinkRuntime,
    config::{
        OverlayNetworkConfig, RelayStrategy, Socks5Section, XlinkConfig, candidate_ipc_addr_files,
        default_config_file, default_ipc_addr_file, default_state_dir, generate_random_psk,
        load_or_create_secret_key, normalize_network_id,
    },
    doctor::{NetworkDoctorReport, export_diagnostic_snapshot, run_network_doctor},
    ipc::{
        DaemonController, IpcRequest, IpcResponse, apply_network_invite_to_config, call_daemon_ipc,
        discover_running_daemon, execute_bench, execute_ping, start_ipc_server,
    },
    ledger::NetworkGovernanceMode,
    pool::{BenchmarkReport, NodeStatusReport},
    service::{ServicePlatform, render_service_config},
    updater::{UpdateStatus, XlinkUpdater, is_active_pipeline_phase},
};

#[derive(Debug, Parser)]
#[command(
    name = "xlink",
    version,
    about = "Cross-platform zero-server P2P QUIC overlay network with VPN/proxy isolation"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum CliServicePlatform {
    Macos,
    Linux,
    Windows,
}

impl From<CliServicePlatform> for ServicePlatform {
    fn from(value: CliServicePlatform) -> Self {
        match value {
            CliServicePlatform::Macos => Self::Macos,
            CliServicePlatform::Linux => Self::Linux,
            CliServicePlatform::Windows => Self::Windows,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate or display the persistent Ed25519 node identity key
    Keygen {
        #[arg(long)]
        key_file: Option<PathBuf>,
    },

    /// Start the symmetric xlink peer daemon
    Up(Box<UpArgs>),

    /// Query live physical interface, NAT profile, and P2P path telemetry from the running daemon
    Status {
        #[arg(long)]
        ipc_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Measure application-layer round-trip latency to a peer alias, NodeId, or ticket
    Ping {
        peer: String,
        #[arg(short = 'n', long, default_value_t = 4)]
        count: u32,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },

    /// Run built-in BBRv3 stream bandwidth + real-time 1316B UDP media loss/jitter benchmark
    Bench {
        peer: String,
        #[arg(short = 'd', long, default_value_t = 4)]
        duration: u64,
        #[arg(long, default_value_t = 80)]
        udp_mbps: u64,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Run cross-network connectivity self-diagnosis (NIC, Fake-IP DNS, NAT4 matrix, peer reachability)
    Doctor {
        peer: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Export redacted diagnostic snapshot JSON for remote troubleshooting
    Snapshot {
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },

    /// Output unattended boot daemon template for macOS LaunchDaemon, Linux systemd, or Windows
    Service {
        #[arg(long, value_enum)]
        platform: Option<CliServicePlatform>,
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,
        #[arg(long)]
        binary: Option<PathBuf>,
    },

    /// Check, download, verify, and atomically apply Xlink releases from GitHub
    Update {
        #[command(subcommand)]
        action: UpdateCommands,
    },

    /// Decentralized zero-server Overlay network group governance (Co-Owner signed CRDT ledger)
    Group {
        #[command(subcommand)]
        action: GroupCommands,
    },
}

#[derive(Debug, Subcommand)]
enum GroupCommands {
    /// List Overlay network groups, governance mode, local role, and members
    List {
        #[arg(long)]
        ipc_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a new Overlay network group (defaults to decentralized signed-ledger governance)
    Create {
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        ula_subnet: Option<String>,
        /// Use legacy shared-PSK mode instead of signed-ledger governance
        #[arg(long)]
        psk: bool,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },
    /// Upgrade an existing PSK group in-place to zero-server signed-ledger governance
    Upgrade {
        network_id: String,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },
    /// Issue a signed join invite ticket (xlknet2: for ledger groups, xlknet1: for PSK groups)
    Invite {
        network_id: String,
        /// Optional target peer EndpointId or xlk1: ticket to bind a device-locked pass
        #[arg(long)]
        peer: Option<String>,
        #[arg(long)]
        alias: Option<String>,
        /// Expiration hours for time-limited invites (default 24h)
        #[arg(long, default_value_t = 24)]
        ttl_hours: u64,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },
    /// Join an Overlay network group using an xlknet2: or xlknet1: invite ticket
    Join {
        invite: String,
        #[arg(long)]
        alias: Option<String>,
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },
    /// Set a member's governance role (owner / admin / member)
    Role {
        network_id: String,
        peer: String,
        role: String,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },
    /// Revoke and immediately evict a member from a signed-ledger group
    Kick {
        network_id: String,
        peer: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },
    /// Revoke an issued join invite grant ID
    RevokeInvite {
        network_id: String,
        grant_id: String,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum UpdateCommands {
    /// Display current version and cached update status
    Status {
        #[arg(long)]
        ipc_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Query GitHub Releases for available updates
    Check {
        #[arg(long)]
        github_token: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Download, verify SHA256, atomically replace binaries/.app, and restart
    Apply {
        /// Optional target version (e.g. 0.1.2); defaults to latest available
        version: Option<String>,
        #[arg(long)]
        github_token: Option<String>,
        #[arg(long)]
        ipc_file: Option<PathBuf>,
    },
}

#[derive(Debug, clap::Args)]
struct UpArgs {
    /// Optional TOML configuration file
    #[arg(short = 'c', long)]
    config: Option<PathBuf>,

    /// Human-readable node name
    #[arg(long)]
    name: Option<String>,

    /// Path to persistent Ed25519 secret key
    #[arg(long)]
    key_file: Option<PathBuf>,

    /// Local UDP port to bind (0 for automatic)
    #[arg(short = 'p', long)]
    bind_port: Option<u16>,

    /// Explicit physical network interface name (e.g. en0, eth0)
    #[arg(long)]
    bind_interface: Option<String>,

    /// Disable automatic VPN/Proxy virtual NIC bypass
    #[arg(long)]
    no_bypass_vpn: bool,

    /// Disable Mainline DHT discovery
    #[arg(long)]
    no_dht: bool,

    /// Disable Pkarr HTTPS fallback resolver
    #[arg(long)]
    no_pkarr_https: bool,

    /// Disable background peer auto-connect & NAT keep-warm loop
    #[arg(long)]
    no_auto_connect: bool,

    /// Bind strictly to 127.0.0.1 loopback (offline local testing)
    #[arg(long)]
    loopback_only: bool,

    /// Relay fallback policy: disabled (default 0-server), custom, or public
    #[arg(long)]
    relay_mode: Option<String>,

    /// Custom self-hosted relay URL when relay-mode is custom
    #[arg(long)]
    relay_url: Option<String>,

    /// Shared BLAKE3 authentication token
    #[arg(long, env = "XLINK_TOKEN")]
    token: Option<String>,

    /// Allow inbound peer EndpointId (repeatable)
    #[arg(long = "allow-peer")]
    allow_peers: Vec<String>,

    /// Allow inbound routing to LAN CIDR subnet, e.g. 192.168.1.0/24 (repeatable)
    #[arg(long = "allow-subnet")]
    allow_subnets: Vec<IpNet>,

    /// Start local hybrid SOCKS5 (TCP+UDP) & HTTP Connect gateway (e.g. 127.0.0.1:1080)
    #[arg(long)]
    socks5: Option<SocketAddr>,

    /// Enable native `<alias>.xlink` OS-wide domain access via pure-IPv6 ULA virtual NIC (zero IPv4 route conflict)
    #[arg(long)]
    native_dns: bool,

    /// Register remote peer as `<alias>=<NodeId_or_xlk1_ticket>` (repeatable)
    #[arg(long = "peer")]
    peers: Vec<String>,

    /// Local forward mapping (`[alias@]<tcp|udp>:<lport>:<rhost>:<rport>`) (repeatable)
    #[arg(short = 'L', long = "forward")]
    forwards: Vec<String>,

    /// Remote reverse mapping (`[alias@]<tcp>:<rport>:<lhost>:<lport>`) (repeatable)
    #[arg(short = 'R', long = "reverse")]
    reverses: Vec<String>,

    /// Path to write local IPC control endpoint JSON
    #[arg(long)]
    ipc_file: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(
                    "info,n0_mainline=off,mainline=off,iroh::net_report=error",
                )
            }),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { key_file } => {
            let path = key_file.unwrap_or_else(|| default_state_dir().join("node.key"));
            let sk = load_or_create_secret_key(&path)?;
            println!("Key File : {}", path.display());
            println!("NodeId   : {}", sk.public());
        }
        Commands::Up(args) => run_up(*args).await?,
        Commands::Status { ipc_file, json } => {
            let ipc_path = resolve_ipc_path(ipc_file).await?;
            match call_daemon_ipc(&ipc_path, IpcRequest::Status).await? {
                IpcResponse::Status { report, .. } => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        print_status_report(&report);
                    }
                }
                IpcResponse::Error { message } => bail!("Daemon error: {message}"),
                _ => bail!("Unexpected IPC response"),
            }
        }
        Commands::Ping {
            peer,
            count,
            token,
            ipc_file,
        } => {
            let (peer_id, path_kind, samples) = if let Ok(ipc_path) = resolve_ipc_path(ipc_file).await
                && let Ok(resp) =
                    call_daemon_ipc(&ipc_path, IpcRequest::Ping { peer: peer.clone(), count }).await
            {
                match resp {
                    IpcResponse::Ping {
                        peer_id,
                        path_kind,
                        samples_ms,
                    } => (peer_id, path_kind, samples_ms),
                    IpcResponse::Error { message } => bail!("Ping error: {message}"),
                    _ => bail!("Unexpected IPC response"),
                }
            } else {
                let rt = build_ephemeral_runtime(token).await?;
                let res = execute_ping(&rt, &peer, count).await;
                rt.shutdown().await;
                res?
            };

            println!("PING {peer_id} via [{path_kind}]");
            for (i, ms) in samples.iter().enumerate() {
                println!("  seq={}  time={:.2} ms", i + 1, ms);
            }
            if !samples.is_empty() {
                let min = samples.iter().copied().fold(f64::INFINITY, f64::min);
                let max = samples.iter().copied().fold(0.0, f64::max);
                let avg = samples.iter().sum::<f64>() / (samples.len() as f64);
                println!("--- min/avg/max = {:.2} / {:.2} / {:.2} ms ---", min, avg, max);
            }
        }
        Commands::Bench {
            peer,
            duration,
            udp_mbps,
            token,
            ipc_file,
            json,
        } => {
            let report = if let Ok(ipc_path) = resolve_ipc_path(ipc_file).await
                && let Ok(resp) = call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::Bench {
                        peer: peer.clone(),
                        duration_secs: duration,
                        udp_mbps,
                    },
                )
                .await
            {
                match resp {
                    IpcResponse::Bench { report } => *report,
                    IpcResponse::Error { message } => bail!("Bench error: {message}"),
                    _ => bail!("Unexpected IPC response"),
                }
            } else {
                let rt = build_ephemeral_runtime(token).await?;
                let res = execute_bench(&rt, &peer, duration, udp_mbps).await;
                rt.shutdown().await;
                res?
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_bench_report(&report);
            }
        }
        Commands::Doctor {
            peer,
            token,
            ipc_file,
            json,
        } => {
            let report = if let Ok(ipc_path) = resolve_ipc_path(ipc_file).await
                && let Ok(resp) =
                    call_daemon_ipc(&ipc_path, IpcRequest::Doctor { peer: peer.clone() }).await
            {
                match resp {
                    IpcResponse::Doctor { report } => *report,
                    IpcResponse::Error { message } => bail!("Doctor error: {message}"),
                    _ => bail!("Unexpected IPC response"),
                }
            } else {
                let rt = build_ephemeral_runtime(token).await?;
                let rep = run_network_doctor(&rt, peer.as_deref()).await;
                rt.shutdown().await;
                rep
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_doctor_report(&report);
            }
        }
        Commands::Snapshot { ipc_file } => {
            let bundle = if let Ok(ipc_path) = resolve_ipc_path(ipc_file).await
                && let Ok(IpcResponse::Snapshot { bundle }) =
                    call_daemon_ipc(&ipc_path, IpcRequest::ExportSnapshot).await
            {
                bundle
            } else {
                let rt = build_ephemeral_runtime(None).await?;
                let doc = run_network_doctor(&rt, None).await;
                let b = export_diagnostic_snapshot(&rt, "cli_ephemeral", Some(&doc)).await;
                rt.shutdown().await;
                b
            };
            println!("{}", serde_json::to_string_pretty(&bundle)?);
        }
        Commands::Service {
            platform,
            config,
            binary,
        } => {
            let plat = platform
                .map(Into::into)
                .unwrap_or_else(ServicePlatform::detect_current);
            let bin = match binary {
                Some(b) => b,
                None => {
                    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/xlink"))
                }
            };
            let cfg = config.unwrap_or_else(default_config_file);
            print!("{}", render_service_config(plat, &bin, &cfg));
        }
        Commands::Update { action } => run_update_cli(action).await?,
        Commands::Group { action } => run_group_cli(action).await?,
    }

    Ok(())
}

async fn resolve_ipc_path(override_path: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        return Ok(p);
    }
    let candidates = candidate_ipc_addr_files();
    if let Some((found, _, _, _)) = discover_running_daemon(&candidates).await {
        return Ok(found);
    }
    Ok(default_ipc_addr_file())
}

async fn run_up(args: UpArgs) -> Result<()> {
    let config_path = args.config.clone();
    let mut cfg = if let Some(path) = &config_path {
        XlinkConfig::load(path)?
    } else if args.peers.is_empty() && args.forwards.is_empty() && args.reverses.is_empty() {
        XlinkConfig::load_or_default(&default_config_file())?
    } else {
        XlinkConfig::default()
    };

    if let Some(name) = args.name {
        cfg.node.name = Some(name);
    }
    if let Some(kf) = args.key_file {
        cfg.node.key_file = Some(kf);
    }
    if let Some(port) = args.bind_port {
        cfg.node.bind_port = port;
    }
    if let Some(iface) = args.bind_interface {
        cfg.node.bind_interface = Some(iface);
    }
    if args.no_bypass_vpn {
        cfg.node.bypass_vpn = false;
    }
    if args.no_dht {
        cfg.node.enable_dht = false;
    }
    if args.no_pkarr_https {
        cfg.node.enable_pkarr_https = false;
    }
    if args.no_auto_connect {
        cfg.node.auto_connect = false;
    }
    if args.loopback_only {
        cfg.node.loopback_only = true;
    }
    if let Some(rm) = args.relay_mode {
        cfg.node.relay_mode = RelayStrategy::from_str(&rm)?;
    }
    if let Some(ru) = args.relay_url {
        cfg.node.relay_url = Some(ru);
    }
    if let Some(tok) = args.token {
        cfg.security.token = Some(tok);
    }
    cfg.security.allow_peers.extend(args.allow_peers);
    cfg.security
        .allow_subnets
        .extend(args.allow_subnets.into_iter().map(|n| n.to_string()));

    if let Some(s5_addr) = args.socks5 {
        cfg.socks5 = Some(Socks5Section {
            listen: s5_addr,
            default_peer: cfg.socks5.and_then(|s| s.default_peer),
        });
    }
    if args.native_dns {
        cfg.virtual_dns.enabled = true;
    }

    for peer_kv in &args.peers {
        let (alias, val) = peer_kv.split_once('=').ok_or_else(|| {
            anyhow!("Invalid --peer '{peer_kv}'. Expected format: <alias>=<NodeId_or_Ticket>")
        })?;
        let entry = cfg.peers.entry(alias.trim().to_string()).or_default();
        if val.trim().starts_with("xlk1:") {
            entry.ticket = Some(val.trim().to_string());
        } else {
            entry.id = Some(val.trim().to_string());
        }
    }

    for fwd in args.forwards {
        let (alias, rule_str) = resolve_cli_mapping_peer(&fwd, &cfg)?;
        cfg.peers
            .get_mut(&alias)
            .expect("peer verified")
            .forwards
            .push(rule_str);
    }

    for rev in args.reverses {
        let (alias, rule_str) = resolve_cli_mapping_peer(&rev, &cfg)?;
        cfg.peers
            .get_mut(&alias)
            .expect("peer verified")
            .reverse_forwards
            .push(rule_str);
    }

    let ipc_path = args.ipc_file.unwrap_or_else(|| {
        config_path
            .as_ref()
            .and_then(|cp| cp.parent().filter(|p| !p.as_os_str().is_empty()))
            .map(|dir| dir.join("ipc.addr"))
            .unwrap_or_else(default_ipc_addr_file)
    });
    let runtime = Arc::new(XlinkRuntime::start(cfg.clone()).await?);
    let initial_status = runtime.status().await;
    let (controller, mut shutdown_rx) = DaemonController::new(runtime, config_path);
    let (_ipc_addr, ipc_task) =
        start_ipc_server(controller.clone(), cfg.node.ipc_listen, ipc_path.clone()).await?;

    print_status_report(&initial_status);

    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res.context("Failed waiting for Ctrl+C signal")?;
        }
        _ = shutdown_rx.changed() => {}
    }

    println!("\nShutting down xlink daemon...");
    ipc_task.abort();
    let _ = fs::remove_file(&ipc_path);
    controller.shutdown_all().await;
    Ok(())
}

fn resolve_cli_mapping_peer(spec: &str, cfg: &XlinkConfig) -> Result<(String, String)> {
    if let Some((alias, rest)) = spec.split_once('@') {
        if !cfg.peers.contains_key(alias) {
            bail!("Forward rule references unknown peer alias '{alias}'");
        }
        return Ok((alias.to_string(), rest.to_string()));
    }
    if cfg.peers.len() == 1 {
        let only_alias = cfg.peers.keys().next().unwrap().clone();
        return Ok((only_alias, spec.to_string()));
    }
    bail!(
        "Mapping '{spec}' must prefix a peer alias (`<alias>@{spec}`) when 0 or multiple peers are configured"
    )
}

async fn build_ephemeral_runtime(token: Option<String>) -> Result<XlinkRuntime> {
    let mut cfg = XlinkConfig::default();
    cfg.node.bind_port = 0;
    cfg.node.auto_connect = false;
    cfg.node.relay_mode = RelayStrategy::Public;
    cfg.node.key_file = Some(default_state_dir().join("ephemeral-cli.key"));
    let fallback_saved = default_config_file()
        .exists()
        .then(|| XlinkConfig::load(&default_config_file()).ok())
        .flatten()
        .and_then(|c| c.security.token);
    if let Some(tok) = token.or(fallback_saved) {
        cfg.security.token = Some(tok);
    }
    XlinkRuntime::start(cfg).await
}

fn print_status_report(rep: &NodeStatusReport) {
    println!("================================================================");
    println!("xlink Node       : {} (v{})", rep.node_name, rep.version);
    println!("NodeId (PubKey)  : {}", rep.node_id);
    println!("Quick Ticket     : {}", rep.ticket);
    println!(
        "Physical NIC     : {} (IPv4: {:?}, Global IPv6: {:?})",
        rep.physical_nic
            .interface_name
            .as_deref()
            .unwrap_or("default/loopback"),
        rep.physical_nic.ipv4,
        rep.physical_nic.ipv6
    );
    if !rep.physical_nic.skipped_virtual_interfaces.is_empty() {
        println!(
            "Bypassed VPN/TUN : {}",
            rep.physical_nic.skipped_virtual_interfaces.join(", ")
        );
    }
    println!(
        "NAT Profile      : {} (External IPv4: {:?})",
        rep.nat_profile.nat_kind, rep.nat_profile.external_v4
    );
    if let Some(s5) = rep.socks5_listen {
        println!("SOCKS5 / HTTP    : {s5} (supports <peer-alias>.xlink virtual domains)");
    }
    if rep.virtual_dns.enabled {
        if rep.virtual_dns.active {
            println!(
                "Native *.xlink   : ACTIVE on {} (ULA: {}, DNS: {}, zero IPv4 routes)",
                rep.virtual_dns.interface_name.as_deref().unwrap_or("tun"),
                rep.virtual_dns.ula_subnet.as_deref().unwrap_or("-"),
                rep.virtual_dns.dns_listen.as_deref().unwrap_or("-"),
            );
            for m in &rep.virtual_dns.peer_mappings {
                println!("  Domain Map     : {} -> {}", m.domain, m.ula_ipv6);
            }
        } else {
            println!(
                "Native *.xlink   : PENDING ({})",
                rep.virtual_dns
                    .error
                    .as_deref()
                    .unwrap_or("waiting for elevated virtual NIC")
            );
        }
    }
    for f in &rep.active_forwards {
        println!("Port Mapping     : {f}");
    }
    if !rep.overlay_networks.is_empty() {
        println!("----------------------------------------------------------------");
        println!("Overlay Networks ({}):", rep.overlay_networks.len());
        for net in &rep.overlay_networks {
            if net.governance == NetworkGovernanceMode::Ledger {
                println!(
                    "  [{}] {}  subnet={}  dns={}  auth=ledger  role={}  owners={}  seq=#{}  online={}/{} peers",
                    net.id,
                    net.name,
                    net.ula_subnet,
                    net.dns_zone,
                    net.local_role.as_deref().unwrap_or("-"),
                    net.owner_count,
                    net.ledger_seq,
                    net.online_peers,
                    net.members.len()
                );
            } else {
                println!(
                    "  [{}] {}  subnet={}  dns={}  auth={}  online={}/{} peers",
                    net.id,
                    net.name,
                    net.ula_subnet,
                    net.dns_zone,
                    net.auth_mode,
                    net.online_peers,
                    net.members.len()
                );
            }
        }
    }
    if !rep.peers.is_empty() {
        println!("----------------------------------------------------------------");
        println!("Peers:");
        for p in &rep.peers {
            let short_id = if p.peer_id.len() > 12 {
                &p.peer_id[..12]
            } else {
                &p.peer_id
            };
            println!(
                "  [{}] ({})  state={}  addr={}  rtt={}  mtu={}  tx={:.2} Mbps  rx={:.2} Mbps",
                p.alias,
                short_id,
                p.path_kind,
                p.selected_addr.as_deref().unwrap_or("-"),
                p.rtt_ms
                    .map(|v| format!("{v:.2}ms"))
                    .unwrap_or_else(|| "-".to_string()),
                p.max_datagram_mtu
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                p.tx_mbps,
                p.rx_mbps
            );
        }
    }
    println!("================================================================");
}

fn print_bench_report(rep: &BenchmarkReport) {
    println!("================ xlink P2P Link Benchmark ================");
    println!("Peer ID                  : {}", rep.peer_id);
    println!("Active Transport Path    : {}", rep.path_kind);
    println!("Application Ping RTT     : {:.2} ms", rep.rtt_ms);
    println!(
        "BBRv3 Reliable Stream    : {:.2} Mbps ({:.2} MiB in {} ms)",
        rep.stream_throughput_mbps,
        (rep.stream_bytes as f64) / (1024.0 * 1024.0),
        rep.stream_duration_ms
    );
    println!(
        "1316B Real-Time UDP Flow : {:.2} Mbps ({}/{} pkts, loss {:.2}%, jitter {:.3} ms, out-of-order {})",
        rep.udp_achieved_mbps,
        rep.udp_packets_received,
        rep.udp_packets_sent,
        rep.udp_loss_percent,
        rep.udp_jitter_ms,
        rep.udp_out_of_order
    );
    println!("==========================================================");
}

fn print_doctor_report(rep: &NetworkDoctorReport) {
    println!("================ xlink Network Doctor ({}) ================", rep.os_platform);
    for chk in &rep.checks {
        let tag = match chk.status.as_str() {
            "ok" => "[OK]  ",
            "warn" => "[WARN]",
            _ => "[ERR] ",
        };
        println!("{tag} {}: {}", chk.title, chk.detail);
        if let Some(ref hint) = chk.action_hint {
            println!("       -> 建议: {hint}");
        }
    }
    if !rep.peer_probes.is_empty() {
        println!("----------------------------------------------------------------");
        for p in &rep.peer_probes {
            if p.reachable {
                println!(
                    "[OK]   节点 {} ({}) 连通: 路径={}, 地址={}, RTT={:.2} ms, MTU={:?}",
                    p.alias,
                    &p.peer_id[..p.peer_id.len().min(12)],
                    p.path_kind,
                    p.selected_addr.as_deref().unwrap_or("-"),
                    p.rtt_ms.unwrap_or(0.0),
                    p.datagram_mtu
                );
            } else {
                println!(
                    "[ERR]  节点 {} ({}) 未通 ({}): {}",
                    p.alias,
                    &p.peer_id[..p.peer_id.len().min(12)],
                    p.path_kind,
                    p.error.as_deref().unwrap_or("未知原因")
                );
            }
        }
    }
    println!("================================================================");
}

async fn run_update_cli(action: UpdateCommands) -> Result<()> {
    match action {
        UpdateCommands::Status { ipc_file, json } => {
            let st = if let Ok(ipc_path) = resolve_ipc_path(ipc_file).await
                && let Ok(IpcResponse::Update { status }) =
                    call_daemon_ipc(&ipc_path, IpcRequest::UpdateStatus).await
            {
                *status
            } else {
                let cfg = XlinkConfig::load_or_default(&default_config_file()).unwrap_or_default();
                XlinkUpdater::new(cfg.update).snapshot().await
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                print_update_status(&st);
            }
        }
        UpdateCommands::Check {
            github_token,
            repo,
            ipc_file,
            json,
        } => {
            let st = if let Ok(ipc_path) = resolve_ipc_path(ipc_file).await
                && let Ok(resp) = call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::UpdateCheck {
                        github_token: github_token.clone(),
                        clear_token: false,
                        repo: repo.clone(),
                    },
                )
                .await
            {
                match resp {
                    IpcResponse::Update { status } => *status,
                    IpcResponse::Error { message } => bail!("检查更新失败: {message}"),
                    _ => bail!("Unexpected IPC response"),
                }
            } else {
                let mut cfg =
                    XlinkConfig::load_or_default(&default_config_file()).unwrap_or_default();
                if let Some(tok) = github_token {
                    cfg.update.github_token = Some(tok);
                }
                if let Some(r) = repo {
                    cfg.update.repo = r;
                }
                XlinkUpdater::new(cfg.update).check_for_updates().await?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                print_update_status(&st);
            }
        }
        UpdateCommands::Apply {
            version,
            github_token,
            ipc_file,
        } => {
            if let Ok(ipc_path) = resolve_ipc_path(ipc_file).await
                && ipc_path.exists()
            {
                if github_token.is_some() {
                    let _ = call_daemon_ipc(
                        &ipc_path,
                        IpcRequest::UpdateCheck {
                            github_token,
                            clear_token: false,
                            repo: None,
                        },
                    )
                    .await;
                }
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::UpdateApply {
                        target_version: version,
                    },
                )
                .await?
                {
                    IpcResponse::Update { mut status } => {
                        println!("{}", status.message);
                        while is_active_pipeline_phase(&status.phase) {
                            tokio::time::sleep(std::time::Duration::from_millis(450)).await;
                            match call_daemon_ipc(&ipc_path, IpcRequest::UpdateStatus).await {
                                Ok(IpcResponse::Update { status: next }) => {
                                    if next.state_seq != status.state_seq {
                                        println!(
                                            "[{:>3}%] {} ({})",
                                            next.progress_pct, next.message, next.phase
                                        );
                                    }
                                    status = next;
                                }
                                Err(_) if status.phase == "installing" || status.phase == "restarting" => {
                                    println!("[100%] 后台服务已完成替换并正在重启新版本...");
                                    return Ok(());
                                }
                                Err(e) => bail!("更新状态轮询中断: {e:#}"),
                                _ => break,
                            }
                        }
                        if status.phase == "error" {
                            bail!("自动更新失败: {}", status.error);
                        }
                    }
                    IpcResponse::Error { message } => bail!("启动更新失败: {message}"),
                    _ => bail!("Unexpected IPC response"),
                }
            } else {
                let mut cfg =
                    XlinkConfig::load_or_default(&default_config_file()).unwrap_or_default();
                if let Some(tok) = github_token {
                    cfg.update.github_token = Some(tok);
                }
                let updater = XlinkUpdater::new(cfg.update);
                let mut st = updater.start_apply_update(version).await?;
                println!("{}", st.message);
                while is_active_pipeline_phase(&st.phase) {
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                    let next = updater.snapshot().await;
                    if next.state_seq != st.state_seq {
                        println!("[{:>3}%] {} ({})", next.progress_pct, next.message, next.phase);
                    }
                    st = next;
                }
                if st.phase == "error" {
                    bail!("自动更新失败: {}", st.error);
                }
            }
        }
    }
    Ok(())
}

fn print_update_status(st: &UpdateStatus) {
    println!("================ xlink Auto-Updater ================");
    println!("Repository      : {} (auth: {})", st.repo, st.auth_source);
    println!("Current Version : v{}", st.current_version);
    if !st.latest_version.is_empty() {
        println!(
            "Latest Release  : v{} ({})",
            st.latest_version,
            if st.has_update {
                format!("可升级，落后{}个版本", st.behind_count)
            } else {
                "已是最新".to_string()
            }
        );
    }
    if !st.asset_name.is_empty() {
        println!("Target Package  : {} ({} bytes)", st.asset_name, st.asset_size);
    }
    if !st.error.is_empty() {
        println!("Error           : {}", st.error);
    }
    println!("====================================================");
}

async fn run_group_cli(action: GroupCommands) -> Result<()> {
    match action {
        GroupCommands::List { ipc_file, json } => {
            let ipc_path = resolve_ipc_path(ipc_file).await?;
            match call_daemon_ipc(&ipc_path, IpcRequest::Status).await? {
                IpcResponse::Status { report, .. } => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report.overlay_networks)?
                        );
                    } else {
                        for net in &report.overlay_networks {
                            println!(
                                "[{}] {}  mode={}  role={}  owners={}  seq=#{}  online={}/{}",
                                net.id,
                                net.name,
                                net.governance.as_str(),
                                net.local_role.as_deref().unwrap_or("psk_peer"),
                                net.owner_count,
                                net.ledger_seq,
                                net.online_peers,
                                net.members.len()
                            );
                            for m in &net.members {
                                println!(
                                    "    - {} ({})  gov_role={}  state={}  domain={}",
                                    m.alias,
                                    &m.peer_id[..m.peer_id.len().min(12)],
                                    m.member_role.as_deref().unwrap_or("peer"),
                                    m.path_kind,
                                    m.domain
                                );
                            }
                        }
                    }
                }
                IpcResponse::Error { message } => bail!("{message}"),
                _ => bail!("非预期的IPC响应"),
            }
        }
        GroupCommands::Create {
            id,
            name,
            ula_subnet,
            psk,
            ipc_file,
        } => {
            let nid = normalize_network_id(&id);
            let disp_name = name.unwrap_or_else(|| nid.clone());
            let gov = if psk {
                NetworkGovernanceMode::Psk
            } else {
                NetworkGovernanceMode::Ledger
            };
            let ipc_path = resolve_ipc_path(ipc_file).await?;
            if ipc_path.exists()
                && let Ok(IpcResponse::Config { mut config, .. }) =
                    call_daemon_ipc(&ipc_path, IpcRequest::GetConfig).await
            {
                config.networks.insert(
                    nid.clone(),
                    OverlayNetworkConfig {
                        name: disp_name.clone(),
                        ula_subnet,
                        token: Some(generate_random_psk()),
                        enabled: true,
                        governance: gov,
                        genesis_hash: None,
                    },
                );
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::ApplyConfig {
                        config,
                        save_to_disk: true,
                    },
                )
                .await?
                {
                    IpcResponse::Ack { .. } => {
                        println!(
                            "已创建Overlay网络组 [{}] ({})，治理模式: {}",
                            nid,
                            disp_name,
                            gov.as_str()
                        );
                        return Ok(());
                    }
                    IpcResponse::Error { message } => bail!("{message}"),
                    _ => bail!("非预期的IPC响应"),
                }
            }

            let cfg_path = default_config_file();
            let mut cfg = XlinkConfig::load_or_default(&cfg_path)?;
            cfg.networks.insert(
                nid.clone(),
                OverlayNetworkConfig {
                    name: disp_name.clone(),
                    ula_subnet,
                    token: Some(generate_random_psk()),
                    enabled: true,
                    governance: gov,
                    genesis_hash: None,
                },
            );
            cfg.save(&cfg_path)?;
            println!(
                "已写入配置文件创建Overlay网络组 [{}] ({})，治理模式: {}",
                nid,
                disp_name,
                gov.as_str()
            );
        }
        GroupCommands::Upgrade {
            network_id,
            ipc_file,
        } => {
            let ipc_path = resolve_ipc_path(ipc_file).await?;
            match call_daemon_ipc(
                &ipc_path,
                IpcRequest::GroupUpgradeLedger {
                    network_id,
                    save_to_disk: true,
                },
            )
            .await?
            {
                IpcResponse::Ack { message } => println!("{message}"),
                IpcResponse::Error { message } => bail!("{message}"),
                _ => bail!("非预期的IPC响应"),
            }
        }
        GroupCommands::Invite {
            network_id,
            peer,
            alias,
            ttl_hours,
            ipc_file,
        } => {
            let ipc_path = resolve_ipc_path(ipc_file).await?;
            let ttl_secs = if peer.is_some() && ttl_hours == 0 {
                Some(0)
            } else {
                Some(ttl_hours.max(1).saturating_mul(3600))
            };
            match call_daemon_ipc(
                &ipc_path,
                IpcRequest::GroupExportInvite {
                    network_id,
                    bound_peer: peer,
                    assigned_alias: alias,
                    ttl_secs,
                },
            )
            .await?
            {
                IpcResponse::Invite { invite } => println!("{invite}"),
                IpcResponse::Error { message } => bail!("{message}"),
                _ => bail!("非预期的IPC响应"),
            }
        }
        GroupCommands::Join {
            invite,
            alias,
            config,
            ipc_file,
        } => {
            let ipc_path = resolve_ipc_path(ipc_file).await?;
            if config.is_none()
                && ipc_path.exists()
                && let Ok(resp) = call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::GroupJoinInvite {
                        invite: invite.clone(),
                        alias_override: alias.clone(),
                        save_to_disk: true,
                    },
                )
                .await
            {
                match resp {
                    IpcResponse::Ack { message } => {
                        println!("{message}");
                        return Ok(());
                    }
                    IpcResponse::Error { message } => bail!("{message}"),
                    _ => bail!("非预期的IPC响应"),
                }
            }

            let cfg_path = config.unwrap_or_else(default_config_file);
            let mut cfg = XlinkConfig::load_or_default(&cfg_path)?;
            let key_path = cfg
                .node
                .key_file
                .clone()
                .unwrap_or_else(|| cfg.state_dir().join("node.key"));
            let sk = load_or_create_secret_key(&key_path)?;
            let msg = apply_network_invite_to_config(&mut cfg, sk.public(), &invite, alias)?;
            cfg.save(&cfg_path)?;
            println!("{msg}");
        }
        GroupCommands::Role {
            network_id,
            peer,
            role,
            ipc_file,
        } => {
            let ipc_path = resolve_ipc_path(ipc_file).await?;
            match call_daemon_ipc(
                &ipc_path,
                IpcRequest::GroupSetRole {
                    network_id,
                    target_peer: peer,
                    alias: None,
                    role,
                },
            )
            .await?
            {
                IpcResponse::Ack { message } => println!("{message}"),
                IpcResponse::Error { message } => bail!("{message}"),
                _ => bail!("非预期的IPC响应"),
            }
        }
        GroupCommands::Kick {
            network_id,
            peer,
            reason,
            ipc_file,
        } => {
            let ipc_path = resolve_ipc_path(ipc_file).await?;
            match call_daemon_ipc(
                &ipc_path,
                IpcRequest::GroupKickMember {
                    network_id,
                    target_peer: peer,
                    reason,
                    save_to_disk: true,
                },
            )
            .await?
            {
                IpcResponse::Ack { message } => println!("{message}"),
                IpcResponse::Error { message } => bail!("{message}"),
                _ => bail!("非预期的IPC响应"),
            }
        }
        GroupCommands::RevokeInvite {
            network_id,
            grant_id,
            ipc_file,
        } => {
            let ipc_path = resolve_ipc_path(ipc_file).await?;
            match call_daemon_ipc(
                &ipc_path,
                IpcRequest::GroupRevokeGrant {
                    network_id,
                    grant_id,
                },
            )
            .await?
            {
                IpcResponse::Ack { message } => println!("{message}"),
                IpcResponse::Error { message } => bail!("{message}"),
                _ => bail!("非预期的IPC响应"),
            }
        }
    }
    Ok(())
}
