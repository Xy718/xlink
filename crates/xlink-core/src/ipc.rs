use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{RwLock, watch},
    task::JoinHandle,
};

use crate::{
    XlinkRuntime,
    config::XlinkConfig,
    doctor::{NetworkDoctorReport, export_diagnostic_snapshot, run_network_doctor},
    pool::{BenchmarkReport, NodeStatusReport},
    updater::{UpdateStatus, XlinkUpdater},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcEndpointFile {
    pub addr: SocketAddr,
    pub auth_secret: String,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub config_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcEnvelope {
    pub auth_secret: String,
    pub request: IpcRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    GetConfig,
    ApplyConfig {
        config: Box<XlinkConfig>,
        save_to_disk: bool,
    },
    Ping {
        peer: String,
        count: u32,
    },
    Bench {
        peer: String,
        duration_secs: u64,
        udp_mbps: u64,
    },
    Doctor {
        peer: Option<String>,
    },
    ExportSnapshot,
    UpdateStatus,
    UpdateCheck {
        github_token: Option<String>,
        #[serde(default)]
        clear_token: bool,
        repo: Option<String>,
    },
    UpdateApply {
        target_version: Option<String>,
    },
    UpdateGhLogin,
    UpdateGhLoginCancel,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Status {
        report: Box<NodeStatusReport>,
        config_path: Option<PathBuf>,
        pid: u32,
    },
    Config {
        config: Box<XlinkConfig>,
        config_path: Option<PathBuf>,
    },
    Ping {
        peer_id: String,
        path_kind: String,
        samples_ms: Vec<f64>,
    },
    Bench {
        report: Box<BenchmarkReport>,
    },
    Doctor {
        report: Box<NetworkDoctorReport>,
    },
    Snapshot {
        bundle: serde_json::Value,
    },
    Update {
        status: Box<UpdateStatus>,
    },
    Ack {
        message: String,
    },
    Error {
        message: String,
    },
}

/// Hot-reloadable runtime holder shared between the IPC server and either CLI `xlink up` or Tauri GUI.
pub struct DaemonController {
    inner: RwLock<ManagedDaemonState>,
    updater: XlinkUpdater,
    shutdown_tx: watch::Sender<bool>,
}

struct ManagedDaemonState {
    runtime: Arc<XlinkRuntime>,
    config_path: Option<PathBuf>,
    update_override: Option<crate::config::UpdateSection>,
}

impl DaemonController {
    pub fn new(
        runtime: Arc<XlinkRuntime>,
        config_path: Option<PathBuf>,
    ) -> (Arc<Self>, watch::Receiver<bool>) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let updater = XlinkUpdater::new(runtime.config().update.clone());
        let shutdown_for_upd = shutdown_tx.clone();
        updater.set_shutdown_hook(Arc::new(move || {
            let _ = shutdown_for_upd.send(true);
        }));
        updater.spawn_auto_check_loop(shutdown_rx.clone());

        let ctrl = Arc::new(Self {
            inner: RwLock::new(ManagedDaemonState {
                runtime,
                config_path,
                update_override: None,
            }),
            updater,
            shutdown_tx,
        });
        Self::spawn_roaming_supervisor(ctrl.clone(), shutdown_rx.clone());
        (ctrl, shutdown_rx)
    }

    pub fn updater(&self) -> &XlinkUpdater {
        &self.updater
    }

    pub async fn effective_config(&self) -> XlinkConfig {
        let guard = self.inner.read().await;
        if let Some(ref u) = guard.update_override {
            guard.runtime.with_updated_update_section(u.clone())
        } else {
            guard.runtime.config().clone()
        }
    }

    /// Updates GitHub repository / token credentials in-place without dropping active QUIC tunnels.
    pub async fn update_credentials(
        &self,
        github_token: Option<String>,
        clear_token: bool,
        repo: Option<String>,
    ) -> Result<()> {
        if !clear_token && github_token.is_none() && repo.is_none() {
            return Ok(());
        }
        let mut guard = self.inner.write().await;
        let mut cfg = if let Some(ref u) = guard.update_override {
            guard.runtime.with_updated_update_section(u.clone())
        } else {
            guard.runtime.config().clone()
        };

        if clear_token {
            cfg.update.github_token = None;
        } else if let Some(tok) = github_token {
            let trimmed = tok.trim();
            if trimmed != "***redacted***" && trimmed != "••••••••" {
                cfg.update.github_token = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                };
            }
        }
        if let Some(r) = repo {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                cfg.update.repo = trimmed.to_string();
            }
        }

        if let Some(ref path) = guard.config_path {
            cfg.save(path)?;
        }
        self.updater.sync_update_config(cfg.update.clone());
        self.updater.invalidate_gh_cache();
        guard.update_override = Some(cfg.update);
        Ok(())
    }

    fn spawn_roaming_supervisor(
        controller: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let notify = controller.runtime().await.roam_rebind_notify();
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = notify.notified() => {
                        // Debounce briefly so DHCP / IPv6 SLAAC settles before rebinding sockets
                        tokio::time::sleep(Duration::from_millis(1200)).await;
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        if let Err(err) = controller.rebind_for_network_roam().await {
                            tracing::warn!("Automatic socket rebind after network roam failed: {err:#}");
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                }
            }
        });
    }

    pub async fn runtime(&self) -> Arc<XlinkRuntime> {
        self.inner.read().await.runtime.clone()
    }

    pub async fn config_path(&self) -> Option<PathBuf> {
        self.inner.read().await.config_path.clone()
    }

    pub async fn apply_config(&self, next_cfg: XlinkConfig, save_to_disk: bool) -> Result<()> {
        let mut guard = self.inner.write().await;
        if save_to_disk && let Some(ref path) = guard.config_path {
            next_cfg.save(path)?;
        }
        self.updater.sync_update_config(next_cfg.update.clone());
        guard.update_override = None;

        let prior_events = guard.runtime.pool.recent_events();
        // Shut down existing sockets first so fixed bind_port (e.g. 19820) and SOCKS5 port (1080)
        // can be cleanly rebound immediately without EADDRINUSE.
        guard.runtime.abort_all().await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        let fresh = Arc::new(XlinkRuntime::start(next_cfg).await?);
        fresh.pool.restore_events(&prior_events);
        guard.runtime = fresh;
        Ok(())
    }

    /// Rebinds the QUIC endpoint and STUN NAT mapping onto the newly active physical NIC IP.
    pub async fn rebind_for_network_roam(&self) -> Result<()> {
        let mut guard = self.inner.write().await;
        let cfg = if let Some(ref u) = guard.update_override {
            guard.runtime.with_updated_update_section(u.clone())
        } else {
            guard.runtime.config().clone()
        };
        let prior_events = guard.runtime.pool.recent_events();

        tracing::info!("Rebinding xlink QUIC endpoint after physical NIC / IP roaming change");
        guard.runtime.abort_all().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let fresh = Arc::new(XlinkRuntime::start(cfg).await?);
        fresh.pool.restore_events(&prior_events);
        let nic = fresh.pool.physical_nic_snapshot();
        fresh.pool.record_event(
            "info",
            "roam",
            format!(
                "网卡IP变更自愈完成: 已重绑至 {:?} (IPv4: {:?}, IPv6: {:?}) 并刷新公网寻址坐标",
                nic.interface_name.as_deref().unwrap_or("default"),
                nic.ipv4,
                nic.ipv6
            ),
        );
        guard.runtime = fresh;
        Ok(())
    }

    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn shutdown_all(&self) {
        self.request_shutdown();
        self.inner.read().await.runtime.abort_all().await;
    }
}

pub async fn start_ipc_server(
    controller: Arc<DaemonController>,
    listen_override: Option<SocketAddr>,
    ipc_file_path: PathBuf,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let bind_addr =
        listen_override.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("Failed to bind local IPC server on {bind_addr}"))?;
    let actual_addr = listener.local_addr()?;

    let secret = format!("{:032x}", rand_u128());
    let info = IpcEndpointFile {
        addr: actual_addr,
        auth_secret: secret.clone(),
        pid: std::process::id(),
        config_path: controller.config_path().await,
    };

    if let Some(parent) = ipc_file_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&ipc_file_path, serde_json::to_vec_pretty(&info)?)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&ipc_file_path, fs::Permissions::from_mode(0o600));
    }
    crate::config::preserve_parent_owner_if_root(&ipc_file_path);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let ctrl = controller.clone();
            let expected_secret = secret.clone();
            tokio::spawn(async move {
                let _ = handle_ipc_conn(stream, ctrl, &expected_secret).await;
            });
        }
    });

    Ok((actual_addr, handle))
}

async fn handle_ipc_conn(
    stream: TcpStream,
    controller: Arc<DaemonController>,
    expected_secret: &str,
) -> Result<()> {
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(());
    }

    let env: IpcEnvelope = match serde_json::from_str(&line) {
        Ok(e) => e,
        Err(e) => {
            let resp = IpcResponse::Error {
                message: format!("Malformed IPC JSON: {e}"),
            };
            wr.write_all(&serde_json::to_vec(&resp)?).await?;
            wr.write_all(b"\n").await?;
            return Ok(());
        }
    };

    if env.auth_secret != expected_secret {
        let resp = IpcResponse::Error {
            message: "IPC authentication secret mismatch".to_string(),
        };
        wr.write_all(&serde_json::to_vec(&resp)?).await?;
        wr.write_all(b"\n").await?;
        return Ok(());
    }

    let resp = match env.request {
        IpcRequest::Status => {
            let rt = controller.runtime().await;
            IpcResponse::Status {
                report: Box::new(rt.status().await),
                config_path: controller.config_path().await,
                pid: std::process::id(),
            }
        }
        IpcRequest::GetConfig => {
            let cfg = controller.effective_config().await;
            IpcResponse::Config {
                config: Box::new(cfg),
                config_path: controller.config_path().await,
            }
        }
        IpcRequest::ApplyConfig {
            config,
            save_to_disk,
        } => match controller.apply_config(*config, save_to_disk).await {
            Ok(()) => IpcResponse::Ack {
                message: "Configuration applied".to_string(),
            },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
        IpcRequest::Ping { peer, count } => {
            let rt = controller.runtime().await;
            match execute_ping(&rt, &peer, count).await {
                Ok((peer_id, path_kind, samples_ms)) => IpcResponse::Ping {
                    peer_id,
                    path_kind,
                    samples_ms,
                },
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        IpcRequest::Bench {
            peer,
            duration_secs,
            udp_mbps,
        } => {
            let rt = controller.runtime().await;
            match execute_bench(&rt, &peer, duration_secs, udp_mbps).await {
                Ok(rep) => IpcResponse::Bench {
                    report: Box::new(rep),
                },
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        IpcRequest::Doctor { peer } => {
            let rt = controller.runtime().await;
            let rep = run_network_doctor(&rt, peer.as_deref()).await;
            IpcResponse::Doctor {
                report: Box::new(rep),
            }
        }
        IpcRequest::ExportSnapshot => {
            let rt = controller.runtime().await;
            let doc = run_network_doctor(&rt, None).await;
            let bundle = export_diagnostic_snapshot(&rt, "daemon_ipc", Some(&doc)).await;
            IpcResponse::Snapshot { bundle }
        }
        IpcRequest::UpdateStatus => {
            let st = controller.updater().snapshot().await;
            IpcResponse::Update {
                status: Box::new(st),
            }
        }
        IpcRequest::UpdateCheck {
            github_token,
            clear_token,
            repo,
        } => {
            if let Err(e) = controller
                .update_credentials(github_token, clear_token, repo)
                .await
            {
                IpcResponse::Error {
                    message: format!("{e:#}"),
                }
            } else {
                controller.updater().invalidate_gh_cache();
                match controller.updater().check_for_updates().await {
                    Ok(st) => IpcResponse::Update {
                        status: Box::new(st),
                    },
                    Err(e) => IpcResponse::Error {
                        message: format!("{e:#}"),
                    },
                }
            }
        }
        IpcRequest::UpdateApply { target_version } => {
            match controller
                .updater()
                .start_apply_update(target_version)
                .await
            {
                Ok(st) => IpcResponse::Update {
                    status: Box::new(st),
                },
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        IpcRequest::UpdateGhLogin => match controller.updater().start_gh_login().await {
            Ok(st) => IpcResponse::Update {
                status: Box::new(st),
            },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
        IpcRequest::UpdateGhLoginCancel => {
            let st = controller.updater().cancel_gh_login().await;
            IpcResponse::Update {
                status: Box::new(st),
            }
        }
        IpcRequest::Shutdown => {
            controller.request_shutdown();
            IpcResponse::Ack {
                message: "Shutdown initiated".to_string(),
            }
        }
    };

    wr.write_all(&serde_json::to_vec(&resp)?).await?;
    wr.write_all(b"\n").await?;
    Ok(())
}

pub async fn execute_ping(
    runtime: &XlinkRuntime,
    peer: &str,
    count: u32,
) -> Result<(String, String, Vec<f64>)> {
    let peer_id = runtime.pool.resolve_or_register_peer(peer)?;
    let mux = runtime.pool.get_or_connect(peer_id).await?;
    let tok = runtime.pool.outbound_token_for_peer(peer_id);
    let mut samples = Vec::new();
    let rounds = count.clamp(1, 50);
    for idx in 0..rounds {
        let rtt = mux.ping(tok.as_deref()).await?;
        samples.push(rtt.as_secs_f64() * 1000.0);
        if idx + 1 < rounds {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
    let (path_kind, _, _, _) = mux.inspect_path_summary();
    Ok((peer_id.to_string(), path_kind, samples))
}

pub async fn execute_bench(
    runtime: &XlinkRuntime,
    peer: &str,
    duration_secs: u64,
    udp_mbps: u64,
) -> Result<BenchmarkReport> {
    let peer_id = runtime.pool.resolve_or_register_peer(peer)?;
    let mux = runtime.pool.get_or_connect(peer_id).await?;
    let tok = runtime.pool.outbound_token_for_peer(peer_id);
    mux.run_benchmark(
        tok.as_deref(),
        Duration::from_secs(duration_secs.clamp(1, 60)),
        udp_mbps.clamp(1, 5000),
    )
    .await
}

pub async fn call_daemon_ipc(ipc_file_path: &Path, request: IpcRequest) -> Result<IpcResponse> {
    let raw = fs::read_to_string(ipc_file_path).with_context(|| {
        format!(
            "No running xlink daemon IPC file at {} (run `xlink up` first)",
            ipc_file_path.display()
        )
    })?;
    let info: IpcEndpointFile = serde_json::from_str(&raw)?;
    let stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(info.addr))
        .await
        .with_context(|| format!("Timed out connecting to xlink daemon IPC at {}", info.addr))?
        .with_context(|| format!("Could not connect to xlink daemon IPC at {}", info.addr))?;
    let (rd, mut wr) = stream.into_split();
    let env = IpcEnvelope {
        auth_secret: info.auth_secret,
        request,
    };
    wr.write_all(&serde_json::to_vec(&env)?).await?;
    wr.write_all(b"\n").await?;

    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        bail!("Daemon closed IPC socket without response");
    }
    let resp: IpcResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

/// Probes candidate IPC files to discover a currently alive background `xlink` service.
pub async fn discover_running_daemon(
    candidates: &[PathBuf],
) -> Option<(PathBuf, NodeStatusReport, Option<PathBuf>, u32)> {
    for path in candidates {
        if !path.exists() {
            continue;
        }
        if let Ok(IpcResponse::Status {
            report,
            config_path,
            pid,
        }) = call_daemon_ipc(path, IpcRequest::Status).await
        {
            return Some((path.clone(), *report, config_path, pid));
        }
    }
    None
}

fn rand_u128() -> u128 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id() as u128;
    let addr_entropy = (&raw const nanos as usize) as u128;
    nanos ^ (pid << 64) ^ addr_entropy.rotate_left(37)
}
