use std::{
    fs,
    path::PathBuf,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use rand::RngExt;
use serde::{Deserialize, Serialize};
use tokio::{sync::Mutex, task::JoinHandle};
use xlink_core::{
    XlinkRuntime,
    config::{
        AclPolicy, ParsedPeerInput, PortMappingRule, XlinkConfig, XlinkTicket,
        candidate_ipc_addr_files, default_config_file, default_ipc_addr_file, generate_random_psk,
        inspect_peer_input,
    },
    doctor::{NetworkDoctorReport, export_diagnostic_snapshot, run_network_doctor},
    ipc::{
        DaemonController, IpcRequest, IpcResponse, apply_network_invite_to_config, call_daemon_ipc,
        discover_running_daemon, execute_bench, execute_ping, start_ipc_server,
    },
    ledger::{GroupRole, NetworkGovernanceMode, ParsedNetworkInvite},
    net_bypass::{HostNetworkInventory, list_host_network_inventory},
    pool::{BenchmarkReport, NodeStatusReport},
    service::{ServicePlatform, render_service_config},
    updater::{UpdateStatus, XLINK_VERSION, XlinkUpdater},
};

pub struct GuiAppState {
    engine: Mutex<EngineMode>,
    standalone_updater: XlinkUpdater,
    pub allow_exit: Arc<AtomicBool>,
}

enum RuntimeDispatch {
    Attached(PathBuf),
    Embedded(Arc<DaemonController>),
    Inactive,
}

enum SnapshotDispatch {
    Attached(PathBuf),
    Embedded(Arc<DaemonController>),
    Stopped {
        config_path: PathBuf,
        config: XlinkConfig,
        last_error: Option<String>,
    },
    Uninitialized,
}

enum UpdaterDispatch {
    Attached(PathBuf),
    Embedded(Arc<DaemonController>),
    Standalone,
}

enum UpdateCheckDispatch {
    Attached {
        ipc_path: PathBuf,
        mutated_creds: bool,
    },
    Embedded(Arc<DaemonController>),
    Standalone,
}

enum EngineMode {
    Uninitialized,
    Attached {
        ipc_path: PathBuf,
        daemon_pid: u32,
        config_path: PathBuf,
        cached_config: XlinkConfig,
    },
    Embedded {
        controller: Arc<DaemonController>,
        ipc_path: PathBuf,
        ipc_task: JoinHandle<()>,
        config_path: PathBuf,
    },
    Stopped {
        config_path: PathBuf,
        config: XlinkConfig,
        last_error: Option<String>,
        manual_stop: bool,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct GuiBootstrapPayload {
    pub version: String,
    pub mode: String,
    pub daemon_pid: Option<u32>,
    pub config_path: String,
    pub cli_binary_path: String,
    pub host_os: String,
    pub network_inventory: HostNetworkInventory,
    pub config: XlinkConfig,
    pub status: Option<NodeStatusReport>,
    pub update: UpdateStatus,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GuiPollPayload {
    pub version: String,
    pub mode: String,
    pub daemon_pid: Option<u32>,
    pub status: Option<NodeStatusReport>,
    pub network_inventory: HostNetworkInventory,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PingResultPayload {
    pub peer_id: String,
    pub path_kind: String,
    pub samples_ms: Vec<f64>,
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidatedMappingPayload {
    pub canonical: String,
    pub proto: String,
    pub listen_addr: String,
    pub target_host: String,
    pub target_port: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkInvitePreview {
    pub network_id: String,
    pub network_name: String,
    pub bootstrap_alias: String,
    pub bootstrap_short_id: String,
    pub bootstrap_count: usize,
    pub has_token: bool,
    pub governance: String,
    pub bound_peer_id: Option<String>,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceRenderInput {
    pub platform: String,
    pub binary_path: String,
    pub config_path: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateCheckInput {
    pub github_token: Option<String>,
    #[serde(default)]
    pub clear_token: bool,
    pub repo: Option<String>,
}

impl GuiAppState {
    pub fn new() -> Self {
        let initial_cfg =
            XlinkConfig::load_or_default(&default_config_file()).unwrap_or_default();
        Self {
            engine: Mutex::new(EngineMode::Uninitialized),
            standalone_updater: XlinkUpdater::new(initial_cfg.update),
            allow_exit: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn mark_allow_exit(&self) {
        self.allow_exit.store(true, Ordering::SeqCst);
    }

    pub fn should_allow_exit(&self) -> bool {
        self.allow_exit.load(Ordering::SeqCst)
    }

    ///优雅退出前仅关闭内嵌引擎并清理自身IPC文件，接管模式下保留后台系统服务继续运行
    pub async fn cleanup_on_exit(&self) {
        let mut guard = self.engine.lock().await;
        if let EngineMode::Embedded {
            controller,
            ipc_path,
            ipc_task,
            config_path,
        } = std::mem::replace(&mut *guard, EngineMode::Uninitialized)
        {
            ipc_task.abort();
            let _ = ipc_task.await;
            let _ = fs::remove_file(&ipc_path);
            let cfg = controller.effective_config().await;
            controller.shutdown_all().await;
            *guard = EngineMode::Stopped {
                config_path,
                config: cfg,
                last_error: None,
                manual_stop: true,
            };
        }
    }

    pub async fn bootstrap(&self) -> Result<GuiBootstrapPayload, String> {
        let mut guard = self.engine.lock().await;
        if matches!(*guard, EngineMode::Uninitialized) {
            *guard = initialize_dual_mode_engine().await;
        } else if matches!(
            *guard,
            EngineMode::Stopped {
                manual_stop: false,
                ..
            }
        ) && let Some(attached) = try_attach_external_daemon().await
        {
            *guard = attached;
        }
        build_bootstrap_payload(&mut guard, &self.standalone_updater).await
    }

    pub async fn poll_status(&self) -> Result<GuiPollPayload, String> {
        let inventory = list_host_network_inventory();
        let mut guard = self.engine.lock().await;
        if matches!(*guard, EngineMode::Uninitialized) {
            *guard = initialize_dual_mode_engine().await;
        } else if matches!(
            *guard,
            EngineMode::Stopped {
                manual_stop: false,
                ..
            }
        ) && let Some(attached) = try_attach_external_daemon().await
        {
            //后台守护进程完成STUN初始化或重启写出新ipc.addr后，自动无感接管并清除残留报错
            *guard = attached;
        }

        match &*guard {
            EngineMode::Attached {
                ipc_path,
                config_path,
                cached_config,
                ..
            } => {
                let ipc_p = ipc_path.clone();
                let cp = config_path.clone();
                let cfg = cached_config.clone();
                drop(guard);
                match call_daemon_ipc(&ipc_p, IpcRequest::Status).await {
                    Ok(IpcResponse::Status { report, pid, .. }) => Ok(GuiPollPayload {
                        version: report.version.clone(),
                        mode: "attached".to_string(),
                        daemon_pid: Some(pid),
                        status: Some(*report),
                        network_inventory: inventory,
                        last_error: None,
                    }),
                    _ => {
                        //守护进程可能刚完成热重启并切换了本地IPC端口，优先立即探测新ipc.addr
                        if let Some(reattached) = try_attach_external_daemon().await {
                            let new_ipc = match &reattached {
                                EngineMode::Attached { ipc_path, .. } => Some(ipc_path.clone()),
                                _ => None,
                            };
                            {
                                let mut relock = self.engine.lock().await;
                                if matches!(&*relock, EngineMode::Attached { ipc_path, .. } if *ipc_path == ipc_p)
                                {
                                    *relock = reattached;
                                }
                            }
                            if let Some(n_ipc) = new_ipc
                                && let Ok(IpcResponse::Status { report, pid, .. }) =
                                    call_daemon_ipc(&n_ipc, IpcRequest::Status).await
                            {
                                return Ok(GuiPollPayload {
                                    version: report.version.clone(),
                                    mode: "attached".to_string(),
                                    daemon_pid: Some(pid),
                                    status: Some(*report),
                                    network_inventory: inventory,
                                    last_error: None,
                                });
                            }
                        }

                        {
                            let mut relock = self.engine.lock().await;
                            if matches!(&*relock, EngineMode::Attached { ipc_path, .. } if *ipc_path == ipc_p)
                            {
                                *relock = EngineMode::Stopped {
                                    config_path: cp,
                                    config: cfg,
                                    last_error: None,
                                    manual_stop: false,
                                };
                            }
                        }
                        Ok(GuiPollPayload {
                            version: XLINK_VERSION.to_string(),
                            mode: "stopped".to_string(),
                            daemon_pid: None,
                            status: None,
                            network_inventory: inventory,
                            last_error: None,
                        })
                    }
                }
            }
            EngineMode::Embedded { controller, .. } => {
                let ctrl = controller.clone();
                drop(guard);
                let rt = ctrl.runtime().await;
                let report = rt.status().await;
                Ok(GuiPollPayload {
                    version: report.version.clone(),
                    mode: "embedded".to_string(),
                    daemon_pid: Some(std::process::id()),
                    status: Some(report),
                    network_inventory: inventory,
                    last_error: None,
                })
            }
            EngineMode::Stopped { last_error, .. } => {
                let err = last_error.clone();
                drop(guard);
                Ok(GuiPollPayload {
                    version: XLINK_VERSION.to_string(),
                    mode: "stopped".to_string(),
                    daemon_pid: None,
                    status: None,
                    network_inventory: inventory,
                    last_error: err,
                })
            }
            EngineMode::Uninitialized => unreachable!(),
        }
    }

    pub async fn start_embedded(&self) -> Result<GuiBootstrapPayload, String> {
        let mut guard = self.engine.lock().await;
        if let Some(attached) = try_attach_or_wake_privileged_daemon().await {
            *guard = attached;
            return build_bootstrap_payload(&mut guard, &self.standalone_updater).await;
        }

        let (config_path, cfg) = match &*guard {
            EngineMode::Stopped {
                config_path,
                config,
                ..
            } => (config_path.clone(), config.clone()),
            EngineMode::Embedded { .. } | EngineMode::Attached { .. } => {
                return build_bootstrap_payload(&mut guard, &self.standalone_updater).await;
            }
            EngineMode::Uninitialized => {
                let p = default_config_file();
                let c = XlinkConfig::load_or_default(&p).map_err(|e| format!("{e:#}"))?;
                (p, c)
            }
        };

        *guard = boot_embedded_mode(config_path, cfg).await;
        build_bootstrap_payload(&mut guard, &self.standalone_updater).await
    }

    pub async fn stop_engine(&self, stop_external_daemon: bool) -> Result<GuiBootstrapPayload, String> {
        let mut guard = self.engine.lock().await;
        let prev = std::mem::replace(&mut *guard, EngineMode::Uninitialized);
        *guard = match prev {
            EngineMode::Embedded {
                controller,
                ipc_path,
                ipc_task,
                config_path,
            } => {
                ipc_task.abort();
                let _ = ipc_task.await;
                let _ = fs::remove_file(&ipc_path);
                let cfg = controller.effective_config().await;
                controller.shutdown_all().await;
                EngineMode::Stopped {
                    config_path,
                    config: cfg,
                    last_error: None,
                    manual_stop: true,
                }
            }
            EngineMode::Attached {
                ipc_path,
                config_path,
                cached_config,
                daemon_pid,
            } => {
                if stop_external_daemon {
                    let _ = call_daemon_ipc(&ipc_path, IpcRequest::Shutdown).await;
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                } else {
                    let _ = daemon_pid;
                }
                EngineMode::Stopped {
                    config_path,
                    config: cached_config,
                    last_error: None,
                    manual_stop: true,
                }
            }
            other => other,
        };
        build_bootstrap_payload(&mut guard, &self.standalone_updater).await
    }

    pub async fn probe_and_attach_daemon(&self) -> Result<GuiBootstrapPayload, String> {
        let mut guard = self.engine.lock().await;
        if matches!(*guard, EngineMode::Embedded { .. }) {
            return Err("当前正运行内嵌引擎，请先停止内嵌引擎后再检测外部后台服务".to_string());
        }
        if let Some(attached) = try_attach_external_daemon().await {
            *guard = attached;
            build_bootstrap_payload(&mut guard, &self.standalone_updater).await
        } else {
            Err("未检测到正在运行的xlink后台服务".to_string())
        }
    }

    pub async fn apply_config(
        &self,
        mut next_cfg: XlinkConfig,
    ) -> Result<GuiBootstrapPayload, String> {
        //若新建了签名账本托管网络组且未手动填写组密钥，自动生成独立高强度组接入密钥
        for ncfg in next_cfg.networks.values_mut() {
            if ncfg.governance == NetworkGovernanceMode::Ledger
                && ncfg
                    .token
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
            {
                ncfg.token = Some(generate_random_psk());
            }
        }
        validate_full_config(&next_cfg)?;
        self.standalone_updater
            .sync_update_config(next_cfg.update.clone());

        let mut guard = self.engine.lock().await;
        match &mut *guard {
            EngineMode::Attached {
                ipc_path,
                cached_config,
                ..
            } => {
                match call_daemon_ipc(
                    ipc_path,
                    IpcRequest::ApplyConfig {
                        config: Box::new(next_cfg.clone()),
                        save_to_disk: true,
                    },
                )
                .await
                .map_err(|e| format!("通过IPC同步后台服务配置失败: {e:#}"))?
                {
                    IpcResponse::Ack { .. } => {
                        *cached_config = next_cfg;
                    }
                    IpcResponse::Error { message } => return Err(message),
                    _ => return Err("后台服务返回了非预期的IPC响应".to_string()),
                }
            }
            EngineMode::Embedded { controller, .. } => {
                controller
                    .apply_config(next_cfg, true)
                    .await
                    .map_err(|e| format!("热重载内嵌引擎失败: {e:#}"))?;
            }
            EngineMode::Stopped {
                config_path,
                config,
                last_error,
                ..
            } => {
                next_cfg
                    .save(config_path)
                    .map_err(|e| format!("保存配置文件失败: {e:#}"))?;
                *config = next_cfg;
                *last_error = None;
            }
            EngineMode::Uninitialized => {
                let path = default_config_file();
                next_cfg
                    .save(&path)
                    .map_err(|e| format!("保存配置文件失败: {e:#}"))?;
                *guard = boot_embedded_mode(path, next_cfg).await;
            }
        }

        build_bootstrap_payload(&mut guard, &self.standalone_updater).await
    }

    async fn runtime_dispatch(&self) -> RuntimeDispatch {
        let guard = self.engine.lock().await;
        match &*guard {
            EngineMode::Attached { ipc_path, .. } => RuntimeDispatch::Attached(ipc_path.clone()),
            EngineMode::Embedded { controller, .. } => {
                RuntimeDispatch::Embedded(controller.clone())
            }
            _ => RuntimeDispatch::Inactive,
        }
    }

    async fn updater_dispatch(&self) -> UpdaterDispatch {
        let guard = self.engine.lock().await;
        match &*guard {
            EngineMode::Attached { ipc_path, .. } => UpdaterDispatch::Attached(ipc_path.clone()),
            EngineMode::Embedded { controller, .. } => {
                UpdaterDispatch::Embedded(controller.clone())
            }
            _ => UpdaterDispatch::Standalone,
        }
    }

    pub async fn run_ping(&self, peer: String, count: u32) -> Result<PingResultPayload, String> {
        let target = self.runtime_dispatch().await;
        let (peer_id, path_kind, samples_ms) = match target {
            RuntimeDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(&ipc_path, IpcRequest::Ping { peer, count })
                    .await
                    .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Ping {
                        peer_id,
                        path_kind,
                        samples_ms,
                    } => (peer_id, path_kind, samples_ms),
                    IpcResponse::Error { message } => return Err(message),
                    _ => return Err("非预期的IPC Ping响应".to_string()),
                }
            }
            RuntimeDispatch::Embedded(controller) => {
                let rt = controller.runtime().await;
                execute_ping(&rt, &peer, count)
                    .await
                    .map_err(|e| format!("{e:#}"))?
            }
            RuntimeDispatch::Inactive => {
                return Err("引擎未启动，请先启动内嵌引擎或接管后台服务".to_string());
            }
        };

        let (min_ms, avg_ms, max_ms) = if samples_ms.is_empty() {
            (0.0, 0.0, 0.0)
        } else {
            let min = samples_ms.iter().copied().fold(f64::INFINITY, f64::min);
            let max = samples_ms.iter().copied().fold(0.0, f64::max);
            let avg = samples_ms.iter().sum::<f64>() / (samples_ms.len() as f64);
            (min, avg, max)
        };

        Ok(PingResultPayload {
            peer_id,
            path_kind,
            samples_ms,
            min_ms,
            avg_ms,
            max_ms,
        })
    }

    pub async fn run_bench(
        &self,
        peer: String,
        duration_secs: u64,
        udp_mbps: u64,
    ) -> Result<BenchmarkReport, String> {
        match self.runtime_dispatch().await {
            RuntimeDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::Bench {
                        peer,
                        duration_secs,
                        udp_mbps,
                    },
                )
                .await
                .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Bench { report } => Ok(*report),
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC压测响应".to_string()),
                }
            }
            RuntimeDispatch::Embedded(controller) => {
                let rt = controller.runtime().await;
                execute_bench(&rt, &peer, duration_secs, udp_mbps)
                    .await
                    .map_err(|e| format!("{e:#}"))
            }
            RuntimeDispatch::Inactive => {
                Err("引擎未启动，请先启动内嵌引擎或接管后台服务".to_string())
            }
        }
    }

    pub async fn run_doctor(&self, peer: Option<String>) -> Result<NetworkDoctorReport, String> {
        match self.runtime_dispatch().await {
            RuntimeDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(&ipc_path, IpcRequest::Doctor { peer })
                    .await
                    .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Doctor { report } => Ok(*report),
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC自检响应".to_string()),
                }
            }
            RuntimeDispatch::Embedded(controller) => {
                let rt = controller.runtime().await;
                Ok(run_network_doctor(&rt, peer.as_deref()).await)
            }
            RuntimeDispatch::Inactive => {
                Err("引擎未启动，请先启动内嵌引擎或接管后台服务".to_string())
            }
        }
    }

    pub async fn export_snapshot(&self) -> Result<String, String> {
        let dispatch = {
            let guard = self.engine.lock().await;
            match &*guard {
                EngineMode::Attached { ipc_path, .. } => {
                    SnapshotDispatch::Attached(ipc_path.clone())
                }
                EngineMode::Embedded { controller, .. } => {
                    SnapshotDispatch::Embedded(controller.clone())
                }
                EngineMode::Stopped {
                    config_path,
                    config,
                    last_error,
                    ..
                } => SnapshotDispatch::Stopped {
                    config_path: config_path.clone(),
                    config: config.clone(),
                    last_error: last_error.clone(),
                },
                EngineMode::Uninitialized => SnapshotDispatch::Uninitialized,
            }
        };

        let val = match dispatch {
            SnapshotDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(&ipc_path, IpcRequest::ExportSnapshot)
                    .await
                    .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Snapshot { bundle } => bundle,
                    IpcResponse::Error { message } => return Err(message),
                    _ => return Err("非预期的IPC快照响应".to_string()),
                }
            }
            SnapshotDispatch::Embedded(controller) => {
                let rt = controller.runtime().await;
                let doc = run_network_doctor(&rt, None).await;
                export_diagnostic_snapshot(&rt, "gui_embedded", Some(&doc)).await
            }
            SnapshotDispatch::Stopped {
                config_path,
                config,
                last_error,
            } => serde_json::json!({
                "xlink_version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "runtime_mode": "gui_stopped",
                "config_path": config_path,
                "config_redacted": config.redacted(),
                "network_inventory": list_host_network_inventory(),
                "last_error": last_error,
            }),
            SnapshotDispatch::Uninitialized => return Err("状态尚未初始化".to_string()),
        };

        serde_json::to_string_pretty(&val).map_err(|e| e.to_string())
    }

    pub async fn update_status(&self) -> Result<UpdateStatus, String> {
        match self.updater_dispatch().await {
            UpdaterDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(&ipc_path, IpcRequest::UpdateStatus).await {
                    Ok(IpcResponse::Update { status }) => Ok(*status),
                    Ok(IpcResponse::Error { message }) => Err(message),
                    _ => Ok(self.standalone_updater.snapshot().await),
                }
            }
            UpdaterDispatch::Embedded(controller) => Ok(controller.updater().snapshot().await),
            UpdaterDispatch::Standalone => Ok(self.standalone_updater.snapshot().await),
        }
    }

    pub async fn update_check(&self, input: UpdateCheckInput) -> Result<UpdateStatus, String> {
        let mutated_creds =
            input.clear_token || input.github_token.is_some() || input.repo.is_some();
        //仅在毫秒级短锁内提取句柄或落盘Stopped配置，立即释放self.engine避免阻塞状态轮询与立即更新
        let dispatch = {
            let mut guard = self.engine.lock().await;
            match &mut *guard {
                EngineMode::Attached { ipc_path, .. } => UpdateCheckDispatch::Attached {
                    ipc_path: ipc_path.clone(),
                    mutated_creds,
                },
                EngineMode::Embedded { controller, .. } => {
                    UpdateCheckDispatch::Embedded(controller.clone())
                }
                EngineMode::Stopped {
                    config_path,
                    config,
                    ..
                } => {
                    if input.clear_token {
                        config.update.github_token = None;
                    } else if let Some(ref tok) = input.github_token {
                        let t = tok.trim();
                        if t != "***redacted***" && t != "••••••••" {
                            config.update.github_token = if t.is_empty() {
                                None
                            } else {
                                Some(t.to_string())
                            };
                        }
                    }
                    if let Some(ref r) = input.repo
                        && !r.trim().is_empty()
                    {
                        config.update.repo = r.trim().to_string();
                    }
                    if mutated_creds {
                        let _ = config.save(config_path);
                    }
                    self.standalone_updater
                        .sync_update_config(config.update.clone());
                    self.standalone_updater.invalidate_gh_cache();
                    UpdateCheckDispatch::Standalone
                }
                EngineMode::Uninitialized => {
                    self.standalone_updater.invalidate_gh_cache();
                    UpdateCheckDispatch::Standalone
                }
            }
        };

        match dispatch {
            UpdateCheckDispatch::Attached {
                ipc_path,
                mutated_creds,
            } => {
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::UpdateCheck {
                        github_token: input.github_token,
                        clear_token: input.clear_token,
                        repo: input.repo,
                    },
                )
                .await
                .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Update { status } => {
                        if mutated_creds
                            && let Ok(IpcResponse::Config { config, .. }) =
                                call_daemon_ipc(&ipc_path, IpcRequest::GetConfig).await
                        {
                            let mut guard = self.engine.lock().await;
                            if let EngineMode::Attached {
                                ipc_path: cur_ipc,
                                cached_config,
                                ..
                            } = &mut *guard
                                && *cur_ipc == ipc_path
                            {
                                *cached_config = *config;
                            }
                        }
                        Ok(*status)
                    }
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC更新检查响应".to_string()),
                }
            }
            UpdateCheckDispatch::Embedded(controller) => {
                controller
                    .update_credentials(input.github_token, input.clear_token, input.repo)
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                controller.updater().invalidate_gh_cache();
                controller
                    .updater()
                    .check_for_updates()
                    .await
                    .map_err(|e| format!("{e:#}"))
            }
            UpdateCheckDispatch::Standalone => self
                .standalone_updater
                .check_for_updates()
                .await
                .map_err(|e| format!("{e:#}")),
        }
    }

    pub async fn update_apply(
        &self,
        target_version: Option<String>,
    ) -> Result<UpdateStatus, String> {
        self.mark_allow_exit();
        match self.updater_dispatch().await {
            UpdaterDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(&ipc_path, IpcRequest::UpdateApply { target_version })
                    .await
                    .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Update { status } => Ok(*status),
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC更新执行响应".to_string()),
                }
            }
            UpdaterDispatch::Embedded(controller) => controller
                .updater()
                .start_apply_update(target_version)
                .await
                .map_err(|e| format!("{e:#}")),
            UpdaterDispatch::Standalone => self
                .standalone_updater
                .start_apply_update(target_version)
                .await
                .map_err(|e| format!("{e:#}")),
        }
    }

    pub async fn update_gh_login(&self) -> Result<UpdateStatus, String> {
        match self.updater_dispatch().await {
            UpdaterDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(&ipc_path, IpcRequest::UpdateGhLogin)
                    .await
                    .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Update { status } => Ok(*status),
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC GitHub登录响应".to_string()),
                }
            }
            UpdaterDispatch::Embedded(controller) => controller
                .updater()
                .start_gh_login()
                .await
                .map_err(|e| format!("{e:#}")),
            UpdaterDispatch::Standalone => self
                .standalone_updater
                .start_gh_login()
                .await
                .map_err(|e| format!("{e:#}")),
        }
    }

    pub async fn update_gh_login_cancel(&self) -> Result<UpdateStatus, String> {
        match self.updater_dispatch().await {
            UpdaterDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(&ipc_path, IpcRequest::UpdateGhLoginCancel)
                    .await
                    .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Update { status } => Ok(*status),
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC取消登录响应".to_string()),
                }
            }
            UpdaterDispatch::Embedded(controller) => {
                Ok(controller.updater().cancel_gh_login().await)
            }
            UpdaterDispatch::Standalone => Ok(self.standalone_updater.cancel_gh_login().await),
        }
    }

    ///用户点击“一键授权启用原生域名直通”时，安装并拉起系统级特权守护服务(支持创建纯IPv6虚拟网卡)并由GUI无缝接管
    pub async fn elevate_native_daemon(&self) -> Result<GuiBootstrapPayload, String> {
        let (config_path, prev_cfg, was_running) = {
            let guard = self.engine.lock().await;
            match &*guard {
                EngineMode::Attached {
                    config_path,
                    cached_config,
                    ..
                } => (config_path.clone(), cached_config.clone(), true),
                EngineMode::Embedded {
                    controller,
                    config_path,
                    ..
                } => (
                    config_path.clone(),
                    controller.effective_config().await,
                    true,
                ),
                EngineMode::Stopped {
                    config_path,
                    config,
                    ..
                } => (config_path.clone(), config.clone(), false),
                EngineMode::Uninitialized => {
                    let p = default_config_file();
                    let c = XlinkConfig::load_or_default(&p).map_err(|e| format!("{e:#}"))?;
                    (p, c, false)
                }
            }
        };

        let mut next_cfg = prev_cfg.clone();
        next_cfg.virtual_dns.enabled = true;
        next_cfg
            .save(&config_path)
            .map_err(|e| format!("保存配置文件失败: {e:#}"))?;

        //先停止当前非特权引擎，释放19820/1080/19853端口供特权守护进程绑定
        let _ = self.stop_engine(true).await;
        let cli_bin = discover_cli_binary_path();
        let cp_for_elev = config_path.clone();

        let elev_res = tokio::task::spawn_blocking(move || {
            install_and_start_privileged_service(&cli_bin, &cp_for_elev)
        })
        .await
        .map_err(|e| format!("系统授权子任务异常: {e}"))?;

        if let Err(elev_err) = elev_res {
            let _ = prev_cfg.save(&config_path);
            if was_running {
                let mut guard = self.engine.lock().await;
                if let Some(attached) = try_attach_external_daemon().await {
                    *guard = attached;
                } else {
                    *guard = boot_embedded_mode(config_path, prev_cfg).await;
                }
                return Err(format!("{elev_err}，已自动恢复原有引擎运行"));
            }
            return Err(elev_err);
        }

        //等待特权守护进程完成初始化并写出ipc.addr后自动接管(Windows留足20s供用户点击UAC确认框)
        let mut guard = self.engine.lock().await;
        let max_polls = if cfg!(windows) { 80 } else { 25 };
        for _ in 0..max_polls {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            if let Some(attached) = try_attach_external_daemon().await {
                *guard = attached;
                return build_bootstrap_payload(&mut guard, &self.standalone_updater).await;
            }
        }

        //若特权服务尚未就绪，自动恢复内嵌引擎保证原有隧道不断连
        *guard = boot_embedded_mode(config_path, next_cfg).await;
        build_bootstrap_payload(&mut guard, &self.standalone_updater).await
    }

    pub async fn export_network_invite(
        &self,
        network_id: String,
        bound_peer: Option<String>,
        assigned_alias: Option<String>,
        ttl_secs: Option<u64>,
    ) -> Result<String, String> {
        match self.runtime_dispatch().await {
            RuntimeDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::GroupExportInvite {
                        network_id,
                        bound_peer,
                        assigned_alias,
                        ttl_secs,
                    },
                )
                .await
                .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Invite { invite } => Ok(invite),
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC邀请码响应".to_string()),
                }
            }
            RuntimeDispatch::Embedded(controller) => controller
                .export_group_invite(&network_id, bound_peer, assigned_alias, ttl_secs)
                .await
                .map_err(|e| format!("{e:#}")),
            RuntimeDispatch::Inactive => {
                Err("引擎尚未启动，请先启动引擎后再生成入组邀请凭证".to_string())
            }
        }
    }

    pub async fn join_network_invite(
        &self,
        invite_raw: String,
    ) -> Result<GuiBootstrapPayload, String> {
        match self.runtime_dispatch().await {
            RuntimeDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::GroupJoinInvite {
                        invite: invite_raw,
                        alias_override: None,
                        save_to_disk: true,
                    },
                )
                .await
                .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Ack { .. } => self.bootstrap().await,
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC入组响应".to_string()),
                }
            }
            RuntimeDispatch::Embedded(controller) => {
                controller
                    .join_group_invite(&invite_raw, None, true)
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                self.bootstrap().await
            }
            RuntimeDispatch::Inactive => {
                let snap = self.bootstrap().await?;
                let mut next_cfg = snap.config;
                next_cfg.ensure_psk();
                let key_path = next_cfg
                    .node
                    .key_file
                    .clone()
                    .unwrap_or_else(|| next_cfg.state_dir().join("node.key"));
                let sk = xlink_core::config::load_or_create_secret_key(&key_path)
                    .map_err(|e| format!("{e:#}"))?;
                apply_network_invite_to_config(&mut next_cfg, sk.public(), &invite_raw, None)
                    .map_err(|e| format!("{e:#}"))?;
                self.apply_config(next_cfg).await
            }
        }
    }

    pub async fn group_set_role(
        &self,
        network_id: String,
        target_peer: String,
        alias: Option<String>,
        role: String,
    ) -> Result<GuiBootstrapPayload, String> {
        let parsed_role = GroupRole::parse_role(&role).map_err(|e| format!("{e:#}"))?;
        match self.runtime_dispatch().await {
            RuntimeDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::GroupSetRole {
                        network_id,
                        target_peer,
                        alias,
                        role,
                    },
                )
                .await
                .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Ack { .. } => self.bootstrap().await,
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC角色更新响应".to_string()),
                }
            }
            RuntimeDispatch::Embedded(controller) => {
                controller
                    .set_group_member_role(&network_id, &target_peer, alias, parsed_role)
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                self.bootstrap().await
            }
            RuntimeDispatch::Inactive => {
                Err("引擎未启动，请先启动引擎后再执行成员角色变更".to_string())
            }
        }
    }

    pub async fn group_kick_member(
        &self,
        network_id: String,
        target_peer: String,
        reason: Option<String>,
    ) -> Result<GuiBootstrapPayload, String> {
        match self.runtime_dispatch().await {
            RuntimeDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::GroupKickMember {
                        network_id,
                        target_peer,
                        reason,
                        save_to_disk: true,
                    },
                )
                .await
                .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Ack { .. } => self.bootstrap().await,
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC移出成员响应".to_string()),
                }
            }
            RuntimeDispatch::Embedded(controller) => {
                controller
                    .kick_group_member(&network_id, &target_peer, reason, true)
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                self.bootstrap().await
            }
            RuntimeDispatch::Inactive => {
                Err("引擎未启动，请先启动引擎后再执行移出并吊销操作".to_string())
            }
        }
    }

    pub async fn group_revoke_grant(
        &self,
        network_id: String,
        grant_id: String,
    ) -> Result<GuiBootstrapPayload, String> {
        match self.runtime_dispatch().await {
            RuntimeDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::GroupRevokeGrant {
                        network_id,
                        grant_id,
                    },
                )
                .await
                .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Ack { .. } => self.bootstrap().await,
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC作废邀请码响应".to_string()),
                }
            }
            RuntimeDispatch::Embedded(controller) => {
                controller
                    .revoke_group_grant(&network_id, &grant_id)
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                self.bootstrap().await
            }
            RuntimeDispatch::Inactive => {
                Err("引擎未启动，请先启动引擎后再作废邀请码".to_string())
            }
        }
    }

    pub async fn group_upgrade_ledger(
        &self,
        network_id: String,
    ) -> Result<GuiBootstrapPayload, String> {
        match self.runtime_dispatch().await {
            RuntimeDispatch::Attached(ipc_path) => {
                match call_daemon_ipc(
                    &ipc_path,
                    IpcRequest::GroupUpgradeLedger {
                        network_id,
                        save_to_disk: true,
                    },
                )
                .await
                .map_err(|e| format!("{e:#}"))?
                {
                    IpcResponse::Ack { .. } => self.bootstrap().await,
                    IpcResponse::Error { message } => Err(message),
                    _ => Err("非预期的IPC账本升级响应".to_string()),
                }
            }
            RuntimeDispatch::Embedded(controller) => {
                controller
                    .upgrade_group_to_ledger(&network_id, true)
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                self.bootstrap().await
            }
            RuntimeDispatch::Inactive => {
                Err("引擎未启动，请先启动引擎后再将网络组升级为签名账本托管".to_string())
            }
        }
    }
}

fn install_and_start_privileged_service(
    cli_bin: & std::path::Path,
    config_path: & std::path::Path,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let plist_xml =
            xlink_core::service::render_clean_macos_launch_daemon_plist(cli_bin, config_path);
        let tmp_plist = std::env::temp_dir().join("com.xlink.daemon.stage.plist");
        fs::write(&tmp_plist, plist_xml).map_err(|e| format!("写入临时plist失败: {e}"))?;

        let uid = unsafe { libc::getuid() };
        let user_agent = std::env::var("HOME")
            .ok()
            .map(|h| format!("{h}/Library/LaunchAgents/com.xlink.daemon.plist"))
            .unwrap_or_default();

        //若已配置同名用户态LaunchAgent，先卸载用户态Agent避免双进程抢端口
        if !user_agent.is_empty() && std::path::Path::new(&user_agent).exists() {
            let _ = std::process::Command::new("/bin/launchctl")
                .args(["bootout", &format!("gui/{uid}"), &user_agent])
                .status();
        }

        let shell_cmd = format!(
            "cp '{}' /Library/LaunchDaemons/com.xlink.daemon.plist && \
             chown root:wheel /Library/LaunchDaemons/com.xlink.daemon.plist && \
             chmod 644 /Library/LaunchDaemons/com.xlink.daemon.plist && \
             launchctl bootout system /Library/LaunchDaemons/com.xlink.daemon.plist >/dev/null 2>&1 || true; \
             launchctl bootstrap system /Library/LaunchDaemons/com.xlink.daemon.plist && \
             launchctl kickstart -k system/com.xlink.daemon",
            tmp_plist.display().to_string().replace('\'', "'\\''")
        );
        let escaped_osa = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
        let out = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                &format!("do shell script \"{escaped_osa}\" with administrator privileges"),
            ])
            .output()
            .map_err(|e| format!("调用macOS授权弹窗失败: {e}"))?;
        let _ = fs::remove_file(&tmp_plist);
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("-128") || stderr.to_lowercase().contains("canceled") {
                return Err("已取消管理员授权".to_string());
            }
            return Err(format!("启动系统守护服务失败: {}", stderr.trim()));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let unit = render_service_config(ServicePlatform::Linux, cli_bin, config_path);
        let tmp_unit = std::env::temp_dir().join("xlink.stage.service");
        fs::write(&tmp_unit, unit).map_err(|e| format!("写入临时systemd配置失败: {e}"))?;
        let script = format!(
            "cp '{}' /etc/systemd/system/xlink.service && chmod 644 /etc/systemd/system/xlink.service && systemctl daemon-reload && systemctl enable --now xlink.service && systemctl restart xlink.service",
            tmp_unit.display()
        );
        let status = std::process::Command::new("pkexec")
            .args(["sh", "-c", &script])
            .status()
            .map_err(|e| format!("拉起pkexec提权失败: {e}"))?;
        let _ = fs::remove_file(&tmp_unit);
        if !status.success() {
            return Err("未完成管理员授权或systemd服务启动失败".to_string());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::{
            Shell::ShellExecuteW, WindowsAndMessaging::SW_HIDE,
        };
        let _ = cli_bin;
        let gui_exe = std::env::current_exe()
            .map_err(|e| format!("定位当前程序路径失败: {e}"))?;
        let user_id = resolve_windows_task_user_id();
        let xml_text = build_windows_elevated_task_xml(&user_id, &gui_exe, config_path);
        let tmp_xml = std::env::temp_dir().join("xlink-elevated-daemon.xml");
        fs::write(&tmp_xml, encode_utf16le_with_bom(&xml_text))
            .map_err(|e| format!("写入计划任务XML失败: {e}"))?;

        let to_wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        let verb = to_wide("runas");
        let file = to_wide("cmd.exe");
        let cmd_arg = format!(
            "/C schtasks.exe /Create /TN \"XlinkDaemon\" /XML \"{}\" /F && schtasks.exe /Run /TN \"XlinkDaemon\" & del /F /Q \"{}\" >nul 2>&1",
            tmp_xml.display(),
            tmp_xml.display()
        );
        let params = to_wide(&cmd_arg);
        let ret = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_HIDE,
            )
        };
        if (ret as isize) <= 32 {
            let _ = fs::remove_file(&tmp_xml);
            return Err("已取消Windows管理员UAC授权".to_string());
        }
        Ok(())
    }
}

#[cfg(windows)]
fn resolve_windows_task_user_id() -> String {
    let uname = std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string());
    if let Ok(dom) = std::env::var("USERDOMAIN")
        && !dom.trim().is_empty()
    {
        return format!("{}\\{}", dom.trim(), uname.trim());
    }
    uname
}

#[cfg(any(windows, test))]
fn encode_utf16le_with_bom(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + s.len() * 2);
    out.extend_from_slice(&[0xff, 0xfe]);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

#[cfg(any(windows, test))]
fn xml_escape_win(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(any(windows, test))]
fn xml_unescape_win(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(any(windows, test))]
fn extract_windows_task_command_path(task_xml: &str) -> Option<PathBuf> {
    let start = task_xml.find("<Command>")? + "<Command>".len();
    let end = task_xml[start..].find("</Command>")? + start;
    let raw = xml_unescape_win(task_xml[start..end].trim());
    let trimmed = raw.trim_matches('"').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

///生成Windows单次授权免UAC静默后台计划任务XML：
///1.开机登录自动以HighestAvailable权限静默拉起xlink-gui.exe --daemon(SUBSYSTEM:WINDOWS零黑框)
///2.支持日常双击普通权限xlink-gui.exe时通过schtasks /Run零UAC静默唤醒后台特权服务
///3.关闭电池限制与72小时超时强杀限制(PT0S)
#[cfg(any(windows, test))]
fn build_windows_elevated_task_xml(
    user_id: &str,
    gui_exe: &std::path::Path,
    config_path: &std::path::Path,
) -> String {
    let exe_str = gui_exe.display().to_string();
    let args_str = format!("--daemon --config \"{}\"", config_path.display());
    let work_dir = gui_exe
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let work_dir_tag = if work_dir.is_empty() {
        String::new()
    } else {
        format!(
            "\n      <WorkingDirectory>{}</WorkingDirectory>",
            xml_escape_win(&work_dir)
        )
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Xlink Elevated IPv6 Overlay Daemon</Description>
    <URI>\XlinkDaemon</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>{args}</Arguments>{wdir}
    </Exec>
  </Actions>
</Task>"#,
        user = xml_escape_win(user_id.trim()),
        cmd = xml_escape_win(&exe_str),
        args = xml_escape_win(&args_str),
        wdir = work_dir_tag,
    )
}

#[cfg(windows)]
fn is_windows_elevated_task_registered() -> bool {
    use std::os::windows::process::CommandExt;
    let Ok(out) = std::process::Command::new("schtasks.exe")
        .args(["/Query", "/TN", "XlinkDaemon", "/XML"])
        .creation_flags(0x0800_0000)
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let xml = String::from_utf8_lossy(&out.stdout);
    if let Some(cmd_path) = extract_windows_task_command_path(&xml) {
        return cmd_path.exists();
    }
    true
}

#[cfg(windows)]
fn start_windows_elevated_task_silent() -> bool {
    use std::os::windows::process::CommandExt;
    std::process::Command::new("schtasks.exe")
        .args(["/Run", "/TN", "XlinkDaemon"])
        .creation_flags(0x0800_0000)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn validate_full_config(cfg: &XlinkConfig) -> Result<(), String> {
    if cfg
        .security
        .token
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err("共享鉴权密钥PSK不能为空，请填写或点击随机生成".to_string());
    }
    let eff_nets = cfg.effective_networks();
    AclPolicy::from_config_sections(&cfg.security, &eff_nets)
        .map_err(|e| format!("安全策略配置有误: {e:#}"))?;
    for (nid, ncfg) in &eff_nets {
        if ncfg.name.trim().is_empty() {
            return Err(format!("Overlay网络组 [{nid}] 名称不能为空"));
        }
        if ncfg.enabled && cfg.effective_token_for_network(nid).is_none() {
            return Err(format!("Overlay网络组 [{nid}] 必须配置有效的PSK鉴权密钥"));
        }
        if let Some(ref sub) = ncfg.ula_subnet
            && !sub.trim().is_empty()
        {
            xlink_core::ingress::ula_dns::validate_ula_prefix_str(sub.trim())
                .map_err(|e| format!("网络组 [{nid}] ULA子网无效: {e:#}"))?;
        }
    }
    for (alias, pcfg) in &cfg.peers {
        if alias.trim().is_empty() {
            return Err("节点别名不能为空".to_string());
        }
        pcfg.to_endpoint_addr()
            .map_err(|e| format!("节点 [{alias}] 标识无效: {e:#}"))?;
        for f in &pcfg.forwards {
            PortMappingRule::from_str(f)
                .map_err(|e| format!("节点 [{alias}] 正向映射规则 '{f}' 无效: {e:#}"))?;
        }
        for r in &pcfg.reverse_forwards {
            PortMappingRule::from_str(r)
                .map_err(|e| format!("节点 [{alias}] 反向映射规则 '{r}' 无效: {e:#}"))?;
        }
    }
    Ok(())
}

async fn initialize_dual_mode_engine() -> EngineMode {
    if let Some(attached) = try_attach_or_wake_privileged_daemon().await {
        return attached;
    }

    let config_path = default_config_file();
    let cfg = match XlinkConfig::load_or_default(&config_path) {
        Ok(c) => {
            if !config_path.exists() {
                let _ = c.save(&config_path);
            }
            c
        }
        Err(e) => {
            return EngineMode::Stopped {
                config_path,
                config: XlinkConfig::default(),
                last_error: Some(format!("读取配置文件失败: {e:#}")),
                manual_stop: false,
            };
        }
    };

    boot_embedded_mode(config_path, cfg).await
}

async fn try_attach_or_wake_privileged_daemon() -> Option<EngineMode> {
    if let Some(attached) = try_attach_external_daemon().await {
        return Some(attached);
    }
    //Windows已注册过一次XlinkDaemon计划任务时，普通双击打开GUI直接通过schtasks /Run零UAC静默唤醒特权守护服务并接管
    #[cfg(windows)]
    {
        if is_windows_elevated_task_registered() && start_windows_elevated_task_silent() {
            for _ in 0..16 {
                tokio::time::sleep(std::time::Duration::from_millis(220)).await;
                if let Some(attached) = try_attach_external_daemon().await {
                    return Some(attached);
                }
            }
        }
    }
    None
}

async fn try_attach_external_daemon() -> Option<EngineMode> {
    let candidates = candidate_ipc_addr_files();
    let (ipc_path, _report, daemon_cfg_path, pid) = discover_running_daemon(&candidates).await?;
    if pid == std::process::id() {
        return None;
    }

    let fallback_cfg_path = daemon_cfg_path.unwrap_or_else(default_config_file);
    let cached_config = match call_daemon_ipc(&ipc_path, IpcRequest::GetConfig).await {
        Ok(IpcResponse::Config { config, .. }) => *config,
        _ => XlinkConfig::load_or_default(&fallback_cfg_path).unwrap_or_default(),
    };

    Some(EngineMode::Attached {
        ipc_path,
        daemon_pid: pid,
        config_path: fallback_cfg_path,
        cached_config,
    })
}

fn is_addr_in_use_error(err: &anyhow::Error) -> bool {
    let text = format!("{err:#}").to_ascii_lowercase();
    text.contains("address already in use")
        || text.contains("os error 48")
        || text.contains("os error 98")
        || text.contains("os error 10048")
        || text.contains("eaddrinuse")
}

async fn boot_embedded_mode(config_path: PathBuf, cfg: XlinkConfig) -> EngineMode {
    let ipc_path = default_ipc_addr_file();
    let ipc_listen = cfg.node.ipc_listen;
    match XlinkRuntime::start(cfg.clone()).await {
        Ok(rt) => {
            let (controller, _rx) = DaemonController::new(Arc::new(rt), Some(config_path.clone()));
            match start_ipc_server(controller.clone(), ipc_listen, ipc_path.clone()).await {
                Ok((_addr, ipc_task)) => EngineMode::Embedded {
                    controller,
                    ipc_path,
                    ipc_task,
                    config_path,
                },
                Err(e) => {
                    controller.shutdown_all().await;
                    EngineMode::Stopped {
                        config_path,
                        config: cfg,
                        last_error: Some(format!("绑定本地IPC控制通道失败: {e:#}")),
                        manual_stop: false,
                    }
                }
            }
        }
        Err(e) => {
            //守护服务(LaunchDaemon/Scheduled Task)冷启动时先绑定UDP端口，随后探测STUN约2~3秒才写出ipc.addr；
            //遇到端口已占用时主动轮询等待外部守护就绪并无缝接管，彻底消除双进程启动竞态报错
            if is_addr_in_use_error(&e) {
                for _ in 0..24 {
                    if let Some(attached) = try_attach_external_daemon().await {
                        return attached;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                let port = cfg.node.bind_port;
                return EngineMode::Stopped {
                    config_path,
                    config: cfg,
                    last_error: Some(format!(
                        "UDP监听端口{port}已被其他进程占用，请在「服务与设置」修改监听端口或点击「接管后台服务」"
                    )),
                    manual_stop: false,
                };
            }
            EngineMode::Stopped {
                config_path,
                config: cfg,
                last_error: Some(format!("启动内嵌引擎失败: {e:#}")),
                manual_stop: false,
            }
        }
    }
}

async fn build_bootstrap_payload(
    guard: &mut EngineMode,
    standalone_updater: &XlinkUpdater,
) -> Result<GuiBootstrapPayload, String> {
    let host_os = ServicePlatform::detect_current().as_str().to_string();
    let cli_binary_path = discover_cli_binary_path().display().to_string();
    let network_inventory = list_host_network_inventory();

    match guard {
        EngineMode::Attached {
            ipc_path,
            daemon_pid,
            config_path,
            cached_config,
        } => {
            if let Ok(IpcResponse::Config {
                config,
                config_path: remote_cp,
            }) = call_daemon_ipc(ipc_path, IpcRequest::GetConfig).await
            {
                *cached_config = *config;
                if let Some(rcp) = remote_cp {
                    *config_path = rcp;
                }
            }

            let status = match call_daemon_ipc(ipc_path, IpcRequest::Status).await {
                Ok(IpcResponse::Status { report, pid, .. }) => {
                    *daemon_pid = pid;
                    Some(*report)
                }
                _ => None,
            };

            let update = match call_daemon_ipc(ipc_path, IpcRequest::UpdateStatus).await {
                Ok(IpcResponse::Update { status: u }) => *u,
                _ => standalone_updater.snapshot().await,
            };
            let ver = status
                .as_ref()
                .map(|s| s.version.clone())
                .unwrap_or_else(|| XLINK_VERSION.to_string());

            Ok(GuiBootstrapPayload {
                version: ver,
                mode: "attached".to_string(),
                daemon_pid: Some(*daemon_pid),
                config_path: config_path.display().to_string(),
                cli_binary_path,
                host_os,
                network_inventory,
                config: cached_config.clone(),
                status,
                update,
                last_error: None,
            })
        }
        EngineMode::Embedded {
            controller,
            config_path,
            ..
        } => {
            let rt = controller.runtime().await;
            let cfg = controller.effective_config().await;
            let status = rt.status().await;
            let update = controller.updater().snapshot().await;
            Ok(GuiBootstrapPayload {
                version: status.version.clone(),
                mode: "embedded".to_string(),
                daemon_pid: Some(std::process::id()),
                config_path: config_path.display().to_string(),
                cli_binary_path,
                host_os,
                network_inventory,
                config: cfg,
                status: Some(status),
                update,
                last_error: None,
            })
        }
        EngineMode::Stopped {
            config_path,
            config,
            last_error,
            ..
        } => {
            standalone_updater.sync_update_config(config.update.clone());
            let update = standalone_updater.snapshot().await;
            Ok(GuiBootstrapPayload {
                version: XLINK_VERSION.to_string(),
                mode: "stopped".to_string(),
                daemon_pid: None,
                config_path: config_path.display().to_string(),
                cli_binary_path,
                host_os,
                network_inventory,
                config: config.clone(),
                status: None,
                update,
                last_error: last_error.clone(),
            })
        }
        EngineMode::Uninitialized => Err("状态未初始化".to_string()),
    }
}

fn discover_cli_binary_path() -> PathBuf {
    let bin_name = if cfg!(windows) { "xlink.exe" } else { "xlink" };
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.exists() {
            return sibling;
        }
    }
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let cand = dir.join(bin_name);
            if cand.exists() {
                return cand;
            }
        }
    }
    if cfg!(windows) {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            for sub in ["Xlink", r"Programs\Xlink"] {
                let cand = PathBuf::from(&local_app).join(sub).join("xlink.exe");
                if cand.exists() {
                    return cand;
                }
            }
        }
        PathBuf::from(r"C:\Program Files\Xlink\xlink.exe")
    } else {
        PathBuf::from("/usr/local/bin/xlink")
    }
}

// ---------------- Tauri Commands ----------------

#[tauri::command]
pub async fn gui_bootstrap(
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<GuiBootstrapPayload, String> {
    state.bootstrap().await
}

#[tauri::command]
pub async fn gui_poll_status(
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<GuiPollPayload, String> {
    state.poll_status().await
}

#[tauri::command]
pub async fn gui_start_embedded(
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<GuiBootstrapPayload, String> {
    state.start_embedded().await
}

#[tauri::command]
pub async fn gui_stop_engine(
    state: tauri::State<'_, Arc<GuiAppState>>,
    stop_external_daemon: bool,
) -> Result<GuiBootstrapPayload, String> {
    state.stop_engine(stop_external_daemon).await
}

#[tauri::command]
pub async fn gui_attach_daemon(
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<GuiBootstrapPayload, String> {
    state.probe_and_attach_daemon().await
}

#[tauri::command]
pub async fn gui_apply_config(
    state: tauri::State<'_, Arc<GuiAppState>>,
    config: XlinkConfig,
) -> Result<GuiBootstrapPayload, String> {
    state.apply_config(config).await
}

#[tauri::command]
pub fn gui_inspect_peer_input(input: String) -> Result<ParsedPeerInput, String> {
    inspect_peer_input(&input).map_err(|e| format!("{e:#}"))
}

#[tauri::command]
pub fn gui_validate_mapping(spec: String) -> Result<ValidatedMappingPayload, String> {
    let rule = PortMappingRule::from_str(&spec).map_err(|e| format!("{e:#}"))?;
    Ok(ValidatedMappingPayload {
        canonical: rule.to_string(),
        proto: rule.proto.to_string(),
        listen_addr: rule.listen_addr.to_string(),
        target_host: rule.target_host,
        target_port: rule.target_port,
    })
}

#[tauri::command]
pub fn gui_generate_token() -> String {
    generate_random_psk()
}

#[tauri::command]
pub async fn gui_run_ping(
    state: tauri::State<'_, Arc<GuiAppState>>,
    peer: String,
    count: u32,
) -> Result<PingResultPayload, String> {
    state.run_ping(peer, count).await
}

#[tauri::command]
pub async fn gui_run_bench(
    state: tauri::State<'_, Arc<GuiAppState>>,
    peer: String,
    duration_secs: u64,
    udp_mbps: u64,
) -> Result<BenchmarkReport, String> {
    state.run_bench(peer, duration_secs, udp_mbps).await
}

#[tauri::command]
pub async fn gui_run_doctor(
    state: tauri::State<'_, Arc<GuiAppState>>,
    peer: Option<String>,
) -> Result<NetworkDoctorReport, String> {
    state.run_doctor(peer).await
}

#[tauri::command]
pub async fn gui_export_snapshot(
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<String, String> {
    state.export_snapshot().await
}

#[tauri::command]
pub fn gui_render_service(input: ServiceRenderInput) -> Result<String, String> {
    let plat = ServicePlatform::from_str(&input.platform).map_err(|e| format!("{e:#}"))?;
    Ok(render_service_config(
        plat,
        std::path::Path::new(input.binary_path.trim()),
        std::path::Path::new(input.config_path.trim()),
    ))
}

#[tauri::command]
pub async fn gui_update_status(
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<UpdateStatus, String> {
    state.update_status().await
}

#[tauri::command]
pub async fn gui_update_check(
    state: tauri::State<'_, Arc<GuiAppState>>,
    input: Option<UpdateCheckInput>,
) -> Result<UpdateStatus, String> {
    state.update_check(input.unwrap_or_default()).await
}

#[tauri::command]
pub async fn gui_update_apply(
    state: tauri::State<'_, Arc<GuiAppState>>,
    target_version: Option<String>,
) -> Result<UpdateStatus, String> {
    state.update_apply(target_version).await
}

#[tauri::command]
pub async fn gui_update_gh_login(
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<UpdateStatus, String> {
    state.update_gh_login().await
}

#[tauri::command]
pub async fn gui_update_gh_login_cancel(
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<UpdateStatus, String> {
    state.update_gh_login_cancel().await
}

#[tauri::command]
pub fn gui_open_external_url(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://") {
        return Err("仅允许打开 https:// 外部链接".to_string());
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", trimmed])
            .creation_flags(0x0800_0000)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub fn gui_generate_ula_subnet() -> String {
    let mut b = [0u8; 7];
    rand::rng().fill(&mut b);
    format!(
        "fd{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}::/64",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6]
    )
}

#[tauri::command]
pub fn gui_inspect_network_invite(invite: String) -> Result<NetworkInvitePreview, String> {
    let parsed = ParsedNetworkInvite::decode(&invite).map_err(|e| format!("{e:#}"))?;
    match parsed {
        ParsedNetworkInvite::Psk(inv) => {
            let has_token = inv.token.as_ref().is_some_and(|t| !t.trim().is_empty());
            if !has_token {
                return Err(
                    "拒绝导入无PSK密钥的邀请凭证，请在源节点配置PSK密钥后重新导出邀请码".to_string(),
                );
            }
            let boot = XlinkTicket::decode(&inv.bootstrap_ticket).map_err(|e| format!("{e:#}"))?;
            Ok(NetworkInvitePreview {
                network_id: inv.network_id,
                network_name: inv.network_name,
                bootstrap_alias: inv.bootstrap_alias,
                bootstrap_short_id: boot.id.fmt_short().to_string(),
                bootstrap_count: 1,
                has_token,
                governance: "psk".to_string(),
                bound_peer_id: None,
                expires_at_unix: 0,
            })
        }
        ParsedNetworkInvite::Ledger(inv) => {
            let boot = XlinkTicket::decode(&inv.bootstrap_ticket).map_err(|e| format!("{e:#}"))?;
            let boot_cnt = inv.all_bootstrap_peers().len();
            Ok(NetworkInvitePreview {
                network_id: inv.network_id,
                network_name: inv.network_name,
                bootstrap_alias: inv.bootstrap_alias,
                bootstrap_short_id: boot.id.fmt_short().to_string(),
                bootstrap_count: boot_cnt,
                has_token: true,
                governance: "ledger".to_string(),
                bound_peer_id: inv.join_grant.bound_peer_id.map(|id| id.to_string()),
                expires_at_unix: inv.join_grant.expires_at_unix,
            })
        }
    }
}

#[tauri::command]
pub async fn gui_export_network_invite(
    state: tauri::State<'_, Arc<GuiAppState>>,
    network_id: String,
    bound_peer: Option<String>,
    assigned_alias: Option<String>,
    ttl_secs: Option<u64>,
) -> Result<String, String> {
    state
        .export_network_invite(network_id, bound_peer, assigned_alias, ttl_secs)
        .await
}

#[tauri::command]
pub async fn gui_join_network_invite(
    state: tauri::State<'_, Arc<GuiAppState>>,
    invite: String,
) -> Result<GuiBootstrapPayload, String> {
    state.join_network_invite(invite).await
}

#[tauri::command]
pub async fn gui_group_set_role(
    state: tauri::State<'_, Arc<GuiAppState>>,
    network_id: String,
    target_peer: String,
    alias: Option<String>,
    role: String,
) -> Result<GuiBootstrapPayload, String> {
    state
        .group_set_role(network_id, target_peer, alias, role)
        .await
}

#[tauri::command]
pub async fn gui_group_kick_member(
    state: tauri::State<'_, Arc<GuiAppState>>,
    network_id: String,
    target_peer: String,
    reason: Option<String>,
) -> Result<GuiBootstrapPayload, String> {
    state
        .group_kick_member(network_id, target_peer, reason)
        .await
}

#[tauri::command]
pub async fn gui_group_revoke_grant(
    state: tauri::State<'_, Arc<GuiAppState>>,
    network_id: String,
    grant_id: String,
) -> Result<GuiBootstrapPayload, String> {
    state.group_revoke_grant(network_id, grant_id).await
}

#[tauri::command]
pub async fn gui_group_upgrade_ledger(
    state: tauri::State<'_, Arc<GuiAppState>>,
    network_id: String,
) -> Result<GuiBootstrapPayload, String> {
    state.group_upgrade_ledger(network_id).await
}

#[tauri::command]
pub async fn gui_elevate_native_daemon(
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<GuiBootstrapPayload, String> {
    state.elevate_native_daemon().await
}

#[tauri::command]
pub fn gui_window_control(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<GuiAppState>>,
    action: String,
) -> Result<bool, String> {
    match action.trim() {
        "minimize" => {
            window.minimize().map_err(|e| format!("最小化窗口失败: {e}"))?;
            Ok(false)
        }
        "toggle_maximize" => {
            let maximized = window
                .is_maximized()
                .map_err(|e| format!("查询窗口最大化状态失败: {e}"))?;
            if maximized {
                window
                    .unmaximize()
                    .map_err(|e| format!("还原窗口尺寸失败: {e}"))?;
                Ok(false)
            } else {
                window
                    .maximize()
                    .map_err(|e| format!("最大化窗口失败: {e}"))?;
                Ok(true)
            }
        }
        "is_maximized" => window
            .is_maximized()
            .map_err(|e| format!("查询窗口最大化状态失败: {e}")),
        "close" => {
            if !state.should_allow_exit() {
                window
                    .hide()
                    .map_err(|e| format!("隐藏窗口至系统托盘失败: {e}"))?;
            } else {
                window.close().map_err(|e| format!("关闭窗口失败: {e}"))?;
            }
            Ok(false)
        }
        other => Err(format!("不支持的窗口控制动作: {other}")),
    }
}

#[tauri::command]
pub async fn gui_quit_app(
    app: tauri::AppHandle,
    state: tauri::State<'_, Arc<GuiAppState>>,
) -> Result<(), String> {
    state.mark_allow_exit();
    state.cleanup_on_exit().await;
    app.exit(0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xlink_core::config::{OverlayInviteTicket, PeerConfig};

    #[test]
    fn windows_scheduled_task_xml_escapes_user_install_dir_and_extracts_command() {
        let gui_exe = PathBuf::from(r"C:\Users\Alice & Bob\AppData\Local\Xlink\xlink-gui.exe");
        let cfg_path = PathBuf::from(r"C:\Users\Alice & Bob\.xlink\xlink.toml");
        let xml = build_windows_elevated_task_xml(r"HOME-PC\Alice & Bob", &gui_exe, &cfg_path);

        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("--daemon --config &quot;C:\\Users\\Alice &amp; Bob\\.xlink\\xlink.toml&quot;"));
        assert_eq!(
            extract_windows_task_command_path(&xml),
            Some(gui_exe)
        );

        let utf16 = encode_utf16le_with_bom(&xml);
        assert_eq!(&utf16[..2], &[0xff, 0xfe]);
        assert_eq!(utf16.len() % 2, 0);
    }

    #[test]
    fn validate_config_and_invite_reject_keyless_open_networks() {
        let mut cfg = XlinkConfig::default();
        assert!(validate_full_config(&cfg).is_ok());

        cfg.security.token = None;
        assert!(validate_full_config(&cfg).is_err());

        cfg.security.token = Some("   ".to_string());
        assert!(validate_full_config(&cfg).is_err());

        let tmp_key = std::env::temp_dir().join(format!("xlink-gui-inv-test-{}.key", std::process::id()));
        let sk = xlink_core::config::load_or_create_secret_key(&tmp_key).unwrap();
        let _ = fs::remove_file(&tmp_key);
        let addr = PeerConfig {
            id: Some(sk.public().to_string()),
            ..Default::default()
        }
        .to_endpoint_addr()
        .unwrap();
        let boot = XlinkTicket::from_endpoint_addr(&addr).encode().unwrap();
        let keyless_invite = OverlayInviteTicket {
            network_id: "default".to_string(),
            network_name: "默认Overlay网络".to_string(),
            ula_subnet: None,
            token: None,
            bootstrap_alias: "node-a".to_string(),
            bootstrap_ticket: boot.clone(),
        }
        .encode()
        .unwrap();
        assert!(gui_inspect_network_invite(keyless_invite).is_err());

        let valid_invite = OverlayInviteTicket {
            network_id: "default".to_string(),
            network_name: "默认Overlay网络".to_string(),
            ula_subnet: None,
            token: Some(generate_random_psk()),
            bootstrap_alias: "node-a".to_string(),
            bootstrap_ticket: boot,
        }
        .encode()
        .unwrap();
        let preview = gui_inspect_network_invite(valid_invite).unwrap();
        assert!(preview.has_token);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn update_check_never_blocks_concurrent_update_status_or_poll_in_embedded_and_attached_modes() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        use std::time::{Duration, Instant};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use xlink_core::config::RelayStrategy;

        let tmp_dir = std::env::temp_dir().join(format!(
            "xlink-gui-upd-lock-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let slow_mode = Arc::new(AtomicBool::new(true));
        let slow_flag = slow_mode.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let is_slow = slow_flag.load(AtomicOrdering::Acquire);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    if is_slow {
                        tokio::time::sleep(Duration::from_millis(550)).await;
                    }
                    let asset_name = match (std::env::consts::OS, std::env::consts::ARCH) {
                        ("macos", "aarch64") => "xlink-macos-arm64.tar.gz",
                        ("macos", _) => "xlink-macos-x64.tar.gz",
                        ("windows", _) => "xlink-windows-x64-portable.zip",
                        _ => "xlink-linux-x64.tar.gz",
                    };
                    let body = serde_json::json!([
                        {
                            "tag_name": "v9.9.9",
                            "name": "Xlink v9.9.9",
                            "body": "- 零阻塞更新交互验证",
                            "draft": false,
                            "prerelease": false,
                            "published_at": "2027-01-01T11:00:00Z",
                            "html_url": "https://github.com/Xy718/xlink/releases/tag/v9.9.9",
                            "assets": [
                                {
                                    "id": 1,
                                    "name": asset_name,
                                    "url": format!("http://{srv_addr}/assets/1"),
                                    "browser_download_url": format!("http://{srv_addr}/dl/{asset_name}"),
                                    "size": 1024
                                }
                            ]
                        }
                    ])
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut cfg = XlinkConfig::default();
        cfg.node.name = Some("gui-lock-test".to_string());
        cfg.node.key_file = Some(tmp_dir.join("node.key"));
        cfg.node.bind_port = 0;
        cfg.node.loopback_only = true;
        cfg.node.enable_dht = false;
        cfg.node.enable_pkarr_https = false;
        cfg.node.auto_connect = false;
        cfg.node.relay_mode = RelayStrategy::Disabled;
        cfg.socks5 = None;
        cfg.update.auto_check = false;

        let cfg_path = tmp_dir.join("xlink.toml");
        cfg.save(&cfg_path).unwrap();
        let ipc_path = tmp_dir.join("ipc.addr");

        let rt = Arc::new(XlinkRuntime::start(cfg.clone()).await.unwrap());
        let (controller, _shutdown_rx) = DaemonController::new(rt, Some(cfg_path.clone()));
        controller.updater().configure_for_test(
            format!("http://{srv_addr}"),
            tmp_dir.join("install"),
            "0.1.0",
        );
        let (_ipc_addr, ipc_task) =
            start_ipc_server(controller.clone(), None, ipc_path.clone())
                .await
                .unwrap();

        //1.验证Embedded内嵌引擎模式下慢速update_check不阻塞update_status与poll_status
        let embedded_state = Arc::new(GuiAppState {
            engine: Mutex::new(EngineMode::Embedded {
                controller: controller.clone(),
                ipc_path: ipc_path.clone(),
                ipc_task: tokio::spawn(async {}),
                config_path: cfg_path.clone(),
            }),
            standalone_updater: XlinkUpdater::new(cfg.update.clone()),
            allow_exit: Arc::new(AtomicBool::new(false)),
        });

        let s_chk = embedded_state.clone();
        let chk_handle = tokio::spawn(async move {
            s_chk.update_check(UpdateCheckInput::default()).await.unwrap()
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let t0 = Instant::now();
        let live_upd = embedded_state.update_status().await.unwrap();
        let status_elapsed = t0.elapsed();
        assert_eq!(live_upd.phase, "checking", "前端轮询必须立即观测到checking阶段");
        assert!(
            status_elapsed < Duration::from_millis(200),
            "update_status不得被update_check全局锁阻塞: {status_elapsed:?}"
        );

        let t1 = Instant::now();
        let live_poll = embedded_state.poll_status().await.unwrap();
        let poll_elapsed = t1.elapsed();
        assert_eq!(live_poll.mode, "embedded");
        assert!(
            poll_elapsed < Duration::from_millis(200),
            "poll_status不得被update_check全局锁阻塞: {poll_elapsed:?}"
        );

        let finished_embedded = chk_handle.await.unwrap();
        assert!(finished_embedded.has_update);
        assert_eq!(finished_embedded.latest_version, "9.9.9");

        //2.验证Attached后台服务IPC接管模式下慢速update_check同样不阻塞并发update_status
        let attached_state = Arc::new(GuiAppState {
            engine: Mutex::new(EngineMode::Attached {
                ipc_path: ipc_path.clone(),
                daemon_pid: std::process::id(),
                config_path: cfg_path.clone(),
                cached_config: cfg.clone(),
            }),
            standalone_updater: XlinkUpdater::new(cfg.update.clone()),
            allow_exit: Arc::new(AtomicBool::new(false)),
        });

        let a_chk = attached_state.clone();
        let achk_handle = tokio::spawn(async move {
            a_chk.update_check(UpdateCheckInput::default()).await.unwrap()
        });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let t2 = Instant::now();
        let attached_upd = attached_state.update_status().await.unwrap();
        let attached_elapsed = t2.elapsed();
        assert_eq!(attached_upd.phase, "checking");
        assert!(
            attached_elapsed < Duration::from_millis(200),
            "Attached模式update_status不得被update_check阻塞: {attached_elapsed:?}"
        );

        let finished_attached = achk_handle.await.unwrap();
        assert_eq!(finished_attached.latest_version, "9.9.9");

        ipc_task.abort();
        srv_task.abort();
        controller.shutdown_all().await;
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
