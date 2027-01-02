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
    config::{
        OverlayNetworkConfig, PeerConfig, XlinkConfig, XlinkTicket, generate_random_psk,
        normalize_network_id,
    },
    doctor::{NetworkDoctorReport, export_diagnostic_snapshot, run_network_doctor},
    ledger::{
        GroupLedgerStore, GroupRole, NetworkGovernanceMode, ParsedNetworkInvite, current_unix_secs,
    },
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
    GroupExportInvite {
        network_id: String,
        #[serde(default)]
        bound_peer: Option<String>,
        #[serde(default)]
        assigned_alias: Option<String>,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    GroupJoinInvite {
        invite: String,
        #[serde(default)]
        alias_override: Option<String>,
        #[serde(default = "default_ipc_save")]
        save_to_disk: bool,
    },
    GroupSetRole {
        network_id: String,
        target_peer: String,
        #[serde(default)]
        alias: Option<String>,
        role: String,
    },
    GroupKickMember {
        network_id: String,
        target_peer: String,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default = "default_ipc_save")]
        save_to_disk: bool,
    },
    GroupRevokeGrant {
        network_id: String,
        grant_id: String,
    },
    GroupUpgradeLedger {
        network_id: String,
        #[serde(default = "default_ipc_save")]
        save_to_disk: bool,
    },
    Shutdown,
}

fn default_ipc_save() -> bool {
    true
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
    Invite {
        invite: String,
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
    runtime: Option<Arc<XlinkRuntime>>,
    fallback_config: XlinkConfig,
    config_path: Option<PathBuf>,
    update_override: Option<crate::config::UpdateSection>,
}

impl DaemonController {
    pub fn new(
        runtime: Arc<XlinkRuntime>,
        config_path: Option<PathBuf>,
    ) -> (Arc<Self>, watch::Receiver<bool>) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let initial_cfg = runtime.config().clone();
        let updater = XlinkUpdater::new(initial_cfg.update.clone());
        let shutdown_for_upd = shutdown_tx.clone();
        updater.set_shutdown_hook(Arc::new(move || {
            let _ = shutdown_for_upd.send(true);
        }));
        updater.spawn_auto_check_loop(shutdown_rx.clone());

        let ctrl = Arc::new(Self {
            inner: RwLock::new(ManagedDaemonState {
                runtime: Some(runtime),
                fallback_config: initial_cfg,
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
        let mut base = guard
            .runtime
            .as_ref()
            .map(|rt| rt.config().clone())
            .unwrap_or_else(|| guard.fallback_config.clone());
        if let Some(ref u) = guard.update_override {
            base.update = u.clone();
        }
        base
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
        let mut cfg = guard
            .runtime
            .as_ref()
            .map(|rt| rt.config().clone())
            .unwrap_or_else(|| guard.fallback_config.clone());
        if let Some(ref u) = guard.update_override {
            cfg.update = u.clone();
        }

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
        guard.fallback_config.update = cfg.update.clone();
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
                let Some(notify) = controller
                    .try_runtime()
                    .await
                    .map(|rt| rt.roam_rebind_notify())
                else {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_millis(500)) => continue,
                    }
                };
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = notify.notified() => {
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

    async fn try_runtime(&self) -> Option<Arc<XlinkRuntime>> {
        self.inner.read().await.runtime.clone()
    }

    pub async fn runtime(&self) -> Arc<XlinkRuntime> {
        if let Some(rt) = self.inner.read().await.runtime.clone() {
            return rt;
        }
        let mut guard = self.inner.write().await;
        if let Some(rt) = guard.runtime.clone() {
            return rt;
        }
        let standby = boot_standby_loopback_runtime(&guard.fallback_config).await;
        guard.runtime = Some(standby.clone());
        standby
    }

    pub async fn config_path(&self) -> Option<PathBuf> {
        self.inner.read().await.config_path.clone()
    }

    pub async fn apply_config(&self, next_cfg: XlinkConfig, save_to_disk: bool) -> Result<()> {
        let mut guard = self.inner.write().await;
        let prev_cfg = guard
            .runtime
            .as_ref()
            .map(|rt| rt.config().clone())
            .unwrap_or_else(|| guard.fallback_config.clone());

        //1.无损快速路径:底层QUIC监听与STUN/DHT/Relay策略未变时，复用存活PeerPool原地更新拓扑与外围端口
        if let Some(existing_rt) = guard.runtime.as_ref()
            && prev_cfg.node.same_transport_binding(&next_cfg.node)
        {
            let local_id = existing_rt.pool.node_id();
            let next_models = XlinkRuntime::prepare_topology_models(local_id, &next_cfg)?;
            let prev_models = XlinkRuntime::prepare_topology_models(local_id, &prev_cfg)?;

            let old_rt = guard.runtime.take().expect("checked Some");
            let pool = old_rt.pool.clone();
            let current_nic = pool.physical_nic_snapshot();
            old_rt.abort_outer_ingress_only().await;
            drop(old_rt);

            pool.set_default_ula_prefix(next_cfg.virtual_dns.ula_prefix.clone());
            pool.reconfigure_topology(
                next_models.node_name.clone(),
                next_models.acl.clone(),
                next_models.outbound_token.clone(),
                next_models.effective_nets.clone(),
                &next_cfg.peers,
                next_models.resolved_peers.clone(),
                next_models.ula_plan.clone(),
            )
            .await;

            match XlinkRuntime::boot_around_pool(
                next_cfg.clone(),
                pool.clone(),
                next_models,
                current_nic.clone(),
            )
            .await
            {
                Ok(fresh) => {
                    if save_to_disk && let Some(ref path) = guard.config_path {
                        if let Err(save_err) = next_cfg.save(path) {
                            //磁盘落盘失败时回滚内存运行态，确保磁盘与内存一致
                            fresh.abort_outer_ingress_only().await;
                            drop(fresh);
                            pool.reconfigure_topology(
                                prev_models.node_name.clone(),
                                prev_models.acl.clone(),
                                prev_models.outbound_token.clone(),
                                prev_models.effective_nets.clone(),
                                &prev_cfg.peers,
                                prev_models.resolved_peers.clone(),
                                prev_models.ula_plan.clone(),
                            )
                            .await;
                            if let Ok(restored) = XlinkRuntime::boot_around_pool(
                                prev_cfg.clone(),
                                pool,
                                prev_models,
                                current_nic,
                            )
                            .await
                            {
                                guard.runtime = Some(Arc::new(restored));
                            }
                            return Err(save_err);
                        }
                    }
                    self.updater.sync_update_config(next_cfg.update.clone());
                    guard.update_override = None;
                    guard.fallback_config = next_cfg;
                    fresh.pool.record_event(
                        "info",
                        "config",
                        "配置已原地无损热更新，既有P2P直连隧道保持不断线",
                    );
                    guard.runtime = Some(Arc::new(fresh));
                    return Ok(());
                }
                Err(bind_err) => {
                    //新端口映射或网关端口冲突时立即回滚至旧接入规则，保持既有P2P隧道与网关不断服
                    pool.reconfigure_topology(
                        prev_models.node_name.clone(),
                        prev_models.acl.clone(),
                        prev_models.outbound_token.clone(),
                        prev_models.effective_nets.clone(),
                        &prev_cfg.peers,
                        prev_models.resolved_peers.clone(),
                        prev_models.ula_plan.clone(),
                    )
                    .await;
                    let recovered = match XlinkRuntime::boot_around_pool(
                        prev_cfg.clone(),
                        pool,
                        prev_models,
                        current_nic,
                    )
                    .await
                    {
                        Ok(rt) => Arc::new(rt),
                        Err(_) => boot_standby_loopback_runtime(&prev_cfg).await,
                    };
                    guard.runtime = Some(recovered);
                    return Err(bind_err);
                }
            }
        }

        //2.全量端点重绑路径:在关闭并彻底析构旧XlinkRuntime释放UDP端口后绑定新端点，失败自动回滚
        if let Some(existing_rt) = guard.runtime.as_ref() {
            let _ = XlinkRuntime::prepare_topology_models(existing_rt.pool.node_id(), &next_cfg)?;
        }
        let prior_events = guard
            .runtime
            .as_ref()
            .map(|rt| rt.pool.recent_events())
            .unwrap_or_default();

        teardown_and_wait_socket_release(&mut guard.runtime).await;

        match XlinkRuntime::start(next_cfg.clone()).await {
            Ok(fresh) => {
                if save_to_disk && let Some(ref path) = guard.config_path {
                    if let Err(save_err) = next_cfg.save(path) {
                        fresh.abort_all().await;
                        drop(fresh);
                        let recovered = recover_or_standby_runtime(&prev_cfg, &prior_events).await;
                        guard.runtime = Some(recovered);
                        return Err(save_err);
                    }
                }
                self.updater.sync_update_config(next_cfg.update.clone());
                guard.update_override = None;
                guard.fallback_config = next_cfg;
                fresh.pool.restore_events(&prior_events);
                fresh
                    .pool
                    .record_event("info", "config", "底层QUIC端点与网络配置已完成热重绑");
                guard.runtime = Some(Arc::new(fresh));
                Ok(())
            }
            Err(start_err) => {
                let recovered = recover_or_standby_runtime(&prev_cfg, &prior_events).await;
                guard.runtime = Some(recovered);
                Err(start_err)
            }
        }
    }

    /// Rebinds the QUIC endpoint and STUN NAT mapping onto the newly active physical NIC IP.
    pub async fn rebind_for_network_roam(&self) -> Result<()> {
        let mut guard = self.inner.write().await;
        let mut cfg = guard
            .runtime
            .as_ref()
            .map(|rt| rt.config().clone())
            .unwrap_or_else(|| guard.fallback_config.clone());
        if let Some(ref u) = guard.update_override {
            cfg.update = u.clone();
        }
        let prior_events = guard
            .runtime
            .as_ref()
            .map(|rt| rt.pool.recent_events())
            .unwrap_or_default();

        tracing::info!("Rebinding xlink QUIC endpoint after physical NIC / IP roaming change");
        teardown_and_wait_socket_release(&mut guard.runtime).await;

        match XlinkRuntime::start(cfg.clone()).await {
            Ok(fresh) => {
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
                guard.fallback_config = cfg;
                guard.runtime = Some(Arc::new(fresh));
                Ok(())
            }
            Err(err) => {
                let recovered = recover_or_standby_runtime(&cfg, &prior_events).await;
                guard.runtime = Some(recovered);
                Err(err)
            }
        }
    }

    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn shutdown_all(&self) {
        self.request_shutdown();
        let mut guard = self.inner.write().await;
        teardown_and_wait_socket_release(&mut guard.runtime).await;
    }

    pub async fn export_group_invite(
        &self,
        network_id: &str,
        bound_peer: Option<String>,
        assigned_alias: Option<String>,
        ttl_secs: Option<u64>,
    ) -> Result<String> {
        let cfg = self.effective_config().await;
        let rt = self.runtime().await;
        rt.pool.export_group_invite(
            &cfg,
            network_id,
            bound_peer.as_deref(),
            assigned_alias,
            ttl_secs,
        )
    }

    pub async fn join_group_invite(
        &self,
        invite_raw: &str,
        alias_override: Option<String>,
        save_to_disk: bool,
    ) -> Result<String> {
        let mut cfg = self.effective_config().await;
        let local_id = self.runtime().await.pool.node_id();
        let summary =
            apply_network_invite_to_config(&mut cfg, local_id, invite_raw, alias_override)?;
        self.apply_config(cfg, save_to_disk).await?;
        Ok(summary)
    }

    pub async fn set_group_member_role(
        &self,
        network_id: &str,
        target_peer: &str,
        alias: Option<String>,
        role: GroupRole,
    ) -> Result<String> {
        let rt = self.runtime().await;
        let st = rt
            .pool
            .set_group_member_role(network_id, target_peer, alias, role)?;
        Ok(format!(
            "已更新网络组 [{}] 角色表，当前账本序号 #{}",
            st.network_id, st.max_lamport_seq
        ))
    }

    pub async fn kick_group_member(
        &self,
        network_id: &str,
        target_peer: &str,
        reason: Option<String>,
        save_to_disk: bool,
    ) -> Result<String> {
        let nid = normalize_network_id(network_id);
        let rt = self.runtime().await;
        let kicked_id = rt.pool.kick_group_member(&nid, target_peer, reason)?;

        let mut cfg = self.effective_config().await;
        let before_len = cfg.peers.len();
        cfg.peers.retain(|_, pcfg| {
            if pcfg.effective_network_id() != nid {
                return true;
            }
            pcfg.to_endpoint_addr()
                .ok()
                .is_none_or(|addr| addr.id != kicked_id)
        });
        if cfg.peers.len() != before_len {
            self.apply_config(cfg, save_to_disk).await?;
        }
        Ok(format!(
            "已从网络组 [{}] 移出并吊销节点 {}",
            nid,
            kicked_id.fmt_short()
        ))
    }

    pub async fn revoke_group_grant(&self, network_id: &str, grant_id: &str) -> Result<String> {
        let rt = self.runtime().await;
        rt.pool.revoke_group_grant(network_id, grant_id)?;
        Ok(format!("已作废邀请码 {grant_id}"))
    }

    pub async fn upgrade_group_to_ledger(
        &self,
        network_id: &str,
        save_to_disk: bool,
    ) -> Result<String> {
        let nid = normalize_network_id(network_id);
        let mut cfg = self.effective_config().await;
        let eff_nets = cfg.effective_networks();
        let existing = eff_nets
            .get(&nid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("未找到网络组 '{nid}'"))?;
        if existing.governance == NetworkGovernanceMode::Ledger {
            return Ok(format!("网络组 [{nid}] 已处于群主签名账本托管模式"));
        }

        let explicit_tok = cfg
            .effective_token_for_network(&nid)
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(generate_random_psk);

        let rt = self.runtime().await;
        let g_hash =
            rt.pool
                .upgrade_group_to_ledger(&nid, &existing.name, existing.ula_subnet.clone())?;

        cfg.networks.insert(
            nid.clone(),
            OverlayNetworkConfig {
                name: existing.name.clone(),
                ula_subnet: existing.ula_subnet,
                token: Some(explicit_tok),
                enabled: existing.enabled,
                governance: NetworkGovernanceMode::Ledger,
                genesis_hash: Some(g_hash),
            },
        );
        self.apply_config(cfg, save_to_disk).await?;
        let rt_after = self.runtime().await;
        rt_after.pool.sync_all_connected_peers().await;
        Ok(format!("已将网络组 [{nid}] 升级为群主签名账本托管"))
    }
}

///将xlknet2:(零服务器签名账本)或xlknet1:(PSK对等模式)邀请码校验并写入配置与本地账本目录
pub fn apply_network_invite_to_config(
    cfg: &mut XlinkConfig,
    local_peer_id: iroh::EndpointId,
    invite_raw: &str,
    alias_override: Option<String>,
) -> Result<String> {
    let parsed = ParsedNetworkInvite::decode(invite_raw)?;
    match parsed {
        ParsedNetworkInvite::Psk(inv) => {
            let boot_addr = XlinkTicket::decode(&inv.bootstrap_ticket)?.to_endpoint_addr()?;
            if boot_addr.id == local_peer_id {
                bail!("不能导入本机自己签发的网络组邀请码");
            }
            let nid = normalize_network_id(&inv.network_id);
            cfg.networks.insert(
                nid.clone(),
                OverlayNetworkConfig {
                    name: inv.network_name.clone(),
                    ula_subnet: inv.ula_subnet.clone(),
                    token: inv.token.clone(),
                    enabled: true,
                    governance: NetworkGovernanceMode::Psk,
                    genesis_hash: None,
                },
            );
            let peer_alias = resolve_unique_peer_alias(
                cfg,
                boot_addr.id,
                alias_override
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&inv.bootstrap_alias),
                &nid,
            );
            upsert_bootstrap_peer(cfg, &peer_alias, &inv.bootstrap_ticket, boot_addr.id, &nid);
            Ok(format!(
                "已加入PSK网络组 {} [{}]，引导节点 {}",
                inv.network_name, nid, peer_alias
            ))
        }
        ParsedNetworkInvite::Ledger(inv) => {
            let now = current_unix_secs();
            let nid = normalize_network_id(&inv.network_id);
            let store = GroupLedgerStore::from_invite_snapshot(
                inv.genesis.clone(),
                inv.gov_ops.clone(),
                local_peer_id,
                inv.join_grant.clone(),
                now,
            )?;
            let g_hash = store.genesis.genesis_hash();
            let state_dir = cfg.state_dir();
            store.save_to_dir(&state_dir)?;

            cfg.networks.insert(
                nid.clone(),
                OverlayNetworkConfig {
                    name: inv.network_name.clone(),
                    ula_subnet: inv.ula_subnet.clone(),
                    token: Some(inv.token.clone()),
                    enabled: true,
                    governance: NetworkGovernanceMode::Ledger,
                    genesis_hash: Some(g_hash),
                },
            );

            let boot_list = inv.all_bootstrap_peers();
            let mut added_aliases = Vec::new();
            for (idx, bp) in boot_list.iter().enumerate() {
                let Ok(decoded) = XlinkTicket::decode(&bp.ticket) else {
                    continue;
                };
                let Ok(addr) = decoded.to_endpoint_addr() else {
                    continue;
                };
                if addr.id == local_peer_id {
                    continue;
                }
                let desired_alias = if idx == 0 {
                    alias_override
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&bp.alias)
                } else {
                    bp.alias.as_str()
                };
                let peer_alias = resolve_unique_peer_alias(cfg, addr.id, desired_alias, &nid);
                upsert_bootstrap_peer(cfg, &peer_alias, &bp.ticket, addr.id, &nid);
                added_aliases.push(peer_alias);
            }

            if added_aliases.is_empty() {
                bail!("邀请码中不包含除本机以外的可用引导节点");
            }
            Ok(format!(
                "已凭签名通行证加入网络组 {} [{}]，已登记 {} 个引导节点",
                inv.network_name,
                nid,
                added_aliases.len()
            ))
        }
    }
}

fn resolve_unique_peer_alias(
    cfg: &XlinkConfig,
    peer_id: iroh::EndpointId,
    desired: &str,
    nid: &str,
) -> String {
    if let Some((existing_alias, _)) = cfg.peers.iter().find(|(_, p)| {
        p.to_endpoint_addr()
            .ok()
            .is_some_and(|a| a.id == peer_id)
    }) {
        return existing_alias.clone();
    }
    let base = normalize_network_id(desired);
    let candidate = if base.is_empty() {
        format!("peer-{}", peer_id.fmt_short())
    } else {
        base
    };
    if !cfg.peers.contains_key(&candidate) {
        return candidate;
    }
    format!("{candidate}-{nid}")
}

fn upsert_bootstrap_peer(
    cfg: &mut XlinkConfig,
    alias: &str,
    ticket: &str,
    peer_id: iroh::EndpointId,
    nid: &str,
) {
    let existing = cfg.peers.remove(alias);
    cfg.peers.insert(
        alias.to_string(),
        PeerConfig {
            id: Some(peer_id.to_string()),
            ticket: Some(ticket.to_string()),
            network: Some(nid.to_string()),
            direct_addrs: existing
                .as_ref()
                .map(|p| p.direct_addrs.clone())
                .unwrap_or_default(),
            relay_url: existing.as_ref().and_then(|p| p.relay_url.clone()),
            routes: existing
                .as_ref()
                .map(|p| p.routes.clone())
                .unwrap_or_default(),
            forwards: existing
                .as_ref()
                .map(|p| p.forwards.clone())
                .unwrap_or_default(),
            reverse_forwards: existing
                .as_ref()
                .map(|p| p.reverse_forwards.clone())
                .unwrap_or_default(),
        },
    );
}

///停止旧运行态、等待所有引用归零并向内核实测验证原固定UDP端口已可重新独占绑定
async fn teardown_and_wait_socket_release(slot: &mut Option<Arc<XlinkRuntime>>) {
    let Some(old_rt) = slot.take() else {
        return;
    };
    let prior_bound: Vec<SocketAddr> = old_rt.pool.endpoint().bound_sockets();
    let weak_rt = Arc::downgrade(&old_rt);
    let weak_pool = Arc::downgrade(&old_rt.pool);
    old_rt.abort_all().await;
    drop(old_rt);

    for _ in 0..200 {
        if weak_rt.strong_count() == 0 && weak_pool.strong_count() == 0 {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    for addr in prior_bound {
        if addr.port() == 0 {
            continue;
        }
        for _ in 0..150 {
            if let Ok(probe) = std::net::UdpSocket::bind(addr) {
                drop(probe);
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }
}

async fn recover_or_standby_runtime(
    fallback_cfg: &XlinkConfig,
    prior_events: &[crate::pool::DiagEvent],
) -> Arc<XlinkRuntime> {
    if let Ok(rt) = XlinkRuntime::start(fallback_cfg.clone()).await {
        rt.pool.restore_events(prior_events);
        return Arc::new(rt);
    }
    let standby = boot_standby_loopback_runtime(fallback_cfg).await;
    standby.pool.restore_events(prior_events);
    standby
}

async fn boot_standby_loopback_runtime(reference_cfg: &XlinkConfig) -> Arc<XlinkRuntime> {
    let mut safe_cfg = reference_cfg.clone();
    safe_cfg.node.loopback_only = true;
    safe_cfg.node.bind_port = 0;
    safe_cfg.node.bypass_vpn = false;
    safe_cfg.node.enable_dht = false;
    safe_cfg.node.enable_pkarr_https = false;
    safe_cfg.node.auto_connect = false;
    safe_cfg.node.relay_mode = crate::config::RelayStrategy::Disabled;
    safe_cfg.socks5 = None;
    safe_cfg.virtual_dns.enabled = false;
    safe_cfg.peers.clear();
    let rt = XlinkRuntime::start(safe_cfg)
        .await
        .expect("loopback ephemeral standby runtime must bind");
    Arc::new(rt)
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
        IpcRequest::GroupExportInvite {
            network_id,
            bound_peer,
            assigned_alias,
            ttl_secs,
        } => match controller
            .export_group_invite(&network_id, bound_peer, assigned_alias, ttl_secs)
            .await
        {
            Ok(invite) => IpcResponse::Invite { invite },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
        IpcRequest::GroupJoinInvite {
            invite,
            alias_override,
            save_to_disk,
        } => match controller
            .join_group_invite(&invite, alias_override, save_to_disk)
            .await
        {
            Ok(message) => IpcResponse::Ack { message },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
        IpcRequest::GroupSetRole {
            network_id,
            target_peer,
            alias,
            role,
        } => match GroupRole::parse_role(&role) {
            Ok(parsed_role) => match controller
                .set_group_member_role(&network_id, &target_peer, alias, parsed_role)
                .await
            {
                Ok(message) => IpcResponse::Ack { message },
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
        IpcRequest::GroupKickMember {
            network_id,
            target_peer,
            reason,
            save_to_disk,
        } => match controller
            .kick_group_member(&network_id, &target_peer, reason, save_to_disk)
            .await
        {
            Ok(message) => IpcResponse::Ack { message },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
        IpcRequest::GroupRevokeGrant {
            network_id,
            grant_id,
        } => match controller.revoke_group_grant(&network_id, &grant_id).await {
            Ok(message) => IpcResponse::Ack { message },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
        IpcRequest::GroupUpgradeLedger {
            network_id,
            save_to_disk,
        } => match controller
            .upgrade_group_to_ledger(&network_id, save_to_disk)
            .await
        {
            Ok(message) => IpcResponse::Ack { message },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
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
