pub mod clean_dns;
pub mod config;
pub mod doctor;
pub mod endpoint;
pub mod ingress;
pub mod ipc;
pub mod ledger;
pub mod nat_punch;
pub mod net_bypass;
pub mod pool;
pub mod protocol;
pub mod service;
pub mod stun;
pub mod updater;

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    str::FromStr,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use anyhow::{Context, Result};
use iroh::{EndpointAddr, EndpointId, RelayUrl};
use tokio::{sync::Notify, task::JoinHandle};

use crate::{
    config::{
        AclPolicy, OverlayNetworkConfig, PeerRouter, PortMappingRule, RelayStrategy, XlinkConfig,
        default_state_dir, load_or_create_secret_key,
    },
    endpoint::bind_xlink_endpoint,
    ingress::{
        forward::{spawn_forward_listener, spawn_reverse_tcp_forward},
        socks5::spawn_hybrid_socks5_gateway,
        tun_device::{is_privilege_error, open_platform_ipv6_tun},
        ula_dns::{SystemDnsRegistrationGuard, UlaPlan, spawn_ula_dns_server_dynamic},
        ula_tun::spawn_ula_tun_engine,
    },
    net_bypass::{PhysicalInterfaceProfile, spawn_roaming_watcher},
    pool::{NodeStatusReport, PeerPool, VirtualDnsStatus},
};

struct VirtualDnsResources {
    _reg_guard: Option<SystemDnsRegistrationGuard>,
    tasks: Vec<JoinHandle<()>>,
}

pub(crate) struct PreparedTopologyModels {
    pub node_name: String,
    pub effective_nets: BTreeMap<String, OverlayNetworkConfig>,
    pub resolved_peers: BTreeMap<String, EndpointAddr>,
    pub ula_plan: Arc<UlaPlan>,
    pub acl: AclPolicy,
    pub router: Arc<PeerRouter>,
    pub outbound_token: Option<String>,
}

/// High-level running instance of an `xlink` peer node (embeddable in CLI, tests, or Tauri GUI).
pub struct XlinkRuntime {
    pub pool: Arc<PeerPool>,
    pub socks5_addr: Option<SocketAddr>,
    pub virtual_dns_status: VirtualDnsStatus,
    pub bound_forwards: Vec<(String, SocketAddr)>,
    config: XlinkConfig,
    roam_rebind_notify: Arc<Notify>,
    virtual_dns_res: StdMutex<Option<VirtualDnsResources>>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl XlinkRuntime {
    ///在停止现有运行态之前预先校验新配置的拓扑、ULA网段、路由规则、端口映射语法与自定义中继URL
    pub(crate) fn prepare_topology_models(
        local_id: EndpointId,
        cfg: &XlinkConfig,
    ) -> Result<PreparedTopologyModels> {
        if cfg.node.relay_mode == RelayStrategy::Custom {
            let url_str = cfg
                .node
                .relay_url
                .as_deref()
                .context("relay_mode='custom' requires `relay_url` to be configured")?;
            let _: RelayUrl = url_str
                .parse()
                .with_context(|| format!("Invalid custom relay_url '{url_str}'"))?;
        }

        let node_name = cfg
            .node
            .name
            .clone()
            .unwrap_or_else(|| format!("xlink-{}", local_id.fmt_short()));

        let effective_nets = cfg.effective_networks();
        let mut resolved_peers = BTreeMap::new();
        for (alias, pcfg) in &cfg.peers {
            let net_id = pcfg.effective_network_id();
            if effective_nets.get(&net_id).is_some_and(|n| !n.enabled) {
                continue;
            }
            resolved_peers.insert(alias.clone(), pcfg.to_endpoint_addr()?);
            for f_spec in &pcfg.forwards {
                let _ = PortMappingRule::from_str(f_spec)?;
            }
            for r_spec in &pcfg.reverse_forwards {
                let _ = PortMappingRule::from_str(r_spec)?;
            }
        }

        let ula_plan = Arc::new(UlaPlan::build_multi_network(
            local_id,
            &node_name,
            cfg.virtual_dns.ula_prefix.as_deref(),
            &effective_nets,
            &resolved_peers,
            &cfg.peers,
        )?);

        let acl = AclPolicy::from_config_sections(&cfg.security, &effective_nets)?;
        let router = Arc::new(PeerRouter::build(
            &resolved_peers,
            &cfg.peers,
            cfg.socks5
                .as_ref()
                .and_then(|s| s.default_peer.as_deref()),
        )?);
        let outbound_token = cfg
            .security
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        Ok(PreparedTopologyModels {
            node_name,
            effective_nets,
            resolved_peers,
            ula_plan,
            acl,
            router,
            outbound_token,
        })
    }

    /// Boots a complete `xlink` peer daemon from `XlinkConfig`.
    pub async fn start(cfg: XlinkConfig) -> Result<Self> {
        let key_path = cfg
            .node
            .key_file
            .clone()
            .unwrap_or_else(|| default_state_dir().join("node.key"));
        let secret_key = load_or_create_secret_key(&key_path)?;
        //绑定底层套接字前先校验配置语法，避免端口重绑中途因静态规则错误半途退出
        let _precheck = Self::prepare_topology_models(secret_key.public(), &cfg)?;

        let state_dir = cfg.state_dir();
        let bound = bind_xlink_endpoint(secret_key.clone(), &cfg.node).await?;
        let initial_nic = bound.physical_nic.clone();
        let models = Self::prepare_topology_models(bound.endpoint.id(), &cfg)?;

        let pool = PeerPool::new_with_governance(
            models.node_name.clone(),
            secret_key,
            state_dir,
            cfg.virtual_dns.ula_prefix.clone(),
            bound,
            models.acl.clone(),
            models.outbound_token.clone(),
            models.effective_nets.clone(),
            &cfg.peers,
            models.resolved_peers.clone(),
            models.ula_plan.clone(),
        );

        match Self::boot_around_pool(cfg, pool.clone(), models, initial_nic).await {
            Ok(rt) => Ok(rt),
            Err(err) => {
                pool.shutdown().await;
                Err(err)
            }
        }
    }

    ///围绕既有存活的`Arc<PeerPool>`启动或重建外围接入网关、虚拟DNS网卡、端口转发与网卡漫游监听
    pub(crate) async fn boot_around_pool(
        cfg: XlinkConfig,
        pool: Arc<PeerPool>,
        models: PreparedTopologyModels,
        initial_nic: PhysicalInterfaceProfile,
    ) -> Result<Self> {
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();
        let roam_rebind_notify = Arc::new(Notify::new());

        if !cfg.node.loopback_only && cfg.node.bypass_vpn {
            let bound_nic = initial_nic.clone();
            let (mut roam_rx, roam_task) =
                spawn_roaming_watcher(cfg.node.bind_interface.clone(), initial_nic);
            tasks.push(roam_task);
            let pool_roam = pool.clone();
            let rebind_signal = roam_rebind_notify.clone();
            tasks.push(tokio::spawn(async move {
                while roam_rx.changed().await.is_ok() {
                    let next = roam_rx.borrow().clone();
                    pool_roam.update_physical_nic_snapshot(next.clone());
                    let has_usable_ip = next.ipv4.is_some() || next.ipv6.is_some();
                    if !has_usable_ip {
                        continue;
                    }
                    if next.interface_name != bound_nic.interface_name
                        || next.ipv4 != bound_nic.ipv4
                        || next.ipv6 != bound_nic.ipv6
                    {
                        rebind_signal.notify_one();
                    } else {
                        pool_roam.endpoint().network_change().await;
                    }
                }
            }));
        }

        if !cfg.node.loopback_only && cfg.node.auto_connect {
            let pool_auto = pool.clone();
            tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let mut ticker = tokio::time::interval(Duration::from_secs(12));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticker.tick().await;
                    let peers = pool_auto.configured_peers();
                    for (_alias, peer_id) in peers {
                        if !pool_auto.is_peer_connected(peer_id).await {
                            let p = pool_auto.clone();
                            tokio::spawn(async move {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(8),
                                    p.get_or_connect(peer_id),
                                )
                                .await;
                            });
                        } else if let Ok(mux) = pool_auto.get_or_connect(peer_id).await {
                            pool_auto.spawn_background_mesh_sync(peer_id, mux);
                        }
                    }
                }
            }));
        }

        let mut socks5_addr = None;
        if let Some(s5) = &cfg.socks5 {
            match spawn_hybrid_socks5_gateway(s5.listen, pool.clone(), models.router).await {
                Ok((actual, handle)) => {
                    socks5_addr = Some(actual);
                    pool.record_event(
                        "info",
                        "network",
                        format!("本地透明网关已监听 {actual} (支持SOCKS5/HTTP及*.xlink路由)"),
                    );
                    tasks.push(handle);
                }
                Err(err) => {
                    abort_and_await_handles(&mut tasks).await;
                    return Err(err);
                }
            }
        }

        let (virtual_dns_status, mut virtual_dns_res) =
            setup_virtual_dns_subsystem(&cfg, models.ula_plan, &pool).await;

        let mut bound_forwards = Vec::new();
        for (alias, pcfg) in &cfg.peers {
            let Some(resolved) = models.resolved_peers.get(alias) else {
                continue;
            };
            let peer_id = resolved.id;
            for f_spec in &pcfg.forwards {
                let rule = match PortMappingRule::from_str(f_spec) {
                    Ok(r) => r,
                    Err(err) => {
                        teardown_virtual_dns_resources(&mut virtual_dns_res).await;
                        abort_and_await_handles(&mut tasks).await;
                        return Err(err);
                    }
                };
                match spawn_forward_listener(pool.clone(), peer_id, rule.clone()).await {
                    Ok((actual, handle)) => {
                        let desc = format!(
                            "-L {}://{} -> [{}] {}:{}",
                            rule.proto, actual, alias, rule.target_host, rule.target_port
                        );
                        bound_forwards.push((desc, actual));
                        tasks.push(handle);
                    }
                    Err(err) => {
                        teardown_virtual_dns_resources(&mut virtual_dns_res).await;
                        abort_and_await_handles(&mut tasks).await;
                        return Err(err);
                    }
                }
            }
            for r_spec in &pcfg.reverse_forwards {
                let rule = match PortMappingRule::from_str(r_spec) {
                    Ok(r) => r,
                    Err(err) => {
                        teardown_virtual_dns_resources(&mut virtual_dns_res).await;
                        abort_and_await_handles(&mut tasks).await;
                        return Err(err);
                    }
                };
                let desc = format!(
                    "-R [{}] {}://{} -> {}:{}",
                    alias, rule.proto, rule.listen_addr, rule.target_host, rule.target_port
                );
                bound_forwards.push((desc, rule.listen_addr));
                tasks.push(spawn_reverse_tcp_forward(pool.clone(), peer_id, rule));
            }
        }

        Ok(Self {
            pool,
            socks5_addr,
            virtual_dns_status,
            bound_forwards,
            config: cfg,
            roam_rebind_notify,
            virtual_dns_res: StdMutex::new(virtual_dns_res),
            tasks: StdMutex::new(tasks),
        })
    }

    pub fn config(&self) -> &XlinkConfig {
        &self.config
    }

    pub fn with_updated_update_section(&self, update: crate::config::UpdateSection) -> XlinkConfig {
        let mut next = self.config.clone();
        next.update = update;
        next
    }

    pub fn roam_rebind_notify(&self) -> Arc<Notify> {
        self.roam_rebind_notify.clone()
    }

    pub async fn status(&self) -> NodeStatusReport {
        let forwards = self.bound_forwards.iter().map(|(d, _)| d.clone()).collect();
        self.pool
            .collect_status(self.socks5_addr, self.virtual_dns_status.clone(), forwards)
            .await
    }

    ///仅卸载外围接入网关、端口转发、虚拟网卡与后台巡检协程，保留底层QUIC套接字与已连通P2P直连隧道
    pub async fn abort_outer_ingress_only(&self) {
        let mut vd_res = self
            .virtual_dns_res
            .lock()
            .expect("mutex poisoned")
            .take();
        teardown_virtual_dns_resources(&mut vd_res).await;

        let mut outer_tasks = std::mem::take(&mut *self.tasks.lock().expect("mutex poisoned"));
        abort_and_await_handles(&mut outer_tasks).await;
    }

    pub async fn abort_all(&self) {
        self.abort_outer_ingress_only().await;
        self.pool.shutdown().await;
    }

    pub async fn shutdown(self) {
        self.abort_all().await;
    }
}

async fn abort_and_await_handles(handles: &mut Vec<JoinHandle<()>>) {
    let drained = std::mem::take(handles);
    for h in &drained {
        h.abort();
    }
    for h in drained {
        let _ = h.await;
    }
}

async fn teardown_virtual_dns_resources(res_slot: &mut Option<VirtualDnsResources>) {
    if let Some(mut res) = res_slot.take() {
        abort_and_await_handles(&mut res.tasks).await;
        drop(res);
    }
}

async fn setup_virtual_dns_subsystem(
    cfg: &XlinkConfig,
    plan: Arc<UlaPlan>,
    pool: &Arc<PeerPool>,
) -> (VirtualDnsStatus, Option<VirtualDnsResources>) {
    if !cfg.virtual_dns.enabled {
        if !cfg.node.loopback_only {
            SystemDnsRegistrationGuard::cleanup_stale_best_effort();
        }
        return (VirtualDnsStatus::default(), None);
    }

    let mappings = pool.ula_plan().peer_mappings_report();
    let pool_for_dns = pool.clone();
    let (actual_dns_addr, mut vd_tasks) = match spawn_ula_dns_server_dynamic(
        cfg.virtual_dns.dns_listen,
        &plan.subnet_cidr,
        Arc::new(move || pool_for_dns.ula_plan()),
    )
    .await
    {
            Ok(res) => res,
            Err(e) => {
                let msg = format!("{e:#}");
                pool.record_event("error", "ula_dns", format!("启动本地.xlink DNS失败: {msg}"));
                return (
                    VirtualDnsStatus {
                        enabled: true,
                        local_ula: Some(plan.local_ula.to_string()),
                        ula_subnet: Some(plan.subnet_cidr.clone()),
                        peer_mappings: mappings,
                        error: Some(msg),
                        ..Default::default()
                    },
                    None,
                );
            }
        };

    match open_platform_ipv6_tun(&plan) {
        Ok(tun_chan) => {
            let ifname = tun_chan.interface_name.clone();
            let (reg_guard, resolver_ok, hosts_ok) = if cfg.node.loopback_only {
                (
                    SystemDnsRegistrationGuard::install(actual_dns_addr, &plan, false, false).0,
                    false,
                    false,
                )
            } else {
                SystemDnsRegistrationGuard::install(
                    actual_dns_addr,
                    &plan,
                    cfg.virtual_dns.sync_hosts,
                    cfg.virtual_dns.install_system_resolver,
                )
            };

            let tun_task = spawn_ula_tun_engine(tun_chan, plan.clone(), pool.clone());
            vd_tasks.push(tun_task);

            pool.record_event(
                "info",
                "ula_dns",
                format!(
                    "已启用*.xlink纯IPv6原生直通: 接口={} 子网={} DNS={} (零IPv4网段占用)",
                    ifname, plan.subnet_cidr, actual_dns_addr
                ),
            );

            (
                VirtualDnsStatus {
                    enabled: true,
                    active: true,
                    privilege_required: false,
                    interface_name: Some(ifname),
                    local_ula: Some(plan.local_ula.to_string()),
                    ula_subnet: Some(plan.subnet_cidr.clone()),
                    dns_listen: Some(actual_dns_addr.to_string()),
                    system_resolver_installed: resolver_ok,
                    hosts_synced: hosts_ok,
                    peer_mappings: mappings,
                    error: None,
                },
                Some(VirtualDnsResources {
                    _reg_guard: Some(reg_guard),
                    tasks: vd_tasks,
                }),
            )
        }
        Err(err) => {
            let priv_needed = is_privilege_error(&err);
            let msg = format!("{err:#}");
            pool.record_event(
                "warn",
                "ula_dns",
                if priv_needed {
                    format!(
                        "*.xlink原生域名直通待管理员授权({msg})，本地DNS已就绪于 {actual_dns_addr}，当前仍可走网关访问"
                    )
                } else {
                    format!("*.xlink虚拟网卡启动失败: {msg}")
                },
            );

            (
                VirtualDnsStatus {
                    enabled: true,
                    active: false,
                    privilege_required: priv_needed,
                    interface_name: None,
                    local_ula: Some(plan.local_ula.to_string()),
                    ula_subnet: Some(plan.subnet_cidr.clone()),
                    dns_listen: Some(actual_dns_addr.to_string()),
                    system_resolver_installed: false,
                    hosts_synced: false,
                    peer_mappings: mappings,
                    error: Some(msg),
                },
                Some(VirtualDnsResources {
                    _reg_guard: None,
                    tasks: vd_tasks,
                }),
            )
        }
    }
}
