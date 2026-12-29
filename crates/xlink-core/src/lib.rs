pub mod config;
pub mod doctor;
pub mod endpoint;
pub mod ingress;
pub mod ipc;
pub mod net_bypass;
pub mod pool;
pub mod protocol;
pub mod service;
pub mod stun;
pub mod updater;

use std::{collections::BTreeMap, net::SocketAddr, str::FromStr, sync::Arc, time::Duration};

use anyhow::Result;
use tokio::{sync::Notify, task::JoinHandle};

use crate::{
    config::{
        AclPolicy, PeerRouter, PortMappingRule, XlinkConfig, default_state_dir,
        load_or_create_secret_key,
    },
    endpoint::bind_xlink_endpoint,
    ingress::{
        forward::{spawn_forward_listener, spawn_reverse_tcp_forward},
        socks5::spawn_hybrid_socks5_gateway,
    },
    net_bypass::spawn_roaming_watcher,
    pool::{NodeStatusReport, PeerPool},
};

/// High-level running instance of an `xlink` peer node (embeddable in CLI, tests, or Tauri GUI).
pub struct XlinkRuntime {
    pub pool: Arc<PeerPool>,
    pub socks5_addr: Option<SocketAddr>,
    pub bound_forwards: Vec<(String, SocketAddr)>,
    config: XlinkConfig,
    roam_rebind_notify: Arc<Notify>,
    tasks: Vec<JoinHandle<()>>,
}

impl XlinkRuntime {
    /// Boots a complete `xlink` peer daemon from `XlinkConfig`.
    pub async fn start(cfg: XlinkConfig) -> Result<Self> {
        let key_path = cfg
            .node
            .key_file
            .clone()
            .unwrap_or_else(|| default_state_dir().join("node.key"));
        let secret_key = load_or_create_secret_key(&key_path)?;
        let node_name = cfg
            .node
            .name
            .clone()
            .unwrap_or_else(|| format!("xlink-{}", secret_key.public().fmt_short()));

        let bound = bind_xlink_endpoint(secret_key, &cfg.node).await?;
        let initial_nic = bound.physical_nic.clone();

        let mut resolved_peers = BTreeMap::new();
        for (alias, pcfg) in &cfg.peers {
            resolved_peers.insert(alias.clone(), pcfg.to_endpoint_addr()?);
        }

        let acl = AclPolicy::from_security_section(&cfg.security)?;
        let router = Arc::new(PeerRouter::build(
            &resolved_peers,
            &cfg.peers,
            cfg.socks5
                .as_ref()
                .and_then(|s| s.default_peer.as_deref()),
        )?);

        let pool = PeerPool::new(
            node_name,
            bound,
            acl,
            cfg.security.token.clone().filter(|s| !s.is_empty()),
            resolved_peers.clone(),
        );

        let mut tasks = Vec::new();
        let roam_rebind_notify = Arc::new(Notify::new());

        // Watch physical network roaming changes when VPN bypass is enabled.
        // Because UDP sockets are pinned directly to the active physical NIC IP to bypass host TUN
        // routes, an IP or adapter change (e.g. DHCP renewal or Wi-Fi -> Hotspot switch) requires
        // rebinding the endpoint socket rather than merely updating the display snapshot.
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
                        // Interface recovered back onto the same IP after sleep/wake: refresh STUN/QAD & QUIC paths
                        pool_roam.endpoint().network_change().await;
                    }
                }
            }));
        }

        // Background peer auto-connect & UDP NAT hole-punching keep-warm reconciler:
        // Periodically dials disconnected peers so mutual Cone NATs punch simultaneously without a relay
        // and router UDP NAT mapping tables never expire while idle.
        if !cfg.node.loopback_only && cfg.node.auto_connect && !resolved_peers.is_empty() {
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
                        }
                    }
                }
            }));
        }

        // Start local SOCKS5 / HTTP Connect transparent gateway if configured
        let mut socks5_addr = None;
        if let Some(s5) = &cfg.socks5 {
            let (actual, handle) =
                spawn_hybrid_socks5_gateway(s5.listen, pool.clone(), router).await?;
            socks5_addr = Some(actual);
            pool.record_event(
                "info",
                "network",
                format!("本地透明网关已监听 {actual} (支持SOCKS5/HTTP及*.xlink路由)"),
            );
            tasks.push(handle);
        }

        // Start static forward (-L) and reverse forward (-R) port mappings
        let mut bound_forwards = Vec::new();
        for (alias, pcfg) in &cfg.peers {
            let peer_id = resolved_peers[alias].id;
            for f_spec in &pcfg.forwards {
                let rule = PortMappingRule::from_str(f_spec)?;
                let (actual, handle) =
                    spawn_forward_listener(pool.clone(), peer_id, rule.clone()).await?;
                let desc = format!(
                    "-L {}://{} -> [{}] {}:{}",
                    rule.proto, actual, alias, rule.target_host, rule.target_port
                );
                bound_forwards.push((desc, actual));
                tasks.push(handle);
            }
            for r_spec in &pcfg.reverse_forwards {
                let rule = PortMappingRule::from_str(r_spec)?;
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
            bound_forwards,
            config: cfg,
            roam_rebind_notify,
            tasks,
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
        self.pool.collect_status(self.socks5_addr, forwards).await
    }

    pub async fn abort_all(&self) {
        for t in &self.tasks {
            t.abort();
        }
        self.pool.shutdown().await;
    }

    pub async fn shutdown(self) {
        self.abort_all().await;
    }
}
