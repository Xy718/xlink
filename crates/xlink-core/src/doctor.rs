use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{
    XlinkRuntime,
    config::RelayStrategy,
    stun::{NatKind, resolve_clean_ipv4},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheckItem {
    pub id: String,
    pub title: String,
    pub status: String,
    pub detail: String,
    pub action_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerProbeResult {
    pub alias: String,
    pub peer_id: String,
    pub reachable: bool,
    pub path_kind: String,
    pub selected_addr: Option<String>,
    pub rtt_ms: Option<f64>,
    pub datagram_mtu: Option<usize>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDoctorReport {
    pub generated_at_ms: u64,
    pub os_platform: String,
    pub checks: Vec<DoctorCheckItem>,
    pub peer_probes: Vec<PeerProbeResult>,
}

/// Runs live local NIC, VPN bypass, clean DNS, NAT reachability, and peer P2P probes
/// to troubleshoot cross-network connectivity (e.g. Home Windows <-> Office Mac mini).
pub async fn run_network_doctor(
    runtime: &XlinkRuntime,
    target_peer: Option<&str>,
) -> NetworkDoctorReport {
    let generated_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let mut checks = Vec::new();
    let nic = runtime.pool.physical_nic_snapshot();
    let nat = runtime.pool.nat_profile().clone();
    let cfg = runtime.config();

    // 1. Physical NIC & VPN Isolation check
    match (&nic.interface_name, nic.ipv4, nic.ipv6) {
        (Some(if_name), v4, v6) if v4.is_some() || v6.is_some() => {
            let skipped_desc = if nic.skipped_virtual_interfaces.is_empty() {
                "未检测到干扰虚拟网卡".to_string()
            } else {
                format!(
                    "已自动绕过{}个虚拟接口: {}",
                    nic.skipped_virtual_interfaces.len(),
                    nic.skipped_virtual_interfaces.join(", ")
                )
            };
            checks.push(DoctorCheckItem {
                id: "physical_nic".to_string(),
                title: "物理网卡与代理隔离".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "已绑定物理接口 {if_name}，IPv4 {}，全局IPv6 {}，{skipped_desc}",
                    v4.map(|ip| ip.to_string()).unwrap_or_else(|| "无".to_string()),
                    v6.map(|ip| ip.to_string()).unwrap_or_else(|| "无".to_string())
                ),
                action_hint: None,
            });
        }
        _ if cfg.node.loopback_only => {
            checks.push(DoctorCheckItem {
                id: "physical_nic".to_string(),
                title: "物理网卡与代理隔离".to_string(),
                status: "warn".to_string(),
                detail: "当前处于loopback_only本地回环模式，无法跨公网连接其他设备".to_string(),
                action_hint: Some("关闭loopback_only后再进行跨网联调".to_string()),
            });
        }
        _ => {
            checks.push(DoctorCheckItem {
                id: "physical_nic".to_string(),
                title: "物理网卡与代理隔离".to_string(),
                status: "warn".to_string(),
                detail: "未识别到独立物理网卡IP，已退回系统默认通配绑定".to_string(),
                action_hint: Some("可在设置中手动指定实际联网的物理网卡名称".to_string()),
            });
        }
    }

    // 2. Clean Direct DNS verification (immune to Clash/Surge Fake-IP 198.18.0.0/15)
    if let Some(v4) = nic.ipv4 {
        match resolve_clean_ipv4("stun.chat.bilibili.com", v4, nic.interface_name.as_deref()).await {
            Ok(resolved_ip) => {
                checks.push(DoctorCheckItem {
                    id: "clean_dns".to_string(),
                    title: "纯净直连DNS解析".to_string(),
                    status: "ok".to_string(),
                    detail: format!(
                        "物理网卡直查公共DNS返回真实IP {resolved_ip}，未受Fake-IP污染"
                    ),
                    action_hint: None,
                });
            }
            Err(err) => {
                checks.push(DoctorCheckItem {
                    id: "clean_dns".to_string(),
                    title: "纯净直连DNS解析".to_string(),
                    status: "warn".to_string(),
                    detail: format!("物理网卡UDP 53直查失败: {err:#}"),
                    action_hint: Some(
                        "企业防火墙可能拦截了外部UDP 53端口，节点仍可通过Pkarr HTTPS 443或xlk1凭证寻址"
                            .to_string(),
                    ),
                });
            }
        }
    }

    // 3. NAT Traversal & IPv6 Reachability Matrix
    let has_v6 = nic.ipv6.is_some();
    let relay_mode = cfg.node.relay_mode;
    let ext_v4_label = nat
        .external_v4
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "未探测".to_string());
    match (has_v6, nat.nat_kind, relay_mode) {
        (true, _, _) => {
            checks.push(DoctorCheckItem {
                id: "nat_matrix".to_string(),
                title: "NAT穿透与公网可达性".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "具备全局单播IPv6且IPv4为{}，外网映射 {}，双端具备IPv6时可稳定零中继直连",
                    nat.nat_kind, ext_v4_label
                ),
                action_hint: None,
            });
        }
        (false, NatKind::OpenOrPublic | NatKind::ConeNat | NatKind::SingleStunReflexive, _) => {
            let hint = if relay_mode == RelayStrategy::Disabled {
                Some(
                    "无IPv6纯零中继模式下，建议在两端互相添加对方节点以触发双向并发UDP打洞，或开启公共中继辅助信令握手"
                        .to_string(),
                )
            } else {
                None
            };
            checks.push(DoctorCheckItem {
                id: "nat_matrix".to_string(),
                title: "NAT穿透与公网可达性".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "IPv4检测为{}，外网映射 {}，支持UDP打洞直连",
                    nat.nat_kind, ext_v4_label
                ),
                action_hint: hint,
            });
        }
        (false, NatKind::SymmetricNat, RelayStrategy::Disabled) => {
            checks.push(DoctorCheckItem {
                id: "nat_matrix".to_string(),
                title: "NAT穿透与公网可达性".to_string(),
                status: "warn".to_string(),
                detail: "当前网络为对称型NAT4，映射端口随目标变化且无全局IPv6，当前中继策略为关闭".to_string(),
                action_hint: Some(
                    "若对端同样无IPv6或同为对称型NAT4，建议将中继策略切换为“公共中继”或配置“自定义中继”兜底"
                        .to_string(),
                ),
            });
        }
        (false, NatKind::SymmetricNat, _) => {
            checks.push(DoctorCheckItem {
                id: "nat_matrix".to_string(),
                title: "NAT穿透与公网可达性".to_string(),
                status: "ok".to_string(),
                detail: "当前网络为对称型NAT4，已启用中继信令，支持与锥型NAT对端或顺序步长NAT4对端自动多端口穿透直连，并在双端严格随机NAT4时自动平滑回退中继".to_string(),
                action_hint: None,
            });
        }
        (false, NatKind::UdpBlockedOrUnknown, _) => {
            checks.push(DoctorCheckItem {
                id: "nat_matrix".to_string(),
                title: "NAT穿透与公网可达性".to_string(),
                status: if cfg.node.loopback_only { "warn" } else { "error" }.to_string(),
                detail: "STUN UDP外联探测未收到响应，可能被系统防火墙或企业网策略阻断".to_string(),
                action_hint: Some(
                    "Windows端请确认Windows Defender防火墙已放行xlink进程UDP出站与入站；企业网封禁UDP时请启用中继策略"
                        .to_string(),
                ),
            });
        }
    }

    // 4. Local Ingress Gateway & Pure-IPv6 ULA Native Domain Status
    let ingress_detail = match (runtime.socks5_addr, runtime.bound_forwards.len()) {
        (Some(s5), n) => format!("透明网关已监听 {s5}，支持*.xlink路由，活跃端口映射{n}条"),
        (None, n) => format!("未开启SOCKS5网关，活跃端口映射{n}条"),
    };
    checks.push(DoctorCheckItem {
        id: "local_ingress".to_string(),
        title: "本地接入网关与映射".to_string(),
        status: "ok".to_string(),
        detail: ingress_detail,
        action_hint: None,
    });

    if runtime.virtual_dns_status.enabled {
        let vd = &runtime.virtual_dns_status;
        if vd.active {
            checks.push(DoctorCheckItem {
                id: "virtual_dns_ula".to_string(),
                title: "*.xlink纯IPv6原生域名直通".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "虚拟接口 {} 已就绪，RFC 4193子网 {}，本地DNS {}，零IPv4路由占用，已映射{}个节点域名",
                    vd.interface_name.as_deref().unwrap_or("tun"),
                    vd.ula_subnet.as_deref().unwrap_or("-"),
                    vd.dns_listen.as_deref().unwrap_or("-"),
                    vd.peer_mappings.len()
                ),
                action_hint: None,
            });
        } else {
            checks.push(DoctorCheckItem {
                id: "virtual_dns_ula".to_string(),
                title: "*.xlink纯IPv6原生域名直通".to_string(),
                status: "warn".to_string(),
                detail: vd
                    .error
                    .clone()
                    .unwrap_or_else(|| "虚拟网卡尚未激活".to_string()),
                action_hint: Some(if vd.privilege_required {
                    "请在设置页点击“授权启用系统级守护服务”或以管理员权限启动xlink up以创建纯IPv6虚拟网卡"
                        .to_string()
                } else {
                    "检查系统虚拟网卡驱动后重试，Windows端需确保同目录存在wintun.dll".to_string()
                }),
            });
        }
    }

    // 5. Active Peer Connectivity Probes
    let targets: Vec<(String, String)> = if let Some(p) = target_peer.filter(|s| !s.trim().is_empty())
    {
        vec![(p.trim().to_string(), p.trim().to_string())]
    } else {
        runtime
            .pool
            .configured_peers()
            .into_iter()
            .map(|(alias, id)| (alias.clone(), id.to_string()))
            .collect()
    };

    let mut peer_probes = Vec::new();
    for (alias, query_key) in targets {
        let probe = probe_single_peer(runtime, &alias, &query_key).await;
        peer_probes.push(probe);
    }

    NetworkDoctorReport {
        generated_at_ms,
        os_platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        checks,
        peer_probes,
    }
}

async fn probe_single_peer(
    runtime: &XlinkRuntime,
    alias: &str,
    target: &str,
) -> PeerProbeResult {
    let peer_id = match runtime.pool.resolve_or_register_peer(target) {
        Ok(id) => id,
        Err(e) => {
            return PeerProbeResult {
                alias: alias.to_string(),
                peer_id: target.to_string(),
                reachable: false,
                path_kind: "INVALID".to_string(),
                selected_addr: None,
                rtt_ms: None,
                datagram_mtu: None,
                error: Some(format!("{e:#}")),
            };
        }
    };

    let connect_res =
        tokio::time::timeout(Duration::from_secs(7), runtime.pool.get_or_connect(peer_id)).await;
    let mut mux = match connect_res {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => {
            return PeerProbeResult {
                alias: alias.to_string(),
                peer_id: peer_id.to_string(),
                reachable: false,
                path_kind: "UNREACHABLE".to_string(),
                selected_addr: None,
                rtt_ms: None,
                datagram_mtu: None,
                error: Some(format!("{e:#}")),
            };
        }
        Err(_) => {
            return PeerProbeResult {
                alias: alias.to_string(),
                peer_id: peer_id.to_string(),
                reachable: false,
                path_kind: "TIMEOUT".to_string(),
                selected_addr: None,
                rtt_ms: None,
                datagram_mtu: None,
                error: Some(
                    "QUIC握手7秒超时：请确认对端在线、Windows/macOS防火墙放行UDP，或尝试使用对端最新的xlk1凭证及开启公共中继辅助打洞"
                        .to_string(),
                ),
            };
        }
    };

    //若刚建立中继连接且后台自适应NAT穿透正在并发执行，等待最多2.6秒以展示升级后的真实物理直连状态
    if mux.is_relay_path() {
        let wait_deadline = tokio::time::Instant::now() + Duration::from_millis(2600);
        while tokio::time::Instant::now() < wait_deadline {
            if let Ok(latest) = runtime.pool.get_or_connect(peer_id).await
                && latest.is_direct_path()
            {
                mux = latest;
                break;
            }
            if !runtime.pool.is_punch_in_flight(peer_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }

    let (path_kind, selected_addr, path_rtt, datagram_mtu) = mux.inspect_path_summary();
    let tok = runtime.pool.outbound_token_for_peer(peer_id);
    match tokio::time::timeout(Duration::from_secs(4), mux.ping(tok.as_deref())).await
    {
        Ok(Ok(app_rtt)) => PeerProbeResult {
            alias: alias.to_string(),
            peer_id: peer_id.to_string(),
            reachable: true,
            path_kind,
            selected_addr,
            rtt_ms: Some(app_rtt.as_secs_f64() * 1000.0),
            datagram_mtu,
            error: None,
        },
        Ok(Err(auth_or_stream_err)) => PeerProbeResult {
            alias: alias.to_string(),
            peer_id: peer_id.to_string(),
            reachable: false,
            path_kind,
            selected_addr,
            rtt_ms: path_rtt,
            datagram_mtu,
            error: Some(format!(
                "底层QUIC已连通，但应用层鉴权失败，请核对两端token与allow_peers白名单: {auth_or_stream_err:#}"
            )),
        },
        Err(_) => PeerProbeResult {
            alias: alias.to_string(),
            peer_id: peer_id.to_string(),
            reachable: false,
            path_kind,
            selected_addr,
            rtt_ms: path_rtt,
            datagram_mtu,
            error: Some("底层QUIC已建立但应用层Ping响应超时".to_string()),
        },
    }
}

/// Exports a complete redacted JSON snapshot for cross-network troubleshooting.
pub async fn export_diagnostic_snapshot(
    runtime: &XlinkRuntime,
    mode_label: &str,
    doctor: Option<&NetworkDoctorReport>,
) -> serde_json::Value {
    let status = runtime.status().await;
    serde_json::json!({
        "xlink_version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "runtime_mode": mode_label,
        "config_redacted": runtime.config().redacted(),
        "status": status,
        "doctor": doctor,
    })
}
