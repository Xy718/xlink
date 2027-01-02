use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex as StdMutex, RwLock, Weak,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, SecretKey, TransportAddr,
    endpoint::{Connection, RecvStream, SendStream},
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, mpsc},
    task::JoinHandle,
};
use tracing::{debug, info, warn};

use crate::{
    config::{
        AclPolicy, DEFAULT_NETWORK_ID, OverlayInviteTicket, OverlayNetworkConfig, PeerConfig,
        VIRTUAL_DOMAIN_SUFFIX, XLINK_ALPN, XlinkConfig, XlinkTicket, compute_auth_proof,
        normalize_network_id,
    },
    endpoint::BoundXlinkEndpoint,
    ingress::ula_dns::{PeerDomainMapping, UlaPlan},
    ledger::{
        BootstrapPeerEntry, FoldedGovernanceState, GovAction, GroupLedgerStore, GroupRole,
        IssuedGrantBrief, NetworkGovernanceMode, OverlayLedgerInviteTicket, SignedJoinGrant,
        current_unix_secs,
    },
    nat_punch::{
        DirectLinkRegistry, PunchEnvironmentOverrides, run_initiator_coordinated_punch,
        run_responder_coordinated_punch,
    },
    net_bypass::{HIGH_BANDWIDTH_UDP_BUF_BYTES, PhysicalInterfaceProfile, bind_udp_on_physical_nic},
    protocol::{
        DatagramBenchStats, MeshMemberBrief, MeshSyncPayload, OpenRequest, OpenResponse,
        ResponseStatus, StreamCommand, StreamPriority, UdpReassembler, encode_udp_datagram_frames,
    },
    stun::NatProfile,
};

const COPY_BUF_SIZE: usize = 256 * 1024;
const UDP_CHANNEL_CAPACITY: usize = 4096;
const EVENT_RING_CAPACITY: usize = 200;

/// Structured runtime & cross-network diagnostic event stored in memory for CLI/GUI troubleshooting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagEvent {
    pub timestamp_ms: u64,
    pub level: String,
    pub category: String,
    pub message: String,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone, Default)]
pub struct DiagEventLog {
    inner: Arc<RwLock<VecDeque<DiagEvent>>>,
}

impl DiagEventLog {
    pub fn push(&self, level: &str, category: &str, message: impl Into<String>) {
        let mut guard = self.inner.write().expect("rwlock poisoned");
        if guard.len() >= EVENT_RING_CAPACITY {
            guard.pop_front();
        }
        guard.push_back(DiagEvent {
            timestamp_ms: now_unix_ms(),
            level: level.to_string(),
            category: category.to_string(),
            message: message.into(),
        });
    }

    pub fn snapshot(&self) -> Vec<DiagEvent> {
        self.inner
            .read()
            .expect("rwlock poisoned")
            .iter()
            .cloned()
            .collect()
    }

    /// Carries forward prior events across hot-reloads or automatic roaming socket rebinds.
    pub fn restore_prior(&self, prior: &[DiagEvent]) {
        let mut guard = self.inner.write().expect("rwlock poisoned");
        let fresh: Vec<DiagEvent> = guard.drain(..).collect();
        for ev in prior {
            if guard.len() >= EVENT_RING_CAPACITY {
                guard.pop_front();
            }
            guard.push_back(ev.clone());
        }
        for ev in fresh {
            if guard.len() >= EVENT_RING_CAPACITY {
                guard.pop_front();
            }
            guard.push_back(ev);
        }
    }
}

///运行态纯IPv6 ULA虚拟网卡与.xlink原生域名解析状态快照
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VirtualDnsStatus {
    pub enabled: bool,
    pub active: bool,
    pub privilege_required: bool,
    pub interface_name: Option<String>,
    pub local_ula: Option<String>,
    pub ula_subnet: Option<String>,
    pub dns_listen: Option<String>,
    pub system_resolver_installed: bool,
    pub hosts_synced: bool,
    #[serde(default)]
    pub peer_mappings: Vec<PeerDomainMapping>,
    pub error: Option<String>,
}

///Overlay网络组成员节点实时拓扑视图(同时涵盖已配置节点、入站连接节点与MeshSync同组自动发现节点)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayMemberReport {
    pub alias: String,
    pub peer_id: String,
    pub network_id: String,
    /// "configured" | "inbound" | "discovered"
    pub role: String,
    /// "owner" | "admin" | "member" | "voucher" (仅在群主签名账本模式下存在)
    #[serde(default)]
    pub member_role: Option<String>,
    pub via_peer: Option<String>,
    pub ticket: Option<String>,
    pub domain: String,
    pub network_domain: String,
    pub ula_ipv6: Option<String>,
    pub connected: bool,
    pub path_kind: String,
    pub selected_addr: Option<String>,
    pub rtt_ms: Option<f64>,
    pub max_datagram_mtu: Option<usize>,
    pub tx_mbps: f64,
    pub rx_mbps: f64,
    pub forward_count: usize,
    pub route_count: usize,
}

fn default_report_can_invite() -> bool {
    true
}

///单个Overlay网络组(Mesh Group)的地址空间、鉴权隔离级别、零服务器签名账本状态与组内节点拓扑快照
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayNetworkReport {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub ula_subnet: String,
    pub local_ula: String,
    pub dns_zone: String,
    /// "ledger" | "group_psk" | "global_psk" | "locked"
    pub auth_mode: String,
    #[serde(default)]
    pub governance: NetworkGovernanceMode,
    #[serde(default)]
    pub genesis_hash: Option<String>,
    #[serde(default)]
    pub local_role: Option<String>,
    #[serde(default = "default_report_can_invite")]
    pub can_invite: bool,
    #[serde(default)]
    pub can_manage_roles: bool,
    #[serde(default)]
    pub can_kick: bool,
    #[serde(default)]
    pub ledger_seq: u64,
    #[serde(default)]
    pub ledger_ops: usize,
    #[serde(default)]
    pub owner_count: usize,
    #[serde(default)]
    pub revoked_count: usize,
    #[serde(default)]
    pub issued_grants: Vec<IssuedGrantBrief>,
    pub total_members: usize,
    pub online_peers: usize,
    pub configured_peers: usize,
    pub discovered_peers: usize,
    pub members: Vec<OverlayMemberReport>,
}

/// Live status report serialized over local IPC for `xlink status` and Desktop GUI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatusReport {
    #[serde(default = "default_report_version")]
    pub version: String,
    pub node_name: String,
    pub node_id: String,
    pub ticket: String,
    pub bound_addrs: Vec<SocketAddr>,
    pub physical_nic: PhysicalInterfaceProfile,
    pub nat_profile: NatProfile,
    pub socks5_listen: Option<SocketAddr>,
    #[serde(default)]
    pub virtual_dns: VirtualDnsStatus,
    pub active_forwards: Vec<String>,
    #[serde(default)]
    pub overlay_networks: Vec<OverlayNetworkReport>,
    pub peers: Vec<PeerLinkTelemetry>,
    #[serde(default)]
    pub recent_events: Vec<DiagEvent>,
}

fn default_report_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerLinkTelemetry {
    pub alias: String,
    pub peer_id: String,
    pub connected: bool,
    pub path_kind: String,
    pub selected_addr: Option<String>,
    pub rtt_ms: Option<f64>,
    pub max_datagram_mtu: Option<usize>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_mbps: f64,
    pub rx_mbps: f64,
}

/// Result of `xlink bench <peer>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub peer_id: String,
    pub path_kind: String,
    pub rtt_ms: f64,
    pub stream_bytes: u64,
    pub stream_duration_ms: u64,
    pub stream_throughput_mbps: f64,
    pub udp_packets_sent: u64,
    pub udp_packets_received: u64,
    pub udp_loss_percent: f64,
    pub udp_out_of_order: u64,
    pub udp_achieved_mbps: f64,
    pub udp_jitter_ms: f64,
}

/// RAII handle that automatically unregisters a UDP datagram session on drop.
pub struct UdpSessionHandle {
    pub session_id: u16,
    pub rx: mpsc::Receiver<Bytes>,
    mux: Arc<ConnectionMux>,
    _control_send: SendStream,
    _control_recv: RecvStream,
    seq: AtomicU32,
}

impl UdpSessionHandle {
    pub fn send_packet(&self, payload: &[u8]) -> Result<()> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        self.mux.send_udp_packet(self.session_id, seq, payload)
    }
}

impl Drop for UdpSessionHandle {
    fn drop(&mut self) {
        self.mux.unregister_datagram_session(self.session_id);
    }
}

/// Symmetric multiplexer wrapping an active P2P QUIC `Connection`.
///
/// Every connection (outbound or inbound) runs:
/// 1. A single high-speed RFC 9221 datagram reader + 256-slot `UdpReassembler` dispatching by `session_id`.
/// 2. A single bi-directional stream acceptor handling `TcpConnect`, `UdpDatagramSession`,
///    `UdpReliableStream`, `ReverseTcpBind`, `ReverseTcpAccept`, `Ping`, and `Bench*`.
pub struct ConnectionMux {
    local_id: EndpointId,
    conn: Connection,
    acl: Arc<RwLock<Arc<AclPolicy>>>,
    events: DiagEventLog,
    pool_weak: Option<Weak<PeerPool>>,
    direct_registry: Option<Arc<DirectLinkRegistry>>,
    datagram_sessions: Arc<RwLock<HashMap<u16, mpsc::Sender<Bytes>>>>,
    reverse_acceptors: Arc<RwLock<HashMap<u16, mpsc::Sender<(SendStream, RecvStream)>>>>,
    next_session_id: AtomicU16,
    rate_snapshot: Mutex<(Instant, u64, u64)>,
    bg_tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl ConnectionMux {
    pub fn spawn(
        local_id: EndpointId,
        conn: Connection,
        acl: Arc<AclPolicy>,
        events: DiagEventLog,
    ) -> Arc<Self> {
        Self::spawn_with_pool(
            local_id,
            conn,
            Arc::new(RwLock::new(acl)),
            events,
            None,
            None,
        )
    }

    pub fn spawn_with_pool(
        local_id: EndpointId,
        conn: Connection,
        acl: Arc<RwLock<Arc<AclPolicy>>>,
        events: DiagEventLog,
        pool_weak: Option<Weak<PeerPool>>,
        direct_registry: Option<Arc<DirectLinkRegistry>>,
    ) -> Arc<Self> {
        let stats = conn.stats();
        let mux = Arc::new(Self {
            local_id,
            conn,
            acl,
            events,
            pool_weak,
            direct_registry,
            datagram_sessions: Arc::new(RwLock::new(HashMap::new())),
            reverse_acceptors: Arc::new(RwLock::new(HashMap::new())),
            next_session_id: AtomicU16::new(1),
            rate_snapshot: Mutex::new((Instant::now(), stats.udp_tx.bytes, stats.udp_rx.bytes)),
            bg_tasks: StdMutex::new(Vec::new()),
        });

        let dgram_task = Self::spawn_datagram_demux_loop(mux.clone());
        let stream_task = Self::spawn_stream_accept_loop(mux.clone());
        {
            let mut guard = mux.bg_tasks.lock().expect("mutex poisoned");
            guard.push(dgram_task);
            guard.push(stream_task);
        }
        mux
    }

    fn current_acl(&self) -> Arc<AclPolicy> {
        self.acl.read().expect("rwlock poisoned").clone()
    }

    pub async fn shutdown(&self) {
        self.conn.close(0u32.into(), b"shutdown");
        self.datagram_sessions
            .write()
            .expect("rwlock poisoned")
            .clear();
        self.reverse_acceptors
            .write()
            .expect("rwlock poisoned")
            .clear();
        let handles = std::mem::take(&mut *self.bg_tasks.lock().expect("mutex poisoned"));
        for h in handles {
            h.abort();
            let _ = h.await;
        }
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    pub fn allocate_session_id(&self) -> u16 {
        let guard = self.datagram_sessions.read().expect("rwlock poisoned");
        for _ in 0..u16::MAX {
            let candidate = self.next_session_id.fetch_add(1, Ordering::Relaxed);
            if candidate != 0 && !guard.contains_key(&candidate) {
                return candidate;
            }
        }
        1
    }

    pub fn register_datagram_session(&self, session_id: u16) -> mpsc::Receiver<Bytes> {
        let (tx, rx) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        self.datagram_sessions
            .write()
            .expect("rwlock poisoned")
            .insert(session_id, tx);
        rx
    }

    pub fn unregister_datagram_session(&self, session_id: u16) {
        self.datagram_sessions
            .write()
            .expect("rwlock poisoned")
            .remove(&session_id);
    }

    pub fn send_udp_packet(&self, session_id: u16, seq: u32, payload: &[u8]) -> Result<()> {
        let max_dgram = self.conn.max_datagram_size().unwrap_or(1150);
        let frames = encode_udp_datagram_frames(session_id, seq, payload, max_dgram)?;
        for frame in frames {
            self.conn
                .send_datagram(frame)
                .map_err(|e| anyhow!("QUIC send_datagram failed: {e}"))?;
        }
        Ok(())
    }

    /// Opens an authenticated TCP tunnel stream to `target_host:target_port` on the remote peer.
    pub async fn open_tcp_stream(
        &self,
        target_host: &str,
        target_port: u16,
        token: Option<&str>,
        priority: StreamPriority,
    ) -> Result<(SendStream, RecvStream)> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .context("Failed to open QUIC bi-stream")?;
        let _ = send.set_priority(priority as i32);

        let req = self.build_auth_request(
            StreamCommand::TcpConnect,
            0,
            target_host,
            target_port,
            token,
        );
        req.write_to(&mut send).await?;
        let resp = OpenResponse::read_from(&mut recv).await?;
        if resp.status != ResponseStatus::Ok {
            bail!(
                "Remote rejected TCP connect to {target_host}:{target_port} ({:?}): {}",
                resp.status,
                resp.message
            );
        }
        Ok((send, recv))
    }

    /// Opens an authenticated zero-HoL-blocking UDP datagram session to `target_host:target_port`.
    pub async fn open_udp_datagram_session(
        self: &Arc<Self>,
        target_host: &str,
        target_port: u16,
        token: Option<&str>,
    ) -> Result<UdpSessionHandle> {
        let session_id = self.allocate_session_id();
        let rx = self.register_datagram_session(session_id);

        let (mut send, mut recv) = match self.conn.open_bi().await {
            Ok(s) => s,
            Err(e) => {
                self.unregister_datagram_session(session_id);
                return Err(anyhow!("Failed to open UDP control stream: {e}"));
            }
        };
        let _ = send.set_priority(StreamPriority::Interactive as i32);

        let req = self.build_auth_request(
            StreamCommand::UdpDatagramSession,
            session_id,
            target_host,
            target_port,
            token,
        );
        if let Err(e) = req.write_to(&mut send).await {
            self.unregister_datagram_session(session_id);
            return Err(e);
        }
        let resp = match OpenResponse::read_from(&mut recv).await {
            Ok(r) => r,
            Err(e) => {
                self.unregister_datagram_session(session_id);
                return Err(e);
            }
        };
        if resp.status != ResponseStatus::Ok {
            self.unregister_datagram_session(session_id);
            bail!(
                "Remote rejected UDP session to {target_host}:{target_port} ({:?}): {}",
                resp.status,
                resp.message
            );
        }

        Ok(UdpSessionHandle {
            session_id,
            rx,
            mux: self.clone(),
            _control_send: send,
            _control_recv: recv,
            seq: AtomicU32::new(0),
        })
    }

    ///双向交换同Overlay网络组成员视图，使对端识别本机真实名称与同组其他成员节点
    pub async fn exchange_mesh_sync(
        &self,
        payload: &MeshSyncPayload,
        token: Option<&str>,
    ) -> Result<MeshSyncPayload> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .context("Failed to open MeshSync stream")?;
        let req = self.build_auth_request(
            StreamCommand::MeshSync,
            0,
            &payload.network_id,
            0,
            token,
        );
        req.write_to(&mut send).await?;
        let resp = OpenResponse::read_from(&mut recv).await?;
        if resp.status != ResponseStatus::Ok {
            bail!("Remote rejected MeshSync ({:?}): {}", resp.status, resp.message);
        }
        let encoded = serde_json::to_vec(payload)?;
        send.write_all(&encoded).await?;
        send.finish()?;
        let raw_reply = recv.read_to_end(512 * 1024).await?;
        let parsed: MeshSyncPayload = serde_json::from_slice(&raw_reply)?;
        Ok(parsed)
    }

    /// Opens a length-prefixed reliable UDP session over a QUIC bi-stream.
    pub async fn open_udp_reliable_stream(
        &self,
        target_host: &str,
        target_port: u16,
        token: Option<&str>,
    ) -> Result<(SendStream, RecvStream)> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .context("Failed to open reliable UDP stream")?;
        let req = self.build_auth_request(
            StreamCommand::UdpReliableStream,
            0,
            target_host,
            target_port,
            token,
        );
        req.write_to(&mut send).await?;
        let resp = OpenResponse::read_from(&mut recv).await?;
        if resp.status != ResponseStatus::Ok {
            bail!(
                "Remote rejected reliable UDP stream ({:?}): {}",
                resp.status,
                resp.message
            );
        }
        Ok((send, recv))
    }

    /// Requests the remote peer to bind `remote_bind_host:remote_bind_port` (`-R`) and deliver
    /// incoming TCP streams back through `mpsc::Receiver<(SendStream, RecvStream)>`.
    pub async fn open_reverse_tcp_bind(
        self: &Arc<Self>,
        remote_bind_host: &str,
        remote_bind_port: u16,
        token: Option<&str>,
    ) -> Result<(u16, SendStream, RecvStream, mpsc::Receiver<(SendStream, RecvStream)>)> {
        let bind_id = self.allocate_session_id();
        let (tx, rx) = mpsc::channel(256);
        self.reverse_acceptors
            .write()
            .expect("rwlock poisoned")
            .insert(bind_id, tx);

        let (mut send, mut recv) = self.conn.open_bi().await?;
        let _ = send.set_priority(StreamPriority::Interactive as i32);
        let req = self.build_auth_request(
            StreamCommand::ReverseTcpBind,
            bind_id,
            remote_bind_host,
            remote_bind_port,
            token,
        );
        req.write_to(&mut send).await?;
        let resp = OpenResponse::read_from(&mut recv).await?;
        if resp.status != ResponseStatus::Ok {
            self.reverse_acceptors
                .write()
                .expect("rwlock poisoned")
                .remove(&bind_id);
            bail!(
                "Remote rejected reverse bind on {remote_bind_host}:{remote_bind_port}: {}",
                resp.message
            );
        }
        Ok((bind_id, send, recv, rx))
    }

    /// Measures application-layer round-trip ping latency over a high-priority QUIC stream.
    pub async fn ping(&self, token: Option<&str>) -> Result<Duration> {
        let start = Instant::now();
        let (mut send, mut recv) = self.conn.open_bi().await?;
        let _ = send.set_priority(StreamPriority::Interactive as i32);

        let req = self.build_auth_request(StreamCommand::Ping, 0, "ping", 0, token);
        req.write_to(&mut send).await?;
        let resp = OpenResponse::read_from(&mut recv).await?;
        if resp.status != ResponseStatus::Ok {
            bail!("Ping rejected: {}", resp.message);
        }
        let nonce: u64 = 0x584C_494E_4B5F_504E;
        send.write_u64(nonce).await?;
        send.finish()?;
        let echoed = recv.read_u64().await?;
        if echoed != nonce {
            bail!("Ping echo payload mismatch");
        }
        Ok(start.elapsed())
    }

    /// Runs an end-to-end throughput + real-time 1316-byte UDP media jitter/loss benchmark.
    pub async fn run_benchmark(
        self: &Arc<Self>,
        token: Option<&str>,
        duration: Duration,
        target_udp_mbps: u64,
    ) -> Result<BenchmarkReport> {
        let rtt = self.ping(token).await?;
        let (path_kind, _, _, _) = self.inspect_path_summary();

        // Phase 1: BBRv3 Reliable Stream Throughput
        let (mut s_send, mut s_recv) = self.conn.open_bi().await?;
        let _ = s_send.set_priority(StreamPriority::Bulk as i32);
        let req = self.build_auth_request(StreamCommand::BenchStream, 0, "bench", 0, token);
        req.write_to(&mut s_send).await?;
        let resp = OpenResponse::read_from(&mut s_recv).await?;
        if resp.status != ResponseStatus::Ok {
            bail!("BenchStream rejected: {}", resp.message);
        }

        let chunk = vec![0xA5u8; 64 * 1024];
        let stream_start = Instant::now();
        let stream_half = (duration / 2).max(Duration::from_millis(250));
        let mut sent_stream_bytes = 0u64;
        while stream_start.elapsed() < stream_half {
            s_send.write_all(&chunk).await?;
            sent_stream_bytes += chunk.len() as u64;
        }
        s_send.finish()?;
        let confirmed_bytes = s_recv.read_u64().await?;
        let stream_elapsed = stream_start.elapsed();
        let stream_mbps = if stream_elapsed.as_secs_f64() > 0.0 {
            (confirmed_bytes as f64 * 8.0) / (stream_elapsed.as_secs_f64() * 1_000_000.0)
        } else {
            0.0
        };
        let _ = sent_stream_bytes;

        // Phase 2: 1316-byte Real-Time UDP Datagram Pacing, Loss & RFC 3550 Jitter
        let bench_sid = self.allocate_session_id();
        let (mut d_send, mut d_recv) = self.conn.open_bi().await?;
        let _ = d_send.set_priority(StreamPriority::Interactive as i32);
        let req =
            self.build_auth_request(StreamCommand::BenchDatagram, bench_sid, "bench-udp", 0, token);
        req.write_to(&mut d_send).await?;
        let resp = OpenResponse::read_from(&mut d_recv).await?;
        if resp.status != ResponseStatus::Ok {
            bail!("BenchDatagram rejected: {}", resp.message);
        }

        const MEDIA_PKT_LEN: usize = 1316;
        let udp_half = (duration / 2).max(Duration::from_millis(250));
        let target_bps = (target_udp_mbps.max(1) as f64) * 1_000_000.0;
        let bytes_per_sec = target_bps / 8.0;
        let udp_start = Instant::now();
        let mut pkt_buf = [0u8; MEDIA_PKT_LEN];
        let mut udp_sent_pkts = 0u64;

        while udp_start.elapsed() < udp_half {
            let seq = udp_sent_pkts as u32;
            let send_us = udp_start.elapsed().as_micros() as u64;
            pkt_buf[0..4].copy_from_slice(&seq.to_be_bytes());
            pkt_buf[4..12].copy_from_slice(&send_us.to_be_bytes());

            let _ = self.send_udp_packet(bench_sid, seq, &pkt_buf);
            udp_sent_pkts += 1;

            // Pace smoothly every 16 packets so bursts stay realistic without oversleeping OS timers
            if udp_sent_pkts % 16 == 0 {
                let expected_secs = (udp_sent_pkts as f64 * MEDIA_PKT_LEN as f64) / bytes_per_sec;
                let actual_secs = udp_start.elapsed().as_secs_f64();
                if expected_secs > actual_secs + 0.001 {
                    tokio::time::sleep(Duration::from_secs_f64(expected_secs - actual_secs)).await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
        }
        let udp_send_elapsed = udp_start.elapsed();
        // Allow in-flight datagrams to arrive before signaling completion
        tokio::time::sleep(Duration::from_millis(60)).await;
        d_send.write_u8(1).await?;
        d_send.finish()?;

        let report_bytes = d_recv.read_to_end(8192).await?;
        let d_stats: DatagramBenchStats = serde_json::from_slice(&report_bytes)
            .context("Failed to decode remote DatagramBenchStats")?;

        let loss_pct = if udp_sent_pkts > 0 {
            let lost = udp_sent_pkts.saturating_sub(d_stats.packets_received);
            (lost as f64 / udp_sent_pkts as f64) * 100.0
        } else {
            0.0
        };
        let achieved_udp_mbps = if udp_send_elapsed.as_secs_f64() > 0.0 {
            (d_stats.bytes_received as f64 * 8.0)
                / (udp_send_elapsed.as_secs_f64() * 1_000_000.0)
        } else {
            0.0
        };

        Ok(BenchmarkReport {
            peer_id: self.conn.remote_id().to_string(),
            path_kind,
            rtt_ms: rtt.as_secs_f64() * 1000.0,
            stream_bytes: confirmed_bytes,
            stream_duration_ms: stream_elapsed.as_millis() as u64,
            stream_throughput_mbps: stream_mbps,
            udp_packets_sent: udp_sent_pkts,
            udp_packets_received: d_stats.packets_received,
            udp_loss_percent: loss_pct,
            udp_out_of_order: d_stats.out_of_order_packets,
            udp_achieved_mbps: achieved_udp_mbps,
            udp_jitter_ms: d_stats.jitter_ms,
        })
    }

    pub async fn collect_telemetry(&self, alias: &str) -> PeerLinkTelemetry {
        let (path_kind, selected_addr, rtt_ms, max_dgram) = self.inspect_path_summary();
        let stats = self.conn.stats();
        let tx_now = stats.udp_tx.bytes;
        let rx_now = stats.udp_rx.bytes;

        let mut guard = self.rate_snapshot.lock().await;
        let dt = guard.0.elapsed().as_secs_f64();
        let (tx_mbps, rx_mbps) = if dt >= 0.2 {
            let tx_rate = (tx_now.saturating_sub(guard.1) as f64 * 8.0) / (dt * 1_000_000.0);
            let rx_rate = (rx_now.saturating_sub(guard.2) as f64 * 8.0) / (dt * 1_000_000.0);
            *guard = (Instant::now(), tx_now, rx_now);
            (tx_rate, rx_rate)
        } else {
            (0.0, 0.0)
        };

        PeerLinkTelemetry {
            alias: alias.to_string(),
            peer_id: self.conn.remote_id().to_string(),
            connected: self.is_alive(),
            path_kind,
            selected_addr,
            rtt_ms,
            max_datagram_mtu: max_dgram,
            tx_bytes: tx_now,
            rx_bytes: rx_now,
            tx_mbps,
            rx_mbps,
        }
    }

    pub fn inspect_path_summary(&self) -> (String, Option<String>, Option<f64>, Option<usize>) {
        let paths = self.conn.paths();
        let selected = paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next());

        let (kind, addr_str, rtt_ms) = match selected {
            Some(p) => {
                let (kind, clean_addr) = match p.remote_addr() {
                    TransportAddr::Ip(sa @ SocketAddr::V6(_)) => {
                        ("DIRECT_IPV6".to_string(), sa.to_string())
                    }
                    TransportAddr::Ip(sa @ SocketAddr::V4(_)) => {
                        ("DIRECT_IPV4".to_string(), sa.to_string())
                    }
                    TransportAddr::Relay(url) => (
                        "RELAY".to_string(),
                        url.as_str()
                            .trim_end_matches("./")
                            .trim_end_matches('/')
                            .to_string(),
                    ),
                    TransportAddr::Custom(custom_addr) => {
                        if let Some(ref reg) = self.direct_registry
                            && let Some((real_sa, _class)) =
                                reg.resolve_real_socket_addr(custom_addr)
                        {
                            let k = match real_sa {
                                SocketAddr::V6(_) => "DIRECT_IPV6",
                                SocketAddr::V4(_) => "DIRECT_IPV4",
                            };
                            (k.to_string(), real_sa.to_string())
                        } else {
                            ("CUSTOM".to_string(), custom_addr.to_string())
                        }
                    }
                    other => ("CUSTOM".to_string(), other.to_string()),
                };
                let rtt = Some(p.rtt().as_secs_f64() * 1000.0);
                (kind, Some(clean_addr), rtt)
            }
            None => ("NEGOTIATING".to_string(), None, None),
        };
        (kind, addr_str, rtt_ms, self.conn.max_datagram_size())
    }

    pub fn is_relay_path(&self) -> bool {
        self.inspect_path_summary().0 == "RELAY"
    }

    pub fn is_direct_path(&self) -> bool {
        let kind = self.inspect_path_summary().0;
        kind == "DIRECT_IPV4" || kind == "DIRECT_IPV6"
    }

    fn build_auth_request(
        &self,
        command: StreamCommand,
        session_id: u16,
        target_host: &str,
        target_port: u16,
        token: Option<&str>,
    ) -> OpenRequest {
        let ctx = OpenRequest::auth_context(command, target_host, target_port);
        let proof = compute_auth_proof(
            token,
            self.local_id.as_bytes(),
            self.conn.remote_id().as_bytes(),
            &ctx,
        );
        OpenRequest {
            command,
            session_id,
            target_port,
            target_host: target_host.to_string(),
            auth_proof: proof,
        }
    }

    fn verify_incoming_request(&self, req: &OpenRequest) -> Result<String, OpenResponse> {
        let acl = self.current_acl();
        let remote_id = self.conn.remote_id();
        if !acl.is_peer_allowed(&remote_id) {
            return Err(OpenResponse::err(
                ResponseStatus::AuthFailed,
                "Peer EndpointId not in allow_peers whitelist",
            ));
        }

        let ctx = OpenRequest::auth_context(req.command, &req.target_host, req.target_port);
        let Some(matched_net) = acl.verify_auth_proof(
            &req.auth_proof,
            remote_id.as_bytes(),
            self.local_id.as_bytes(),
            &ctx,
        ) else {
            return Err(OpenResponse::err(
                ResponseStatus::AuthFailed,
                "Invalid security token proof",
            ));
        };
        Ok(matched_net)
    }

    fn spawn_datagram_demux_loop(mux: Arc<Self>) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut reassembler = UdpReassembler::new();
            while let Ok(dgram) = mux.conn.read_datagram().await {
                if let Some((session_id, payload)) = reassembler.ingest(dgram) {
                    let maybe_tx = mux
                        .datagram_sessions
                        .read()
                        .expect("rwlock poisoned")
                        .get(&session_id)
                        .cloned();
                    if let Some(tx) = maybe_tx {
                        let _ = tx.try_send(payload);
                    }
                }
            }
        })
    }

    fn spawn_stream_accept_loop(mux: Arc<Self>) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Ok((send, recv)) = mux.conn.accept_bi().await {
                let peer_mux = mux.clone();
                tokio::spawn(async move {
                    if let Err(err) = peer_mux.handle_incoming_stream(send, recv).await {
                        debug!("Stream handler finished with error: {err:#}");
                    }
                });
            }
        })
    }

    async fn handle_incoming_stream(
        self: Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<()> {
        let req = OpenRequest::read_from(&mut recv).await?;

        // `ReverseTcpAccept` is sent by the remote binder back to the initiator of `ReverseTcpBind`
        if req.command == StreamCommand::ReverseTcpAccept {
            let maybe_tx = self
                .reverse_acceptors
                .read()
                .expect("rwlock poisoned")
                .get(&req.session_id)
                .cloned();
            if let Some(tx) = maybe_tx {
                OpenResponse::ok().write_to(&mut send).await?;
                let _ = tx.send((send, recv)).await;
            } else {
                OpenResponse::err(ResponseStatus::ConnectFailed, "Unknown reverse bind ID")
                    .write_to(&mut send)
                    .await?;
            }
            return Ok(());
        }

        let matched_net_id = match self.verify_incoming_request(&req) {
            Ok(nid) => nid,
            Err(err_resp) => {
                warn!(
                    remote = %self.conn.remote_id().fmt_short(),
                    cmd = ?req.command,
                    "Rejected unauthorized stream request"
                );
                self.events.push(
                    "warn",
                    "auth",
                    format!(
                        "拒绝对端 {} 的 {:?} 请求: {}",
                        self.conn.remote_id().fmt_short(),
                        req.command,
                        err_resp.message
                    ),
                );
                err_resp.write_to(&mut send).await?;
                let _ = send.finish();
                return Ok(());
            }
        };

        if let Some(pool) = self.pool_weak.as_ref().and_then(Weak::upgrade)
            && let Err((err_resp, close_conn)) = pool.authorize_incoming_group_stream(
                self.conn.remote_id(),
                &matched_net_id,
                req.command,
            )
        {
            self.events.push(
                "warn",
                "ledger_acl",
                format!(
                    "签名账本拦截对端 {} 在组 [{}] 的 {:?} 请求: {}",
                    self.conn.remote_id().fmt_short(),
                    matched_net_id,
                    req.command,
                    err_resp.message
                ),
            );
            let _ = err_resp.write_to(&mut send).await;
            let _ = send.finish();
            if close_conn {
                self.conn.close(403u32.into(), b"revoked from group");
            }
            return Ok(());
        }

        match req.command {
            StreamCommand::Ping => {
                let _ = send.set_priority(StreamPriority::Interactive as i32);
                OpenResponse::ok().write_to(&mut send).await?;
                let ts = recv.read_u64().await?;
                send.write_u64(ts).await?;
                send.finish()?;
            }
            StreamCommand::BenchStream => {
                let _ = send.set_priority(StreamPriority::Bulk as i32);
                OpenResponse::ok().write_to(&mut send).await?;
                let mut total = 0u64;
                let mut sink_buf = vec![0u8; 64 * 1024];
                loop {
                    match recv.read(&mut sink_buf).await? {
                        Some(0) | None => break,
                        Some(n) => total += n as u64,
                    }
                }
                send.write_u64(total).await?;
                send.finish()?;
            }
            StreamCommand::BenchDatagram => {
                let sid = req.session_id;
                let mut dgram_rx = self.register_datagram_session(sid);
                OpenResponse::ok().write_to(&mut send).await?;

                let bench_start = Instant::now();
                let mut stats = DatagramBenchStats::default();
                let mut max_seq: Option<u32> = None;
                let mut prev_transit_us: Option<i64> = None;
                let mut jitter_us = 0.0f64;
                let mut ctrl_byte = [0u8; 1];

                loop {
                    tokio::select! {
                        biased;
                        Some(pkt) = dgram_rx.recv() => {
                            stats.packets_received += 1;
                            stats.bytes_received += pkt.len() as u64;
                            if pkt.len() >= 12 {
                                let seq = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
                                let sent_us = u64::from_be_bytes([
                                    pkt[4], pkt[5], pkt[6], pkt[7],
                                    pkt[8], pkt[9], pkt[10], pkt[11],
                                ]);
                                if let Some(prev_max) = max_seq {
                                    if seq < prev_max {
                                        stats.out_of_order_packets += 1;
                                    } else {
                                        max_seq = Some(seq);
                                    }
                                } else {
                                    max_seq = Some(seq);
                                }
                                let recv_us = bench_start.elapsed().as_micros() as i64;
                                let transit = recv_us - (sent_us as i64);
                                if let Some(prev_t) = prev_transit_us {
                                    let d = (transit - prev_t).unsigned_abs() as f64;
                                    jitter_us += (d - jitter_us) / 16.0;
                                }
                                prev_transit_us = Some(transit);
                            }
                        }
                        res = recv.read(&mut ctrl_byte) => {
                            let _ = res;
                            break;
                        }
                    }
                }

                // Drain any buffered datagrams already queued in the channel
                while let Ok(pkt) = dgram_rx.try_recv() {
                    stats.packets_received += 1;
                    stats.bytes_received += pkt.len() as u64;
                }
                self.unregister_datagram_session(sid);
                stats.jitter_ms = jitter_us / 1000.0;

                let payload = serde_json::to_vec(&stats)?;
                send.write_all(&payload).await?;
                send.finish()?;
            }
            StreamCommand::TcpConnect => {
                let acl = self.current_acl();
                let target_sa = match acl
                    .resolve_authorized_target(&req.target_host, req.target_port)
                    .await
                {
                    Ok(sa) => sa,
                    Err(e) => {
                        self.events.push(
                            "warn",
                            "acl",
                            format!(
                                "拦截对端 {} 访问未授权目标 {}:{}: {}",
                                self.conn.remote_id().fmt_short(),
                                req.target_host,
                                req.target_port,
                                e
                            ),
                        );
                        OpenResponse::err(ResponseStatus::AclDenied, e.to_string())
                            .write_to(&mut send)
                            .await?;
                        let _ = send.finish();
                        return Ok(());
                    }
                };

                let mut tcp = match TcpStream::connect(target_sa).await {
                    Ok(s) => s,
                    Err(e) => {
                        OpenResponse::err(
                            ResponseStatus::ConnectFailed,
                            format!("TCP connect {target_sa} failed: {e}"),
                        )
                        .write_to(&mut send)
                        .await?;
                        let _ = send.finish();
                        return Ok(());
                    }
                };
                let _ = tcp.set_nodelay(true);
                let _ = send.set_priority(StreamPriority::infer_for_port(req.target_port) as i32);
                OpenResponse::ok().write_to(&mut send).await?;

                let mut quic_rw = tokio::io::join(recv, send);
                let _ = tokio::io::copy_bidirectional_with_sizes(
                    &mut tcp,
                    &mut quic_rw,
                    COPY_BUF_SIZE,
                    COPY_BUF_SIZE,
                )
                .await;
            }
            StreamCommand::UdpDatagramSession => {
                let acl = self.current_acl();
                let target_sa = match acl
                    .resolve_authorized_target(&req.target_host, req.target_port)
                    .await
                {
                    Ok(sa) => sa,
                    Err(e) => {
                        self.events.push(
                            "warn",
                            "acl",
                            format!(
                                "拦截对端 {} 访问未授权目标 {}:{}: {}",
                                self.conn.remote_id().fmt_short(),
                                req.target_host,
                                req.target_port,
                                e
                            ),
                        );
                        OpenResponse::err(ResponseStatus::AclDenied, e.to_string())
                            .write_to(&mut send)
                            .await?;
                        let _ = send.finish();
                        return Ok(());
                    }
                };

                let local_bind = match target_sa {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let std_udp = match bind_udp_on_physical_nic(
                    local_bind,
                    None,
                    false,
                    HIGH_BANDWIDTH_UDP_BUF_BYTES,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        OpenResponse::err(ResponseStatus::ConnectFailed, e.to_string())
                            .write_to(&mut send)
                            .await?;
                        let _ = send.finish();
                        return Ok(());
                    }
                };
                let udp = UdpSocket::from_std(std_udp)?;
                let sid = req.session_id;
                let mut dgram_rx = self.register_datagram_session(sid);
                OpenResponse::ok().write_to(&mut send).await?;

                let mut udp_buf = vec![0u8; 65535];
                let mut ctrl_eof = [0u8; 8];
                let mut seq = 0u32;
                let idle_timeout = Duration::from_secs(180);
                let mut last_activity = Instant::now();
                let mut ticker = tokio::time::interval(Duration::from_secs(30));

                loop {
                    tokio::select! {
                        Some(pkt) = dgram_rx.recv() => {
                            last_activity = Instant::now();
                            let _ = udp.send_to(&pkt, target_sa).await;
                        }
                        Ok((n, _src)) = udp.recv_from(&mut udp_buf) => {
                            last_activity = Instant::now();
                            let _ = self.send_udp_packet(sid, seq, &udp_buf[..n]);
                            seq = seq.wrapping_add(1);
                        }
                        res = recv.read(&mut ctrl_eof) => {
                            match res {
                                Ok(Some(0)) | Ok(None) | Err(_) => break,
                                Ok(Some(_)) => last_activity = Instant::now(),
                            }
                        }
                        _ = ticker.tick() => {
                            if last_activity.elapsed() > idle_timeout {
                                break;
                            }
                        }
                    }
                }
                self.unregister_datagram_session(sid);
            }
            StreamCommand::UdpReliableStream => {
                let acl = self.current_acl();
                let target_sa = match acl
                    .resolve_authorized_target(&req.target_host, req.target_port)
                    .await
                {
                    Ok(sa) => sa,
                    Err(e) => {
                        self.events.push(
                            "warn",
                            "acl",
                            format!(
                                "拦截对端 {} 访问未授权目标 {}:{}: {}",
                                self.conn.remote_id().fmt_short(),
                                req.target_host,
                                req.target_port,
                                e
                            ),
                        );
                        OpenResponse::err(ResponseStatus::AclDenied, e.to_string())
                            .write_to(&mut send)
                            .await?;
                        let _ = send.finish();
                        return Ok(());
                    }
                };
                let local_bind = match target_sa {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let std_udp =
                    bind_udp_on_physical_nic(local_bind, None, false, HIGH_BANDWIDTH_UDP_BUF_BYTES)?;
                let udp = Arc::new(UdpSocket::from_std(std_udp)?);
                OpenResponse::ok().write_to(&mut send).await?;

                pump_reliable_udp_stream(udp, Some(target_sa), send, recv).await;
            }
            StreamCommand::ReverseTcpBind => {
                let acl = self.current_acl();
                if !acl.allow_remote_bind {
                    OpenResponse::err(ResponseStatus::AclDenied, "Remote bind disabled by policy")
                        .write_to(&mut send)
                        .await?;
                    let _ = send.finish();
                    return Ok(());
                }
                let bind_sa = match acl
                    .resolve_authorized_target(&req.target_host, req.target_port)
                    .await
                {
                    Ok(sa) => sa,
                    Err(e) => {
                        self.events.push(
                            "warn",
                            "acl",
                            format!(
                                "拦截对端 {} 访问未授权目标 {}:{}: {}",
                                self.conn.remote_id().fmt_short(),
                                req.target_host,
                                req.target_port,
                                e
                            ),
                        );
                        OpenResponse::err(ResponseStatus::AclDenied, e.to_string())
                            .write_to(&mut send)
                            .await?;
                        let _ = send.finish();
                        return Ok(());
                    }
                };
                let listener = match TcpListener::bind(bind_sa).await {
                    Ok(l) => l,
                    Err(e) => {
                        OpenResponse::err(
                            ResponseStatus::ConnectFailed,
                            format!("Failed to bind {bind_sa}: {e}"),
                        )
                        .write_to(&mut send)
                        .await?;
                        let _ = send.finish();
                        return Ok(());
                    }
                };
                OpenResponse::ok().write_to(&mut send).await?;
                let bind_id = req.session_id;
                let mut ctrl_buf = [0u8; 8];

                loop {
                    tokio::select! {
                        Ok((mut inbound_tcp, _)) = listener.accept() => {
                            let _ = inbound_tcp.set_nodelay(true);
                            let mux_clone = self.clone();
                            tokio::spawn(async move {
                                if let Ok((mut r_send, mut r_recv)) = mux_clone.conn.open_bi().await {
                                    let cb_req = OpenRequest {
                                        command: StreamCommand::ReverseTcpAccept,
                                        session_id: bind_id,
                                        target_port: 0,
                                        target_host: String::new(),
                                        auth_proof: [0u8; 32],
                                    };
                                    if cb_req.write_to(&mut r_send).await.is_ok()
                                        && let Ok(resp) = OpenResponse::read_from(&mut r_recv).await
                                        && resp.status == ResponseStatus::Ok
                                    {
                                        let mut quic_rw = tokio::io::join(r_recv, r_send);
                                        let _ = tokio::io::copy_bidirectional_with_sizes(
                                            &mut inbound_tcp,
                                            &mut quic_rw,
                                            COPY_BUF_SIZE,
                                            COPY_BUF_SIZE,
                                        )
                                        .await;
                                    }
                                }
                            });
                        }
                        res = recv.read(&mut ctrl_buf) => {
                            match res {
                                Ok(Some(0)) | Ok(None) | Err(_) => break,
                                Ok(Some(_)) => {}
                            }
                        }
                    }
                }
            }
            StreamCommand::ReverseTcpAccept => {}
            StreamCommand::MeshSync => {
                let _ = send.set_priority(StreamPriority::Normal as i32);
                OpenResponse::ok().write_to(&mut send).await?;
                let raw_in = recv.read_to_end(512 * 1024).await?;
                let incoming: MeshSyncPayload = serde_json::from_slice(&raw_in)?;
                let reply = if let Some(ref weak) = self.pool_weak
                    && let Some(pool) = weak.upgrade()
                {
                    match pool.ingest_mesh_sync_and_build_reply(
                        self.conn.remote_id(),
                        &matched_net_id,
                        incoming,
                    ) {
                        Ok(rep) => rep,
                        Err(deny_err) => {
                            let _ = send.reset(403u32.into());
                            self.conn.close(403u32.into(), b"join grant rejected");
                            debug!(
                                remote = %self.conn.remote_id().fmt_short(),
                                "Rejected unauthorized MeshSync in ledger group: {deny_err:#}"
                            );
                            return Ok(());
                        }
                    }
                } else {
                    MeshSyncPayload::default()
                };
                let out = serde_json::to_vec(&reply)?;
                send.write_all(&out).await?;
                send.finish()?;
            }
            StreamCommand::NatPunch => {
                let _ = send.set_priority(StreamPriority::Interactive as i32);
                let Some(pool) = self.pool_weak.as_ref().and_then(Weak::upgrade) else {
                    OpenResponse::err(ResponseStatus::ConnectFailed, "PeerPool unavailable")
                        .write_to(&mut send)
                        .await?;
                    let _ = send.finish();
                    return Ok(());
                };
                if !pool.try_acquire_punch_guard(self.conn.remote_id(), true) {
                    OpenResponse::err(ResponseStatus::ConnectFailed, "NAT punch already in flight")
                        .write_to(&mut send)
                        .await?;
                    let _ = send.finish();
                    return Ok(());
                }
                OpenResponse::ok().write_to(&mut send).await?;
                let remote_id = self.conn.remote_id();
                let res = pool
                    .handle_incoming_nat_punch(remote_id, &mut send, &mut recv)
                    .await;
                pool.release_punch_guard(remote_id, false);
                let _ = send.finish();
                if let Err(err) = res {
                    debug!(
                        remote = %remote_id.fmt_short(),
                        "Responder NAT punch finished without direct upgrade: {err:#}"
                    );
                }
            }
        }

        Ok(())
    }
}

/// Pumps length-prefixed (2-byte big-endian) UDP datagrams over a reliable QUIC bi-stream.
pub async fn pump_reliable_udp_stream(
    udp: Arc<UdpSocket>,
    fixed_peer: Option<SocketAddr>,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let udp_tx = udp.clone();
    let last_peer = Arc::new(RwLock::new(fixed_peer));
    let last_peer_rx = last_peer.clone();

    let to_udp = async move {
        let mut len_buf = [0u8; 2];
        let mut pkt_buf = vec![0u8; 65535];
        while recv.read_exact(&mut len_buf).await.is_ok() {
            let len = u16::from_be_bytes(len_buf) as usize;
            if recv.read_exact(&mut pkt_buf[..len]).await.is_err() {
                break;
            }
            let dest = *last_peer_rx.read().expect("rwlock poisoned");
            if let Some(sa) = dest {
                let _ = udp_tx.send_to(&pkt_buf[..len], sa).await;
            }
        }
    };

    let from_udp = async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, src)) = udp.recv_from(&mut buf).await {
            if fixed_peer.is_none() {
                *last_peer.write().expect("rwlock poisoned") = Some(src);
            }
            if n > u16::MAX as usize {
                continue;
            }
            if send.write_u16(n as u16).await.is_err()
                || send.write_all(&buf[..n]).await.is_err()
            {
                break;
            }
        }
        let _ = send.finish();
    };

    tokio::select! {
        _ = to_udp => {},
        _ = from_udp => {},
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InboundPeerMeta {
    node_name: String,
    network_id: String,
    ticket: Option<String>,
}

#[derive(Debug, Clone)]
struct DiscoveredPeerMeta {
    alias: String,
    peer_id: String,
    network_id: String,
    via_alias: String,
    ticket: Option<String>,
    last_seen: Instant,
}

/// Per-peer Singleflight connection slot preventing concurrent handshake storms.
struct PeerSlot {
    alias: String,
    network_id: String,
    custom_token: Option<String>,
    forward_count: usize,
    route_count: usize,
    addr: RwLock<EndpointAddr>,
    mux_lock: Arc<Mutex<Option<Arc<ConnectionMux>>>>,
}

#[derive(Debug, Default)]
struct PeerPunchState {
    in_flight: bool,
    last_attempt: Option<Instant>,
    legacy_unsupported_until: Option<Instant>,
}

/// Central peer connection pool and inbound connection acceptor for an `xlink` node.
pub struct PeerPool {
    node_name: RwLock<String>,
    node_secret_key: SecretKey,
    state_dir: PathBuf,
    default_ula_prefix: RwLock<Option<String>>,
    endpoint: Endpoint,
    direct_endpoint: Endpoint,
    direct_registry: Arc<DirectLinkRegistry>,
    punch_overrides: RwLock<Option<PunchEnvironmentOverrides>>,
    punch_states: RwLock<HashMap<EndpointId, PeerPunchState>>,
    physical_nic: RwLock<PhysicalInterfaceProfile>,
    nat_profile: NatProfile,
    ticket: XlinkTicket,
    acl: Arc<RwLock<Arc<AclPolicy>>>,
    outbound_token: RwLock<Option<String>>,
    networks: RwLock<BTreeMap<String, OverlayNetworkConfig>>,
    ledgers: RwLock<BTreeMap<String, GroupLedgerStore>>,
    ula_plan: RwLock<Arc<UlaPlan>>,
    events: DiagEventLog,
    slots: RwLock<HashMap<EndpointId, Arc<PeerSlot>>>,
    alias_to_id: RwLock<BTreeMap<String, EndpointId>>,
    inbound_muxes: Arc<RwLock<HashMap<EndpointId, Arc<ConnectionMux>>>>,
    inbound_meta: RwLock<HashMap<EndpointId, InboundPeerMeta>>,
    discovered_members: RwLock<HashMap<(String, EndpointId), DiscoveredPeerMeta>>,
    acceptor_tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl PeerPool {
    pub fn new(
        node_name: String,
        bound: BoundXlinkEndpoint,
        acl: AclPolicy,
        outbound_token: Option<String>,
        configured_peers: BTreeMap<String, EndpointAddr>,
    ) -> Arc<Self> {
        let mut default_nets = BTreeMap::new();
        default_nets.insert(
            DEFAULT_NETWORK_ID.to_string(),
            OverlayNetworkConfig::default(),
        );
        let ula_plan = Arc::new(
            UlaPlan::build(bound.endpoint.id(), &node_name, None, &configured_peers)
                .expect("valid default ULA plan"),
        );
        Self::new_with_networks(
            node_name,
            bound,
            acl,
            outbound_token,
            default_nets,
            &BTreeMap::new(),
            configured_peers,
            ula_plan,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_networks(
        node_name: String,
        bound: BoundXlinkEndpoint,
        acl: AclPolicy,
        outbound_token: Option<String>,
        networks: BTreeMap<String, OverlayNetworkConfig>,
        peer_configs: &BTreeMap<String, PeerConfig>,
        configured_peers: BTreeMap<String, EndpointAddr>,
        ula_plan: Arc<UlaPlan>,
    ) -> Arc<Self> {
        let ephemeral_sk = SecretKey::generate();
        let ephemeral_dir = std::env::temp_dir().join(format!(
            "xlink-pool-{}",
            bound.endpoint.id().fmt_short()
        ));
        Self::new_with_governance(
            node_name,
            ephemeral_sk,
            ephemeral_dir,
            None,
            bound,
            acl,
            outbound_token,
            networks,
            peer_configs,
            configured_peers,
            ula_plan,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_governance(
        node_name: String,
        node_secret_key: SecretKey,
        state_dir: PathBuf,
        default_ula_prefix: Option<String>,
        bound: BoundXlinkEndpoint,
        acl: AclPolicy,
        outbound_token: Option<String>,
        networks: BTreeMap<String, OverlayNetworkConfig>,
        peer_configs: &BTreeMap<String, PeerConfig>,
        configured_peers: BTreeMap<String, EndpointAddr>,
        ula_plan: Arc<UlaPlan>,
    ) -> Arc<Self> {
        let mut slots = HashMap::new();
        let mut alias_to_id = BTreeMap::new();

        for (alias, addr) in configured_peers {
            alias_to_id.insert(alias.to_ascii_lowercase(), addr.id);
            let pcfg = peer_configs.get(&alias);
            let net_id = pcfg
                .map(PeerConfig::effective_network_id)
                .unwrap_or_else(|| DEFAULT_NETWORK_ID.to_string());
            let custom_token = networks
                .get(&net_id)
                .and_then(|n| n.token.as_deref())
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(ToString::to_string);
            let forward_count = pcfg
                .map(|p| p.forwards.len() + p.reverse_forwards.len())
                .unwrap_or(0);
            let route_count = pcfg.map(|p| p.routes.len()).unwrap_or(0);

            slots.insert(
                addr.id,
                Arc::new(PeerSlot {
                    alias,
                    network_id: net_id,
                    custom_token,
                    forward_count,
                    route_count,
                    addr: RwLock::new(addr),
                    mux_lock: Arc::new(Mutex::new(None)),
                }),
            );
        }

        let events = DiagEventLog::default();
        events.push(
            "info",
            "network",
            format!(
                "节点 {} 已绑定物理接口 {:?} (IPv4: {:?}, IPv6: {:?}, NAT: {})",
                node_name,
                bound.physical_nic.interface_name.as_deref().unwrap_or("default"),
                bound.physical_nic.ipv4,
                bound.physical_nic.ipv6,
                bound.nat_profile.nat_kind
            ),
        );

        let pool = Arc::new(Self {
            node_name: RwLock::new(node_name),
            node_secret_key,
            state_dir,
            default_ula_prefix: RwLock::new(default_ula_prefix),
            endpoint: bound.endpoint,
            direct_endpoint: bound.direct_endpoint,
            direct_registry: bound.direct_registry,
            punch_overrides: RwLock::new(None),
            punch_states: RwLock::new(HashMap::new()),
            physical_nic: RwLock::new(bound.physical_nic),
            nat_profile: bound.nat_profile,
            ticket: bound.ticket,
            acl: Arc::new(RwLock::new(Arc::new(acl))),
            outbound_token: RwLock::new(outbound_token),
            networks: RwLock::new(networks.clone()),
            ledgers: RwLock::new(BTreeMap::new()),
            ula_plan: RwLock::new(ula_plan),
            events,
            slots: RwLock::new(slots),
            alias_to_id: RwLock::new(alias_to_id),
            inbound_muxes: Arc::new(RwLock::new(HashMap::new())),
            inbound_meta: RwLock::new(HashMap::new()),
            discovered_members: RwLock::new(HashMap::new()),
            acceptor_tasks: StdMutex::new(Vec::new()),
        });

        pool.sync_ledgers_for_networks(&networks);
        pool.refresh_ula_plan();

        let acc1 = Self::spawn_inbound_acceptor(pool.clone(), pool.endpoint.clone(), false);
        let acc2 = Self::spawn_inbound_acceptor(pool.clone(), pool.direct_endpoint.clone(), true);
        {
            let mut guard = pool.acceptor_tasks.lock().expect("mutex poisoned");
            guard.push(acc1);
            guard.push(acc2);
        }
        pool
    }

    ///在不关闭底层QUIC套接字与现有P2P直连隧道的前提下，原地热更新Overlay网络组、对等节点、PSK鉴权与ULA规划
    #[allow(clippy::too_many_arguments)]
    pub async fn reconfigure_topology(
        self: &Arc<Self>,
        node_name: String,
        acl: AclPolicy,
        outbound_token: Option<String>,
        networks: BTreeMap<String, OverlayNetworkConfig>,
        peer_configs: &BTreeMap<String, PeerConfig>,
        configured_peers: BTreeMap<String, EndpointAddr>,
        ula_plan: Arc<UlaPlan>,
    ) {
        let next_acl = Arc::new(acl);
        *self.node_name.write().expect("rwlock poisoned") = node_name;
        *self.acl.write().expect("rwlock poisoned") = next_acl.clone();
        *self.outbound_token.write().expect("rwlock poisoned") = outbound_token;
        *self.networks.write().expect("rwlock poisoned") = networks.clone();
        *self.ula_plan.write().expect("rwlock poisoned") = ula_plan;

        let mut next_slots = HashMap::new();
        let mut next_alias_to_id = BTreeMap::new();
        let mut newly_added_ids = Vec::new();
        let mut evicted_muxes: Vec<Arc<ConnectionMux>> = Vec::new();

        {
            let mut prev_slots = self.slots.write().expect("rwlock poisoned");
            for (alias, mut addr) in configured_peers {
                let peer_id = addr.id;
                next_alias_to_id.insert(alias.to_ascii_lowercase(), peer_id);
                let pcfg = peer_configs.get(&alias);
                let net_id = pcfg
                    .map(PeerConfig::effective_network_id)
                    .unwrap_or_else(|| DEFAULT_NETWORK_ID.to_string());
                let custom_token = networks
                    .get(&net_id)
                    .and_then(|n| n.token.as_deref())
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(ToString::to_string);
                let forward_count = pcfg
                    .map(|p| p.forwards.len() + p.reverse_forwards.len())
                    .unwrap_or(0);
                let route_count = pcfg.map(|p| p.routes.len()).unwrap_or(0);

                let mux_lock = if let Some(prev_slot) = prev_slots.remove(&peer_id) {
                    let prev_addr = prev_slot.addr.read().expect("rwlock poisoned").clone();
                    for a in prev_addr.addrs {
                        addr.addrs.insert(a);
                    }
                    prev_slot.mux_lock.clone()
                } else {
                    newly_added_ids.push(peer_id);
                    Arc::new(Mutex::new(None))
                };

                next_slots.insert(
                    peer_id,
                    Arc::new(PeerSlot {
                        alias,
                        network_id: net_id,
                        custom_token,
                        forward_count,
                        route_count,
                        addr: RwLock::new(addr),
                        mux_lock,
                    }),
                );
            }

            for (_removed_id, removed_slot) in prev_slots.drain() {
                if let Ok(mut g) = removed_slot.mux_lock.try_lock()
                    && let Some(mux) = g.take()
                {
                    evicted_muxes.push(mux);
                }
            }
            *prev_slots = next_slots;
        }

        *self.alias_to_id.write().expect("rwlock poisoned") = next_alias_to_id;
        self.sync_ledgers_for_networks(&networks);
        self.refresh_ula_plan();

        //清理已不在ACL白名单内的入站连接以及已删除网络组的动态发现缓存
        {
            let mut in_guard = self.inbound_muxes.write().expect("rwlock poisoned");
            in_guard.retain(|pid, mux| {
                if !next_acl.is_peer_allowed(pid) {
                    evicted_muxes.push(mux.clone());
                    false
                } else {
                    true
                }
            });
        }
        {
            let mut disc = self.discovered_members.write().expect("rwlock poisoned");
            disc.retain(|(nid, _), _| networks.get(nid).is_some_and(|n| n.enabled));
        }

        for mux in evicted_muxes {
            mux.shutdown().await;
        }

        //对新加入的对等节点立即发起后台预连接，对仍在线的既有节点异步同步最新Mesh成员表
        let configured = self.configured_peers();
        for (_alias, pid) in configured {
            if newly_added_ids.contains(&pid) {
                let p = self.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(8), p.get_or_connect(pid)).await;
                });
            } else if self.is_peer_connected(pid).await
                && let Ok(mux) = self.get_or_connect(pid).await
            {
                self.spawn_background_mesh_sync(pid, mux);
            }
        }
    }

    pub fn record_event(&self, level: &str, category: &str, message: impl Into<String>) {
        self.events.push(level, category, message);
    }

    pub fn recent_events(&self) -> Vec<DiagEvent> {
        self.events.snapshot()
    }

    pub fn restore_events(&self, prior: &[DiagEvent]) {
        self.events.restore_prior(prior);
    }

    pub fn physical_nic_snapshot(&self) -> PhysicalInterfaceProfile {
        self.physical_nic.read().expect("rwlock poisoned").clone()
    }

    pub fn nat_profile(&self) -> &NatProfile {
        &self.nat_profile
    }

    pub fn configured_peers(&self) -> Vec<(String, EndpointId)> {
        self.slots
            .read()
            .expect("rwlock poisoned")
            .iter()
            .map(|(id, slot)| (slot.alias.clone(), *id))
            .collect()
    }

    pub async fn is_peer_connected(&self, peer_id: EndpointId) -> bool {
        if let Some(in_mux) = self
            .inbound_muxes
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
            .cloned()
            && in_mux.is_alive()
        {
            return true;
        }
        let maybe_slot = self
            .slots
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
            .cloned();
        if let Some(slot) = maybe_slot
            && let Some(mux) = slot.mux_lock.lock().await.as_ref()
        {
            return mux.is_alive();
        }
        false
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn node_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    pub fn ticket(&self) -> &XlinkTicket {
        &self.ticket
    }

    pub fn outbound_token(&self) -> Option<String> {
        self.outbound_token.read().expect("rwlock poisoned").clone()
    }

    pub fn network_token(&self, network_id: &str) -> Option<String> {
        let nid = normalize_network_id(network_id);
        self.networks
            .read()
            .expect("rwlock poisoned")
            .get(&nid)
            .and_then(|n| n.token.as_deref())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(ToString::to_string)
            .or_else(|| self.outbound_token())
    }

    ///查询发往指定对等节点的有效PSK密钥(优先取该节点所属Overlay网络组独立PSK，涵盖静态配置与动态入站/账本发现节点)
    pub fn outbound_token_for_peer(&self, peer_id: EndpointId) -> Option<String> {
        if let Some(slot) = self.slots.read().expect("rwlock poisoned").get(&peer_id) {
            if let Some(ref ct) = slot.custom_token {
                return Some(ct.clone());
            }
            return self.network_token(&slot.network_id);
        }
        if let Some(meta) = self
            .inbound_meta
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
        {
            return self.network_token(&meta.network_id);
        }
        if let Some(net_id) = self
            .discovered_members
            .read()
            .expect("rwlock poisoned")
            .iter()
            .find_map(|((nid, pid), _)| (*pid == peer_id).then(|| nid.clone()))
        {
            return self.network_token(&net_id);
        }
        let peer_str = peer_id.to_string();
        if let Some(net_id) = self
            .ledgers
            .read()
            .expect("rwlock poisoned")
            .iter()
            .find_map(|(nid, store)| {
                let in_ledger = store.vouchers.contains_key(&peer_str)
                    || store
                        .fold_state()
                        .ok()
                        .is_some_and(|st| st.active_members.contains_key(&peer_id));
                in_ledger.then(|| nid.clone())
            })
        {
            return self.network_token(&net_id);
        }
        self.outbound_token()
    }

    pub fn set_default_ula_prefix(&self, prefix: Option<String>) {
        *self.default_ula_prefix.write().expect("rwlock poisoned") = prefix;
        self.refresh_ula_plan();
    }

    pub fn is_ledger_network(&self, network_id: &str) -> bool {
        let nid = normalize_network_id(network_id);
        self.networks
            .read()
            .expect("rwlock poisoned")
            .get(&nid)
            .is_some_and(|n| n.governance == NetworkGovernanceMode::Ledger)
    }

    pub fn is_peer_revoked_in_network(&self, peer_id: EndpointId, network_id: &str) -> bool {
        let nid = normalize_network_id(network_id);
        let guard = self.ledgers.read().expect("rwlock poisoned");
        let Some(store) = guard.get(&nid) else {
            return false;
        };
        store
            .fold_state()
            .ok()
            .is_some_and(|st| st.revoked_members.contains_key(&peer_id))
    }

    pub fn is_peer_revoked_anywhere(&self, peer_id: EndpointId) -> bool {
        let net_ids: Vec<String> = {
            let mut nids = Vec::new();
            if let Some(slot) = self.slots.read().expect("rwlock poisoned").get(&peer_id) {
                nids.push(slot.network_id.clone());
            }
            if let Some(meta) = self
                .inbound_meta
                .read()
                .expect("rwlock poisoned")
                .get(&peer_id)
            {
                if !nids.contains(&meta.network_id) {
                    nids.push(meta.network_id.clone());
                }
            }
            nids
        };
        if net_ids.is_empty() {
            let guard = self.ledgers.read().expect("rwlock poisoned");
            return !guard.is_empty()
                && guard.values().any(|s| {
                    s.fold_state()
                        .ok()
                        .is_some_and(|st| st.revoked_members.contains_key(&peer_id))
                });
        }
        net_ids
            .iter()
            .all(|nid| self.is_peer_revoked_in_network(peer_id, nid))
    }

    ///同步磁盘与内存中的群主签名账本:对Ledger模式网络组自动加载已有账本或签发创世锚点
    pub fn sync_ledgers_for_networks(&self, networks: &BTreeMap<String, OverlayNetworkConfig>) {
        let my_alias = self.node_name.read().expect("rwlock poisoned").clone();
        let my_ticket = self.ticket.encode().ok();
        let slot_snapshot: Vec<(EndpointId, String, String, Option<String>)> = self
            .slots
            .read()
            .expect("rwlock poisoned")
            .values()
            .map(|s| {
                let addr = s.addr.read().expect("rwlock poisoned").clone();
                let t = XlinkTicket::from_endpoint_addr(&addr).encode().ok();
                (addr.id, s.network_id.clone(), s.alias.clone(), t)
            })
            .collect();

        let mut guard = self.ledgers.write().expect("rwlock poisoned");
        let valid_ids: HashSet<String> = networks
            .iter()
            .filter(|(_, n)| n.governance == NetworkGovernanceMode::Ledger)
            .map(|(k, _)| normalize_network_id(k))
            .collect();
        guard.retain(|k, _| valid_ids.contains(k));

        for (raw_id, ncfg) in networks {
            if ncfg.governance != NetworkGovernanceMode::Ledger {
                continue;
            }
            let nid = normalize_network_id(raw_id);
            let disk_loaded = GroupLedgerStore::load_from_dir(&self.state_dir, &nid)
                .ok()
                .flatten();

            if let Some(disk_store) = disk_loaded {
                let replace = match guard.get(&nid) {
                    None => true,
                    Some(mem_store) => {
                        mem_store.genesis.genesis_hash() != disk_store.genesis.genesis_hash()
                            || ncfg
                                .genesis_hash
                                .as_deref()
                                .is_some_and(|gh| gh == disk_store.genesis.genesis_hash() && gh != mem_store.genesis.genesis_hash())
                    }
                };
                if replace {
                    guard.insert(nid, disk_store);
                } else if let Some(mem_store) = guard.get_mut(&nid) {
                    for (oid, op) in disk_store.ops {
                        mem_store.ops.entry(oid).or_insert(op);
                    }
                    for (vid, v) in disk_store.vouchers {
                        mem_store.vouchers.entry(vid).or_insert(v);
                    }
                    for ig in disk_store.issued_grants {
                        if !mem_store
                            .issued_grants
                            .iter()
                            .any(|e| e.grant_id == ig.grant_id)
                        {
                            mem_store.issued_grants.push(ig);
                        }
                    }
                }
                continue;
            }

            if guard.contains_key(&nid) {
                continue;
            }

            let init_members: Vec<(EndpointId, String, Option<String>)> = slot_snapshot
                .iter()
                .filter(|(_, snid, _, _)| snid == &nid)
                .map(|(pid, _, alias, t)| (*pid, alias.clone(), t.clone()))
                .collect();

            if let Ok(fresh) = GroupLedgerStore::create_new(
                &nid,
                &ncfg.name,
                ncfg.ula_subnet.clone(),
                &my_alias,
                my_ticket.clone(),
                &self.node_secret_key,
                &init_members,
            ) {
                let _ = fresh.save_to_dir(&self.state_dir);
                guard.insert(nid, fresh);
            }
        }
    }

    ///双层入站流鉴权:在BLAKE3组PSK通过后，对签名账本组逐流核查吊销黑名单与入组签名通行证
    pub fn authorize_incoming_group_stream(
        &self,
        remote_id: EndpointId,
        network_id: &str,
        command: StreamCommand,
    ) -> std::result::Result<(), (OpenResponse, bool)> {
        let nid = normalize_network_id(network_id);
        let is_ledger = self
            .networks
            .read()
            .expect("rwlock poisoned")
            .get(&nid)
            .is_some_and(|n| n.governance == NetworkGovernanceMode::Ledger);
        if !is_ledger {
            return Ok(());
        }

        let guard = self.ledgers.read().expect("rwlock poisoned");
        let Some(store) = guard.get(&nid) else {
            return Err((
                OpenResponse::err(ResponseStatus::AclDenied, "网络组签名账本未初始化"),
                false,
            ));
        };
        let state = match store.fold_state() {
            Ok(s) => s,
            Err(e) => {
                return Err((
                    OpenResponse::err(ResponseStatus::AclDenied, format!("签名账本校验异常: {e}")),
                    false,
                ));
            }
        };

        if state.revoked_members.contains_key(&remote_id) {
            return Err((
                OpenResponse::err(
                    ResponseStatus::AclDenied,
                    "该节点已被移出网络组并处于吊销名单中",
                ),
                true,
            ));
        }

        let now = current_unix_secs();
        if store.is_peer_authorized_for_data(remote_id, &state, now) {
            return Ok(());
        }

        //允许新入组节点先发起MeshSync递交SignedJoinGrant离线签名通行证
        if command == StreamCommand::MeshSync {
            return Ok(());
        }

        Err((
            OpenResponse::err(
                ResponseStatus::AclDenied,
                "未持有有效的群主或管理员签名入组通行证",
            ),
            false,
        ))
    }

    ///基于当前有效成员(静态配置+活跃入站+签名账本成员)实时刷新UlaPlan，确保新入组立即可解析、被踢节点立即失效
    pub fn refresh_ula_plan(&self) {
        let networks = self.networks.read().expect("rwlock poisoned").clone();
        let node_name = self.node_name.read().expect("rwlock poisoned").clone();
        let default_prefix = self
            .default_ula_prefix
            .read()
            .expect("rwlock poisoned")
            .clone()
            .or_else(|| {
                Some(
                    self.ula_plan
                        .read()
                        .expect("rwlock poisoned")
                        .subnet_cidr
                        .clone(),
                )
            });

        let revoked_by_net: HashMap<String, HashSet<EndpointId>> = self
            .ledgers
            .read()
            .expect("rwlock poisoned")
            .iter()
            .filter_map(|(nid, store)| {
                store.fold_state().ok().map(|st| {
                    let set: HashSet<EndpointId> = st.revoked_members.keys().copied().collect();
                    (nid.clone(), set)
                })
            })
            .collect();

        let is_revoked = |nid: &str, pid: EndpointId| -> bool {
            revoked_by_net
                .get(nid)
                .is_some_and(|set| set.contains(&pid))
        };

        let mut combined_peers: BTreeMap<String, EndpointAddr> = BTreeMap::new();
        let mut combined_cfgs: BTreeMap<String, PeerConfig> = BTreeMap::new();

        {
            let slots = self.slots.read().expect("rwlock poisoned");
            for slot in slots.values() {
                let addr = slot.addr.read().expect("rwlock poisoned").clone();
                if is_revoked(&slot.network_id, addr.id) {
                    continue;
                }
                combined_peers.insert(slot.alias.clone(), addr);
                combined_cfgs.insert(
                    slot.alias.clone(),
                    PeerConfig {
                        network: Some(slot.network_id.clone()),
                        ..Default::default()
                    },
                );
            }
        }

        {
            let in_meta = self.inbound_meta.read().expect("rwlock poisoned");
            for (pid, meta) in in_meta.iter() {
                if *pid == self.endpoint.id() || is_revoked(&meta.network_id, *pid) {
                    continue;
                }
                let alias_taken = combined_peers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case(&meta.node_name));
                if !alias_taken {
                    combined_peers.insert(meta.node_name.clone(), EndpointAddr::new(*pid));
                    combined_cfgs.insert(
                        meta.node_name.clone(),
                        PeerConfig {
                            network: Some(meta.network_id.clone()),
                            ..Default::default()
                        },
                    );
                }
            }
        }

        {
            let ledgers = self.ledgers.read().expect("rwlock poisoned");
            for (nid, store) in ledgers.iter() {
                let Ok(st) = store.fold_state() else {
                    continue;
                };
                for (pid, entry) in st.active_members {
                    if pid == self.endpoint.id() || st.revoked_members.contains_key(&pid) {
                        continue;
                    }
                    let alias_taken = combined_peers
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case(&entry.alias));
                    if !alias_taken {
                        combined_peers.insert(entry.alias.clone(), EndpointAddr::new(pid));
                        combined_cfgs.insert(
                            entry.alias.clone(),
                            PeerConfig {
                                network: Some(nid.clone()),
                                ..Default::default()
                            },
                        );
                    }
                }
            }
        }

        {
            let disc = self.discovered_members.read().expect("rwlock poisoned");
            for ((nid, pid), meta) in disc.iter() {
                if *pid == self.endpoint.id() || is_revoked(nid, *pid) {
                    continue;
                }
                let alias_taken = combined_peers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case(&meta.alias));
                if !alias_taken {
                    combined_peers.insert(meta.alias.clone(), EndpointAddr::new(*pid));
                    combined_cfgs.insert(
                        meta.alias.clone(),
                        PeerConfig {
                            network: Some(nid.clone()),
                            ..Default::default()
                        },
                    );
                }
            }
        }

        if let Ok(next_plan) = UlaPlan::build_multi_network(
            self.endpoint.id(),
            &node_name,
            default_prefix.as_deref(),
            &networks,
            &combined_peers,
            &combined_cfgs,
        ) {
            *self.ula_plan.write().expect("rwlock poisoned") = Arc::new(next_plan);
        }
    }

    ///立即掐断被踢节点的所有活跃QUIC多路复用连接、物理打洞句柄、动态发现缓存与ULA解析项
    pub fn evict_revoked_peers(&self, network_id: &str, revoked_ids: &[EndpointId]) {
        if revoked_ids.is_empty() {
            return;
        }
        let nid = normalize_network_id(network_id);
        let mut to_close: Vec<Arc<ConnectionMux>> = Vec::new();
        let mut slot_locks_to_clear: Vec<Arc<Mutex<Option<Arc<ConnectionMux>>>>> = Vec::new();

        for &pid in revoked_ids {
            let remove_inbound = self
                .inbound_meta
                .read()
                .expect("rwlock poisoned")
                .get(&pid)
                .is_none_or(|m| m.network_id == nid);
            if remove_inbound {
                self.inbound_meta
                    .write()
                    .expect("rwlock poisoned")
                    .remove(&pid);
                if let Some(mux) = self
                    .inbound_muxes
                    .write()
                    .expect("rwlock poisoned")
                    .remove(&pid)
                {
                    mux.conn().close(403u32.into(), b"revoked from group");
                    to_close.push(mux);
                }
            }

            self.discovered_members
                .write()
                .expect("rwlock poisoned")
                .remove(&(nid.clone(), pid));

            let removed_slot = {
                let mut slots = self.slots.write().expect("rwlock poisoned");
                if slots.get(&pid).is_some_and(|s| s.network_id == nid) {
                    slots.remove(&pid)
                } else {
                    None
                }
            };
            if let Some(slot) = removed_slot {
                self.alias_to_id
                    .write()
                    .expect("rwlock poisoned")
                    .remove(&slot.alias.to_ascii_lowercase());
                if let Ok(mut g) = slot.mux_lock.try_lock() {
                    if let Some(mux) = g.take() {
                        mux.conn().close(403u32.into(), b"revoked from group");
                        to_close.push(mux);
                    }
                } else {
                    slot_locks_to_clear.push(slot.mux_lock.clone());
                }
                self.direct_registry.remove_peer_links(pid);
            }
        }

        self.refresh_ula_plan();

        if !to_close.is_empty() || !slot_locks_to_clear.is_empty() {
            tokio::spawn(async move {
                for lock in slot_locks_to_clear {
                    if let Some(mux) = lock.lock().await.take() {
                        mux.conn().close(403u32.into(), b"revoked from group");
                        mux.shutdown().await;
                    }
                }
                for mux in to_close {
                    mux.shutdown().await;
                }
            });
        }
    }

    pub fn ula_plan(&self) -> Arc<UlaPlan> {
        self.ula_plan.read().expect("rwlock poisoned").clone()
    }

    fn current_acl(&self) -> Arc<AclPolicy> {
        self.acl.read().expect("rwlock poisoned").clone()
    }

    fn build_local_mesh_payload(&self, network_id: &str) -> MeshSyncPayload {
        let nid = normalize_network_id(network_id);
        let net_name = self
            .networks
            .read()
            .expect("rwlock poisoned")
            .get(&nid)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| nid.clone());

        let mut members = Vec::new();
        let slots: Vec<Arc<PeerSlot>> = self
            .slots
            .read()
            .expect("rwlock poisoned")
            .values()
            .filter(|s| s.network_id == nid)
            .cloned()
            .collect();
        let inbound_guard = self.inbound_muxes.read().expect("rwlock poisoned");

        for slot in slots {
            let addr = slot.addr.read().expect("rwlock poisoned").clone();
            let ticket = XlinkTicket::from_endpoint_addr(&addr).encode().ok();
            let connected = inbound_guard.get(&addr.id).is_some_and(|m| m.is_alive())
                || slot
                    .mux_lock
                    .try_lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(|m| m.is_alive()))
                    .unwrap_or(false);
            members.push(MeshMemberBrief {
                alias: slot.alias.clone(),
                peer_id: addr.id.to_string(),
                ticket,
                connected,
            });
        }

        //同时把已通过MeshSync连入同网络组的入站对等节点广播给其他同组成员，实现星型引导下的全组节点可见
        let in_meta = self.inbound_meta.read().expect("rwlock poisoned");
        for (in_id, meta) in in_meta.iter() {
            if meta.network_id == nid
                && !self.is_peer_revoked_in_network(*in_id, &nid)
                && !members.iter().any(|m| m.peer_id == in_id.to_string())
                && inbound_guard.get(in_id).is_some_and(|m| m.is_alive())
            {
                members.push(MeshMemberBrief {
                    alias: meta.node_name.clone(),
                    peer_id: in_id.to_string(),
                    ticket: meta.ticket.clone(),
                    connected: true,
                });
            }
        }
        drop(in_meta);
        drop(inbound_guard);

        let mut genesis = None;
        let mut gov_ops = Vec::new();
        let mut join_voucher = None;
        let mut known_vouchers = Vec::new();

        if self.is_ledger_network(&nid)
            && let Some(store) = self.ledgers.read().expect("rwlock poisoned").get(&nid)
        {
            genesis = Some(store.genesis.clone());
            gov_ops = store.ops.values().cloned().collect();
            let my_id_str = self.endpoint.id().to_string();
            join_voucher = store.vouchers.get(&my_id_str).cloned();
            known_vouchers = store
                .vouchers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if let Ok(st) = store.fold_state() {
                for (pid, entry) in st.active_members {
                    if pid != self.endpoint.id()
                        && !members.iter().any(|m| m.peer_id == pid.to_string())
                    {
                        members.push(MeshMemberBrief {
                            alias: entry.alias,
                            peer_id: pid.to_string(),
                            ticket: entry.ticket_hint,
                            connected: false,
                        });
                    }
                }
            }
        }

        MeshSyncPayload {
            node_id: self.endpoint.id().to_string(),
            node_name: self.node_name.read().expect("rwlock poisoned").clone(),
            network_id: nid,
            network_name: net_name,
            ticket: self.ticket.encode().ok(),
            members,
            genesis,
            gov_ops,
            join_voucher,
            known_vouchers,
        }
    }

    ///处理对端MeshSync携带的CRDT治理操作与入组签名通行证，执行自动转正落账与踢人清退
    fn apply_incoming_ledger_sync(
        &self,
        remote_id: EndpointId,
        effective_net: &str,
        incoming: &MeshSyncPayload,
    ) -> Result<(bool, Vec<EndpointId>)> {
        let nid = normalize_network_id(effective_net);
        if !self.is_ledger_network(&nid) {
            return Ok((false, Vec::new()));
        }

        let now = current_unix_secs();
        let remote_clean_name = if incoming.node_name.trim().is_empty() {
            format!("peer-{}", remote_id.fmt_short())
        } else {
            incoming.node_name.trim().to_string()
        };

        let mut ledger_changed = false;
        let mut to_evict = Vec::new();
        let mut unauthorized_reason: Option<String> = None;

        {
            let mut guard = self.ledgers.write().expect("rwlock poisoned");
            let Some(store) = guard.get_mut(&nid) else {
                bail!("本地网络组 [{nid}] 签名账本尚未就绪");
            };

            let outcome = store.merge_remote(
                incoming.genesis.as_ref(),
                &incoming.gov_ops,
                &incoming.known_vouchers,
                incoming.join_voucher.as_ref().map(|g| (remote_id, g)),
                now,
            )?;

            if outcome.ops_added > 0 || outcome.vouchers_added > 0 {
                ledger_changed = true;
            }
            to_evict.extend(outcome.newly_revoked);

            let cur_state = outcome.state;
            if cur_state.revoked_members.contains_key(&remote_id) {
                if !to_evict.contains(&remote_id) {
                    to_evict.push(remote_id);
                }
                unauthorized_reason = Some("对端节点处于网络组吊销名单中".to_string());
            } else if !store.is_peer_authorized_for_data(remote_id, &cur_state, now) {
                unauthorized_reason =
                    Some("对端节点未持有有效的群主或管理员签名入组通行证".to_string());
            } else {
                //若本机为群主或管理员，自动将已验签通过的voucher新节点签发转正为正式Member操作
                let my_role = cur_state.role_of(self.endpoint.id());
                if my_role.is_some_and(GroupRole::can_invite) {
                    let pending_vouchers: Vec<(EndpointId, SignedJoinGrant)> = store
                        .vouchers
                        .iter()
                        .filter_map(|(pid_str, grant)| {
                            pid_str.parse::<EndpointId>().ok().and_then(|pid| {
                                (!cur_state.active_members.contains_key(&pid)
                                    && !cur_state.revoked_members.contains_key(&pid)
                                    && grant.verify_for_peer(pid, &cur_state, now).is_ok())
                                .then(|| (pid, grant.clone()))
                            })
                        })
                        .collect();

                    for (v_pid, grant) in pending_vouchers {
                        let alias_for_op = grant
                            .assigned_alias
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| {
                                if v_pid == remote_id {
                                    remote_clean_name.clone()
                                } else {
                                    format!("peer-{}", v_pid.fmt_short())
                                }
                            });
                        let hint = if v_pid == remote_id {
                            incoming.ticket.clone()
                        } else {
                            None
                        };
                        if store
                            .append_signed_action(
                                &self.node_secret_key,
                                GovAction::SetMemberRole {
                                    target: v_pid,
                                    alias: alias_for_op,
                                    role: GroupRole::Member,
                                    ticket_hint: hint,
                                },
                            )
                            .is_ok()
                        {
                            store.vouchers.remove(&v_pid.to_string());
                            ledger_changed = true;
                        }
                    }
                }
            }

            if ledger_changed {
                let _ = store.save_to_dir(&self.state_dir);
            }
        }

        if !to_evict.is_empty() {
            self.evict_revoked_peers(&nid, &to_evict);
        }

        if let Some(reason) = unauthorized_reason {
            self.events.push(
                "warn",
                "ledger_acl",
                format!(
                    "拒绝节点 {} 加入账本托管组 [{}]: {}",
                    remote_id.fmt_short(),
                    nid,
                    reason
                ),
            );
            bail!("{reason}");
        }

        Ok((ledger_changed, to_evict))
    }

    pub fn ingest_mesh_sync_and_build_reply(
        self: &Arc<Self>,
        remote_id: EndpointId,
        authenticated_net_id: &str,
        incoming: MeshSyncPayload,
    ) -> Result<MeshSyncPayload> {
        let has_incoming_net = !incoming.network_id.trim().is_empty()
            && self
                .networks
                .read()
                .expect("rwlock poisoned")
                .contains_key(&normalize_network_id(&incoming.network_id));
        let effective_net = if has_incoming_net {
            normalize_network_id(&incoming.network_id)
        } else {
            normalize_network_id(authenticated_net_id)
        };

        let (ledger_changed, _) =
            self.apply_incoming_ledger_sync(remote_id, &effective_net, &incoming)?;

        let inbound_changed = self.record_remote_mesh_payload(remote_id, &effective_net, incoming);
        if inbound_changed || ledger_changed {
            self.refresh_ula_plan();
        }
        let reply = self.build_local_mesh_payload(&effective_net);

        //星型拓扑与CRDT账本实时收敛:新入站成员变更或收到新签名治理操作时，向同网络组所有其他在线节点异步扩散
        let is_unconfigured_inbound = !self
            .slots
            .read()
            .expect("rwlock poisoned")
            .contains_key(&remote_id);
        if ledger_changed || (inbound_changed && is_unconfigured_inbound) {
            self.fanout_mesh_update_to_group(&effective_net, Some(remote_id), reply.clone());
        }

        Ok(reply)
    }

    fn process_outbound_mesh_sync_reply(
        self: &Arc<Self>,
        remote_id: EndpointId,
        net_id: &str,
        reply: MeshSyncPayload,
    ) {
        let Ok((ledger_changed, _)) = self.apply_incoming_ledger_sync(remote_id, net_id, &reply)
        else {
            return;
        };
        let inbound_changed = self.record_remote_mesh_payload(remote_id, net_id, reply);
        if ledger_changed || inbound_changed {
            self.refresh_ula_plan();
        }
        if ledger_changed {
            let next_payload = self.build_local_mesh_payload(net_id);
            self.fanout_mesh_update_to_group(net_id, Some(remote_id), next_payload);
        }
    }

    fn fanout_mesh_update_to_group(
        self: &Arc<Self>,
        net_id: &str,
        exclude_peer: Option<EndpointId>,
        payload: MeshSyncPayload,
    ) {
        let group_token = self.network_token(net_id);

        let mut inbound_targets: Vec<(EndpointId, Arc<ConnectionMux>)> = Vec::new();
        let mut scheduled_ids: HashSet<EndpointId> = HashSet::new();
        {
            let in_meta = self.inbound_meta.read().expect("rwlock poisoned");
            let in_muxes = self.inbound_muxes.read().expect("rwlock poisoned");
            let slots = self.slots.read().expect("rwlock poisoned");
            for (pid, mux) in in_muxes.iter() {
                if exclude_peer == Some(*pid) || !mux.is_alive() {
                    continue;
                }
                let in_same_net = in_meta.get(pid).is_some_and(|m| m.network_id == net_id)
                    || slots.get(pid).is_some_and(|s| s.network_id == net_id);
                if in_same_net {
                    scheduled_ids.insert(*pid);
                    inbound_targets.push((*pid, mux.clone()));
                }
            }
        }

        let outbound_slots: Vec<(EndpointId, Arc<PeerSlot>)> = self
            .slots
            .read()
            .expect("rwlock poisoned")
            .iter()
            .filter(|(pid, slot)| {
                exclude_peer != Some(**pid)
                    && !scheduled_ids.contains(*pid)
                    && slot.network_id == net_id
            })
            .map(|(pid, slot)| (*pid, slot.clone()))
            .collect();

        for (pid, mux) in inbound_targets {
            let pool_c = self.clone();
            let pay_c = payload.clone();
            let tok_c = group_token.clone();
            let nid_c = net_id.to_string();
            tokio::spawn(async move {
                if let Ok(Ok(rep)) = tokio::time::timeout(
                    Duration::from_secs(3),
                    mux.exchange_mesh_sync(&pay_c, tok_c.as_deref()),
                )
                .await
                {
                    pool_c.process_outbound_mesh_sync_reply(pid, &nid_c, rep);
                }
            });
        }

        for (pid, slot) in outbound_slots {
            let pool_c = self.clone();
            let pay_c = payload.clone();
            let tok_c = group_token.clone();
            let nid_c = net_id.to_string();
            tokio::spawn(async move {
                let maybe_mux = slot
                    .mux_lock
                    .lock()
                    .await
                    .clone()
                    .filter(|m| m.is_alive());
                if let Some(mux) = maybe_mux
                    && let Ok(Ok(rep)) = tokio::time::timeout(
                        Duration::from_secs(3),
                        mux.exchange_mesh_sync(&pay_c, tok_c.as_deref()),
                    )
                    .await
                {
                    pool_c.process_outbound_mesh_sync_reply(pid, &nid_c, rep);
                }
            });
        }
    }

    fn record_remote_mesh_payload(
        &self,
        remote_id: EndpointId,
        effective_net: &str,
        incoming: MeshSyncPayload,
    ) -> bool {
        let clean_name = if incoming.node_name.trim().is_empty() {
            format!("peer-{}", remote_id.fmt_short())
        } else {
            incoming.node_name.trim().to_string()
        };

        let next_meta = InboundPeerMeta {
            node_name: clean_name.clone(),
            network_id: effective_net.to_string(),
            ticket: incoming.ticket.clone(),
        };
        let prev_meta = self
            .inbound_meta
            .write()
            .expect("rwlock poisoned")
            .insert(remote_id, next_meta.clone());
        let changed = prev_meta.as_ref() != Some(&next_meta);

        let self_id_str = self.endpoint.id().to_string();
        let configured_ids: std::collections::HashSet<String> = self
            .slots
            .read()
            .expect("rwlock poisoned")
            .keys()
            .map(ToString::to_string)
            .collect();

        let mut disc = self.discovered_members.write().expect("rwlock poisoned");
        for m in incoming.members {
            if m.peer_id == self_id_str || configured_ids.contains(&m.peer_id) {
                continue;
            }
            let Ok(parsed_id) = m.peer_id.parse::<EndpointId>() else {
                continue;
            };
            if self.is_peer_revoked_in_network(parsed_id, effective_net) {
                continue;
            }
            disc.insert(
                (effective_net.to_string(), parsed_id),
                DiscoveredPeerMeta {
                    alias: if m.alias.trim().is_empty() {
                        format!("peer-{}", parsed_id.fmt_short())
                    } else {
                        m.alias.trim().to_string()
                    },
                    peer_id: m.peer_id,
                    network_id: effective_net.to_string(),
                    via_alias: clean_name.clone(),
                    ticket: m.ticket,
                    last_seen: Instant::now(),
                },
            );
        }
        changed
    }

    pub async fn sync_all_connected_peers(self: &Arc<Self>) {
        let peers = self.configured_peers();
        for (_alias, peer_id) in peers {
            let Ok(mux) = self.get_or_connect(peer_id).await else {
                continue;
            };
            let net_id = self
                .slots
                .read()
                .expect("rwlock poisoned")
                .get(&peer_id)
                .map(|s| s.network_id.clone())
                .unwrap_or_else(|| DEFAULT_NETWORK_ID.to_string());
            let token = self.outbound_token_for_peer(peer_id);
            let payload = self.build_local_mesh_payload(&net_id);
            if let Ok(Ok(reply)) = tokio::time::timeout(
                Duration::from_secs(4),
                mux.exchange_mesh_sync(&payload, token.as_deref()),
            )
            .await
            {
                self.process_outbound_mesh_sync_reply(peer_id, &net_id, reply);
            }
        }
    }

    pub fn spawn_background_mesh_sync(self: &Arc<Self>, peer_id: EndpointId, mux: Arc<ConnectionMux>) {
        let net_id = self
            .slots
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
            .map(|s| s.network_id.clone())
            .unwrap_or_else(|| {
                self.inbound_meta
                    .read()
                    .expect("rwlock poisoned")
                    .get(&peer_id)
                    .map(|m| m.network_id.clone())
                    .unwrap_or_else(|| DEFAULT_NETWORK_ID.to_string())
            });
        let token = self.outbound_token_for_peer(peer_id);
        let payload = self.build_local_mesh_payload(&net_id);
        let pool_c = self.clone();

        tokio::spawn(async move {
            if let Ok(Ok(reply)) = tokio::time::timeout(
                Duration::from_secs(4),
                mux.exchange_mesh_sync(&payload, token.as_deref()),
            )
            .await
            {
                pool_c.process_outbound_mesh_sync_reply(peer_id, &net_id, reply);
            }
        });
    }

    pub fn update_physical_nic_snapshot(&self, next: PhysicalInterfaceProfile) {
        self.events.push(
            "info",
            "network",
            format!(
                "检测到物理网卡变更: 接口 {:?} (IPv4: {:?}, IPv6: {:?})",
                next.interface_name, next.ipv4, next.ipv6
            ),
        );
        *self.physical_nic.write().expect("rwlock poisoned") = next;
    }

    ///解析<alias>.xlink或<alias>.<net>.xlink虚拟域名(涵盖静态配置、动态入站连接及MeshSync/签名账本发现的同组成员)
    pub fn resolve_xlink_domain_peer(&self, raw_host: &str) -> Result<EndpointId> {
        let plan = self.ula_plan();
        if let Some(v6) = plan.resolve_domain(raw_host)
            && let Some(entry) = plan.by_ip.get(&v6)
        {
            if self.is_peer_revoked_in_network(entry.peer_id, &entry.network_id) {
                bail!("目标节点 {} 已被移出网络组并吊销访问权限", entry.alias);
            }
            self.ensure_dynamic_peer_slot(entry.peer_id, &entry.alias, &entry.network_id);
            return Ok(entry.peer_id);
        }
        let id = self.resolve_or_register_peer(raw_host)?;
        if self.is_peer_revoked_anywhere(id) {
            bail!("目标节点已被移出网络组并吊销访问权限");
        }
        Ok(id)
    }

    fn find_dynamic_peer_hint(&self, peer_id: EndpointId) -> Option<(String, String)> {
        if let Some(m) = self
            .inbound_meta
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
        {
            return Some((m.network_id.clone(), m.node_name.clone()));
        }
        if let Some(((nid, _), d)) = self
            .discovered_members
            .read()
            .expect("rwlock poisoned")
            .iter()
            .find(|((_, pid), _)| *pid == peer_id)
        {
            return Some((nid.clone(), d.alias.clone()));
        }
        self.ledgers
            .read()
            .expect("rwlock poisoned")
            .iter()
            .find_map(|(nid, store)| {
                store.fold_state().ok().and_then(|st| {
                    st.active_members
                        .get(&peer_id)
                        .map(|e| (nid.clone(), e.alias.clone()))
                })
            })
    }

    fn ensure_dynamic_peer_slot(&self, peer_id: EndpointId, alias_hint: &str, network_id: &str) {
        let nid = normalize_network_id(network_id);
        let ticket_str = self
            .inbound_meta
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
            .and_then(|m| m.ticket.clone())
            .or_else(|| {
                self.discovered_members
                    .read()
                    .expect("rwlock poisoned")
                    .get(&(nid.clone(), peer_id))
                    .and_then(|d| d.ticket.clone())
            })
            .or_else(|| {
                self.ledgers
                    .read()
                    .expect("rwlock poisoned")
                    .get(&nid)
                    .and_then(|s| s.fold_state().ok())
                    .and_then(|st| st.active_members.get(&peer_id).and_then(|e| e.ticket_hint.clone()))
            });

        let addr = ticket_str
            .as_deref()
            .and_then(|t| XlinkTicket::decode(t).ok())
            .and_then(|t| t.to_endpoint_addr().ok())
            .unwrap_or_else(|| EndpointAddr::new(peer_id));
        let custom_token = self
            .networks
            .read()
            .expect("rwlock poisoned")
            .get(&nid)
            .and_then(|n| n.token.as_deref())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(ToString::to_string);

        self.register_peer_in_network(alias_hint.to_string(), addr, nid, custom_token);
    }

    /// Resolves a peer alias (`office-mac`), raw `EndpointId`, or `xlk1:...` ticket into an `EndpointId`,
    /// dynamically registering ad-hoc peers when needed.
    pub fn resolve_or_register_peer(&self, target: &str) -> Result<EndpointId> {
        let trimmed = target.trim();
        let lower = trimmed.to_ascii_lowercase();
        let stripped = lower.strip_suffix(".xlink").unwrap_or(&lower);

        if let Some(&id) = self
            .alias_to_id
            .read()
            .expect("rwlock poisoned")
            .get(stripped)
        {
            return Ok(id);
        }
        if let Some((alias_part, _net_part)) = stripped.rsplit_once('.')
            && let Some(&id) = self
                .alias_to_id
                .read()
                .expect("rwlock poisoned")
                .get(alias_part)
        {
            return Ok(id);
        }

        let candidate_alias = stripped
            .rsplit_once('.')
            .map(|(a, _)| a)
            .unwrap_or(stripped);
        if let Some((pid, nid, alias)) = self
            .inbound_meta
            .read()
            .expect("rwlock poisoned")
            .iter()
            .find_map(|(pid, m)| {
                m.node_name
                    .eq_ignore_ascii_case(candidate_alias)
                    .then(|| (*pid, m.network_id.clone(), m.node_name.clone()))
            })
        {
            self.ensure_dynamic_peer_slot(pid, &alias, &nid);
            return Ok(pid);
        }
        if let Some((pid, nid, alias)) = self
            .discovered_members
            .read()
            .expect("rwlock poisoned")
            .iter()
            .find_map(|((nid, pid), d)| {
                d.alias
                    .eq_ignore_ascii_case(candidate_alias)
                    .then(|| (*pid, nid.clone(), d.alias.clone()))
            })
        {
            self.ensure_dynamic_peer_slot(pid, &alias, &nid);
            return Ok(pid);
        }
        if let Some((pid, nid, alias)) = self
            .ledgers
            .read()
            .expect("rwlock poisoned")
            .iter()
            .find_map(|(nid, store)| {
                store.fold_state().ok().and_then(|st| {
                    st.active_members.values().find_map(|e| {
                        (e.peer_id != self.endpoint.id()
                            && e.alias.eq_ignore_ascii_case(candidate_alias))
                        .then(|| (e.peer_id, nid.clone(), e.alias.clone()))
                    })
                })
            })
        {
            self.ensure_dynamic_peer_slot(pid, &alias, &nid);
            return Ok(pid);
        }

        if trimmed.starts_with("xlk1:") {
            let addr = XlinkTicket::decode(trimmed)?.to_endpoint_addr()?;
            let id = addr.id;
            self.register_peer(id.fmt_short().to_string(), addr);
            return Ok(id);
        }

        let id: EndpointId = trimmed
            .parse()
            .with_context(|| format!("Unknown peer alias or invalid EndpointId '{trimmed}'"))?;
        if let Some((nid, alias)) = self.find_dynamic_peer_hint(id) {
            self.ensure_dynamic_peer_slot(id, &alias, &nid);
        } else {
            self.register_peer(id.fmt_short().to_string(), EndpointAddr::new(id));
        }
        Ok(id)
    }

    pub fn register_peer(&self, alias: String, addr: EndpointAddr) {
        self.register_peer_in_network(alias, addr, DEFAULT_NETWORK_ID.to_string(), None);
    }

    fn register_peer_in_network(
        &self,
        alias: String,
        addr: EndpointAddr,
        network_id: String,
        custom_token: Option<String>,
    ) {
        let id = addr.id;
        self.alias_to_id
            .write()
            .expect("rwlock poisoned")
            .entry(alias.to_ascii_lowercase())
            .or_insert(id);

        let mut slots = self.slots.write().expect("rwlock poisoned");
        if let Some(existing) = slots.get(&id) {
            let mut cur = existing.addr.write().expect("rwlock poisoned");
            for a in addr.addrs {
                cur.addrs.insert(a);
            }
        } else {
            slots.insert(
                id,
                Arc::new(PeerSlot {
                    alias,
                    network_id,
                    custom_token,
                    forward_count: 0,
                    route_count: 0,
                    addr: RwLock::new(addr),
                    mux_lock: Arc::new(Mutex::new(None)),
                }),
            );
        }
    }

    /// Singleflight connection acquisition: returns an alive `ConnectionMux` or establishes a new
    /// P2P QUIC connection while coalescing concurrent callers for the same peer.
    pub async fn get_or_connect(self: &Arc<Self>, peer_id: EndpointId) -> Result<Arc<ConnectionMux>> {
        if self.is_peer_revoked_anywhere(peer_id) {
            bail!("目标节点 {} 已被移出网络组并处于吊销名单中", peer_id.fmt_short());
        }
        let slot = {
            let existing = self
                .slots
                .read()
                .expect("rwlock poisoned")
                .get(&peer_id)
                .cloned();
            if let Some(ref s) = existing
                && s.addr.read().expect("rwlock poisoned").addrs.is_empty()
            {
                self.ensure_dynamic_peer_slot(peer_id, &s.alias, &s.network_id);
            }
            existing
        }
        .unwrap_or_else(|| {
            if let Some((nid, alias)) = self.find_dynamic_peer_hint(peer_id) {
                self.ensure_dynamic_peer_slot(peer_id, &alias, &nid);
            } else {
                let addr = EndpointAddr::new(peer_id);
                self.register_peer(peer_id.fmt_short().to_string(), addr);
            }
            self.slots
                .read()
                .expect("rwlock poisoned")
                .get(&peer_id)
                .cloned()
                .expect("just registered peer slot")
        });
        if self.is_peer_revoked_in_network(peer_id, &slot.network_id) {
            bail!(
                "目标节点 {} 已被移出网络组 [{}] 并吊销访问权限",
                slot.alias,
                slot.network_id
            );
        }

        //快速无锁路径:若inbound_muxes中已存在活跃的物理直连Mux，直接返回
        let inbound_candidate = self
            .inbound_muxes
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
            .cloned()
            .filter(|m| m.is_alive());
        if let Some(ref in_mux) = inbound_candidate
            && in_mux.is_direct_path()
        {
            return Ok(in_mux.clone());
        }

        let mut guard = slot.mux_lock.lock().await;
        let slot_candidate = guard.as_ref().cloned().filter(|m| m.is_alive());
        if let Some(best) = select_best_alive_mux(slot_candidate.as_ref(), inbound_candidate.as_ref())
        {
            if best.is_relay_path() {
                self.maybe_spawn_direct_upgrade(peer_id, best.clone());
            }
            return Ok(best);
        }

        let target_addr = slot.addr.read().expect("rwlock poisoned").clone();
        info!(
            alias = %slot.alias,
            peer_id = %peer_id.fmt_short(),
            known_addrs = target_addr.addrs.len(),
            "Dialing P2P QUIC connection to peer"
        );

        let conn = match self.endpoint.connect(target_addr, XLINK_ALPN).await {
            Ok(c) => c,
            Err(err) => {
                self.events.push(
                    "warn",
                    "peer",
                    format!(
                        "连接节点 {} ({}) 失败: {err:#}",
                        slot.alias,
                        peer_id.fmt_short()
                    ),
                );
                return Err(err).with_context(|| {
                    format!("Failed to establish QUIC connection to {}", slot.alias)
                });
            }
        };

        let mux = ConnectionMux::spawn_with_pool(
            self.endpoint.id(),
            conn,
            self.acl.clone(),
            self.events.clone(),
            Some(Arc::downgrade(self)),
            Some(self.direct_registry.clone()),
        );
        let (path_kind, sel_addr, rtt, mtu) = mux.inspect_path_summary();
        info!(
            alias = %slot.alias,
            path = %path_kind,
            addr = ?sel_addr,
            rtt_ms = ?rtt,
            datagram_mtu = ?mtu,
            "P2P QUIC connection established"
        );
        self.events.push(
            "info",
            "peer",
            format!(
                "已连接节点 {} ({}) 路径={} 地址={} RTT={}",
                slot.alias,
                peer_id.fmt_short(),
                path_kind,
                sel_addr.as_deref().unwrap_or("-"),
                rtt.map(|v| format!("{v:.1}ms")).unwrap_or_else(|| "-".to_string())
            ),
        );

        if self.is_ledger_network(&slot.network_id) {
            let token = self.outbound_token_for_peer(peer_id);
            let payload = self.build_local_mesh_payload(&slot.network_id);
            match tokio::time::timeout(
                Duration::from_secs(4),
                mux.exchange_mesh_sync(&payload, token.as_deref()),
            )
            .await
            {
                Ok(Ok(reply)) => {
                    if let Err(e) =
                        self.apply_incoming_ledger_sync(peer_id, &slot.network_id, &reply)
                    {
                        mux.shutdown().await;
                        return Err(e);
                    }
                    let inbound_changed =
                        self.record_remote_mesh_payload(peer_id, &slot.network_id, reply);
                    if inbound_changed {
                        self.refresh_ula_plan();
                    }
                }
                Ok(Err(sync_err)) => {
                    mux.shutdown().await;
                    return Err(sync_err).with_context(|| {
                        format!("节点 {} 签名账本入组鉴权握手被对端拒绝", slot.alias)
                    });
                }
                Err(_) => {
                    mux.shutdown().await;
                    bail!("节点 {} 签名账本入组鉴权握手超时", slot.alias);
                }
            }
            *guard = Some(mux.clone());
            drop(guard);
        } else {
            *guard = Some(mux.clone());
            drop(guard);
            self.spawn_background_mesh_sync(peer_id, mux.clone());
        }
        if mux.is_relay_path() {
            self.maybe_spawn_direct_upgrade(peer_id, mux.clone());
        }
        Ok(mux)
    }

    pub fn set_punch_environment_overrides(&self, overrides: Option<PunchEnvironmentOverrides>) {
        *self.punch_overrides.write().expect("rwlock poisoned") = overrides;
    }

    fn try_acquire_punch_guard(&self, peer_id: EndpointId, is_responder: bool) -> bool {
        let mut states = self.punch_states.write().expect("rwlock poisoned");
        let entry = states.entry(peer_id).or_default();
        if entry.in_flight {
            return false;
        }
        if !is_responder {
            if entry
                .legacy_unsupported_until
                .is_some_and(|until| Instant::now() < until)
            {
                return false;
            }
            let cooldown = if self.punch_overrides.read().expect("rwlock poisoned").is_some() {
                Duration::from_millis(600)
            } else {
                Duration::from_secs(15)
            };
            if entry
                .last_attempt
                .is_some_and(|last| last.elapsed() < cooldown)
            {
                return false;
            }
            entry.last_attempt = Some(Instant::now());
        }
        entry.in_flight = true;
        true
    }

    fn release_punch_guard(&self, peer_id: EndpointId, mark_legacy_unsupported: bool) {
        let mut states = self.punch_states.write().expect("rwlock poisoned");
        let entry = states.entry(peer_id).or_default();
        entry.in_flight = false;
        if mark_legacy_unsupported {
            entry.legacy_unsupported_until = Some(Instant::now() + Duration::from_secs(600));
        }
    }

    pub fn is_punch_in_flight(&self, peer_id: EndpointId) -> bool {
        self.punch_states
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
            .is_some_and(|s| s.in_flight)
    }

    async fn handle_incoming_nat_punch(
        &self,
        remote_id: EndpointId,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> Result<()> {
        let nic = self.physical_nic_snapshot();
        let overrides = self.punch_overrides.read().expect("rwlock poisoned").clone();
        let _link = run_responder_coordinated_punch(
            self.endpoint.id(),
            remote_id,
            &nic,
            &self.nat_profile,
            &self.direct_registry,
            overrides.as_ref(),
            send,
            recv,
        )
        .await?;
        Ok(())
    }

    ///当检测到对等节点当前仅通过RELAY中继连通时，后台异步触发协调式自适应NAT穿透并热切换至物理直连QUIC连接
    pub fn maybe_spawn_direct_upgrade(
        self: &Arc<Self>,
        peer_id: EndpointId,
        relay_mux: Arc<ConnectionMux>,
    ) {
        if !relay_mux.is_alive() || !relay_mux.is_relay_path() {
            return;
        }
        let pool = self.clone();
        tokio::spawn(async move {
            //对称双端同时上线时让EndpointId较大的一方延迟350ms，避免双端同时发起NatPunch信令碰撞
            if pool.endpoint.id().as_bytes() > peer_id.as_bytes() {
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
            let _ = pool.upgrade_peer_to_direct(peer_id, Some(relay_mux)).await;
        });
    }

    pub async fn upgrade_peer_to_direct(
        self: &Arc<Self>,
        peer_id: EndpointId,
        relay_mux_hint: Option<Arc<ConnectionMux>>,
    ) -> Result<Option<Arc<ConnectionMux>>> {
        //若已经有活跃直连路径则无需重复穿透
        if let Some(in_mux) = self
            .inbound_muxes
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
            .cloned()
            && in_mux.is_alive()
            && in_mux.is_direct_path()
        {
            return Ok(Some(in_mux));
        }

        let Some(slot) = self
            .slots
            .read()
            .expect("rwlock poisoned")
            .get(&peer_id)
            .cloned()
        else {
            return Ok(None);
        };

        let relay_mux = match relay_mux_hint {
            Some(m) if m.is_alive() => m,
            _ => {
                let guard = slot.mux_lock.lock().await;
                let in_cand = self
                    .inbound_muxes
                    .read()
                    .expect("rwlock poisoned")
                    .get(&peer_id)
                    .cloned()
                    .filter(|m| m.is_alive());
                let slot_cand = guard.as_ref().cloned().filter(|m| m.is_alive());
                match select_best_alive_mux(slot_cand.as_ref(), in_cand.as_ref()) {
                    Some(m) if m.is_direct_path() => return Ok(Some(m)),
                    Some(m) => m,
                    None => return Ok(None),
                }
            }
        };

        if !self.try_acquire_punch_guard(peer_id, false) {
            return Ok(None);
        }

        let token = self.outbound_token_for_peer(peer_id);
        let outcome = self
            .execute_initiator_direct_upgrade(&slot, peer_id, &relay_mux, token.as_deref())
            .await;

        match outcome {
            Ok((direct_mux, mark_legacy)) => {
                self.release_punch_guard(peer_id, mark_legacy);
                Ok(direct_mux)
            }
            Err(err) => {
                let err_text = format!("{err:#}");
                let dual_random_nat4 = err_text.contains("strictly random-port Symmetric NAT4");
                self.release_punch_guard(peer_id, dual_random_nat4);
                self.events.push(
                    if dual_random_nat4 { "info" } else { "warn" },
                    "nat_punch",
                    format!(
                        "节点 {} 自适应NAT穿透未命中，继续保持中继并择机重试: {err_text}",
                        slot.alias
                    ),
                );
                debug!(
                    alias = %slot.alias,
                    peer = %peer_id.fmt_short(),
                    "Background RELAY -> DIRECT upgrade attempt skipped: {err_text}"
                );
                Err(err)
            }
        }
    }

    async fn execute_initiator_direct_upgrade(
        self: &Arc<Self>,
        slot: &Arc<PeerSlot>,
        peer_id: EndpointId,
        relay_mux: &Arc<ConnectionMux>,
        token: Option<&str>,
    ) -> Result<(Option<Arc<ConnectionMux>>, bool)> {
        let (mut send, mut recv) = relay_mux
            .conn()
            .open_bi()
            .await
            .context("Failed to open NatPunch control stream")?;
        let _ = send.set_priority(StreamPriority::Interactive as i32);

        let req = relay_mux.build_auth_request(StreamCommand::NatPunch, 0, "nat-punch", 0, token);
        req.write_to(&mut send).await?;
        let resp = match OpenResponse::read_from(&mut recv).await {
            Ok(r) => r,
            Err(eof_err) => {
                //兼容尚未升级至自适应穿透协议的旧版本(<v0.1.12)对端节点:静默标记并保持既有中继连接零中断
                debug!(
                    alias = %slot.alias,
                    error = %eof_err,
                    "Remote peer closed NatPunch stream (likely legacy peer); keeping relay connection"
                );
                return Ok((None, true));
            }
        };
        if resp.status != ResponseStatus::Ok {
            bail!("Remote peer declined NatPunch: {}", resp.message);
        }

        let nic = self.physical_nic_snapshot();
        let overrides = self.punch_overrides.read().expect("rwlock poisoned").clone();
        let link = run_initiator_coordinated_punch(
            self.endpoint.id(),
            peer_id,
            &nic,
            &self.nat_profile,
            &self.direct_registry,
            overrides.as_ref(),
            &mut send,
            &mut recv,
        )
        .await?;
        let _ = send.finish();

        let direct_target = EndpointAddr::from_parts(
            peer_id,
            [TransportAddr::Custom(link.remote_custom_addr.clone())],
        );
        let direct_conn = match tokio::time::timeout(
            Duration::from_secs(4),
            self.direct_endpoint.connect(direct_target, XLINK_ALPN),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                self.direct_registry.remove_peer_links(peer_id);
                return Err(e).context("Direct QUIC connect over punched link failed");
            }
            Err(_) => {
                self.direct_registry.remove_peer_links(peer_id);
                bail!("Direct QUIC connect over punched link timed out");
            }
        };

        let direct_mux = ConnectionMux::spawn_with_pool(
            self.direct_endpoint.id(),
            direct_conn,
            self.acl.clone(),
            self.events.clone(),
            Some(Arc::downgrade(self)),
            Some(self.direct_registry.clone()),
        );

        let direct_rtt = tokio::time::timeout(Duration::from_secs(2), direct_mux.ping(token))
            .await
            .context("Direct QUIC ping verification timed out")??;

        {
            let mut guard = slot.mux_lock.lock().await;
            *guard = Some(direct_mux.clone());
        }
        {
            let mut in_guard = self.inbound_muxes.write().expect("rwlock poisoned");
            if in_guard
                .get(&peer_id)
                .is_some_and(|prev| !prev.is_alive() || prev.is_relay_path())
            {
                in_guard.insert(peer_id, direct_mux.clone());
            }
        }

        let rtt_ms = direct_rtt.as_secs_f64() * 1000.0;
        info!(
            alias = %slot.alias,
            mode = %link.path_class.label(),
            remote_addr = %link.remote_addr,
            rtt_ms,
            "Upgraded RELAY connection to direct physical QUIC link"
        );
        self.events.push(
            "info",
            "nat_punch",
            format!(
                "节点 {} 已由中继无缝升级为物理直连: 模式={} 地址={} RTT={:.1}ms",
                slot.alias,
                link.path_class.label(),
                link.remote_addr,
                rtt_ms
            ),
        );

        Ok((Some(direct_mux), false))
    }

    ///解析群组治理操作指定的目标对等节点(支持别名、EndpointId或xlk1:凭证)
    fn resolve_governance_target_peer(
        &self,
        network_id: &str,
        target_peer: &str,
    ) -> Result<(EndpointId, String, Option<String>)> {
        let trimmed = target_peer.trim();
        let nid = normalize_network_id(network_id);

        if trimmed.starts_with("xlk1:") {
            let decoded = XlinkTicket::decode(trimmed)?;
            let addr = decoded.to_endpoint_addr()?;
            return Ok((
                addr.id,
                format!("peer-{}", addr.id.fmt_short()),
                Some(trimmed.to_string()),
            ));
        }

        if let Ok(parsed_id) = trimmed.parse::<EndpointId>() {
            if let Some(slot) = self.slots.read().expect("rwlock poisoned").get(&parsed_id) {
                let addr = slot.addr.read().expect("rwlock poisoned").clone();
                let t = XlinkTicket::from_endpoint_addr(&addr).encode().ok();
                return Ok((parsed_id, slot.alias.clone(), t));
            }
            if let Some(meta) = self
                .inbound_meta
                .read()
                .expect("rwlock poisoned")
                .get(&parsed_id)
            {
                return Ok((parsed_id, meta.node_name.clone(), meta.ticket.clone()));
            }
            if let Some(d) = self
                .discovered_members
                .read()
                .expect("rwlock poisoned")
                .get(&(nid.clone(), parsed_id))
            {
                return Ok((parsed_id, d.alias.clone(), d.ticket.clone()));
            }
            if let Some(entry) = self
                .ledgers
                .read()
                .expect("rwlock poisoned")
                .get(&nid)
                .and_then(|s| s.fold_state().ok())
                .and_then(|st| st.active_members.get(&parsed_id).cloned())
            {
                return Ok((parsed_id, entry.alias, entry.ticket_hint));
            }
            return Ok((parsed_id, format!("peer-{}", parsed_id.fmt_short()), None));
        }

        let lower = trimmed.to_ascii_lowercase();
        let clean = lower.strip_suffix(".xlink").unwrap_or(&lower);
        if let Some(&pid) = self.alias_to_id.read().expect("rwlock poisoned").get(clean)
            && let Some(slot) = self.slots.read().expect("rwlock poisoned").get(&pid)
        {
            let addr = slot.addr.read().expect("rwlock poisoned").clone();
            let t = XlinkTicket::from_endpoint_addr(&addr).encode().ok();
            return Ok((pid, slot.alias.clone(), t));
        }
        if let Some((pid, meta)) = self
            .inbound_meta
            .read()
            .expect("rwlock poisoned")
            .iter()
            .find(|(_, m)| m.network_id == nid && m.node_name.eq_ignore_ascii_case(clean))
        {
            return Ok((*pid, meta.node_name.clone(), meta.ticket.clone()));
        }
        if let Some(((_, pid), d)) = self
            .discovered_members
            .read()
            .expect("rwlock poisoned")
            .iter()
            .find(|((dnid, _), d)| dnid == &nid && d.alias.eq_ignore_ascii_case(clean))
        {
            return Ok((*pid, d.alias.clone(), d.ticket.clone()));
        }
        if let Some(entry) = self
            .ledgers
            .read()
            .expect("rwlock poisoned")
            .get(&nid)
            .and_then(|s| s.fold_state().ok())
            .and_then(|st| {
                st.active_members
                    .values()
                    .find(|e| e.alias.eq_ignore_ascii_case(clean))
                    .cloned()
            })
        {
            return Ok((entry.peer_id, entry.alias, entry.ticket_hint));
        }

        bail!("未在网络组 [{nid}] 中找到目标节点 '{trimmed}'")
    }

    ///签发网络组入组邀请码:PSK组生成xlknet1:，签名账本组由群主或管理员签发含多引导节点与离线通行证的xlknet2:
    pub fn export_group_invite(
        &self,
        cfg: &XlinkConfig,
        network_id: &str,
        bound_peer: Option<&str>,
        assigned_alias: Option<String>,
        ttl_secs: Option<u64>,
    ) -> Result<String> {
        let nid = normalize_network_id(network_id);
        let eff_nets = cfg.effective_networks();
        let net = eff_nets
            .get(&nid)
            .ok_or_else(|| anyhow!("未找到Overlay网络组 '{nid}'"))?;
        let token = cfg
            .effective_token_for_network(&nid)
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| anyhow!("该网络组未配置有效密钥，无法生成邀请码"))?;

        let my_ticket = self.ticket.encode()?;
        let my_alias = self.node_name.read().expect("rwlock poisoned").clone();

        if net.governance == NetworkGovernanceMode::Psk {
            return OverlayInviteTicket {
                network_id: nid,
                network_name: net.name.clone(),
                ula_subnet: net.ula_subnet.clone(),
                token: Some(token),
                bootstrap_alias: my_alias,
                bootstrap_ticket: my_ticket,
            }
            .encode();
        }

        let bound_peer_id = match bound_peer.map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(raw) if raw.starts_with("xlk1:") => {
                Some(XlinkTicket::decode(raw)?.to_endpoint_addr()?.id)
            }
            Some(raw) => Some(
                raw.parse::<EndpointId>()
                    .with_context(|| format!("无效的目标设备公钥或Ticket '{raw}'"))?,
            ),
        };

        let mut bootstrap_peers = vec![BootstrapPeerEntry {
            alias: my_alias.clone(),
            ticket: my_ticket.clone(),
        }];
        let mut seen_boot_ids: HashSet<EndpointId> = HashSet::from([self.endpoint.id()]);

        for slot in self.slots.read().expect("rwlock poisoned").values() {
            if bootstrap_peers.len() >= 4 || slot.network_id != nid {
                continue;
            }
            let addr = slot.addr.read().expect("rwlock poisoned").clone();
            if seen_boot_ids.insert(addr.id)
                && !self.is_peer_revoked_in_network(addr.id, &nid)
                && let Ok(t) = XlinkTicket::from_endpoint_addr(&addr).encode()
            {
                bootstrap_peers.push(BootstrapPeerEntry {
                    alias: slot.alias.clone(),
                    ticket: t,
                });
            }
        }

        for (pid, meta) in self.inbound_meta.read().expect("rwlock poisoned").iter() {
            if bootstrap_peers.len() >= 4 || meta.network_id != nid {
                continue;
            }
            if seen_boot_ids.insert(*pid)
                && !self.is_peer_revoked_in_network(*pid, &nid)
                && let Some(ref t) = meta.ticket
            {
                bootstrap_peers.push(BootstrapPeerEntry {
                    alias: meta.node_name.clone(),
                    ticket: t.clone(),
                });
            }
        }

        let mut guard = self.ledgers.write().expect("rwlock poisoned");
        let store = guard
            .get_mut(&nid)
            .ok_or_else(|| anyhow!("网络组 [{nid}] 签名账本尚未初始化"))?;
        let join_grant = store.issue_join_grant(
            &self.node_secret_key,
            bound_peer_id,
            assigned_alias,
            ttl_secs,
        )?;
        store.save_to_dir(&self.state_dir)?;

        let genesis = store.genesis.clone();
        let gov_ops = store.ops.values().cloned().collect();

        OverlayLedgerInviteTicket {
            network_id: nid,
            network_name: net.name.clone(),
            ula_subnet: net.ula_subnet.clone(),
            token,
            bootstrap_alias: my_alias,
            bootstrap_ticket: my_ticket,
            bootstrap_peers,
            genesis,
            gov_ops,
            join_grant,
        }
        .encode()
    }

    ///任免联合群主、管理员或普通成员角色，签发CRDT操作并立即向全组广播
    pub fn set_group_member_role(
        self: &Arc<Self>,
        network_id: &str,
        target_peer: &str,
        alias_override: Option<String>,
        role: GroupRole,
    ) -> Result<FoldedGovernanceState> {
        let nid = normalize_network_id(network_id);
        let (target_id, resolved_alias, ticket_hint) =
            self.resolve_governance_target_peer(&nid, target_peer)?;
        let final_alias = alias_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(resolved_alias);

        let after = {
            let mut guard = self.ledgers.write().expect("rwlock poisoned");
            let store = guard
                .get_mut(&nid)
                .ok_or_else(|| anyhow!("网络组 [{nid}] 未启用群主签名账本治理模式"))?;
            let (_, state) = store.append_signed_action(
                &self.node_secret_key,
                GovAction::SetMemberRole {
                    target: target_id,
                    alias: final_alias.clone(),
                    role,
                    ticket_hint,
                },
            )?;
            store.save_to_dir(&self.state_dir)?;
            state
        };

        self.refresh_ula_plan();
        let payload = self.build_local_mesh_payload(&nid);
        self.fanout_mesh_update_to_group(&nid, None, payload);
        self.events.push(
            "info",
            "ledger",
            format!(
                "已在组 [{}] 将节点 {} ({}) 角色设为 {}",
                nid,
                final_alias,
                target_id.fmt_short(),
                role.as_str()
            ),
        );
        Ok(after)
    }

    ///从签名账本托管组中移出并吊销成员:签发RevokeMember、广播全组并毫秒级断开该节点所有QUIC连接
    pub fn kick_group_member(
        self: &Arc<Self>,
        network_id: &str,
        target_peer: &str,
        reason: Option<String>,
    ) -> Result<EndpointId> {
        let nid = normalize_network_id(network_id);
        let (target_id, resolved_alias, _) =
            self.resolve_governance_target_peer(&nid, target_peer)?;

        {
            let mut guard = self.ledgers.write().expect("rwlock poisoned");
            let store = guard
                .get_mut(&nid)
                .ok_or_else(|| anyhow!("网络组 [{nid}] 未启用群主签名账本治理模式"))?;
            let _ = store.append_signed_action(
                &self.node_secret_key,
                GovAction::RevokeMember {
                    target: target_id,
                    reason: reason.clone(),
                },
            )?;
            store.save_to_dir(&self.state_dir)?;
        }

        let payload = self.build_local_mesh_payload(&nid);
        self.fanout_mesh_update_to_group(&nid, Some(target_id), payload);
        self.evict_revoked_peers(&nid, &[target_id]);
        self.events.push(
            "info",
            "ledger",
            format!(
                "已从组 [{}] 移出并吊销节点 {} ({})",
                nid,
                resolved_alias,
                target_id.fmt_short()
            ),
        );
        Ok(target_id)
    }

    ///作废一张已签发的入组邀请通行证并立即同步全组
    pub fn revoke_group_grant(self: &Arc<Self>, network_id: &str, grant_id: &str) -> Result<()> {
        let nid = normalize_network_id(network_id);
        let clean_gid = grant_id.trim();
        if clean_gid.is_empty() {
            bail!("邀请码标识不能为空");
        }
        {
            let mut guard = self.ledgers.write().expect("rwlock poisoned");
            let store = guard
                .get_mut(&nid)
                .ok_or_else(|| anyhow!("网络组 [{nid}] 未启用群主签名账本治理模式"))?;
            let _ = store.append_signed_action(
                &self.node_secret_key,
                GovAction::RevokeGrant {
                    grant_id: clean_gid.to_string(),
                },
            )?;
            store.save_to_dir(&self.state_dir)?;
        }
        let payload = self.build_local_mesh_payload(&nid);
        self.fanout_mesh_update_to_group(&nid, None, payload);
        self.events.push(
            "info",
            "ledger",
            format!("已在组 [{nid}] 作废入组邀请码 {clean_gid}"),
        );
        Ok(())
    }

    ///将既有PSK对等网络组原地升级为零服务器群主签名账本托管(自动吸纳当前全部已连接与已配置成员)
    pub fn upgrade_group_to_ledger(
        self: &Arc<Self>,
        network_id: &str,
        net_name: &str,
        ula_subnet: Option<String>,
    ) -> Result<String> {
        let nid = normalize_network_id(network_id);
        let my_alias = self.node_name.read().expect("rwlock poisoned").clone();
        let my_ticket = self.ticket.encode().ok();

        let mut initial_members: Vec<(EndpointId, String, Option<String>)> = Vec::new();
        let mut seen: HashSet<EndpointId> = HashSet::from([self.endpoint.id()]);

        for slot in self.slots.read().expect("rwlock poisoned").values() {
            if slot.network_id == nid {
                let addr = slot.addr.read().expect("rwlock poisoned").clone();
                if seen.insert(addr.id) {
                    let t = XlinkTicket::from_endpoint_addr(&addr).encode().ok();
                    initial_members.push((addr.id, slot.alias.clone(), t));
                }
            }
        }
        for (pid, meta) in self.inbound_meta.read().expect("rwlock poisoned").iter() {
            if meta.network_id == nid && seen.insert(*pid) {
                initial_members.push((*pid, meta.node_name.clone(), meta.ticket.clone()));
            }
        }
        for ((dnid, pid), d) in self
            .discovered_members
            .read()
            .expect("rwlock poisoned")
            .iter()
        {
            if dnid == &nid && seen.insert(*pid) {
                initial_members.push((*pid, d.alias.clone(), d.ticket.clone()));
            }
        }

        let store = GroupLedgerStore::create_new(
            &nid,
            net_name,
            ula_subnet,
            &my_alias,
            my_ticket,
            &self.node_secret_key,
            &initial_members,
        )?;
        let g_hash = store.genesis.genesis_hash();
        store.save_to_dir(&self.state_dir)?;
        self.ledgers
            .write()
            .expect("rwlock poisoned")
            .insert(nid.clone(), store);
        self.events.push(
            "info",
            "ledger",
            format!(
                "网络组 [{nid}] 已升级为群主签名账本托管，初始纳入 {} 个成员节点",
                1 + initial_members.len()
            ),
        );
        Ok(g_hash)
    }

    pub async fn collect_status(
        &self,
        socks5_listen: Option<SocketAddr>,
        virtual_dns: VirtualDnsStatus,
        active_forwards: Vec<String>,
    ) -> NodeStatusReport {
        let slots: Vec<Arc<PeerSlot>> = self
            .slots
            .read()
            .expect("rwlock poisoned")
            .values()
            .cloned()
            .collect();

        let ula_plan = self.ula_plan();
        let networks = self.networks.read().expect("rwlock poisoned").clone();
        let has_global_psk = self.outbound_token().is_some();
        let node_name = self.node_name.read().expect("rwlock poisoned").clone();

        let mut peers = Vec::new();
        let mut seen_ids = Vec::new();
        let mut members_by_net: BTreeMap<String, Vec<OverlayMemberReport>> = BTreeMap::new();

        for slot in slots {
            let addr = slot.addr.read().expect("rwlock poisoned").clone();
            if self.is_peer_revoked_in_network(addr.id, &slot.network_id) {
                continue;
            }
            seen_ids.push(addr.id);
            let slot_cand = slot
                .mux_lock
                .lock()
                .await
                .clone()
                .filter(|m| m.is_alive());
            let in_cand = self
                .inbound_muxes
                .read()
                .expect("rwlock poisoned")
                .get(&addr.id)
                .cloned()
                .filter(|m| m.is_alive());
            let maybe_mux = select_best_alive_mux(slot_cand.as_ref(), in_cand.as_ref());

            let telem = if let Some(mux) = maybe_mux
                && mux.is_alive()
            {
                mux.collect_telemetry(&slot.alias).await
            } else {
                PeerLinkTelemetry {
                    alias: slot.alias.clone(),
                    peer_id: addr.id.to_string(),
                    connected: false,
                    path_kind: "IDLE".to_string(),
                    selected_addr: None,
                    rtt_ms: None,
                    max_datagram_mtu: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    tx_mbps: 0.0,
                    rx_mbps: 0.0,
                }
            };

            let lower_alias = slot.alias.to_ascii_lowercase();
            let ula_entry = ula_plan.by_alias.get(&lower_alias);
            let domain = format!("{lower_alias}{VIRTUAL_DOMAIN_SUFFIX}");
            let network_domain = format!("{lower_alias}.{}{VIRTUAL_DOMAIN_SUFFIX}", slot.network_id);
            let ticket = XlinkTicket::from_endpoint_addr(&addr).encode().ok();

            members_by_net
                .entry(slot.network_id.clone())
                .or_default()
                .push(OverlayMemberReport {
                    alias: slot.alias.clone(),
                    peer_id: telem.peer_id.clone(),
                    network_id: slot.network_id.clone(),
                    role: "configured".to_string(),
                    member_role: None,
                    via_peer: None,
                    ticket,
                    domain,
                    network_domain,
                    ula_ipv6: ula_entry.map(|u| u.ula_ip.to_string()),
                    connected: telem.connected,
                    path_kind: telem.path_kind.clone(),
                    selected_addr: telem.selected_addr.clone(),
                    rtt_ms: telem.rtt_ms,
                    max_datagram_mtu: telem.max_datagram_mtu,
                    tx_mbps: telem.tx_mbps,
                    rx_mbps: telem.rx_mbps,
                    forward_count: slot.forward_count,
                    route_count: slot.route_count,
                });

            peers.push(telem);
        }

        // Include any active inbound peers not pre-listed in slots (resolved to human-readable node_name via MeshSync)
        let inbound_snapshot: Vec<(EndpointId, Arc<ConnectionMux>)> = self
            .inbound_muxes
            .read()
            .expect("rwlock poisoned")
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let inbound_meta_map = self.inbound_meta.read().expect("rwlock poisoned").clone();

        for (id, mux) in inbound_snapshot {
            if !seen_ids.contains(&id) && mux.is_alive() {
                seen_ids.push(id);
                let meta = inbound_meta_map.get(&id);
                let display_alias = meta
                    .map(|m| m.node_name.clone())
                    .unwrap_or_else(|| format!("inbound-{}", id.fmt_short()));
                let net_id = meta
                    .map(|m| m.network_id.clone())
                    .unwrap_or_else(|| DEFAULT_NETWORK_ID.to_string());
                if self.is_peer_revoked_in_network(id, &net_id) {
                    continue;
                }
                let telem = mux.collect_telemetry(&display_alias).await;
                let clean_slug = display_alias.to_ascii_lowercase();
                let ula_entry = ula_plan.by_alias.get(&clean_slug);

                members_by_net
                    .entry(net_id.clone())
                    .or_default()
                    .push(OverlayMemberReport {
                        alias: display_alias.clone(),
                        peer_id: telem.peer_id.clone(),
                        network_id: net_id.clone(),
                        role: "inbound".to_string(),
                        member_role: None,
                        via_peer: None,
                        ticket: meta.and_then(|m| m.ticket.clone()),
                        domain: format!("{clean_slug}{VIRTUAL_DOMAIN_SUFFIX}"),
                        network_domain: format!("{clean_slug}.{net_id}{VIRTUAL_DOMAIN_SUFFIX}"),
                        ula_ipv6: ula_entry.map(|u| u.ula_ip.to_string()),
                        connected: telem.connected,
                        path_kind: telem.path_kind.clone(),
                        selected_addr: telem.selected_addr.clone(),
                        rtt_ms: telem.rtt_ms,
                        max_datagram_mtu: telem.max_datagram_mtu,
                        tx_mbps: telem.tx_mbps,
                        rx_mbps: telem.rx_mbps,
                        forward_count: 0,
                        route_count: 0,
                    });

                peers.push(telem);
            }
        }

        // Include transitive peers discovered via MeshSync within each Overlay Network Group
        let seen_id_strings: std::collections::HashSet<String> =
            seen_ids.iter().map(ToString::to_string).collect();
        let disc_list: Vec<DiscoveredPeerMeta> = self
            .discovered_members
            .read()
            .expect("rwlock poisoned")
            .values()
            .filter(|d| d.last_seen.elapsed() < Duration::from_secs(600))
            .cloned()
            .collect();

        for d in disc_list {
            if seen_id_strings.contains(&d.peer_id) {
                continue;
            }
            if let Ok(pid) = d.peer_id.parse::<EndpointId>()
                && self.is_peer_revoked_in_network(pid, &d.network_id)
            {
                continue;
            }
            let slug = d.alias.to_ascii_lowercase();
            let ula_entry = ula_plan.by_alias.get(&slug);
            members_by_net
                .entry(d.network_id.clone())
                .or_default()
                .push(OverlayMemberReport {
                    alias: d.alias,
                    peer_id: d.peer_id,
                    network_id: d.network_id.clone(),
                    role: "discovered".to_string(),
                    member_role: None,
                    via_peer: Some(d.via_alias),
                    ticket: d.ticket,
                    domain: format!("{slug}{VIRTUAL_DOMAIN_SUFFIX}"),
                    network_domain: format!("{slug}.{}{VIRTUAL_DOMAIN_SUFFIX}", d.network_id),
                    ula_ipv6: ula_entry.map(|u| u.ula_ip.to_string()),
                    connected: false,
                    path_kind: "DISCOVERED".to_string(),
                    selected_addr: None,
                    rtt_ms: None,
                    max_datagram_mtu: None,
                    tx_mbps: 0.0,
                    rx_mbps: 0.0,
                    forward_count: 0,
                    route_count: 0,
                });
        }

        let ledgers_snapshot = self.ledgers.read().expect("rwlock poisoned").clone();
        let now_unix = current_unix_secs();

        let mut overlay_networks = Vec::new();
        for (nid, ncfg) in &networks {
            let slice = ula_plan.network_slices.get(nid);
            let ula_subnet = slice
                .map(|s| s.subnet_cidr.clone())
                .or_else(|| ncfg.ula_subnet.clone())
                .unwrap_or_else(|| ula_plan.subnet_cidr.clone());
            let local_ula = slice
                .map(|s| s.local_ula.to_string())
                .unwrap_or_else(|| ula_plan.local_ula.to_string());
            let dns_zone = slice
                .map(|s| format!("*.{}", s.dns_zone))
                .unwrap_or_else(|| "*.xlink".to_string());

            let mut members = members_by_net.remove(nid).unwrap_or_default();
            let mut genesis_hash = ncfg.genesis_hash.clone();
            let mut local_role = None;
            let mut can_invite = true;
            let mut can_manage_roles = false;
            let mut can_kick = false;
            let mut ledger_seq = 0u64;
            let mut ledger_ops = 0usize;
            let mut owner_count = 0usize;
            let mut revoked_count = 0usize;
            let mut issued_grants = Vec::new();

            let auth_mode = if ncfg.governance == NetworkGovernanceMode::Ledger {
                if let Some(store) = ledgers_snapshot.get(nid)
                    && let Ok(st) = store.fold_state()
                {
                    genesis_hash = Some(st.genesis_hash.clone());
                    let my_role = st.role_of(self.endpoint.id());
                    local_role = my_role.map(|r| r.as_str().to_string()).or_else(|| {
                        store
                            .vouchers
                            .contains_key(&self.endpoint.id().to_string())
                            .then(|| "member".to_string())
                    });
                    can_invite = my_role.is_some_and(GroupRole::can_invite);
                    can_manage_roles = my_role.is_some_and(GroupRole::can_manage_roles);
                    can_kick = my_role.is_some_and(GroupRole::can_kick);
                    ledger_seq = st.max_lamport_seq;
                    ledger_ops = st.applied_op_count;
                    owner_count = st.owner_count();
                    revoked_count = st.revoked_members.len();
                    issued_grants = store.issued_grant_briefs(&st, now_unix);

                    //补齐账本中存在但当前离线且未在本地静态peers中的正式成员，支持离线任免与故障设备吊销
                    for (pid, entry) in &st.active_members {
                        if *pid == self.endpoint.id() {
                            continue;
                        }
                        let pid_str = pid.to_string();
                        if !members.iter().any(|m| m.peer_id == pid_str) {
                            let slug = entry.alias.to_ascii_lowercase();
                            let ula_entry = ula_plan.by_alias.get(&slug);
                            members.push(OverlayMemberReport {
                                alias: entry.alias.clone(),
                                peer_id: pid_str,
                                network_id: nid.clone(),
                                role: "discovered".to_string(),
                                member_role: Some(entry.role.as_str().to_string()),
                                via_peer: None,
                                ticket: entry.ticket_hint.clone(),
                                domain: format!("{slug}{VIRTUAL_DOMAIN_SUFFIX}"),
                                network_domain: format!("{slug}.{nid}{VIRTUAL_DOMAIN_SUFFIX}"),
                                ula_ipv6: ula_entry.map(|u| u.ula_ip.to_string()),
                                connected: false,
                                path_kind: "IDLE".to_string(),
                                selected_addr: None,
                                rtt_ms: None,
                                max_datagram_mtu: None,
                                tx_mbps: 0.0,
                                rx_mbps: 0.0,
                                forward_count: 0,
                                route_count: 0,
                            });
                        }
                    }

                    members.retain(|m| {
                        m.peer_id
                            .parse::<EndpointId>()
                            .ok()
                            .is_none_or(|pid| !st.revoked_members.contains_key(&pid))
                    });
                    for m in &mut members {
                        if m.member_role.is_none()
                            && let Ok(pid) = m.peer_id.parse::<EndpointId>()
                        {
                            m.member_role = st
                                .role_of(pid)
                                .map(|r| r.as_str().to_string())
                                .or_else(|| {
                                    store
                                        .vouchers
                                        .contains_key(&m.peer_id)
                                        .then(|| "member".to_string())
                                });
                        }
                    }
                } else {
                    can_invite = false;
                }
                "ledger".to_string()
            } else if ncfg.token.as_ref().is_some_and(|t| !t.trim().is_empty()) {
                "group_psk".to_string()
            } else if has_global_psk {
                "global_psk".to_string()
            } else {
                "locked".to_string()
            };

            members.sort_by(|a, b| a.alias.cmp(&b.alias));
            let online_peers = members.iter().filter(|m| m.connected).count();
            let configured_peers = members.iter().filter(|m| m.role == "configured").count();
            let discovered_peers = members.iter().filter(|m| m.role == "discovered").count();
            let total_members = 1 + members.len();

            overlay_networks.push(OverlayNetworkReport {
                id: nid.clone(),
                name: ncfg.name.clone(),
                enabled: ncfg.enabled,
                ula_subnet,
                local_ula,
                dns_zone,
                auth_mode,
                governance: ncfg.governance,
                genesis_hash,
                local_role,
                can_invite,
                can_manage_roles,
                can_kick,
                ledger_seq,
                ledger_ops,
                owner_count,
                revoked_count,
                issued_grants,
                total_members,
                online_peers,
                configured_peers,
                discovered_peers,
                members,
            });
        }

        // Put `default` first if present, then alphabetical by network ID
        overlay_networks.sort_by(|a, b| {
            let a_def = a.id == DEFAULT_NETWORK_ID;
            let b_def = b.id == DEFAULT_NETWORK_ID;
            b_def.cmp(&a_def).then_with(|| a.id.cmp(&b.id))
        });

        NodeStatusReport {
            version: env!("CARGO_PKG_VERSION").to_string(),
            node_name,
            node_id: self.endpoint.id().to_string(),
            ticket: self.ticket.encode().unwrap_or_default(),
            bound_addrs: self.endpoint.bound_sockets(),
            physical_nic: self.physical_nic.read().expect("rwlock poisoned").clone(),
            nat_profile: self.nat_profile.clone(),
            socks5_listen,
            virtual_dns,
            active_forwards,
            overlay_networks,
            peers,
            recent_events: self.events.snapshot(),
        }
    }

    pub async fn shutdown(&self) {
        //1.先终止并等待后台入站accept协程退出，立即释放它们持有的Arc<PeerPool>与Endpoint克隆句柄
        let acceptors = std::mem::take(&mut *self.acceptor_tasks.lock().expect("mutex poisoned"));
        for h in acceptors {
            h.abort();
            let _ = h.await;
        }

        //2.关闭并清空全部入站与出站ConnectionMux，终止流分发协程以释放noq::Connection对底层socket的引用
        let inbound: Vec<Arc<ConnectionMux>> = self
            .inbound_muxes
            .write()
            .expect("rwlock poisoned")
            .drain()
            .map(|(_, m)| m)
            .collect();
        let slot_list: Vec<Arc<PeerSlot>> = self
            .slots
            .read()
            .expect("rwlock poisoned")
            .values()
            .cloned()
            .collect();
        let mut outbound = Vec::new();
        for s in slot_list {
            if let Some(m) = s.mux_lock.lock().await.take() {
                outbound.push(m);
            }
        }
        for mux in inbound.into_iter().chain(outbound) {
            mux.shutdown().await;
        }

        //3.清空所有已打通物理UDP套接字并完整执行双QUIC端点close(严禁中途timeout取消close future以免iroh runtime泄漏socket)
        self.direct_registry.clear_all();
        tokio::join!(self.endpoint.close(), self.direct_endpoint.close());
    }

    fn spawn_inbound_acceptor(
        pool: Arc<Self>,
        accept_ep: Endpoint,
        is_direct_custom: bool,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(incoming) = accept_ep.accept().await {
                let accepting = match incoming.accept() {
                    Ok(a) => a,
                    Err(e) => {
                        debug!("Dropped incoming handshake attempt: {e:#}");
                        continue;
                    }
                };
                let pool_clone = pool.clone();
                tokio::spawn(async move {
                    match accepting.await {
                        Ok(conn) => {
                            let remote_id = conn.remote_id();
                            if !pool_clone.current_acl().is_peer_allowed(&remote_id)
                                || pool_clone.is_peer_revoked_anywhere(remote_id)
                            {
                                warn!(
                                    remote = %remote_id,
                                    "Closing connection from non-whitelisted or revoked peer"
                                );
                                pool_clone.events.push(
                                    "warn",
                                    "auth",
                                    format!(
                                        "拦截未授权或已被吊销的入站节点 {}",
                                        remote_id.fmt_short()
                                    ),
                                );
                                conn.close(403u32.into(), b"peer not allowed or revoked");
                                return;
                            }
                            info!(
                                remote = %remote_id.fmt_short(),
                                is_direct_custom,
                                "Accepted incoming P2P QUIC connection"
                            );
                            let mux = ConnectionMux::spawn_with_pool(
                                pool_clone.endpoint.id(),
                                conn,
                                pool_clone.acl.clone(),
                                pool_clone.events.clone(),
                                Some(Arc::downgrade(&pool_clone)),
                                Some(pool_clone.direct_registry.clone()),
                            );
                            let (path_kind, sel_addr, _, _) = mux.inspect_path_summary();
                            pool_clone.events.push(
                                "info",
                                if is_direct_custom { "nat_punch" } else { "peer" },
                                format!(
                                    "接受对端节点 {} 入站连接 路径={} 地址={}",
                                    remote_id.fmt_short(),
                                    path_kind,
                                    sel_addr.as_deref().unwrap_or("-")
                                ),
                            );
                            {
                                let mut in_guard =
                                    pool_clone.inbound_muxes.write().expect("rwlock poisoned");
                                let keep_existing_direct = !mux.is_direct_path()
                                    && in_guard
                                        .get(&remote_id)
                                        .is_some_and(|prev| prev.is_alive() && prev.is_direct_path());
                                if !keep_existing_direct {
                                    in_guard.insert(remote_id, mux.clone());
                                }
                            }
                            if mux.is_direct_path()
                                && let Some(slot) = pool_clone
                                    .slots
                                    .read()
                                    .expect("rwlock poisoned")
                                    .get(&remote_id)
                                    .cloned()
                                && let Ok(mut guard) = slot.mux_lock.try_lock()
                                && guard
                                    .as_ref()
                                    .is_none_or(|prev| !prev.is_alive() || prev.is_relay_path())
                            {
                                *guard = Some(mux);
                            }
                        }
                        Err(e) => {
                            debug!("Incoming QUIC handshake failed: {e:#}");
                        }
                    }
                });
            }
        })
    }
}

fn select_best_alive_mux(
    slot_mux: Option<&Arc<ConnectionMux>>,
    inbound_mux: Option<&Arc<ConnectionMux>>,
) -> Option<Arc<ConnectionMux>> {
    match (slot_mux, inbound_mux) {
        (Some(s), Some(i)) => {
            if s.is_direct_path() && !i.is_direct_path() {
                Some(s.clone())
            } else if i.is_direct_path() && !s.is_direct_path() {
                Some(i.clone())
            } else {
                Some(s.clone())
            }
        }
        (Some(s), None) => Some(s.clone()),
        (None, Some(i)) => Some(i.clone()),
        (None, None) => None,
    }
}
