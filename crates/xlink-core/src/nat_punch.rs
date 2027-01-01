use std::{
    collections::{HashMap, HashSet},
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use anyhow::{Context as AnyhowContext, Result, anyhow, bail};
use iroh::{
    Endpoint, SecretKey,
    endpoint::{
        presets,
        transports::{
            Addr, CustomEndpoint, CustomSender, CustomTransport, PathSelection,
            PathSelectionContext, PathSelector, RecvInfo, Transmit,
        },
    },
};
use iroh_base::{CustomAddr, EndpointId};
use rand::RngExt;
use socket2::SockRef;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UdpSocket,
    task::JoinSet,
};
use tracing::{debug, info};

use crate::{
    config::XLINK_ALPN,
    endpoint::build_quic_transport_config,
    net_bypass::{
        HIGH_BANDWIDTH_UDP_BUF_BYTES, PhysicalInterfaceProfile, bind_udp_on_physical_nic,
        collect_local_physical_lan_ips, is_fake_or_virtual_ipv4, is_usable_global_ipv6,
    },
    protocol::{NatPunchCommit, NatPunchGo, NatPunchOffer},
    stun::{DEFAULT_STUN_SERVERS, NatKind, NatProfile, parse_stun_binding_response, resolve_clean_ipv4},
};

///Xlink物理网卡直连穿透CustomTransport标识("XLNKDRCT")
pub const XLINK_DIRECT_TRANSPORT_ID: u64 = 0x584C_4E4B_4452_4354;

///自适应穿透协商协议版本(v2支持锥型NAT低TTL本机连接跟踪预开洞+NatPunchGo防抢跑污染屏障+多WAN出口候选)
const NAT_PUNCH_PROTOCOL_VERSION: u8 = 2;

///本机多层NAT(家用路由+光猫+运营商CGNAT，至多4跳)低TTL连接跟踪预热跳数，在骨干网自动超时消失而不触达对端防火墙
const LOCAL_NAT_PREWARM_TTL: u32 = 5;

///穿透控制帧魔数:首字节0x00确保QUIC固定位(0x40)恒为0，与RFC 9000所有QUIC数据包在O(1)内严格正交
const PUNCH_FRAME_MAGIC: &[u8; 4] = b"\x00XLP";
const PUNCH_FRAME_LEN: usize = 46;
const STAGE_SYN: u8 = 0x01;
const STAGE_ACK: u8 = 0x02;
const STAGE_READY: u8 = 0x03;
const STAGE_KEEPALIVE: u8 = 0x04;
const STAGE_CONFIRMED: u8 = 0x05;

const SPRAY_SOCKET_BUF_BYTES: usize = 128 * 1024;
const SEQ_NAT4_STAGE_A_SOCKETS: usize = 16;
const SEQ_NAT4_TOTAL_SOCKETS: usize = 48;
const RANDOM_NAT4_SOCKETS: usize = 224;
const STAGE_A_MAX_PORTS: usize = 640;
const STAGE_A_FORWARD_WINDOW: i32 = 280;
const STAGE_A_BACKWARD_WINDOW: i32 = 24;
const MAX_PROBED_STRIDE_ABS: i32 = 128;
const MAX_BIRTHDAY_PROBE_PORTS: usize = 2048;
const MICRO_BATCH_PORTS: usize = 18;
const MICRO_BATCH_INTERVAL: Duration = Duration::from_millis(25);
const NAT_PUNCH_GO_WAIT_TIMEOUT: Duration = Duration::from_millis(2600);
const INITIATOR_PUNCH_RACE_TIMEOUT: Duration = Duration::from_millis(6800);
const RESPONDER_PUNCH_RACE_TIMEOUT: Duration = Duration::from_millis(9200);

///穿透命中的物理链路类别(按优先级:局域网/U-turn直连 > 全局IPv6直连 > 公网IPv4直连)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum PunchPathClass {
    LanOrHairpin = 1,
    GlobalIpv6 = 2,
    WanIpv4 = 3,
}

impl PunchPathClass {
    fn from_byte(b: u8) -> Self {
        match b {
            1 => Self::LanOrHairpin,
            2 => Self::GlobalIpv6,
            _ => Self::WanIpv4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::LanOrHairpin => "LAN_DIRECT",
            Self::GlobalIpv6 => "IPV6_DIRECT",
            Self::WanIpv4 => "IPV4_DIRECT",
        }
    }
}

///将(EndpointId, link_generation)编码为40字节CustomAddr
pub fn encode_direct_custom_addr(endpoint_id: EndpointId, generation: u64) -> CustomAddr {
    let mut bytes = [0u8; 40];
    bytes[0..32].copy_from_slice(endpoint_id.as_bytes());
    bytes[32..40].copy_from_slice(&generation.to_be_bytes());
    CustomAddr::from_parts(XLINK_DIRECT_TRANSPORT_ID, &bytes)
}

///解码40字节CustomAddr中的(EndpointId, link_generation)
pub fn decode_direct_custom_addr(addr: &CustomAddr) -> Option<(EndpointId, u64)> {
    if addr.id() != XLINK_DIRECT_TRANSPORT_ID || addr.data().len() != 40 {
        return None;
    }
    let key_bytes: &[u8; 32] = addr.data()[0..32].try_into().ok()?;
    let id = EndpointId::from_bytes(key_bytes).ok()?;
    let gen_bytes: [u8; 8] = addr.data()[32..40].try_into().ok()?;
    Some((id, u64::from_be_bytes(gen_bytes)))
}

///已完成双向加密验证并移交给CustomTransport承载QUIC流量的物理UDP套接字句柄
pub struct PunchedUdpLink {
    pub peer_id: EndpointId,
    pub generation: u64,
    pub local_custom_addr: CustomAddr,
    pub remote_custom_addr: CustomAddr,
    pub socket: UdpSocket,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub path_class: PunchPathClass,
    pub established_at: Instant,
}

impl fmt::Debug for PunchedUdpLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PunchedUdpLink")
            .field("peer_id", &self.peer_id.fmt_short().to_string())
            .field("generation", &self.generation)
            .field("local_addr", &self.local_addr)
            .field("remote_addr", &self.remote_addr)
            .field("path_class", &self.path_class)
            .finish()
    }
}

///维护所有活跃物理穿透UDP套接字的无通道零拷贝注册表
#[derive(Default)]
pub struct DirectLinkRegistry {
    by_remote_custom: RwLock<HashMap<CustomAddr, Arc<PunchedUdpLink>>>,
    ordered: RwLock<Vec<Arc<PunchedUdpLink>>>,
    recent_sym_hints: RwLock<HashMap<EndpointId, (Vec<Ipv4Addr>, u16, Instant)>>,
    recv_waker: Mutex<Option<Waker>>,
    next_generation: AtomicU64,
}

impl fmt::Debug for DirectLinkRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.ordered.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("DirectLinkRegistry")
            .field("active_links", &count)
            .finish()
    }
}

impl DirectLinkRegistry {
    pub fn new() -> Arc<Self> {
        //以当前毫秒时间戳低32位左移初始化代数，避免节点重启后与对端旧代数碰撞
        let seed = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
            & 0xFFFF_FFFF)
            << 16
            | 1;
        Arc::new(Self {
            by_remote_custom: RwLock::new(HashMap::new()),
            ordered: RwLock::new(Vec::new()),
            recent_sym_hints: RwLock::new(HashMap::new()),
            recv_waker: Mutex::new(None),
            next_generation: AtomicU64::new(seed),
        })
    }

    pub fn record_remote_sym_hint(&self, peer_id: EndpointId, offer: &NatPunchOffer) {
        if offer.nat_kind != NatKind::SymmetricNat {
            return;
        }
        let ips = collect_remote_sym_ipv4s(offer);
        if let Some(base) = offer.sym_base_port
            && !ips.is_empty()
        {
            self.recent_sym_hints
                .write()
                .expect("rwlock poisoned")
                .insert(peer_id, (ips, base, Instant::now()));
        }
    }

    pub fn recent_remote_sym_hint(&self, peer_id: EndpointId) -> Option<(Vec<Ipv4Addr>, u16)> {
        let guard = self.recent_sym_hints.read().expect("rwlock poisoned");
        let (ips, base, ts) = guard.get(&peer_id)?;
        if ts.elapsed() <= Duration::from_secs(45) {
            Some((ips.clone(), *base))
        } else {
            None
        }
    }

    pub fn allocate_generation(&self) -> u64 {
        self.next_generation.fetch_add(1, Ordering::Relaxed)
    }

    ///注册新打通的物理UDP链路，清理同一对端过期的旧代数套接字并唤醒QUIC poll_recv
    pub fn register_link(&self, link: Arc<PunchedUdpLink>) {
        let peer_id = link.peer_id;
        let keep_gen = link.generation;
        {
            let mut by_custom = self.by_remote_custom.write().expect("rwlock poisoned");
            by_custom.retain(|_, existing| {
                existing.peer_id != peer_id || existing.generation == keep_gen
            });
            by_custom.insert(link.remote_custom_addr.clone(), link.clone());
        }
        {
            let mut ord = self.ordered.write().expect("rwlock poisoned");
            ord.retain(|existing| existing.peer_id != peer_id || existing.generation == keep_gen);
            ord.push(link);
        }
        self.wake_receiver();
    }

    pub fn remove_peer_links(&self, peer_id: EndpointId) {
        {
            let mut by_custom = self.by_remote_custom.write().expect("rwlock poisoned");
            by_custom.retain(|_, existing| existing.peer_id != peer_id);
        }
        {
            let mut ord = self.ordered.write().expect("rwlock poisoned");
            ord.retain(|existing| existing.peer_id != peer_id);
        }
        self.wake_receiver();
    }

    ///关闭或重绑底层端点时清空全部已打通物理UDP套接字句柄，立即释放内核端口占用
    pub fn clear_all(&self) {
        self.by_remote_custom
            .write()
            .expect("rwlock poisoned")
            .clear();
        self.ordered.write().expect("rwlock poisoned").clear();
        self.wake_receiver();
    }

    pub fn get_by_remote_custom(&self, addr: &CustomAddr) -> Option<Arc<PunchedUdpLink>> {
        self.by_remote_custom
            .read()
            .expect("rwlock poisoned")
            .get(addr)
            .cloned()
    }

    pub fn resolve_real_socket_addr(&self, addr: &CustomAddr) -> Option<(SocketAddr, PunchPathClass)> {
        self.get_by_remote_custom(addr)
            .map(|l| (l.remote_addr, l.path_class))
    }

    fn snapshot_links(&self) -> Vec<Arc<PunchedUdpLink>> {
        self.ordered.read().expect("rwlock poisoned").clone()
    }

    fn set_recv_waker(&self, waker: &Waker) {
        let mut guard = self.recv_waker.lock().expect("mutex poisoned");
        if guard.as_ref().is_none_or(|prev| !prev.will_wake(waker)) {
            *guard = Some(waker.clone());
        }
    }

    fn wake_receiver(&self) {
        if let Some(w) = self.recv_waker.lock().expect("mutex poisoned").take() {
            w.wake();
        }
    }
}

///直接承载于已打通物理网卡UDP套接字之上的iroh CustomTransport实现
#[derive(Debug, Clone)]
pub struct PhysicalDirectTransport {
    local_id: EndpointId,
    local_watch: n0_watcher::Watchable<Vec<CustomAddr>>,
    registry: Arc<DirectLinkRegistry>,
}

impl PhysicalDirectTransport {
    pub fn new(local_id: EndpointId, registry: Arc<DirectLinkRegistry>) -> Arc<Self> {
        let base_addr = encode_direct_custom_addr(local_id, 0);
        Arc::new(Self {
            local_id,
            local_watch: n0_watcher::Watchable::new(vec![base_addr]),
            registry,
        })
    }

    pub fn registry(&self) -> &Arc<DirectLinkRegistry> {
        &self.registry
    }
}

impl CustomTransport for PhysicalDirectTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        Ok(Box::new(PhysicalDirectEndpoint {
            local_id: self.local_id,
            local_watch: self.local_watch.clone(),
            registry: self.registry.clone(),
            rr_cursor: 0,
        }))
    }
}

#[derive(Debug)]
struct PhysicalDirectEndpoint {
    local_id: EndpointId,
    local_watch: n0_watcher::Watchable<Vec<CustomAddr>>,
    registry: Arc<DirectLinkRegistry>,
    rr_cursor: usize,
}

impl CustomEndpoint for PhysicalDirectEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.local_watch.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(PhysicalDirectSender {
            local_id: self.local_id,
            registry: self.registry.clone(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() {
            return Poll::Ready(Ok(0));
        }
        //先注册waker再快照列表，杜绝新链路插入时的唤醒丢失竞态
        self.registry.set_recv_waker(cx.waker());
        let links = self.registry.snapshot_links();
        if links.is_empty() {
            return Poll::Pending;
        }

        let total = links.len();
        let start = self.rr_cursor % total;
        let mut filled = 0usize;

        for offset in 0..total {
            if filled >= bufs.len() {
                break;
            }
            let link = &links[(start + offset) % total];
            loop {
                if filled >= bufs.len() {
                    break;
                }
                let target_buf: &mut [u8] = &mut bufs[filled];
                let mut read_buf = ReadBuf::new(target_buf);
                match link.socket.poll_recv_from(cx, &mut read_buf) {
                    Poll::Ready(Ok(_src_addr)) => {
                        let len = read_buf.filled().len();
                        if len == 0 {
                            continue;
                        }
                        //丢弃穿透尾包或保活探测帧(首字节0x00绝不会与有效QUIC头冲突)
                        if len >= 4 && &read_buf.filled()[0..4] == PUNCH_FRAME_MAGIC {
                            continue;
                        }
                        recv_infos[filled] = RecvInfo::new(
                            link.remote_custom_addr.clone(),
                            Some(link.local_custom_addr.clone()),
                        );
                        metas[filled].len = len;
                        metas[filled].stride = len;
                        filled += 1;
                    }
                    Poll::Ready(Err(err)) => {
                        //Windows UDP套接字收到ICMP Port Unreachable时会返回WSAECONNRESET，忽略并继续轮询
                        debug!(
                            peer = %link.peer_id.fmt_short(),
                            error = %err,
                            "Ignored transient recv error on punched UDP socket"
                        );
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }

        if filled > 0 {
            self.rr_cursor = (start + 1) % total;
            Poll::Ready(Ok(filled))
        } else {
            Poll::Pending
        }
    }
}

#[derive(Debug)]
struct PhysicalDirectSender {
    local_id: EndpointId,
    registry: Arc<DirectLinkRegistry>,
}

impl CustomSender for PhysicalDirectSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        let _ = self.local_id;
        addr.id() == XLINK_DIRECT_TRANSPORT_ID
    }

    fn poll_send(
        &self,
        cx: &mut Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(link) = self.registry.get_by_remote_custom(dst) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "punched direct UDP link not registered",
            )));
        };
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for chunk in transmit.contents.chunks(seg_size) {
            match link.socket.poll_send_to(cx, chunk, link.remote_addr) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

///确保直连专用Endpoint始终优先选择最新link_generation的CustomAddr路径
#[derive(Debug)]
struct PreferLatestGenerationDirectPath;

impl PathSelector for PreferLatestGenerationDirectPath {
    fn select(&self, ctx: &PathSelectionContext<'_>) -> PathSelection {
        let mut selection = PathSelection::none();
        let best = ctx
            .paths()
            .filter_map(|p| match p.network_path().remote() {
                Addr::Custom(c) => decode_direct_custom_addr(&c).map(|(_, gen_id)| (gen_id, p)),
                _ => None,
            })
            .max_by_key(|(gen_id, _)| *gen_id)
            .map(|(_, p)| p);
        if let Some(chosen) = best {
            selection.set(&chosen);
        }
        selection
    }
}

///构建零额外系统端口占用、纯承载于PhysicalDirectTransport之上的专用直连QUIC Endpoint(与主Endpoint共享同一Ed25519身份)
pub async fn bind_direct_custom_endpoint(
    secret_key: SecretKey,
    direct_transport: Arc<PhysicalDirectTransport>,
) -> Result<Endpoint> {
    Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
        .alpns(vec![XLINK_ALPN.to_vec()])
        .transport_config(build_quic_transport_config())
        .clear_ip_transports()
        .clear_relay_transports()
        .add_custom_transport(direct_transport)
        .path_selector(Arc::new(PreferLatestGenerationDirectPath))
        .bind()
        .await
        .context("Failed to bind physical direct QUIC custom endpoint")
}

///穿透执行环境参数(默认读取本机真实物理网卡与公共STUN；测试态可注入局域网/内存模拟NAT网关与自定义STUN地址)
#[derive(Debug, Clone, Default)]
pub struct PunchEnvironmentOverrides {
    ///显式指定穿透套接字绑定的本地IPv4地址(例如模拟NAT测试中的虚拟内网网卡地址)
    pub bind_ipv4_override: Option<Ipv4Addr>,
    ///显式指定STUN探测服务器地址列表(跳过DNS查询，直连测试STUN服务)
    pub stun_servers_override: Option<Vec<SocketAddr>>,
    ///是否禁用本机局域网直连候选收集(用于纯粹测试跨公网NAT3<->NAT4打洞路径)
    pub disable_lan_candidates: bool,
}

struct LocalSocketSlot {
    socket: UdpSocket,
    local_addr: SocketAddr,
    is_ipv6: bool,
    is_aux_lan: bool,
}

struct PreparedPunchRig {
    offer: NatPunchOffer,
    sockets: Vec<LocalSocketSlot>,
}

///发起方(Initiator)完整协调式双向NAT穿透流程
pub async fn run_initiator_coordinated_punch<S, R>(
    local_id: EndpointId,
    remote_id: EndpointId,
    physical_nic: &PhysicalInterfaceProfile,
    fallback_nat: &NatProfile,
    registry: &Arc<DirectLinkRegistry>,
    overrides: Option<&PunchEnvironmentOverrides>,
    send: &mut S,
    recv: &mut R,
) -> Result<Arc<PunchedUdpLink>>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let generation = registry.allocate_generation();
    let rig = prepare_local_punch_rig(physical_nic, fallback_nat, generation, overrides).await?;

    //兼容未升级至v2屏障协议的旧版NAT4对端:若45s内有该对端的历史基准端口提示，先在本机做一次低TTL连接跟踪预开洞
    if rig.offer.nat_kind != NatKind::SymmetricNat
        && let Some((hint_ips, hint_base)) = registry.recent_remote_sym_hint(remote_id)
        && let Some(primary_idx) = rig
            .sockets
            .iter()
            .position(|s| !s.is_ipv6 && !s.is_aux_lan)
    {
        let hint_targets = build_hint_prewarm_targets(&hint_ips, hint_base);
        let dummy_key = [0x5Au8; 32];
        prewarm_local_nat_conntrack(
            &rig.sockets[primary_idx].socket,
            primary_idx as u16,
            &hint_targets,
            &dummy_key,
        )
        .await;
    }

    write_json_frame(send, &rig.offer).await?;
    let mut remote_offer: NatPunchOffer = read_json_frame(recv).await?;
    remote_offer.link_generation = generation;
    registry.record_remote_sym_hint(remote_id, &remote_offer);

    //当本机为锥型/单样本反射NAT且对端为对称型NAT4时，先以低TTL预热本机多层NAT连接跟踪表，再发送NatPunchGo放行对端发包，彻底根除抢跑包污染nf_conntrack
    if rig.offer.nat_kind != NatKind::SymmetricNat && remote_offer.nat_kind == NatKind::SymmetricNat {
        let session_key = derive_punch_session_key(
            local_id,
            rig.offer.punch_nonce,
            remote_id,
            remote_offer.punch_nonce,
        );
        let (stage_a_targets, stage_b_targets) =
            build_outbound_nat4_target_schedule(&rig.offer, &remote_offer);
        let mut prewarmed = 0usize;
        if let Some(primary_idx) = rig
            .sockets
            .iter()
            .position(|s| !s.is_ipv6 && !s.is_aux_lan)
        {
            let sock = &rig.sockets[primary_idx].socket;
            prewarmed += prewarm_local_nat_conntrack(
                sock,
                primary_idx as u16,
                &stage_a_targets,
                &session_key,
            )
            .await;
            if remote_offer.sym_port_stride.is_none() && !stage_b_targets.is_empty() {
                let initial_b = stage_b_targets.len().min(72);
                prewarmed += prewarm_local_nat_conntrack(
                    sock,
                    primary_idx as u16,
                    &stage_b_targets[..initial_b],
                    &session_key,
                )
                .await;
            }
        }
        if remote_offer.protocol_version >= 2 {
            let go_msg = NatPunchGo {
                go: true,
                prewarmed_ports: prewarmed,
            };
            write_json_frame(send, &go_msg).await?;
        }
    }

    let race_res = execute_bidirectional_punch_race(
        local_id,
        remote_id,
        generation,
        true,
        rig,
        &remote_offer,
        INITIATOR_PUNCH_RACE_TIMEOUT,
    )
    .await;

    match race_res {
        Ok(link) => {
            registry.register_link(link.clone());
            let my_commit = NatPunchCommit {
                ready: true,
                path_label: link.path_class.label().to_string(),
                observed_remote: Some(link.remote_addr),
            };
            //4次握手(SYN->ACK->READY->CONFIRMED)已在物理直连UDP上完成双向密码学确认，不再阻塞等待高延迟跨洋中继回传Commit
            let _ = write_json_frame(send, &my_commit).await;
            let _ = send_keepalive_burst(&link).await;
            Ok(link)
        }
        Err(err) => {
            let fail_commit = NatPunchCommit {
                ready: false,
                path_label: String::new(),
                observed_remote: None,
            };
            let _ = write_json_frame(send, &fail_commit).await;
            Err(err)
        }
    }
}

///响应方(Responder)完整协调式双向NAT穿透流程
pub async fn run_responder_coordinated_punch<S, R>(
    local_id: EndpointId,
    remote_id: EndpointId,
    physical_nic: &PhysicalInterfaceProfile,
    fallback_nat: &NatProfile,
    registry: &Arc<DirectLinkRegistry>,
    overrides: Option<&PunchEnvironmentOverrides>,
    send: &mut S,
    recv: &mut R,
) -> Result<Arc<PunchedUdpLink>>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let remote_offer: NatPunchOffer = read_json_frame(recv).await?;
    registry.record_remote_sym_hint(remote_id, &remote_offer);
    let generation = remote_offer.link_generation.max(1);
    let mut rig = prepare_local_punch_rig(physical_nic, fallback_nat, generation, overrides).await?;
    rig.offer.link_generation = generation;

    //对称场景2(发起方为NAT4，响应方为Cone):在回传Offer_R之前先把本机多层NAT连接跟踪表预热完毕，实现零额外RTT防污染同步
    if rig.offer.nat_kind != NatKind::SymmetricNat && remote_offer.nat_kind == NatKind::SymmetricNat {
        let session_key = derive_punch_session_key(
            local_id,
            rig.offer.punch_nonce,
            remote_id,
            remote_offer.punch_nonce,
        );
        let (stage_a_targets, stage_b_targets) =
            build_outbound_nat4_target_schedule(&rig.offer, &remote_offer);
        if let Some(primary_idx) = rig
            .sockets
            .iter()
            .position(|s| !s.is_ipv6 && !s.is_aux_lan)
        {
            let sock = &rig.sockets[primary_idx].socket;
            let _ = prewarm_local_nat_conntrack(
                sock,
                primary_idx as u16,
                &stage_a_targets,
                &session_key,
            )
            .await;
            if remote_offer.sym_port_stride.is_none() && !stage_b_targets.is_empty() {
                let initial_b = stage_b_targets.len().min(72);
                let _ = prewarm_local_nat_conntrack(
                    sock,
                    primary_idx as u16,
                    &stage_b_targets[..initial_b],
                    &session_key,
                )
                .await;
            }
        }
    }

    write_json_frame(send, &rig.offer).await?;

    //对称场景1(发起方为v2 Cone，响应方为NAT4):等待发起方收到Offer_R并完成本机低TTL预开洞回传NatPunchGo后再发包，杜绝高延迟中继下的抢跑污染
    if rig.offer.nat_kind == NatKind::SymmetricNat
        && remote_offer.nat_kind != NatKind::SymmetricNat
        && remote_offer.protocol_version >= 2
    {
        let _ = tokio::time::timeout(
            NAT_PUNCH_GO_WAIT_TIMEOUT,
            read_json_frame::<_, NatPunchGo>(recv),
        )
        .await;
    }

    let race_res = execute_bidirectional_punch_race(
        local_id,
        remote_id,
        generation,
        false,
        rig,
        &remote_offer,
        RESPONDER_PUNCH_RACE_TIMEOUT,
    )
    .await;

    match race_res {
        Ok(link) => {
            registry.register_link(link.clone());
            let my_commit = NatPunchCommit {
                ready: true,
                path_label: link.path_class.label().to_string(),
                observed_remote: Some(link.remote_addr),
            };
            let _ = write_json_frame(send, &my_commit).await;
            let _ = send_keepalive_burst(&link).await;
            Ok(link)
        }
        Err(err) => {
            let fail_commit = NatPunchCommit {
                ready: false,
                path_label: String::new(),
                observed_remote: None,
            };
            let _ = write_json_frame(send, &fail_commit).await;
            Err(err)
        }
    }
}

async fn send_keepalive_burst(link: &Arc<PunchedUdpLink>) -> io::Result<()> {
    let mut frame = [0u8; 12];
    frame[0..4].copy_from_slice(PUNCH_FRAME_MAGIC);
    frame[4] = STAGE_KEEPALIVE;
    link.socket.send_to(&frame, link.remote_addr).await?;
    Ok(())
}

struct V4TtlRestoreGuard<'a> {
    sock: &'a UdpSocket,
    original_ttl: u32,
}

impl Drop for V4TtlRestoreGuard<'_> {
    fn drop(&mut self) {
        let _ = SockRef::from(self.sock).set_ttl_v4(self.original_ttl);
    }
}

#[inline]
fn is_public_wan_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_multicast()
}

///使用低TTL(5跳)发送合法加密STAGE_SYN帧，仅在本机侧多层NAT(家用路由/光猫/运营商CGNAT)注册出站连接跟踪表项，
///数据包在运营商骨干网自动超时丢弃而不触达对端企业防火墙，既免疫对端防端口扫描策略与ICMP不可达拆洞，又防止对端入站首包污染本机nf_conntrack
async fn prewarm_local_nat_conntrack(
    sock: &UdpSocket,
    sock_idx: u16,
    targets: &[SocketAddrV4],
    session_key: &[u8; 32],
) -> usize {
    if targets.is_empty() || !targets.iter().any(|t| is_public_wan_ipv4(*t.ip())) {
        return 0;
    }
    let sock_ref = SockRef::from(sock);
    let orig_ttl = sock_ref.ttl_v4().unwrap_or(64).clamp(32, 255);
    if sock_ref.set_ttl_v4(LOCAL_NAT_PREWARM_TTL).is_err() {
        return 0;
    }
    let _guard = V4TtlRestoreGuard {
        sock,
        original_ttl: orig_ttl,
    };

    let mut sent = 0usize;
    for &dst_v4 in targets {
        if !is_public_wan_ipv4(*dst_v4.ip()) {
            continue;
        }
        let syn = encode_punch_frame(
            STAGE_SYN,
            PunchPathClass::WanIpv4,
            sock_idx,
            dst_v4.port(),
            session_key,
        );
        if sock.send_to(&syn, SocketAddr::V4(dst_v4)).await.is_ok() {
            sent += 1;
        }
        if sent.is_multiple_of(48) {
            tokio::task::yield_now().await;
        }
    }
    sent
}

fn build_hint_prewarm_targets(ips: &[Ipv4Addr], last_base: u16) -> Vec<SocketAddrV4> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for &ip in ips.iter().take(2) {
        if !is_public_wan_ipv4(ip) {
            continue;
        }
        for delta in -8i32..=320i32 {
            for port in wrap_nat_candidate_ports(i32::from(last_base) + delta) {
                let sa = SocketAddrV4::new(ip, port);
                if seen.insert(sa) {
                    out.push(sa);
                }
            }
        }
    }
    out
}

///准备本机专用物理网卡穿透套接字组并实时探测当前映射、多WAN公网出口与NAT4端口步长
async fn prepare_local_punch_rig(
    physical_nic: &PhysicalInterfaceProfile,
    fallback_nat: &NatProfile,
    generation: u64,
    overrides: Option<&PunchEnvironmentOverrides>,
) -> Result<PreparedPunchRig> {
    let mut punch_nonce = [0u8; 16];
    rand::rng().fill(&mut punch_nonce);

    let if_name = if overrides.and_then(|o| o.bind_ipv4_override).is_some() {
        None
    } else {
        physical_nic.interface_name.as_deref()
    };
    let bind_v4 = overrides
        .and_then(|o| o.bind_ipv4_override)
        .or(physical_nic.ipv4);
    let disable_lan = overrides.is_some_and(|o| o.disable_lan_candidates);

    let mut sockets: Vec<LocalSocketSlot> = Vec::new();
    let mut lan_addrs: Vec<SocketAddr> = Vec::new();
    let mut global_v6_addrs: Vec<SocketAddr> = Vec::new();

    let mut nat_kind = fallback_nat.nat_kind;
    let mut cone_external_v4: Option<SocketAddr> = None;
    let mut cone_candidates_v4: Vec<SocketAddr> = Vec::new();
    let mut sym_public_ipv4: Option<Ipv4Addr> = None;
    let mut sym_public_ipv4s: Vec<Ipv4Addr> = Vec::new();
    let mut sym_base_port: Option<u16> = None;
    let mut sym_sample_ports: Vec<u16> = Vec::new();
    let mut sym_port_stride: Option<i32> = None;

    //1.主IPv4物理网卡穿透套接字及实时多STUN映射/多WAN分类/步长探测
    if let Some(v4_ip) = bind_v4 {
        let primary_std = bind_udp_on_physical_nic(
            SocketAddr::V4(SocketAddrV4::new(v4_ip, 0)),
            if_name,
            false,
            HIGH_BANDWIDTH_UDP_BUF_BYTES,
        )?;
        let primary_local = primary_std.local_addr()?;
        let primary_sock = UdpSocket::from_std(primary_std)?;

        let allow_override_loopback = overrides.and_then(|o| o.bind_ipv4_override).is_some();
        if !disable_lan
            && (allow_override_loopback || (!v4_ip.is_loopback() && !is_fake_or_virtual_ipv4(v4_ip)))
        {
            lan_addrs.push(primary_local);
        }

        let stun_targets = resolve_stun_targets(v4_ip, if_name, overrides).await;
        let primary_obs =
            probe_socket_stun(&primary_sock, &stun_targets, Duration::from_millis(560)).await;

        sockets.push(LocalSocketSlot {
            socket: primary_sock,
            local_addr: primary_local,
            is_ipv6: false,
            is_aux_lan: false,
        });

        if primary_obs.len() >= 2 {
            let first_mapped = primary_obs[0].1;
            let all_same = primary_obs.iter().all(|(_, m)| *m == first_mapped);
            if all_same {
                nat_kind = if first_mapped.ip() == IpAddr::V4(v4_ip)
                    && first_mapped.port() == primary_local.port()
                {
                    NatKind::OpenOrPublic
                } else {
                    NatKind::ConeNat
                };
                cone_external_v4 = Some(first_mapped);
                cone_candidates_v4.push(first_mapped);
            } else {
                //检查是否为双WAN/多线按目的地址负载均衡的锥型NAT(每个公网出口IP下端口恒定且至少一条出口获>=2台STUN确认)
                let mut per_ip_ports: HashMap<Ipv4Addr, Vec<u16>> = HashMap::new();
                let mut per_ip_hits: HashMap<Ipv4Addr, usize> = HashMap::new();
                let mut ordered_ips: Vec<Ipv4Addr> = Vec::new();
                for &(_, mapped) in &primary_obs {
                    if let IpAddr::V4(pub_v4) = mapped.ip() {
                        if !ordered_ips.contains(&pub_v4) {
                            ordered_ips.push(pub_v4);
                        }
                        *per_ip_hits.entry(pub_v4).or_insert(0) += 1;
                        let plist = per_ip_ports.entry(pub_v4).or_default();
                        if !plist.contains(&mapped.port()) {
                            plist.push(mapped.port());
                        }
                    }
                }
                let no_ip_changed_port = per_ip_ports.values().all(|plist| plist.len() == 1);
                let has_confirmed_ip = per_ip_hits.values().any(|&c| c >= 2);

                if no_ip_changed_port && has_confirmed_ip {
                    nat_kind = NatKind::ConeNat;
                    ordered_ips.sort_by_key(|ip| std::cmp::Reverse(per_ip_hits.get(ip).copied().unwrap_or(0)));
                    for ip in ordered_ips {
                        if let Some(&port) = per_ip_ports.get(&ip).and_then(|v| v.first()) {
                            let sa = SocketAddr::V4(SocketAddrV4::new(ip, port));
                            if !cone_candidates_v4.contains(&sa) {
                                cone_candidates_v4.push(sa);
                            }
                        }
                    }
                    cone_external_v4 = cone_candidates_v4.first().copied();
                } else {
                    nat_kind = NatKind::SymmetricNat;
                    ordered_ips.sort_by_key(|ip| std::cmp::Reverse(per_ip_hits.get(ip).copied().unwrap_or(0)));
                    sym_public_ipv4s = ordered_ips;
                    sym_public_ipv4 = sym_public_ipv4s.first().copied();
                    for &(_, mapped) in &primary_obs {
                        sym_sample_ports.push(mapped.port());
                    }
                }
            }
        } else if let Some((_, single_mapped)) = primary_obs.first() {
            if nat_kind == NatKind::SymmetricNat {
                if let IpAddr::V4(pub_v4) = single_mapped.ip() {
                    sym_public_ipv4 = Some(pub_v4);
                    sym_public_ipv4s.push(pub_v4);
                }
                sym_base_port = Some(single_mapped.port());
                sym_sample_ports.push(single_mapped.port());
            } else {
                if nat_kind == NatKind::UdpBlockedOrUnknown {
                    nat_kind = NatKind::SingleStunReflexive;
                }
                cone_external_v4 = Some(*single_mapped);
                cone_candidates_v4.push(*single_mapped);
            }
        } else if let Some(SocketAddr::V4(ext_v4)) = fallback_nat.external_v4 {
            if nat_kind == NatKind::SymmetricNat {
                sym_public_ipv4 = Some(*ext_v4.ip());
                sym_public_ipv4s.push(*ext_v4.ip());
                sym_base_port = Some(ext_v4.port());
            } else {
                let sa = SocketAddr::V4(ext_v4);
                cone_external_v4 = Some(sa);
                cone_candidates_v4.push(sa);
            }
        }

        //同时补充fallback_nat中观测到但本轮未抽中的副WAN公网IPv4
        if nat_kind == NatKind::SymmetricNat {
            for &(_, mapped) in &fallback_nat.observations {
                if let IpAddr::V4(pub_v4) = mapped.ip()
                    && !sym_public_ipv4s.contains(&pub_v4)
                    && sym_public_ipv4s.len() < 3
                {
                    sym_public_ipv4s.push(pub_v4);
                }
            }
            if sym_public_ipv4.is_none() {
                sym_public_ipv4 = sym_public_ipv4s.first().copied();
            }
        }

        //只要判定为SymmetricNat且至少有1台可用STUN响应服务器(即便首轮仅收到单样本)，都绑定相邻probe2_sock实测端口步长
        if nat_kind == NatKind::SymmetricNat && !primary_obs.is_empty() {
            let probe2_std = bind_udp_on_physical_nic(
                SocketAddr::V4(SocketAddrV4::new(v4_ip, 0)),
                if_name,
                false,
                SPRAY_SOCKET_BUF_BYTES,
            )?;
            let probe2_local = probe2_std.local_addr()?;
            let probe2_sock = UdpSocket::from_std(probe2_std)?;
            let mut probe2_servers = vec![primary_obs[0].0];
            if let Some(&(srv2, _)) = primary_obs.get(1)
                && srv2 != primary_obs[0].0
            {
                probe2_servers.push(srv2);
            }
            let obs2 =
                probe_socket_stun(&probe2_sock, &probe2_servers, Duration::from_millis(450)).await;
            sockets.push(LocalSocketSlot {
                socket: probe2_sock,
                local_addr: probe2_local,
                is_ipv6: false,
                is_aux_lan: false,
            });

            if let Some(&(srv2_hit, mapped2)) = obs2.first() {
                if let IpAddr::V4(pub2) = mapped2.ip()
                    && !sym_public_ipv4s.contains(&pub2)
                    && sym_public_ipv4s.len() < 3
                {
                    sym_public_ipv4s.push(pub2);
                }
                let p2 = mapped2.port();
                sym_sample_ports.push(p2);

                //优先与同一STUN服务器或同一公网出口IP的前序观测比较相邻端口差，支持65535回绕识别
                let ref_p1 = primary_obs
                    .iter()
                    .find(|(srv, m)| *srv == srv2_hit && m.ip() == mapped2.ip())
                    .or_else(|| primary_obs.iter().find(|(_, m)| m.ip() == mapped2.ip()))
                    .map(|(_, m)| m.port())
                    .unwrap_or(primary_obs[0].1.port());

                let delta_same = compute_wrapped_port_stride(ref_p1, p2);
                let latest_primary_port = primary_obs
                    .iter()
                    .filter(|(_, m)| m.ip() == mapped2.ip())
                    .map(|(_, m)| m.port())
                    .last()
                    .unwrap_or(ref_p1);
                let delta_latest = compute_wrapped_port_stride(latest_primary_port, p2);

                let chosen_stride = if (1..=MAX_PROBED_STRIDE_ABS).contains(&delta_latest.abs()) {
                    Some(delta_latest)
                } else if (1..=MAX_PROBED_STRIDE_ABS).contains(&delta_same.abs()) {
                    Some(delta_same)
                } else {
                    None
                };
                sym_port_stride = chosen_stride;
                sym_base_port = Some(p2);
            } else if sym_base_port.is_none() {
                sym_base_port = sym_sample_ports.last().copied();
            }
        }

        //当本机为SymmetricNat(NAT4)时，预分配物理网卡多端口阵列用于与对端Cone或顺序NAT4并发碰撞
        if nat_kind == NatKind::SymmetricNat {
            let target_pool_size = if sym_port_stride.is_some() {
                SEQ_NAT4_TOTAL_SOCKETS
            } else {
                RANDOM_NAT4_SOCKETS
            };
            while sockets.len() < target_pool_size {
                let Ok(std_s) = bind_udp_on_physical_nic(
                    SocketAddr::V4(SocketAddrV4::new(v4_ip, 0)),
                    if_name,
                    false,
                    SPRAY_SOCKET_BUF_BYTES,
                ) else {
                    break;
                };
                let Ok(la) = std_s.local_addr() else {
                    break;
                };
                let Ok(ts) = UdpSocket::from_std(std_s) else {
                    break;
                };
                sockets.push(LocalSocketSlot {
                    socket: ts,
                    local_addr: la,
                    is_ipv6: false,
                    is_aux_lan: false,
                });
            }
        }
    }

    //2.枚举宿主机其余活跃物理网卡局域网IPv4(如同时插有线以太网+Wi-Fi或企业多VLAN网卡)，支撑无U-turn内网直通
    if !disable_lan && overrides.and_then(|o| o.bind_ipv4_override).is_none() {
        for extra_ip in collect_local_physical_lan_ips(None) {
            if let IpAddr::V4(extra_v4) = extra_ip
                && Some(extra_v4) != bind_v4
                && lan_addrs.len() < 6
                && let Ok(std_s) = bind_udp_on_physical_nic(
                    SocketAddr::V4(SocketAddrV4::new(extra_v4, 0)),
                    None,
                    false,
                    2 * 1024 * 1024,
                )
                && let Ok(la) = std_s.local_addr()
                && let Ok(ts) = UdpSocket::from_std(std_s)
            {
                lan_addrs.push(la);
                sockets.push(LocalSocketSlot {
                    socket: ts,
                    local_addr: la,
                    is_ipv6: false,
                    is_aux_lan: true,
                });
            }
        }
    }

    //3.绑定物理网卡全局单播IPv6穿透套接字(用于双栈网络下双向穿透状态化IPv6防火墙)
    if overrides.and_then(|o| o.bind_ipv4_override).is_none()
        && let Some(v6_ip) = physical_nic.ipv6
        && is_usable_global_ipv6(v6_ip)
        && let Ok(std_v6) = bind_udp_on_physical_nic(
            SocketAddr::V6(SocketAddrV6::new(v6_ip, 0, 0, 0)),
            if_name,
            false,
            HIGH_BANDWIDTH_UDP_BUF_BYTES,
        )
        && let Ok(v6_local) = std_v6.local_addr()
        && let Ok(v6_sock) = UdpSocket::from_std(std_v6)
    {
        global_v6_addrs.push(v6_local);
        sockets.push(LocalSocketSlot {
            socket: v6_sock,
            local_addr: v6_local,
            is_ipv6: true,
            is_aux_lan: false,
        });
    }

    if sockets.is_empty() {
        bail!("No physical UDP sockets available for NAT hole punching");
    }

    let offer = NatPunchOffer {
        protocol_version: NAT_PUNCH_PROTOCOL_VERSION,
        nat_kind,
        lan_addrs,
        global_v6_addrs,
        cone_external_v4,
        cone_candidates_v4,
        sym_public_ipv4,
        sym_public_ipv4s,
        sym_base_port,
        sym_sample_ports,
        sym_port_stride,
        punch_nonce,
        link_generation: generation,
    };

    Ok(PreparedPunchRig { offer, sockets })
}

///执行覆盖5类拓扑的并发双向加密验证UDP打洞竞速(ICE-Controlling单路径提名+4次握手确认，零多套接字错配)
async fn execute_bidirectional_punch_race(
    local_id: EndpointId,
    remote_id: EndpointId,
    generation: u64,
    is_initiator: bool,
    mut rig: PreparedPunchRig,
    remote: &NatPunchOffer,
    race_timeout: Duration,
) -> Result<Arc<PunchedUdpLink>> {
    let local = &rig.offer;
    let session_key =
        derive_punch_session_key(local_id, local.punch_nonce, remote_id, remote.punch_nonce);

    let has_lan_candidates = !local.lan_addrs.is_empty() && !remote.lan_addrs.is_empty();
    let has_ipv6_pair = !local.global_v6_addrs.is_empty() && !remote.global_v6_addrs.is_empty();

    //判定双端均为不可预测随机端口NAT4且无IPv6与同公网IP局域网候选时，快速失败零无效发包
    let same_public_ip = share_any_public_ipv4(local, remote);

    let both_strict_random_nat4 = local.nat_kind == NatKind::SymmetricNat
        && remote.nat_kind == NatKind::SymmetricNat
        && local.sym_port_stride.is_none()
        && remote.sym_port_stride.is_none();

    if both_strict_random_nat4 && !has_ipv6_pair && !(has_lan_candidates && same_public_ip) {
        bail!(
            "Both endpoints are behind strictly random-port Symmetric NAT4 without Global IPv6 or shared LAN"
        );
    }

    let remote_cone_targets = collect_remote_cone_candidates(remote);
    //预计算当本机面对对端NAT4(含多WAN出口)时的Stage A(步长窗口)与Stage B(生日悖论采样)目标序列
    let (stage_a_targets, stage_b_targets) = build_outbound_nat4_target_schedule(local, remote);
    let stage_targets_are_public_wan = stage_a_targets
        .first()
        .or_else(|| stage_b_targets.first())
        .is_some_and(|sa| is_public_wan_ipv4(*sa.ip()));

    //当双端均为NAT4但其中一端具备可控顺序步长时，决定谁扮演"窄窗口预测靶点"、谁扮演"多套接字探测方"
    let act_as_predicted_single_target = local.nat_kind == NatKind::SymmetricNat
        && remote.nat_kind == NatKind::SymmetricNat
        && match (local.sym_port_stride, remote.sym_port_stride) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(ls), Some(rs)) => {
                ls.abs() < rs.abs()
                    || (ls.abs() == rs.abs() && local_id.as_bytes() < remote_id.as_bytes())
            }
            (None, None) => false,
        };

    let start = tokio::time::Instant::now();
    let deadline = start + race_timeout;
    let mut tick = tokio::time::interval(MICRO_BATCH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut round = 0usize;
    let mut stage_b_prewarm_cursor = if local.nat_kind != NatKind::SymmetricNat
        && remote.sym_port_stride.is_none()
        && stage_targets_are_public_wan
    {
        stage_b_targets.len().min(72)
    } else {
        0
    };
    let mut stage_b_full_ttl_cursor = 0usize;
    let mut recv_buf = [0u8; 512];
    //(sock_idx, remote_addr, path_class, peer_confirmed)
    let mut best_winner: Option<(usize, SocketAddr, PunchPathClass, bool)> = None;
    let mut responder_fallback_ack: Option<(usize, SocketAddr, PunchPathClass, tokio::time::Instant)> =
        None;
    let mut ack_confirm_deadline: Option<tokio::time::Instant> = None;
    let mut lan_grace_deadline: Option<tokio::time::Instant> = None;

    while tokio::time::Instant::now() < deadline {
        if let Some((win_idx, win_remote, win_class, peer_confirmed)) = best_winner {
            let wait_for_lan = win_class == PunchPathClass::WanIpv4
                && has_lan_candidates
                && same_public_ip
                && lan_grace_deadline.is_some_and(|gd| tokio::time::Instant::now() < gd);
            let wait_for_confirm = !peer_confirmed
                && ack_confirm_deadline.is_some_and(|cd| tokio::time::Instant::now() < cd);
            if !wait_for_lan && !wait_for_confirm {
                return finalize_winning_link(
                    local_id,
                    remote_id,
                    generation,
                    &mut rig.sockets,
                    win_idx,
                    win_remote,
                    win_class,
                );
            }
        }

        tokio::select! {
            biased;
            maybe_pkt = poll_any_rig_socket(&rig.sockets, &mut recv_buf) => {
                if let Some((sock_idx, len, src_addr)) = maybe_pkt
                    && let Some((stage, path_class)) = verify_and_decode_punch_frame(&recv_buf[..len], &session_key)
                {
                    let sock = &rig.sockets[sock_idx].socket;
                    match stage {
                        STAGE_SYN => {
                            let ack = encode_punch_frame(
                                STAGE_ACK,
                                path_class,
                                sock_idx as u16,
                                src_addr.port(),
                                &session_key,
                            );
                            for _ in 0..2 {
                                let _ = sock.send_to(&ack, src_addr).await;
                            }
                            //当本机为Initiator(Controlling)时，低TTL预开洞使对端STAGE_SYN直接穿入本机套接字，立即在唯一提名四元组上锁定并回传STAGE_READY
                            if is_initiator {
                                let locked = try_nominate_initiator_pair(
                                    &mut best_winner,
                                    &mut ack_confirm_deadline,
                                    &mut lan_grace_deadline,
                                    has_lan_candidates && same_public_ip,
                                    sock_idx,
                                    src_addr,
                                    path_class,
                                );
                                let waiting_lan = path_class == PunchPathClass::WanIpv4
                                    && has_lan_candidates
                                    && same_public_ip
                                    && lan_grace_deadline.is_some_and(|gd| tokio::time::Instant::now() < gd);
                                if locked && !waiting_lan {
                                    let ready = encode_punch_frame(
                                        STAGE_READY,
                                        path_class,
                                        sock_idx as u16,
                                        src_addr.port(),
                                        &session_key,
                                    );
                                    for _ in 0..3 {
                                        let _ = sock.send_to(&ready, src_addr).await;
                                    }
                                }
                            }
                        }
                        STAGE_ACK => {
                            if is_initiator || remote.protocol_version < 2 {
                                let locked = try_nominate_initiator_pair(
                                    &mut best_winner,
                                    &mut ack_confirm_deadline,
                                    &mut lan_grace_deadline,
                                    has_lan_candidates && same_public_ip,
                                    sock_idx,
                                    src_addr,
                                    path_class,
                                );
                                let waiting_lan = path_class == PunchPathClass::WanIpv4
                                    && has_lan_candidates
                                    && same_public_ip
                                    && lan_grace_deadline.is_some_and(|gd| tokio::time::Instant::now() < gd);
                                //严禁在非获胜套接字上群发STAGE_READY，保证多套接字并发命中时双端100%收敛到同一四元组
                                if locked && !waiting_lan {
                                    let ready = encode_punch_frame(
                                        STAGE_READY,
                                        path_class,
                                        sock_idx as u16,
                                        src_addr.port(),
                                        &session_key,
                                    );
                                    for _ in 0..4 {
                                        let _ = sock.send_to(&ready, src_addr).await;
                                    }
                                }
                            } else if responder_fallback_ack
                                .is_none_or(|(_, _, prev_cls, _)| path_class < prev_cls)
                            {
                                responder_fallback_ack = Some((
                                    sock_idx,
                                    src_addr,
                                    path_class,
                                    tokio::time::Instant::now() + Duration::from_millis(240),
                                ));
                            }
                        }
                        STAGE_READY => {
                            //Responder(Controlled)完全服从Initiator发来的STAGE_READY提名套接字；Initiator仅接受与已提名一致或更高优先级的路径
                            let accept_ready = if !is_initiator {
                                best_winner.is_none_or(|(_, _, prev_cls, prev_conf)| {
                                    !prev_conf || path_class <= prev_cls
                                })
                            } else {
                                best_winner.is_none_or(|(w_idx, w_rem, prev_cls, _)| {
                                    path_class < prev_cls
                                        || (w_idx == sock_idx && w_rem == src_addr)
                                })
                            };
                            if accept_ready {
                                let confirmed = encode_punch_frame(
                                    STAGE_CONFIRMED,
                                    path_class,
                                    sock_idx as u16,
                                    src_addr.port(),
                                    &session_key,
                                );
                                for _ in 0..4 {
                                    let _ = sock.send_to(&confirmed, src_addr).await;
                                }
                                if best_winner.is_none()
                                    && path_class == PunchPathClass::WanIpv4
                                    && has_lan_candidates
                                    && same_public_ip
                                {
                                    lan_grace_deadline =
                                        Some(tokio::time::Instant::now() + Duration::from_millis(25));
                                }
                                best_winner = Some((sock_idx, src_addr, path_class, true));
                            }
                        }
                        STAGE_CONFIRMED => {
                            let accept_conf = best_winner.is_none_or(|(w_idx, w_rem, prev_cls, prev_conf)| {
                                path_class < prev_cls
                                    || !prev_conf
                                    || (w_idx == sock_idx && w_rem == src_addr)
                            });
                            if accept_conf {
                                let confirmed = encode_punch_frame(
                                    STAGE_CONFIRMED,
                                    path_class,
                                    sock_idx as u16,
                                    src_addr.port(),
                                    &session_key,
                                );
                                for _ in 0..2 {
                                    let _ = sock.send_to(&confirmed, src_addr).await;
                                }
                                best_winner = Some((sock_idx, src_addr, path_class, true));
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ = tick.tick() => {
                let now = tokio::time::Instant::now();
                let elapsed = start.elapsed();

                //Responder兜底自愈:若已收到STAGE_ACK但Initiator的STAGE_READY在公网丢包超240ms，主动补发STAGE_READY
                if !is_initiator
                    && best_winner.is_none()
                    && let Some((fb_idx, fb_rem, fb_cls, fb_at)) = responder_fallback_ack
                    && now >= fb_at
                {
                    best_winner = Some((fb_idx, fb_rem, fb_cls, false));
                    ack_confirm_deadline = Some(now + Duration::from_millis(360));
                }

                //若已锁定唯一提名对正在等待STAGE_CONFIRMED(且已过同网段LAN抢占宽限期)，每25ms重发STAGE_READY确保对端立刻确认
                if let Some((win_idx, win_remote, win_class, false)) = best_winner {
                    let waiting_lan = win_class == PunchPathClass::WanIpv4
                        && has_lan_candidates
                        && same_public_ip
                        && lan_grace_deadline.is_some_and(|gd| now < gd);
                    if !waiting_lan {
                        let ready = encode_punch_frame(
                            STAGE_READY,
                            win_class,
                            win_idx as u16,
                            win_remote.port(),
                            &session_key,
                        );
                        for _ in 0..2 {
                            let _ = rig.sockets[win_idx].socket.send_to(&ready, win_remote).await;
                        }
                    }
                }

                //A.局域网/跨子网内网直连与路由器NAT Hairpin(U-turn)回环失效绕行探测(每50ms一轮)
                if has_lan_candidates && round.is_multiple_of(2) {
                    for (idx, slot) in rig.sockets.iter().enumerate() {
                        if slot.is_ipv6 || (!slot.is_aux_lan && idx != 0) {
                            continue;
                        }
                        let syn = encode_punch_frame(
                            STAGE_SYN,
                            PunchPathClass::LanOrHairpin,
                            idx as u16,
                            0,
                            &session_key,
                        );
                        for &lan_dst in remote.lan_addrs.iter().take(8) {
                            if lan_dst.is_ipv4() && lan_dst != slot.local_addr {
                                let _ = slot.socket.send_to(&syn, lan_dst).await;
                            }
                        }
                    }
                }

                //B.双栈全局单播IPv6状态化防火墙双向并发对穿(每50ms一轮)
                if has_ipv6_pair && round.is_multiple_of(2) {
                    for (idx, slot) in rig.sockets.iter().enumerate() {
                        if !slot.is_ipv6 {
                            continue;
                        }
                        let syn = encode_punch_frame(
                            STAGE_SYN,
                            PunchPathClass::GlobalIpv6,
                            idx as u16,
                            0,
                            &session_key,
                        );
                        for &v6_dst in remote.global_v6_addrs.iter().take(4) {
                            if v6_dst.is_ipv6() && v6_dst != slot.local_addr {
                                let _ = slot.socket.send_to(&syn, v6_dst).await;
                            }
                        }
                    }
                }

                //C.公网IPv4自适应NAT穿透(支持单/多WAN Cone<->Cone、NAT4->多WAN Cone、Cone->多WAN NAT4低TTL免扫描穿透、可预测双NAT4)
                if best_winner.is_none()
                    && let Some(primary_v4_idx) = rig.sockets.iter().position(|s| !s.is_ipv6 && !s.is_aux_lan)
                {
                    //C1.对端暴露了1个或多个固定Cone/公网IPv4端口候选:
                    if !remote_cone_targets.is_empty() {
                        if local.nat_kind == NatKind::SymmetricNat {
                            let active_limit = if local.sym_port_stride.is_some()
                                && elapsed < Duration::from_millis(275)
                            {
                                SEQ_NAT4_STAGE_A_SOCKETS
                            } else {
                                rig.sockets.len()
                            };
                            let slice_mod = 4usize;
                            let slice_rem = round % slice_mod;
                            for (idx, slot) in rig.sockets.iter().enumerate().take(active_limit) {
                                if slot.is_ipv6 || slot.is_aux_lan || (idx % slice_mod) != slice_rem
                                {
                                    continue;
                                }
                                for &remote_cone_sa in remote_cone_targets.iter().take(3) {
                                    let syn = encode_punch_frame(
                                        STAGE_SYN,
                                        PunchPathClass::WanIpv4,
                                        idx as u16,
                                        remote_cone_sa.port(),
                                        &session_key,
                                    );
                                    let _ = slot.socket.send_to(&syn, remote_cone_sa).await;
                                }
                            }
                        } else if round.is_multiple_of(2) {
                            for &remote_cone_sa in remote_cone_targets.iter().take(4) {
                                let syn = encode_punch_frame(
                                    STAGE_SYN,
                                    PunchPathClass::WanIpv4,
                                    primary_v4_idx as u16,
                                    remote_cone_sa.port(),
                                    &session_key,
                                );
                                let _ = rig.sockets[primary_v4_idx]
                                    .socket
                                    .send_to(&syn, remote_cone_sa)
                                    .await;
                            }
                        }
                    }

                    //C2.对端为SymmetricNat(NAT4):
                    if !stage_a_targets.is_empty() || !stage_b_targets.is_empty() {
                        if local.nat_kind != NatKind::SymmetricNat {
                            let cone_sock = &rig.sockets[primary_v4_idx].socket;
                            if stage_targets_are_public_wan {
                                //公网WAN模式:前450ms仅用低TTL保活本机NAT连接跟踪表项(0全TTL扫描包触达对端防火墙)；
                                //若超450ms仍未收到入站SYN(如罕见6+跳城域MPLS CGNAT)，再平滑注入<=320pps全TTL探测包兜底
                                if !stage_a_targets.is_empty() && round > 0 && round.is_multiple_of(8) {
                                    let _ = prewarm_local_nat_conntrack(
                                        cone_sock,
                                        primary_v4_idx as u16,
                                        &stage_a_targets,
                                        &session_key,
                                    )
                                    .await;
                                }
                                if elapsed >= Duration::from_millis(450) && !stage_a_targets.is_empty() {
                                    let pace = 8usize;
                                    let chunk_cnt = stage_a_targets.len().div_ceil(pace).max(1);
                                    let chunk_idx = round % chunk_cnt;
                                    let s_idx = (chunk_idx * pace).min(stage_a_targets.len());
                                    let e_idx = ((chunk_idx + 1) * pace).min(stage_a_targets.len());
                                    for &dst_v4 in &stage_a_targets[s_idx..e_idx] {
                                        let syn = encode_punch_frame(
                                            STAGE_SYN,
                                            PunchPathClass::WanIpv4,
                                            primary_v4_idx as u16,
                                            dst_v4.port(),
                                            &session_key,
                                        );
                                        let _ = cone_sock.send_to(&syn, SocketAddr::V4(dst_v4)).await;
                                    }
                                }

                                let enter_stage_b = remote.sym_port_stride.is_none()
                                    || stage_a_targets.is_empty()
                                    || elapsed >= Duration::from_millis(350);
                                if enter_stage_b && !stage_b_targets.is_empty() {
                                    if stage_b_prewarm_cursor < stage_b_targets.len() {
                                        let end_pw = (stage_b_prewarm_cursor + MICRO_BATCH_PORTS)
                                            .min(stage_b_targets.len());
                                        let _ = prewarm_local_nat_conntrack(
                                            cone_sock,
                                            primary_v4_idx as u16,
                                            &stage_b_targets[stage_b_prewarm_cursor..end_pw],
                                            &session_key,
                                        )
                                        .await;
                                        stage_b_prewarm_cursor = end_pw;
                                    } else {
                                        let idx_wrap = (round * MICRO_BATCH_PORTS) % stage_b_targets.len();
                                        let end_wrap =
                                            (idx_wrap + MICRO_BATCH_PORTS).min(stage_b_targets.len());
                                        let _ = prewarm_local_nat_conntrack(
                                            cone_sock,
                                            primary_v4_idx as u16,
                                            &stage_b_targets[idx_wrap..end_wrap],
                                            &session_key,
                                        )
                                        .await;
                                    }

                                    if elapsed >= Duration::from_millis(450)
                                        && stage_b_full_ttl_cursor < stage_b_targets.len()
                                    {
                                        let end_ft =
                                            (stage_b_full_ttl_cursor + 8).min(stage_b_targets.len());
                                        for &dst_v4 in
                                            &stage_b_targets[stage_b_full_ttl_cursor..end_ft]
                                        {
                                            let syn = encode_punch_frame(
                                                STAGE_SYN,
                                                PunchPathClass::WanIpv4,
                                                primary_v4_idx as u16,
                                                dst_v4.port(),
                                                &session_key,
                                            );
                                            let _ =
                                                cone_sock.send_to(&syn, SocketAddr::V4(dst_v4)).await;
                                        }
                                        stage_b_full_ttl_cursor = end_ft;
                                    }
                                }
                            } else {
                                //本地回环测试或企业内网私网地址段:从0ms直接发送常规TTL探测帧
                                if !stage_a_targets.is_empty()
                                    && (elapsed < Duration::from_millis(300) || round.is_multiple_of(6))
                                {
                                    let chunk_cnt = 4;
                                    let per_chunk = stage_a_targets.len().div_ceil(chunk_cnt).max(1);
                                    let chunk_idx = round % chunk_cnt;
                                    let start_p = (chunk_idx * per_chunk).min(stage_a_targets.len());
                                    let end_p =
                                        ((chunk_idx + 1) * per_chunk).min(stage_a_targets.len());
                                    for &dst_v4 in &stage_a_targets[start_p..end_p] {
                                        let syn = encode_punch_frame(
                                            STAGE_SYN,
                                            PunchPathClass::WanIpv4,
                                            primary_v4_idx as u16,
                                            dst_v4.port(),
                                            &session_key,
                                        );
                                        let _ = cone_sock.send_to(&syn, SocketAddr::V4(dst_v4)).await;
                                    }
                                }

                                let enter_stage_b = remote.sym_port_stride.is_none()
                                    || stage_a_targets.is_empty()
                                    || elapsed >= Duration::from_millis(250);
                                if enter_stage_b && stage_b_full_ttl_cursor < stage_b_targets.len() {
                                    let end_b = (stage_b_full_ttl_cursor + MICRO_BATCH_PORTS)
                                        .min(stage_b_targets.len());
                                    for &dst_v4 in &stage_b_targets[stage_b_full_ttl_cursor..end_b] {
                                        let syn = encode_punch_frame(
                                            STAGE_SYN,
                                            PunchPathClass::WanIpv4,
                                            primary_v4_idx as u16,
                                            dst_v4.port(),
                                            &session_key,
                                        );
                                        let _ = cone_sock.send_to(&syn, SocketAddr::V4(dst_v4)).await;
                                    }
                                    stage_b_full_ttl_cursor = end_b;
                                } else if enter_stage_b && !stage_b_targets.is_empty() {
                                    let idx_wrap = (round * 24) % stage_b_targets.len();
                                    let end_wrap = (idx_wrap + 24).min(stage_b_targets.len());
                                    for &dst_v4 in &stage_b_targets[idx_wrap..end_wrap] {
                                        let syn = encode_punch_frame(
                                            STAGE_SYN,
                                            PunchPathClass::WanIpv4,
                                            primary_v4_idx as u16,
                                            dst_v4.port(),
                                            &session_key,
                                        );
                                        let _ = cone_sock.send_to(&syn, SocketAddr::V4(dst_v4)).await;
                                    }
                                }
                            }
                        } else if act_as_predicted_single_target {
                            //双NAT4且本机具备更小可预测步长:仅用前2个预测套接字向对端窄预测窗口稳定发包
                            if round.is_multiple_of(2) {
                                for (idx, slot) in rig.sockets.iter().enumerate().take(2) {
                                    if slot.is_ipv6 || slot.is_aux_lan {
                                        continue;
                                    }
                                    for &dst_v4 in stage_a_targets.iter().take(24) {
                                        let syn = encode_punch_frame(
                                            STAGE_SYN,
                                            PunchPathClass::WanIpv4,
                                            idx as u16,
                                            dst_v4.port(),
                                            &session_key,
                                        );
                                        let _ = slot.socket.send_to(&syn, SocketAddr::V4(dst_v4)).await;
                                    }
                                }
                            }
                        } else if !stage_a_targets.is_empty() && round.is_multiple_of(2) {
                            //双NAT4且对端具备可预测步长:本机用前16个套接字覆盖对端预测端口邻域
                            for (idx, slot) in rig.sockets.iter().enumerate().take(16) {
                                if slot.is_ipv6 || slot.is_aux_lan {
                                    continue;
                                }
                                for &dst_v4 in stage_a_targets.iter().take(12) {
                                    let syn = encode_punch_frame(
                                        STAGE_SYN,
                                        PunchPathClass::WanIpv4,
                                        idx as u16,
                                        dst_v4.port(),
                                        &session_key,
                                    );
                                    let _ = slot.socket.send_to(&syn, SocketAddr::V4(dst_v4)).await;
                                }
                            }
                        }
                    }
                }

                round += 1;
            }
        }
    }

    if let Some((win_idx, win_remote, win_class, _)) = best_winner {
        return finalize_winning_link(
            local_id,
            remote_id,
            generation,
            &mut rig.sockets,
            win_idx,
            win_remote,
            win_class,
        );
    }

    bail!(
        "Adaptive NAT hole punch timed out (local={:?}, remote={:?})",
        local.nat_kind,
        remote.nat_kind
    )
}

///Initiator端单一四元组提名锁:同一路径等级一旦锁定首个到达的(sock_idx, remote_addr)便不再切换到其他并发套接字，仅允许严格更优路径等级(如LAN抢占WAN)升级
fn try_nominate_initiator_pair(
    best: &mut Option<(usize, SocketAddr, PunchPathClass, bool)>,
    ack_confirm_deadline: &mut Option<tokio::time::Instant>,
    lan_grace_deadline: &mut Option<tokio::time::Instant>,
    enable_lan_grace: bool,
    sock_idx: usize,
    remote_addr: SocketAddr,
    path_class: PunchPathClass,
) -> bool {
    match best {
        None => {
            if path_class == PunchPathClass::WanIpv4 && enable_lan_grace {
                *lan_grace_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(25));
            }
            *ack_confirm_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(420));
            *best = Some((sock_idx, remote_addr, path_class, false));
            true
        }
        Some((prev_idx, prev_rem, prev_cls, _)) => {
            if path_class < *prev_cls {
                *ack_confirm_deadline =
                    Some(tokio::time::Instant::now() + Duration::from_millis(420));
                *best = Some((sock_idx, remote_addr, path_class, false));
                true
            } else {
                *prev_idx == sock_idx && *prev_rem == remote_addr
            }
        }
    }
}

///提取唯一获胜套接字并立即释放其余所有辅助喷洒套接字，同时将获胜套接字内核缓冲区提升至8MiB承载高速QUIC流量
fn finalize_winning_link(
    local_id: EndpointId,
    remote_id: EndpointId,
    generation: u64,
    sockets: &mut Vec<LocalSocketSlot>,
    winner_idx: usize,
    remote_addr: SocketAddr,
    path_class: PunchPathClass,
) -> Result<Arc<PunchedUdpLink>> {
    let total_opened = sockets.len();
    let winner = sockets.swap_remove(winner_idx);
    //立即显式drop所有未命中的探测套接字，第一时间释放系统FD与路由器NAT会话槽位
    sockets.clear();

    expand_tokio_udp_buffers(&winner.socket, HIGH_BANDWIDTH_UDP_BUF_BYTES);

    info!(
        peer = %remote_id.fmt_short(),
        generation,
        local_addr = %winner.local_addr,
        remote_addr = %remote_addr,
        path_class = %path_class.label(),
        closed_extra_sockets = total_opened.saturating_sub(1),
        "Verified bidirectional physical UDP hole punch"
    );

    Ok(Arc::new(PunchedUdpLink {
        peer_id: remote_id,
        generation,
        local_custom_addr: encode_direct_custom_addr(local_id, generation),
        remote_custom_addr: encode_direct_custom_addr(remote_id, generation),
        socket: winner.socket,
        local_addr: winner.local_addr,
        remote_addr,
        path_class,
        established_at: Instant::now(),
    }))
}

fn expand_tokio_udp_buffers(sock: &UdpSocket, target_bytes: usize) {
    let sock_ref = SockRef::from(sock);
    let sizes = [
        target_bytes,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
    ];
    for &sz in &sizes {
        if sz <= target_bytes && sock_ref.set_recv_buffer_size(sz).is_ok() {
            break;
        }
    }
    for &sz in &sizes {
        if sz <= target_bytes && sock_ref.set_send_buffer_size(sz).is_ok() {
            break;
        }
    }
}

async fn poll_any_rig_socket(
    sockets: &[LocalSocketSlot],
    out_buf: &mut [u8; 512],
) -> Option<(usize, usize, SocketAddr)> {
    let res = std::future::poll_fn(|cx| {
        for (idx, slot) in sockets.iter().enumerate() {
            let mut rb = ReadBuf::new(out_buf);
            if let Poll::Ready(Ok(src)) = slot.socket.poll_recv_from(cx, &mut rb) {
                let n = rb.filled().len();
                if n > 0 {
                    return Poll::Ready(Some((idx, n, src)));
                }
            }
        }
        Poll::Pending
    })
    .await;
    res
}

fn collect_offer_public_ipv4s(offer: &NatPunchOffer) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for &sa in &offer.cone_candidates_v4 {
        if let SocketAddr::V4(v4) = sa
            && !out.contains(v4.ip())
        {
            out.push(*v4.ip());
        }
    }
    if let Some(SocketAddr::V4(v4)) = offer.cone_external_v4
        && !out.contains(v4.ip())
    {
        out.push(*v4.ip());
    }
    for &ip in &offer.sym_public_ipv4s {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if let Some(ip) = offer.sym_public_ipv4
        && !out.contains(&ip)
    {
        out.push(ip);
    }
    out
}

fn share_any_public_ipv4(a: &NatPunchOffer, b: &NatPunchOffer) -> bool {
    let ips_a = collect_offer_public_ipv4s(a);
    let ips_b = collect_offer_public_ipv4s(b);
    ips_a.iter().any(|ip| ips_b.contains(ip))
}

fn collect_remote_cone_candidates(remote: &NatPunchOffer) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for &sa in &remote.cone_candidates_v4 {
        if !out.contains(&sa) {
            out.push(sa);
        }
    }
    if let Some(sa) = remote.cone_external_v4
        && !out.contains(&sa)
    {
        out.push(sa);
    }
    out
}

fn collect_remote_sym_ipv4s(remote: &NatPunchOffer) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for &ip in &remote.sym_public_ipv4s {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if let Some(ip) = remote.sym_public_ipv4
        && !out.contains(&ip)
    {
        out.insert(0, ip);
    }
    out
}

///计算两个连续采样端口的带符号步长，自动识别65535端口池上限回绕(如65530 -> 1028或65530 -> 49155)
fn compute_wrapped_port_stride(p1: u16, p2: u16) -> i32 {
    let raw = i32::from(p2) - i32::from(p1);
    if p1 >= 65000 {
        for floor in [1024i32, 32768, 49152] {
            if i32::from(p2) >= floor && i32::from(p2) <= floor + 512 {
                let wrapped = (65536 - i32::from(p1)) + (i32::from(p2) - floor);
                if (1..=MAX_PROBED_STRIDE_ABS).contains(&wrapped) {
                    return wrapped;
                }
            }
        }
    }
    raw
}

///将可能越过65535或低于1024的线性预测端口号映射为合法候选端口(同时兼顾1024/32768/49152三种常见路由器NAT端口池起点回绕)
fn wrap_nat_candidate_ports(candidate: i32) -> Vec<u16> {
    if let Ok(p) = u16::try_from(candidate)
        && p >= 1024
    {
        return vec![p];
    }
    if candidate > 65535 {
        let over = (candidate - 65536) as u32;
        if over <= 512 {
            let mut out = Vec::with_capacity(3);
            for floor in [1024u32, 32768, 49152] {
                if let Ok(p) = u16::try_from(floor + over)
                    && !out.contains(&p)
                {
                    out.push(p);
                }
            }
            return out;
        }
    }
    Vec::new()
}

///为对称型NAT4目标(含多WAN企业网关)构建两阶段探测目标计划:
///- Stage A:基于实测端口步长(stride)与280端口连续前向邻域+65535回绕构建高命中率预测窗口
///- Stage B:不重复生日悖论采样(上限2048端口，兼顾家用光猫连接跟踪容量与高碰撞概率)
fn build_outbound_nat4_target_schedule(
    local: &NatPunchOffer,
    remote: &NatPunchOffer,
) -> (Vec<SocketAddrV4>, Vec<SocketAddrV4>) {
    if remote.nat_kind != NatKind::SymmetricNat {
        return (Vec::new(), Vec::new());
    }
    let sym_ips = collect_remote_sym_ipv4s(remote);
    if sym_ips.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut seen_ports = HashSet::with_capacity(MAX_BIRTHDAY_PROBE_PORTS + STAGE_A_MAX_PORTS + 32);
    let mut stage_a_ports = Vec::new();

    if let Some(base) = remote.sym_base_port {
        seen_ports.insert(base);
        stage_a_ports.push(base);
        for &sp in &remote.sym_sample_ports {
            if sp >= 1024 && seen_ports.insert(sp) {
                stage_a_ports.push(sp);
            }
        }

        if let Some(stride) = remote
            .sym_port_stride
            .filter(|s| (1..=MAX_PROBED_STRIDE_ABS).contains(&s.abs()))
        {
            let sign = stride.signum();
            //优先排列精确步长倍数落点
            for step in 1..=64 {
                for p in wrap_nat_candidate_ports(i32::from(base) + step * stride) {
                    if stage_a_ports.len() < STAGE_A_MAX_PORTS && seen_ports.insert(p) {
                        stage_a_ports.push(p);
                    }
                }
            }
            //再补齐宽裕的方向性连续邻域窗口(280端口，覆盖办公网高并发背景流量引起的百级端口跳号)
            for delta in 1..=STAGE_A_FORWARD_WINDOW {
                for p in wrap_nat_candidate_ports(i32::from(base) + sign * delta) {
                    if stage_a_ports.len() < STAGE_A_MAX_PORTS - (STAGE_A_BACKWARD_WINDOW as usize)
                        && seen_ports.insert(p)
                    {
                        stage_a_ports.push(p);
                    }
                }
            }
            for back in 1..=STAGE_A_BACKWARD_WINDOW {
                for p in wrap_nat_candidate_ports(i32::from(base) - sign * back) {
                    if stage_a_ports.len() < STAGE_A_MAX_PORTS && seen_ports.insert(p) {
                        stage_a_ports.push(p);
                    }
                }
            }
        } else {
            //即便未测出小步长，也先放基准端口-16..+96连续窗口兼顾端口块与顺序分配网关
            for delta in 1..=96i32 {
                for p in wrap_nat_candidate_ports(i32::from(base) + delta) {
                    if seen_ports.insert(p) {
                        stage_a_ports.push(p);
                    }
                }
            }
            for back in 1..=16i32 {
                for p in wrap_nat_candidate_ports(i32::from(base) - back) {
                    if seen_ports.insert(p) {
                        stage_a_ports.push(p);
                    }
                }
            }
        }
    }

    let mut stage_a_targets = Vec::with_capacity(stage_a_ports.len() * sym_ips.len().min(3));
    //按多WAN出口交错编排Stage A目标，确保任一宽带线路分流均在首轮命中
    for &port in &stage_a_ports {
        for &ip in sym_ips.iter().take(3) {
            stage_a_targets.push(SocketAddrV4::new(ip, port));
        }
    }

    //仅在本机为单套接字Cone/公网节点时才启用Stage B生日悖论探测
    if local.nat_kind == NatKind::SymmetricNat {
        return (stage_a_targets, Vec::new());
    }

    let per_ip_budget = (MAX_BIRTHDAY_PROBE_PORTS / sym_ips.len().clamp(1, 3)).max(512);
    let mut stage_b_ports = Vec::with_capacity(per_ip_budget);
    let mut rng = rand::rng();

    //检测对端STUN观测端口是否集中在同一RFC 6056临时端口象限(如Linux 32768..61000或BSD/Windows 49152..65535)
    let quadrant_range: Option<(u16, u16)> = if !remote.sym_sample_ports.is_empty() {
        if remote.sym_sample_ports.iter().all(|&p| p >= 49152) {
            Some((49152, 65535))
        } else if remote
            .sym_sample_ports
            .iter()
            .all(|&p| (32768..=61000).contains(&p))
        {
            Some((32768, 61000))
        } else {
            None
        }
    } else {
        None
    };

    if let Some((q_lo, q_hi)) = quadrant_range {
        let quadrant_quota = (per_ip_budget * 40) / 100;
        let mut guard_tries = 0usize;
        while stage_b_ports.len() < quadrant_quota && guard_tries < quadrant_quota * 4 {
            guard_tries += 1;
            let p: u16 = rng.random_range(q_lo..=q_hi);
            if seen_ports.insert(p) {
                stage_b_ports.push(p);
            }
        }
    }

    let mut guard_tries = 0usize;
    while stage_b_ports.len() < per_ip_budget && guard_tries < per_ip_budget * 4 {
        guard_tries += 1;
        let p: u16 = rng.random_range(1024..=65535);
        if seen_ports.insert(p) {
            stage_b_ports.push(p);
        }
    }

    let mut stage_b_targets = Vec::with_capacity(stage_b_ports.len() * sym_ips.len().min(3));
    for &port in &stage_b_ports {
        for &ip in sym_ips.iter().take(3) {
            stage_b_targets.push(SocketAddrV4::new(ip, port));
        }
    }

    (stage_a_targets, stage_b_targets)
}

fn derive_punch_session_key(
    id_a: EndpointId,
    nonce_a: [u8; 16],
    id_b: EndpointId,
    nonce_b: [u8; 16],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"xlink-adaptive-nat-punch-v1:");
    if id_a.as_bytes() <= id_b.as_bytes() {
        hasher.update(id_a.as_bytes());
        hasher.update(&nonce_a);
        hasher.update(id_b.as_bytes());
        hasher.update(&nonce_b);
    } else {
        hasher.update(id_b.as_bytes());
        hasher.update(&nonce_b);
        hasher.update(id_a.as_bytes());
        hasher.update(&nonce_a);
    }
    *hasher.finalize().as_bytes()
}

fn encode_punch_frame(
    stage: u8,
    path_class: PunchPathClass,
    sock_idx: u16,
    echo_port: u16,
    session_key: &[u8; 32],
) -> [u8; PUNCH_FRAME_LEN] {
    let mut pkt = [0u8; PUNCH_FRAME_LEN];
    pkt[0..4].copy_from_slice(PUNCH_FRAME_MAGIC);
    pkt[4] = stage;
    pkt[5] = path_class as u8;
    pkt[6..8].copy_from_slice(&sock_idx.to_be_bytes());
    pkt[8..10].copy_from_slice(&echo_port.to_be_bytes());
    rand::rng().fill(&mut pkt[14..30]);
    let mac = blake3::keyed_hash(session_key, &pkt[0..30]);
    pkt[30..46].copy_from_slice(&mac.as_bytes()[0..16]);
    pkt
}

fn verify_and_decode_punch_frame(
    buf: &[u8],
    session_key: &[u8; 32],
) -> Option<(u8, PunchPathClass)> {
    if buf.len() != PUNCH_FRAME_LEN || &buf[0..4] != PUNCH_FRAME_MAGIC {
        return None;
    }
    let expected = blake3::keyed_hash(session_key, &buf[0..30]);
    //常量时间比较128位BLAKE3消息认证码
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= buf[30 + i] ^ expected.as_bytes()[i];
    }
    if diff != 0 {
        return None;
    }
    let stage = buf[4];
    let path_class = PunchPathClass::from_byte(buf[5]);
    Some((stage, path_class))
}

async fn resolve_stun_targets(
    bind_ip: Ipv4Addr,
    interface_name: Option<&str>,
    overrides: Option<&PunchEnvironmentOverrides>,
) -> Vec<SocketAddr> {
    if let Some(custom) = overrides.and_then(|o| o.stun_servers_override.as_ref()) {
        return custom.clone();
    }
    let if_owned = interface_name.map(ToString::to_string);
    let mut set = JoinSet::new();
    for &(host, port) in DEFAULT_STUN_SERVERS {
        let if_c = if_owned.clone();
        set.spawn(async move {
            tokio::time::timeout(
                Duration::from_millis(650),
                resolve_clean_ipv4(host, bind_ip, if_c.as_deref()),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, port)))
        });
    }
    let mut out: Vec<SocketAddr> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(sa)) = joined
            && !out.iter().any(|existing| existing.ip() == sa.ip())
        {
            out.push(sa);
        }
    }
    out
}

async fn probe_socket_stun(
    sock: &UdpSocket,
    servers: &[SocketAddr],
    timeout_dur: Duration,
) -> Vec<(SocketAddr, SocketAddr)> {
    if servers.is_empty() {
        return Vec::new();
    }
    let mut pending: HashMap<[u8; 12], SocketAddr> = HashMap::new();
    for &srv in servers {
        let mut tx_id = [0u8; 12];
        rand::rng().fill(&mut tx_id);
        let mut req = [0u8; 20];
        req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        req[2..4].copy_from_slice(&0u16.to_be_bytes());
        req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
        req[8..20].copy_from_slice(&tx_id);
        if sock.send_to(&req, srv).await.is_ok() {
            pending.insert(tx_id, srv);
        }
    }
    if pending.is_empty() {
        return Vec::new();
    }

    let mut obs = Vec::new();
    let mut buf = [0u8; 512];
    let mut deadline = tokio::time::Instant::now() + timeout_dur;
    let mut coalesced = false;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Ok(Ok((n, _src))) = tokio::time::timeout(rem, sock.recv_from(&mut buf)).await else {
            break;
        };
        if n < 20 {
            continue;
        }
        let mut rx_id = [0u8; 12];
        rx_id.copy_from_slice(&buf[8..20]);
        if let Some(&srv) = pending.get(&rx_id)
            && let Ok(mapped) = parse_stun_binding_response(&buf[..n], &rx_id)
            && !obs.iter().any(|(s, _)| *s == srv)
        {
            obs.push((srv, mapped));
            if obs.len() >= pending.len() {
                break;
            }
            if obs.len() >= 2 && !coalesced {
                coalesced = true;
                let coalesce_end = tokio::time::Instant::now() + Duration::from_millis(65);
                if coalesce_end < deadline {
                    deadline = coalesce_end;
                }
            }
        }
    }
    obs
}

async fn write_json_frame<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: serde::Serialize,
{
    let raw = serde_json::to_vec(value)?;
    let len = u32::try_from(raw.len()).map_err(|_| anyhow!("NAT punch JSON frame too large"))?;
    writer.write_u32(len).await?;
    writer.write_all(&raw).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_json_frame<R, T>(reader: &mut R) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let len = reader.read_u32().await? as usize;
    if len == 0 || len > 128 * 1024 {
        bail!("Invalid NAT punch JSON frame length {len}");
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let parsed = serde_json::from_slice(&buf)?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_addr_and_mac_frame_roundtrip() {
        let sk1 = SecretKey::from([7u8; 32]);
        let sk2 = SecretKey::from([9u8; 32]);
        let ca = encode_direct_custom_addr(sk1.public(), 42);
        let (decoded_id, decoded_gen) = decode_direct_custom_addr(&ca).unwrap();
        assert_eq!(decoded_id, sk1.public());
        assert_eq!(decoded_gen, 42);

        let k1 = derive_punch_session_key(sk1.public(), [1u8; 16], sk2.public(), [2u8; 16]);
        let k2 = derive_punch_session_key(sk2.public(), [2u8; 16], sk1.public(), [1u8; 16]);
        assert_eq!(k1, k2);

        let mut frame = encode_punch_frame(STAGE_SYN, PunchPathClass::WanIpv4, 3, 19820, &k1);
        assert_eq!(frame[0] & 0x40, 0, "must never set QUIC fixed bit");
        assert_eq!(
            verify_and_decode_punch_frame(&frame, &k2),
            Some((STAGE_SYN, PunchPathClass::WanIpv4))
        );
        frame[45] ^= 0x01;
        assert!(verify_and_decode_punch_frame(&frame, &k2).is_none());
    }

    #[test]
    fn port_ceiling_65535_wrap_and_multi_wan_schedule_coverage() {
        assert_eq!(compute_wrapped_port_stride(65533, 1026), 5);
        assert_eq!(compute_wrapped_port_stride(65534, 49154), 4);
        let wrapped = wrap_nat_candidate_ports(65538);
        assert!(wrapped.contains(&1026));
        assert!(wrapped.contains(&32770));
        assert!(wrapped.contains(&49154));

        let local = NatPunchOffer {
            protocol_version: 2,
            nat_kind: NatKind::ConeNat,
            ..Default::default()
        };
        let remote = NatPunchOffer {
            protocol_version: 2,
            nat_kind: NatKind::SymmetricNat,
            sym_public_ipv4: Some(Ipv4Addr::new(198, 51, 100, 10)),
            sym_public_ipv4s: vec![
                Ipv4Addr::new(198, 51, 100, 10),
                Ipv4Addr::new(203, 0, 113, 20),
            ],
            sym_base_port: Some(65530),
            sym_sample_ports: vec![65528, 65530],
            sym_port_stride: Some(2),
            ..Default::default()
        };
        let (stage_a, stage_b) = build_outbound_nat4_target_schedule(&local, &remote);
        assert!(
            stage_a.contains(&SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 1026)),
            "Stage A must wrap past 65535 into 1024+ floor on WAN1"
        );
        assert!(
            stage_a.contains(&SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 49154)),
            "Stage A must wrap past 65535 into 49152+ floor on WAN2"
        );
        assert!(
            stage_a.contains(&SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 1200)),
            "Stage A 280-port forward window must cover busy office +180 port jumps across wrapped WAN2"
        );
        assert!(!stage_b.is_empty());
    }
}
