use std::{
    collections::{HashMap, VecDeque},
    net::Ipv6Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant as StdInstant},
};

use bytes::{BufMut, Bytes, BytesMut};
use iroh::EndpointId;
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket as SmolTcpSocket, SocketBuffer as SmolTcpBuffer, State as SmolTcpState},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Notify, mpsc},
    task::JoinHandle,
};
use tracing::{debug, warn};

use crate::{
    ingress::{
        tun_device::{IPV6_TUN_MTU, TunPacketChannel},
        ula_dns::UlaPlan,
    },
    pool::PeerPool,
    protocol::StreamPriority,
};

const TCP_WINDOW_BYTES: usize = 256 * 1024;
const NEXT_HEADER_TCP: u8 = 6;
const NEXT_HEADER_UDP: u8 = 17;
const NEXT_HEADER_ICMPV6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowFourTuple {
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
}

struct ActiveTcpFlow {
    handle: SocketHandle,
    app_to_remote_tx: Option<mpsc::Sender<Bytes>>,
    remote_to_app_rx: mpsc::Receiver<Bytes>,
    pending_to_app: Option<(Bytes, usize)>,
    remote_eof: Arc<AtomicBool>,
    remote_aborted: Arc<AtomicBool>,
    local_close_sent: bool,
    last_activity: StdInstant,
}

///smoltcp纯L3内存包队列设备(零L2以太网帧开销)
struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

///启动纯IPv6 ULA用户态协议栈，将任意端口TCP/UDP与ICMPv6 Ping透明桥接至远端P2P节点127.0.0.1对应服务
pub fn spawn_ula_tun_engine(
    tun: TunPacketChannel,
    plan: Arc<UlaPlan>,
    pool: Arc<PeerPool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        run_ula_tun_loop(tun, plan, pool).await;
    })
}

fn smol_now(boot_epoch: StdInstant) -> SmolInstant {
    SmolInstant::from_millis(boot_epoch.elapsed().as_millis() as i64)
}

async fn run_ula_tun_loop(
    mut tun: TunPacketChannel,
    plan: Arc<UlaPlan>,
    pool: Arc<PeerPool>,
) {
    let boot_epoch = StdInstant::now();

    let mut device = VirtualIpDevice::new(tun.mtu.max(IPV6_TUN_MTU));
    let mut iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut device,
        smol_now(boot_epoch),
    );
    //允许接管/48伞形前缀及所有自定义Overlay网络组/64子网内的入站IPv6连接
    iface.set_any_ip(true);
    let local_smol_v6 = plan.local_ula;
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(local_smol_v6), 48));
        for sl in plan.network_slices.values() {
            if sl.local_ula.octets()[..6] != local_smol_v6.octets()[..6] {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(sl.local_ula), 64));
            }
        }
    });
    let _ = iface.routes_mut().add_default_ipv6_route(local_smol_v6);

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<FlowFourTuple, ActiveTcpFlow> = HashMap::new();
    let mut udp_flows: HashMap<FlowFourTuple, (mpsc::Sender<Bytes>, StdInstant)> = HashMap::new();
    let wakeup = Arc::new(Notify::new());
    let mut idle_gc = tokio::time::interval(Duration::from_secs(30));

    loop {
        //1.推进smoltcp定时器与收发缓冲区交换
        let now = smol_now(boot_epoch);
        let _ = iface.poll(now, &mut device, &mut sockets);
        pump_tcp_flows(&mut sockets, &mut tcp_flows);
        let _ = iface.poll(smol_now(boot_epoch), &mut device, &mut sockets);

        //将smoltcp生成的IPv6回包批量刷入OS虚拟网卡
        while let Some(out_pkt) = device.tx_queue.pop_front() {
            if tun.tx_to_os.send(Bytes::from(out_pkt)).await.is_err() {
                return;
            }
        }

        let next_delay = iface
            .poll_delay(smol_now(boot_epoch), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()).max(Duration::from_millis(1)))
            .unwrap_or(Duration::from_secs(5));

        tokio::select! {
            maybe_pkt = tun.rx_from_os.recv() => {
                let Some(pkt) = maybe_pkt else {
                    break;
                };
                let live_plan = pool.ula_plan();
                handle_inbound_os_ipv6_packet(
                    &pkt,
                    &live_plan,
                    &pool,
                    &tun.tx_to_os,
                    &wakeup,
                    &mut device,
                    &mut iface,
                    &mut sockets,
                    &mut tcp_flows,
                    &mut udp_flows,
                    boot_epoch,
                ).await;
            }
            _ = wakeup.notified() => {}
            _ = tokio::time::sleep(next_delay) => {}
            _ = idle_gc.tick() => {
                udp_flows.retain(|_, (tx, ts)| !tx.is_closed() && ts.elapsed() < Duration::from_secs(180));
                reap_stale_tcp_flows(&mut sockets, &mut tcp_flows);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_os_ipv6_packet(
    pkt: &[u8],
    plan: &Arc<UlaPlan>,
    pool: &Arc<PeerPool>,
    tx_to_os: &mpsc::Sender<Bytes>,
    wakeup: &Arc<Notify>,
    device: &mut VirtualIpDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowFourTuple, ActiveTcpFlow>,
    udp_flows: &mut HashMap<FlowFourTuple, (mpsc::Sender<Bytes>, StdInstant)>,
    boot_epoch: StdInstant,
) {
    let Some(parsed) = parse_ipv6_l4(pkt) else {
        return;
    };
    //严格过滤非本节点ULA前缀流量，确保零误伤外部IPv6流量
    if !plan.contains_ula_ip(parsed.dst_ip) {
        return;
    }

    match parsed.l4_proto {
        NEXT_HEADER_ICMPV6 => {
            handle_icmpv6_packet(pkt, &parsed, plan, pool, tx_to_os).await;
        }
        NEXT_HEADER_UDP => {
            handle_udp_ipv6_packet(pkt, &parsed, plan, pool, tx_to_os, udp_flows);
        }
        NEXT_HEADER_TCP => {
            if parsed.l4_offset + 20 > parsed.total_len {
                return;
            }
            let tcp = &pkt[parsed.l4_offset..parsed.total_len];
            let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            let flags = tcp[13];
            let is_initial_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;

            let tuple = FlowFourTuple {
                src_ip: parsed.src_ip,
                src_port,
                dst_ip: parsed.dst_ip,
                dst_port,
            };

            let target = resolve_ula_target(plan, parsed.dst_ip);
            if target.is_none() {
                //未知ULA主机立即回发TCP RST，防止客户端长时间阻塞等待超时
                if (flags & 0x04) == 0
                    && let Some(rst) = build_ipv6_tcp_rst(pkt, &parsed)
                {
                    let _ = tx_to_os.try_send(rst);
                }
                return;
            }

            if is_initial_syn && !tcp_flows.contains_key(&tuple) {
                let mut sock = SmolTcpSocket::new(
                    SmolTcpBuffer::new(vec![0u8; TCP_WINDOW_BYTES]),
                    SmolTcpBuffer::new(vec![0u8; TCP_WINDOW_BYTES]),
                );
                sock.set_nagle_enabled(false);
                sock.set_ack_delay(None);
                let listen_ep = (IpAddress::Ipv6(parsed.dst_ip), dst_port);
                if sock.listen(listen_ep).is_err() {
                    return;
                }
                let handle = sockets.add(sock);

                let (app_to_remote_tx, app_to_remote_rx) = mpsc::channel::<Bytes>(256);
                let (remote_to_app_tx, remote_to_app_rx) = mpsc::channel::<Bytes>(256);
                let remote_eof = Arc::new(AtomicBool::new(false));
                let remote_aborted = Arc::new(AtomicBool::new(false));

                spawn_remote_tcp_relay(
                    target.unwrap(),
                    dst_port,
                    pool.clone(),
                    app_to_remote_rx,
                    remote_to_app_tx,
                    remote_eof.clone(),
                    remote_aborted.clone(),
                    wakeup.clone(),
                );

                tcp_flows.insert(
                    tuple,
                    ActiveTcpFlow {
                        handle,
                        app_to_remote_tx: Some(app_to_remote_tx),
                        remote_to_app_rx,
                        pending_to_app: None,
                        remote_eof,
                        remote_aborted,
                        local_close_sent: false,
                        last_activity: StdInstant::now(),
                    },
                );
            }

            //关键顺序:每收到单包立即执行一次iface.poll，确保刚创建的Listen套接字立刻转入SynReceived绑定该四元组，防并发同端口SYN串流
            device.rx_queue.push_back(pkt[..parsed.total_len].to_vec());
            let _ = iface.poll(smol_now(boot_epoch), device, sockets);
        }
        _ => {}
    }
}

#[derive(Clone, Copy)]
enum UlaRouteTarget {
    LocalLoopback,
    RemotePeer(EndpointId),
}

fn resolve_ula_target(plan: &UlaPlan, dst_ip: Ipv6Addr) -> Option<UlaRouteTarget> {
    if plan.is_local_ula(dst_ip) {
        return Some(UlaRouteTarget::LocalLoopback);
    }
    plan.by_ip
        .get(&dst_ip)
        .map(|entry| UlaRouteTarget::RemotePeer(entry.peer_id))
}

#[allow(clippy::too_many_arguments)]
fn spawn_remote_tcp_relay(
    target: UlaRouteTarget,
    dst_port: u16,
    pool: Arc<PeerPool>,
    mut app_to_remote_rx: mpsc::Receiver<Bytes>,
    remote_to_app_tx: mpsc::Sender<Bytes>,
    remote_eof: Arc<AtomicBool>,
    remote_aborted: Arc<AtomicBool>,
    wakeup: Arc<Notify>,
) {
    tokio::spawn(async move {
        match target {
            UlaRouteTarget::LocalLoopback => {
                let Ok(stream) = TcpStream::connect(("127.0.0.1", dst_port)).await else {
                    remote_aborted.store(true, Ordering::SeqCst);
                    wakeup.notify_one();
                    return;
                };
                let _ = stream.set_nodelay(true);
                let (mut rd, mut wr) = stream.into_split();
                let wake_r = wakeup.clone();
                let eof_r = remote_eof.clone();
                let reader = tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        match rd.read(&mut buf).await {
                            Ok(0) => {
                                eof_r.store(true, Ordering::SeqCst);
                                wake_r.notify_one();
                                break;
                            }
                            Ok(n) => {
                                if remote_to_app_tx
                                    .send(Bytes::copy_from_slice(&buf[..n]))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                wake_r.notify_one();
                            }
                            Err(_) => {
                                eof_r.store(true, Ordering::SeqCst);
                                wake_r.notify_one();
                                break;
                            }
                        }
                    }
                });
                while let Some(chunk) = app_to_remote_rx.recv().await {
                    if wr.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = wr.shutdown().await;
                let _ = reader.await;
            }
            UlaRouteTarget::RemotePeer(peer_id) => {
                let mux = match pool.get_or_connect(peer_id).await {
                    Ok(m) => m,
                    Err(e) => {
                        debug!("ULA TCP连接对端 {} 失败: {e:#}", peer_id.fmt_short());
                        remote_aborted.store(true, Ordering::SeqCst);
                        wakeup.notify_one();
                        return;
                    }
                };
                let prio = StreamPriority::infer_for_port(dst_port);
                let tok = pool.outbound_token_for_peer(peer_id);
                let (mut send, mut recv) = match mux
                    .open_tcp_stream("127.0.0.1", dst_port, tok.as_deref(), prio)
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        debug!(
                            "ULA TCP打开远端 127.0.0.1:{dst_port} 失败(可能端口未监听): {e:#}"
                        );
                        remote_aborted.store(true, Ordering::SeqCst);
                        wakeup.notify_one();
                        return;
                    }
                };

                let wake_r = wakeup.clone();
                let eof_r = remote_eof.clone();
                let reader = tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        match recv.read(&mut buf).await {
                            Ok(Some(n)) if n > 0 => {
                                if remote_to_app_tx
                                    .send(Bytes::copy_from_slice(&buf[..n]))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                wake_r.notify_one();
                            }
                            Ok(_) => {
                                eof_r.store(true, Ordering::SeqCst);
                                wake_r.notify_one();
                                break;
                            }
                            Err(_) => {
                                eof_r.store(true, Ordering::SeqCst);
                                wake_r.notify_one();
                                break;
                            }
                        }
                    }
                });

                while let Some(chunk) = app_to_remote_rx.recv().await {
                    if send.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = send.finish();
                let _ = reader.await;
            }
        }
    });
}

fn pump_tcp_flows(
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowFourTuple, ActiveTcpFlow>,
) {
    let mut finished = Vec::new();

    for (tuple, flow) in tcp_flows.iter_mut() {
        let sock = sockets.get_mut::<SmolTcpSocket>(flow.handle);

        if flow.remote_aborted.load(Ordering::Acquire) {
            sock.abort();
            finished.push(*tuple);
            continue;
        }

        //1.从smoltcp接收本地应用写入的数据并推入远端QUIC发送通道
        if sock.can_recv()
            && let Some(ref tx) = flow.app_to_remote_tx
        {
            while sock.can_recv() {
                let mut stop_pull = false;
                let _ = sock.recv(|slice| {
                    if slice.is_empty() {
                        return (0, ());
                    }
                    match tx.try_send(Bytes::copy_from_slice(slice)) {
                        Ok(()) => {
                            flow.last_activity = StdInstant::now();
                            (slice.len(), ())
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            stop_pull = true;
                            (0, ())
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            stop_pull = true;
                            (0, ())
                        }
                    }
                });
                if stop_pull {
                    break;
                }
            }
        }

        //本地应用主动发送FIN后，关闭发往远端QUIC的写半边
        if matches!(
            sock.state(),
            SmolTcpState::CloseWait
                | SmolTcpState::LastAck
                | SmolTcpState::Closing
                | SmolTcpState::TimeWait
                | SmolTcpState::Closed
        ) {
            flow.app_to_remote_tx.take();
        }

        //2.从远端QUIC通道读取返回数据并塞入smoltcp发送窗口回传给本地应用
        while sock.can_send() {
            if flow.pending_to_app.is_none() {
                match flow.remote_to_app_rx.try_recv() {
                    Ok(chunk) if !chunk.is_empty() => {
                        flow.pending_to_app = Some((chunk, 0));
                    }
                    Ok(_) => continue,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        flow.remote_eof.store(true, Ordering::Release);
                        break;
                    }
                }
            }

            if let Some((ref chunk, ref mut offset)) = flow.pending_to_app {
                if let Ok(sent) = sock.send_slice(&chunk[*offset..]) {
                    if sent == 0 {
                        break;
                    }
                    *offset += sent;
                    flow.last_activity = StdInstant::now();
                    if *offset >= chunk.len() {
                        flow.pending_to_app = None;
                    }
                } else {
                    break;
                }
            }
        }

        //远端读完EOF且暂存缓冲已全部塞入TCP窗口后，向本地应用发送FIN
        if flow.pending_to_app.is_none()
            && flow.remote_eof.load(Ordering::Acquire)
            && !flow.local_close_sent
            && matches!(
                sock.state(),
                SmolTcpState::Established | SmolTcpState::CloseWait
            )
        {
            sock.close();
            flow.local_close_sent = true;
        }

        if matches!(sock.state(), SmolTcpState::Closed | SmolTcpState::TimeWait)
            && flow.pending_to_app.is_none()
        {
            finished.push(*tuple);
        }
    }

    for tuple in finished {
        if let Some(flow) = tcp_flows.remove(&tuple) {
            sockets.remove(flow.handle);
        }
    }
}

fn reap_stale_tcp_flows(
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowFourTuple, ActiveTcpFlow>,
) {
    let mut expired = Vec::new();
    for (tuple, flow) in tcp_flows.iter() {
        let sock = sockets.get::<SmolTcpSocket>(flow.handle);
        let dead_state = matches!(sock.state(), SmolTcpState::Closed | SmolTcpState::TimeWait);
        let half_open_expired = matches!(
            sock.state(),
            SmolTcpState::Listen | SmolTcpState::SynReceived
        ) && flow.last_activity.elapsed() > Duration::from_secs(30);
        if dead_state || half_open_expired || flow.last_activity.elapsed() > Duration::from_secs(1800) {
            expired.push(*tuple);
        }
    }
    for tuple in expired {
        if let Some(flow) = tcp_flows.remove(&tuple) {
            sockets.remove(flow.handle);
        }
    }
}

async fn handle_icmpv6_packet(
    pkt: &[u8],
    parsed: &ParsedIpv6Header,
    plan: &Arc<UlaPlan>,
    pool: &Arc<PeerPool>,
    tx_to_os: &mpsc::Sender<Bytes>,
) {
    if parsed.l4_offset + 8 > parsed.total_len {
        return;
    }
    let icmp = &pkt[parsed.l4_offset..parsed.total_len];
    let icmp_type = icmp[0];
    let icmp_code = icmp[1];
    //仅响应ICMPv6 Echo Request (type=128, code=0)
    if icmp_type != 128 || icmp_code != 0 {
        return;
    }

    let Some(target) = resolve_ula_target(plan, parsed.dst_ip) else {
        return;
    };

    let echo_tail = Bytes::copy_from_slice(&icmp[4..]);
    let reply_src = parsed.dst_ip;
    let reply_dst = parsed.src_ip;

    match target {
        UlaRouteTarget::LocalLoopback => {
            let reply = build_icmpv6_echo_reply(reply_src, reply_dst, &echo_tail);
            let _ = tx_to_os.send(reply).await;
        }
        UlaRouteTarget::RemotePeer(peer_id) => {
            //转发真实P2P QUIC Ping探测至远端节点，使系统ping6 office-mac.xlink呈现真实端到端延迟
            let pool_c = pool.clone();
            let tx_c = tx_to_os.clone();
            tokio::spawn(async move {
                let Ok(Ok(mux)) =
                    tokio::time::timeout(Duration::from_secs(4), pool_c.get_or_connect(peer_id))
                        .await
                else {
                    return;
                };
                let tok = pool_c.outbound_token_for_peer(peer_id);
                if tokio::time::timeout(Duration::from_secs(4), mux.ping(tok.as_deref()))
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    let reply = build_icmpv6_echo_reply(reply_src, reply_dst, &echo_tail);
                    let _ = tx_c.send(reply).await;
                }
            });
        }
    }
}

fn handle_udp_ipv6_packet(
    pkt: &[u8],
    parsed: &ParsedIpv6Header,
    plan: &Arc<UlaPlan>,
    pool: &Arc<PeerPool>,
    tx_to_os: &mpsc::Sender<Bytes>,
    udp_flows: &mut HashMap<FlowFourTuple, (mpsc::Sender<Bytes>, StdInstant)>,
) {
    if parsed.l4_offset + 8 > parsed.total_len {
        return;
    }
    let udp = &pkt[parsed.l4_offset..parsed.total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || parsed.l4_offset + udp_len > parsed.total_len {
        return;
    }
    let payload = Bytes::copy_from_slice(&udp[8..udp_len]);

    let Some(UlaRouteTarget::RemotePeer(peer_id)) = resolve_ula_target(plan, parsed.dst_ip) else {
        return;
    };

    let tuple = FlowFourTuple {
        src_ip: parsed.src_ip,
        src_port,
        dst_ip: parsed.dst_ip,
        dst_port,
    };

    if let Some((tx, ts)) = udp_flows.get_mut(&tuple) {
        *ts = StdInstant::now();
        if tx.try_send(payload.clone()).is_ok() {
            return;
        }
    }

    let (tx, mut rx) = mpsc::channel::<Bytes>(1024);
    let _ = tx.try_send(payload);
    udp_flows.insert(tuple, (tx, StdInstant::now()));

    let pool_c = pool.clone();
    let tx_os = tx_to_os.clone();
    tokio::spawn(async move {
        let mux = match pool_c.get_or_connect(peer_id).await {
            Ok(m) => m,
            Err(e) => {
                warn!("ULA UDP连接对端 {} 失败: {e:#}", peer_id.fmt_short());
                return;
            }
        };
        let tok = pool_c.outbound_token_for_peer(peer_id);
        let mut session = match mux
            .open_udp_datagram_session("127.0.0.1", dst_port, tok.as_deref())
            .await
        {
            Ok(s) => s,
            Err(e) => {
                debug!("ULA UDP打开远端 127.0.0.1:{dst_port} 失败: {e:#}");
                return;
            }
        };

        let mut last_active = StdInstant::now();
        let mut idle_tick = tokio::time::interval(Duration::from_secs(30));

        loop {
            tokio::select! {
                Some(out_payload) = rx.recv() => {
                    last_active = StdInstant::now();
                    if session.send_packet(&out_payload).is_err() {
                        break;
                    }
                }
                Some(in_payload) = session.rx.recv() => {
                    last_active = StdInstant::now();
                    let reply_pkt = build_ipv6_udp_packet(
                        tuple.dst_ip,
                        tuple.dst_port,
                        tuple.src_ip,
                        tuple.src_port,
                        &in_payload,
                    );
                    if tx_os.send(reply_pkt).await.is_err() {
                        break;
                    }
                }
                _ = idle_tick.tick() => {
                    if last_active.elapsed() > Duration::from_secs(180) {
                        break;
                    }
                }
            }
        }
    });
}

struct ParsedIpv6Header {
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    l4_proto: u8,
    l4_offset: usize,
    total_len: usize,
}

fn parse_ipv6_l4(pkt: &[u8]) -> Option<ParsedIpv6Header> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let total_len = (40 + payload_len).min(pkt.len());
    if total_len < 40 {
        return None;
    }

    let mut src_oct = [0u8; 16];
    let mut dst_oct = [0u8; 16];
    src_oct.copy_from_slice(&pkt[8..24]);
    dst_oct.copy_from_slice(&pkt[24..40]);

    let mut next_hdr = pkt[6];
    let mut offset = 40usize;
    //跳过常见IPv6逐跳/目的选项/路由扩展头定位真实传输层头
    for _ in 0..6 {
        if matches!(next_hdr, 0 | 43 | 60) {
            if offset + 2 > total_len {
                return None;
            }
            let ext_next = pkt[offset];
            let ext_len = (pkt[offset + 1] as usize + 1) * 8;
            if offset + ext_len > total_len {
                return None;
            }
            next_hdr = ext_next;
            offset += ext_len;
        } else {
            break;
        }
    }

    Some(ParsedIpv6Header {
        src_ip: Ipv6Addr::from(src_oct),
        dst_ip: Ipv6Addr::from(dst_oct),
        l4_proto: next_hdr,
        l4_offset: offset,
        total_len,
    })
}

///构建合法RFC 4443 ICMPv6 Echo Reply(type=129)报文
pub fn build_icmpv6_echo_reply(src_ip: Ipv6Addr, dst_ip: Ipv6Addr, echo_id_seq_data: &[u8]) -> Bytes {
    let icmp_len = 4 + echo_id_seq_data.len();
    let mut buf = BytesMut::with_capacity(40 + icmp_len);
    buf.put_u32(0x6000_0000); //IPv6 Version=6
    buf.put_u16(icmp_len as u16);
    buf.put_u8(NEXT_HEADER_ICMPV6);
    buf.put_u8(64); //Hop Limit
    buf.put_slice(&src_ip.octets());
    buf.put_slice(&dst_ip.octets());

    let icmp_start = buf.len();
    buf.put_u8(129); //Echo Reply
    buf.put_u8(0);
    buf.put_u16(0); //Checksum placeholder
    buf.put_slice(echo_id_seq_data);

    let csum = compute_ipv6_upper_checksum(src_ip, dst_ip, NEXT_HEADER_ICMPV6, &buf[icmp_start..]);
    buf[icmp_start + 2..icmp_start + 4].copy_from_slice(&csum.to_be_bytes());
    buf.freeze()
}

///构建合法RFC 2460 IPv6 + UDP返回报文(IPv6强制校验和非零)
pub fn build_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Bytes {
    let udp_len = 8 + payload.len();
    let mut buf = BytesMut::with_capacity(40 + udp_len);
    buf.put_u32(0x6000_0000);
    buf.put_u16(udp_len as u16);
    buf.put_u8(NEXT_HEADER_UDP);
    buf.put_u8(64);
    buf.put_slice(&src_ip.octets());
    buf.put_slice(&dst_ip.octets());

    let udp_start = buf.len();
    buf.put_u16(src_port);
    buf.put_u16(dst_port);
    buf.put_u16(udp_len as u16);
    buf.put_u16(0);
    buf.put_slice(payload);

    let mut csum = compute_ipv6_upper_checksum(src_ip, dst_ip, NEXT_HEADER_UDP, &buf[udp_start..]);
    if csum == 0 {
        csum = 0xffff;
    }
    buf[udp_start + 6..udp_start + 8].copy_from_slice(&csum.to_be_bytes());
    buf.freeze()
}

fn build_ipv6_tcp_rst(pkt: &[u8], parsed: &ParsedIpv6Header) -> Option<Bytes> {
    if parsed.l4_offset + 20 > parsed.total_len {
        return None;
    }
    let tcp = &pkt[parsed.l4_offset..parsed.total_len];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];

    let (rst_seq, rst_ack, rst_flags) = if (flags & 0x10) != 0 {
        (ack, 0u32, 0x04u8) //RST
    } else {
        (0u32, seq.wrapping_add(1), 0x14u8) //RST+ACK
    };

    let mut buf = BytesMut::with_capacity(60);
    buf.put_u32(0x6000_0000);
    buf.put_u16(20);
    buf.put_u8(NEXT_HEADER_TCP);
    buf.put_u8(64);
    buf.put_slice(&parsed.dst_ip.octets());
    buf.put_slice(&parsed.src_ip.octets());

    let tcp_start = buf.len();
    buf.put_u16(dst_port);
    buf.put_u16(src_port);
    buf.put_u32(rst_seq);
    buf.put_u32(rst_ack);
    buf.put_u8(0x50); //Data offset = 5 (20 bytes)
    buf.put_u8(rst_flags);
    buf.put_u16(0);
    buf.put_u16(0); //Checksum placeholder
    buf.put_u16(0);

    let csum = compute_ipv6_upper_checksum(
        parsed.dst_ip,
        parsed.src_ip,
        NEXT_HEADER_TCP,
        &buf[tcp_start..],
    );
    buf[tcp_start + 16..tcp_start + 18].copy_from_slice(&csum.to_be_bytes());
    Some(buf.freeze())
}

pub fn compute_ipv6_upper_checksum(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    next_header: u8,
    l4_bytes: &[u8],
) -> u16 {
    let mut sum: u32 = 0;

    for chunk in src_ip.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst_ip.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }

    let len = l4_bytes.len() as u32;
    sum += (len >> 16) + (len & 0xffff);
    sum += next_header as u32;

    let mut chunks = l4_bytes.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let &[rem] = chunks.remainder() {
        sum += (rem as u32) << 8;
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
