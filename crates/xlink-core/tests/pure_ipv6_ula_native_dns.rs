use std::{
    collections::{BTreeMap, VecDeque},
    net::{Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant as StdInstant},
};

use bytes::{BufMut, Bytes, BytesMut};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket as SmolTcpSocket, SocketBuffer as SmolTcpBuffer, State as SmolTcpState},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
use xlink_core::{
    XlinkRuntime,
    config::{PeerConfig, RelayStrategy, XlinkConfig},
    ingress::{
        tun_device::{IPV6_TUN_MTU, TunPacketChannel},
        ula_dns::{UlaPlan, spawn_ula_dns_server},
        ula_tun::{
            build_ipv6_udp_packet, compute_ipv6_upper_checksum, spawn_ula_tun_engine,
        },
    },
};

struct ClientSimDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct SimRx(Vec<u8>);
impl RxToken for SimRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct SimTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for SimTx<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for ClientSimDevice {
    type RxToken<'a> = SimRx;
    type TxToken<'a> = SimTx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        Some((SimRx(self.rx.pop_front()?), SimTx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(SimTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = IPV6_TUN_MTU;
        c
    }
}

fn make_loopback_cfg(name: &str, key_path: std::path::PathBuf) -> XlinkConfig {
    let mut cfg = XlinkConfig::default();
    cfg.node.name = Some(name.to_string());
    cfg.node.key_file = Some(key_path);
    cfg.node.bind_port = 0;
    cfg.node.loopback_only = true;
    cfg.node.enable_dht = false;
    cfg.node.enable_pkarr_https = false;
    cfg.node.auto_connect = false;
    cfg.node.relay_mode = RelayStrategy::Disabled;
    cfg.security.token = Some("ula-e2e-shared-secret".to_string());
    cfg
}

fn encode_raw_dns_query(id: u16, qname: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn build_icmpv6_echo_request(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Bytes {
    let icmp_len = 8 + payload.len();
    let mut buf = BytesMut::with_capacity(40 + icmp_len);
    buf.put_u32(0x6000_0000);
    buf.put_u16(icmp_len as u16);
    buf.put_u8(58);
    buf.put_u8(64);
    buf.put_slice(&src.octets());
    buf.put_slice(&dst.octets());

    let start = buf.len();
    buf.put_u8(128); //Echo Request
    buf.put_u8(0);
    buf.put_u16(0);
    buf.put_u16(ident);
    buf.put_u16(seq);
    buf.put_slice(payload);

    let csum = compute_ipv6_upper_checksum(src, dst, 58, &buf[start..]);
    buf[start + 2..start + 4].copy_from_slice(&csum.to_be_bytes());
    buf.freeze()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pure_ipv6_ula_dns_icmpv6_udp_and_concurrent_tcp_to_remote_ipv4_services() {
    let tmp_dir = std::env::temp_dir().join(format!("xlink-ula-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    //1.在远端节点(模拟office-mac)启动仅监听IPv4 127.0.0.1的HTTP与UDP服务
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut req = [0u8; 1024];
                let n = s.read(&mut req).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req[..n]);
                let tag = if req_str.contains("/two") { "resp-two" } else { "resp-one" };
                let body = format!("ula-to-ipv4-ok:{tag}");
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });

    let udp_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_server.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_server.recv_from(&mut buf).await {
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_server.send_to(&reply, peer).await;
        }
    });

    //2.启动office-mac与home-client双端P2P QUIC运行时
    let office_cfg = make_loopback_cfg("office-mac", tmp_dir.join("office.key"));
    let office_rt = XlinkRuntime::start(office_cfg).await.unwrap();
    let office_status = office_rt.status().await;

    let mut client_cfg = make_loopback_cfg("home-client", tmp_dir.join("client.key"));
    client_cfg.peers.insert(
        "office-mac".to_string(),
        PeerConfig {
            ticket: Some(office_status.ticket.clone()),
            ..Default::default()
        },
    );
    let client_rt = XlinkRuntime::start(client_cfg).await.unwrap();

    let mut resolved_peers = BTreeMap::new();
    resolved_peers.insert(
        "office-mac".to_string(),
        client_rt.config().peers["office-mac"]
            .to_endpoint_addr()
            .unwrap(),
    );

    let plan = Arc::new(
        UlaPlan::build(
            client_rt.pool.endpoint().id(),
            "home-client",
            None,
            &resolved_peers,
        )
        .unwrap(),
    );
    let office_ula = plan.by_alias["office-mac"].ula_ip;
    let client_ula = plan.local_ula;

    //3.实测本地.xlink双栈(UDP + TCP)Split-DNS服务器
    let (dns_addr, dns_tasks) =
        spawn_ula_dns_server("127.0.0.1:0".parse::<SocketAddr>().unwrap(), plan.clone())
            .await
            .unwrap();

    //UDP查AAAA -> 返回office_ula
    let udp_cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q_aaaa = encode_raw_dns_query(0x1111, "office-mac.xlink", 28);
    udp_cli.send_to(&q_aaaa, dns_addr).await.unwrap();
    let mut dns_resp = [0u8; 512];
    let (rn, _) = tokio::time::timeout(Duration::from_secs(2), udp_cli.recv_from(&mut dns_resp))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dns_resp[3] & 0x0f, 0);
    assert_eq!(&dns_resp[rn - 16..rn], &office_ula.octets());

    //TCP查IPv4 A(qtype=1) -> 必须返回NOERROR且ANCOUNT=0(NODATA，零IPv4分配且不报错NXDOMAIN)
    let mut tcp_dns = TcpStream::connect(dns_addr).await.unwrap();
    let q_a = encode_raw_dns_query(0x2222, "office-mac.xlink", 1);
    tcp_dns
        .write_all(&(q_a.len() as u16).to_be_bytes())
        .await
        .unwrap();
    tcp_dns.write_all(&q_a).await.unwrap();
    let mut rlen_b = [0u8; 2];
    tcp_dns.read_exact(&mut rlen_b).await.unwrap();
    let mut tcp_dns_body = vec![0u8; u16::from_be_bytes(rlen_b) as usize];
    tcp_dns.read_exact(&mut tcp_dns_body).await.unwrap();
    assert_eq!(tcp_dns_body[3] & 0x0f, 0);
    assert_eq!(u16::from_be_bytes([tcp_dns_body[6], tcp_dns_body[7]]), 0);

    //4.启动纯IPv6 ULA用户态虚拟网卡桥接引擎
    let (tun_chan, mut os_ep) = TunPacketChannel::in_memory_pair(IPV6_TUN_MTU);
    let tun_task = spawn_ula_tun_engine(tun_chan, plan.clone(), client_rt.pool.clone());

    //4A.实测ICMPv6 Echo(模拟ping6 office-mac.xlink穿透QUIC隧道测真实延迟)
    let ping_pkt = build_icmpv6_echo_request(client_ula, office_ula, 0xcafe, 7, b"xlink-ula-ping");
    os_ep.tx_into_tun.send(ping_pkt).await.unwrap();
    let pong_pkt = tokio::time::timeout(Duration::from_secs(5), os_ep.rx_from_tun.recv())
        .await
        .expect("ICMPv6 Echo Reply timeout")
        .unwrap();
    assert_eq!(pong_pkt[6], 58); //Next Header = ICMPv6
    assert_eq!(&pong_pkt[8..24], &office_ula.octets());
    assert_eq!(&pong_pkt[24..40], &client_ula.octets());
    assert_eq!(pong_pkt[40], 129); //Echo Reply
    assert_eq!(
        compute_ipv6_upper_checksum(office_ula, client_ula, 58, &pong_pkt[40..]),
        0,
        "ICMPv6 checksum must validate to 0"
    );
    assert_eq!(&pong_pkt[44..48], &[0xca, 0xfe, 0x00, 0x07]);
    assert_eq!(&pong_pkt[48..], b"xlink-ula-ping");

    //4B.实测IPv6 UDP直连远端IPv4 127.0.0.1 UDP服务
    let udp_pkt = build_ipv6_udp_packet(client_ula, 53000, office_ula, udp_port, b"hello-udp");
    os_ep.tx_into_tun.send(udp_pkt).await.unwrap();
    let udp_back = tokio::time::timeout(Duration::from_secs(5), os_ep.rx_from_tun.recv())
        .await
        .expect("UDP over ULA reply timeout")
        .unwrap();
    assert_eq!(udp_back[6], 17);
    assert_eq!(
        u16::from_be_bytes([udp_back[40], udp_back[41]]),
        udp_port
    );
    assert_eq!(u16::from_be_bytes([udp_back[42], udp_back[43]]), 53000);
    assert_eq!(
        compute_ipv6_upper_checksum(office_ula, client_ula, 17, &udp_back[40..]),
        0,
        "IPv6 UDP checksum must validate to 0"
    );
    assert_eq!(&udp_back[48..], b"echo:hello-udp");

    //4C.实测双并发IPv6 TCP连接同端口(模拟浏览器并发请求http://office-mac.xlink:<port>)直达远端IPv4 HTTP服务
    let epoch = StdInstant::now();
    let now_fn = || SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
    let mut cli_dev = ClientSimDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut cli_iface =
        Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut cli_dev, now_fn());
    cli_iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(client_ula), 64));
    });
    let _ = cli_iface.routes_mut().add_default_ipv6_route(office_ula);

    let mut cli_sockets = SocketSet::new(vec![]);
    let s1 = SmolTcpSocket::new(
        SmolTcpBuffer::new(vec![0u8; 65536]),
        SmolTcpBuffer::new(vec![0u8; 65536]),
    );
    let s2 = SmolTcpSocket::new(
        SmolTcpBuffer::new(vec![0u8; 65536]),
        SmolTcpBuffer::new(vec![0u8; 65536]),
    );
    let h1 = cli_sockets.add(s1);
    let h2 = cli_sockets.add(s2);

    {
        let cx = cli_iface.context();
        cli_sockets
            .get_mut::<SmolTcpSocket>(h1)
            .connect(
                cx,
                (IpAddress::Ipv6(office_ula), http_port),
                (IpAddress::Ipv6(client_ula), 51001),
            )
            .unwrap();
    }
    {
        let cx = cli_iface.context();
        cli_sockets
            .get_mut::<SmolTcpSocket>(h2)
            .connect(
                cx,
                (IpAddress::Ipv6(office_ula), http_port),
                (IpAddress::Ipv6(client_ula), 51002),
            )
            .unwrap();
    }

    let mut sent1 = false;
    let mut sent2 = false;
    let mut recv1 = Vec::new();
    let mut recv2 = Vec::new();
    let deadline = StdInstant::now() + Duration::from_secs(6);

    while StdInstant::now() < deadline {
        let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);

        {
            let sock1 = cli_sockets.get_mut::<SmolTcpSocket>(h1);
            if !sent1 && sock1.can_send() {
                sock1
                    .send_slice(b"GET /one HTTP/1.1\r\nHost: office-mac.xlink\r\n\r\n")
                    .unwrap();
                sent1 = true;
            }
            while sock1.can_recv() {
                let _ = sock1.recv(|b| {
                    recv1.extend_from_slice(b);
                    (b.len(), ())
                });
            }
        }
        {
            let sock2 = cli_sockets.get_mut::<SmolTcpSocket>(h2);
            if !sent2 && sock2.can_send() {
                sock2
                    .send_slice(b"GET /two HTTP/1.1\r\nHost: office-mac.xlink\r\n\r\n")
                    .unwrap();
                sent2 = true;
            }
            while sock2.can_recv() {
                let _ = sock2.recv(|b| {
                    recv2.extend_from_slice(b);
                    (b.len(), ())
                });
            }
        }

        let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
        while let Some(out) = cli_dev.tx.pop_front() {
            os_ep.tx_into_tun.send(Bytes::from(out)).await.unwrap();
        }

        let r1_done = String::from_utf8_lossy(&recv1).contains("ula-to-ipv4-ok:resp-one");
        let r2_done = String::from_utf8_lossy(&recv2).contains("ula-to-ipv4-ok:resp-two");
        if r1_done && r2_done {
            break;
        }

        if let Ok(Some(back)) =
            tokio::time::timeout(Duration::from_millis(20), os_ep.rx_from_tun.recv()).await
        {
            cli_dev.rx.push_back(back.to_vec());
            while let Ok(more) = os_ep.rx_from_tun.try_recv() {
                cli_dev.rx.push_back(more.to_vec());
            }
        }
    }

    let body1 = String::from_utf8_lossy(&recv1);
    let body2 = String::from_utf8_lossy(&recv2);
    assert!(
        body1.contains("ula-to-ipv4-ok:resp-one"),
        "Conn 1 response mismatch: {body1}"
    );
    assert!(
        body2.contains("ula-to-ipv4-ok:resp-two"),
        "Conn 2 response mismatch: {body2}"
    );

    //4D.实测访问未分配ULA地址时立即收到TCP RST，不产生僵死半开连接
    let mut unmapped_oct = client_ula.octets();
    unmapped_oct[15] = 0xfe;
    let unmapped_ula = Ipv6Addr::from(unmapped_oct);
    let s3 = SmolTcpSocket::new(
        SmolTcpBuffer::new(vec![0u8; 16384]),
        SmolTcpBuffer::new(vec![0u8; 16384]),
    );
    let h3 = cli_sockets.add(s3);
    {
        let cx = cli_iface.context();
        cli_sockets
            .get_mut::<SmolTcpSocket>(h3)
            .connect(
                cx,
                (IpAddress::Ipv6(unmapped_ula), 8080),
                (IpAddress::Ipv6(client_ula), 51099),
            )
            .unwrap();
    }
    let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
    while let Some(out) = cli_dev.tx.pop_front() {
        os_ep.tx_into_tun.send(Bytes::from(out)).await.unwrap();
    }
    let rst_pkt = tokio::time::timeout(Duration::from_secs(2), os_ep.rx_from_tun.recv())
        .await
        .expect("Expected immediate TCP RST for unmapped ULA")
        .unwrap();
    cli_dev.rx.push_back(rst_pkt.to_vec());
    let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
    assert_eq!(
        cli_sockets.get::<SmolTcpSocket>(h3).state(),
        SmolTcpState::Closed
    );

    //5.清理测试资源
    tun_task.abort();
    for t in dns_tasks {
        t.abort();
    }
    client_rt.shutdown().await;
    office_rt.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlay_network_group_mesh_sync_resolves_inbound_names_and_discovers_transitive_peers() {
    use xlink_core::config::OverlayNetworkConfig;

    let tmp_dir = std::env::temp_dir().join(format!("xlink-meshsync-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    //1.启动星型引导中心节点hub-office，配置独立PSK的Overlay网络组corp-rd
    let mut hub_cfg = make_loopback_cfg("hub-office", tmp_dir.join("hub.key"));
    hub_cfg.security.token = Some("global-fallback-token".to_string());
    hub_cfg.networks.insert(
        "corp-rd".to_string(),
        OverlayNetworkConfig {
            name: "研发Overlay组".to_string(),
            ula_subnet: Some("fd66:7788:99aa:bbcc::/64".to_string()),
            token: Some("corp-rd-exclusive-psk".to_string()),
            enabled: true,
            ..Default::default()
        },
    );
    let hub_rt = XlinkRuntime::start(hub_cfg).await.unwrap();
    let hub_st = hub_rt.status().await;
    let hub_id: iroh::EndpointId = hub_st.node_id.parse().unwrap();

    //2.启动成员节点macbook-a与windows-c，仅单向配置hub-office在同一Overlay网络组corp-rd内
    let mut a_cfg = make_loopback_cfg("macbook-a", tmp_dir.join("a.key"));
    a_cfg.security.token = None;
    a_cfg.networks.insert(
        "corp-rd".to_string(),
        OverlayNetworkConfig {
            name: "研发Overlay组".to_string(),
            ula_subnet: Some("fd66:7788:99aa:bbcc::/64".to_string()),
            token: Some("corp-rd-exclusive-psk".to_string()),
            enabled: true,
            ..Default::default()
        },
    );
    a_cfg.peers.insert(
        "hub-office".to_string(),
        PeerConfig {
            ticket: Some(hub_st.ticket.clone()),
            network: Some("corp-rd".to_string()),
            ..Default::default()
        },
    );
    let a_rt = XlinkRuntime::start(a_cfg).await.unwrap();

    let mut c_cfg = make_loopback_cfg("windows-c", tmp_dir.join("c.key"));
    c_cfg.security.token = None;
    c_cfg.networks.insert(
        "corp-rd".to_string(),
        OverlayNetworkConfig {
            name: "研发Overlay组".to_string(),
            ula_subnet: Some("fd66:7788:99aa:bbcc::/64".to_string()),
            token: Some("corp-rd-exclusive-psk".to_string()),
            enabled: true,
            ..Default::default()
        },
    );
    c_cfg.peers.insert(
        "hub-office".to_string(),
        PeerConfig {
            ticket: Some(hub_st.ticket.clone()),
            network: Some("corp-rd".to_string()),
            ..Default::default()
        },
    );
    let c_rt = XlinkRuntime::start(c_cfg).await.unwrap();

    //3.macbook-a先连入hub-office并完成组级PSK鉴权与MeshSync
    a_rt.pool.get_or_connect(hub_id).await.unwrap();
    a_rt.pool.sync_all_connected_peers().await;

    //4.windows-c随后连入hub-office；hub-office应实时将windows-c反向推送给已在线的macbook-a
    c_rt.pool.get_or_connect(hub_id).await.unwrap();
    c_rt.pool.sync_all_connected_peers().await;

    //等待异步fanout_mesh_update_to_group在回环QUIC流上收敛
    let deadline = StdInstant::now() + Duration::from_secs(3);
    loop {
        let a_status = a_rt.status().await;
        let a_rd = a_status
            .overlay_networks
            .iter()
            .find(|n| n.id == "corp-rd")
            .unwrap();
        let has_c = a_rd
            .members
            .iter()
            .any(|m| m.alias == "windows-c" && m.role == "discovered");
        if has_c || StdInstant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    //5.断言hub-office侧将两条入站连接都还原为真实node_name且归属到corp-rd网络组(而非inbound-xxxx)
    let hub_after = hub_rt.status().await;
    let hub_rd = hub_after
        .overlay_networks
        .iter()
        .find(|n| n.id == "corp-rd")
        .expect("corp-rd on hub");
    assert_eq!(hub_rd.auth_mode, "group_psk");
    assert_eq!(hub_rd.online_peers, 2);
    assert!(
        hub_rd
            .members
            .iter()
            .any(|m| m.alias == "macbook-a" && m.role == "inbound" && m.connected)
    );
    assert!(
        hub_rd
            .members
            .iter()
            .any(|m| m.alias == "windows-c" && m.role == "inbound" && m.connected)
    );

    //6.断言windows-c与macbook-a均在corp-rd拓扑中自动发现对方(role=discovered, via_peer=hub-office, 附带可一键纳管的xlk1凭证)
    let c_after = c_rt.status().await;
    let c_rd = c_after
        .overlay_networks
        .iter()
        .find(|n| n.id == "corp-rd")
        .unwrap();
    let disc_a = c_rd
        .members
        .iter()
        .find(|m| m.alias == "macbook-a")
        .expect("windows-c should discover macbook-a via hub-office");
    assert_eq!(disc_a.role, "discovered");
    assert_eq!(disc_a.via_peer.as_deref(), Some("hub-office"));
    assert!(disc_a.ticket.as_deref().unwrap_or("").starts_with("xlk1:"));

    let a_after = a_rt.status().await;
    assert!(
        a_after
            .overlay_networks
            .iter()
            .all(|n| n.auth_mode != "open"),
        "No overlay network may ever enter open keyless mode"
    );
    let a_rd = a_after
        .overlay_networks
        .iter()
        .find(|n| n.id == "corp-rd")
        .unwrap();
    let disc_c = a_rd
        .members
        .iter()
        .find(|m| m.alias == "windows-c")
        .expect("macbook-a should immediately receive fanout discovery of windows-c");
    assert_eq!(disc_c.role, "discovered");
    assert_eq!(disc_c.via_peer.as_deref(), Some("hub-office"));
    assert!(disc_c.ticket.as_deref().unwrap_or("").starts_with("xlk1:"));

    //7.验证零信任鉴权加固:即使macbook-a的全局security.token留空，任何无密钥/空口令攻击者也绝不能回退混入default网络组
    let mut rogue_cfg = make_loopback_cfg("rogue-open-prober", tmp_dir.join("rogue.key"));
    rogue_cfg.security.token = None;
    let rogue_rt = XlinkRuntime::start(rogue_cfg).await.unwrap();
    let a_id = rogue_rt
        .pool
        .resolve_or_register_peer(&a_after.ticket)
        .unwrap();
    let rogue_mux = rogue_rt.pool.get_or_connect(a_id).await.unwrap();
    let empty_err = rogue_mux
        .ping(None)
        .await
        .expect_err("Empty-token probe against group-PSK node must fail");
    assert!(
        empty_err.to_string().contains("Invalid security token proof")
            || empty_err.to_string().contains("AuthFailed"),
        "Expected invalid token proof rejection for empty token, got: {empty_err:#}"
    );
    rogue_rt.shutdown().await;

    c_rt.shutdown().await;
    a_rt.shutdown().await;
    hub_rt.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
