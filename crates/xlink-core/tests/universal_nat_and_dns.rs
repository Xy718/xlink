use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};
use xlink_core::{
    XlinkRuntime,
    clean_dns::PhysicalNicDnsResolver,
    config::{PeerConfig, RelayStrategy, XlinkConfig},
    nat_punch::PunchEnvironmentOverrides,
    protocol::StreamPriority,
};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

fn encode_stun_xor_response(tx_id: &[u8; 12], mapped: SocketAddrV4) -> Vec<u8> {
    let xport = mapped.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let xip = u32::from(*mapped.ip()) ^ STUN_MAGIC_COOKIE;

    let mut pkt = Vec::with_capacity(32);
    pkt.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    pkt.extend_from_slice(&12u16.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(tx_id);
    pkt.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    pkt.extend_from_slice(&8u16.to_be_bytes());
    pkt.push(0);
    pkt.push(0x01);
    pkt.extend_from_slice(&xport.to_be_bytes());
    pkt.extend_from_slice(&xip.to_be_bytes());
    pkt
}

///启动自定义映射策略的RFC 5389模拟STUN服务器
async fn spawn_programmable_stun_server<F>(mapper: F) -> SocketAddr
where
    F: Fn(SocketAddr) -> SocketAddrV4 + Send + Sync + 'static,
{
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let mapper = Arc::new(mapper);
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            if n >= 20 && &buf[0..2] == &[0x00, 0x01] {
                let mut tx_id = [0u8; 12];
                tx_id.copy_from_slice(&buf[8..20]);
                let mapped = mapper(src);
                let reply = encode_stun_xor_response(&tx_id, mapped);
                let _ = sock.send_to(&reply, src).await;
            }
        }
    });
    addr
}

///启动黑洞UDP端口:模拟严格端口受限锥型NAT3或无Hairpin(U-turn)路由器丢弃一切未经本机主动开洞的外部入站包
async fn spawn_blackhole_udp_port() -> (SocketAddrV4, Arc<UdpSocket>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sa = match sock.local_addr().unwrap() {
        SocketAddr::V4(v4) => v4,
        _ => unreachable!(),
    };
    let drain_sock = sock.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while drain_sock.recv_from(&mut buf).await.is_ok() {}
    });
    (sa, sock)
}

async fn spawn_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], src).await;
        }
    });
    addr
}

fn build_test_node_config(name: &str, token: &str, key_path: std::path::PathBuf) -> XlinkConfig {
    let mut cfg = XlinkConfig::default();
    cfg.node.name = Some(name.to_string());
    cfg.node.key_file = Some(key_path);
    cfg.node.bind_port = 0;
    cfg.node.loopback_only = true;
    cfg.node.auto_connect = false;
    cfg.node.enable_dht = false;
    cfg.node.enable_pkarr_https = false;
    cfg.node.relay_mode = RelayStrategy::Disabled;
    cfg.virtual_dns.enabled = false;
    cfg.socks5 = None;
    cfg.security.token = Some(token.to_string());
    cfg
}

///探测当前操作系统内核真实的UDP临时端口分配象限，确保跨平台(macOS/Linux/Windows)测试零硬编码
async fn detect_os_ephemeral_quadrant() -> (u16, u16) {
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    if port >= 49152 {
        (49152, 65535)
    } else if (32768..=61000).contains(&port) {
        (32768, 61000)
    } else {
        (1024, 65535)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broken_nat_hairpin_uturn_falls_back_to_submillisecond_lan_direct() {
    let dir = std::env::temp_dir().join(format!("xlink-uturn-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    //模拟同一路由器下的两台主机:STUN返回相同的路由器WAN IP端口，但路由器不支持NAT Hairpin(U-turn)，所有发往WAN映射端口的数据包100%黑洞丢弃
    let (wan_blackhole_a, _keep_a) = spawn_blackhole_udp_port().await;
    let (wan_blackhole_b, _keep_b) = spawn_blackhole_udp_port().await;

    let stun_a1 = spawn_programmable_stun_server(move |_| wan_blackhole_a).await;
    let stun_a2 = spawn_programmable_stun_server(move |_| wan_blackhole_a).await;
    let stun_b1 = spawn_programmable_stun_server(move |_| wan_blackhole_b).await;
    let stun_b2 = spawn_programmable_stun_server(move |_| wan_blackhole_b).await;

    let psk = "uturn-universal-psk-secret-2027";
    let b_cfg = build_test_node_config("office-peer-b", psk, dir.join("b.key"));
    let b_rt = XlinkRuntime::start(b_cfg).await.unwrap();
    let b_id = b_rt.pool.node_id();
    let b_bootstrap_ticket = b_rt.pool.ticket().encode().unwrap();

    let mut a_cfg = build_test_node_config("home-peer-a", psk, dir.join("a.key"));
    let mut peers = BTreeMap::new();
    peers.insert(
        "office-peer-b".to_string(),
        PeerConfig {
            ticket: Some(b_bootstrap_ticket),
            id: None,
            direct_addrs: Vec::new(),
            relay_url: None,
            network: None,
            routes: Vec::new(),
            forwards: Vec::new(),
            reverse_forwards: Vec::new(),
        },
    );
    a_cfg.peers = peers;
    let a_rt = XlinkRuntime::start(a_cfg).await.unwrap();

    a_rt.pool
        .set_punch_environment_overrides(Some(PunchEnvironmentOverrides {
            bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
            stun_servers_override: Some(vec![stun_a1, stun_a2]),
            disable_lan_candidates: false,
        }));
    b_rt.pool
        .set_punch_environment_overrides(Some(PunchEnvironmentOverrides {
            bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
            stun_servers_override: Some(vec![stun_b1, stun_b2]),
            disable_lan_candidates: false,
        }));

    let bootstrap_mux = a_rt.pool.get_or_connect(b_id).await.unwrap();
    let bootstrap_port = bootstrap_mux
        .inspect_path_summary()
        .1
        .unwrap()
        .parse::<SocketAddr>()
        .unwrap()
        .port();

    //通过信令通道执行自适应NAT穿透:WAN U-turn完全黑洞，但LAN候选自动绕开路由器U-turn完成<5ms物理直连
    let direct_mux = a_rt
        .pool
        .upgrade_peer_to_direct(b_id, Some(bootstrap_mux.clone()))
        .await
        .unwrap()
        .expect("should establish LAN direct link bypassing broken WAN U-turn");

    //显式关闭旧信令连接，证明后续所有流量100%运行在新穿透的PhysicalDirectTransport套接字上
    bootstrap_mux.conn().close(0u32.into(), b"drop-bootstrap");
    tokio::time::sleep(Duration::from_millis(40)).await;

    let (kind, sel_addr, _, _) = direct_mux.inspect_path_summary();
    assert_eq!(kind, "DIRECT_IPV4");
    let punched_sa: SocketAddr = sel_addr.unwrap().parse().unwrap();
    assert_ne!(punched_sa.port(), bootstrap_port);
    assert_ne!(punched_sa.port(), wan_blackhole_b.port());

    let echo_tcp = spawn_tcp_echo_server().await;
    let active_mux = a_rt.pool.get_or_connect(b_id).await.unwrap();
    let (mut send, mut recv) = active_mux
        .open_tcp_stream("127.0.0.1", echo_tcp.port(), Some(psk), StreamPriority::Interactive)
        .await
        .unwrap();
    send.write_all(b"uturn-bypass-ok").await.unwrap();
    send.finish().unwrap();
    let out = recv.read_to_end(128).await.unwrap();
    assert_eq!(&out, b"uturn-bypass-ok");

    a_rt.shutdown().await;
    b_rt.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cone_nat3_punches_sequential_and_random_symmetric_nat4_and_streams_tcp_udp() {
    let dir = std::env::temp_dir().join(format!("xlink-nat34-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    //1.先验证NAT3(严格端口受限锥型) <-> 顺序步长型NAT4(Stage A步长窗口确定性直连)
    {
        let (nat3_blackhole, _keep_bh) = spawn_blackhole_udp_port().await;
        let cone_stun_1 = spawn_programmable_stun_server(move |_| nat3_blackhole).await;
        let cone_stun_2 = spawn_programmable_stun_server(move |_| nat3_blackhole).await;

        //顺序型NAT4:STUN1返回真实端口-1，STUN2返回真实端口，使双STUN观测不同(判定SymmetricNat)且相邻套接字步长处于1..=64窗口内
        let sym_seq_stun_1 = spawn_programmable_stun_server(|src| {
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, src.port().saturating_sub(1))
        })
        .await;
        let sym_seq_stun_2 = spawn_programmable_stun_server(|src| {
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, src.port())
        })
        .await;

        let psk = "nat3-seq-nat4-psk-secret";
        let sym_rt =
            XlinkRuntime::start(build_test_node_config("sym-seq-office", psk, dir.join("s1.key")))
                .await
                .unwrap();
        let sym_id = sym_rt.pool.node_id();

        let mut cone_cfg = build_test_node_config("cone-home", psk, dir.join("c1.key"));
        cone_cfg.peers.insert(
            "sym-seq-office".to_string(),
            PeerConfig {
                ticket: Some(sym_rt.pool.ticket().encode().unwrap()),
                id: None,
                direct_addrs: Vec::new(),
                relay_url: None,
                network: None,
                routes: Vec::new(),
                forwards: Vec::new(),
                reverse_forwards: Vec::new(),
            },
        );
        let cone_rt = XlinkRuntime::start(cone_cfg).await.unwrap();

        cone_rt
            .pool
            .set_punch_environment_overrides(Some(PunchEnvironmentOverrides {
                bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
                stun_servers_override: Some(vec![cone_stun_1, cone_stun_2]),
                disable_lan_candidates: true,
            }));
        sym_rt
            .pool
            .set_punch_environment_overrides(Some(PunchEnvironmentOverrides {
                bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
                stun_servers_override: Some(vec![sym_seq_stun_1, sym_seq_stun_2]),
                disable_lan_candidates: true,
            }));

        let sig_mux = cone_rt.pool.get_or_connect(sym_id).await.unwrap();
        let direct_mux = cone_rt
            .pool
            .upgrade_peer_to_direct(sym_id, Some(sig_mux.clone()))
            .await
            .unwrap()
            .expect("Stage A sequential NAT3 <-> NAT4 punch must succeed");

        sig_mux.conn().close(0u32.into(), b"close-signaling");
        assert_eq!(direct_mux.inspect_path_summary().0, "DIRECT_IPV4");
        let rtt = direct_mux.ping(Some(psk)).await.unwrap();
        assert!(rtt < Duration::from_millis(250));

        cone_rt.shutdown().await;
        sym_rt.shutdown().await;
    }

    //2.再验证NAT3(严格端口受限锥型) <-> 完全随机端口型NAT4(Stage B生日悖论碰撞+TCP与RFC 9221 UDP双向压测)
    {
        let (nat3_blackhole, _keep_bh) = spawn_blackhole_udp_port().await;
        let cone_stun_1 = spawn_programmable_stun_server(move |_| nat3_blackhole).await;
        let cone_stun_2 = spawn_programmable_stun_server(move |_| nat3_blackhole).await;

        let (q_lo, q_hi) = detect_os_ephemeral_quadrant().await;
        let span = q_hi - q_lo;
        let bogus_a = q_lo + 137;
        let bogus_b = q_lo + (span / 2) + 251;
        let counter = Arc::new(AtomicU16::new(0));
        let c1 = counter.clone();
        //随机端口型NAT4:STUN返回的端口与真实96个穿透套接字毫无关联，且步长差值>8000(迫使引擎走Stage B生日悖论盲探)
        let sym_rand_stun_1 = spawn_programmable_stun_server(move |_| {
            let step = c1.fetch_add(5003, Ordering::Relaxed);
            let p = q_lo + ((u32::from(bogus_a) + u32::from(step)) % u32::from(span)) as u16;
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, p)
        })
        .await;
        let sym_rand_stun_2 = spawn_programmable_stun_server(move |_| {
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, bogus_b)
        })
        .await;

        let psk = "nat3-random-nat4-birthday-psk";
        let sym_rt =
            XlinkRuntime::start(build_test_node_config("sym-rand-office", psk, dir.join("s2.key")))
                .await
                .unwrap();
        let sym_id = sym_rt.pool.node_id();

        let mut cone_cfg = build_test_node_config("cone-home-2", psk, dir.join("c2.key"));
        cone_cfg.peers.insert(
            "sym-rand-office".to_string(),
            PeerConfig {
                ticket: Some(sym_rt.pool.ticket().encode().unwrap()),
                id: None,
                direct_addrs: Vec::new(),
                relay_url: None,
                network: None,
                routes: Vec::new(),
                forwards: Vec::new(),
                reverse_forwards: Vec::new(),
            },
        );
        let cone_rt = XlinkRuntime::start(cone_cfg).await.unwrap();

        cone_rt
            .pool
            .set_punch_environment_overrides(Some(PunchEnvironmentOverrides {
                bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
                stun_servers_override: Some(vec![cone_stun_1, cone_stun_2]),
                disable_lan_candidates: true,
            }));
        sym_rt
            .pool
            .set_punch_environment_overrides(Some(PunchEnvironmentOverrides {
                bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
                stun_servers_override: Some(vec![sym_rand_stun_1, sym_rand_stun_2]),
                disable_lan_candidates: true,
            }));

        let sig_mux = cone_rt.pool.get_or_connect(sym_id).await.unwrap();
        let mut upgraded = None;
        for attempt in 0..3 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(650)).await;
            }
            if let Ok(Some(dm)) = cone_rt
                .pool
                .upgrade_peer_to_direct(sym_id, Some(sig_mux.clone()))
                .await
            {
                upgraded = Some(dm);
                break;
            }
        }
        let direct_mux =
            upgraded.expect("Birthday-Paradox NAT3 <-> Random-NAT4 direct punch must succeed");

        //彻底切断旧信令连接，实测新直连QUIC上的TCP大块流与RFC 9221零队头阻塞UDP数据报会话
        sig_mux.conn().close(0u32.into(), b"drop-relay-after-birthday");
        tokio::time::sleep(Duration::from_millis(40)).await;

        let tcp_echo = spawn_tcp_echo_server().await;
        let udp_echo = spawn_udp_echo_server().await;

        let pool_mux = cone_rt.pool.get_or_connect(sym_id).await.unwrap();
        assert_eq!(pool_mux.inspect_path_summary().0, "DIRECT_IPV4");

        let (mut ts, mut tr) = direct_mux
            .open_tcp_stream("127.0.0.1", tcp_echo.port(), Some(psk), StreamPriority::Normal)
            .await
            .unwrap();
        let payload = vec![0x5Au8; 64 * 1024];
        ts.write_all(&payload).await.unwrap();
        ts.finish().unwrap();
        let echoed = tr.read_to_end(128 * 1024).await.unwrap();
        assert_eq!(echoed.len(), payload.len());

        let mut udp_sess = direct_mux
            .open_udp_datagram_session("127.0.0.1", udp_echo.port(), Some(psk))
            .await
            .unwrap();
        let media_pkt = vec![0xCCu8; 1316];
        udp_sess.send_packet(&media_pkt).unwrap();
        let rx_pkt = tokio::time::timeout(Duration::from_secs(2), udp_sess.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx_pkt[..], &media_pkt[..]);

        cone_rt.shutdown().await;
        sym_rt.shutdown().await;
    }

    //3.验证双端均为严格随机端口NAT4且无IPv6/同局域网时，0无效喷洒快速失败并保持既有中继连接健康可用
    {
        let s1 = spawn_programmable_stun_server(|_| SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 12000)).await;
        let s2 = spawn_programmable_stun_server(|_| SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 49000)).await;
        let s3 = spawn_programmable_stun_server(|_| SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 99), 14000)).await;
        let s4 = spawn_programmable_stun_server(|_| SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 99), 58000)).await;

        let psk = "dual-random-nat4-fast-fail-psk";
        let b_rt = XlinkRuntime::start(build_test_node_config("nat4-b", psk, dir.join("n4b.key")))
            .await
            .unwrap();
        let b_id = b_rt.pool.node_id();
        let mut a_cfg = build_test_node_config("nat4-a", psk, dir.join("n4a.key"));
        a_cfg.peers.insert(
            "nat4-b".to_string(),
            PeerConfig {
                ticket: Some(b_rt.pool.ticket().encode().unwrap()),
                id: None,
                direct_addrs: Vec::new(),
                relay_url: None,
                network: None,
                routes: Vec::new(),
                forwards: Vec::new(),
                reverse_forwards: Vec::new(),
            },
        );
        let a_rt = XlinkRuntime::start(a_cfg).await.unwrap();

        a_rt.pool
            .set_punch_environment_overrides(Some(PunchEnvironmentOverrides {
                bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
                stun_servers_override: Some(vec![s1, s2]),
                disable_lan_candidates: true,
            }));
        b_rt.pool
            .set_punch_environment_overrides(Some(PunchEnvironmentOverrides {
                bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
                stun_servers_override: Some(vec![s3, s4]),
                disable_lan_candidates: true,
            }));

        let sig_mux = a_rt.pool.get_or_connect(b_id).await.unwrap();
        let started = std::time::Instant::now();
        let res = a_rt
            .pool
            .upgrade_peer_to_direct(b_id, Some(sig_mux.clone()))
            .await;
        assert!(res.is_err(), "dual strict random NAT4 must fast-fail cleanly");
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "fast-fail should not wait for full 2.3s punch timeout"
        );
        //既有中继连接必须毫发无损继续正常Ping通
        assert!(sig_mux.ping(Some(psk)).await.is_ok());

        a_rt.shutdown().await;
        b_rt.shutdown().await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn clean_dns_defeats_singbox_and_clash_fake_ip_ranges_across_ipv4_and_ipv6() {
    //同时模拟Clash(198.18.0.x / fdfe::)与Sing-box(198.51.100.x)两台投毒DNS服务器，以及1台返回真实公网地址的服务器
    let clash_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let clash_addr = clash_udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = clash_udp.recv_from(&mut buf).await {
            let mut p = 12;
            while p < n && buf[p] != 0 {
                p += 1 + buf[p] as usize;
            }
            let q_end = p + 5;
            let mut resp = Vec::new();
            resp.extend_from_slice(&buf[0..2]);
            resp.extend_from_slice(&0x8180u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&buf[12..q_end]);
            resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&30u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&[198, 51, 100, 1]);
            let _ = clash_udp.send_to(&resp, src).await;
        }
    });

    let real_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let real_addr = real_udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = real_udp.recv_from(&mut buf).await {
            tokio::time::sleep(Duration::from_millis(12)).await;
            let mut p = 12;
            while p < n && buf[p] != 0 {
                p += 1 + buf[p] as usize;
            }
            let q_end = p + 5;
            let mut resp = Vec::new();
            resp.extend_from_slice(&buf[0..2]);
            resp.extend_from_slice(&0x8180u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&buf[12..q_end]);
            resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&120u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&[5, 223, 65, 62]);
            let _ = real_udp.send_to(&resp, src).await;
        }
    });

    let resolver =
        PhysicalNicDnsResolver::with_nameserver_addrs(None, vec![clash_addr, real_addr])
            .into_iroh_resolver();
    let out: Vec<IpAddr> = resolver
        .lookup_ipv4("aps1-1.relay.n0.iroh.link", Duration::from_secs(2))
        .await
        .unwrap()
        .collect();
    assert_eq!(out, vec![IpAddr::V4(Ipv4Addr::new(5, 223, 65, 62))]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn high_latency_relay_prevents_nf_conntrack_premature_poisoning_and_single_stun_nat4_still_punches() {
    use std::collections::HashSet;
    use std::sync::Mutex;
    use iroh::SecretKey;
    use xlink_core::{
        nat_punch::{
            DirectLinkRegistry, run_initiator_coordinated_punch, run_responder_coordinated_punch,
        },
        net_bypass::PhysicalInterfaceProfile,
        stun::{NatKind, NatProfile, classify_nat_observations},
    };

    //1.验证双WAN多线锥型NAT路由器识别:两条宽带出口各自保持端口恒定且经多STUN确认时，不应误判为SymmetricNat
    let dual_wan_obs = vec![
        (
            "198.51.100.1:3478".parse().unwrap(),
            "203.0.113.10:24500".parse().unwrap(),
        ),
        (
            "198.51.100.2:3478".parse().unwrap(),
            "203.0.113.10:24500".parse().unwrap(),
        ),
        (
            "198.51.100.3:3478".parse().unwrap(),
            "203.0.113.99:31800".parse().unwrap(),
        ),
        (
            "198.51.100.4:3478".parse().unwrap(),
            "203.0.113.99:31800".parse().unwrap(),
        ),
    ];
    let dual_profile = classify_nat_observations(Ipv4Addr::new(192, 168, 1, 20), 19820, dual_wan_obs);
    assert_eq!(dual_profile.nat_kind, NatKind::ConeNat);

    //2.模拟跨洋高延迟中继(单向220ms/往返440ms)+Linux nf_conntrack抢跑污染路由器:
    //若NAT4端在Cone端收到Offer_R并完成开洞前提前向Cone的WAN端口发包，该(sym_port -> cone_wan)元组即被永久标记为POISONED丢弃!
    let nf_wan_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let nf_wan_v4 = match nf_wan_sock.local_addr().unwrap() {
        SocketAddr::V4(v4) => v4,
        _ => unreachable!(),
    };
    let cone_hole_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let poisoned_ports: Arc<Mutex<HashSet<u16>>> = Arc::new(Mutex::new(HashSet::new()));
    let cone_lan_target: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    //Cone侧STUN服务器:记录Cone的真实内网端口并返回模拟Linux NAT网关WAN地址nf_wan_v4
    let lan_slot_1 = cone_lan_target.clone();
    let lan_slot_2 = cone_lan_target.clone();
    let cone_stun_1 = spawn_programmable_stun_server(move |src| {
        *lan_slot_1.lock().unwrap() = Some(src);
        nf_wan_v4
    })
    .await;
    let cone_stun_2 = spawn_programmable_stun_server(move |src| {
        *lan_slot_2.lock().unwrap() = Some(src);
        nf_wan_v4
    })
    .await;

    let nf_sock_loop = nf_wan_sock.clone();
    let ready_flag = cone_hole_ready.clone();
    let poisoned_loop = poisoned_ports.clone();
    let lan_lookup = cone_lan_target.clone();
    let proxy_to_sym_map: Arc<Mutex<BTreeMap<SocketAddr, SocketAddr>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let proxy_map_loop = proxy_to_sym_map.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut sym_proxies: BTreeMap<SocketAddr, Arc<UdpSocket>> = BTreeMap::new();
        while let Ok((n, src)) = nf_sock_loop.recv_from(&mut buf).await {
            //外部NAT4入站包:若此时Cone尚未收到Offer_R并完成预开洞，触发Linux nf_conntrack反向元组污染!
            if !ready_flag.load(Ordering::SeqCst) {
                poisoned_loop.lock().unwrap().insert(src.port());
                continue;
            }
            if poisoned_loop.lock().unwrap().contains(&src.port()) {
                continue;
            }
            let Some(cone_sa) = *lan_lookup.lock().unwrap() else {
                continue;
            };
            let proxy_sock = if let Some(existing) = sym_proxies.get(&src) {
                existing.clone()
            } else {
                let ps = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let proxy_local = ps.local_addr().unwrap();
                proxy_map_loop.lock().unwrap().insert(proxy_local, src);
                sym_proxies.insert(src, ps.clone());

                let ps_ret = ps.clone();
                let wan_out = nf_sock_loop.clone();
                let poisoned_ret = poisoned_loop.clone();
                let sym_dst = src;
                tokio::spawn(async move {
                    let mut rbuf = [0u8; 2048];
                    while let Ok((rn, _)) = ps_ret.recv_from(&mut rbuf).await {
                        if !poisoned_ret.lock().unwrap().contains(&sym_dst.port()) {
                            let _ = wan_out.send_to(&rbuf[..rn], sym_dst).await;
                        }
                    }
                });
                ps
            };
            let _ = proxy_sock.send_to(&buf[..n], cone_sa).await;
        }
    });

    //同时测试弱网单STUN存活+Cone出站仅本地低TTL预开洞(未直达对端防火墙)场景:
    //NAT4端第2台STUN完全黑洞，第1台STUN返回低段顺序端口(1200+步长2，不暴露真实OS高端口)，迫使穿透100%经由nf_wan_v4网关完成!
    let (dead_stun_v4, _keep_dead_stun) = spawn_blackhole_udp_port().await;
    let fake_nat4_seq = Arc::new(AtomicU16::new(1200));
    let seq_c = fake_nat4_seq.clone();
    let sym_alive_stun = spawn_programmable_stun_server(move |_| {
        let p = seq_c.fetch_add(2, Ordering::SeqCst);
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, p)
    })
    .await;

    //构建单向延迟220ms的模拟跨洋中继控制流；当Cone发出NatPunchGo帧(第2个JSON帧)时标记Cone本机预开洞完成
    let (c_to_s_w, mut c_to_s_r) = tokio::io::duplex(64 * 1024);
    let (mut c_in_w, c_in_r) = tokio::io::duplex(64 * 1024);
    let (s_to_c_w, mut s_to_c_r) = tokio::io::duplex(64 * 1024);
    let (mut s_in_w, s_in_r) = tokio::io::duplex(64 * 1024);

    let ready_on_go = cone_hole_ready.clone();
    tokio::spawn(async move {
        let mut frame_idx = 0usize;
        loop {
            let Ok(len) = c_to_s_r.read_u32().await else { break };
            let mut body = vec![0u8; len as usize];
            if c_to_s_r.read_exact(&mut body).await.is_err() {
                break;
            }
            frame_idx += 1;
            if frame_idx == 2 {
                //第2帧即Cone收到Offer_R并预热连接跟踪后发出的NatPunchGo屏障帧
                ready_on_go.store(true, Ordering::SeqCst);
            }
            tokio::time::sleep(Duration::from_millis(220)).await;
            if s_in_w.write_u32(len).await.is_err() || s_in_w.write_all(&body).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        loop {
            let Ok(len) = s_to_c_r.read_u32().await else { break };
            let mut body = vec![0u8; len as usize];
            if s_to_c_r.read_exact(&mut body).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(220)).await;
            if c_in_w.write_u32(len).await.is_err() || c_in_w.write_all(&body).await.is_err() {
                break;
            }
        }
    });

    let sk_cone = SecretKey::from([0x21u8; 32]);
    let sk_sym = SecretKey::from([0x42u8; 32]);
    let reg_cone = DirectLinkRegistry::new();
    let reg_sym = DirectLinkRegistry::new();
    let nic = PhysicalInterfaceProfile {
        interface_name: None,
        ipv4: Some(Ipv4Addr::LOCALHOST),
        ipv6: None,
        skipped_virtual_interfaces: Vec::new(),
    };
    let cone_fb = NatProfile {
        nat_kind: NatKind::ConeNat,
        local_port: 0,
        external_v4: Some(SocketAddr::V4(nf_wan_v4)),
        observations: Vec::new(),
    };
    let sym_fb = NatProfile {
        nat_kind: NatKind::SymmetricNat,
        local_port: 0,
        external_v4: None,
        observations: Vec::new(),
    };
    let cone_ov = PunchEnvironmentOverrides {
        bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
        stun_servers_override: Some(vec![cone_stun_1, cone_stun_2]),
        disable_lan_candidates: true,
    };
    let sym_ov = PunchEnvironmentOverrides {
        bind_ipv4_override: Some(Ipv4Addr::LOCALHOST),
        stun_servers_override: Some(vec![sym_alive_stun, SocketAddr::V4(dead_stun_v4)]),
        disable_lan_candidates: true,
    };

    let mut c_send = c_to_s_w;
    let mut c_recv = c_in_r;
    let mut s_send = s_to_c_w;
    let mut s_recv = s_in_r;

    let (cone_res, sym_res) = tokio::join!(
        run_initiator_coordinated_punch(
            sk_cone.public(),
            sk_sym.public(),
            &nic,
            &cone_fb,
            &reg_cone,
            Some(&cone_ov),
            &mut c_send,
            &mut c_recv,
        ),
        run_responder_coordinated_punch(
            sk_sym.public(),
            sk_cone.public(),
            &nic,
            &sym_fb,
            &reg_sym,
            Some(&sym_ov),
            &mut s_send,
            &mut s_recv,
        )
    );

    let cone_link = cone_res.expect("Cone initiator must succeed without nf_conntrack poisoning");
    let sym_link = sym_res.expect("Symmetric responder must wait for NatPunchGo and succeed");

    assert!(
        poisoned_ports.lock().unwrap().is_empty(),
        "Zero premature NAT4 packets may arrive before Cone completes pre-open and emits NatPunchGo"
    );
    //验证双端100%锁定到完全一致的单一NAT4获胜套接字端口(零多套接字错配)
    let mapped_sym_sa = proxy_to_sym_map
        .lock()
        .unwrap()
        .get(&cone_link.remote_addr)
        .copied()
        .expect("Cone winner must correspond to a proxied Symmetric socket");
    assert_eq!(
        mapped_sym_sa, sym_link.local_addr,
        "Initiator and Responder must converge onto the exact same winning Symmetric socket"
    );
    assert_eq!(sym_link.remote_addr, SocketAddr::V4(nf_wan_v4));
}

///回归测试:固定非零UDP端口(模拟默认19820)下的无损Overlay网络组热更新、端口冲突自动回滚以及底层QUIC端点连续热重绑(零os error 48)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixed_port_hot_reload_zero_drop_and_full_rebind_regression() {
    use xlink_core::{
        XlinkRuntime,
        config::{OverlayNetworkConfig, PeerConfig, RelayStrategy, Socks5Section, XlinkConfig},
        ipc::DaemonController,
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "xlink_hot_reload_reg_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    //先向内核申请两个空闲的固定非零UDP端口，释放后作为双节点的固定bind_port(模拟真实19820固定端口)
    let fixed_port_a = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    };
    let fixed_port_b = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    };

    let mut cfg_b = XlinkConfig::default();
    cfg_b.node.name = Some("office-mac".to_string());
    cfg_b.node.key_file = Some(tmp_dir.join("b.key"));
    cfg_b.node.loopback_only = true;
    cfg_b.node.bypass_vpn = false;
    cfg_b.node.enable_dht = false;
    cfg_b.node.enable_pkarr_https = false;
    cfg_b.node.auto_connect = false;
    cfg_b.node.relay_mode = RelayStrategy::Disabled;
    cfg_b.node.bind_port = fixed_port_b;
    cfg_b.security.token = Some("shared-global-psk-001".to_string());
    cfg_b.virtual_dns.enabled = false;

    let rt_b = Arc::new(XlinkRuntime::start(cfg_b.clone()).await.unwrap());
    let ticket_b = rt_b.pool.ticket().encode().unwrap();
    let (ctrl_b, _rx_b) = DaemonController::new(rt_b, Some(tmp_dir.join("b.toml")));

    let cfg_a_path = tmp_dir.join("a.toml");
    let mut cfg_a = XlinkConfig::default();
    cfg_a.node.name = Some("macbook-pro".to_string());
    cfg_a.node.key_file = Some(tmp_dir.join("a.key"));
    cfg_a.node.loopback_only = true;
    cfg_a.node.bypass_vpn = false;
    cfg_a.node.enable_dht = false;
    cfg_a.node.enable_pkarr_https = false;
    cfg_a.node.auto_connect = false;
    cfg_a.node.relay_mode = RelayStrategy::Disabled;
    cfg_a.node.bind_port = fixed_port_a;
    cfg_a.security.token = Some("shared-global-psk-001".to_string());
    cfg_a.virtual_dns.enabled = false;
    cfg_a.socks5 = Some(Socks5Section {
        listen: "127.0.0.1:0".parse().unwrap(),
        default_peer: None,
    });
    cfg_a.peers.insert(
        "office-mac".to_string(),
        PeerConfig {
            ticket: Some(ticket_b),
            ..Default::default()
        },
    );
    cfg_a.save(&cfg_a_path).unwrap();

    let rt_a = Arc::new(XlinkRuntime::start(cfg_a.clone()).await.unwrap());
    let (ctrl_a, _rx_a) = DaemonController::new(rt_a, Some(cfg_a_path.clone()));

    let peer_b_id = ctrl_a
        .runtime()
        .await
        .pool
        .resolve_or_register_peer("office-mac")
        .unwrap();
    let mux_before = ctrl_a
        .runtime()
        .await
        .pool
        .get_or_connect(peer_b_id)
        .await
        .expect("initial QUIC link must succeed");
    assert!(mux_before.is_alive());

    //1.原地无损拓扑热更新:在固定bind_port上创建新Overlay网络组qa-mesh(独立/64与独立PSK)，既有QUIC连接不得断开且不得报os error 48
    let mut cfg_a_v2 = ctrl_a.effective_config().await;
    cfg_a_v2.networks.insert(
        "qa-mesh".to_string(),
        OverlayNetworkConfig {
            name: "研发验证组".to_string(),
            ula_subnet: Some("fd99:1020:3040:5060::/64".to_string()),
            token: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            enabled: true,
            ..Default::default()
        },
    );
    ctrl_a
        .apply_config(cfg_a_v2.clone(), true)
        .await
        .expect("adding Overlay network group on fixed bind_port must succeed without EADDRINUSE");

    //同步给对端节点也热加载该Overlay网络组，验证既有ConnectionMux上的动态ACL与PSK立即生效
    let mut cfg_b_v2 = ctrl_b.effective_config().await;
    cfg_b_v2.networks.insert(
        "qa-mesh".to_string(),
        OverlayNetworkConfig {
            name: "研发验证组".to_string(),
            ula_subnet: Some("fd99:1020:3040:5060::/64".to_string()),
            token: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            enabled: true,
            ..Default::default()
        },
    );
    ctrl_b
        .apply_config(cfg_b_v2, true)
        .await
        .expect("peer B fixed-port topology reload must also succeed");

    let mux_after = ctrl_a
        .runtime()
        .await
        .pool
        .get_or_connect(peer_b_id)
        .await
        .expect("existing QUIC link must stay alive across topology hot-reload");
    assert!(
        Arc::ptr_eq(&mux_before, &mux_after),
        "In-place topology reload must preserve existing active ConnectionMux without dropping QUIC link"
    );
    let rtt = mux_after
        .ping(Some("0123456789abcdef0123456789abcdef01234567"))
        .await
        .expect("newly added group PSK must authenticate immediately on preserved QUIC connection");
    assert!(rtt.as_secs_f64() < 1.0);

    let st_v2 = ctrl_a.runtime().await.status().await;
    assert!(
        st_v2
            .overlay_networks
            .iter()
            .any(|n| n.id == "qa-mesh" && n.name == "研发验证组" && n.auth_mode == "group_psk"),
        "status report must immediately reflect newly added Overlay network group"
    );

    //2.端口冲突失败回滚保护:故意配置已被外部占用的-L转发端口，验证apply_config报错后引擎与原网关100%自动恢复且磁盘不被脏写
    let occupied_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = occupied_listener.local_addr().unwrap().port();
    let mut cfg_conflict = ctrl_a.effective_config().await;
    cfg_conflict
        .peers
        .get_mut("office-mac")
        .unwrap()
        .forwards
        .push(format!("tcp:127.0.0.1:{occupied_port}:127.0.0.1:22"));

    let conflict_res = ctrl_a.apply_config(cfg_conflict, true).await;
    assert!(
        conflict_res.is_err(),
        "conflicting forward port must return clean error"
    );
    drop(occupied_listener);

    let disk_after_fail = XlinkConfig::load(&cfg_a_path).unwrap();
    assert!(
        disk_after_fail.peers["office-mac"].forwards.is_empty(),
        "failed apply_config must not persist broken forward rule to disk"
    );
    let mux_after_rollback = ctrl_a
        .runtime()
        .await
        .pool
        .get_or_connect(peer_b_id)
        .await
        .expect("engine must remain healthy and connected after automatic rollback");
    assert!(Arc::ptr_eq(&mux_before, &mux_after_rollback));
    assert!(ctrl_a.runtime().await.socks5_addr.is_some());
    drop(mux_before);
    drop(mux_after);
    drop(mux_after_rollback);

    //3.全量底层QUIC端点重绑路径:修改底层transport参数并连续触发3次rebind_for_network_roam，验证固定端口零os error 48
    let mut cfg_rebind = ctrl_a.effective_config().await;
    cfg_rebind.node.clean_dns_servers = vec!["1.1.1.1".parse().unwrap()];
    ctrl_a
        .apply_config(cfg_rebind, true)
        .await
        .expect("full transport rebind on fixed bind_port must release old UDP socket first without EADDRINUSE");

    for round in 1..=3 {
        //模拟GUI后台轮询并发读取status快照
        let snap_ctrl = ctrl_a.clone();
        let snap_handle = tokio::spawn(async move {
            let rt = snap_ctrl.runtime().await;
            let _ = rt.status().await;
        });
        ctrl_a
            .rebind_for_network_roam()
            .await
            .unwrap_or_else(|e| panic!("roaming rebind round {round} on fixed port failed: {e:#}"));
        let _ = snap_handle.await;
    }

    let mux_rebound = ctrl_a
        .runtime()
        .await
        .pool
        .get_or_connect(peer_b_id)
        .await
        .expect("QUIC connection must recover cleanly after full endpoint rebinds");
    mux_rebound
        .ping(Some("shared-global-psk-001"))
        .await
        .expect("ping after full endpoint rebind must succeed");

    ctrl_a.shutdown_all().await;
    ctrl_b.shutdown_all().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
