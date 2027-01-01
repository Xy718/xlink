use std::{
    collections::BTreeMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

use bytes::{BufMut, BytesMut};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
use xlink_core::{
    XlinkRuntime,
    config::{PeerConfig, RelayStrategy, Socks5Section, XlinkConfig},
    protocol::StreamPriority,
};

async fn spawn_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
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

async fn spawn_http_hello_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let body = b"hello-from-office-mac";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(body).await;
            });
        }
    });
    addr
}

async fn spawn_udp_echo_server() -> SocketAddr {
    let std_sock = xlink_core::net_bypass::bind_udp_on_physical_nic(
        "127.0.0.1:0".parse().unwrap(),
        None,
        false,
        4 * 1024 * 1024,
    )
    .unwrap();
    let sock = UdpSocket::from_std(std_sock).unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], src).await;
        }
    });
    addr
}

fn test_base_config(name: &str, token: Option<&str>, temp_key: std::path::PathBuf) -> XlinkConfig {
    let mut cfg = XlinkConfig::default();
    cfg.node.name = Some(name.to_string());
    cfg.node.key_file = Some(temp_key);
    cfg.node.bind_port = 0;
    cfg.node.loopback_only = true;
    cfg.node.enable_dht = false;
    cfg.node.enable_pkarr_https = false;
    cfg.node.relay_mode = RelayStrategy::Disabled;
    cfg.security.token = token.map(ToString::to_string);
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zero_server_full_mesh_forward_reverse_socks5_and_acl() {
    let tmp_dir = std::env::temp_dir().join(format!("xlink-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Start simulated services on "office-mac" and local "laptop"
    let office_tcp_echo = spawn_tcp_echo_server().await;
    let office_udp_echo = spawn_udp_echo_server().await;
    let office_http_srv = spawn_http_hello_server().await;
    let laptop_local_echo = spawn_tcp_echo_server().await;

    // Pick a free port for `-R` reverse bind on office-mac
    let rev_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reverse_remote_port = rev_probe.local_addr().unwrap().port();
    drop(rev_probe);

    // 1. Boot `office-mac` peer
    let office_cfg = test_base_config(
        "office-mac",
        Some("top-secret-token"),
        tmp_dir.join("office.key"),
    );
    let office_rt = XlinkRuntime::start(office_cfg).await.unwrap();
    let office_ticket = office_rt.pool.ticket().encode().unwrap();

    // 2. Boot `laptop` peer with `-L` TCP, `-L` UDP, `-R` Reverse TCP, and Hybrid SOCKS5/HTTP Gateway
    let mut laptop_cfg = test_base_config(
        "my-laptop",
        Some("top-secret-token"),
        tmp_dir.join("laptop.key"),
    );
    laptop_cfg.socks5 = Some(Socks5Section {
        listen: "127.0.0.1:0".parse().unwrap(),
        default_peer: None,
    });
    let mut peers = BTreeMap::new();
    peers.insert(
        "office-mac".to_string(),
        PeerConfig {
            ticket: Some(office_ticket.clone()),
            forwards: vec![
                format!("tcp:0:127.0.0.1:{}", office_tcp_echo.port()),
                format!("udp:0:127.0.0.1:{}", office_udp_echo.port()),
            ],
            reverse_forwards: vec![format!(
                "tcp:{}:127.0.0.1:{}",
                reverse_remote_port,
                laptop_local_echo.port()
            )],
            ..Default::default()
        },
    );
    laptop_cfg.peers = peers;
    let laptop_rt = XlinkRuntime::start(laptop_cfg).await.unwrap();

    let fwd_tcp_addr = laptop_rt.bound_forwards[0].1;
    let fwd_udp_addr = laptop_rt.bound_forwards[1].1;
    let socks5_addr = laptop_rt.socks5_addr.unwrap();

    // --- A. Verify `-L` TCP Forward ---
    {
        let mut client = TcpStream::connect(fwd_tcp_addr).await.unwrap();
        let payload = b"xlink-forward-tcp-payload-verification";
        client.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed[..], payload);
    }

    // --- B. Verify `-L` Zero-HoL-Blocking UDP Forward (both 1316B SRT size & 8192B multi-fragment jumbo) ---
    {
        let uclient = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for &sz in &[1316usize, 8192usize] {
            let msg: Vec<u8> = (0..sz).map(|i| ((i * 7 + 3) % 251) as u8).collect();
            uclient.send_to(&msg, fwd_udp_addr).await.unwrap();
            let mut rbuf = vec![0u8; 16384];
            let (n, _) = tokio::time::timeout(Duration::from_secs(3), uclient.recv_from(&mut rbuf))
                .await
                .expect("UDP echo timed out")
                .unwrap();
            assert_eq!(&rbuf[..n], &msg[..], "UDP echo mismatch for size {sz}");
        }
    }

    // --- C. Verify `-R` Reverse TCP Port Forward (office-mac -> laptop) ---
    {
        // Wait briefly for async reverse bind registration
        let mut rev_conn = None;
        for _ in 0..25 {
            if let Ok(c) = TcpStream::connect(("127.0.0.1", reverse_remote_port)).await {
                rev_conn = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        let mut rev_stream = rev_conn.expect("Reverse TCP port failed to bind on office-mac");
        let msg = b"reverse-tunnel-callback-ok";
        rev_stream.write_all(msg).await.unwrap();
        let mut out = vec![0u8; msg.len()];
        rev_stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out[..], msg);
    }

    // --- D. Verify SOCKS5 `CONNECT` using semantic virtual domain `office-mac.xlink` ---
    {
        let mut s5 = TcpStream::connect(socks5_addr).await.unwrap();
        s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet = [0u8; 2];
        s5.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet, [0x05, 0x00]);

        let domain = b"office-mac.xlink";
        let mut req = Vec::new();
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain.len() as u8]);
        req.extend_from_slice(domain);
        req.extend_from_slice(&office_tcp_echo.port().to_be_bytes());
        s5.write_all(&req).await.unwrap();

        let mut rep = [0u8; 10];
        s5.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT to office-mac.xlink failed");

        s5.write_all(b"magic-virtual-domain-ok").await.unwrap();
        let mut ans = [0u8; 23];
        s5.read_exact(&mut ans).await.unwrap();
        assert_eq!(&ans, b"magic-virtual-domain-ok");
    }

    // --- E. Verify SOCKS5 `UDP ASSOCIATE` with `office-mac.xlink` ---
    {
        let mut s5_ctrl = TcpStream::connect(socks5_addr).await.unwrap();
        s5_ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet = [0u8; 2];
        s5_ctrl.read_exact(&mut greet).await.unwrap();

        // CMD = 0x03 (UDP ASSOCIATE)
        s5_ctrl
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s5_ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
        let relay_udp_sa: SocketAddr = format!("127.0.0.1:{relay_port}").parse().unwrap();

        let u_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let domain = b"office-mac.xlink";
        let mut dgram = BytesMut::new();
        dgram.put_slice(&[0x00, 0x00, 0x00, 0x03, domain.len() as u8]);
        dgram.put_slice(domain);
        dgram.put_u16(office_udp_echo.port());
        dgram.put_slice(b"socks5-udp-associate-payload");

        u_sock.send_to(&dgram, relay_udp_sa).await.unwrap();
        let mut rbuf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), u_sock.recv_from(&mut rbuf))
            .await
            .expect("SOCKS5 UDP ASSOCIATE timed out")
            .unwrap();
        assert!(rbuf[..n].ends_with(b"socks5-udp-associate-payload"));
    }

    // --- F. Verify Plain HTTP Proxy on the same hybrid gateway port ---
    {
        let mut hp = TcpStream::connect(socks5_addr).await.unwrap();
        let http_req = format!(
            "GET http://office-mac.xlink:{}/test HTTP/1.1\r\nHost: office-mac.xlink\r\n\r\n",
            office_http_srv.port()
        );
        hp.write_all(http_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        hp.read_to_end(&mut resp).await.unwrap();
        let resp_s = String::from_utf8_lossy(&resp);
        assert!(resp_s.contains("200 OK"));
        assert!(resp_s.contains("hello-from-office-mac"));
    }

    // --- G. Verify Zero-Trust Security: Wrong Token & Unauthorized LAN IP Rejection ---
    {
        let rogue_cfg = test_base_config("rogue", Some("wrong-token"), tmp_dir.join("rogue.key"));
        let rogue_rt = XlinkRuntime::start(rogue_cfg).await.unwrap();
        let office_id = rogue_rt
            .pool
            .resolve_or_register_peer(&office_ticket)
            .unwrap();
        let rogue_mux = rogue_rt.pool.get_or_connect(office_id).await.unwrap();
        let err = rogue_mux
            .open_tcp_stream(
                "127.0.0.1",
                office_tcp_echo.port(),
                Some("wrong-token"),
                StreamPriority::Normal,
            )
            .await
            .expect_err("Rogue peer with wrong token must be rejected");
        assert!(err.to_string().contains("AuthFailed"));
        rogue_rt.shutdown().await;

        // Authenticated laptop trying to jump to non-whitelisted LAN IP `10.88.77.66` must fail ACL
        let office_id_legit = laptop_rt.pool.resolve_or_register_peer("office-mac").unwrap();
        let legit_mux = laptop_rt.pool.get_or_connect(office_id_legit).await.unwrap();
        let acl_err = legit_mux
            .open_tcp_stream(
                "10.88.77.66",
                80,
                laptop_rt.pool.outbound_token().as_deref(),
                StreamPriority::Normal,
            )
            .await
            .expect_err("Private LAN IP must be blocked when allow_subnets is empty");
        assert!(acl_err.to_string().contains("AclDenied"));
    }

    laptop_rt.shutdown().await;
    office_rt.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_grade_mixed_workload_and_priority_benchmark() {
    let tmp_dir = std::env::temp_dir().join(format!("xlink-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // High-speed TCP sink returning BLAKE3 hash of received stream
    let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = sink_listener.accept().await {
            tokio::spawn(async move {
                let mut hasher = blake3::Hasher::new();
                let mut buf = vec![0u8; 128 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                        }
                        Err(_) => return,
                    }
                }
                let digest = hasher.finalize();
                let _ = sock.write_all(digest.as_bytes()).await;
            });
        }
    });

    let udp_echo = spawn_udp_echo_server().await;

    let peer_b_cfg = test_base_config("node-b", Some("bench-key"), tmp_dir.join("b.key"));
    let peer_b = XlinkRuntime::start(peer_b_cfg).await.unwrap();
    let ticket_b = peer_b.pool.ticket().encode().unwrap();

    let peer_a_cfg = test_base_config("node-a", Some("bench-key"), tmp_dir.join("a.key"));
    let peer_a = XlinkRuntime::start(peer_a_cfg).await.unwrap();

    let id_b = peer_a.pool.resolve_or_register_peer(&ticket_b).unwrap();
    let mux = peer_a.pool.get_or_connect(id_b).await.unwrap();

    // Run 3 workloads SIMULTANEOUSLY over the single P2P QUIC connection:
    // 1) 64 MiB Bulk TCP transfer (BLAKE3 verified)
    // 2) 500 x 1316-byte UDP real-time media packets
    // 3) 30 x Interactive high-priority Ping probes measuring responsiveness under load
    let bulk_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let bulk_done_writer = bulk_done.clone();
    let mux_bulk = mux.clone();
    let bulk_task = tokio::spawn(async move {
        let total_bytes: usize = 64 * 1024 * 1024;
        let chunk: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
        let mut expected_hasher = blake3::Hasher::new();

        let start = Instant::now();
        let (mut send, mut recv) = mux_bulk
            .open_tcp_stream("127.0.0.1", sink_addr.port(), Some("bench-key"), StreamPriority::Bulk)
            .await
            .unwrap();

        let mut remaining = total_bytes;
        let mut chunks_sent = 0usize;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            expected_hasher.update(&chunk[..n]);
            send.write_all(&chunk[..n]).await.unwrap();
            remaining -= n;
            chunks_sent += 1;
            if chunks_sent % 2 == 0 {
                //每128KiB微步定速1ms(约600~900Mbps千兆级吞吐)，避免单次瞬发超出Linux非特权默认的212KB net.core.rmem_max导致回环UDP尾丢包
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        send.finish().unwrap();

        let mut remote_hash = [0u8; 32];
        recv.read_exact(&mut remote_hash).await.unwrap();
        bulk_done_writer.store(true, std::sync::atomic::Ordering::Release);
        let elapsed = start.elapsed();
        assert_eq!(&remote_hash, expected_hasher.finalize().as_bytes());
        (total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0)
    });

    let mux_udp = mux.clone();
    let udp_task = tokio::spawn(async move {
        let mut session = mux_udp
            .open_udp_datagram_session("127.0.0.1", udp_echo.port(), Some("bench-key"))
            .await
            .unwrap();
        let pkt = vec![0x7Eu8; 1316];
        let mut received = 0usize;
        for i in 0..400 {
            session.send_packet(&pkt).unwrap();
            if i % 16 == 15 {
                //按~168Mbps实时4K媒体流定速发包，避免在2核CI虚拟机并发4Gbps加密流时瞬时击穿OS默认212KB UDP接收缓冲
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            while session.rx.try_recv().is_ok() {
                received += 1;
            }
        }
        //在大流量Bulk流尚未排空前保持会话等待，排空后再留250ms收齐尾包，兼容debug与release双模式
        let deadline = tokio::time::Instant::now() + Duration::from_millis(4000);
        while received < 400 && tokio::time::Instant::now() < deadline {
            let wait_win = if !bulk_done.load(std::sync::atomic::Ordering::Acquire) {
                deadline.saturating_duration_since(tokio::time::Instant::now())
            } else {
                Duration::from_millis(250)
            };
            match tokio::time::timeout(wait_win, session.rx.recv()).await {
                Ok(Some(_)) => received += 1,
                _ => break,
            }
        }
        received
    });

    let mux_ping = mux.clone();
    let ping_task = tokio::spawn(async move {
        let mut latencies_ms = Vec::with_capacity(30);
        for _ in 0..30 {
            let rtt = mux_ping.ping(Some("bench-key")).await.unwrap();
            latencies_ms.push(rtt.as_secs_f64() * 1000.0);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        latencies_ms
    });

    let (bulk_mbps, udp_echoed, ping_samples) =
        tokio::try_join!(bulk_task, udp_task, ping_task).unwrap();
    let p50 = ping_samples[ping_samples.len() / 2];
    let p95 = ping_samples[(ping_samples.len() * 95) / 100];

    println!(
        "[Mixed Workload Result] 64MiB Bulk Throughput = {bulk_mbps:.1} Mbps | Concurrent UDP Echoed = {udp_echoed}/400 | Interactive Ping P50 = {p50:.2}ms, P95 = {p95:.2}ms"
    );
    assert!(bulk_mbps > 100.0, "Expected high throughput, got {bulk_mbps:.1} Mbps");
    assert!(udp_echoed >= 350, "Too many dropped loopback UDP datagrams: {udp_echoed}/400");

    // Also run the built-in `run_benchmark` engine
    let report = mux
        .run_benchmark(Some("bench-key"), Duration::from_millis(1200), 120)
        .await
        .unwrap();
    println!(
        "[Built-in Bench Report] Path={} | Stream={:.1} Mbps | 1316B UDP={:.1} Mbps (loss {:.2}%, jitter {:.3}ms)",
        report.path_kind,
        report.stream_throughput_mbps,
        report.udp_achieved_mbps,
        report.udp_loss_percent,
        report.udp_jitter_ms
    );
    assert!(report.stream_throughput_mbps > 100.0);
    assert!(report.udp_packets_received > 0);

    peer_a.shutdown().await;
    peer_b.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
