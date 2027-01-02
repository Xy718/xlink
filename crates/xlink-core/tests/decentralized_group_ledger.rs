use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
use xlink_core::{
    XlinkRuntime,
    config::{OverlayNetworkConfig, PeerConfig, RelayStrategy, Socks5Section, XlinkConfig},
    ipc::DaemonController,
    ledger::{GroupRole, NetworkGovernanceMode},
    protocol::StreamPriority,
};

fn build_test_node_cfg(base_dir: &PathBuf, name: &str, with_socks5: bool) -> (PathBuf, XlinkConfig) {
    let node_dir = base_dir.join(name);
    fs::create_dir_all(&node_dir).unwrap();
    let cfg_path = node_dir.join("xlink.toml");

    let mut cfg = XlinkConfig::default();
    cfg.node.name = Some(name.to_string());
    cfg.node.key_file = Some(node_dir.join("node.key"));
    cfg.node.bind_port = 0;
    cfg.node.loopback_only = true;
    cfg.node.bypass_vpn = false;
    cfg.node.enable_dht = false;
    cfg.node.enable_pkarr_https = false;
    cfg.node.auto_connect = false;
    cfg.node.relay_mode = RelayStrategy::Disabled;
    cfg.update.auto_check = false;
    cfg.socks5 = if with_socks5 {
        Some(Socks5Section {
            listen: "127.0.0.1:0".parse().unwrap(),
            default_peer: None,
        })
    } else {
        None
    };
    cfg.save(&cfg_path).unwrap();
    (cfg_path, cfg)
}

async fn boot_controller(cfg_path: PathBuf, cfg: XlinkConfig) -> Arc<DaemonController> {
    let rt = Arc::new(XlinkRuntime::start(cfg).await.unwrap());
    let (ctrl, _rx) = DaemonController::new(rt, Some(cfg_path));
    ctrl
}

fn encode_dns_aaaa_query(id: u16, qname: &str) -> Vec<u8> {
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
    out.extend_from_slice(&28u16.to_be_bytes()); //AAAA
    out.extend_from_slice(&1u16.to_be_bytes()); //IN
    out
}

async fn http_get_via_socks5(socks5_addr: SocketAddr, virtual_host: &str, port: u16) -> String {
    let mut stream = TcpStream::connect(socks5_addr).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method_rep = [0u8; 2];
    stream.read_exact(&mut method_rep).await.unwrap();
    assert_eq!(method_rep, [0x05, 0x00]);

    let host_bytes = virtual_host.as_bytes();
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.unwrap();

    let mut rep_hdr = [0u8; 4];
    stream.read_exact(&mut rep_hdr).await.unwrap();
    assert_eq!(rep_hdr[1], 0x00, "SOCKS5 CONNECT到虚拟域名应成功");
    match rep_hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.unwrap();
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.unwrap();
        }
        other => panic!("unexpected SOCKS5 atyp {other}"),
    }

    let http_req = format!("GET / HTTP/1.1\r\nHost: {virtual_host}\r\nConnection: close\r\n\r\n");
    stream.write_all(http_req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    resp
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_offline_onboarding_anti_unauthorized_invite_and_targeted_pass_protection() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "xlink-ledger-offline-e2e-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    //在office-mac节点宿主机回环上启动一个真实HTTP后端服务，验证新成员在群主离线时入组后能直接跑通真实TCP业务流量
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let http_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = "hello-from-office-mac-zero-server";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    //1.创世群主mac-owner创建签名账本网络组team-core
    let (owner_path, mut owner_cfg) = build_test_node_cfg(&tmp_dir, "mac-owner", false);
    owner_cfg.networks.insert(
        "team-core".to_string(),
        OverlayNetworkConfig {
            name: "核心研发组".to_string(),
            ula_subnet: Some("fd61:2233:4455:6677::/64".to_string()),
            token: Some("team-core-group-psk-token-0123456789abcdef".to_string()),
            enabled: true,
            governance: NetworkGovernanceMode::Ledger,
            genesis_hash: None,
        },
    );
    owner_cfg.save(&owner_path).unwrap();
    let owner_ctrl = boot_controller(owner_path, owner_cfg).await;

    //2.群主签发第一张邀请码给office-mac，office-mac入组并与群主完成双向MeshSync握手转正
    let invite_for_office = owner_ctrl
        .export_group_invite("team-core", None, Some("office-mac".to_string()), Some(3600))
        .await
        .unwrap();
    assert!(invite_for_office.starts_with("xlknet2:"));

    let (office_path, office_cfg) = build_test_node_cfg(&tmp_dir, "office-mac", false);
    let office_ctrl = boot_controller(office_path, office_cfg).await;
    office_ctrl
        .join_group_invite(&invite_for_office, None, true)
        .await
        .unwrap();

    let owner_id = owner_ctrl.runtime().await.pool.node_id();
    let office_rt = office_ctrl.runtime().await;
    let mux_to_owner = office_rt.pool.get_or_connect(owner_id).await.unwrap();
    let tok = office_rt.pool.outbound_token_for_peer(owner_id);
    mux_to_owner.ping(tok.as_deref()).await.unwrap();
    office_rt.pool.sync_all_connected_peers().await;

    //3.准备即将受邀的目标设备partner-dev(仅预生成公钥，尚未入组)
    let (partner_path, partner_cfg) = build_test_node_cfg(&tmp_dir, "partner-dev", false);
    let partner_ctrl = boot_controller(partner_path, partner_cfg).await;
    let partner_id = partner_ctrl.runtime().await.pool.node_id();

    //群主在关机离线前依次签发:
    //(a)一张24小时限时邀请码(自动内置mac-owner与office-mac双引导节点)
    let timed_invite = owner_ctrl
        .export_group_invite("team-core", None, None, Some(86400))
        .await
        .unwrap();
    //(b)一张绑定partner-dev公钥的定向通行证
    let targeted_invite = owner_ctrl
        .export_group_invite(
            "team-core",
            Some(partner_id.to_string()),
            Some("partner-dev".to_string()),
            Some(0),
        )
        .await
        .unwrap();
    //(c)一张随后立即作废的邀请码，验证作废记录同步至office-mac后离线亦不可用
    let revoked_invite = owner_ctrl
        .export_group_invite("team-core", None, None, Some(86400))
        .await
        .unwrap();
    let owner_st = owner_ctrl.runtime().await.status().await;
    let team_rep = owner_st
        .overlay_networks
        .iter()
        .find(|n| n.id == "team-core")
        .unwrap();
    let newest_grant_id = team_rep.issued_grants[0].grant_id.clone();
    owner_ctrl
        .revoke_group_grant("team-core", &newest_grant_id)
        .await
        .unwrap();
    //确保office-mac已收到最新CRDT账本(含grant作废记录)
    office_ctrl
        .runtime()
        .await
        .pool
        .sync_all_connected_peers()
        .await;

    //4.群主彻底关机下线!后续全流程均在创世群主100%离线状态下完成
    let office_ticket = office_ctrl.runtime().await.status().await.ticket;
    let office_id = office_ctrl.runtime().await.pool.node_id();
    owner_ctrl.shutdown_all().await;

    //5.验证普通成员office-mac无法私自签发邀请码拉人
    let unauthorized_export = office_ctrl
        .export_group_invite("team-core", None, None, Some(3600))
        .await;
    assert!(
        unauthorized_export.is_err(),
        "普通成员严禁私自签发xlknet2邀请码"
    );

    //6.验证入侵者intruder-eve:
    //  - 盗用绑定partner-dev公钥的定向通行证在本地导入即被拒
    //  - 导入签发后已被群主作废的邀请码尝试连接在线节点office-mac时，被office-mac同步的CRDT作废黑名单当场拦截
    //  - 即使偷到原始组PSK密钥强行直连office-mac，亦被第二层QUIC账本流鉴权拦截
    let (eve_path, mut eve_cfg) = build_test_node_cfg(&tmp_dir, "intruder-eve", false);
    let eve_ctrl = boot_controller(eve_path.clone(), eve_cfg.clone()).await;
    assert!(
        eve_ctrl
            .join_group_invite(&targeted_invite, None, false)
            .await
            .is_err(),
        "绑定他人设备公钥的定向通行证被盗转发时必须拒绝"
    );

    eve_ctrl
        .join_group_invite(&revoked_invite, None, false)
        .await
        .unwrap();
    let eve_revoked_connect = async {
        let eve_rt_rev = eve_ctrl.runtime().await;
        let mux = eve_rt_rev.pool.get_or_connect(office_id).await?;
        let tok = eve_rt_rev.pool.outbound_token_for_peer(office_id);
        mux.ping(tok.as_deref()).await
    }
    .await;
    assert!(
        eve_revoked_connect.is_err(),
        "持已作废邀请码连接在线成员office-mac时必须被CRDT作废记录拦截"
    );

    //模拟入侵者直接拿到泄露的组PSK密钥写入配置并强行拨号office-mac
    eve_cfg = eve_ctrl.effective_config().await;
    eve_cfg.networks.insert(
        "team-core".to_string(),
        OverlayNetworkConfig {
            name: "核心研发组".to_string(),
            ula_subnet: None,
            token: Some("team-core-group-psk-token-0123456789abcdef".to_string()),
            enabled: true,
            governance: NetworkGovernanceMode::Psk,
            genesis_hash: None,
        },
    );
    eve_cfg.peers.insert(
        "office-mac".to_string(),
        PeerConfig {
            ticket: Some(office_ticket),
            network: Some("team-core".to_string()),
            ..Default::default()
        },
    );
    eve_ctrl.apply_config(eve_cfg, false).await.unwrap();
    let eve_rt = eve_ctrl.runtime().await;
    let eve_attempt = async {
        let mux = eve_rt.pool.get_or_connect(office_id).await?;
        let tok = eve_rt.pool.outbound_token_for_peer(office_id);
        mux.open_tcp_stream("127.0.0.1", http_port, tok.as_deref(), StreamPriority::Normal)
            .await
    }
    .await;
    assert!(
        eve_attempt.is_err(),
        "未持有群主签名通行证的节点即使知道组PSK也必须被QUIC流ACL拦截"
    );
    eve_ctrl.shutdown_all().await;

    //7.验证合法新成员home-win在群主离线时凭限时xlknet2邀请码通过在线成员office-mac零服务器验签入组，并直接跑通SOCKS5虚拟域名HTTP流量!
    let (win_path, win_cfg) = build_test_node_cfg(&tmp_dir, "home-win", true);
    let win_ctrl = boot_controller(win_path, win_cfg).await;
    win_ctrl
        .join_group_invite(&timed_invite, None, true)
        .await
        .unwrap();

    let win_rt = win_ctrl.runtime().await;
    let win_mux = win_rt.pool.get_or_connect(office_id).await.unwrap();
    let win_tok = win_rt.pool.outbound_token_for_peer(office_id);
    win_mux.ping(win_tok.as_deref()).await.unwrap();

    let s5_addr = win_rt.socks5_addr.expect("home-win SOCKS5 gateway active");
    let http_resp = http_get_via_socks5(s5_addr, "office-mac.xlink", http_port).await;
    assert!(
        http_resp.contains("hello-from-office-mac-zero-server"),
        "新成员离线验签入组后应能通过office-mac.xlink访问真实TCP服务, 实际响应: {http_resp}"
    );

    //同时验证office-mac无需手动改xlink.toml即可反向解析并Ping通新入组的home-win.xlink!
    let resolved_win_on_office = office_ctrl
        .runtime()
        .await
        .pool
        .resolve_xlink_domain_peer("home-win.xlink")
        .unwrap();
    assert_eq!(resolved_win_on_office, win_rt.pool.node_id());

    //8.验证partner-dev在群主仍离线时凭定向通行证同样顺利通过office-mac入组互通
    partner_ctrl
        .join_group_invite(&targeted_invite, None, true)
        .await
        .unwrap();
    let partner_rt = partner_ctrl.runtime().await;
    let p_mux = partner_rt.pool.get_or_connect(office_id).await.unwrap();
    let p_tok = partner_rt.pool.outbound_token_for_peer(office_id);
    p_mux.ping(p_tok.as_deref()).await.unwrap();

    http_task.abort();
    partner_ctrl.shutdown_all().await;
    win_ctrl.shutdown_all().await;
    office_ctrl.shutdown_all().await;
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn co_owner_offline_concurrent_crdt_convergence_instant_kick_and_broken_founder_recovery() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "xlink-ledger-coowner-crdt-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    //1.mac-owner建组prod-mesh，接纳win-co-owner与peer-c，并将win-co-owner提升为联合群主(Co-Owner)
    let (mac_path, mut mac_cfg) = build_test_node_cfg(&tmp_dir, "mac-owner", false);
    mac_cfg.networks.insert(
        "prod-mesh".to_string(),
        OverlayNetworkConfig {
            name: "生产运维组".to_string(),
            ula_subnet: Some("fd72:8899:aabb:ccdd::/64".to_string()),
            token: Some("prod-mesh-psk-token-abcdef0123456789".to_string()),
            enabled: true,
            governance: NetworkGovernanceMode::Ledger,
            genesis_hash: None,
        },
    );
    mac_cfg.save(&mac_path).unwrap();
    let mac_ctrl = boot_controller(mac_path.clone(), mac_cfg).await;
    let mac_id = mac_ctrl.runtime().await.pool.node_id();

    let inv_win = mac_ctrl
        .export_group_invite("prod-mesh", None, Some("win-co-owner".to_string()), Some(3600))
        .await
        .unwrap();
    let inv_c = mac_ctrl
        .export_group_invite("prod-mesh", None, Some("peer-c".to_string()), Some(3600))
        .await
        .unwrap();

    let (win_path, mut win_cfg) = build_test_node_cfg(&tmp_dir, "win-co-owner", false);
    win_cfg.virtual_dns.enabled = true;
    win_cfg.virtual_dns.dns_listen = "127.0.0.1:0".parse().unwrap();
    win_cfg.virtual_dns.sync_hosts = false;
    win_cfg.virtual_dns.install_system_resolver = false;
    win_cfg.save(&win_path).unwrap();
    let win_ctrl = boot_controller(win_path.clone(), win_cfg).await;
    let win_id = win_ctrl.runtime().await.pool.node_id();
    win_ctrl.join_group_invite(&inv_win, None, true).await.unwrap();

    let (c_path, c_cfg) = build_test_node_cfg(&tmp_dir, "peer-c", false);
    let c_ctrl = boot_controller(c_path, c_cfg).await;
    let c_id = c_ctrl.runtime().await.pool.node_id();
    c_ctrl.join_group_invite(&inv_c, None, true).await.unwrap();

    //三节点握手同步，mac-owner将win-co-owner一键提升为联合群主(免拷贝任何owner.key私钥文件)
    let _ = win_ctrl.runtime().await.pool.get_or_connect(mac_id).await.unwrap();
    let _ = c_ctrl.runtime().await.pool.get_or_connect(mac_id).await.unwrap();
    let _ = c_ctrl.runtime().await.pool.get_or_connect(win_id).await.unwrap();
    mac_ctrl
        .set_group_member_role("prod-mesh", &win_id.to_string(), Some("win-co-owner".to_string()), GroupRole::Owner)
        .await
        .unwrap();
    win_ctrl.runtime().await.pool.sync_all_connected_peers().await;
    c_ctrl.runtime().await.pool.sync_all_connected_peers().await;

    let win_st_before = win_ctrl.runtime().await.status().await;
    let prod_on_win = win_st_before
        .overlay_networks
        .iter()
        .find(|n| n.id == "prod-mesh")
        .unwrap();
    assert_eq!(prod_on_win.owner_count, 2);
    assert_eq!(prod_on_win.local_role.as_deref(), Some("owner"));

    //确认踢人前win-co-owner的本地Split-DNS能够正常解析peer-c.xlink的AAAA记录
    let dns_addr: SocketAddr = win_st_before
        .virtual_dns
        .dns_listen
        .as_deref()
        .unwrap()
        .parse()
        .unwrap();
    let dns_cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q_pkt = encode_dns_aaaa_query(0x3101, "peer-c.xlink");
    dns_cli.send_to(&q_pkt, dns_addr).await.unwrap();
    let mut dns_buf = [0u8; 512];
    let (n_before, _) = dns_cli.recv_from(&mut dns_buf).await.unwrap();
    assert_eq!(dns_buf[3] & 0x0f, 0, "踢人前peer-c.xlink应返回NOERROR");
    assert_eq!(u16::from_be_bytes([dns_buf[6], dns_buf[7]]), 1, "踢人前应返回1条AAAA记录");
    let _ = n_before;

    //2.模拟双群主离线分区并发编辑:
    //  先让win-co-owner离线，mac-owner在线踢掉peer-c并验证毫秒级断流
    win_ctrl.shutdown_all().await;

    mac_ctrl
        .kick_group_member("prod-mesh", &c_id.to_string(), Some("违规设备清退".to_string()), true)
        .await
        .unwrap();

    //被踢出的peer-c立即无法再Ping通mac-owner
    let c_rt = c_ctrl.runtime().await;
    let mut kicked_blocked = false;
    for _ in 0..10 {
        let res = async {
            let mux = c_rt.pool.get_or_connect(mac_id).await?;
            let tok = c_rt.pool.outbound_token_for_peer(mac_id);
            mux.ping(tok.as_deref()).await
        }
        .await;
        if res.is_err() {
            kicked_blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(kicked_blocked, "被踢节点peer-c的活跃QUIC连接与后续请求必须被立即阻断");

    //现在关闭mac-owner，唤醒尚未得知踢人事件的win-co-owner，让win-co-owner离线并发邀请并任命peer-d为管理员
    let saved_mac_cfg = mac_ctrl.effective_config().await;
    mac_ctrl.shutdown_all().await;

    let reloaded_win_cfg = XlinkConfig::load(&win_path).unwrap();
    let win_ctrl_2 = boot_controller(win_path.clone(), reloaded_win_cfg).await;
    let inv_d = win_ctrl_2
        .export_group_invite("prod-mesh", None, Some("peer-d".to_string()), Some(3600))
        .await
        .unwrap();

    let (d_path, d_cfg) = build_test_node_cfg(&tmp_dir, "peer-d", false);
    let d_ctrl = boot_controller(d_path, d_cfg).await;
    let d_id = d_ctrl.runtime().await.pool.node_id();
    d_ctrl.join_group_invite(&inv_d, None, true).await.unwrap();
    let _ = d_ctrl.runtime().await.pool.get_or_connect(win_id).await.unwrap();
    win_ctrl_2
        .set_group_member_role("prod-mesh", &d_id.to_string(), Some("peer-d".to_string()), GroupRole::Admin)
        .await
        .unwrap();

    //3.重启mac-owner恢复双群主联网，触发G-Set CRDT双向求并集收敛!
    let mut mac_re_cfg = saved_mac_cfg;
    let win_ticket_2 = win_ctrl_2.runtime().await.status().await.ticket;
    mac_re_cfg.peers.insert(
        "win-co-owner".to_string(),
        PeerConfig {
            ticket: Some(win_ticket_2),
            network: Some("prod-mesh".to_string()),
            ..Default::default()
        },
    );
    mac_re_cfg.save(&mac_path).unwrap();
    let mac_ctrl_2 = boot_controller(mac_path.clone(), mac_re_cfg).await;

    let _ = mac_ctrl_2.runtime().await.pool.get_or_connect(win_id).await.unwrap();
    mac_ctrl_2.runtime().await.pool.sync_all_connected_peers().await;
    win_ctrl_2.runtime().await.pool.sync_all_connected_peers().await;
    d_ctrl.runtime().await.pool.sync_all_connected_peers().await;

    //等待异步fanout收敛
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let m_st = mac_ctrl_2.runtime().await.status().await;
        let w_st = win_ctrl_2.runtime().await.status().await;
        let m_net = m_st.overlay_networks.iter().find(|n| n.id == "prod-mesh").unwrap();
        let w_net = w_st.overlay_networks.iter().find(|n| n.id == "prod-mesh").unwrap();
        if m_net.revoked_count == 1
            && w_net.revoked_count == 1
            && m_net.members.iter().any(|m| m.peer_id == d_id.to_string() && m.member_role.as_deref() == Some("admin"))
        {
            break;
        }
        assert!(Instant::now() < deadline, "双群主离线并发CRDT账本应在3s内完全一致收敛");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    //验证收敛后:
    //(a)win-co-owner上peer-c.xlink的Split-DNS解析已立即变为NXDOMAIN(rcode=3)!
    let win_st_after = win_ctrl_2.runtime().await.status().await;
    let dns_addr_2: SocketAddr = win_st_after
        .virtual_dns
        .dns_listen
        .as_deref()
        .unwrap()
        .parse()
        .unwrap();
    let q_pkt_2 = encode_dns_aaaa_query(0x3102, "peer-c.xlink");
    dns_cli.send_to(&q_pkt_2, dns_addr_2).await.unwrap();
    let _ = dns_cli.recv_from(&mut dns_buf).await.unwrap();
    assert_eq!(
        dns_buf[3] & 0x0f,
        3,
        "CRDT同步踢人后win-co-owner的Split-DNS必须对peer-c.xlink立即返回NXDOMAIN"
    );

    //(b)peer-c尝试凭win-co-owner重启后的最新真实端点地址重连亦被签名账本吊销黑名单拒绝
    let mut c_re_cfg = c_ctrl.effective_config().await;
    c_re_cfg.peers.insert(
        "win-co-owner".to_string(),
        PeerConfig {
            ticket: Some(win_ctrl_2.runtime().await.status().await.ticket),
            network: Some("prod-mesh".to_string()),
            ..Default::default()
        },
    );
    c_ctrl.apply_config(c_re_cfg, false).await.unwrap();
    let c_retry_win = async {
        let mux = c_ctrl.runtime().await.pool.get_or_connect(win_id).await?;
        let tok = c_ctrl.runtime().await.pool.outbound_token_for_peer(win_id);
        mux.ping(tok.as_deref()).await
    }
    .await;
    assert!(c_retry_win.is_err(), "被踢节点peer-c不得重连联合群主win-co-owner");

    //4.模拟创世群主mac-owner笔记本硬盘彻底报废:联合群主win-co-owner可直接吊销mac-owner公钥，网络组零单点继续自治!
    mac_ctrl_2.shutdown_all().await;
    win_ctrl_2
        .kick_group_member(
            "prod-mesh",
            &mac_id.to_string(),
            Some("创世笔记本故障报废吊销".to_string()),
            true,
        )
        .await
        .unwrap();
    d_ctrl.runtime().await.pool.sync_all_connected_peers().await;

    let final_win_st = win_ctrl_2.runtime().await.status().await;
    let final_net = final_win_st
        .overlay_networks
        .iter()
        .find(|n| n.id == "prod-mesh")
        .unwrap();
    assert_eq!(final_net.owner_count, 1);
    assert_eq!(final_net.revoked_count, 2);

    //仅剩最后1台群主时禁止自删，防止网络组锁死
    assert!(
        win_ctrl_2
            .kick_group_member("prod-mesh", &win_id.to_string(), None, false)
            .await
            .is_err()
    );

    c_ctrl.shutdown_all().await;
    d_ctrl.shutdown_all().await;
    win_ctrl_2.shutdown_all().await;
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inplace_upgrade_legacy_psk_group_to_signed_ledger_preserves_existing_tunnel() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "xlink-ledger-upgrade-psk-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let (a_path, mut a_cfg) = build_test_node_cfg(&tmp_dir, "node-alpha", false);
    a_cfg.networks.insert(
        "legacy-net".to_string(),
        OverlayNetworkConfig {
            name: "存量PSK网络组".to_string(),
            ula_subnet: None,
            token: Some("legacy-shared-psk-0011223344556677".to_string()),
            enabled: true,
            governance: NetworkGovernanceMode::Psk,
            genesis_hash: None,
        },
    );
    a_cfg.save(&a_path).unwrap();
    let a_ctrl = boot_controller(a_path, a_cfg).await;
    let a_id = a_ctrl.runtime().await.pool.node_id();

    let legacy_invite = a_ctrl
        .export_group_invite("legacy-net", None, None, None)
        .await
        .unwrap();
    assert!(
        legacy_invite.starts_with("xlknet1:"),
        "PSK模式网络组必须保持xlknet1向后兼容邀请码"
    );

    let (b_path, b_cfg) = build_test_node_cfg(&tmp_dir, "node-beta", false);
    let b_ctrl = boot_controller(b_path, b_cfg).await;
    b_ctrl
        .join_group_invite(&legacy_invite, None, true)
        .await
        .unwrap();

    let b_rt = b_ctrl.runtime().await;
    let b_mux = b_rt.pool.get_or_connect(a_id).await.unwrap();
    let b_tok = b_rt.pool.outbound_token_for_peer(a_id);
    b_mux.ping(b_tok.as_deref()).await.unwrap();
    b_rt.pool.sync_all_connected_peers().await;

    //原地将legacy-net升级为群主签名账本托管
    a_ctrl
        .upgrade_group_to_ledger("legacy-net", true)
        .await
        .unwrap();

    //存量已连入成员node-beta已被自动吸纳进创世成员表，既有连通不受中断
    let b_rt_after = b_ctrl.runtime().await;
    let b_mux_after = b_rt_after.pool.get_or_connect(a_id).await.unwrap();
    b_mux_after.ping(b_tok.as_deref()).await.unwrap();

    //升级后导出的新邀请码自动切换为xlknet2签名账本格式，且未受邀外部节点仅凭旧xlknet1无法再闯入
    let upgraded_invite = a_ctrl
        .export_group_invite("legacy-net", None, None, Some(3600))
        .await
        .unwrap();
    assert!(upgraded_invite.starts_with("xlknet2:"));

    let (out_path, out_cfg) = build_test_node_cfg(&tmp_dir, "outsider", false);
    let out_ctrl = boot_controller(out_path, out_cfg).await;
    out_ctrl
        .join_group_invite(&legacy_invite, None, false)
        .await
        .unwrap();
    let outsider_ping = async {
        let out_rt = out_ctrl.runtime().await;
        let mux = out_rt.pool.get_or_connect(a_id).await?;
        let tok = out_rt.pool.outbound_token_for_peer(a_id);
        mux.ping(tok.as_deref()).await
    }
    .await;
    assert!(
        outsider_ping.is_err(),
        "升级为签名账本托管后，外部节点不得再凭旧PSK邀请码未授权接入"
    );

    out_ctrl.shutdown_all().await;
    b_ctrl.shutdown_all().await;
    a_ctrl.shutdown_all().await;
    let _ = fs::remove_dir_all(&tmp_dir);
}
