use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use iroh::EndpointId;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
};
use tracing::{debug, info};

use crate::{
    config::PeerRouter,
    net_bypass::{HIGH_BANDWIDTH_UDP_BUF_BYTES, bind_udp_on_physical_nic},
    pool::{PeerPool, UdpSessionHandle},
    protocol::StreamPriority,
};

const COPY_BUF_SIZE: usize = 256 * 1024;

/// Spawns a hybrid local gateway on `listen_addr` that transparently speaks:
/// 1. RFC 1928 SOCKS5 (`CONNECT` + `UDP ASSOCIATE`)
/// 2. HTTP `CONNECT` & plain HTTP proxy forwarding
/// 3. `<peer-alias>.xlink` virtual domain routing + subnet/domain-suffix routing
pub async fn spawn_hybrid_socks5_gateway(
    listen_addr: SocketAddr,
    pool: Arc<PeerPool>,
    router: Arc<PeerRouter>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("Failed to bind SOCKS5/HTTP gateway on {listen_addr}"))?;
    let actual_addr = listener.local_addr()?;

    info!(
        listen = %actual_addr,
        "Started hybrid SOCKS5 (TCP+UDP) & HTTP gateway (supports <alias>.xlink routing)"
    );

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, client_addr)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let pool_c = pool.clone();
            let router_c = router.clone();

            tokio::spawn(async move {
                let mut first = [0u8; 1];
                if stream.peek(&mut first).await.is_err() {
                    return;
                }
                let res = if first[0] == 0x05 {
                    handle_socks5_client(&mut stream, pool_c, router_c).await
                } else {
                    handle_http_proxy_client(&mut stream, pool_c, router_c).await
                };
                if let Err(e) = res {
                    debug!(client = %client_addr, "Gateway session ended: {e:#}");
                }
            });
        }
    });

    Ok((actual_addr, handle))
}

async fn handle_socks5_client(
    stream: &mut TcpStream,
    pool: Arc<PeerPool>,
    router: Arc<PeerRouter>,
) -> Result<()> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("Invalid SOCKS5 version");
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    // Reply: SOCKS5 No Authentication (0x00)
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 {
        bail!("Invalid SOCKS5 request version");
    }
    let cmd = req_head[1];
    let atyp = req_head[3];

    let target_host = read_socks5_host(stream, atyp).await?;
    let target_port = stream.read_u16().await?;

    match cmd {
        0x01 => {
            // CONNECT
            let (peer_id, remote_host, remote_port) =
                match resolve_route_with_pool(&router, &pool, &target_host, target_port) {
                    Ok(r) => r,
                    Err(e) => {
                        write_socks5_reply(stream, 0x04, SocketAddr::from(([0, 0, 0, 0], 0)))
                            .await?;
                        return Err(e);
                    }
                };

            let mux = match pool.get_or_connect(peer_id).await {
                Ok(m) => m,
                Err(e) => {
                    write_socks5_reply(stream, 0x04, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
                    return Err(e);
                }
            };

            let priority = StreamPriority::infer_for_port(remote_port);
            let tok = pool.outbound_token_for_peer(peer_id);
            match mux
                .open_tcp_stream(&remote_host, remote_port, tok.as_deref(), priority)
                .await
            {
                Ok((send, recv)) => {
                    write_socks5_reply(stream, 0x00, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
                    let mut quic_rw = tokio::io::join(recv, send);
                    let _ = tokio::io::copy_bidirectional_with_sizes(
                        stream,
                        &mut quic_rw,
                        COPY_BUF_SIZE,
                        COPY_BUF_SIZE,
                    )
                    .await;
                    Ok(())
                }
                Err(e) => {
                    write_socks5_reply(stream, 0x05, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
                    Err(e)
                }
            }
        }
        0x03 => {
            // UDP ASSOCIATE
            let bind_ip = stream.local_addr()?.ip();
            let std_udp = bind_udp_on_physical_nic(
                SocketAddr::new(bind_ip, 0),
                None,
                false,
                HIGH_BANDWIDTH_UDP_BUF_BYTES,
            )?;
            let relay_addr = std_udp.local_addr()?;
            let udp = Arc::new(UdpSocket::from_std(std_udp)?);

            write_socks5_reply(stream, 0x00, relay_addr).await?;
            run_socks5_udp_associate(stream, udp, pool, router).await
        }
        _ => {
            write_socks5_reply(stream, 0x07, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            bail!("Unsupported SOCKS5 command 0x{cmd:02x}")
        }
    }
}

async fn run_socks5_udp_associate(
    tcp_ctrl: &mut TcpStream,
    udp: Arc<UdpSocket>,
    pool: Arc<PeerPool>,
    router: Arc<PeerRouter>,
) -> Result<()> {
    let mut sessions: HashMap<(EndpointId, String, u16), UdpSessionHandle> = HashMap::new();
    let (reply_tx, mut reply_rx) = mpsc::channel::<(String, u16, Bytes)>(4096);
    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut udp_buf = vec![0u8; 65535];
    let mut tcp_eof = [0u8; 16];

    loop {
        tokio::select! {
            Ok((n, src)) = udp.recv_from(&mut udp_buf) => {
                if let Some(c) = client_udp_addr {
                    if src != c {
                        continue;
                    }
                } else {
                    client_udp_addr = Some(src);
                }

                let Ok((dst_host, dst_port, payload)) = parse_socks5_udp_packet(&udp_buf[..n]) else {
                    continue;
                };
                let Ok((peer_id, remote_host, remote_port)) =
                    resolve_route_with_pool(&router, &pool, &dst_host, dst_port)
                else {
                    continue;
                };

                let key = (peer_id, remote_host.clone(), remote_port);
                if !sessions.contains_key(&key)
                    && let Ok(mux) = pool.get_or_connect(peer_id).await
                    && let Ok(mut handle) = mux
                        .open_udp_datagram_session(
                            &remote_host,
                            remote_port,
                            pool.outbound_token_for_peer(peer_id).as_deref(),
                        )
                        .await
                {
                    // Spawn reply collector forwarding remote packets back with original dst header
                    let tx_c = reply_tx.clone();
                    let reply_host = dst_host.clone();

                    // Swap out `handle.rx` into a forwarder task while keeping `handle` alive in `sessions`
                    let (dummy_tx, dummy_rx) = mpsc::channel(1);
                    drop(dummy_tx);
                    let mut real_rx = std::mem::replace(&mut handle.rx, dummy_rx);
                    tokio::spawn(async move {
                        while let Some(back_pkt) = real_rx.recv().await {
                            if tx_c.send((reply_host.clone(), dst_port, back_pkt)).await.is_err() {
                                break;
                            }
                        }
                    });
                    sessions.insert(key.clone(), handle);
                }

                if let Some(handle) = sessions.get(&key) {
                    let _ = handle.send_packet(payload);
                }
            }
            Some((orig_host, orig_port, back_payload)) = reply_rx.recv() => {
                if let Some(c_addr) = client_udp_addr
                    && let Ok(wrapped) = encode_socks5_udp_packet(&orig_host, orig_port, &back_payload)
                {
                    let _ = udp.send_to(&wrapped, c_addr).await;
                }
            }
            res = tcp_ctrl.read(&mut tcp_eof) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
    Ok(())
}

async fn read_socks5_host(stream: &mut TcpStream, atyp: u8) -> Result<String> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ok(Ipv4Addr::from(b).to_string())
        }
        0x03 => {
            let len = stream.read_u8().await? as usize;
            let mut b = vec![0u8; len];
            stream.read_exact(&mut b).await?;
            Ok(String::from_utf8(b)?)
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            Ok(Ipv6Addr::from(b).to_string())
        }
        other => bail!("Unsupported SOCKS5 ATYP 0x{other:02x}"),
    }
}

async fn write_socks5_reply(stream: &mut TcpStream, rep: u8, bind_addr: SocketAddr) -> Result<()> {
    let mut buf = Vec::with_capacity(22);
    buf.extend_from_slice(&[0x05, rep, 0x00]);
    match bind_addr {
        SocketAddr::V4(v4) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    stream.write_all(&buf).await?;
    Ok(())
}

fn parse_socks5_udp_packet(pkt: &[u8]) -> Result<(String, u16, &[u8])> {
    if pkt.len() < 8 || pkt[2] != 0x00 {
        bail!("Unsupported fragmented or malformed SOCKS5 UDP header");
    }
    let atyp = pkt[3];
    match atyp {
        0x01 => {
            if pkt.len() < 10 {
                bail!("Truncated IPv4 SOCKS5 UDP header");
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Ok((ip.to_string(), port, &pkt[10..]))
        }
        0x03 => {
            let dlen = pkt[4] as usize;
            if pkt.len() < 5 + dlen + 2 {
                bail!("Truncated Domain SOCKS5 UDP header");
            }
            let host = std::str::from_utf8(&pkt[5..5 + dlen])?.to_string();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Ok((host, port, &pkt[7 + dlen..]))
        }
        0x04 => {
            if pkt.len() < 22 {
                bail!("Truncated IPv6 SOCKS5 UDP header");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&pkt[4..20]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Ok((ip.to_string(), port, &pkt[22..]))
        }
        _ => bail!("Invalid ATYP in SOCKS5 UDP packet"),
    }
}

fn encode_socks5_udp_packet(host: &str, port: u16, payload: &[u8]) -> Result<Bytes> {
    let mut buf = BytesMut::with_capacity(32 + payload.len());
    buf.put_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(1)
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                buf.put_u8(0x01);
                buf.put_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.put_u8(0x04);
                buf.put_slice(&v6.octets());
            }
        }
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            bail!("Host too long for SOCKS5 UDP");
        }
        buf.put_u8(0x03);
        buf.put_u8(hb.len() as u8);
        buf.put_slice(hb);
    }
    buf.put_u16(port);
    buf.put_slice(payload);
    Ok(buf.freeze())
}

async fn handle_http_proxy_client(
    stream: &mut TcpStream,
    pool: Arc<PeerPool>,
    router: Arc<PeerRouter>,
) -> Result<()> {
    let mut req_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            bail!("EOF reading HTTP proxy request");
        }
        req_buf.extend_from_slice(&tmp[..n]);
        if let Some(idx) = find_double_crlf(&req_buf) {
            break idx;
        }
        if req_buf.len() > 16 * 1024 {
            bail!("HTTP proxy header exceeded 16 KiB");
        }
    };

    let header_str = std::str::from_utf8(&req_buf[..header_end])?;
    let mut lines = header_str.split("\r\n");
    let first_line = lines.next().ok_or_else(|| anyhow!("Empty HTTP request"))?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().ok_or_else(|| anyhow!("Missing HTTP method"))?;
    let target_uri = parts.next().ok_or_else(|| anyhow!("Missing HTTP URI"))?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port_default(target_uri, 443)?;
        let (peer_id, remote_host, remote_port) =
            resolve_route_with_pool(&router, &pool, &host, port)?;
        let mux = pool.get_or_connect(peer_id).await?;
        let tok = pool.outbound_token_for_peer(peer_id);
        let (send, recv) = mux
            .open_tcp_stream(
                &remote_host,
                remote_port,
                tok.as_deref(),
                StreamPriority::infer_for_port(remote_port),
            )
            .await?;

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        let mut quic_rw = tokio::io::join(recv, send);
        if header_end < req_buf.len() {
            quic_rw.write_all(&req_buf[header_end..]).await?;
        }
        let _ = tokio::io::copy_bidirectional_with_sizes(
            stream,
            &mut quic_rw,
            COPY_BUF_SIZE,
            COPY_BUF_SIZE,
        )
        .await;
        Ok(())
    } else {
        // Plain HTTP proxy request (e.g. `GET http://office-mac.xlink:8080/status HTTP/1.1`)
        let parsed = url::Url::parse(target_uri)
            .context("Plain HTTP proxy requires absolute URL (e.g. http://office-mac.xlink:8080/)")?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("Missing host in HTTP proxy URL"))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let (peer_id, remote_host, remote_port) =
            resolve_route_with_pool(&router, &pool, host, port)?;
        let mux = pool.get_or_connect(peer_id).await?;
        let tok = pool.outbound_token_for_peer(peer_id);
        let (mut send, recv) = mux
            .open_tcp_stream(
                &remote_host,
                remote_port,
                tok.as_deref(),
                StreamPriority::Normal,
            )
            .await?;

        let mut path_and_query = parsed.path().to_string();
        if let Some(q) = parsed.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }

        let mut rebuilt = format!("{method} {path_and_query} {version}\r\n");
        for line in lines {
            if !line.is_empty() && !line.to_ascii_lowercase().starts_with("proxy-") {
                rebuilt.push_str(line);
                rebuilt.push_str("\r\n");
            }
        }
        rebuilt.push_str("\r\n");

        send.write_all(rebuilt.as_bytes()).await?;
        if header_end < req_buf.len() {
            send.write_all(&req_buf[header_end..]).await?;
        }

        let mut quic_rw = tokio::io::join(recv, send);
        let _ = tokio::io::copy_bidirectional_with_sizes(
            stream,
            &mut quic_rw,
            COPY_BUF_SIZE,
            COPY_BUF_SIZE,
        )
        .await;
        Ok(())
    }
}

fn resolve_route_with_pool(
    router: &PeerRouter,
    pool: &PeerPool,
    host: &str,
    port: u16,
) -> Result<(EndpointId, String, u16)> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.to_ascii_lowercase().ends_with(".xlink") {
        let peer_id = pool.resolve_xlink_domain_peer(clean)?;
        return Ok((peer_id, "127.0.0.1".to_string(), port));
    }
    if let Ok(v6) = clean.parse::<Ipv6Addr>()
        && let Some(entry) = pool.ula_plan().by_ip.get(&v6)
    {
        if pool.is_peer_revoked_in_network(entry.peer_id, &entry.network_id) {
            bail!("目标节点 {} 已被移出网络组并吊销访问权限", entry.alias);
        }
        return Ok((entry.peer_id, "127.0.0.1".to_string(), port));
    }
    let (peer_id, remote_host, remote_port) = router.resolve_route(host, port)?;
    if pool.is_peer_revoked_anywhere(peer_id) {
        bail!("目标节点已被移出网络组并吊销访问权限");
    }
    Ok((peer_id, remote_host, remote_port))
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_host_port_default(authority: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (v6, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("Malformed IPv6 authority '{authority}'"))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse()?
        } else {
            default_port
        };
        return Ok((v6.to_string(), port));
    }
    if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((h.to_string(), port));
    }
    Ok((authority.to_string(), default_port))
}
