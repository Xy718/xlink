use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use bytes::Bytes;
use iroh::EndpointId;
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
};
use tracing::{debug, info, warn};

use crate::{
    config::{ForwardProto, PortMappingRule},
    net_bypass::{HIGH_BANDWIDTH_UDP_BUF_BYTES, bind_udp_on_physical_nic},
    pool::{PeerPool, pump_reliable_udp_stream},
    protocol::StreamPriority,
};

const COPY_BUF_SIZE: usize = 256 * 1024;

/// Spawns a local forward listener (`-L`) mapping local TCP or UDP traffic to `peer_id`.
/// Returns `(actual_bound_addr, background_task_handle)`.
pub async fn spawn_forward_listener(
    pool: Arc<PeerPool>,
    peer_id: EndpointId,
    rule: PortMappingRule,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    match rule.proto {
        ForwardProto::Tcp => spawn_tcp_forward(pool, peer_id, rule).await,
        ForwardProto::UdpDatagram => spawn_udp_datagram_forward(pool, peer_id, rule),
        ForwardProto::UdpStream => spawn_udp_reliable_forward(pool, peer_id, rule),
    }
}

async fn spawn_tcp_forward(
    pool: Arc<PeerPool>,
    peer_id: EndpointId,
    rule: PortMappingRule,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(rule.listen_addr)
        .await
        .with_context(|| format!("Failed to bind local TCP forward port {}", rule.listen_addr))?;
    let actual_addr = listener.local_addr()?;
    info!(
        listen = %actual_addr,
        target = %format!("{}:{}", rule.target_host, rule.target_port),
        peer = %peer_id.fmt_short(),
        "Started TCP forward listener (-L)"
    );

    let handle = tokio::spawn(async move {
        let priority = StreamPriority::infer_for_port(rule.target_port);
        while let Ok((mut inbound, client_addr)) = listener.accept().await {
            let _ = inbound.set_nodelay(true);
            let pool_clone = pool.clone();
            let target_host = rule.target_host.clone();
            let target_port = rule.target_port;

            tokio::spawn(async move {
                let mux = match pool_clone.get_or_connect(peer_id).await {
                    Ok(m) => m,
                    Err(e) => {
                        warn!(client = %client_addr, "P2P connect failed for TCP forward: {e:#}");
                        return;
                    }
                };
                let tok = pool_clone.outbound_token_for_peer(peer_id);
                match mux
                    .open_tcp_stream(
                        &target_host,
                        target_port,
                        tok.as_deref(),
                        priority,
                    )
                    .await
                {
                    Ok((send, recv)) => {
                        let mut quic_rw = tokio::io::join(recv, send);
                        let _ = tokio::io::copy_bidirectional_with_sizes(
                            &mut inbound,
                            &mut quic_rw,
                            COPY_BUF_SIZE,
                            COPY_BUF_SIZE,
                        )
                        .await;
                    }
                    Err(e) => {
                        debug!(client = %client_addr, "Remote TCP tunnel open failed: {e:#}");
                    }
                }
            });
        }
    });

    Ok((actual_addr, handle))
}

fn spawn_udp_datagram_forward(
    pool: Arc<PeerPool>,
    peer_id: EndpointId,
    rule: PortMappingRule,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let std_udp = bind_udp_on_physical_nic(
        rule.listen_addr,
        None,
        false,
        HIGH_BANDWIDTH_UDP_BUF_BYTES,
    )
    .with_context(|| format!("Failed to bind local UDP forward port {}", rule.listen_addr))?;
    let actual_addr = std_udp.local_addr()?;
    let local_udp = Arc::new(UdpSocket::from_std(std_udp)?);

    info!(
        listen = %actual_addr,
        target = %format!("{}:{}", rule.target_host, rule.target_port),
        peer = %peer_id.fmt_short(),
        "Started zero-HoL-blocking UDP datagram forward listener (-L)"
    );

    let handle = tokio::spawn(async move {
        let mut client_sessions: HashMap<SocketAddr, (mpsc::Sender<Bytes>, Instant)> =
            HashMap::new();
        let mut buf = vec![0u8; 65535];
        let mut cleanup_ticker = tokio::time::interval(Duration::from_secs(30));

        loop {
            tokio::select! {
                Ok((n, client_sa)) = local_udp.recv_from(&mut buf) => {
                    let pkt = Bytes::copy_from_slice(&buf[..n]);
                    let mut needs_new = true;
                    if let Some((tx, last_seen)) = client_sessions.get_mut(&client_sa) {
                        *last_seen = Instant::now();
                        if tx.try_send(pkt.clone()).is_ok() {
                            needs_new = false;
                        }
                    }

                    if needs_new {
                        let (tx, mut rx) = mpsc::channel::<Bytes>(4096);
                        let _ = tx.try_send(pkt);
                        client_sessions.insert(client_sa, (tx, Instant::now()));

                        let pool_c = pool.clone();
                        let udp_c = local_udp.clone();
                        let target_host = rule.target_host.clone();
                        let target_port = rule.target_port;

                        tokio::spawn(async move {
                            let mux = match pool_c.get_or_connect(peer_id).await {
                                Ok(m) => m,
                                Err(e) => {
                                    warn!("P2P connect failed for UDP forward: {e:#}");
                                    return;
                                }
                            };
                            let tok = pool_c.outbound_token_for_peer(peer_id);
                            let mut session = match mux
                                .open_udp_datagram_session(
                                    &target_host,
                                    target_port,
                                    tok.as_deref(),
                                )
                                .await
                            {
                                Ok(s) => s,
                                Err(e) => {
                                    warn!("Remote UDP session open failed: {e:#}");
                                    return;
                                }
                            };

                            let idle_limit = Duration::from_secs(180);
                            let mut last_active = Instant::now();
                            let mut idle_check = tokio::time::interval(Duration::from_secs(30));

                            loop {
                                tokio::select! {
                                    Some(out_pkt) = rx.recv() => {
                                        last_active = Instant::now();
                                        if session.send_packet(&out_pkt).is_err() {
                                            break;
                                        }
                                    }
                                    Some(in_pkt) = session.rx.recv() => {
                                        last_active = Instant::now();
                                        let _ = udp_c.send_to(&in_pkt, client_sa).await;
                                    }
                                    _ = idle_check.tick() => {
                                        if last_active.elapsed() > idle_limit {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
                _ = cleanup_ticker.tick() => {
                    client_sessions.retain(|_, (tx, ts)| !tx.is_closed() && ts.elapsed() < Duration::from_secs(180));
                }
            }
        }
    });

    Ok((actual_addr, handle))
}

fn spawn_udp_reliable_forward(
    pool: Arc<PeerPool>,
    peer_id: EndpointId,
    rule: PortMappingRule,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let std_udp = bind_udp_on_physical_nic(
        rule.listen_addr,
        None,
        false,
        HIGH_BANDWIDTH_UDP_BUF_BYTES,
    )?;
    let actual_addr = std_udp.local_addr()?;
    let local_udp = Arc::new(UdpSocket::from_std(std_udp)?);

    info!(
        listen = %actual_addr,
        target = %format!("{}:{}", rule.target_host, rule.target_port),
        "Started reliable stream-framed UDP forward listener (-L)"
    );

    let handle = tokio::spawn(async move {
        loop {
            // Wait until local data is ready or maintain active reliable stream
            let mux = match pool.get_or_connect(peer_id).await {
                Ok(m) => m,
                Err(e) => {
                    warn!("Reliable UDP connect retry after error: {e:#}");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            };
            let tok = pool.outbound_token_for_peer(peer_id);
            match mux
                .open_udp_reliable_stream(
                    &rule.target_host,
                    rule.target_port,
                    tok.as_deref(),
                )
                .await
            {
                Ok((send, recv)) => {
                    pump_reliable_udp_stream(local_udp.clone(), None, send, recv).await;
                }
                Err(e) => {
                    warn!("Reliable UDP stream rejected: {e:#}");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    });

    Ok((actual_addr, handle))
}

/// Spawns a self-healing reverse TCP port forwarder (`-R`): binds `rule.listen_addr` on the remote peer
/// and forwards accepted connections back to local `rule.target_host:rule.target_port`.
pub fn spawn_reverse_tcp_forward(
    pool: Arc<PeerPool>,
    peer_id: EndpointId,
    rule: PortMappingRule,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let remote_bind_ip = rule.listen_addr.ip().to_string();
        let remote_bind_port = rule.listen_addr.port();

        loop {
            let mux = match pool.get_or_connect(peer_id).await {
                Ok(m) => m,
                Err(e) => {
                    warn!("Reverse bind waiting for peer {}: {e:#}", peer_id.fmt_short());
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            };

            let tok = pool.outbound_token_for_peer(peer_id);
            let (_bind_id, _ctrl_send, mut ctrl_recv, mut accept_rx) = match mux
                .open_reverse_tcp_bind(&remote_bind_ip, remote_bind_port, tok.as_deref())
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    warn!(
                        "Failed to establish reverse bind {}:{}: {e:#}",
                        remote_bind_ip, remote_bind_port
                    );
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    continue;
                }
            };

            info!(
                remote_listen = %rule.listen_addr,
                local_target = %format!("{}:{}", rule.target_host, rule.target_port),
                peer = %peer_id.fmt_short(),
                "Active reverse TCP port forward (-R)"
            );

            let mut ctrl_eof = [0u8; 8];
            loop {
                tokio::select! {
                    Some((r_send, r_recv)) = accept_rx.recv() => {
                        let local_host = rule.target_host.clone();
                        let local_port = rule.target_port;
                        tokio::spawn(async move {
                            if let Ok(mut local_tcp) = TcpStream::connect((local_host.as_str(), local_port)).await {
                                let _ = local_tcp.set_nodelay(true);
                                let mut quic_rw = tokio::io::join(r_recv, r_send);
                                let _ = tokio::io::copy_bidirectional_with_sizes(
                                    &mut local_tcp,
                                    &mut quic_rw,
                                    COPY_BUF_SIZE,
                                    COPY_BUF_SIZE,
                                )
                                .await;
                            }
                        });
                    }
                    _ = ctrl_recv.read(&mut ctrl_eof) => {
                        warn!("Reverse bind control stream closed; re-establishing...");
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
}
