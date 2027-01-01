use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use tokio::{net::UdpSocket, task::JoinSet};
use tracing::debug;

use crate::{
    clean_dns::resolve_ipv4_on_physical_nic,
    net_bypass::{bind_udp_on_physical_nic, is_fake_or_virtual_ipv4},
};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub const DEFAULT_STUN_SERVERS: &[(&str, u16)] = &[
    ("stun.chat.bilibili.com", 3478),
    ("stun.douyucdn.cn", 18000),
    ("stun.hitv.com", 3478),
    ("stun.cloudflare.com", 3478),
    ("stun1.l.google.com", 19302),
    ("stun.nextcloud.com", 3478),
];

const CLEAN_PUBLIC_DNS_SERVERS: &[SocketAddrV4] = &[
    SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53),
    SocketAddrV4::new(Ipv4Addr::new(119, 29, 29, 29), 53),
    SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
];

/// Detected NAT mapping behavior across multiple distinct STUN servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NatKind {
    /// Local IP matches STUN reflexive IP directly (public IPv4 without NAT).
    OpenOrPublic,
    /// Endpoint-Independent Mapping (NAT1/NAT2/NAT3): direct zero-server UDP hole punching works reliably.
    ConeNat,
    /// Endpoint-Dependent Mapping (NAT4): assigns different external ports per destination IP:Port.
    SymmetricNat,
    /// Reflexive address discovered from a single STUN responder (second responder timed out).
    SingleStunReflexive,
    /// Outbound UDP STUN blocked or offline.
    #[default]
    UdpBlockedOrUnknown,
}

impl fmt::Display for NatKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenOrPublic => write!(f, "public_ipv4"),
            Self::ConeNat => write!(f, "cone_nat (direct-friendly)"),
            Self::SymmetricNat => write!(f, "symmetric_nat4"),
            Self::SingleStunReflexive => write!(f, "nat_reflexive (single_sample)"),
            Self::UdpBlockedOrUnknown => write!(f, "udp_blocked_or_unknown"),
        }
    }
}

/// Complete NAT diagnostic result for the bound physical UDP port.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatProfile {
    pub nat_kind: NatKind,
    pub local_port: u16,
    pub external_v4: Option<SocketAddr>,
    pub observations: Vec<(SocketAddr, SocketAddr)>,
}

/// Probes multiple distinct STUN servers from `(bind_ip, requested_port)` on the physical NIC
/// to determine both our external NAT-mapped `IPv4:Port` and whether the router uses Cone vs Symmetric NAT.
pub async fn probe_nat_profile(
    bind_ip: Ipv4Addr,
    requested_port: u16,
    interface_name: Option<&str>,
) -> Result<NatProfile> {
    let local_bind = SocketAddr::V4(SocketAddrV4::new(bind_ip, requested_port));
    let std_sock = bind_udp_on_physical_nic(local_bind, interface_name, true, 512 * 1024)?;
    let actual_local_port = std_sock.local_addr()?.port();
    let sock = UdpSocket::from_std(std_sock)?;

    let mut pending_tx: HashMap<[u8; 12], SocketAddr> = HashMap::new();
    let mut distinct_ips = Vec::new();
    let if_owned = interface_name.map(ToString::to_string);
    let mut dns_set = JoinSet::new();
    for &(host, port) in DEFAULT_STUN_SERVERS {
        let if_c = if_owned.clone();
        dns_set.spawn(async move {
            tokio::time::timeout(
                Duration::from_millis(1800),
                resolve_clean_ipv4(host, bind_ip, if_c.as_deref()),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .map(|ip| (ip, port))
        });
    }
    while let Some(joined) = dns_set.join_next().await {
        if let Ok(Some((ip, port))) = joined {
            if distinct_ips.contains(&ip) {
                continue;
            }
            distinct_ips.push(ip);
            let target = SocketAddr::V4(SocketAddrV4::new(ip, port));
            let mut tx_id = [0u8; 12];
            rand::rng().fill(&mut tx_id);
            let pkt = build_stun_binding_request(&tx_id);
            if sock.send_to(&pkt, target).await.is_ok() {
                pending_tx.insert(tx_id, target);
            }
        }
    }

    if pending_tx.is_empty() {
        return Ok(NatProfile {
            nat_kind: NatKind::UdpBlockedOrUnknown,
            local_port: actual_local_port,
            external_v4: None,
            observations: Vec::new(),
        });
    }

    let mut observations: Vec<(SocketAddr, SocketAddr)> = Vec::new();
    let mut buf = [0u8; 512];
    let mut deadline = tokio::time::Instant::now() + Duration::from_millis(1300);
    let mut coalesced = false;

    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if n >= 20 {
                    let mut rx_tx = [0u8; 12];
                    rx_tx.copy_from_slice(&buf[8..20]);
                    if let Some(&expected_server) = pending_tx.get(&rx_tx)
                        && let Ok(mapped) = parse_stun_binding_response(&buf[..n], &rx_tx)
                    {
                        debug!(
                            stun_server = %src,
                            local_port = actual_local_port,
                            mapped = %mapped,
                            "STUN probe response received"
                        );
                        if !observations.iter().any(|(srv, _)| *srv == expected_server) {
                            observations.push((expected_server, mapped));
                        }
                        if observations.len() >= pending_tx.len() {
                            break;
                        }
                        //集齐2个STUN应答后保留75ms微聚合窗口，兼容双WAN/多线负载均衡出口采集
                        if observations.len() >= 2 && !coalesced {
                            coalesced = true;
                            let coalesce_end =
                                tokio::time::Instant::now() + Duration::from_millis(75);
                            if coalesce_end < deadline {
                                deadline = coalesce_end;
                            }
                        }
                    }
                }
            }
            _ => break,
        }
    }

    drop(sock);
    Ok(classify_nat_observations(
        bind_ip,
        actual_local_port,
        observations,
    ))
}

pub fn classify_nat_observations(
    bind_ip: Ipv4Addr,
    local_port: u16,
    observations: Vec<(SocketAddr, SocketAddr)>,
) -> NatProfile {
    if observations.is_empty() {
        return NatProfile {
            nat_kind: NatKind::UdpBlockedOrUnknown,
            local_port,
            external_v4: None,
            observations,
        };
    }

    let first_mapped = observations[0].1;
    if first_mapped.ip() == IpAddr::V4(bind_ip) && first_mapped.port() == local_port {
        return NatProfile {
            nat_kind: NatKind::OpenOrPublic,
            local_port,
            external_v4: Some(first_mapped),
            observations,
        };
    }

    if observations.len() >= 2 {
        let all_same_port_and_ip = observations.iter().all(|(_, m)| *m == first_mapped);
        if all_same_port_and_ip {
            return NatProfile {
                nat_kind: NatKind::ConeNat,
                local_port,
                external_v4: Some(first_mapped),
                observations,
            };
        }

        //识别多WAN按目的地址分流的锥型NAT路由器:每个公网出口IP内部端口恒定不变，且至少1条出口经>=2台STUN交叉确认
        let mut per_ip_ports: HashMap<IpAddr, Vec<u16>> = HashMap::new();
        let mut per_ip_hits: HashMap<IpAddr, usize> = HashMap::new();
        for &(_, mapped) in &observations {
            *per_ip_hits.entry(mapped.ip()).or_insert(0) += 1;
            let ports = per_ip_ports.entry(mapped.ip()).or_default();
            if !ports.contains(&mapped.port()) {
                ports.push(mapped.port());
            }
        }
        let no_ip_changed_port = per_ip_ports.values().all(|ports| ports.len() == 1);
        let has_multi_confirmed_ip = per_ip_hits.values().any(|&cnt| cnt >= 2);
        if no_ip_changed_port && has_multi_confirmed_ip {
            let best_mapped = observations
                .iter()
                .map(|&(_, m)| m)
                .max_by_key(|m| per_ip_hits.get(&m.ip()).copied().unwrap_or(0))
                .unwrap_or(first_mapped);
            NatProfile {
                nat_kind: NatKind::ConeNat,
                local_port,
                external_v4: Some(best_mapped),
                observations,
            }
        } else {
            NatProfile {
                nat_kind: NatKind::SymmetricNat,
                local_port,
                //暴露观测频次最高的公网映射地址作为主候选，同时保留完整observations供多WAN对称穿透使用
                external_v4: Some(first_mapped),
                observations,
            }
        }
    } else {
        NatProfile {
            nat_kind: NatKind::SingleStunReflexive,
            local_port,
            external_v4: Some(first_mapped),
            observations,
        }
    }
}

/// Resolves an IPv4 hostname directly over the physical NIC while rejecting Fake-IP ranges (`198.18.0.0/15`).
pub async fn resolve_clean_ipv4(
    host: &str,
    bind_ip: Ipv4Addr,
    interface_name: Option<&str>,
) -> Result<Ipv4Addr> {
    if let Ok(ip) = resolve_ipv4_on_physical_nic(host, bind_ip, interface_name).await
        && !is_fake_or_virtual_ipv4(ip)
    {
        return Ok(ip);
    }

    if let Ok(ip) = query_direct_dns_a(host, bind_ip, interface_name).await
        && !is_fake_or_virtual_ipv4(ip)
    {
        return Ok(ip);
    }

    if let Ok(addrs) = tokio::net::lookup_host((host, 80)).await {
        for addr in addrs {
            if let IpAddr::V4(v4) = addr.ip()
                && !is_fake_or_virtual_ipv4(v4)
            {
                return Ok(v4);
            }
        }
    }

    bail!("Failed to resolve clean non-FakeIP IPv4 address for {host}")
}

async fn query_direct_dns_a(
    domain: &str,
    bind_ip: Ipv4Addr,
    interface_name: Option<&str>,
) -> Result<Ipv4Addr> {
    let std_sock = bind_udp_on_physical_nic(
        SocketAddr::V4(SocketAddrV4::new(bind_ip, 0)),
        interface_name,
        false,
        64 * 1024,
    )?;
    let sock = UdpSocket::from_std(std_sock)?;

    let query_id: u16 = rand::rng().random();
    let packet = build_dns_a_query(query_id, domain)?;
    for dns in CLEAN_PUBLIC_DNS_SERVERS {
        let _ = sock.send_to(&packet, SocketAddr::V4(*dns)).await;
    }

    let mut buf = [0u8; 512];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(850);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Ok((n, _))) = tokio::time::timeout(rem, sock.recv_from(&mut buf)).await
            && let Some(ip) = parse_dns_a_response(&buf[..n], query_id)
            && !is_fake_or_virtual_ipv4(ip)
        {
            return Ok(ip);
        }
    }
    Err(anyhow!("Direct DNS A query timed out for {domain}"))
}

fn build_dns_a_query(id: u16, domain: &str) -> Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("Invalid DNS label '{label}'");
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    Ok(pkt)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        let len = *buf.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            let _ = buf.get(pos + 1)?;
            return Some(pos + 2);
        }
        pos = pos.checked_add(1 + len as usize)?;
        jumps += 1;
        if jumps > 64 {
            return None;
        }
    }
}

fn parse_dns_a_response(buf: &[u8], expected_id: u16) -> Option<Ipv4Addr> {
    if buf.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if id != expected_id || (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        pos = pos.checked_add(4)?;
    }

    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ));
        }
        pos += rdlen;
    }
    None
}

fn build_stun_binding_request(tx_id: &[u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(tx_id);
    pkt
}

pub fn parse_stun_binding_response(buf: &[u8], expected_tx_id: &[u8; 12]) -> Result<SocketAddr> {
    if buf.len() < 20 {
        bail!("STUN packet shorter than 20 bytes");
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != STUN_BINDING_RESPONSE || cookie != STUN_MAGIC_COOKIE {
        bail!("Not a valid RFC 5389 STUN Binding Response");
    }
    if &buf[8..20] != expected_tx_id {
        bail!("STUN transaction ID mismatch");
    }
    let end = (20 + msg_len).min(buf.len());
    let mut pos = 20;
    let mut fallback_mapped: Option<SocketAddr> = None;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let attr_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &buf[pos..pos + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS
            && let Some(addr) = decode_stun_address(val, expected_tx_id, true)
        {
            return Ok(addr);
        }
        if attr_type == ATTR_MAPPED_ADDRESS && fallback_mapped.is_none() {
            fallback_mapped = decode_stun_address(val, expected_tx_id, false);
        }
        pos += (attr_len + 3) & !3;
    }

    fallback_mapped.ok_or_else(|| anyhow!("No MAPPED-ADDRESS found in STUN response"))
}

fn decode_stun_address(val: &[u8], tx_id: &[u8; 12], xor: bool) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor {
        raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
    } else {
        raw_port
    };

    match family {
        0x01 => {
            let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip = if xor {
                Ipv4Addr::from(raw_ip ^ STUN_MAGIC_COOKIE)
            } else {
                Ipv4Addr::from(raw_ip)
            };
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            if xor {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    octets[i] ^= cookie_bytes[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= tx_id[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_xor_mapped_and_nat_classification() {
        let tx_id = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8];
        let ip = Ipv4Addr::new(221, 218, 50, 99);
        let port: u16 = 19820;

        let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let xip = u32::from(ip) ^ STUN_MAGIC_COOKIE;

        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&tx_id);
        resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0);
        resp.push(0x01);
        resp.extend_from_slice(&xport.to_be_bytes());
        resp.extend_from_slice(&xip.to_be_bytes());

        let parsed = parse_stun_binding_response(&resp, &tx_id).unwrap();
        assert_eq!(parsed, SocketAddr::new(IpAddr::V4(ip), port));

        let cone = classify_nat_observations(
            Ipv4Addr::new(192, 168, 1, 5),
            19820,
            vec![
                ("1.1.1.1:3478".parse().unwrap(), "221.218.50.99:40001".parse().unwrap()),
                ("2.2.2.2:3478".parse().unwrap(), "221.218.50.99:40001".parse().unwrap()),
            ],
        );
        assert_eq!(cone.nat_kind, NatKind::ConeNat);

        let sym = classify_nat_observations(
            Ipv4Addr::new(192, 168, 1, 5),
            19820,
            vec![
                ("1.1.1.1:3478".parse().unwrap(), "221.218.50.99:40001".parse().unwrap()),
                ("2.2.2.2:3478".parse().unwrap(), "221.218.50.99:40088".parse().unwrap()),
            ],
        );
        assert_eq!(sym.nat_kind, NatKind::SymmetricNat);
    }
}
