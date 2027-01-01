use std::{
    borrow::Cow,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use iroh::{
    Endpoint, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr,
    address_lookup::{AddrFilter, DnsAddressLookup, PkarrPublisher, PkarrResolver},
    dns::DnsResolver,
    endpoint::{BindOpts, MtuDiscoveryConfig, QuicTransportConfig, VarInt, presets},
};
use iroh_mainline_address_lookup::DhtAddressLookup;
use n0_mainline::DhtBuilder;
use noq_proto::congestion::Bbr3Config;
use tracing::{info, warn};

use crate::{
    clean_dns::PhysicalNicDnsResolver,
    config::{NodeSection, RelayStrategy, XLINK_ALPN, XlinkTicket},
    nat_punch::{DirectLinkRegistry, PhysicalDirectTransport, bind_direct_custom_endpoint},
    net_bypass::{
        PhysicalInterfaceProfile, bind_udp_on_physical_nic, is_fake_or_virtual_ipv4,
        is_usable_global_ipv6, select_physical_interface,
    },
    stun::{NatProfile, probe_nat_profile},
};

///构建直接绑定物理网卡硬件接口的UDP+TCP纯净DNS解析器(彻底免疫宿主机TUN与Fake-IP劫持)
pub fn build_clean_dns_resolver(custom_servers: &[IpAddr]) -> DnsResolver {
    build_clean_dns_resolver_on_interface(custom_servers, None)
}

///构建指定优先物理网卡的UDP+TCP纯净DNS解析器
pub fn build_clean_dns_resolver_on_interface(
    custom_servers: &[IpAddr],
    preferred_interface: Option<&str>,
) -> DnsResolver {
    PhysicalNicDnsResolver::new(preferred_interface.map(ToString::to_string), custom_servers)
        .into_iroh_resolver()
}

/// Filters out loopback, link-local, internal custom transport IDs, and Fake-IP/VPN virtual addresses
/// before publishing to DHT/Pkarr, while prioritizing Global IPv6 > Public/STUN IPv4 > Private LAN IPv4 > Relay URLs.
pub fn build_clean_publish_addr_filter() -> AddrFilter {
    AddrFilter::new(|addrs| {
        let mut filtered: Vec<TransportAddr> = addrs
            .iter()
            .filter(|addr| match addr {
                TransportAddr::Ip(SocketAddr::V4(v4)) => {
                    let ip = *v4.ip();
                    !ip.is_loopback()
                        && !ip.is_unspecified()
                        && !ip.is_link_local()
                        && !is_fake_or_virtual_ipv4(ip)
                }
                TransportAddr::Ip(SocketAddr::V6(v6)) => {
                    v6.port() != 0 && is_usable_global_ipv6(*v6.ip())
                }
                TransportAddr::Relay(_) => true,
                //严禁将内部CustomTransport穿透句柄泄露到公共DHT或Pkarr目录
                _ => false,
            })
            .cloned()
            .collect();

        filtered.sort_by_key(|addr| match addr {
            TransportAddr::Ip(SocketAddr::V6(_)) => 0u8,
            TransportAddr::Ip(SocketAddr::V4(v4)) if !v4.ip().is_private() => 1u8,
            TransportAddr::Ip(SocketAddr::V4(_)) => 2u8,
            TransportAddr::Relay(_) => 3u8,
            _ => 4u8,
        });
        Cow::Owned(filtered)
    })
}

/// Active bound P2P QUIC node together with its physical interface, direct custom QUIC transport, and NAT diagnostics.
pub struct BoundXlinkEndpoint {
    pub endpoint: Endpoint,
    pub direct_endpoint: Endpoint,
    pub direct_registry: Arc<DirectLinkRegistry>,
    pub physical_nic: PhysicalInterfaceProfile,
    pub nat_profile: NatProfile,
    pub ticket: XlinkTicket,
}

/// Builds a high-throughput QUIC transport configuration tuned for both real-time 4K60 streaming
/// and concurrent interactive workloads over unpredictable WAN links.
pub fn build_quic_transport_config() -> QuicTransportConfig {
    let mut mtu_cfg = MtuDiscoveryConfig::default();
    // Cap DPLPMTUD at 1420 bytes: prevents underlying PPPoE (1492B) fragmentation while allowing
    // 1316-byte standard media packets to take the single-frame zero-copy datagram fast path.
    mtu_cfg.upper_bound(1420);

    QuicTransportConfig::builder()
        .congestion_controller_factory(Arc::new(Bbr3Config::default()))
        .stream_receive_window(VarInt::from_u32(32 * 1024 * 1024))
        .receive_window(VarInt::from_u32(128 * 1024 * 1024))
        .send_window(128 * 1024 * 1024)
        .datagram_receive_buffer_size(Some(16 * 1024 * 1024))
        .datagram_send_buffer_size(16 * 1024 * 1024)
        .max_concurrent_bidi_streams(VarInt::from_u32(2048))
        .max_concurrent_uni_streams(VarInt::from_u32(2048))
        .mtu_discovery_config(Some(mtu_cfg))
        .keep_alive_interval(Duration::from_secs(5))
        .build()
}

/// Initializes and binds an `iroh::Endpoint` honoring VPN/Proxy physical NIC isolation,
/// dual-STUN external address discovery, BitTorrent Mainline DHT + optional Pkarr HTTPS fallback,
/// and configurable relay policy.
pub async fn bind_xlink_endpoint(
    secret_key: SecretKey,
    node_cfg: &NodeSection,
) -> Result<BoundXlinkEndpoint> {
    let direct_registry = DirectLinkRegistry::new();
    let direct_transport = PhysicalDirectTransport::new(secret_key.public(), direct_registry.clone());
    let direct_endpoint = bind_direct_custom_endpoint(secret_key.clone(), direct_transport).await?;

    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
        .alpns(vec![XLINK_ALPN.to_vec()])
        .transport_config(build_quic_transport_config());

    let mut physical_nic = PhysicalInterfaceProfile::default();
    let mut nat_profile = NatProfile::default();

    if node_cfg.loopback_only {
        builder = builder.clear_ip_transports().bind_addr_with_opts(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), node_cfg.bind_port),
            BindOpts::default()
                .set_prefix_len(0)
                .set_is_default_route(true),
        )?;
    } else if node_cfg.bypass_vpn {
        physical_nic = select_physical_interface(node_cfg.bind_interface.as_deref())?;
        builder = builder.dns_resolver(build_clean_dns_resolver_on_interface(
            &node_cfg.clean_dns_servers,
            physical_nic
                .interface_name
                .as_deref()
                .or(node_cfg.bind_interface.as_deref()),
        ));

        if !physical_nic.skipped_virtual_interfaces.is_empty() {
            info!(
                skipped = ?physical_nic.skipped_virtual_interfaces,
                "Bypassed virtual VPN/Proxy adapters"
            );
        }

        if physical_nic.ipv4.is_some() || physical_nic.ipv6.is_some() {
            builder = builder.clear_ip_transports();

            if let Some(v4) = physical_nic.ipv4 {
                match probe_nat_profile(
                    v4,
                    node_cfg.bind_port,
                    physical_nic.interface_name.as_deref(),
                )
                .await
                {
                    Ok(profile) => {
                        nat_profile = profile;
                    }
                    Err(err) => {
                        warn!("STUN NAT probe skipped due to error: {err:#}");
                        nat_profile.local_port = node_cfg.bind_port;
                    }
                }

                let bind_port = if nat_profile.local_port != 0 {
                    nat_profile.local_port
                } else {
                    node_cfg.bind_port
                };

                builder = builder.bind_addr_with_opts(
                    SocketAddr::new(IpAddr::V4(v4), bind_port),
                    BindOpts::default()
                        .set_prefix_len(0)
                        .set_is_default_route(true),
                )?;

                if let Some(ext_v4) = nat_profile.external_v4
                    && ext_v4.port() != 0
                {
                    info!(
                        interface = ?physical_nic.interface_name,
                        local_v4 = %SocketAddr::new(IpAddr::V4(v4), bind_port),
                        external_v4 = %ext_v4,
                        nat_kind = %nat_profile.nat_kind,
                        "Bound directly to physical IPv4 interface with STUN external mapping"
                    );
                    builder = builder.external_addr(ext_v4);
                }
            }

            if let Some(v6) = physical_nic.ipv6 {
                //当bind_port为0时预先在物理IPv6接口上分配确定性的非零端口，防止把[v6]:0注册进external_addr
                let resolved_v6_port = if node_cfg.bind_port != 0 {
                    node_cfg.bind_port
                } else {
                    let preferred_v6_port = nat_profile.local_port;
                    bind_udp_on_physical_nic(
                        SocketAddr::new(IpAddr::V6(v6), preferred_v6_port),
                        physical_nic.interface_name.as_deref(),
                        true,
                        64 * 1024,
                    )
                    .or_else(|_| {
                        bind_udp_on_physical_nic(
                            SocketAddr::new(IpAddr::V6(v6), 0),
                            physical_nic.interface_name.as_deref(),
                            true,
                            64 * 1024,
                        )
                    })
                    .and_then(|s| Ok(s.local_addr()?.port()))
                    .unwrap_or(0)
                };

                let v6_addr = SocketAddr::new(IpAddr::V6(v6), resolved_v6_port);
                info!(
                    interface = ?physical_nic.interface_name,
                    global_v6 = %v6_addr,
                    "Bound directly to physical Global Unicast IPv6 interface"
                );
                builder = builder.bind_addr_with_opts(
                    v6_addr,
                    BindOpts::default()
                        .set_prefix_len(0)
                        .set_is_default_route(true)
                        .set_is_required(false),
                )?;
                if v6_addr.port() != 0 {
                    builder = builder.external_addr(v6_addr);
                }
            }
        } else {
            warn!(
                "No standalone physical NIC IP found; falling back to default OS wildcard socket binding"
            );
        }
    }

    // Relay configuration: default is pure 0-server (`RelayMode::Disabled`).
    let relay_mode = match node_cfg.relay_mode {
        RelayStrategy::Disabled => RelayMode::Disabled,
        RelayStrategy::Public => RelayMode::Default,
        RelayStrategy::Custom => {
            let url_str = node_cfg
                .relay_url
                .as_deref()
                .context("relay_mode='custom' requires `relay_url` to be configured")?;
            let relay_url: RelayUrl = url_str
                .parse()
                .with_context(|| format!("Invalid custom relay_url '{url_str}'"))?;
            RelayMode::Custom(RelayMap::from(relay_url))
        }
    };
    builder = builder.relay_mode(relay_mode);

    // Multi-source zero-server address discovery (disabled in isolated loopback_only tests)
    if !node_cfg.loopback_only && (node_cfg.enable_dht || node_cfg.enable_pkarr_https) {
        let publish_filter = build_clean_publish_addr_filter();
        builder = builder.addr_filter(publish_filter.clone());

        if node_cfg.enable_dht {
            let mut dht_builder = DhtBuilder::default();
            if let Some(SocketAddr::V4(ext_v4)) = nat_profile.external_v4
                && !ext_v4.ip().is_private()
                && !is_fake_or_virtual_ipv4(*ext_v4.ip())
            {
                dht_builder.public_ip(*ext_v4.ip());
            }
            let dht_lookup = DhtAddressLookup::builder()
                .dht_builder(dht_builder)
                .addr_filter(publish_filter.clone())
                .republish_delay(Duration::from_secs(300));
            builder = builder.address_lookup(dht_lookup);
        }

        if node_cfg.enable_pkarr_https {
            builder = builder
                .address_lookup(PkarrPublisher::n0_dns().addr_filter(publish_filter))
                .address_lookup(PkarrResolver::n0_dns())
                .address_lookup(DnsAddressLookup::n0_dns());
        }
    }

    let endpoint = builder
        .bind()
        .await
        .context("Failed to bind xlink QUIC endpoint")?;

    // Wait briefly if a relay is enabled so initial online status settles, without blocking 0-relay mode
    if node_cfg.relay_mode != RelayStrategy::Disabled {
        let _ = tokio::time::timeout(Duration::from_secs(3), endpoint.online()).await;
    }

    let mut addr = endpoint.addr();
    if let Some(ext_v4) = nat_profile.external_v4 {
        addr = addr.with_ip_addr(ext_v4);
    }
    for bound in endpoint.bound_sockets() {
        if !bound.ip().is_unspecified() {
            addr = addr.with_ip_addr(bound);
        }
    }
    let ticket = XlinkTicket::from_endpoint_addr(&addr);

    Ok(BoundXlinkEndpoint {
        endpoint,
        direct_endpoint,
        direct_registry,
        physical_nic,
        nat_profile,
        ticket,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_publish_filter_strips_fake_ip_and_orders_direct_first() {
        let filter = build_clean_publish_addr_filter();
        let relay: RelayUrl = "https://aps1-1.relay.n0.iroh.link/".parse().unwrap();
        let input = vec![
            TransportAddr::Relay(relay.clone()),
            TransportAddr::Ip("127.0.0.1:19820".parse().unwrap()),
            TransportAddr::Ip("198.18.0.2:19820".parse().unwrap()),
            TransportAddr::Ip("[fe80::1]:19820".parse().unwrap()),
            TransportAddr::Ip("[2606:4700:4700::1111]:0".parse().unwrap()),
            TransportAddr::Custom(iroh_base::CustomAddr::from_parts(0x584C_4E4B, &[1, 2, 3, 4])),
            TransportAddr::Ip("192.168.1.50:19820".parse().unwrap()),
            TransportAddr::Ip("203.0.113.42:30049".parse().unwrap()),
            TransportAddr::Ip("[2606:4700:4700::1111]:19820".parse().unwrap()),
        ];

        let out = filter.apply(&input);
        assert_eq!(out.len(), 4);
        assert_eq!(out[0], TransportAddr::Ip("[2606:4700:4700::1111]:19820".parse().unwrap()));
        assert_eq!(out[1], TransportAddr::Ip("203.0.113.42:30049".parse().unwrap()));
        assert_eq!(out[2], TransportAddr::Ip("192.168.1.50:19820".parse().unwrap()));
        assert_eq!(out[3], TransportAddr::Relay(relay));
    }
}
