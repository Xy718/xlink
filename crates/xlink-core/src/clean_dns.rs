use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, bail};
use iroh::dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData};
use n0_error::e;
use n0_future::boxed::BoxFuture;
use rand::RngExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    task::JoinSet,
};
use tracing::debug;

use crate::net_bypass::{
    bind_udp_on_physical_nic, connect_tcp_on_physical_nic, is_fake_or_virtual_ipv4,
    select_physical_interface,
};

const QTYPE_A: u16 = 1;
const QTYPE_TXT: u16 = 16;
const QTYPE_AAAA: u16 = 28;

const UDP_RACE_TIMEOUT: Duration = Duration::from_millis(950);
const TCP_FALLBACK_TIMEOUT: Duration = Duration::from_millis(1500);
const DOH_FALLBACK_TIMEOUT: Duration = Duration::from_millis(1600);
const MIN_CACHE_TTL_SECS: u32 = 5;
const MAX_CACHE_TTL_SECS: u32 = 300;

///兼顾国内外可达性的默认纯净公共DNS服务器列表
pub const DEFAULT_CLEAN_DNS_IPS: &[IpAddr] = &[
    IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
    IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)),
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
];

///纯字面量IP的RFC 8484加密DoH端点(走TLS 443，彻底免疫Windows WFP/Clash/Mihomo对UDP+TCP 53端口的全局Fake-IP劫持)
pub const DEFAULT_CLEAN_DOH_URLS: &[&str] = &[
    "https://223.5.5.5/dns-query",
    "https://223.6.6.6/dns-query",
    "https://1.12.12.12/dns-query",
    "https://1.1.1.1/dns-query",
];

#[derive(Debug, Clone)]
enum CachedRecords {
    A(Vec<Ipv4Addr>),
    Aaaa(Vec<Ipv6Addr>),
    Txt(Vec<TxtRecordData>),
}

#[derive(Debug, Clone)]
struct CachedDnsEntry {
    expires_at: Instant,
    records: CachedRecords,
}

enum ParsedWireResponse {
    Clean {
        records: CachedRecords,
        ttl_secs: u32,
    },
    NoData,
    NxDomain,
    Truncated,
    PoisonedFakeIp,
    ServerFailure,
}

///直接绑定物理网卡硬件接口的跨平台纯净DNS解析器
///
///特性:
///1.通过`IP_BOUND_IF`(macOS)/`IP_UNICAST_IF`(Windows)/`SO_BINDTODEVICE`(Linux)绕过宿主机TUN分流与端口53劫持
///2.自动识别并丢弃Fake-IP污染响应(`198.18.0.0/15`、`198.51.100.0/24`、`fdfe::/16`等)
///3.并发竞速多台DNS服务器，遇到`TC=1`截断、UDP-53封禁或Fake-IP投毒时自动无缝回退物理网卡TCP-53
///4.完整支持`A`、`AAAA`与RFC 1035多段`_iroh` `TXT`记录解析及TTL内存缓存
#[derive(Clone)]
pub struct PhysicalNicDnsResolver {
    preferred_interface: Option<String>,
    nameservers: Vec<SocketAddr>,
    cache: Arc<RwLock<HashMap<(String, u16), CachedDnsEntry>>>,
}

impl fmt::Debug for PhysicalNicDnsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhysicalNicDnsResolver")
            .field("preferred_interface", &self.preferred_interface)
            .field("nameservers", &self.nameservers)
            .finish()
    }
}

impl PhysicalNicDnsResolver {
    pub fn new(preferred_interface: Option<String>, custom_servers: &[IpAddr]) -> Self {
        let ips: &[IpAddr] = if custom_servers.is_empty() {
            DEFAULT_CLEAN_DNS_IPS
        } else {
            custom_servers
        };
        let nameservers = ips.iter().copied().map(|ip| SocketAddr::new(ip, 53)).collect();
        Self::with_nameserver_addrs(preferred_interface, nameservers)
    }

    pub fn with_nameserver_addrs(
        preferred_interface: Option<String>,
        nameservers: Vec<SocketAddr>,
    ) -> Self {
        let effective = if nameservers.is_empty() {
            DEFAULT_CLEAN_DNS_IPS
                .iter()
                .copied()
                .map(|ip| SocketAddr::new(ip, 53))
                .collect()
        } else {
            nameservers
        };
        Self {
            preferred_interface,
            nameservers: effective,
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn into_iroh_resolver(self) -> DnsResolver {
        DnsResolver::custom(self)
    }

    fn get_cached(&self, key: &(String, u16)) -> Option<CachedRecords> {
        let guard = self.cache.read().expect("dns cache rwlock poisoned");
        if let Some(entry) = guard.get(key)
            && Instant::now() < entry.expires_at
        {
            return Some(entry.records.clone());
        }
        None
    }

    fn put_cached(&self, key: (String, u16), records: CachedRecords, ttl_secs: u32) {
        let clamped = ttl_secs.clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
        let mut guard = self.cache.write().expect("dns cache rwlock poisoned");
        if guard.len() >= 1024 {
            let now = Instant::now();
            guard.retain(|_, v| v.expires_at > now);
        }
        guard.insert(
            key,
            CachedDnsEntry {
                expires_at: Instant::now() + Duration::from_secs(u64::from(clamped)),
                records,
            },
        );
    }

    async fn query_records(&self, raw_host: &str, qtype: u16) -> Result<CachedRecords, DnsError> {
        let domain = normalize_dns_host(raw_host).ok_or_else(|| e!(DnsError::MissingHost))?;

        //字面量IP快速路径(同时拦截Fake-IP字面量)
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return match (ip, qtype) {
                (IpAddr::V4(v4), QTYPE_A) if !is_fake_or_virtual_ipv4(v4) => {
                    Ok(CachedRecords::A(vec![v4]))
                }
                (IpAddr::V6(v6), QTYPE_AAAA) if !is_fake_or_unusable_dns_ipv6(v6) => {
                    Ok(CachedRecords::Aaaa(vec![v6]))
                }
                _ => Err(e!(DnsError::NoResponse)),
            };
        }

        let cache_key = (domain.clone(), qtype);
        if let Some(hit) = self.get_cached(&cache_key) {
            return Ok(hit);
        }

        let nic = select_physical_interface(self.preferred_interface.as_deref()).unwrap_or_default();
        let if_name = nic.interface_name;
        let bind_v4 = nic.ipv4;
        let bind_v6 = nic.ipv6;

        let mut tcp_priority_targets: Vec<SocketAddr> = Vec::new();
        let mut saw_nxdomain = false;

        let need_tcp_fallback = match self
            .race_udp_queries(
                &domain,
                qtype,
                if_name.as_deref(),
                bind_v4,
                bind_v6,
                &mut tcp_priority_targets,
                &mut saw_nxdomain,
            )
            .await
        {
            Ok(Some((records, ttl))) => {
                self.put_cached(cache_key, records.clone(), ttl);
                return Ok(records);
            }
            Ok(None) => {
                //所有已应答服务器均返回未污染的权威空记录且无投毒迹象时无需回退TCP
                if tcp_priority_targets.is_empty() && !saw_nxdomain {
                    return Err(e!(DnsError::NoResponse));
                }
                if saw_nxdomain && tcp_priority_targets.is_empty() {
                    return Err(e!(DnsError::NxDomain));
                }
                true
            }
            Err(_) => true,
        };

        if need_tcp_fallback {
            let mut ordered_tcp = tcp_priority_targets;
            for &ns in &self.nameservers {
                if !ordered_tcp.contains(&ns) {
                    ordered_tcp.push(ns);
                }
            }
            let allow_public_doh = !self.nameservers.iter().all(|ns| ns.ip().is_loopback());

            let tcp_res = race_tcp_queries(
                &domain,
                qtype,
                &ordered_tcp,
                if_name.as_deref(),
                bind_v4,
                bind_v6,
            )
            .await;

            match tcp_res {
                Ok(Some((records, ttl))) => {
                    self.put_cached(cache_key, records.clone(), ttl);
                    return Ok(records);
                }
                Ok(None) => return Err(e!(DnsError::NoResponse)),
                Err(TcpRaceFailure::NxDomain) => return Err(e!(DnsError::NxDomain)),
                Err(TcpRaceFailure::TimedOut) => {
                    //当宿主机Clash Verge/Mihomo/WFP同时劫持了UDP-53与TCP-53并返回Fake-IP时，立即升级至字面量IP TLS-443 DoH
                    if allow_public_doh {
                        match race_doh_queries(&domain, qtype, DEFAULT_CLEAN_DOH_URLS).await {
                            Ok(Some((records, ttl))) => {
                                self.put_cached(cache_key, records.clone(), ttl);
                                return Ok(records);
                            }
                            Ok(None) => return Err(e!(DnsError::NoResponse)),
                            Err(TcpRaceFailure::NxDomain) => return Err(e!(DnsError::NxDomain)),
                            Err(TcpRaceFailure::TimedOut) => {}
                        }
                    }
                    if saw_nxdomain {
                        return Err(e!(DnsError::NxDomain));
                    }
                    return Err(e!(DnsError::Timeout));
                }
            }
        }

        Err(e!(DnsError::NoResponse))
    }

    #[allow(clippy::too_many_arguments)]
    async fn race_udp_queries(
        &self,
        domain: &str,
        qtype: u16,
        if_name: Option<&str>,
        bind_v4: Option<Ipv4Addr>,
        bind_v6: Option<Ipv6Addr>,
        tcp_targets: &mut Vec<SocketAddr>,
        saw_nxdomain: &mut bool,
    ) -> Result<Option<(CachedRecords, u32)>> {
        let mut phys_v4_sock: Option<UdpSocket> = None;
        let mut loop_v4_sock: Option<UdpSocket> = None;
        let mut phys_v6_sock: Option<UdpSocket> = None;
        let mut loop_v6_sock: Option<UdpSocket> = None;

        let mut pending: HashMap<u16, SocketAddr> = HashMap::new();
        let include_edns0 = qtype == QTYPE_TXT;

        for &ns in &self.nameservers {
            let sock_ref: Option<&UdpSocket> = match ns {
                SocketAddr::V4(_) if ns.ip().is_loopback() => {
                    if loop_v4_sock.is_none()
                        && let Ok(std_s) = bind_udp_on_physical_nic(
                            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                            None,
                            false,
                            64 * 1024,
                        )
                        && let Ok(s) = UdpSocket::from_std(std_s)
                    {
                        loop_v4_sock = Some(s);
                    }
                    loop_v4_sock.as_ref()
                }
                SocketAddr::V4(_) => {
                    if phys_v4_sock.is_none() {
                        let local_ip = bind_v4.unwrap_or(Ipv4Addr::UNSPECIFIED);
                        if let Ok(std_s) = bind_udp_on_physical_nic(
                            SocketAddr::V4(SocketAddrV4::new(local_ip, 0)),
                            if_name,
                            false,
                            128 * 1024,
                        ) && let Ok(s) = UdpSocket::from_std(std_s)
                        {
                            phys_v4_sock = Some(s);
                        }
                    }
                    phys_v4_sock.as_ref()
                }
                SocketAddr::V6(_) if ns.ip().is_loopback() => {
                    if loop_v6_sock.is_none()
                        && let Ok(std_s) = bind_udp_on_physical_nic(
                            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
                            None,
                            false,
                            64 * 1024,
                        )
                        && let Ok(s) = UdpSocket::from_std(std_s)
                    {
                        loop_v6_sock = Some(s);
                    }
                    loop_v6_sock.as_ref()
                }
                SocketAddr::V6(_) => {
                    if let Some(v6) = bind_v6 {
                        if phys_v6_sock.is_none()
                            && let Ok(std_s) = bind_udp_on_physical_nic(
                                SocketAddr::V6(SocketAddrV6::new(v6, 0, 0, 0)),
                                if_name,
                                false,
                                128 * 1024,
                            )
                            && let Ok(s) = UdpSocket::from_std(std_s)
                        {
                            phys_v6_sock = Some(s);
                        }
                        phys_v6_sock.as_ref()
                    } else {
                        None
                    }
                }
            };

            let Some(sock) = sock_ref else {
                continue;
            };

            let mut tx_id: u16 = rand::rng().random();
            while tx_id == 0 || pending.contains_key(&tx_id) {
                tx_id = rand::rng().random();
            }
            let pkt = build_dns_wire_query(tx_id, domain, qtype, include_edns0)?;
            if sock.send_to(&pkt, ns).await.is_ok() {
                pending.insert(tx_id, ns);
            }
        }

        if pending.is_empty() {
            bail!("No usable physical UDP socket available for DNS query");
        }

        let total_sent = pending.len();
        let mut terminal_replies = 0usize;
        let mut saw_nodata = false;
        let mut buf_a = [0u8; 4096];
        let mut buf_b = [0u8; 4096];
        let mut buf_c = [0u8; 4096];
        let mut buf_d = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + UDP_RACE_TIMEOUT;

        while terminal_replies < total_sent && tokio::time::Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let recv_res = tokio::time::timeout(rem, async {
                tokio::select! {
                    Ok((n, src)) = recv_opt(&phys_v4_sock, &mut buf_a) => Some((buf_a[..n].to_vec(), src)),
                    Ok((n, src)) = recv_opt(&loop_v4_sock, &mut buf_b) => Some((buf_b[..n].to_vec(), src)),
                    Ok((n, src)) = recv_opt(&phys_v6_sock, &mut buf_c) => Some((buf_c[..n].to_vec(), src)),
                    Ok((n, src)) = recv_opt(&loop_v6_sock, &mut buf_d) => Some((buf_d[..n].to_vec(), src)),
                    else => None,
                }
            })
            .await;

            let Ok(Some((pkt, _src))) = recv_res else {
                break;
            };
            if pkt.len() < 12 {
                continue;
            }
            let rx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
            let Some(ns_addr) = pending.remove(&rx_id) else {
                continue;
            };
            terminal_replies += 1;

            match parse_dns_wire_response(&pkt, rx_id, qtype) {
                ParsedWireResponse::Clean { records, ttl_secs } => {
                    return Ok(Some((records, ttl_secs)));
                }
                ParsedWireResponse::Truncated => {
                    debug!(domain, nameserver = %ns_addr, "DNS UDP response truncated (TC=1), escalating to TCP-53");
                    if !tcp_targets.contains(&ns_addr) {
                        tcp_targets.push(ns_addr);
                    }
                    //一旦收到权威截断标记，立即转入物理网卡TCP-53获取完整记录
                    return Err(anyhow!("UDP response truncated"));
                }
                ParsedWireResponse::PoisonedFakeIp => {
                    debug!(
                        domain,
                        nameserver = %ns_addr,
                        "Rejected Fake-IP poisoned UDP DNS response; continuing clean race"
                    );
                    if !tcp_targets.contains(&ns_addr) {
                        tcp_targets.push(ns_addr);
                    }
                }
                ParsedWireResponse::NoData => {
                    saw_nodata = true;
                }
                ParsedWireResponse::NxDomain => {
                    *saw_nxdomain = true;
                }
                ParsedWireResponse::ServerFailure => {}
            }
        }

        if saw_nodata && tcp_targets.is_empty() {
            return Ok(None);
        }
        if *saw_nxdomain && tcp_targets.is_empty() && terminal_replies > 0 {
            return Ok(None);
        }
        Err(anyhow!("Clean UDP DNS race exhausted without valid answer"))
    }
}

impl Resolver for PhysicalNicDnsResolver {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        let this = self.clone();
        Box::pin(async move {
            match this.query_records(&host, QTYPE_A).await? {
                CachedRecords::A(ips) if !ips.is_empty() => {
                    let iter: BoxIter<Ipv4Addr> = Box::new(ips.into_iter());
                    Ok(iter)
                }
                _ => Err(e!(DnsError::NoResponse)),
            }
        })
    }

    fn lookup_ipv6(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        let this = self.clone();
        Box::pin(async move {
            match this.query_records(&host, QTYPE_AAAA).await? {
                CachedRecords::Aaaa(ips) if !ips.is_empty() => {
                    let iter: BoxIter<Ipv6Addr> = Box::new(ips.into_iter());
                    Ok(iter)
                }
                _ => Err(e!(DnsError::NoResponse)),
            }
        })
    }

    fn lookup_txt(&self, host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        let this = self.clone();
        Box::pin(async move {
            match this.query_records(&host, QTYPE_TXT).await? {
                CachedRecords::Txt(txts) if !txts.is_empty() => {
                    let iter: BoxIter<TxtRecordData> = Box::new(txts.into_iter());
                    Ok(iter)
                }
                _ => Err(e!(DnsError::NoResponse)),
            }
        })
    }

    fn clear_cache(&self) {
        self.cache
            .write()
            .expect("dns cache rwlock poisoned")
            .clear();
    }

    fn reset(&self) -> Box<dyn Resolver> {
        Box::new(Self::with_nameserver_addrs(
            self.preferred_interface.clone(),
            self.nameservers.clone(),
        ))
    }
}

///供STUN与网络诊断模块复用的单域名纯净IPv4直查助手(自动支持物理网卡UDP+TCP双通道与Fake-IP剔除)
pub async fn resolve_ipv4_on_physical_nic(
    host: &str,
    bind_ip: Ipv4Addr,
    interface_name: Option<&str>,
) -> Result<Ipv4Addr> {
    if let Ok(ip) = host.trim().parse::<Ipv4Addr>() {
        if is_fake_or_virtual_ipv4(ip) {
            bail!("Rejected Fake-IP literal {ip}");
        }
        return Ok(ip);
    }

    let resolver =
        PhysicalNicDnsResolver::new(interface_name.map(ToString::to_string), &[]);
    if let Ok(CachedRecords::A(ips)) = resolver.query_records(host, QTYPE_A).await
        && let Some(first) = ips.into_iter().find(|ip| !is_fake_or_virtual_ipv4(*ip))
    {
        return Ok(first);
    }

    //若自动网卡选择与显式bind_ip不同，再用显式bind_ip执行一次物理网卡TCP-53兜底
    let ns_addrs: Vec<SocketAddr> = DEFAULT_CLEAN_DNS_IPS
        .iter()
        .copied()
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    if let Ok(Some((CachedRecords::A(ips), _))) =
        race_tcp_queries(host, QTYPE_A, &ns_addrs, interface_name, Some(bind_ip), None).await
        && let Some(first) = ips.into_iter().find(|ip| !is_fake_or_virtual_ipv4(*ip))
    {
        return Ok(first);
    }

    bail!("Failed to resolve clean non-FakeIP IPv4 address for {host}")
}

#[derive(Debug)]
enum TcpRaceFailure {
    NxDomain,
    TimedOut,
}

async fn race_tcp_queries(
    domain: &str,
    qtype: u16,
    targets: &[SocketAddr],
    if_name: Option<&str>,
    bind_v4: Option<Ipv4Addr>,
    bind_v6: Option<Ipv6Addr>,
) -> std::result::Result<Option<(CachedRecords, u32)>, TcpRaceFailure> {
    let Some(clean_domain) = normalize_dns_host(domain) else {
        return Err(TcpRaceFailure::TimedOut);
    };

    let mut join_set = JoinSet::new();
    for &ns in targets.iter().take(4) {
        let bind_ip = if ns.ip().is_loopback() {
            None
        } else if ns.is_ipv4() {
            bind_v4.map(IpAddr::V4)
        } else {
            bind_v6.map(IpAddr::V6)
        };
        if ns.is_ipv6() && !ns.ip().is_loopback() && bind_ip.is_none() {
            continue;
        }
        let iface = if ns.ip().is_loopback() {
            None
        } else {
            if_name.map(ToString::to_string)
        };
        let d_clone = clean_domain.clone();
        join_set.spawn(async move {
            tokio::time::timeout(
                TCP_FALLBACK_TIMEOUT,
                query_single_dns_over_tcp(ns, bind_ip, iface.as_deref(), &d_clone, qtype),
            )
            .await
        });
    }

    let mut saw_nodata = false;
    let mut saw_nx = false;
    while let Some(joined) = join_set.join_next().await {
        let Ok(Ok(Ok(parsed))) = joined else {
            continue;
        };
        match parsed {
            ParsedWireResponse::Clean { records, ttl_secs } => {
                join_set.abort_all();
                return Ok(Some((records, ttl_secs)));
            }
            ParsedWireResponse::NoData => {
                saw_nodata = true;
            }
            ParsedWireResponse::NxDomain => {
                saw_nx = true;
            }
            ParsedWireResponse::PoisonedFakeIp
            | ParsedWireResponse::Truncated
            | ParsedWireResponse::ServerFailure => {}
        }
    }

    if saw_nodata {
        Ok(None)
    } else if saw_nx {
        Err(TcpRaceFailure::NxDomain)
    } else {
        Err(TcpRaceFailure::TimedOut)
    }
}

async fn query_single_dns_over_tcp(
    ns: SocketAddr,
    bind_ip: Option<IpAddr>,
    if_name: Option<&str>,
    domain: &str,
    qtype: u16,
) -> Result<ParsedWireResponse> {
    let mut stream = connect_tcp_on_physical_nic(bind_ip, if_name, ns).await?;
    let tx_id: u16 = rand::rng().random();
    let query = build_dns_wire_query(tx_id, domain, qtype, false)?;
    let qlen = u16::try_from(query.len()).map_err(|_| anyhow!("DNS query too long"))?;

    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&qlen.to_be_bytes());
    framed.extend_from_slice(&query);
    stream.write_all(&framed).await?;

    let mut len_hdr = [0u8; 2];
    stream.read_exact(&mut len_hdr).await?;
    let rlen = u16::from_be_bytes(len_hdr) as usize;
    if rlen < 12 {
        bail!("TCP DNS response shorter than 12 bytes");
    }
    let mut rbuf = vec![0u8; rlen];
    stream.read_exact(&mut rbuf).await?;

    Ok(parse_dns_wire_response(&rbuf, tx_id, qtype))
}

fn shared_doh_http_client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let tls_cfg = iroh::tls::CaTlsConfig::default()
                .client_config(iroh::tls::default_provider())
                .ok()?;
            reqwest::Client::builder()
                .tls_backend_preconfigured(tls_cfg)
                .no_proxy()
                .connect_timeout(DOH_FALLBACK_TIMEOUT)
                .timeout(DOH_FALLBACK_TIMEOUT)
                .build()
                .ok()
        })
        .as_ref()
}

///并发请求字面量IP的RFC 8484加密DoH服务(端口443)，彻底突破Windows/macOS代理软件对UDP+TCP 53的双重Fake-IP劫持
async fn race_doh_queries(
    domain: &str,
    qtype: u16,
    doh_urls: &[&str],
) -> std::result::Result<Option<(CachedRecords, u32)>, TcpRaceFailure> {
    let Some(clean_domain) = normalize_dns_host(domain) else {
        return Err(TcpRaceFailure::TimedOut);
    };
    let Some(client) = shared_doh_http_client() else {
        return Err(TcpRaceFailure::TimedOut);
    };

    let include_edns0 = qtype == QTYPE_TXT;
    let Ok(wire_query) = build_dns_wire_query(0, &clean_domain, qtype, include_edns0) else {
        return Err(TcpRaceFailure::TimedOut);
    };

    let mut join_set = JoinSet::new();
    for &url in doh_urls.iter().take(4) {
        let cli = client.clone();
        let target_url = url.to_string();
        let body = wire_query.clone();
        join_set.spawn(async move {
            tokio::time::timeout(
                DOH_FALLBACK_TIMEOUT,
                query_single_dns_over_doh(cli, target_url, body, qtype),
            )
            .await
        });
    }

    let mut saw_nodata = false;
    let mut saw_nx = false;
    while let Some(joined) = join_set.join_next().await {
        let Ok(Ok(Ok(parsed))) = joined else {
            continue;
        };
        match parsed {
            ParsedWireResponse::Clean { records, ttl_secs } => {
                join_set.abort_all();
                return Ok(Some((records, ttl_secs)));
            }
            ParsedWireResponse::NoData => {
                saw_nodata = true;
            }
            ParsedWireResponse::NxDomain => {
                saw_nx = true;
            }
            ParsedWireResponse::PoisonedFakeIp
            | ParsedWireResponse::Truncated
            | ParsedWireResponse::ServerFailure => {}
        }
    }

    if saw_nodata {
        Ok(None)
    } else if saw_nx {
        Err(TcpRaceFailure::NxDomain)
    } else {
        Err(TcpRaceFailure::TimedOut)
    }
}

async fn query_single_dns_over_doh(
    client: reqwest::Client,
    url: String,
    wire_query: Vec<u8>,
    qtype: u16,
) -> Result<ParsedWireResponse> {
    let resp = client
        .post(&url)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(wire_query)
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("DoH HTTP {}", resp.status().as_u16());
    }
    let bytes = resp.bytes().await?;
    if bytes.len() < 12 {
        bail!("DoH response shorter than 12 bytes");
    }
    let rx_id = u16::from_be_bytes([bytes[0], bytes[1]]);
    Ok(parse_dns_wire_response(&bytes, rx_id, qtype))
}

async fn recv_opt(
    maybe_sock: &Option<UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match maybe_sock {
        Some(sock) => sock.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

fn normalize_dns_host(host: &str) -> Option<String> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn is_fake_or_unusable_dns_ipv6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (ip.segments()[0] & 0xffc0) == 0xfe80
        //Clash/Mihomo默认IPv6 Fake-IP地址池fdfe:dcba:9876::/48
        || ip.segments()[0] == 0xfdfe
}

pub fn build_dns_wire_query(
    id: u16,
    domain: &str,
    qtype: u16,
    include_edns0: bool,
) -> Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(96);
    pkt.extend_from_slice(&id.to_be_bytes());
    //Flags:RD=1(0x0100)
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    //QDCOUNT=1,ANCOUNT=0,NSCOUNT=0,ARCOUNT=0/1
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&(u16::from(include_edns0)).to_be_bytes());

    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("Invalid DNS label '{label}'");
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    //QCLASS=IN(1)
    pkt.extend_from_slice(&1u16.to_be_bytes());

    if include_edns0 {
        //RFC 6891 EDNS0 OPT伪记录:Root(0),Type=41,UDP Payload=4096(0x1000),ExtRCODE/Ver/Flags=0,RDLEN=0
        pkt.push(0);
        pkt.extend_from_slice(&41u16.to_be_bytes());
        pkt.extend_from_slice(&4096u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
    }
    Ok(pkt)
}

fn skip_dns_wire_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        let len = *buf.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            let _ = buf.get(pos + 1)?;
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
}

fn parse_dns_wire_response(buf: &[u8], expected_id: u16, qtype: u16) -> ParsedWireResponse {
    if buf.len() < 12 {
        return ParsedWireResponse::ServerFailure;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if id != expected_id || (flags & 0x8000) == 0 {
        return ParsedWireResponse::ServerFailure;
    }
    if (flags & 0x0200) != 0 {
        return ParsedWireResponse::Truncated;
    }
    let rcode = flags & 0x000F;
    if rcode == 3 {
        return ParsedWireResponse::NxDomain;
    }
    if rcode != 0 {
        return ParsedWireResponse::ServerFailure;
    }

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next_pos) = skip_dns_wire_name(buf, pos).and_then(|p| p.checked_add(4)) else {
            return ParsedWireResponse::ServerFailure;
        };
        if next_pos > buf.len() {
            return ParsedWireResponse::ServerFailure;
        }
        pos = next_pos;
    }

    let mut v4_out: Vec<Ipv4Addr> = Vec::new();
    let mut v6_out: Vec<Ipv6Addr> = Vec::new();
    let mut txt_out: Vec<TxtRecordData> = Vec::new();
    let mut min_ttl = MAX_CACHE_TTL_SECS;
    let mut raw_type_matches = 0usize;
    let mut poisoned_hits = 0usize;

    for _ in 0..ancount {
        let Some(after_name) = skip_dns_wire_name(buf, pos) else {
            return ParsedWireResponse::ServerFailure;
        };
        pos = after_name;
        if pos + 10 > buf.len() {
            return ParsedWireResponse::ServerFailure;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return ParsedWireResponse::ServerFailure;
        }
        let rdata = &buf[pos..pos + rdlen];
        pos += rdlen;

        if rclass != 1 {
            continue;
        }
        //无论查询何种记录类型，只要应答中夹带Fake-IP(常见于透明DNS劫持器对TXT/HTTPS查询强塞伪造A/AAAA记录)，立即判定为污染包
        if rtype == QTYPE_A && rdlen == 4 {
            let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
            if is_fake_or_virtual_ipv4(ip) {
                poisoned_hits += 1;
                if qtype == QTYPE_A {
                    raw_type_matches += 1;
                }
                continue;
            }
        } else if rtype == QTYPE_AAAA
            && rdlen == 16
            && let Ok(octets) = <[u8; 16]>::try_from(rdata)
        {
            let ip = Ipv6Addr::from(octets);
            if is_fake_or_unusable_dns_ipv6(ip) {
                poisoned_hits += 1;
                if qtype == QTYPE_AAAA {
                    raw_type_matches += 1;
                }
                continue;
            }
        }

        match (qtype, rtype) {
            (QTYPE_A, QTYPE_A) if rdlen == 4 => {
                raw_type_matches += 1;
                let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                if !v4_out.contains(&ip) {
                    v4_out.push(ip);
                }
                min_ttl = min_ttl.min(ttl);
            }
            (QTYPE_AAAA, QTYPE_AAAA) if rdlen == 16 => {
                raw_type_matches += 1;
                if let Ok(octets) = <[u8; 16]>::try_from(rdata) {
                    let ip = Ipv6Addr::from(octets);
                    if !v6_out.contains(&ip) {
                        v6_out.push(ip);
                    }
                    min_ttl = min_ttl.min(ttl);
                }
            }
            (QTYPE_TXT, QTYPE_TXT) => {
                raw_type_matches += 1;
                let mut chunks: Vec<Box<[u8]>> = Vec::new();
                let mut offset = 0usize;
                let mut malformed = false;
                while offset < rdata.len() {
                    let slen = rdata[offset] as usize;
                    offset += 1;
                    if offset + slen > rdata.len() {
                        malformed = true;
                        break;
                    }
                    chunks.push(rdata[offset..offset + slen].to_vec().into_boxed_slice());
                    offset += slen;
                }
                if !malformed {
                    txt_out.push(TxtRecordData::from(chunks));
                    min_ttl = min_ttl.min(ttl);
                }
            }
            _ => {}
        }
    }

    match qtype {
        QTYPE_A if !v4_out.is_empty() => ParsedWireResponse::Clean {
            records: CachedRecords::A(v4_out),
            ttl_secs: min_ttl,
        },
        QTYPE_AAAA if !v6_out.is_empty() => ParsedWireResponse::Clean {
            records: CachedRecords::Aaaa(v6_out),
            ttl_secs: min_ttl,
        },
        QTYPE_TXT if !txt_out.is_empty() => ParsedWireResponse::Clean {
            records: CachedRecords::Txt(txt_out),
            ttl_secs: min_ttl,
        },
        _ if poisoned_hits > 0 && (raw_type_matches == 0 || poisoned_hits == raw_type_matches) => {
            ParsedWireResponse::PoisonedFakeIp
        }
        _ => ParsedWireResponse::NoData,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn extract_question_end(pkt: &[u8]) -> usize {
        let mut p = 12;
        while p < pkt.len() && pkt[p] != 0 {
            p += 1 + pkt[p] as usize;
        }
        p + 1 + 4
    }

    fn build_mock_a_response(req: &[u8], ip: Ipv4Addr, truncated: bool) -> Vec<u8> {
        let q_end = extract_question_end(req);
        let mut resp = Vec::new();
        resp.extend_from_slice(&req[0..2]);
        let flags: u16 = if truncated { 0x8380 } else { 0x8180 };
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&(u16::from(!truncated)).to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&req[12..q_end]);
        if !truncated {
            //Name pointer to offset 12 (0xC00C)
            resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
            resp.extend_from_slice(&QTYPE_A.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&ip.octets());
        }
        resp
    }

    #[tokio::test]
    async fn rejects_fake_ip_udp_poison_and_falls_back_to_clean_server_and_tcp() {
        //1.模拟被Fake-IP劫持的UDP服务器(极速返回198.18.0.39)
        let poisoned_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let poisoned_addr = poisoned_udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, src)) = poisoned_udp.recv_from(&mut buf).await {
                let reply = build_mock_a_response(&buf[..n], Ipv4Addr::new(198, 18, 0, 39), false);
                let _ = poisoned_udp.send_to(&reply, src).await;
            }
        });

        //2.模拟UDP返回TC=1截断、TCP-53返回真实公网IP(5.223.65.62)加上多段_iroh TXT记录的纯净服务器
        let clean_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let clean_port = clean_udp.local_addr().unwrap().port();
        let clean_tcp = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            clean_port,
        )))
        .await
        .unwrap();
        let clean_addr = clean_tcp.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, src)) = clean_udp.recv_from(&mut buf).await {
                //故意稍晚10ms返回TC=1，验证即使污染包先到也会被丢弃并触发TCP-53回退
                tokio::time::sleep(Duration::from_millis(10)).await;
                let reply = build_mock_a_response(&buf[..n], Ipv4Addr::new(5, 223, 65, 62), true);
                let _ = clean_udp.send_to(&reply, src).await;
            }
        });

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = clean_tcp.accept().await {
                tokio::spawn(async move {
                    let mut len_hdr = [0u8; 2];
                    if stream.read_exact(&mut len_hdr).await.is_err() {
                        return;
                    }
                    let qlen = u16::from_be_bytes(len_hdr) as usize;
                    let mut qbuf = vec![0u8; qlen];
                    if stream.read_exact(&mut qbuf).await.is_err() {
                        return;
                    }
                    let q_end = extract_question_end(&qbuf);
                    let qtype = u16::from_be_bytes([qbuf[q_end - 4], qbuf[q_end - 3]]);
                    let payload = if qtype == QTYPE_TXT {
                        let mut resp = Vec::new();
                        resp.extend_from_slice(&qbuf[0..2]);
                        resp.extend_from_slice(&0x8180u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&qbuf[12..q_end]);
                        resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
                        resp.extend_from_slice(&QTYPE_TXT.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&45u32.to_be_bytes());
                        let s1 = b"relay=https://aps1-1.";
                        let s2 = b"relay.n0.iroh.link/";
                        let rdlen = (1 + s1.len() + 1 + s2.len()) as u16;
                        resp.extend_from_slice(&rdlen.to_be_bytes());
                        resp.push(s1.len() as u8);
                        resp.extend_from_slice(s1);
                        resp.push(s2.len() as u8);
                        resp.extend_from_slice(s2);
                        resp
                    } else {
                        build_mock_a_response(&qbuf, Ipv4Addr::new(5, 223, 65, 62), false)
                    };
                    let plen = payload.len() as u16;
                    let _ = stream.write_all(&plen.to_be_bytes()).await;
                    let _ = stream.write_all(&payload).await;
                });
            }
        });

        let resolver = PhysicalNicDnsResolver::with_nameserver_addrs(
            None,
            vec![poisoned_addr, clean_addr],
        )
        .into_iroh_resolver();

        let ips: Vec<IpAddr> = resolver
            .lookup_ipv4("aps1-1.relay.n0.iroh.link", Duration::from_secs(2))
            .await
            .unwrap()
            .collect();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(5, 223, 65, 62))]);

        let txts: Vec<String> = resolver
            .lookup_txt("_iroh.testnode.dns.iroh.link", Duration::from_secs(2))
            .await
            .unwrap()
            .map(|t| t.to_string())
            .collect();
        assert_eq!(txts, vec!["relay=https://aps1-1.relay.n0.iroh.link/".to_string()]);
    }

    #[tokio::test]
    async fn doh_wireformat_fallback_recovers_clean_ip_and_rejects_fake_ip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        //服务器1:模拟返回198.18.0.99 Fake-IP的污染DoH端点
        let fake_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake_addr = fake_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = fake_listener.accept().await {
                let mut buf = vec![0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if let Some(body_pos) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                    let q = &buf[body_pos + 4..n];
                    let wire = build_mock_a_response(q, Ipv4Addr::new(198, 18, 0, 99), false);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        wire.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&wire).await;
                }
            }
        });

        //服务器2:返回真实公网IP 119.29.29.99的纯净RFC 8484 DoH端点
        let clean_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clean_addr = clean_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = clean_listener.accept().await {
                let mut buf = vec![0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if let Some(body_pos) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                    let q = &buf[body_pos + 4..n];
                    let wire = build_mock_a_response(q, Ipv4Addr::new(119, 29, 29, 99), false);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        wire.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&wire).await;
                }
            }
        });

        let fake_url = format!("http://{fake_addr}/dns-query");
        let clean_url = format!("http://{clean_addr}/dns-query");
        let urls = [fake_url.as_str(), clean_url.as_str()];
        let (records, _ttl) = race_doh_queries("stun.chat.bilibili.com", QTYPE_A, &urls)
            .await
            .expect("DoH race must succeed")
            .expect("DoH race must return clean A record");
        match records {
            CachedRecords::A(ips) => assert_eq!(ips, vec![Ipv4Addr::new(119, 29, 29, 99)]),
            other => panic!("unexpected record kind: {other:?}"),
        }
    }
}
