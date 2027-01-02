use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use ipnet::Ipv6Net;
use iroh::{EndpointAddr, EndpointId};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};
use tracing::{debug, info};

use crate::config::{
    DEFAULT_NETWORK_ID, OverlayNetworkConfig, PeerConfig, VIRTUAL_DOMAIN_SUFFIX,
    normalize_network_id,
};

const MANAGED_HOSTS_BEGIN: &str = "# >>> xlink-managed-hosts >>>";
const MANAGED_HOSTS_END: &str = "# <<< xlink-managed-hosts <<<";
const MANAGED_RESOLVER_MARKER: &str = "# xlink-managed-resolver";
const DNS_TTL_SECS: u32 = 15;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDomainMapping {
    pub alias: String,
    #[serde(default = "default_net_id_str")]
    pub network_id: String,
    pub domain: String,
    #[serde(default)]
    pub network_domain: String,
    pub ula_ipv6: String,
}

fn default_net_id_str() -> String {
    DEFAULT_NETWORK_ID.to_string()
}

#[derive(Debug, Clone)]
pub struct NetworkUlaSlice {
    pub network_id: String,
    pub network_name: String,
    pub prefix_bytes: [u8; 8],
    pub subnet_cidr: String,
    pub local_ula: Ipv6Addr,
    pub dns_zone: String,
}

#[derive(Debug, Clone)]
pub struct PeerUlaEntry {
    pub alias: String,
    pub network_id: String,
    pub domain: String,
    pub network_domain: String,
    pub peer_id: EndpointId,
    pub ula_ip: Ipv6Addr,
}

///RFC 4193纯IPv6多Overlay网络组地址规划表：
///在同一48位Global ID伞形前缀下为每个Overlay网络组分配独立/64子网(支持自定义/64覆盖)，零IPv4网段占用
#[derive(Debug, Clone)]
pub struct UlaPlan {
    pub prefix_bytes: [u8; 8],
    pub subnet_cidr: String,
    pub umbrella_cidr: String,
    pub extra_route_cidrs: Vec<String>,
    pub local_alias: String,
    pub local_domain: String,
    pub local_ula: Ipv6Addr,
    pub network_slices: BTreeMap<String, NetworkUlaSlice>,
    active_prefixes: HashSet<[u8; 8]>,
    local_ulas: HashSet<Ipv6Addr>,
    pub by_alias: BTreeMap<String, PeerUlaEntry>,
    pub by_scoped_fqdn: HashMap<String, Ipv6Addr>,
    pub by_ip: HashMap<Ipv6Addr, PeerUlaEntry>,
}

impl UlaPlan {
    pub fn build(
        local_id: EndpointId,
        local_name: &str,
        custom_prefix: Option<&str>,
        peers: &BTreeMap<String, EndpointAddr>,
    ) -> Result<Self> {
        let mut default_nets = BTreeMap::new();
        default_nets.insert(
            DEFAULT_NETWORK_ID.to_string(),
            OverlayNetworkConfig {
                name: "默认Overlay网络".to_string(),
                ula_subnet: custom_prefix.map(ToString::to_string),
                token: None,
                enabled: true,
                ..Default::default()
            },
        );
        Self::build_multi_network(
            local_id,
            local_name,
            custom_prefix,
            &default_nets,
            peers,
            &BTreeMap::new(),
        )
    }

    pub fn build_multi_network(
        local_id: EndpointId,
        local_name: &str,
        custom_default_prefix: Option<&str>,
        networks: &BTreeMap<String, OverlayNetworkConfig>,
        peers: &BTreeMap<String, EndpointAddr>,
        peer_configs: &BTreeMap<String, PeerConfig>,
    ) -> Result<Self> {
        let default_prefix = match custom_default_prefix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_custom_ula_prefix(raw)?,
            None => derive_conflict_free_ula_prefix(local_id),
        };

        let global_48: [u8; 6] = [
            default_prefix[0],
            default_prefix[1],
            default_prefix[2],
            default_prefix[3],
            default_prefix[4],
            default_prefix[5],
        ];
        let umbrella_base = Ipv6Addr::from([
            global_48[0],
            global_48[1],
            global_48[2],
            global_48[3],
            global_48[4],
            global_48[5],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        let umbrella_cidr = format!("{umbrella_base}/48");

        let clean_local = sanitize_dns_label(local_name);
        let local_alias = if clean_local.is_empty() {
            format!("node-{}", local_id.fmt_short())
        } else {
            clean_local
        };
        let local_domain = format!("{local_alias}{VIRTUAL_DOMAIN_SUFFIX}");

        let mut active_prefixes = HashSet::new();
        let mut local_ulas = HashSet::new();
        let mut extra_route_cidrs = Vec::new();
        let mut network_slices = BTreeMap::new();

        //先注册默认网络组，保证default始终稳定使用default_prefix(兼容既有IP不变)
        let mut ordered_nets: BTreeMap<String, OverlayNetworkConfig> = BTreeMap::new();
        for (k, v) in networks {
            ordered_nets.insert(normalize_network_id(k), v.clone());
        }
        ordered_nets
            .entry(DEFAULT_NETWORK_ID.to_string())
            .or_insert_with(|| OverlayNetworkConfig {
                name: "默认Overlay网络".to_string(),
                ula_subnet: custom_default_prefix.map(ToString::to_string),
                token: None,
                enabled: true,
                ..Default::default()
            });

        for (nid, ncfg) in &ordered_nets {
            let p_bytes = if let Some(raw_sub) =
                ncfg.ula_subnet.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                parse_custom_ula_prefix(raw_sub)?
            } else if nid == DEFAULT_NETWORK_ID {
                default_prefix
            } else {
                derive_network_subnet_prefix(global_48, nid, &active_prefixes)
            };

            active_prefixes.insert(p_bytes);
            let net_local_ula = build_ula_addr(p_bytes, [0, 0, 0, 0, 0, 0, 0, 1]);
            local_ulas.insert(net_local_ula);
            let net_base = build_ula_addr(p_bytes, [0; 8]);
            let subnet_cidr = format!("{net_base}/64");
            if p_bytes[..6] != global_48 {
                extra_route_cidrs.push(subnet_cidr.clone());
            }

            let dns_zone = if nid == DEFAULT_NETWORK_ID {
                "xlink".to_string()
            } else {
                format!("{nid}.xlink")
            };

            network_slices.insert(
                nid.clone(),
                NetworkUlaSlice {
                    network_id: nid.clone(),
                    network_name: ncfg.name.clone(),
                    prefix_bytes: p_bytes,
                    subnet_cidr,
                    local_ula: net_local_ula,
                    dns_zone,
                },
            );
        }

        let default_slice = network_slices[DEFAULT_NETWORK_ID].clone();
        let local_ula = default_slice.local_ula;
        let subnet_cidr = default_slice.subnet_cidr.clone();

        let mut used_ips = local_ulas.clone();
        for sl in network_slices.values() {
            used_ips.insert(build_ula_addr(sl.prefix_bytes, [0; 8]));
        }

        let mut by_alias = BTreeMap::new();
        let mut by_scoped_fqdn = HashMap::new();
        let mut by_ip = HashMap::new();

        for (nid, sl) in &network_slices {
            by_scoped_fqdn.insert(format!("{local_alias}.{nid}.xlink"), sl.local_ula);
        }

        for (alias, addr) in peers {
            let lower_alias = alias.trim().to_ascii_lowercase();
            if lower_alias.is_empty() {
                continue;
            }
            let net_id = peer_configs
                .get(alias)
                .map(PeerConfig::effective_network_id)
                .unwrap_or_else(|| DEFAULT_NETWORK_ID.to_string());
            if ordered_nets.get(&net_id).is_some_and(|n| !n.enabled) {
                continue;
            }
            let slice = network_slices.get(&net_id).unwrap_or(&default_slice);
            let ula_ip = derive_peer_ula_addr(slice.prefix_bytes, addr.id, &mut used_ips);
            let domain = format!("{lower_alias}{VIRTUAL_DOMAIN_SUFFIX}");
            let network_domain = format!("{lower_alias}.{net_id}{VIRTUAL_DOMAIN_SUFFIX}");
            by_scoped_fqdn.insert(network_domain.clone(), ula_ip);

            let entry = PeerUlaEntry {
                alias: lower_alias.clone(),
                network_id: net_id,
                domain,
                network_domain,
                peer_id: addr.id,
                ula_ip,
            };
            by_ip.insert(ula_ip, entry.clone());
            by_alias.insert(lower_alias, entry);
        }

        Ok(Self {
            prefix_bytes: default_slice.prefix_bytes,
            subnet_cidr,
            umbrella_cidr,
            extra_route_cidrs,
            local_alias,
            local_domain,
            local_ula,
            network_slices,
            active_prefixes,
            local_ulas,
            by_alias,
            by_scoped_fqdn,
            by_ip,
        })
    }

    pub fn peer_mappings_report(&self) -> Vec<PeerDomainMapping> {
        self.by_alias
            .values()
            .map(|e| PeerDomainMapping {
                alias: e.alias.clone(),
                network_id: e.network_id.clone(),
                domain: e.domain.clone(),
                network_domain: e.network_domain.clone(),
                ula_ipv6: e.ula_ip.to_string(),
            })
            .collect()
    }

    pub fn hosts_entries(&self) -> Vec<(Ipv6Addr, String)> {
        let mut list = Vec::with_capacity(self.by_alias.len() * 2 + 2);
        list.push((self.local_ula, self.local_domain.clone()));
        for entry in self.by_alias.values() {
            list.push((entry.ula_ip, entry.domain.clone()));
            if entry.network_id != DEFAULT_NETWORK_ID {
                list.push((entry.ula_ip, entry.network_domain.clone()));
            }
        }
        list
    }

    pub fn is_local_ula(&self, ip: Ipv6Addr) -> bool {
        self.local_ulas.contains(&ip)
    }

    ///解析<alias>.xlink、<alias>.<network>.xlink、子域名通配以及Split-DNS搜索域相对主机名
    pub fn resolve_domain(&self, raw_qname: &str) -> Option<Ipv6Addr> {
        let q = raw_qname.trim().trim_end_matches('.').to_ascii_lowercase();
        if q.is_empty() {
            return None;
        }

        if let Some(&exact_scoped) = self.by_scoped_fqdn.get(&q) {
            return Some(exact_scoped);
        }

        let candidate = if let Some(stripped) = q.strip_suffix(VIRTUAL_DOMAIN_SUFFIX) {
            stripped
        } else if !q.contains('.') {
            q.as_str()
        } else {
            return None;
        };

        if candidate.is_empty() {
            return None;
        }
        if candidate == "localhost" || candidate == "self" || candidate == self.local_alias {
            return Some(self.local_ula);
        }
        if let Some(peer) = self.by_alias.get(candidate) {
            return Some(peer.ula_ip);
        }
        //支持*.<alias>.<network>.xlink与*.<alias>.xlink两级通配
        if let Some((prefix_part, tail)) = candidate.rsplit_once('.') {
            if let Some(peer) = self.by_alias.get(tail) {
                return Some(peer.ula_ip);
            }
            let scoped_try = format!("{prefix_part}.{tail}.xlink");
            if let Some(&ip) = self.by_scoped_fqdn.get(&scoped_try) {
                return Some(ip);
            }
            if let Some((_, sub_alias)) = prefix_part.rsplit_once('.') {
                let sub_scoped = format!("{sub_alias}.{tail}.xlink");
                if let Some(&ip) = self.by_scoped_fqdn.get(&sub_scoped) {
                    return Some(ip);
                }
            }
        }
        None
    }

    ///解析ip6.arpa反向PTR查询，使ping6与traceroute6直接回显节点.xlink域名
    pub fn resolve_ptr(&self, raw_qname: &str) -> Option<String> {
        let ip = parse_ip6_arpa_qname(raw_qname)?;
        if self.is_local_ula(ip) {
            return Some(format!("{}.", self.local_domain));
        }
        self.by_ip.get(&ip).map(|e| format!("{}.", e.domain))
    }

    pub fn contains_ula_ip(&self, ip: Ipv6Addr) -> bool {
        let mut p = [0u8; 8];
        p.copy_from_slice(&ip.octets()[..8]);
        self.active_prefixes.contains(&p)
    }
}

fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' || ch == ' ' {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

pub fn validate_ula_prefix_str(raw: &str) -> Result<()> {
    parse_custom_ula_prefix(raw).map(|_| ())
}

fn parse_custom_ula_prefix(raw: &str) -> Result<[u8; 8]> {
    let net: Ipv6Net = raw
        .parse()
        .with_context(|| format!("无效的IPv6 ULA前缀 '{raw}'，示例: fd78:6c6e:6b00::/64"))?;
    if net.prefix_len() > 64 {
        bail!("IPv6 ULA前缀长度必须小于或等于/64，当前为/{}", net.prefix_len());
    }
    let oct = net.network().octets();
    if (oct[0] & 0xfe) != 0xfc {
        bail!("虚拟网卡仅允许RFC 4193私有IPv6地址段(fc00::/7，推荐fd开头)，拒绝 '{raw}'");
    }
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&oct[..8]);
    Ok(prefix)
}

fn derive_conflict_free_ula_prefix(local_id: EndpointId) -> [u8; 8] {
    let key = blake3::derive_key("xlink-rfc4193-ula-prefix-v1", local_id.as_bytes());
    let mut prefix = [
        0xfd, key[0], key[1], key[2], key[3], key[4], key[5], key[6],
    ];
    let own_global_48 = [0xfd, key[0], key[1], key[2], key[3], key[4]];

    //校验宿主机现有第三方网卡IPv6前缀，排除xlink自身已绑定的::1虚拟网卡地址以免热更新或动态刷新时误判自碰撞递增子网号
    let mut host_prefixes = HashSet::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let IpAddr::V6(v6) = iface.ip() {
                let oct = v6.octets();
                if oct[..6] == own_global_48 && oct[8..] == [0, 0, 0, 0, 0, 0, 0, 1] {
                    continue;
                }
                let mut p = [0u8; 8];
                p.copy_from_slice(&oct[..8]);
                host_prefixes.insert(p);
            }
        }
    }

    for step in 0..=u16::MAX {
        if !host_prefixes.contains(&prefix) {
            break;
        }
        let next_sub = u16::from_be_bytes([key[5], key[6]]).wrapping_add(step.wrapping_add(1));
        let [s0, s1] = next_sub.to_be_bytes();
        prefix[6] = s0;
        prefix[7] = s1;
    }
    prefix
}

fn derive_network_subnet_prefix(
    global_48: [u8; 6],
    network_id: &str,
    taken: &HashSet<[u8; 8]>,
) -> [u8; 8] {
    let h = blake3::derive_key("xlink-ula-net-subnet-v1", network_id.as_bytes());
    let base_sub = u16::from_be_bytes([h[0], h[1]]);
    for step in 0..=u16::MAX {
        let sub = base_sub.wrapping_add(step);
        let [s0, s1] = sub.to_be_bytes();
        let cand = [
            global_48[0],
            global_48[1],
            global_48[2],
            global_48[3],
            global_48[4],
            global_48[5],
            s0,
            s1,
        ];
        if !taken.contains(&cand) {
            return cand;
        }
    }
    [
        global_48[0],
        global_48[1],
        global_48[2],
        global_48[3],
        global_48[4],
        global_48[5],
        h[0],
        h[1],
    ]
}

fn derive_peer_ula_addr(
    prefix_bytes: [u8; 8],
    peer_id: EndpointId,
    used: &mut HashSet<Ipv6Addr>,
) -> Ipv6Addr {
    let hash = blake3::derive_key("xlink-rfc4193-peer-iid-v1", peer_id.as_bytes());
    let mut iid_u64 = u64::from_be_bytes([
        hash[0] & 0xfd,
        hash[1],
        hash[2],
        hash[3],
        hash[4],
        hash[5],
        hash[6],
        hash[7],
    ]);

    loop {
        if iid_u64 <= 1 {
            iid_u64 = 2;
        }
        let cand = build_ula_addr(prefix_bytes, iid_u64.to_be_bytes());
        if used.insert(cand) {
            return cand;
        }
        iid_u64 = iid_u64.wrapping_add(1);
    }
}

fn build_ula_addr(prefix: [u8; 8], iid: [u8; 8]) -> Ipv6Addr {
    let mut oct = [0u8; 16];
    oct[..8].copy_from_slice(&prefix);
    oct[8..].copy_from_slice(&iid);
    Ipv6Addr::from(oct)
}

fn parse_ip6_arpa_qname(raw: &str) -> Option<Ipv6Addr> {
    let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let body = clean.strip_suffix(".ip6.arpa")?;
    let mut nibbles = Vec::with_capacity(32);
    for part in body.split('.') {
        if part.len() != 1 {
            return None;
        }
        let val = u8::from_str_radix(part, 16).ok()?;
        nibbles.push(val);
    }
    if nibbles.len() != 32 {
        return None;
    }
    nibbles.reverse();
    let mut oct = [0u8; 16];
    for i in 0..16 {
        oct[i] = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
    }
    Some(Ipv6Addr::from(oct))
}

///启动仅监听本地回环高端口(默认127.0.0.1:19853)的UDP+TCP双栈.xlink专属DNS服务器
pub async fn spawn_ula_dns_server(
    listen_addr: SocketAddr,
    plan: Arc<UlaPlan>,
) -> Result<(SocketAddr, Vec<JoinHandle<()>>)> {
    let subnet = plan.subnet_cidr.clone();
    spawn_ula_dns_server_dynamic(listen_addr, &subnet, Arc::new(move || plan.clone())).await
}

///启动支持实时读取最新UlaPlan快照的动态.xlink专属DNS服务器(新成员入组或踢人吊销即时生效)
pub async fn spawn_ula_dns_server_dynamic(
    listen_addr: SocketAddr,
    initial_subnet: &str,
    plan_provider: Arc<dyn Fn() -> Arc<UlaPlan> + Send + Sync>,
) -> Result<(SocketAddr, Vec<JoinHandle<()>>)> {
    let max_tries = if listen_addr.port() == 0 { 16 } else { 1 };
    let mut last_tcp_err = None;
    let mut bound_pair = None;
    for _ in 0..max_tries {
        let udp = UdpSocket::bind(listen_addr)
            .await
            .with_context(|| format!("绑定本地.xlink UDP DNS端口 {listen_addr} 失败"))?;
        let actual_addr = udp.local_addr()?;
        match TcpListener::bind(actual_addr).await {
            Ok(tcp) => {
                bound_pair = Some((Arc::new(udp), actual_addr, tcp));
                break;
            }
            Err(e) => {
                last_tcp_err = Some((actual_addr, e));
            }
        }
    }
    let (udp, actual_addr, tcp) = match bound_pair {
        Some(t) => t,
        None => {
            let (addr, err) = last_tcp_err.unwrap();
            return Err(err).with_context(|| format!("绑定本地.xlink TCP DNS端口 {addr} 失败"));
        }
    };

    info!(
        listen = %actual_addr,
        subnet = %initial_subnet,
        "Started local pure-IPv6 ULA Split-DNS server for *.xlink"
    );

    let mut handles = Vec::with_capacity(2);

    let udp_sock = udp.clone();
    let provider_udp = plan_provider.clone();
    handles.push(tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let plan_now = provider_udp();
            if let Some(resp) = handle_dns_wire_query(&buf[..n], &plan_now) {
                let _ = udp_sock.send_to(&resp, peer).await;
            }
        }
    }));

    let provider_tcp = plan_provider;
    handles.push(tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let p_fn = provider_tcp.clone();
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                while stream.read_exact(&mut len_buf).await.is_ok() {
                    let msg_len = u16::from_be_bytes(len_buf) as usize;
                    if msg_len == 0 || msg_len > 8192 {
                        break;
                    }
                    let mut msg = vec![0u8; msg_len];
                    if stream.read_exact(&mut msg).await.is_err() {
                        break;
                    }
                    let plan_now = p_fn();
                    if let Some(resp) = handle_dns_wire_query(&msg, &plan_now) {
                        let rlen = (resp.len() as u16).to_be_bytes();
                        if stream.write_all(&rlen).await.is_err()
                            || stream.write_all(&resp).await.is_err()
                        {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            });
        }
    }));

    Ok((actual_addr, handles))
}

///处理单条RFC 1035/RFC 3596 DNS查询报文：
///已存在节点查AAAA返回ULA地址，查A/HTTPS等返回NOERROR空答复(NODATA)防止双栈解析器中断，未知节点返回NXDOMAIN
pub fn handle_dns_wire_query(pkt: &[u8], plan: &UlaPlan) -> Option<Vec<u8>> {
    if pkt.len() < 12 {
        return None;
    }
    let tx_id = [pkt[0], pkt[1]];
    let req_flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    //忽略响应包(QR==1)
    if (req_flags & 0x8000) != 0 {
        return None;
    }
    let opcode = (req_flags >> 11) & 0x0f;
    let rd_flag = req_flags & 0x0100;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);

    if opcode != 0 || qdcount == 0 {
        return Some(build_empty_dns_reply(tx_id, rd_flag, 4, &[], false));
    }

    let (qname, after_name) = parse_dns_qname(pkt, 12)?;
    if after_name + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
    let qclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
    let question_slice = &pkt[12..after_name + 4];
    let has_edns = arcount > 0 && packet_has_edns_opt(pkt, after_name + 4);

    if qclass != 1 && qclass != 255 {
        return Some(build_empty_dns_reply(
            tx_id,
            rd_flag,
            3,
            question_slice,
            has_edns,
        ));
    }

    //反向ip6.arpa PTR查询
    if qtype == 12 && qname.to_ascii_lowercase().ends_with(".ip6.arpa") {
        if let Some(ptr_target) = plan.resolve_ptr(&qname) {
            let rdata = encode_dns_name(&ptr_target);
            return Some(build_single_rr_dns_reply(
                tx_id,
                rd_flag,
                question_slice,
                12,
                &rdata,
                has_edns,
            ));
        }
        return Some(build_empty_dns_reply(
            tx_id,
            rd_flag,
            3,
            question_slice,
            has_edns,
        ));
    }

    match plan.resolve_domain(&qname) {
        Some(ula_ip) => {
            if qtype == 28 || qtype == 255 {
                Some(build_single_rr_dns_reply(
                    tx_id,
                    rd_flag,
                    question_slice,
                    28,
                    &ula_ip.octets(),
                    has_edns,
                ))
            } else {
                //关键兼容细节:对A(1)/HTTPS(65)返回NOERROR+0条Answer(NODATA)，确保getaddrinfo立即采用AAAA结果
                Some(build_empty_dns_reply(
                    tx_id,
                    rd_flag,
                    0,
                    question_slice,
                    has_edns,
                ))
            }
        }
        None => Some(build_empty_dns_reply(
            tx_id,
            rd_flag,
            3,
            question_slice,
            has_edns,
        )),
    }
}

fn build_empty_dns_reply(
    tx_id: [u8; 2],
    rd_flag: u16,
    rcode: u16,
    question: &[u8],
    edns: bool,
) -> Vec<u8> {
    let flags: u16 = 0x8400 | rd_flag | (rcode & 0x0f);
    let qd: u16 = if question.is_empty() { 0 } else { 1 };
    let ar: u16 = if edns { 1 } else { 0 };
    let mut out = Vec::with_capacity(12 + question.len() + 16);
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qd.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&ar.to_be_bytes());
    out.extend_from_slice(question);
    if edns {
        append_edns_opt_rr(&mut out);
    }
    out
}

fn build_single_rr_dns_reply(
    tx_id: [u8; 2],
    rd_flag: u16,
    question: &[u8],
    rr_type: u16,
    rdata: &[u8],
    edns: bool,
) -> Vec<u8> {
    let flags: u16 = 0x8400 | rd_flag;
    let ar: u16 = if edns { 1 } else { 0 };
    let mut out = Vec::with_capacity(12 + question.len() + 16 + rdata.len() + 12);
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&ar.to_be_bytes());
    out.extend_from_slice(question);

    //使用0xc00c压缩指针指向偏移12处的Question名称
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&rr_type.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&DNS_TTL_SECS.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);

    if edns {
        append_edns_opt_rr(&mut out);
    }
    out
}

fn append_edns_opt_rr(out: &mut Vec<u8>) {
    out.push(0x00); //Root名称
    out.extend_from_slice(&41u16.to_be_bytes()); //OPT
    out.extend_from_slice(&1232u16.to_be_bytes()); //UDP载荷上限
    out.extend_from_slice(&0u32.to_be_bytes()); //扩展RCODE与版本0
    out.extend_from_slice(&0u16.to_be_bytes()); //RDLEN=0
}

fn packet_has_edns_opt(pkt: &[u8], offset_after_q: usize) -> bool {
    //仅在无Answer/Authority附加区紧随Question时快速识别常见EDNS0 OPT(0x00 0x00 0x29)
    let an = u16::from_be_bytes([pkt[6], pkt[7]]);
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]);
    if an == 0 && ns == 0 && offset_after_q + 11 <= pkt.len() {
        return pkt[offset_after_q] == 0x00
            && u16::from_be_bytes([pkt[offset_after_q + 1], pkt[offset_after_q + 2]]) == 41;
    }
    false
}

fn parse_dns_qname(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_after_first = None;
    let mut jumps = 0usize;

    loop {
        if pos >= pkt.len() || jumps > 16 {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            if end_after_first.is_none() {
                end_after_first = Some(pos + 1);
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if end_after_first.is_none() {
                end_after_first = Some(pos + 2);
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let l = len as usize;
        if pos + 1 + l > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos + 1..pos + 1 + l]).ok()?;
        labels.push(label);
        pos += 1 + l;
    }

    Some((labels.join("."), end_after_first?))
}

fn encode_dns_name(fqdn: &str) -> Vec<u8> {
    let clean = fqdn.trim().trim_end_matches('.');
    let mut out = Vec::with_capacity(clean.len() + 2);
    if !clean.is_empty() {
        for label in clean.split('.') {
            let b = label.as_bytes();
            let take = b.len().min(63);
            out.push(take as u8);
            out.extend_from_slice(&b[..take]);
        }
    }
    out.push(0);
    out
}

///生成受控hosts文件内容，完整保留用户、OpenVPN与代理工具原有的每一行配置
pub fn apply_managed_hosts_content(existing: &str, entries: &[(Ipv6Addr, String)]) -> String {
    let stripped = strip_managed_hosts_content(existing);
    if entries.is_empty() {
        return stripped;
    }
    let eol = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = stripped.trim_end_matches(['\r', '\n']).to_string();
    if !out.is_empty() {
        out.push_str(eol);
        out.push_str(eol);
    }
    out.push_str(MANAGED_HOSTS_BEGIN);
    out.push_str(eol);
    for (ip, domain) in entries {
        out.push_str(&format!("{ip}\t{domain}{eol}"));
    }
    out.push_str(MANAGED_HOSTS_END);
    out.push_str(eol);
    out
}

///仅精准剥离xlink受控标记块，不改动系统hosts任何其余内容
pub fn strip_managed_hosts_content(existing: &str) -> String {
    let eol = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let mut kept = Vec::new();
    let mut inside_managed = false;

    for raw_line in existing.lines() {
        let trimmed = raw_line.trim();
        if trimmed == MANAGED_HOSTS_BEGIN {
            inside_managed = true;
            continue;
        }
        if trimmed == MANAGED_HOSTS_END {
            inside_managed = false;
            continue;
        }
        if !inside_managed {
            kept.push(raw_line);
        }
    }

    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }

    if kept.is_empty() {
        String::new()
    } else {
        let mut s = kept.join(eol);
        s.push_str(eol);
        s
    }
}

pub fn render_macos_resolver_file(dns_addr: SocketAddr) -> String {
    format!(
        "{MANAGED_RESOLVER_MARKER}\ndomain xlink\nnameserver {}\nport {}\nsearch_order 1\ntimeout 2\n",
        dns_addr.ip(),
        dns_addr.port()
    )
}

pub fn system_hosts_file_path() -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

pub fn macos_resolver_dir_path() -> PathBuf {
    PathBuf::from("/etc/resolver")
}

///RAII守卫：仅管理/etc/resolver/xlink与hosts中的xlink标记段落，退出或热重载时自动无痕清理
pub struct SystemDnsRegistrationGuard {
    hosts_path: Option<PathBuf>,
    resolver_file: Option<PathBuf>,
}

impl SystemDnsRegistrationGuard {
    pub fn install(
        dns_addr: SocketAddr,
        plan: &UlaPlan,
        sync_hosts: bool,
        install_resolver: bool,
    ) -> (Self, bool, bool) {
        let mut guard = Self {
            hosts_path: None,
            resolver_file: None,
        };
        let mut resolver_ok = false;
        let mut hosts_ok = false;

        if install_resolver && cfg!(target_os = "macos") {
            let dir = macos_resolver_dir_path();
            match install_macos_resolver_at(&dir, dns_addr) {
                Ok(file) => {
                    guard.resolver_file = Some(file);
                    resolver_ok = true;
                }
                Err(e) => {
                    debug!("跳过写入 /etc/resolver/xlink (未提权或只读): {e:#}");
                }
            }
        }

        if sync_hosts {
            let hp = system_hosts_file_path();
            match sync_hosts_file_at(&hp, &plan.hosts_entries()) {
                Ok(()) => {
                    guard.hosts_path = Some(hp);
                    hosts_ok = true;
                }
                Err(e) => {
                    debug!("跳过同步 hosts .xlink映射 (未提权或只读): {e:#}");
                }
            }
        }

        if resolver_ok || hosts_ok {
            flush_os_dns_cache_best_effort();
        }

        (guard, resolver_ok, hosts_ok)
    }

    pub fn cleanup_stale_best_effort() {
        let hp = system_hosts_file_path();
        if let Ok(raw) = fs::read_to_string(&hp)
            && raw.contains(MANAGED_HOSTS_BEGIN)
        {
            let cleaned = strip_managed_hosts_content(&raw);
            let _ = fs::write(&hp, cleaned);
        }
        if cfg!(target_os = "macos") {
            let rf = macos_resolver_dir_path().join("xlink");
            if let Ok(raw) = fs::read_to_string(&rf)
                && raw.contains(MANAGED_RESOLVER_MARKER)
            {
                let _ = fs::remove_file(&rf);
            }
        }
    }
}

impl Drop for SystemDnsRegistrationGuard {
    fn drop(&mut self) {
        let mut changed = false;
        if let Some(ref rf) = self.resolver_file
            && let Ok(raw) = fs::read_to_string(rf)
            && raw.contains(MANAGED_RESOLVER_MARKER)
            && fs::remove_file(rf).is_ok()
        {
            changed = true;
        }
        if let Some(ref hp) = self.hosts_path
            && let Ok(raw) = fs::read_to_string(hp)
            && raw.contains(MANAGED_HOSTS_BEGIN)
        {
            let cleaned = strip_managed_hosts_content(&raw);
            if fs::write(hp, cleaned).is_ok() {
                changed = true;
            }
        }
        if changed {
            flush_os_dns_cache_best_effort();
        }
    }
}

pub fn install_macos_resolver_at(resolver_dir: &Path, dns_addr: SocketAddr) -> Result<PathBuf> {
    if !resolver_dir.exists() {
        fs::create_dir_all(resolver_dir)
            .with_context(|| format!("创建 {} 失败", resolver_dir.display()))?;
    }
    let file_path = resolver_dir.join("xlink");
    if file_path.exists() {
        let existing = fs::read_to_string(&file_path).unwrap_or_default();
        if !existing.trim().is_empty() && !existing.contains(MANAGED_RESOLVER_MARKER) {
            bail!(
                "{} 已存在用户自定义配置，拒绝覆盖",
                file_path.display()
            );
        }
    }
    let body = render_macos_resolver_file(dns_addr);
    fs::write(&file_path, body)
        .with_context(|| format!("写入 {} 失败", file_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644));
    }
    Ok(file_path)
}

pub fn sync_hosts_file_at(hosts_path: &Path, entries: &[(Ipv6Addr, String)]) -> Result<()> {
    let existing = if hosts_path.exists() {
        fs::read_to_string(hosts_path)
            .with_context(|| format!("读取 {} 失败", hosts_path.display()))?
    } else {
        String::new()
    };
    let updated = apply_managed_hosts_content(&existing, entries);
    if updated == existing {
        return Ok(());
    }
    fs::write(hosts_path, updated)
        .with_context(|| format!("更新 {} 失败", hosts_path.display()))?;
    Ok(())
}

fn flush_os_dns_cache_best_effort() {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/dscacheutil")
            .arg("-flushcache")
            .status();
        let _ = std::process::Command::new("/usr/bin/killall")
            .args(["-HUP", "mDNSResponder"])
            .status();
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("ipconfig.exe")
            .arg("/flushdns")
            .creation_flags(0x0800_0000)
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    fn make_test_plan() -> (UlaPlan, Ipv6Addr) {
        let local_sk = SecretKey::from_bytes(&[7u8; 32]);
        let peer_sk = SecretKey::from_bytes(&[9u8; 32]);
        let mut peers = BTreeMap::new();
        peers.insert("office-mac".to_string(), EndpointAddr::new(peer_sk.public()));

        let plan = UlaPlan::build(local_sk.public(), "macbook-pro", None, &peers)
            .expect("build ULA plan");
        let office_ip = plan.by_alias["office-mac"].ula_ip;
        (plan, office_ip)
    }

    fn build_dns_query_pkt(qname: &str, qtype: u16, with_edns: bool) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, //ID
            0x01, 0x00, //RD=1
            0x00, 0x01, //QDCOUNT=1
            0x00, 0x00, //ANCOUNT=0
            0x00, 0x00, //NSCOUNT=0
            0x00,
            if with_edns { 0x01 } else { 0x00 },
        ];
        pkt.extend_from_slice(&encode_dns_name(qname));
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        if with_edns {
            append_edns_opt_rr(&mut pkt);
        }
        pkt
    }

    #[test]
    fn rfc4193_ula_derivation_is_deterministic_and_pure_ipv6() {
        let (plan1, office1) = make_test_plan();
        let (plan2, office2) = make_test_plan();
        assert_eq!(plan1.local_ula, plan2.local_ula);
        assert_eq!(office1, office2);
        assert_eq!(plan1.local_ula.octets()[0], 0xfd);
        assert_eq!(office1.octets()[..8], plan1.prefix_bytes);
        assert_ne!(office1, plan1.local_ula);

        //支持子域名与主域名映射至同一节点ULA地址
        assert_eq!(plan1.resolve_domain("office-mac.xlink"), Some(office1));
        assert_eq!(plan1.resolve_domain("api.office-mac.xlink."), Some(office1));
        assert_eq!(plan1.resolve_domain("macbook-pro.xlink"), Some(plan1.local_ula));
        assert_eq!(plan1.resolve_domain("unknown.xlink"), None);
        assert!(parse_custom_ula_prefix("10.8.0.0/24").is_err());
        assert!(parse_custom_ula_prefix("2001:db8::/64").is_err());
    }

    #[test]
    fn dns_wire_responder_handles_aaaa_nodata_nxdomain_and_ptr() {
        let (plan, office_ip) = make_test_plan();

        //1.AAAA查询返回NOERROR + 1条16字节IPv6记录
        let q_aaaa = build_dns_query_pkt("office-mac.xlink", 28, true);
        let r_aaaa = handle_dns_wire_query(&q_aaaa, &plan).expect("AAAA reply");
        assert_eq!(r_aaaa[3] & 0x0f, 0); //NOERROR
        assert_eq!(u16::from_be_bytes([r_aaaa[6], r_aaaa[7]]), 1); //ANCOUNT=1
        let aaaa_pos = r_aaaa.len() - 11 - 16; //末尾11字节为EDNS OPT
        assert_eq!(&r_aaaa[aaaa_pos..aaaa_pos + 16], &office_ip.octets());

        //2.已存在节点查IPv4 A记录(1)或HTTPS记录(65)必须返回NOERROR+0条Answer(NODATA)，不能返回NXDOMAIN
        for qt in [1u16, 65u16] {
            let q_other = build_dns_query_pkt("office-mac.xlink", qt, false);
            let r_other = handle_dns_wire_query(&q_other, &plan).expect("NODATA reply");
            assert_eq!(r_other[3] & 0x0f, 0, "qtype={qt} must be NOERROR");
            assert_eq!(u16::from_be_bytes([r_other[6], r_other[7]]), 0);
        }

        //3.未知域名返回NXDOMAIN(3)
        let q_nx = build_dns_query_pkt("missing-peer.xlink", 28, false);
        let r_nx = handle_dns_wire_query(&q_nx, &plan).expect("NXDOMAIN reply");
        assert_eq!(r_nx[3] & 0x0f, 3);

        //4.反向ip6.arpa PTR查询还原office-mac.xlink.
        let mut nibbles = Vec::new();
        for b in office_ip.octets() {
            nibbles.push(format!("{:x}", b >> 4));
            nibbles.push(format!("{:x}", b & 0x0f));
        }
        nibbles.reverse();
        let ptr_qname = format!("{}.ip6.arpa", nibbles.join("."));
        let q_ptr = build_dns_query_pkt(&ptr_qname, 12, false);
        let r_ptr = handle_dns_wire_query(&q_ptr, &plan).expect("PTR reply");
        assert_eq!(r_ptr[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([r_ptr[6], r_ptr[7]]), 1);
    }

    #[test]
    fn managed_hosts_sync_and_strip_preserves_existing_user_entries() {
        let orig = "127.0.0.1\tlocalhost\n::1\tlocalhost\n10.8.0.1\topenvpn-gw.internal\n";
        let ip: Ipv6Addr = "fd78:6c6e:6b00::2".parse().unwrap();
        let applied = apply_managed_hosts_content(
            orig,
            &[(ip, "office-mac.xlink".to_string())],
        );
        assert!(applied.contains("10.8.0.1\topenvpn-gw.internal"));
        assert!(applied.contains("fd78:6c6e:6b00::2\toffice-mac.xlink"));

        //二次幂等更新不会重复堆叠标记块
        let ip2: Ipv6Addr = "fd78:6c6e:6b00::3".parse().unwrap();
        let updated = apply_managed_hosts_content(
            &applied,
            &[(ip2, "home-win.xlink".to_string())],
        );
        assert!(!updated.contains("office-mac.xlink"));
        assert!(updated.contains("home-win.xlink"));
        assert_eq!(updated.matches(MANAGED_HOSTS_BEGIN).count(), 1);

        //清理后精确还原至原始hosts
        let stripped = strip_managed_hosts_content(&updated);
        assert_eq!(stripped, orig);
    }

    #[test]
    fn multi_overlay_network_ula_plan_isolates_subnets_and_preserves_default_ip() {
        let local_sk = SecretKey::from_bytes(&[7u8; 32]);
        let office_sk = SecretKey::from_bytes(&[9u8; 32]);
        let home_sk = SecretKey::from_bytes(&[11u8; 32]);
        let lab_sk = SecretKey::from_bytes(&[13u8; 32]);

        let (legacy_plan, legacy_office_ip) = make_test_plan();

        let mut nets = BTreeMap::new();
        nets.insert(
            "default".to_string(),
            OverlayNetworkConfig {
                name: "默认Overlay网络".to_string(),
                ula_subnet: None,
                token: None,
                enabled: true,
                ..Default::default()
            },
        );
        nets.insert(
            "corp-rd".to_string(),
            OverlayNetworkConfig {
                name: "研发组网".to_string(),
                ula_subnet: None,
                token: Some("rd-token".to_string()),
                enabled: true,
                ..Default::default()
            },
        );
        nets.insert(
            "ext-lab".to_string(),
            OverlayNetworkConfig {
                name: "外部实验室".to_string(),
                ula_subnet: Some("fd88:1122:3344:5566::/64".to_string()),
                token: None,
                enabled: true,
                ..Default::default()
            },
        );

        let mut peers = BTreeMap::new();
        peers.insert("office-mac".to_string(), EndpointAddr::new(office_sk.public()));
        peers.insert("rd-build".to_string(), EndpointAddr::new(home_sk.public()));
        peers.insert("lab-gpu".to_string(), EndpointAddr::new(lab_sk.public()));

        let mut pcfgs = BTreeMap::new();
        pcfgs.insert(
            "office-mac".to_string(),
            PeerConfig {
                network: Some("default".to_string()),
                ..Default::default()
            },
        );
        pcfgs.insert(
            "rd-build".to_string(),
            PeerConfig {
                network: Some("corp-rd".to_string()),
                ..Default::default()
            },
        );
        pcfgs.insert(
            "lab-gpu".to_string(),
            PeerConfig {
                network: Some("ext-lab".to_string()),
                ..Default::default()
            },
        );

        let multi = UlaPlan::build_multi_network(
            local_sk.public(),
            "macbook-pro",
            None,
            &nets,
            &peers,
            &pcfgs,
        )
        .expect("build multi-network ULA plan");

        //1.default组本机与对等节点ULA地址与v0.1.3单网络保持100%字节级一致
        assert_eq!(multi.local_ula, legacy_plan.local_ula);
        assert_eq!(multi.by_alias["office-mac"].ula_ip, legacy_office_ip);

        //2.自动派生的corp-rd位于本机同一/48伞形前缀下但拥有独立/64子网ID
        let def_slice = &multi.network_slices["default"];
        let rd_slice = &multi.network_slices["corp-rd"];
        assert_eq!(def_slice.prefix_bytes[..6], rd_slice.prefix_bytes[..6]);
        assert_ne!(def_slice.prefix_bytes[6..8], rd_slice.prefix_bytes[6..8]);

        //3.外部自定义/64前缀自动登记到extra_route_cidrs供虚拟网卡路由下发
        assert_eq!(multi.extra_route_cidrs, vec!["fd88:1122:3344:5566::/64"]);
        let lab_ip = multi.by_alias["lab-gpu"].ula_ip;
        assert_eq!(
            &lab_ip.octets()[..8],
            &[0xfd, 0x88, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
        );

        //4.短域名<alias>.xlink与组作用域域名<alias>.<network>.xlink均可解析至对应组ULA地址
        let rd_ip = multi.by_alias["rd-build"].ula_ip;
        assert_eq!(multi.resolve_domain("rd-build.xlink"), Some(rd_ip));
        assert_eq!(multi.resolve_domain("rd-build.corp-rd.xlink"), Some(rd_ip));
        assert_eq!(multi.resolve_domain("svc.rd-build.corp-rd.xlink"), Some(rd_ip));
        assert_eq!(multi.resolve_domain("lab-gpu.ext-lab.xlink"), Some(lab_ip));
        assert_eq!(
            multi.resolve_domain("macbook-pro.corp-rd.xlink"),
            Some(rd_slice.local_ula)
        );
    }
}
