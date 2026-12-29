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

use crate::config::VIRTUAL_DOMAIN_SUFFIX;

const MANAGED_HOSTS_BEGIN: &str = "# >>> xlink-managed-hosts >>>";
const MANAGED_HOSTS_END: &str = "# <<< xlink-managed-hosts <<<";
const MANAGED_RESOLVER_MARKER: &str = "# xlink-managed-resolver";
const DNS_TTL_SECS: u32 = 15;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDomainMapping {
    pub alias: String,
    pub domain: String,
    pub ula_ipv6: String,
}

#[derive(Debug, Clone)]
pub struct PeerUlaEntry {
    pub alias: String,
    pub domain: String,
    pub peer_id: EndpointId,
    pub ula_ip: Ipv6Addr,
}

///RFC 4193纯IPv6本地唯一地址(fd00::/8)规划表，零IPv4网段占用，彻底隔离云VPC与OpenVPN路由
#[derive(Debug, Clone)]
pub struct UlaPlan {
    pub prefix_bytes: [u8; 8],
    pub subnet_cidr: String,
    pub local_alias: String,
    pub local_domain: String,
    pub local_ula: Ipv6Addr,
    pub by_alias: BTreeMap<String, PeerUlaEntry>,
    pub by_ip: HashMap<Ipv6Addr, PeerUlaEntry>,
}

impl UlaPlan {
    pub fn build(
        local_id: EndpointId,
        local_name: &str,
        custom_prefix: Option<&str>,
        peers: &BTreeMap<String, EndpointAddr>,
    ) -> Result<Self> {
        let prefix_bytes = match custom_prefix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_custom_ula_prefix(raw)?,
            None => derive_conflict_free_ula_prefix(local_id),
        };

        let local_ula = build_ula_addr(prefix_bytes, [0, 0, 0, 0, 0, 0, 0, 1]);
        let subnet_base = build_ula_addr(prefix_bytes, [0; 8]);
        let subnet_cidr = format!("{subnet_base}/64");

        let clean_local = sanitize_dns_label(local_name);
        let local_alias = if clean_local.is_empty() {
            format!("node-{}", local_id.fmt_short())
        } else {
            clean_local
        };
        let local_domain = format!("{local_alias}{VIRTUAL_DOMAIN_SUFFIX}");

        let mut used_ips = HashSet::new();
        used_ips.insert(subnet_base);
        used_ips.insert(local_ula);

        let mut by_alias = BTreeMap::new();
        let mut by_ip = HashMap::new();

        for (alias, addr) in peers {
            let lower_alias = alias.trim().to_ascii_lowercase();
            if lower_alias.is_empty() {
                continue;
            }
            let ula_ip = derive_peer_ula_addr(prefix_bytes, addr.id, &mut used_ips);
            let domain = format!("{lower_alias}{VIRTUAL_DOMAIN_SUFFIX}");
            let entry = PeerUlaEntry {
                alias: lower_alias.clone(),
                domain,
                peer_id: addr.id,
                ula_ip,
            };
            by_ip.insert(ula_ip, entry.clone());
            by_alias.insert(lower_alias, entry);
        }

        Ok(Self {
            prefix_bytes,
            subnet_cidr,
            local_alias,
            local_domain,
            local_ula,
            by_alias,
            by_ip,
        })
    }

    pub fn peer_mappings_report(&self) -> Vec<PeerDomainMapping> {
        self.by_alias
            .values()
            .map(|e| PeerDomainMapping {
                alias: e.alias.clone(),
                domain: e.domain.clone(),
                ula_ipv6: e.ula_ip.to_string(),
            })
            .collect()
    }

    pub fn hosts_entries(&self) -> Vec<(Ipv6Addr, String)> {
        let mut list = Vec::with_capacity(self.by_alias.len() + 1);
        list.push((self.local_ula, self.local_domain.clone()));
        for entry in self.by_alias.values() {
            list.push((entry.ula_ip, entry.domain.clone()));
        }
        list
    }

    ///解析<alias>.xlink、*.<alias>.xlink以及Split-DNS搜索域下的相对主机名
    pub fn resolve_domain(&self, raw_qname: &str) -> Option<Ipv6Addr> {
        let q = raw_qname.trim().trim_end_matches('.').to_ascii_lowercase();
        if q.is_empty() {
            return None;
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
        //支持子域名通配(如web.office-mac.xlink直接路由至office-mac并保留HTTP Host头)
        if let Some((_, root_alias)) = candidate.rsplit_once('.')
            && let Some(peer) = self.by_alias.get(root_alias)
        {
            return Some(peer.ula_ip);
        }
        None
    }

    ///解析ip6.arpa反向PTR查询，使ping6与traceroute6直接回显节点.xlink域名
    pub fn resolve_ptr(&self, raw_qname: &str) -> Option<String> {
        let ip = parse_ip6_arpa_qname(raw_qname)?;
        if ip == self.local_ula {
            return Some(format!("{}.", self.local_domain));
        }
        self.by_ip.get(&ip).map(|e| format!("{}.", e.domain))
    }

    pub fn contains_ula_ip(&self, ip: Ipv6Addr) -> bool {
        ip.octets()[..8] == self.prefix_bytes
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

    //校验宿主机现有网卡IPv6前缀，万一出现碰撞自动递增16位子网号避让
    let mut host_prefixes = HashSet::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let IpAddr::V6(v6) = iface.ip() {
                let mut p = [0u8; 8];
                p.copy_from_slice(&v6.octets()[..8]);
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
    let udp = Arc::new(
        UdpSocket::bind(listen_addr)
            .await
            .with_context(|| format!("绑定本地.xlink UDP DNS端口 {listen_addr} 失败"))?,
    );
    let actual_addr = udp.local_addr()?;
    let tcp = TcpListener::bind(actual_addr)
        .await
        .with_context(|| format!("绑定本地.xlink TCP DNS端口 {actual_addr} 失败"))?;

    info!(
        listen = %actual_addr,
        subnet = %plan.subnet_cidr,
        "Started local pure-IPv6 ULA Split-DNS server for *.xlink"
    );

    let mut handles = Vec::with_capacity(2);

    let udp_sock = udp.clone();
    let plan_udp = plan.clone();
    handles.push(tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            if let Some(resp) = handle_dns_wire_query(&buf[..n], &plan_udp) {
                let _ = udp_sock.send_to(&resp, peer).await;
            }
        }
    }));

    let plan_tcp = plan;
    handles.push(tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let p = plan_tcp.clone();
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
                    if let Some(resp) = handle_dns_wire_query(&msg, &p) {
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
}
