use std::{
    collections::BTreeMap,
    fmt, fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use iroh::{EndpointAddr, EndpointId, RelayUrl, SecretKey, TransportAddr};
use rand::RngExt;
use serde::{Deserialize, Serialize};

use crate::ledger::NetworkGovernanceMode;

/// QUIC ALPN protocol identifier negotiated between xlink peers.
pub const XLINK_ALPN: &[u8] = b"xlink/v1";

/// Virtual domain suffix intercepted by the local SOCKS5/HTTP gateway.
pub const VIRTUAL_DOMAIN_SUFFIX: &str = ".xlink";

/// Default Overlay Network Group identifier when not explicitly specified on a peer.
pub const DEFAULT_NETWORK_ID: &str = "default";

/// Default GitHub repository used by the built-in self-updater.
pub const DEFAULT_UPDATE_REPO: &str = "Xy718/xlink";

/// Default UDP port for xlink peer endpoints.
pub const DEFAULT_BIND_PORT: u16 = 19820;

///默认本地回环`.xlink` Split-DNS监听端口
pub const DEFAULT_VIRTUAL_DNS_PORT: u16 = 19853;

///生成40位十六进制160比特密码学随机预共享密钥PSK
pub fn generate_random_psk() -> String {
    let mut bytes = [0u8; 20];
    rand::rng().fill(&mut bytes);
    let mut out = String::with_capacity(40);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Transport mode used inside the QUIC tunnel for a port mapping rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardProto {
    /// Multiplexed QUIC bi-directional stream.
    Tcp,
    /// QUIC RFC 9221 unreliable datagrams with zero head-of-line blocking and micro-fragmentation.
    UdpDatagram,
    /// Length-framed UDP packets carried over a reliable QUIC bi-directional stream.
    UdpStream,
}

impl fmt::Display for ForwardProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "tcp"),
            Self::UdpDatagram => write!(f, "udp"),
            Self::UdpStream => write!(f, "udp-stream"),
        }
    }
}

impl FromStr for ForwardProto {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" | "srt" | "rtp" | "udp-datagram" => Ok(Self::UdpDatagram),
            "udp-stream" | "udp-reliable" => Ok(Self::UdpStream),
            other => bail!(
                "Unsupported forward protocol '{other}'. Expected: tcp, udp, srt, or udp-stream"
            ),
        }
    }
}

/// Relay fallback mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RelayStrategy {
    /// Pure 0-server P2P mode: Mainline DHT + Pkarr + direct IPv6/STUN/LAN hole punching only.
    #[default]
    Disabled,
    /// Uses a user-provided self-hosted relay server strictly as fallback when direct P2P fails.
    Custom,
    /// Uses public Iroh relay servers to assist hole punching and fallback relaying.
    Public,
}

impl FromStr for RelayStrategy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" | "none" | "off" => Ok(Self::Disabled),
            "custom" => Ok(Self::Custom),
            "public" | "default" => Ok(Self::Public),
            other => bail!("Invalid relay_mode '{other}'. Expected: disabled, custom, or public"),
        }
    }
}

/// A parsed port mapping specification used for both `-L` (forward) and `-R` (reverse).
///
/// Supported string formats:
/// - `tcp:2222:22` -> `127.0.0.1:2222` -> `127.0.0.1:22`
/// - `udp:9000:192.168.1.50:9000` -> `127.0.0.1:9000` -> `192.168.1.50:9000`
/// - `tcp:0.0.0.0:8080:127.0.0.1:8080` -> `0.0.0.0:8080` -> `127.0.0.1:8080`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMappingRule {
    pub proto: ForwardProto,
    pub listen_addr: SocketAddr,
    pub target_host: String,
    pub target_port: u16,
}

impl fmt::Display for PortMappingRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{} -> {}:{}",
            self.proto, self.listen_addr, self.target_host, self.target_port
        )
    }
}

impl FromStr for PortMappingRule {
    type Err = anyhow::Error;

    fn from_str(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        let (proto_str, rest) = trimmed.split_once(':').ok_or_else(|| {
            anyhow!("Invalid mapping '{trimmed}'. Format: <tcp|udp>:<listen_port>:<target_host>:<target_port>")
        })?;
        let proto = ForwardProto::from_str(proto_str)?;
        let tokens = split_host_port_tokens(rest);

        match tokens.as_slice() {
            [listen_port_s, target_port_s] => {
                let listen_port: u16 = listen_port_s
                    .parse()
                    .with_context(|| format!("Invalid listen port '{listen_port_s}'"))?;
                let target_port: u16 = target_port_s
                    .parse()
                    .with_context(|| format!("Invalid target port '{target_port_s}'"))?;
                Ok(Self {
                    proto,
                    listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen_port),
                    target_host: "127.0.0.1".to_string(),
                    target_port,
                })
            }
            [listen_port_s, target_host, target_port_s] => {
                let listen_port: u16 = listen_port_s
                    .parse()
                    .with_context(|| format!("Invalid listen port '{listen_port_s}'"))?;
                let target_port: u16 = target_port_s
                    .parse()
                    .with_context(|| format!("Invalid target port '{target_port_s}'"))?;
                Ok(Self {
                    proto,
                    listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen_port),
                    target_host: strip_brackets(target_host),
                    target_port,
                })
            }
            [listen_ip_s, listen_port_s, target_host, target_port_s] => {
                let listen_ip: IpAddr = strip_brackets(listen_ip_s)
                    .parse()
                    .with_context(|| format!("Invalid listen IP '{listen_ip_s}'"))?;
                let listen_port: u16 = listen_port_s
                    .parse()
                    .with_context(|| format!("Invalid listen port '{listen_port_s}'"))?;
                let target_port: u16 = target_port_s
                    .parse()
                    .with_context(|| format!("Invalid target port '{target_port_s}'"))?;
                Ok(Self {
                    proto,
                    listen_addr: SocketAddr::new(listen_ip, listen_port),
                    target_host: strip_brackets(target_host),
                    target_port,
                })
            }
            _ => bail!(
                "Invalid port mapping '{trimmed}'. Expected:\n  \
                 1) <tcp|udp>:<listen_port>:<target_port>\n  \
                 2) <tcp|udp>:<listen_port>:<target_host>:<target_port>\n  \
                 3) <tcp|udp>:<listen_ip>:<listen_port>:<target_host>:<target_port>"
            ),
        }
    }
}

fn split_host_port_tokens(input: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start = 0usize;
    let mut in_brackets = false;
    for (idx, ch) in input.char_indices() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => {
                tokens.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    tokens.push(&input[start..]);
    tokens
}

fn strip_brackets(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_string()
}

/// Top-level TOML configuration for an `xlink` peer node.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XlinkConfig {
    #[serde(default)]
    pub node: NodeSection,
    #[serde(default)]
    pub security: SecuritySection,
    #[serde(default)]
    pub update: UpdateSection,
    #[serde(default)]
    pub virtual_dns: VirtualDnsSection,
    pub socks5: Option<Socks5Section>,
    #[serde(default)]
    pub networks: BTreeMap<String, OverlayNetworkConfig>,
    #[serde(default)]
    pub peers: BTreeMap<String, PeerConfig>,
}

impl XlinkConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file {}", path.display()))?;
        let had_persisted_token = toml::from_str::<toml::Value>(&raw)
            .ok()
            .and_then(|v| {
                v.get("security")?
                    .get("token")?
                    .as_str()
                    .map(|s| !s.trim().is_empty())
            })
            .unwrap_or(false);
        let mut cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("Failed to parse TOML config {}", path.display()))?;
        let mutated = cfg.ensure_psk();
        if mutated || !had_persisted_token {
            let _ = cfg.save(path);
        }
        Ok(cfg)
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            let mut cfg = Self::default();
            //桌面端默认开启公共中继信令辅助以支持对称NAT打洞，数据面自动升级为QUIC直连
            cfg.node.relay_mode = RelayStrategy::Public;
            cfg.socks5 = Some(Socks5Section {
                listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080),
                default_peer: None,
            });
            cfg.ensure_psk();
            let _ = cfg.save(path);
            Ok(cfg)
        }
    }

    ///确保节点始终持有非空全局预共享密钥PSK，彻底杜绝开放无密钥状态
    pub fn ensure_psk(&mut self) -> bool {
        let missing = self
            .security
            .token
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty();
        if missing {
            self.security.token = Some(generate_random_psk());
            true
        } else {
            false
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create config directory {}", parent.display()))?;
        }
        let body = toml::to_string_pretty(self).context("Failed to serialize XlinkConfig to TOML")?;
        fs::write(path, body)
            .with_context(|| format!("Failed to write config file {}", path.display()))?;
        preserve_parent_owner_if_root(path);
        Ok(())
    }

    /// Returns a sanitized copy with sensitive credentials masked for diagnostic sharing.
    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        if copy.security.token.as_ref().is_some_and(|t| !t.is_empty()) {
            copy.security.token = Some("***redacted***".to_string());
        }
        if copy
            .update
            .github_token
            .as_ref()
            .is_some_and(|t| !t.is_empty())
        {
            copy.update.github_token = Some("***redacted***".to_string());
        }
        for net in copy.networks.values_mut() {
            if net.token.as_ref().is_some_and(|t| !t.is_empty()) {
                net.token = Some("***redacted***".to_string());
            }
        }
        copy
    }

    pub fn state_dir(&self) -> PathBuf {
        self.node
            .key_file
            .as_deref()
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(default_state_dir)
    }

    ///返回包含默认网络组与所有对等节点引用网络组在内的完整Overlay网络表(100%向后兼容旧配置)
    pub fn effective_networks(&self) -> BTreeMap<String, OverlayNetworkConfig> {
        let mut map = BTreeMap::new();
        for (raw_id, cfg) in &self.networks {
            let id = normalize_network_id(raw_id);
            if !id.is_empty() {
                map.insert(id, cfg.clone());
            }
        }
        map.entry(DEFAULT_NETWORK_ID.to_string())
            .or_insert_with(|| OverlayNetworkConfig {
                name: "默认Overlay网络".to_string(),
                ula_subnet: self.virtual_dns.ula_prefix.clone(),
                token: None,
                enabled: true,
                ..Default::default()
            });
        for pcfg in self.peers.values() {
            let nid = pcfg.effective_network_id();
            map.entry(nid.clone())
                .or_insert_with(|| OverlayNetworkConfig {
                    name: nid,
                    ula_subnet: None,
                    token: None,
                    enabled: true,
                    ..Default::default()
                });
        }
        map
    }

    ///解析指定Overlay网络组的有效预共享密钥(优先使用组独立PSK，未设置时继承全局security.token)
    pub fn effective_token_for_network(&self, network_id: &str) -> Option<String> {
        let nid = normalize_network_id(network_id);
        if let Some(net) = self.networks.get(&nid)
            && let Some(ref t) = net.token
            && !t.trim().is_empty()
        {
            return Some(t.trim().to_string());
        }
        self.security
            .token
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeSection {
    pub name: Option<String>,
    pub key_file: Option<PathBuf>,
    #[serde(default = "default_bind_port")]
    pub bind_port: u16,
    pub bind_interface: Option<String>,
    #[serde(default = "default_true")]
    pub bypass_vpn: bool,
    #[serde(default)]
    pub clean_dns_servers: Vec<IpAddr>,
    #[serde(default = "default_true")]
    pub enable_dht: bool,
    #[serde(default = "default_true")]
    pub enable_pkarr_https: bool,
    #[serde(default = "default_true")]
    pub auto_connect: bool,
    #[serde(default)]
    pub relay_mode: RelayStrategy,
    pub relay_url: Option<String>,
    pub ipc_listen: Option<SocketAddr>,
    #[serde(default)]
    pub loopback_only: bool,
}

impl NodeSection {
    ///判断两次配置变更是否可复用现有底层QUIC监听套接字与STUN/DHT端点而不必重绑端口
    pub fn same_transport_binding(&self, other: &Self) -> bool {
        self.key_file == other.key_file
            && self.bind_port == other.bind_port
            && self.bind_interface == other.bind_interface
            && self.bypass_vpn == other.bypass_vpn
            && self.clean_dns_servers == other.clean_dns_servers
            && self.enable_dht == other.enable_dht
            && self.enable_pkarr_https == other.enable_pkarr_https
            && self.relay_mode == other.relay_mode
            && self.relay_url == other.relay_url
            && self.loopback_only == other.loopback_only
    }
}

impl Default for NodeSection {
    fn default() -> Self {
        Self {
            name: None,
            key_file: None,
            bind_port: DEFAULT_BIND_PORT,
            bind_interface: None,
            bypass_vpn: true,
            clean_dns_servers: Vec::new(),
            enable_dht: true,
            enable_pkarr_https: true,
            auto_connect: true,
            relay_mode: RelayStrategy::Disabled,
            relay_url: None,
            ipc_listen: None,
            loopback_only: false,
        }
    }
}

fn default_bind_port() -> u16 {
    DEFAULT_BIND_PORT
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySection {
    pub token: Option<String>,
    #[serde(default)]
    pub allow_peers: Vec<String>,
    #[serde(default)]
    pub allow_subnets: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_remote_bind: bool,
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            token: Some(generate_random_psk()),
            allow_peers: Vec::new(),
            allow_subnets: Vec::new(),
            allow_remote_bind: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSection {
    #[serde(default = "default_update_repo")]
    pub repo: String,
    pub github_token: Option<String>,
    #[serde(default = "default_true")]
    pub auto_check: bool,
}

impl Default for UpdateSection {
    fn default() -> Self {
        Self {
            repo: default_update_repo(),
            github_token: None,
            auto_check: true,
        }
    }
}

fn default_update_repo() -> String {
    DEFAULT_UPDATE_REPO.to_string()
}

/// Pure IPv6 ULA (`fd00::/8`) + `.xlink` native OS-wide domain resolution settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualDnsSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_virtual_dns_listen")]
    pub dns_listen: SocketAddr,
    pub ula_prefix: Option<String>,
    #[serde(default = "default_true")]
    pub sync_hosts: bool,
    #[serde(default = "default_true")]
    pub install_system_resolver: bool,
}

impl Default for VirtualDnsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            dns_listen: default_virtual_dns_listen(),
            ula_prefix: None,
            sync_hosts: true,
            install_system_resolver: true,
        }
    }
}

fn default_virtual_dns_listen() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_VIRTUAL_DNS_PORT)
}

///当root守护进程更新普通用户目录下的配置文件或IPC文件时，自动继承父目录属主以便桌面端免sudo读取
pub fn preserve_parent_owner_if_root(path: &Path) {
    #[cfg(unix)]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt, os::unix::fs::MetadataExt};
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let Some(parent) = path.parent() else {
            return;
        };
        let Ok(meta) = fs::metadata(parent) else {
            return;
        };
        let uid = meta.uid();
        let gid = meta.gid();
        if uid == 0 {
            return;
        }
        if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::chown(c_path.as_ptr(), uid, gid);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Socks5Section {
    pub listen: SocketAddr,
    pub default_peer: Option<String>,
}

/// Overlay Network Group (`[networks.<id>]`) isolating virtual IPv6 ULA subnet, DNS zone, PSK, and zero-server signed governance mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayNetworkConfig {
    pub name: String,
    pub ula_subnet: Option<String>,
    pub token: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub governance: NetworkGovernanceMode,
    #[serde(default)]
    pub genesis_hash: Option<String>,
}

impl Default for OverlayNetworkConfig {
    fn default() -> Self {
        Self {
            name: "默认Overlay网络".to_string(),
            ula_subnet: None,
            token: None,
            enabled: true,
            governance: NetworkGovernanceMode::Psk,
            genesis_hash: None,
        }
    }
}

pub fn normalize_network_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' || ch == ' ' {
            out.push('-');
        }
    }
    let clean = out.trim_matches('-').to_string();
    if clean.is_empty() {
        DEFAULT_NETWORK_ID.to_string()
    } else {
        clean
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerConfig {
    pub id: Option<String>,
    pub ticket: Option<String>,
    pub network: Option<String>,
    #[serde(default)]
    pub direct_addrs: Vec<SocketAddr>,
    pub relay_url: Option<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub forwards: Vec<String>,
    #[serde(default)]
    pub reverse_forwards: Vec<String>,
}

impl PeerConfig {
    pub fn effective_network_id(&self) -> String {
        self.network
            .as_deref()
            .map(normalize_network_id)
            .unwrap_or_else(|| DEFAULT_NETWORK_ID.to_string())
    }
    /// Resolves this peer configuration into an Iroh `EndpointAddr`.
    pub fn to_endpoint_addr(&self) -> Result<EndpointAddr> {
        if let Some(ticket_str) = &self.ticket {
            let mut addr = XlinkTicket::decode(ticket_str)?.to_endpoint_addr()?;
            for &extra in &self.direct_addrs {
                addr = addr.with_ip_addr(extra);
            }
            if let Some(r) = &self.relay_url {
                let url: RelayUrl = r.parse().with_context(|| format!("Invalid relay_url '{r}'"))?;
                addr = addr.with_relay_url(url);
            }
            return Ok(addr);
        }

        let id_str = self
            .id
            .as_deref()
            .ok_or_else(|| anyhow!("Peer must specify either `id` or `ticket`"))?;
        // Also allow pasting an `xlk1:...` ticket straight into `id`
        if id_str.starts_with("xlk1:") {
            return XlinkTicket::decode(id_str)?.to_endpoint_addr();
        }
        let endpoint_id: EndpointId = id_str
            .parse()
            .with_context(|| format!("Invalid peer EndpointId '{id_str}'"))?;
        let mut addr = EndpointAddr::new(endpoint_id);
        for &ip in &self.direct_addrs {
            addr = addr.with_ip_addr(ip);
        }
        if let Some(r) = &self.relay_url {
            let url: RelayUrl = r.parse().with_context(|| format!("Invalid relay_url '{r}'"))?;
            addr = addr.with_relay_url(url);
        }
        Ok(addr)
    }
}

/// Compact offline bootstrap ticket (`xlk1:<base64url>`) encoding `EndpointId`, direct IPs, and optional relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XlinkTicket {
    pub id: EndpointId,
    #[serde(default)]
    pub addrs: Vec<SocketAddr>,
    pub relay: Option<String>,
}

impl XlinkTicket {
    pub fn from_endpoint_addr(addr: &EndpointAddr) -> Self {
        let mut addrs = Vec::new();
        let mut relay = None;
        for t in &addr.addrs {
            match t {
                TransportAddr::Ip(sa) => addrs.push(*sa),
                TransportAddr::Relay(url) if relay.is_none() => {
                    relay = Some(url.to_string());
                }
                _ => {}
            }
        }
        Self {
            id: addr.id,
            addrs,
            relay,
        }
    }

    pub fn encode(&self) -> Result<String> {
        let json = serde_json::to_vec(self)?;
        Ok(format!(
            "xlk1:{}",
            data_encoding::BASE64URL_NOPAD.encode(&json)
        ))
    }

    pub fn decode(raw: &str) -> Result<Self> {
        let body = raw
            .trim()
            .strip_prefix("xlk1:")
            .ok_or_else(|| anyhow!("Invalid xlink ticket prefix (expected 'xlk1:')"))?;
        let bytes = data_encoding::BASE64URL_NOPAD
            .decode(body.as_bytes())
            .context("Failed to base64url-decode xlink ticket")?;
        serde_json::from_slice(&bytes).context("Failed to parse xlink ticket JSON payload")
    }

    pub fn to_endpoint_addr(&self) -> Result<EndpointAddr> {
        let mut addr = EndpointAddr::new(self.id);
        for &sa in &self.addrs {
            addr = addr.with_ip_addr(sa);
        }
        if let Some(r) = &self.relay {
            let url: RelayUrl = r.parse()?;
            addr = addr.with_relay_url(url);
        }
        Ok(addr)
    }
}

/// Shareable Overlay Network Group invitation credential (`xlknet1:<base64url>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayInviteTicket {
    pub network_id: String,
    pub network_name: String,
    #[serde(default)]
    pub ula_subnet: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    pub bootstrap_alias: String,
    pub bootstrap_ticket: String,
}

impl OverlayInviteTicket {
    pub fn encode(&self) -> Result<String> {
        let json = serde_json::to_vec(self)?;
        Ok(format!(
            "xlknet1:{}",
            data_encoding::BASE64URL_NOPAD.encode(&json)
        ))
    }

    pub fn decode(raw: &str) -> Result<Self> {
        let body = raw
            .trim()
            .strip_prefix("xlknet1:")
            .ok_or_else(|| anyhow!("无效的网络组邀请码前缀(应以 'xlknet1:' 开头)"))?;
        let bytes = data_encoding::BASE64URL_NOPAD
            .decode(body.as_bytes())
            .context("网络组邀请码Base64解码失败")?;
        let mut parsed: Self =
            serde_json::from_slice(&bytes).context("网络组邀请码JSON载荷无效")?;
        parsed.network_id = normalize_network_id(&parsed.network_id);
        XlinkTicket::decode(&parsed.bootstrap_ticket)
            .context("网络组邀请码内的引导节点Ticket无效")?;
        Ok(parsed)
    }
}

///入站零信任访问控制策略，强制要求非空PSK密钥匹配且严格隔离各Overlay网络组
#[derive(Debug, Clone)]
pub struct AclPolicy {
    pub token: Option<String>,
    pub network_tokens: BTreeMap<String, String>,
    pub allowed_peers: Vec<EndpointId>,
    pub allowed_subnets: Vec<IpNet>,
    pub allow_remote_bind: bool,
}

impl AclPolicy {
    pub fn from_security_section(sec: &SecuritySection) -> Result<Self> {
        Self::from_config_sections(sec, &BTreeMap::new())
    }

    pub fn from_config_sections(
        sec: &SecuritySection,
        networks: &BTreeMap<String, OverlayNetworkConfig>,
    ) -> Result<Self> {
        let mut allowed_peers = Vec::new();
        for p in &sec.allow_peers {
            let id: EndpointId = p
                .parse()
                .with_context(|| format!("Invalid EndpointId in allow_peers: '{p}'"))?;
            allowed_peers.push(id);
        }
        let mut allowed_subnets = Vec::new();
        for s in &sec.allow_subnets {
            let net: IpNet = s
                .parse()
                .with_context(|| format!("Invalid CIDR in allow_subnets: '{s}'"))?;
            allowed_subnets.push(net);
        }
        let global_tok = sec
            .token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(ToString::to_string);
        let mut network_tokens = BTreeMap::new();
        let mut saw_default = false;
        for (raw_id, ncfg) in networks {
            let nid = normalize_network_id(raw_id);
            if nid == DEFAULT_NETWORK_ID {
                saw_default = true;
            }
            if !ncfg.enabled {
                continue;
            }
            let eff = ncfg
                .token
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(ToString::to_string)
                .or_else(|| global_tok.clone());
            if let Some(tok) = eff {
                network_tokens.insert(nid, tok);
            }
        }
        if !saw_default
            && let Some(ref gtok) = global_tok
        {
            network_tokens.insert(DEFAULT_NETWORK_ID.to_string(), gtok.clone());
        }
        Ok(Self {
            token: global_tok,
            network_tokens,
            allowed_peers,
            allowed_subnets,
            allow_remote_bind: sec.allow_remote_bind,
        })
    }

    ///校验入站请求BLAKE3鉴权证明，仅允许匹配已启用Overlay网络组的非空有效PSK，严禁空口令回退放行
    pub fn verify_auth_proof(
        &self,
        proof: &[u8; 32],
        client_pubkey: &[u8; 32],
        server_pubkey: &[u8; 32],
        context: &str,
    ) -> Option<String> {
        if let Some(def_tok) = self.network_tokens.get(DEFAULT_NETWORK_ID) {
            let exp = compute_auth_proof(Some(def_tok), client_pubkey, server_pubkey, context);
            if &exp == proof {
                return Some(DEFAULT_NETWORK_ID.to_string());
            }
        }
        for (nid, tok) in &self.network_tokens {
            if nid == DEFAULT_NETWORK_ID {
                continue;
            }
            let exp = compute_auth_proof(Some(tok), client_pubkey, server_pubkey, context);
            if &exp == proof {
                return Some(nid.clone());
            }
        }
        None
    }

    pub fn is_peer_allowed(&self, peer_id: &EndpointId) -> bool {
        self.allowed_peers.is_empty() || self.allowed_peers.contains(peer_id)
    }

    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return true;
        }
        self.allowed_subnets.iter().any(|net| net.contains(&ip))
    }

    /// Resolves `host:port` on the destination node and ensures at least one resolved IP
    /// is permitted by `is_ip_allowed` (preventing DNS rebinding attacks against private LANs).
    pub async fn resolve_authorized_target(&self, host: &str, port: u16) -> Result<SocketAddr> {
        if host.eq_ignore_ascii_case("localhost") {
            return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !self.is_ip_allowed(ip) {
                bail!("Target IP {ip} denied by node allow_subnets policy");
            }
            return Ok(SocketAddr::new(ip, port));
        }

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .with_context(|| format!("Failed to resolve target host '{host}:{port}'"))?
            .collect();
        if addrs.is_empty() {
            bail!("Host '{host}' resolved to zero addresses");
        }
        for sa in addrs {
            if self.is_ip_allowed(sa.ip()) {
                return Ok(sa);
            }
        }
        bail!(
            "Resolved addresses for '{host}' are outside node's allowed subnets (configure allow_subnets to permit LAN routing)"
        )
    }
}

/// Outbound router used by the local SOCKS5 / HTTP Connect gateway to map `<alias>.xlink`,
/// CIDR subnets (`192.168.1.0/24`), and internal domain suffixes (`*.corp.local`) to a peer.
#[derive(Debug, Clone, Default)]
pub struct PeerRouter {
    aliases: BTreeMap<String, EndpointId>,
    cidr_routes: Vec<(IpNet, EndpointId)>,
    domain_suffixes: Vec<(String, EndpointId)>,
    default_peer: Option<EndpointId>,
}

impl PeerRouter {
    pub fn build(
        peers: &BTreeMap<String, EndpointAddr>,
        peer_configs: &BTreeMap<String, PeerConfig>,
        default_peer_alias: Option<&str>,
    ) -> Result<Self> {
        let mut aliases = BTreeMap::new();
        let mut cidr_routes = Vec::new();
        let mut domain_suffixes = Vec::new();

        for (alias, addr) in peers {
            let lower_alias = alias.to_ascii_lowercase();
            aliases.insert(lower_alias, addr.id);

            if let Some(cfg) = peer_configs.get(alias) {
                for route in &cfg.routes {
                    let r = route.trim();
                    if let Ok(net) = r.parse::<IpNet>() {
                        cidr_routes.push((net, addr.id));
                    } else {
                        let suffix = r.trim_start_matches("*.").to_ascii_lowercase();
                        if !suffix.is_empty() {
                            domain_suffixes.push((suffix, addr.id));
                        }
                    }
                }
            }
        }

        // Longest CIDR prefix first
        cidr_routes.sort_by(|a, b| b.0.prefix_len().cmp(&a.0.prefix_len()));
        // Longest domain suffix first
        domain_suffixes.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

        let default_peer = if let Some(def_alias) = default_peer_alias {
            let id = aliases
                .get(&def_alias.to_ascii_lowercase())
                .copied()
                .ok_or_else(|| anyhow!("Unknown socks5.default_peer alias '{def_alias}'"))?;
            Some(id)
        } else if aliases.len() == 1 {
            // Convenient single-peer default when only one peer (e.g. office-mac) is configured
            aliases.values().next().copied()
        } else {
            None
        };

        Ok(Self {
            aliases,
            cidr_routes,
            domain_suffixes,
            default_peer,
        })
    }

    /// Resolves a requested `(host, port)` into `(target_peer_id, rewritten_remote_host, port)`.
    pub fn resolve_route(&self, host: &str, port: u16) -> Result<(EndpointId, String, u16)> {
        let clean_host = strip_brackets(host);
        let lower = clean_host.to_ascii_lowercase();

        // 1. `<alias>.xlink` or `<alias>.<network>.xlink` virtual domain -> peer's 127.0.0.1
        if let Some(stem) = lower.strip_suffix(VIRTUAL_DOMAIN_SUFFIX) {
            if let Some(&peer_id) = self.aliases.get(stem) {
                return Ok((peer_id, "127.0.0.1".to_string(), port));
            }
            if let Some((first_part, _net_part)) = stem.rsplit_once('.') {
                if let Some(&peer_id) = self.aliases.get(first_part) {
                    return Ok((peer_id, "127.0.0.1".to_string(), port));
                }
                if let Some((_, root_alias)) = first_part.rsplit_once('.')
                    && let Some(&peer_id) = self.aliases.get(root_alias)
                {
                    return Ok((peer_id, "127.0.0.1".to_string(), port));
                }
            }
        }

        // 2. Direct bare `<alias>` hostname -> peer's 127.0.0.1
        if let Some(&peer_id) = self.aliases.get(&lower) {
            return Ok((peer_id, "127.0.0.1".to_string(), port));
        }

        // 3. IP CIDR route match
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            for (net, peer_id) in &self.cidr_routes {
                if net.contains(&ip) {
                    return Ok((*peer_id, clean_host, port));
                }
            }
        }

        // 4. Internal domain suffix match (`*.corp.local`)
        for (suffix, peer_id) in &self.domain_suffixes {
            if lower == *suffix || lower.ends_with(&format!(".{suffix}")) {
                return Ok((*peer_id, clean_host, port));
            }
        }

        // 5. Default peer fallback
        if let Some(peer_id) = self.default_peer {
            return Ok((peer_id, clean_host, port));
        }

        bail!(
            "No route found for '{clean_host}:{port}'. Use '<peer-alias>.xlink' or configure peer `routes` / `default_peer`"
        )
    }
}

/// Default state directory (`~/.xlink` or `%USERPROFILE%\.xlink`).
pub fn default_state_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".xlink")
}

/// Default configuration file inside `~/.xlink/xlink.toml`.
pub fn default_config_file() -> PathBuf {
    default_state_dir().join("xlink.toml")
}

/// Default local IPC control address file inside `~/.xlink/ipc.addr`.
pub fn default_ipc_addr_file() -> PathBuf {
    default_state_dir().join("ipc.addr")
}

/// Ordered candidate IPC control files checked by CLI and Desktop GUI to discover a running daemon.
pub fn candidate_ipc_addr_files() -> Vec<PathBuf> {
    let mut list = vec![default_ipc_addr_file()];
    #[cfg(unix)]
    {
        list.push(PathBuf::from("/etc/xlink/ipc.addr"));
        list.push(PathBuf::from("/var/run/xlink.ipc.addr"));
    }
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            list.push(PathBuf::from(pd).join("xlink").join("ipc.addr"));
        }
    }
    list
}

/// Structured preview returned when validating a pasted `NodeId` or `xlk1:` ticket in GUI/CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedPeerInput {
    pub node_id: String,
    pub short_id: String,
    pub is_ticket: bool,
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
}

/// Validates and parses a raw `EndpointId` or `xlk1:...` ticket string without touching the network.
pub fn inspect_peer_input(raw: &str) -> Result<ParsedPeerInput> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Peer identifier is empty");
    }
    if trimmed.starts_with("xlk1:") {
        let t = XlinkTicket::decode(trimmed)?;
        return Ok(ParsedPeerInput {
            node_id: t.id.to_string(),
            short_id: t.id.fmt_short().to_string(),
            is_ticket: true,
            direct_addrs: t.addrs.iter().map(ToString::to_string).collect(),
            relay_url: t.relay,
        });
    }
    let id: EndpointId = trimmed
        .parse()
        .with_context(|| format!("Invalid Ed25519 NodeId '{trimmed}'"))?;
    Ok(ParsedPeerInput {
        node_id: id.to_string(),
        short_id: id.fmt_short().to_string(),
        is_ticket: false,
        direct_addrs: Vec::new(),
        relay_url: None,
    })
}

/// Loads or creates a persistent 32-byte Ed25519 `SecretKey`.
pub fn load_or_create_secret_key(path: &Path) -> Result<SecretKey> {
    if path.exists() {
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read secret key {}", path.display()))?;
        let bytes = data_encoding::HEXLOWER_PERMISSIVE
            .decode(content.trim().as_bytes())
            .with_context(|| format!("Invalid hex secret key in {}", path.display()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("Secret key in {} must be 32 bytes", path.display()))?;
        return Ok(SecretKey::from_bytes(&arr));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {}", parent.display()))?;
    }

    let secret = SecretKey::generate();
    let encoded = data_encoding::HEXLOWER.encode(&secret.to_bytes());
    fs::write(path, format!("{encoded}\n"))
        .with_context(|| format!("Failed to save secret key to {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }

    Ok(secret)
}

/// Computes a deterministic 32-byte BLAKE3 authentication MAC binding token, client ID, server ID, and command target.
pub fn compute_auth_proof(
    token: Option<&str>,
    client_pubkey: &[u8; 32],
    server_pubkey: &[u8; 32],
    context: &str,
) -> [u8; 32] {
    let key_material = blake3::hash(token.unwrap_or("").as_bytes());
    let mut hasher = blake3::Hasher::new_keyed(key_material.as_bytes());
    hasher.update(b"xlink-auth-v1:");
    hasher.update(client_pubkey);
    hasher.update(server_pubkey);
    hasher.update(context.as_bytes());
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_roundtrip_and_virtual_domain_routing() {
        let sk = SecretKey::generate();
        let addr = EndpointAddr::new(sk.public())
            .with_ip_addr("192.168.1.20:19820".parse().unwrap());
        let ticket = XlinkTicket::from_endpoint_addr(&addr);
        let encoded = ticket.encode().unwrap();
        assert!(encoded.starts_with("xlk1:"));
        let decoded = XlinkTicket::decode(&encoded).unwrap();
        assert_eq!(decoded.id, sk.public());
        assert_eq!(decoded.addrs.len(), 1);

        let mut peers = BTreeMap::new();
        peers.insert("office-mac".to_string(), addr);
        let mut cfgs = BTreeMap::new();
        cfgs.insert(
            "office-mac".to_string(),
            PeerConfig {
                routes: vec!["192.168.10.0/24".to_string(), "*.corp.local".to_string()],
                ..Default::default()
            },
        );

        let router = PeerRouter::build(&peers, &cfgs, None).unwrap();
        let (pid, host, port) = router.resolve_route("office-mac.xlink", 22).unwrap();
        assert_eq!(pid, sk.public());
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 22);

        let (pid2, host2, _) = router.resolve_route("192.168.10.55", 5432).unwrap();
        assert_eq!(pid2, sk.public());
        assert_eq!(host2, "192.168.10.55");

        let (pid3, host3, _) = router.resolve_route("git.corp.local", 443).unwrap();
        assert_eq!(pid3, sk.public());
        assert_eq!(host3, "git.corp.local");

        //支持Overlay网络组作用域域名<alias>.<network>.xlink与子域名
        let (pid4, host4, port4) = router
            .resolve_route("office-mac.corp-rd.xlink", 8080)
            .unwrap();
        assert_eq!(pid4, sk.public());
        assert_eq!(host4, "127.0.0.1");
        assert_eq!(port4, 8080);

        let (pid5, host5, _) = router
            .resolve_route("api.office-mac.corp-rd.xlink", 9000)
            .unwrap();
        assert_eq!(pid5, sk.public());
        assert_eq!(host5, "127.0.0.1");
    }

    #[test]
    fn overlay_invite_ticket_roundtrip_and_group_psk_acl() {
        let sk = SecretKey::generate();
        let addr = EndpointAddr::new(sk.public())
            .with_ip_addr("10.20.30.40:19820".parse().unwrap());
        let boot_ticket = XlinkTicket::from_endpoint_addr(&addr).encode().unwrap();

        let invite = OverlayInviteTicket {
            network_id: "Corp_RD_Mesh".to_string(),
            network_name: "研发内网组".to_string(),
            ula_subnet: Some("fd91:2a44:88bc:1020::/64".to_string()),
            token: Some("rd-mesh-psk-2026".to_string()),
            bootstrap_alias: "office-mac".to_string(),
            bootstrap_ticket: boot_ticket.clone(),
        };
        let encoded = invite.encode().unwrap();
        assert!(encoded.starts_with("xlknet1:"));

        let decoded = OverlayInviteTicket::decode(&encoded).unwrap();
        assert_eq!(decoded.network_id, "corp-rd-mesh");
        assert_eq!(decoded.network_name, "研发内网组");
        assert_eq!(
            decoded.ula_subnet.as_deref(),
            Some("fd91:2a44:88bc:1020::/64")
        );
        assert_eq!(decoded.token.as_deref(), Some("rd-mesh-psk-2026"));
        assert_eq!(decoded.bootstrap_alias, "office-mac");
        assert_eq!(decoded.bootstrap_ticket, boot_ticket);

        //校验多Overlay网络组独立PSK鉴权隔离
        let sec = SecuritySection {
            token: Some("global-default-psk".to_string()),
            allow_peers: vec![],
            allow_subnets: vec![],
            allow_remote_bind: false,
        };
        let mut nets = BTreeMap::new();
        nets.insert(
            "corp-rd-mesh".to_string(),
            OverlayNetworkConfig {
                name: "研发内网组".to_string(),
                ula_subnet: None,
                token: Some("rd-mesh-psk-2026".to_string()),
                enabled: true,
                ..Default::default()
            },
        );
        let acl = AclPolicy::from_config_sections(&sec, &nets).unwrap();
        let cli_pk = [1u8; 32];
        let srv_pk = [2u8; 32];
        let ctx = "mesh-sync";

        let group_proof =
            compute_auth_proof(Some("rd-mesh-psk-2026"), &cli_pk, &srv_pk, ctx);
        assert_eq!(
            acl.verify_auth_proof(&group_proof, &cli_pk, &srv_pk, ctx)
                .as_deref(),
            Some("corp-rd-mesh")
        );

        let default_proof =
            compute_auth_proof(Some("global-default-psk"), &cli_pk, &srv_pk, ctx);
        assert_eq!(
            acl.verify_auth_proof(&default_proof, &cli_pk, &srv_pk, ctx)
                .as_deref(),
            Some("default")
        );

        let wrong_proof = compute_auth_proof(Some("intruder-psk"), &cli_pk, &srv_pk, ctx);
        assert!(acl
            .verify_auth_proof(&wrong_proof, &cli_pk, &srv_pk, ctx)
            .is_none());
    }

    #[test]
    fn default_and_legacy_keyless_configs_auto_persist_strong_psk() {
        let dir = std::env::temp_dir().join(format!("xlink-psk-cfg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        //1.首次启动无配置文件时自动生成40位随机PSK并持久化落盘，二次加载保持完全一致
        let fresh_path = dir.join("fresh.toml");
        let c1 = XlinkConfig::load_or_default(&fresh_path).unwrap();
        let tok1 = c1.security.token.clone().expect("fresh config must have PSK");
        assert_eq!(tok1.len(), 40);
        assert!(fresh_path.exists());
        let c2 = XlinkConfig::load_or_default(&fresh_path).unwrap();
        assert_eq!(c2.security.token.as_deref(), Some(tok1.as_str()));

        //2.旧版v0.1.10缺失[security]节或token留空的存量配置文件首次加载自动补齐PSK并回写磁盘
        let legacy_no_sec = dir.join("legacy-no-sec.toml");
        fs::write(&legacy_no_sec, "[node]\nname = \"legacy-win\"\n").unwrap();
        let healed1 = XlinkConfig::load(&legacy_no_sec).unwrap();
        let h_tok1 = healed1.security.token.expect("healed config must have PSK");
        assert_eq!(h_tok1.len(), 40);
        let healed1_reload = XlinkConfig::load(&legacy_no_sec).unwrap();
        assert_eq!(healed1_reload.security.token.as_deref(), Some(h_tok1.as_str()));

        let legacy_blank = dir.join("legacy-blank.toml");
        fs::write(&legacy_blank, "[security]\ntoken = \"   \"\n").unwrap();
        let healed2 = XlinkConfig::load(&legacy_blank).unwrap();
        let h_tok2 = healed2.security.token.expect("blank token must be healed");
        assert_eq!(h_tok2.len(), 40);
        let healed2_reload = XlinkConfig::load(&legacy_blank).unwrap();
        assert_eq!(healed2_reload.security.token.as_deref(), Some(h_tok2.as_str()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn acl_rejects_empty_token_and_isolates_overridden_or_disabled_default_group() {
        let cli_pk = [7u8; 32];
        let srv_pk = [9u8; 32];
        let ctx = "tcp:127.0.0.1:22";

        //1.全局token为空且仅子组配置独立PSK时，空口令绝不可回退匹配default组
        let sec_no_global = SecuritySection {
            token: None,
            allow_peers: vec![],
            allow_subnets: vec![],
            allow_remote_bind: true,
        };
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
                name: "研发组".to_string(),
                ula_subnet: None,
                token: Some("only-rd-secret".to_string()),
                enabled: true,
                ..Default::default()
            },
        );
        let acl1 = AclPolicy::from_config_sections(&sec_no_global, &nets).unwrap();
        let empty_proof = compute_auth_proof(None, &cli_pk, &srv_pk, ctx);
        let blank_proof = compute_auth_proof(Some(""), &cli_pk, &srv_pk, ctx);
        assert!(acl1.verify_auth_proof(&empty_proof, &cli_pk, &srv_pk, ctx).is_none());
        assert!(acl1.verify_auth_proof(&blank_proof, &cli_pk, &srv_pk, ctx).is_none());
        let rd_proof = compute_auth_proof(Some("only-rd-secret"), &cli_pk, &srv_pk, ctx);
        assert_eq!(
            acl1.verify_auth_proof(&rd_proof, &cli_pk, &srv_pk, ctx).as_deref(),
            Some("corp-rd")
        );

        //2.default组配置了专属独立PSK时，全局PSK不得绕过进入default组
        let sec_with_global = SecuritySection {
            token: Some("global-secret".to_string()),
            allow_peers: vec![],
            allow_subnets: vec![],
            allow_remote_bind: true,
        };
        let mut nets_overridden = BTreeMap::new();
        nets_overridden.insert(
            "default".to_string(),
            OverlayNetworkConfig {
                name: "默认Overlay网络".to_string(),
                ula_subnet: None,
                token: Some("exclusive-default-secret".to_string()),
                enabled: true,
                ..Default::default()
            },
        );
        let acl2 = AclPolicy::from_config_sections(&sec_with_global, &nets_overridden).unwrap();
        let global_proof = compute_auth_proof(Some("global-secret"), &cli_pk, &srv_pk, ctx);
        assert!(acl2.verify_auth_proof(&global_proof, &cli_pk, &srv_pk, ctx).is_none());
        let def_excl_proof =
            compute_auth_proof(Some("exclusive-default-secret"), &cli_pk, &srv_pk, ctx);
        assert_eq!(
            acl2.verify_auth_proof(&def_excl_proof, &cli_pk, &srv_pk, ctx).as_deref(),
            Some("default")
        );

        //3.default组被显式停用时，全局PSK不得再放行进入default组
        let mut nets_disabled = BTreeMap::new();
        nets_disabled.insert(
            "default".to_string(),
            OverlayNetworkConfig {
                name: "默认Overlay网络".to_string(),
                ula_subnet: None,
                token: None,
                enabled: false,
                ..Default::default()
            },
        );
        let acl3 = AclPolicy::from_config_sections(&sec_with_global, &nets_disabled).unwrap();
        assert!(acl3.verify_auth_proof(&global_proof, &cli_pk, &srv_pk, ctx).is_none());
    }
}
