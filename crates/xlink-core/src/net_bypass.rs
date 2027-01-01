#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result};
use if_addrs::{IfAddr, IfOperStatus, Interface, get_if_addrs};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{net::TcpSocket, sync::watch};
use tracing::info;

/// Target kernel UDP buffer size (8 MiB, gracefully stepping down to OS sysctl limit).
pub const HIGH_BANDWIDTH_UDP_BUF_BYTES: usize = 8 * 1024 * 1024;

/// Snapshot of the selected physical network interface that bypasses local VPN/proxy TUN adapters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalInterfaceProfile {
    pub interface_name: Option<String>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub skipped_virtual_interfaces: Vec<String>,
}

/// Candidate physical network adapter discovered on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalAdapterCandidate {
    pub name: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub lan_cidr: Option<String>,
}

/// Full inventory of real physical adapters, skipped virtual VPN/proxy interfaces, and LAN CIDRs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostNetworkInventory {
    pub physical_candidates: Vec<PhysicalAdapterCandidate>,
    pub skipped_virtual_interfaces: Vec<String>,
    pub detected_lan_subnets: Vec<String>,
}

/// Enumerates all physical network interfaces, skipped virtual adapters, and local LAN subnets
/// so desktop UI and diagnostics can offer real environment options without static placeholders.
pub fn list_host_network_inventory() -> HostNetworkInventory {
    let Ok(interfaces) = get_if_addrs() else {
        return HostNetworkInventory::default();
    };

    let mut skipped = BTreeSet::new();
    let mut subnets = BTreeSet::new();
    let mut candidates: Vec<PhysicalAdapterCandidate> = Vec::new();

    for iface in interfaces {
        if iface.is_loopback() || !is_interface_oper_usable(&iface) {
            continue;
        }
        if is_virtual_or_tunnel_interface(&iface) {
            if !is_link_local_or_ula_self_ip(iface.ip()) {
                skipped.insert(format!("{} ({})", iface.name, iface.ip()));
            }
            continue;
        }

        match &iface.addr {
            IfAddr::V4(v4) => {
                if is_fake_or_virtual_ipv4(v4.ip) || is_point_to_point_virtual_v4(&iface, v4.netmask)
                {
                    skipped.insert(format!("{} ({})", iface.name, v4.ip));
                    continue;
                }
                if v4.ip.is_loopback() || v4.ip.is_unspecified() || v4.ip.is_link_local() {
                    continue;
                }
                let cidr = compute_ipv4_network_cidr(v4.ip, v4.netmask);
                if let Some(ref c) = cidr
                    && v4.ip.is_private()
                {
                    subnets.insert(c.clone());
                }
                if let Some(entry) = candidates.iter_mut().find(|c| c.name == iface.name) {
                    if entry.ipv4.is_none() {
                        entry.ipv4 = Some(v4.ip);
                        entry.lan_cidr = cidr;
                    }
                } else {
                    candidates.push(PhysicalAdapterCandidate {
                        name: iface.name.clone(),
                        ipv4: Some(v4.ip),
                        ipv6: None,
                        lan_cidr: cidr,
                    });
                }
            }
            IfAddr::V6(v6) => {
                if !is_usable_global_ipv6(v6.ip) {
                    continue;
                }
                if let Some(entry) = candidates.iter_mut().find(|c| c.name == iface.name) {
                    if entry.ipv6.is_none() {
                        entry.ipv6 = Some(v6.ip);
                    }
                } else {
                    candidates.push(PhysicalAdapterCandidate {
                        name: iface.name.clone(),
                        ipv4: None,
                        ipv6: Some(v6.ip),
                        lan_cidr: None,
                    });
                }
            }
        }
    }

    candidates.sort_by_key(|c| {
        let primary_bonus = usize::from(!is_primary_physical_adapter_name(&c.name));
        let stack_score = match (c.ipv4.is_some(), c.ipv6.is_some()) {
            (true, true) => 0,
            (true, false) => 1,
            (false, true) => 2,
            (false, false) => 3,
        };
        (stack_score, primary_bonus, c.name.clone())
    });

    HostNetworkInventory {
        physical_candidates: candidates,
        skipped_virtual_interfaces: skipped.into_iter().collect(),
        detected_lan_subnets: subnets.into_iter().collect(),
    }
}

fn compute_ipv4_network_cidr(ip: Ipv4Addr, mask: Ipv4Addr) -> Option<String> {
    let mask_u32 = u32::from(mask);
    if mask_u32 == 0 {
        return None;
    }
    let prefix = mask_u32.leading_ones();
    if prefix == 0 || prefix > 30 || (mask_u32.count_ones() != prefix) {
        return None;
    }
    let net_u32 = u32::from(ip) & mask_u32;
    let net_ip = Ipv4Addr::from(net_u32);
    Some(format!("{net_ip}/{prefix}"))
}

/// Discovers the optimal real physical network interface (e.g. `en0`, `eth0`, `Wi-Fi`, `Ethernet`)
/// while skipping Clash, Mihomo, Surge, Sing-box, Tailscale, WireGuard, Corporate VPN TUN adapters,
/// and Fake-IP ranges (`198.18.0.0/15`, `28.0.0.0/8`).
pub fn select_physical_interface(
    preferred_interface: Option<&str>,
) -> Result<PhysicalInterfaceProfile> {
    let interfaces = get_if_addrs().context("Failed to enumerate host network interfaces")?;
    let mut skipped = BTreeSet::new();
    let mut candidates: Vec<(String, Option<Ipv4Addr>, Option<Ipv6Addr>, bool)> = Vec::new();

    for iface in interfaces {
        if iface.is_loopback() || !is_interface_oper_usable(&iface) {
            continue;
        }

        if let Some(pref) = preferred_interface {
            if !iface.name.eq_ignore_ascii_case(pref) {
                continue;
            }
        } else if is_virtual_or_tunnel_interface(&iface) {
            if !is_link_local_or_ula_self_ip(iface.ip()) {
                skipped.insert(format!("{} ({})", iface.name, iface.ip()));
            }
            continue;
        }

        let has_hw_mac = iface.mac_addr().is_some_and(|m| !m.is_zero());
        match &iface.addr {
            IfAddr::V4(v4) => {
                if preferred_interface.is_none()
                    && (is_fake_or_virtual_ipv4(v4.ip)
                        || is_point_to_point_virtual_v4(&iface, v4.netmask))
                {
                    skipped.insert(format!("{} ({})", iface.name, v4.ip));
                    continue;
                }
                if v4.ip.is_loopback() || v4.ip.is_unspecified() || v4.ip.is_link_local() {
                    continue;
                }
                if let Some(entry) = candidates
                    .iter_mut()
                    .find(|(n, _, _, _)| n == &iface.name)
                {
                    if entry.1.is_none() {
                        entry.1 = Some(v4.ip);
                    }
                    entry.3 |= has_hw_mac;
                } else {
                    candidates.push((iface.name.clone(), Some(v4.ip), None, has_hw_mac));
                }
            }
            IfAddr::V6(v6) => {
                if !is_usable_global_ipv6(v6.ip) {
                    continue;
                }
                if let Some(entry) = candidates
                    .iter_mut()
                    .find(|(n, _, _, _)| n == &iface.name)
                {
                    if entry.2.is_none() {
                        entry.2 = Some(v6.ip);
                    }
                    entry.3 |= has_hw_mac;
                } else {
                    candidates.push((iface.name.clone(), None, Some(v6.ip), has_hw_mac));
                }
            }
        }
    }

    candidates.sort_by_key(|(name, v4, v6, has_mac)| {
        let mac_score = usize::from(!*has_mac);
        let primary_bonus = usize::from(!is_primary_physical_adapter_name(name));
        let stack_score = match (v4.is_some(), v6.is_some()) {
            (true, true) => 0,
            (true, false) => 1,
            (false, true) => 2,
            (false, false) => 3,
        };
        (mac_score, stack_score, primary_bonus, name.clone())
    });

    if let Some((name, ipv4, ipv6, _)) = candidates.into_iter().next() {
        Ok(PhysicalInterfaceProfile {
            interface_name: Some(name),
            ipv4,
            ipv6,
            skipped_virtual_interfaces: skipped.into_iter().collect(),
        })
    } else {
        Ok(PhysicalInterfaceProfile {
            interface_name: None,
            ipv4: None,
            ipv6: None,
            skipped_virtual_interfaces: skipped.into_iter().collect(),
        })
    }
}

///枚举本机所有活跃物理网卡上的真实局域网IPv4与全局IPv6地址，用于同网段/跨VLAN直连并规避路由器NAT Hairpin(U-turn)回环失效
pub fn collect_local_physical_lan_ips(preferred_interface: Option<&str>) -> Vec<IpAddr> {
    let Ok(interfaces) = get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in interfaces {
        if iface.is_loopback() || !is_interface_oper_usable(&iface) {
            continue;
        }
        if let Some(pref) = preferred_interface {
            if !iface.name.eq_ignore_ascii_case(pref) {
                continue;
            }
        } else if is_virtual_or_tunnel_interface(&iface) {
            continue;
        }
        match &iface.addr {
            IfAddr::V4(v4) => {
                if !v4.ip.is_loopback()
                    && !v4.ip.is_unspecified()
                    && !v4.ip.is_link_local()
                    && !is_fake_or_virtual_ipv4(v4.ip)
                    && !is_point_to_point_virtual_v4(&iface, v4.netmask)
                    && !out.contains(&IpAddr::V4(v4.ip))
                {
                    out.push(IpAddr::V4(v4.ip));
                }
            }
            IfAddr::V6(v6) => {
                if is_usable_global_ipv6(v6.ip) && !out.contains(&IpAddr::V6(v6.ip)) {
                    out.push(IpAddr::V6(v6.ip));
                }
            }
        }
    }
    out
}

fn is_interface_oper_usable(iface: &Interface) -> bool {
    matches!(iface.oper_status, IfOperStatus::Up | IfOperStatus::Unknown)
}

fn is_virtual_or_tunnel_interface(iface: &Interface) -> bool {
    iface.is_p2p() || is_virtual_or_vpn_interface_name(&iface.name)
}

///识别无硬件MAC地址且掩码为/30~/32的点对点虚拟TUN接口(覆盖用户自定义重命名的Windows Wintun/Sing-box虚拟网卡)
fn is_point_to_point_virtual_v4(iface: &Interface, netmask: Ipv4Addr) -> bool {
    let has_hw_mac = iface.mac_addr().is_some_and(|m| !m.is_zero());
    !has_hw_mac && u32::from(netmask).leading_ones() >= 30
}

fn is_primary_physical_adapter_name(name: &str) -> bool {
    name == "en0"
        || name == "eth0"
        || name.starts_with("enp")
        || name.starts_with("eno")
        || name.starts_with("ens")
        || name.starts_with("wlan")
        || name.starts_with("wlp")
        || name.eq_ignore_ascii_case("Ethernet")
        || name.eq_ignore_ascii_case("Wi-Fi")
        || name.eq_ignore_ascii_case("WLAN")
        || name == "以太网"
}

/// Spawns a lightweight background watcher that detects physical interface or IP roaming
/// (e.g. laptop waking from sleep or switching between Wi-Fi and mobile hotspot).
pub fn spawn_roaming_watcher(
    preferred_interface: Option<String>,
    initial: PhysicalInterfaceProfile,
) -> (watch::Receiver<PhysicalInterfaceProfile>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = watch::channel(initial.clone());
    let handle = tokio::spawn(async move {
        let mut current = initial;
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if tx.is_closed() {
                break;
            }
            if let Ok(next) = select_physical_interface(preferred_interface.as_deref())
                && (next.interface_name != current.interface_name
                    || next.ipv4 != current.ipv4
                    || next.ipv6 != current.ipv6)
            {
                info!(
                    old_if = ?current.interface_name,
                    old_v4 = ?current.ipv4,
                    new_if = ?next.interface_name,
                    new_v4 = ?next.ipv4,
                    new_v6 = ?next.ipv6,
                    "Detected physical network roaming change"
                );
                current = next.clone();
                if tx.send(next).is_err() {
                    break;
                }
            }
        }
    });
    (rx, handle)
}

/// Identifies virtual TUN/TAP, proxy, VPN, and container adapter names across macOS, Windows, and Linux.
pub fn is_virtual_or_vpn_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "utun",
        "tun",
        "tap",
        "wg",
        "ppp",
        "ipsec",
        "gif",
        "stf",
        "awdl",
        "llw",
        "anpi",
        "bridge",
        "docker",
        "veth",
        "br-",
        "virbr",
        "tailscale",
        "zt",
        "zerotier",
        "easytier",
        "clash",
        "mihomo",
        "meta",
        "sing-box",
        "singbox",
        "surge",
        "shadowrocket",
        "v2ray",
        "xray",
        "wintun",
        "wireguard",
        "nordlynx",
        "mullvad",
        "proton",
        "anyconnect",
        "forti",
        "pangp",
        "vmware",
        "vmnet",
        "vbox",
        "vethernet",
        "utp",
    ];
    PREFIXES.iter().any(|p| lower.starts_with(p))
        || lower.contains("wintun")
        || lower.contains("clash")
        || lower.contains("mihomo")
        || lower.contains("sing-box")
        || lower.contains("tap-windows")
}

/// Returns `true` if an IPv4 address belongs to Fake-IP proxy pools (`198.18.0.0/15`, `28.0.0.0/8`),
/// Mihomo/Clash TUN subnets (`172.19.0.0/16`), CGNAT/Tailscale (`100.64.0.0/10`), or non-routable ranges.
pub fn is_fake_or_virtual_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return true;
    }
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return true;
    }
    //RFC 5737 TEST-NET-1(192.0.2.0/24)与TEST-NET-2(198.51.100.0/24)常被Sing-box/Mihomo默认用作TUN虚拟网段
    if (o[0] == 192 && o[1] == 0 && o[2] == 2) || (o[0] == 198 && o[1] == 51 && o[2] == 100) {
        return true;
    }
    if o[0] == 28 {
        return true;
    }
    if o[0] == 172 && o[1] == 19 {
        return true;
    }
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return true;
    }
    false
}

/// Selects only Global Unicast IPv6 (`2000::/3`), skipping Clash IPv6 TUN (`fdfe:...`),
/// Tailscale ULA (`fd7a:...`), and link-local (`fe80:...`).
pub fn is_usable_global_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    (ip.segments()[0] & 0xE000) == 0x2000
}

///过滤系统utun默认的fe80::链路本地地址及xlink自身创建的::1纯IPv6 ULA网关接口，避免误报为外部VPN
fn is_link_local_or_ula_self_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            let oct = v6.octets();
            oct[0] == 0xfd && oct[8..16] == [0, 0, 0, 0, 0, 0, 0, 1]
        }
    }
}

/// Creates, expands kernel UDP buffers (up to 8 MiB), and binds a non-blocking UDP socket,
/// pinning it directly to the physical hardware interface (`IP_BOUND_IF` on macOS,
/// `IP_UNICAST_IF` on Windows, `SO_BINDTODEVICE` when permitted on Linux).
pub fn bind_udp_on_physical_nic(
    bind_addr: SocketAddr,
    interface_name: Option<&str>,
    reuse_addr: bool,
    target_buf_bytes: usize,
) -> Result<std::net::UdpSocket> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket =
        Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).context("Failed to create UDP socket")?;

    if reuse_addr {
        let _ = socket.set_reuse_address(true);
    }

    let sizes = [
        target_buf_bytes,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
        1024 * 1024,
        512 * 1024,
    ];
    for &sz in &sizes {
        if sz <= target_buf_bytes && socket.set_recv_buffer_size(sz).is_ok() {
            break;
        }
    }
    for &sz in &sizes {
        if sz <= target_buf_bytes && socket.set_send_buffer_size(sz).is_ok() {
            break;
        }
    }

    if !bind_addr.ip().is_loopback()
        && let Some(if_name) = interface_name
    {
        pin_socket_to_hardware_interface(&socket, if_name, bind_addr.ip());
    }

    socket
        .bind(&bind_addr.into())
        .with_context(|| format!("Failed to bind UDP socket on {bind_addr}"))?;

    #[cfg(windows)]
    if !bind_addr.ip().is_loopback()
        && let Some(if_name) = interface_name
    {
        //Winsock2在bind之后再次锁定IP_UNICAST_IF/IPV6_UNICAST_IF，防止bind重置出口网卡索引
        pin_socket_to_hardware_interface(&socket, if_name, bind_addr.ip());
    }

    socket
        .set_nonblocking(true)
        .context("Failed to set UDP socket non-blocking")?;

    Ok(socket.into())
}

///在指定物理网卡与源IP上建立直连TCP连接(彻底绕过宿主机VPN/代理TUN分流路由与端口53透明劫持)
pub async fn connect_tcp_on_physical_nic(
    bind_ip: Option<IpAddr>,
    interface_name: Option<&str>,
    target: SocketAddr,
) -> Result<tokio::net::TcpStream> {
    let domain = match target {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket =
        Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).context("Failed to create TCP socket")?;
    let _ = socket.set_tcp_nodelay(true);

    if !target.ip().is_loopback()
        && let Some(if_name) = interface_name
    {
        pin_socket_to_hardware_interface(&socket, if_name, target.ip());
    }

    if let Some(src_ip) = bind_ip
        && !src_ip.is_loopback()
        && src_ip.is_ipv4() == target.is_ipv4()
    {
        let _ = socket.bind(&SocketAddr::new(src_ip, 0).into());
    }

    #[cfg(windows)]
    if !target.ip().is_loopback()
        && let Some(if_name) = interface_name
    {
        pin_socket_to_hardware_interface(&socket, if_name, target.ip());
    }

    socket
        .set_nonblocking(true)
        .context("Failed to set TCP socket non-blocking")?;
    let std_stream: std::net::TcpStream = socket.into();
    let tcp_sock = TcpSocket::from_std_stream(std_stream);
    tcp_sock
        .connect(target)
        .await
        .with_context(|| format!("Failed to connect TCP to {target} over physical NIC"))
}

///跨平台解析网卡内核索引(兼容Windows中文/本地化FriendlyName如"以太网"/"WLAN"及POSIX接口名)
pub fn resolve_hardware_interface_index(if_name: &str, is_ipv6: bool) -> Option<u32> {
    if let Ok(interfaces) = get_if_addrs() {
        for iface in interfaces {
            if !iface.name.eq_ignore_ascii_case(if_name) {
                continue;
            }
            let family_matches = match (&iface.addr, is_ipv6) {
                (IfAddr::V4(_), false) | (IfAddr::V6(_), true) => true,
                _ => false,
            };
            if family_matches && let Some(idx) = iface.index.filter(|&i| i != 0) {
                return Some(idx);
            }
        }
        //若对应地址族尚未绑地址，退回同名网卡任一非零索引
        if let Ok(interfaces2) = get_if_addrs() {
            for iface in interfaces2 {
                if iface.name.eq_ignore_ascii_case(if_name)
                    && let Some(idx) = iface.index.filter(|&i| i != 0)
                {
                    return Some(idx);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn pin_socket_to_hardware_interface(socket: &Socket, if_name: &str, ip: IpAddr) {
    use std::ffi::CString;
    let resolved_idx = resolve_hardware_interface_index(if_name, ip.is_ipv6()).or_else(|| {
        CString::new(if_name).ok().and_then(|c_name| {
            //SAFETY:`c_name`以NUL结尾，`if_nametoindex`为标准POSIX只读查询
            let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            (idx != 0).then_some(idx)
        })
    });
    if let Some(idx) = resolved_idx {
        let c_idx = idx as libc::c_uint;
        //SAFETY:`IP_BOUND_IF`/`IPV6_BOUND_IF`为Darwin非特权套接字级网卡直绑选项
        unsafe {
            match ip {
                IpAddr::V4(_) => {
                    let _ = libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_BOUND_IF,
                        (&raw const c_idx).cast(),
                        std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                    );
                }
                IpAddr::V6(_) => {
                    let _ = libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_IPV6,
                        libc::IPV6_BOUND_IF,
                        (&raw const c_idx).cast(),
                        std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                    );
                }
            }
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn pin_socket_to_hardware_interface(socket: &Socket, if_name: &str, _ip: IpAddr) {
    let _ = socket.as_raw_fd();
    #[cfg(target_os = "linux")]
    {
        let _ = socket.bind_device(Some(if_name.as_bytes()));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = if_name;
}

#[cfg(windows)]
fn pin_socket_to_hardware_interface(socket: &Socket, if_name: &str, ip: IpAddr) {
    use std::{ffi::CString, os::windows::io::AsRawSocket};
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::if_nametoindex,
        Networking::WinSock::{IPPROTO_IP, IPPROTO_IPV6, setsockopt},
    };
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    let resolved_idx = resolve_hardware_interface_index(if_name, ip.is_ipv6()).or_else(|| {
        CString::new(if_name).ok().and_then(|c_name| {
            //SAFETY:`c_name`以NUL结尾
            let idx = unsafe { if_nametoindex(c_name.as_ptr().cast()) };
            (idx != 0).then_some(idx)
        })
    });

    if let Some(idx) = resolved_idx {
        //SAFETY:Winsock中IPv4 `IP_UNICAST_IF`要求网络字节序索引，IPv6 `IPV6_UNICAST_IF`要求主机字节序索引
        unsafe {
            match ip {
                IpAddr::V4(_) => {
                    let net_idx = idx.to_be();
                    let _ = setsockopt(
                        socket.as_raw_socket() as usize,
                        IPPROTO_IP,
                        IP_UNICAST_IF,
                        (&raw const net_idx).cast(),
                        std::mem::size_of::<u32>() as i32,
                    );
                }
                IpAddr::V6(_) => {
                    let _ = setsockopt(
                        socket.as_raw_socket() as usize,
                        IPPROTO_IPV6,
                        IPV6_UNICAST_IF,
                        (&raw const idx).cast(),
                        std::mem::size_of::<u32>() as i32,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_vpn_and_fake_ip_interfaces() {
        assert!(is_virtual_or_vpn_interface_name("utun6"));
        assert!(is_virtual_or_vpn_interface_name("Mihomo"));
        assert!(is_virtual_or_vpn_interface_name("ClashMeta"));
        assert!(is_virtual_or_vpn_interface_name("wg0"));
        assert!(!is_virtual_or_vpn_interface_name("en0"));
        assert!(!is_virtual_or_vpn_interface_name("eth0"));

        assert!(is_fake_or_virtual_ipv4(Ipv4Addr::new(198, 18, 0, 2)));
        assert!(is_fake_or_virtual_ipv4(Ipv4Addr::new(198, 19, 255, 1)));
        assert!(is_fake_or_virtual_ipv4(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(is_fake_or_virtual_ipv4(Ipv4Addr::new(198, 51, 100, 1)));
        assert!(is_fake_or_virtual_ipv4(Ipv4Addr::new(172, 19, 0, 1)));
        assert!(is_fake_or_virtual_ipv4(Ipv4Addr::new(100, 64, 1, 9)));
        assert!(!is_fake_or_virtual_ipv4(Ipv4Addr::new(192, 168, 31, 88)));

        assert!(!is_usable_global_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_usable_global_ipv6("fdfe:dcba:9876::1".parse().unwrap()));
        assert!(is_usable_global_ipv6("2606:4700:4700::1111".parse().unwrap()));

        let lan_ips = collect_local_physical_lan_ips(None);
        for ip in lan_ips {
            if let IpAddr::V4(v4) = ip {
                assert!(!is_fake_or_virtual_ipv4(v4));
            }
        }
    }
}
