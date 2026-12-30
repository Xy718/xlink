use std::sync::Arc;

use anyhow::Result;
use bytes::Bytes;
use tokio::sync::mpsc;

use crate::ingress::ula_dns::UlaPlan;

///纯IPv6虚拟网卡推荐MTU(1280为RFC 8200强制下限，确保装入1382B QUIC隧道帧时零IPv6分片)
pub const IPV6_TUN_MTU: usize = 1280;

#[derive(Debug)]
pub struct PrivilegeRequiredError(pub String);

impl std::fmt::Display for PrivilegeRequiredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PrivilegeRequiredError {}

pub fn is_privilege_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<PrivilegeRequiredError>().is_some()
}

///统一异步L3数据包通道(同时兼容真实OS虚拟网卡与零权限内存测试通道)
pub struct TunPacketChannel {
    pub interface_name: String,
    pub mtu: usize,
    pub tx_to_os: mpsc::Sender<Bytes>,
    pub rx_from_os: mpsc::Receiver<Bytes>,
    _guard: Option<Arc<dyn Send + Sync>>,
}

///测试侧对端句柄，用于免root在内存中向UlaTunEngine收发真实IPv6报文
pub struct InMemoryOsEndpoint {
    pub tx_into_tun: mpsc::Sender<Bytes>,
    pub rx_from_tun: mpsc::Receiver<Bytes>,
}

impl TunPacketChannel {
    pub fn in_memory_pair(mtu: usize) -> (Self, InMemoryOsEndpoint) {
        let (os_to_tun_tx, os_to_tun_rx) = mpsc::channel(2048);
        let (tun_to_os_tx, tun_to_os_rx) = mpsc::channel(2048);
        let chan = Self {
            interface_name: "utun-mem0".to_string(),
            mtu,
            tx_to_os: tun_to_os_tx,
            rx_from_os: os_to_tun_rx,
            _guard: None,
        };
        let peer = InMemoryOsEndpoint {
            tx_into_tun: os_to_tun_tx,
            rx_from_tun: tun_to_os_rx,
        };
        (chan, peer)
    }
}

///当前进程是否具备创建系统虚拟网卡与写入系统解析配置的管理员权限
pub fn has_tun_privileges() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        windows_impl::is_process_elevated()
    }
}

///打开跨平台纯IPv6虚拟网卡，仅挂载RFC 4193 /64私有IPv6前缀，零IPv4地址与零默认路由修改
pub fn open_platform_ipv6_tun(plan: &UlaPlan) -> Result<TunPacketChannel> {
    #[cfg(target_os = "macos")]
    {
        macos_impl::open_macos_ipv6_utun(plan)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::open_linux_ipv6_tun(plan)
    }
    #[cfg(windows)]
    {
        windows_impl::open_windows_ipv6_wintun(plan)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = plan;
        anyhow::bail!("当前操作系统暂不支持内置虚拟网卡")
    }
}

// ============================================================================
// macOS 内核原生 utun 实现 (PF_SYSTEM / com.apple.net.utun_control)
// ============================================================================
#[cfg(target_os = "macos")]
mod macos_impl {
    use std::{
        ffi::CStr,
        io::{Error, Read, Write},
        os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        process::Command,
        sync::Arc,
    };

    use anyhow::{Context, Result, anyhow, bail};
    use bytes::{BufMut, Bytes, BytesMut};
    use tokio::{io::unix::AsyncFd, sync::mpsc};

    use super::{IPV6_TUN_MTU, PrivilegeRequiredError, TunPacketChannel};
    use crate::ingress::ula_dns::UlaPlan;

    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    //ioctl CTLIOCGINFO = _IOWR('N', 3, struct ctl_info) => 0xc0644e03 (64-bit Darwin)
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    struct RawFdFile(OwnedFd);

    impl AsRawFd for RawFdFile {
        fn as_raw_fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }
    }

    impl Read for &RawFdFile {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = unsafe {
                libc::read(
                    self.0.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                Err(Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    impl Write for &RawFdFile {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = unsafe {
                libc::write(
                    self.0.as_raw_fd(),
                    buf.as_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                Err(Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub fn open_macos_ipv6_utun(plan: &UlaPlan) -> Result<TunPacketChannel> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(anyhow!(PrivilegeRequiredError(
                "创建macOS utun虚拟网卡与写入/etc/resolver/xlink需要管理员权限".to_string()
            )));
        }

        let fd = unsafe {
            libc::socket(
                libc::PF_SYSTEM,
                libc::SOCK_DGRAM,
                libc::SYSPROTO_CONTROL,
            )
        };
        if fd < 0 {
            return Err(Error::last_os_error()).context("创建PF_SYSTEM控制套接字失败");
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0u8; 96],
        };
        info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);

        if unsafe { libc::ioctl(owned.as_raw_fd(), CTLIOCGINFO, &mut info) } < 0 {
            return Err(Error::last_os_error()).context("查询utun_control内核ID失败");
        }

        //sc_unit=0由内核自动分配空闲编号，绝不与现有OpenVPN(utun5)或代理(utun99)冲突
        let addr = SockaddrCtl {
            sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
            sc_family: libc::AF_SYSTEM as u8,
            ss_sysaddr: libc::AF_SYS_CONTROL as u16,
            sc_id: info.ctl_id,
            sc_unit: 0,
            sc_reserved: [0; 5],
        };

        let ret = unsafe {
            libc::connect(
                owned.as_raw_fd(),
                (&addr as *const SockaddrCtl).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            let os_err = Error::last_os_error();
            if os_err.raw_os_error() == Some(libc::EPERM) {
                return Err(anyhow!(PrivilegeRequiredError(
                    "创建utun虚拟网卡被拒绝(EPERM)，请授予管理员权限".to_string()
                )));
            }
            return Err(os_err).context("连接utun内核控制通道失败");
        }

        let mut ifname_buf = [0u8; 64];
        let mut ifname_len = ifname_buf.len() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                owned.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                ifname_buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut ifname_len,
            )
        } < 0
        {
            return Err(Error::last_os_error()).context("读取分配的utun接口名失败");
        }

        let ifname = CStr::from_bytes_until_nul(&ifname_buf)
            .map_err(|_| anyhow!("无效的utun接口名称编码"))?
            .to_string_lossy()
            .into_owned();

        //设置O_NONBLOCK与FD_CLOEXEC避免子进程意外继承utun句柄
        unsafe {
            let flags = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let fd_flags = libc::fcntl(owned.as_raw_fd(), libc::F_GETFD);
            if fd_flags >= 0 {
                let _ =
                    libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
            }
        }

        //仅挂载纯IPv6 ULA /64地址与1280 MTU，完全不添加任何IPv4地址或默认路由
        let local_ula_str = plan.local_ula.to_string();
        let status = Command::new("/sbin/ifconfig")
            .args([
                &ifname,
                "inet6",
                &local_ula_str,
                "prefixlen",
                "64",
                "mtu",
                &IPV6_TUN_MTU.to_string(),
                "up",
            ])
            .status()
            .context("执行/sbin/ifconfig配置IPv6 ULA失败")?;
        if !status.success() {
            bail!("配置 {ifname} IPv6 ULA地址失败 (退出码: {status})");
        }

        //幂等挂载/48多网络组伞形纯IPv6路由及自定义/64子网路由至utun，不触碰任何IPv4路由
        let _ = Command::new("/sbin/route")
            .args([
                "-q",
                "-n",
                "add",
                "-inet6",
                &plan.subnet_cidr,
                "-interface",
                &ifname,
            ])
            .status();
        let _ = Command::new("/sbin/route")
            .args([
                "-q",
                "-n",
                "add",
                "-inet6",
                &plan.umbrella_cidr,
                "-interface",
                &ifname,
            ])
            .status();
        for extra in &plan.extra_route_cidrs {
            let _ = Command::new("/sbin/route")
                .args(["-q", "-n", "add", "-inet6", extra, "-interface", &ifname])
                .status();
        }

        #[allow(deprecated)]
        let async_fd = Arc::new(AsyncFd::new(RawFdFile(owned)).context("注册utun AsyncFd失败")?);
        let (os_to_tun_tx, os_to_tun_rx) = mpsc::channel::<Bytes>(2048);
        let (tun_to_os_tx, mut tun_to_os_rx) = mpsc::channel::<Bytes>(2048);

        let reader_fd = async_fd.clone();
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; IPV6_TUN_MTU + 64];
            loop {
                let Ok(mut guard) = reader_fd.readable().await else {
                    break;
                };
                match guard.try_io(|inner| (&*inner.get_ref()).read(&mut buf)) {
                    Ok(Ok(n)) => {
                        if n <= 4 {
                            continue;
                        }
                        let af = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                        if af != libc::AF_INET6 as u32 {
                            continue;
                        }
                        let pkt = Bytes::copy_from_slice(&buf[4..n]);
                        if os_to_tun_tx.send(pkt).await.is_err() {
                            break;
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_would_block) => continue,
                }
            }
        });

        let writer_fd = async_fd.clone();
        let writer_task = tokio::spawn(async move {
            let af6_hdr = (libc::AF_INET6 as u32).to_be_bytes();
            while let Some(pkt) = tun_to_os_rx.recv().await {
                let mut frame = BytesMut::with_capacity(4 + pkt.len());
                frame.put_slice(&af6_hdr);
                frame.put_slice(&pkt);
                loop {
                    let Ok(mut guard) = writer_fd.writable().await else {
                        return;
                    };
                    match guard.try_io(|inner| (&*inner.get_ref()).write(&frame)) {
                        Ok(Ok(_)) => break,
                        Ok(Err(_)) => return,
                        Err(_would_block) => continue,
                    }
                }
            }
        });

        struct MacUtunDropGuard {
            _fd: Arc<AsyncFd<RawFdFile>>,
            reader: tokio::task::JoinHandle<()>,
            writer: tokio::task::JoinHandle<()>,
        }

        impl Drop for MacUtunDropGuard {
            fn drop(&mut self) {
                self.reader.abort();
                self.writer.abort();
                //关闭OwnedFd时macOS内核会自动销毁对应utun接口及关联的IPv6子网路由
            }
        }

        let guard = Arc::new(MacUtunDropGuard {
            _fd: async_fd,
            reader: reader_task,
            writer: writer_task,
        });

        Ok(TunPacketChannel {
            interface_name: ifname,
            mtu: IPV6_TUN_MTU,
            tx_to_os: tun_to_os_tx,
            rx_from_os: os_to_tun_rx,
            _guard: Some(guard),
        })
    }
}

// ============================================================================
// Linux 内核原生 /dev/net/tun 实现 (IFF_TUN | IFF_NO_PI)
// ============================================================================
#[cfg(target_os = "linux")]
mod linux_impl {
    use std::{
        ffi::{CStr, CString},
        io::{Error, Read, Write},
        os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        process::Command,
        sync::Arc,
    };

    use anyhow::{Context, Result, anyhow, bail};
    use bytes::Bytes;
    use tokio::{io::unix::AsyncFd, sync::mpsc};

    use super::{IPV6_TUN_MTU, PrivilegeRequiredError, TunPacketChannel};
    use crate::ingress::ula_dns::UlaPlan;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; 16],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    struct RawFdFile(OwnedFd);

    impl AsRawFd for RawFdFile {
        fn as_raw_fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }
    }

    impl Read for &RawFdFile {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = unsafe {
                libc::read(
                    self.0.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                Err(Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    impl Write for &RawFdFile {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = unsafe {
                libc::write(
                    self.0.as_raw_fd(),
                    buf.as_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                Err(Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub fn open_linux_ipv6_tun(plan: &UlaPlan) -> Result<TunPacketChannel> {
        let dev = CString::new("/dev/net/tun").unwrap();
        let fd = unsafe {
            libc::open(
                dev.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                return Err(anyhow!(PrivilegeRequiredError(
                    "打开/dev/net/tun需要root或CAP_NET_ADMIN权限".to_string()
                )));
            }
            return Err(err).context("打开/dev/net/tun失败");
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut ifr = IfReq {
            ifr_name: [0u8; 16],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        ifr.ifr_name[..7].copy_from_slice(b"xlink%d");

        if unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF, &mut ifr) } < 0 {
            let err = Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                return Err(anyhow!(PrivilegeRequiredError(
                    "创建Linux xlink虚拟网卡需要root或CAP_NET_ADMIN权限".to_string()
                )));
            }
            return Err(err).context("TUNSETIFF创建虚拟网卡失败");
        }

        let ifname = CStr::from_bytes_until_nul(&ifr.ifr_name)
            .map_err(|_| anyhow!("无效的Linux TUN接口名"))?
            .to_string_lossy()
            .into_owned();

        let _ = Command::new("sysctl")
            .args(["-w", &format!("net.ipv6.conf.{ifname}.disable_ipv6=0")])
            .output();

        let cidr_addr = format!("{}/64", plan.local_ula);
        let st1 = Command::new("ip")
            .args(["-6", "addr", "add", &cidr_addr, "dev", &ifname])
            .status()
            .context("执行ip -6 addr add失败")?;
        if !st1.success() {
            bail!("配置Linux虚拟网卡 {ifname} IPv6 ULA地址失败");
        }

        let st2 = Command::new("ip")
            .args([
                "link",
                "set",
                "dev",
                &ifname,
                "mtu",
                &IPV6_TUN_MTU.to_string(),
                "up",
            ])
            .status()
            .context("执行ip link set up失败")?;
        if !st2.success() {
            bail!("启用Linux虚拟网卡 {ifname} 失败");
        }

        let _ = Command::new("ip")
            .args(["-6", "route", "replace", &plan.umbrella_cidr, "dev", &ifname])
            .status();
        for extra in &plan.extra_route_cidrs {
            let _ = Command::new("ip")
                .args(["-6", "route", "replace", extra, "dev", &ifname])
                .status();
        }

        #[allow(deprecated)]
        let async_fd = Arc::new(AsyncFd::new(RawFdFile(owned))?);
        let (os_to_tun_tx, os_to_tun_rx) = mpsc::channel::<Bytes>(2048);
        let (tun_to_os_tx, mut tun_to_os_rx) = mpsc::channel::<Bytes>(2048);

        let reader_fd = async_fd.clone();
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; IPV6_TUN_MTU + 64];
            loop {
                let Ok(mut guard) = reader_fd.readable().await else {
                    break;
                };
                match guard.try_io(|inner| (&*inner.get_ref()).read(&mut buf)) {
                    Ok(Ok(n)) => {
                        if n < 40 || (buf[0] >> 4) != 6 {
                            continue;
                        }
                        if os_to_tun_tx
                            .send(Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_would_block) => continue,
                }
            }
        });

        let writer_fd = async_fd.clone();
        let writer_task = tokio::spawn(async move {
            while let Some(pkt) = tun_to_os_rx.recv().await {
                loop {
                    let Ok(mut guard) = writer_fd.writable().await else {
                        return;
                    };
                    match guard.try_io(|inner| (&*inner.get_ref()).write(&pkt)) {
                        Ok(Ok(_)) => break,
                        Ok(Err(_)) => return,
                        Err(_would_block) => continue,
                    }
                }
            }
        });

        struct LinuxTunDropGuard {
            _fd: Arc<AsyncFd<RawFdFile>>,
            reader: tokio::task::JoinHandle<()>,
            writer: tokio::task::JoinHandle<()>,
        }

        impl Drop for LinuxTunDropGuard {
            fn drop(&mut self) {
                self.reader.abort();
                self.writer.abort();
            }
        }

        let guard = Arc::new(LinuxTunDropGuard {
            _fd: async_fd,
            reader: reader_task,
            writer: writer_task,
        });

        Ok(TunPacketChannel {
            interface_name: ifname,
            mtu: IPV6_TUN_MTU,
            tx_to_os: tun_to_os_tx,
            rx_from_os: os_to_tun_rx,
            _guard: Some(guard),
        })
    }
}

// ============================================================================
// Windows 动态加载 wintun.dll 纯IPv6实现 (零编译期静态库依赖)
// ============================================================================
#[cfg(windows)]
mod windows_impl {
    use std::{
        ffi::c_void,
        os::windows::process::CommandExt,
        path::PathBuf,
        process::Command,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    use anyhow::{Context, Result, anyhow, bail};
    use bytes::Bytes;
    use tokio::sync::mpsc;
    use windows_sys::Win32::{
        Foundation::{FreeLibrary, HANDLE, HMODULE},
        System::{
            LibraryLoader::{GetProcAddress, LoadLibraryW},
            Threading::WaitForSingleObject,
        },
        UI::Shell::IsUserAnAdmin,
    };

    use super::{IPV6_TUN_MTU, PrivilegeRequiredError, TunPacketChannel};
    use crate::{config::default_state_dir, ingress::ula_dns::UlaPlan};

    #[repr(C)]
    struct Guid {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;

    type FnCreateAdapter =
        unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> WintunAdapterHandle;
    type FnCloseAdapter = unsafe extern "system" fn(WintunAdapterHandle);
    type FnStartSession =
        unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle;
    type FnEndSession = unsafe extern "system" fn(WintunSessionHandle);
    type FnGetReadWaitEvent = unsafe extern "system" fn(WintunSessionHandle) -> HANDLE;
    type FnReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *mut u8;
    type FnReleaseReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);
    type FnAllocateSendPacket = unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8;
    type FnSendPacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);

    struct WintunApi {
        module: HMODULE,
        create_adapter: FnCreateAdapter,
        close_adapter: FnCloseAdapter,
        start_session: FnStartSession,
        end_session: FnEndSession,
        get_read_wait_event: FnGetReadWaitEvent,
        receive_packet: FnReceivePacket,
        release_receive_packet: FnReleaseReceivePacket,
        allocate_send_packet: FnAllocateSendPacket,
        send_packet: FnSendPacket,
    }

    unsafe impl Send for WintunApi {}
    unsafe impl Sync for WintunApi {}

    impl Drop for WintunApi {
        fn drop(&mut self) {
            if !self.module.is_null() {
                unsafe {
                    let _ = FreeLibrary(self.module);
                }
            }
        }
    }

    pub fn is_process_elevated() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn load_wintun_api() -> Result<Arc<WintunApi>> {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            candidates.push(dir.join("wintun.dll"));
        }
        candidates.push(default_state_dir().join("bin").join("wintun.dll"));
        candidates.push(PathBuf::from("wintun.dll"));

        let mut module: HMODULE = std::ptr::null_mut();
        for cand in &candidates {
            let wide = to_wide_nul(&cand.display().to_string());
            let h = unsafe { LoadLibraryW(wide.as_ptr()) };
            if !h.is_null() {
                module = h;
                break;
            }
        }
        if module.is_null() {
            bail!(
                "未找到wintun.dll，请将WireGuard官方签名wintun.dll(amd64)放入程序同目录或 ~/.xlink/bin/wintun.dll"
            );
        }

        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let p = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) }
                    .ok_or_else(|| anyhow!("wintun.dll缺少导出符号 {}", $name))?;
                unsafe { std::mem::transmute::<_, $ty>(p) }
            }};
        }

        Ok(Arc::new(WintunApi {
            module,
            create_adapter: sym!("WintunCreateAdapter", FnCreateAdapter),
            close_adapter: sym!("WintunCloseAdapter", FnCloseAdapter),
            start_session: sym!("WintunStartSession", FnStartSession),
            end_session: sym!("WintunEndSession", FnEndSession),
            get_read_wait_event: sym!("WintunGetReadWaitEvent", FnGetReadWaitEvent),
            receive_packet: sym!("WintunReceivePacket", FnReceivePacket),
            release_receive_packet: sym!("WintunReleaseReceivePacket", FnReleaseReceivePacket),
            allocate_send_packet: sym!("WintunAllocateSendPacket", FnAllocateSendPacket),
            send_packet: sym!("WintunSendPacket", FnSendPacket),
        }))
    }

    pub fn open_windows_ipv6_wintun(plan: &UlaPlan) -> Result<TunPacketChannel> {
        if !is_process_elevated() {
            return Err(anyhow!(PrivilegeRequiredError(
                "创建Windows虚拟网卡与同步hosts需要管理员(UAC)权限".to_string()
            )));
        }

        let api = load_wintun_api()?;
        let adapter_name = "Xlink";
        let name_w = to_wide_nul(adapter_name);
        let tunnel_w = to_wide_nul("Xlink IPv6 Overlay");
        let fixed_guid = Guid {
            d1: 0x786c_696e,
            d2: 0x6b36,
            d3: 0x4fd0,
            d4: [0x9a, 0x11, 0x58, 0x6c, 0x69, 0x6e, 0x6b, 0x01],
        };

        let adapter = unsafe {
            (api.create_adapter)(name_w.as_ptr(), tunnel_w.as_ptr(), &fixed_guid)
        };
        if adapter.is_null() {
            bail!("WintunCreateAdapter创建Xlink虚拟网卡失败");
        }

        let session = unsafe { (api.start_session)(adapter, 0x40_0000) };
        if session.is_null() {
            unsafe { (api.close_adapter)(adapter) };
            bail!("WintunStartSession启动环形缓冲区失败");
        }

        //仅配置纯IPv6 ULA地址与1280 MTU，不绑定任何IPv4地址
        let addr_arg = format!("address={}/64", plan.local_ula);
        let iface_arg = format!("interface={adapter_name}");
        let st = Command::new("netsh.exe")
            .args([
                "interface",
                "ipv6",
                "set",
                "address",
                &iface_arg,
                &addr_arg,
                "store=active",
            ])
            .creation_flags(0x0800_0000)
            .status()
            .context("执行netsh配置Windows IPv6 ULA失败")?;
        if !st.success() {
            unsafe {
                (api.end_session)(session);
                (api.close_adapter)(adapter);
            }
            bail!("netsh配置Windows虚拟网卡IPv6 ULA地址失败");
        }

        let _ = Command::new("netsh.exe")
            .args([
                "interface",
                "ipv6",
                "set",
                "subinterface",
                adapter_name,
                &format!("mtu={IPV6_TUN_MTU}"),
                "store=active",
            ])
            .creation_flags(0x0800_0000)
            .status();

        let _ = Command::new("netsh.exe")
            .args([
                "interface",
                "ipv6",
                "add",
                "route",
                &format!("prefix={}", plan.umbrella_cidr),
                &format!("interface={adapter_name}"),
                "store=active",
            ])
            .creation_flags(0x0800_0000)
            .status();
        for extra in &plan.extra_route_cidrs {
            let _ = Command::new("netsh.exe")
                .args([
                    "interface",
                    "ipv6",
                    "add",
                    "route",
                    &format!("prefix={extra}"),
                    &format!("interface={adapter_name}"),
                    "store=active",
                ])
                .creation_flags(0x0800_0000)
                .status();
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let read_event = unsafe { (api.get_read_wait_event)(session) };

        let (os_to_tun_tx, os_to_tun_rx) = mpsc::channel::<Bytes>(2048);
        let (tun_to_os_tx, mut tun_to_os_rx) = mpsc::channel::<Bytes>(2048);

        let api_r = api.clone();
        let stop_r = stop_flag.clone();
        let session_addr = session as usize;
        let read_ev_addr = read_event as usize;
        std::thread::spawn(move || {
            let sess = session_addr as WintunSessionHandle;
            let read_ev = read_ev_addr as HANDLE;
            while !stop_r.load(Ordering::Relaxed) {
                let mut pkt_size: u32 = 0;
                let ptr = unsafe { (api_r.receive_packet)(sess, &mut pkt_size) };
                if !ptr.is_null() {
                    let slice = unsafe { std::slice::from_raw_parts(ptr, pkt_size as usize) };
                    let maybe_v6 = if slice.len() >= 40 && (slice[0] >> 4) == 6 {
                        Some(Bytes::copy_from_slice(slice))
                    } else {
                        None
                    };
                    unsafe { (api_r.release_receive_packet)(sess, ptr) };
                    if let Some(b) = maybe_v6
                        && os_to_tun_tx.blocking_send(b).is_err()
                    {
                        break;
                    }
                } else {
                    unsafe {
                        let _ = WaitForSingleObject(read_ev, 200);
                    }
                }
            }
        });

        let api_w = api.clone();
        let stop_w = stop_flag.clone();
        let session_w_addr = session as usize;
        std::thread::spawn(move || {
            let sess = session_w_addr as WintunSessionHandle;
            while let Some(pkt) = tun_to_os_rx.blocking_recv() {
                if stop_w.load(Ordering::Relaxed) {
                    break;
                }
                let ptr = unsafe { (api_w.allocate_send_packet)(sess, pkt.len() as u32) };
                if !ptr.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(pkt.as_ptr(), ptr, pkt.len());
                        (api_w.send_packet)(sess, ptr);
                    }
                }
            }
        });

        struct WinTunGuard {
            api: Arc<WintunApi>,
            adapter: usize,
            session: usize,
            stop_flag: Arc<AtomicBool>,
        }

        impl Drop for WinTunGuard {
            fn drop(&mut self) {
                self.stop_flag.store(true, Ordering::SeqCst);
                unsafe {
                    (self.api.end_session)(self.session as WintunSessionHandle);
                    (self.api.close_adapter)(self.adapter as WintunAdapterHandle);
                }
            }
        }

        let guard = Arc::new(WinTunGuard {
            api,
            adapter: adapter as usize,
            session: session as usize,
            stop_flag,
        });

        Ok(TunPacketChannel {
            interface_name: adapter_name.to_string(),
            mtu: IPV6_TUN_MTU,
            tx_to_os: tun_to_os_tx,
            rx_from_os: os_to_tun_rx,
            _guard: Some(guard),
        })
    }
}
