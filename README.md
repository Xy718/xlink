# `xlink`

跨 **Windows / macOS / Linux** 的通用、无中心、免驱动高性能 P2P 组网系统（基于 Rust + `iroh` QUIC BBRv3）。

## 核心特性

1. **三端对等全通（免驱动、免管理员权限）**：纯用户态单二进制 `xlink`，每个节点地位对等（均运行 `xlink up`），不装虚拟网卡驱动、不弹 UAC、无需 macOS Network Extension 付费签名。
2. **与本机 VPN / 代理软件双向零冲突**：
   - **正向零触碰**：不创建系统 TUN 网卡、不改系统路由表、不改系统 DNS、不读系统代理环境变量。
   - **反向防劫持**：自动跳过 `utun`、`wintun`、`Clash`、`Mihomo`、`Surge`、`Sing-box` 及 `198.18.0.0/15` Fake-IP 段，将外部 P2P UDP Socket 直接绑定到真实物理网卡（macOS `IP_BOUND_IF` / Windows `IP_UNICAST_IF` / Linux 物理源 IP），内置纯净直连 DNS 与双节点 STUN NAT 类型自诊断，并支持移动办公切网漫游感知。
3. **零公网服务器优先（中继仅做可选盲转兜底）**：基于 Ed25519 公钥身份 + BitTorrent Mainline DHT + Pkarr HTTPS 443 离线签名解析 + 原生 IPv6/STUN UDP 打洞，0 台自有公网服务器即可跨网自动寻址直连；极端双端对称 NAT4 网络可按需配置无状态加密中继。
4. **串流级高带宽低延迟底座**：
   - 启用 **Google BBRv3** 拥塞控制 + `32 MiB` 单流 / `128 MiB` 连接级流控窗口 + `8 MiB` 内核 UDP Socket 缓冲区。
   - **三档 QUIC 流优先级调度**（交互流 `Interactive` > 常规流 `Normal` > 批量流 `Bulk`），后台跑满大文件或高码率视频流时 SSH 终端依然毫秒级响应。
   - **RFC 9221 不可靠数据报 + 256 槽位 O(1) 环形微帧分片重组器**，任意包长 UDP 流（含 1316B 实时音视频流至 32KB 大报文）零队头阻塞、零跨包卡顿。
5. **通用无感接入**：
   - **混合透明网关（`--socks5 127.0.0.1:1080`）**：单端口同时支持 SOCKS5（`CONNECT` + `UDP ASSOCIATE`）与 HTTP `CONNECT` / 普通 HTTP 代理，原生支持 `<节点别名>.xlink` 语义化虚拟域名（如 `office-mac.xlink`）与远端内网子网路由，免改宿主机 `/etc/hosts`。
   - **正/反向原生端口映射（`-L` / `-R`）**：零代理握手开销承载 SMB、远程桌面、4K60 实时桌面串流与音视频推拉流。
   - **内置链路诊断与一键带宽/抖动自检**：内置 `xlink status`、`xlink ping`、`xlink bench`（无需额外部署 `iperf3`）。

---

## 快速上手

### 1. 编译

```bash
cargo build --release -p xlink-cli
# 产物位于: target/release/xlink (Windows 下为 target\release\xlink.exe)
```

### 2. 在公司 Mac mini 上启动对等守护进程

```bash
# 生成固定节点密钥并查看 NodeId
./target/release/xlink keygen

# 启动守护进程 (零公网服务器模式)
./target/release/xlink up --name office-mac --token "your-secret-token"
```

启动面板会直接打印出固定的 `NodeId` 与包含直连坐标的 `Quick Ticket (xlk1:...)`。

若需配置公司 Mac mini 断电重启未登录桌面即自动入网，可生成 `LaunchDaemon` 并关闭系统休眠：

```bash
sudo pmset -a sleep 0 disksleep 0 autorestart 1
./target/release/xlink service --platform macos --config /etc/xlink/xlink.toml
```

### 3. 在外网 Windows / macOS / Linux 电脑上连接使用

```bash
./target/release/xlink up \
  --name my-laptop \
  --token "your-secret-token" \
  --peer office-mac=<公司MacMini的NodeId或xlk1_Ticket> \
  --socks5 127.0.0.1:1080 \
  -L tcp:2222:127.0.0.1:22 \
  -L udp:9000:127.0.0.1:9000
```

连接后即可通过多种方式无缝访问：
- **免记端口虚拟域名访问**：
  - SSH 直连：`ssh -o ProxyCommand="nc -X 5 -x 127.0.0.1:1080 %h %p" user@office-mac.xlink`
  - 浏览器或 HTTP 请求：`curl -x socks5h://127.0.0.1:1080 http://office-mac.xlink:3000`
- **本地静态映射直连**：直接连 `127.0.0.1:2222` (SSH) 或向 `127.0.0.1:9000` 推拉高码率实时 UDP 流。

### 4. 实时链路状态与串流级带宽自检

```bash
# 查看物理网卡绑定、已绕过的虚拟 VPN 网卡、NAT 类型及 P2P 直连路径 (DIRECT_IPV6 / DIRECT_IPV4)
./target/release/xlink status

# 测试应用层真实往返延迟
./target/release/xlink ping office-mac

# 一键实测 BBRv3 可靠流极限吞吐 + 1316B 实时 UDP 流丢包率与抖动 (Jitter)
./target/release/xlink bench office-mac --duration 4 --udp-mbps 100
```
