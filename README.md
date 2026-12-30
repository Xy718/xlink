# `xlink`

跨Windows、macOS、Linux的通用无中心免驱动高性能P2P组网系统，基于Rust与`iroh` QUIC(Google BBRv3)构建，同时提供命令行守护进程(`xlink`)与Tauri 2.0双模式托盘桌面端(`Xlink`)。

## 核心架构特性

1. **三端对等免驱动**：纯用户态运行，不安装系统虚拟网卡驱动、不弹管理员UAC、无需macOS Network Extension签名。
2. **宿主机VPN与代理双向零冲突**：
   - 正向零触碰：不创建TUN网卡、不修改系统路由表、不修改系统DNS。
   - 反向物理直绑：自动识别并跳过`utun`、`wintun`、`Clash`、`Mihomo`、`Surge`、`Sing-box`及`198.18.0.0/15` Fake-IP网段，将外部P2P UDP Socket直接硬件绑定至真实物理网卡(macOS `IP_BOUND_IF`、Windows `IP_UNICAST_IF`、Linux物理源IP)，内置纯净直连DNS与多节点STUN NAT判定，并支持切网漫游监控。
3. **无中心多源寻址与双向并发打洞**：基于Ed25519公钥身份，结合BitTorrent Mainline DHT、Pkarr HTTPS 443离线签名解析、原生全局IPv6及后台双向NAT保活打洞实现零服务器直连；双端严格对称型NAT4且无IPv6场景可一键切换公共中继或自定义中继兜底。
4. **高带宽低抖动传输底座**：启用Google BBRv3拥塞控制、128MiB连接窗口、三档QUIC流优先级调度(`Interactive`、`Normal`、`Bulk`)，以及RFC 9221不可靠数据报配合256槽位O(1)环形微帧分片重组器。
5. **Tauri 2.0双模式桌面端与交互式Overlay拓扑工作台**：
   - **首屏Overlay网络拓扑图**：直观呈现本机已加入的所有`Overlay网络组`(`[networks.<id>]`)、每组独立的RFC 4193 IPv6 ULA `/64`子网与DNS域(`*.<network>.xlink`)、本机端点与组内全部对等节点(含已配置节点、入站连接节点及通过`MeshSync`协议自动发现的同组传递成员)，支持在拓扑页直接创建网络组、导出/导入`xlknet1:`组网邀请码、一键纳管同组发现节点与编辑对等节点。
   - **自动接管模式**：启动桌面端时自动探测本机是否已运行开机系统服务(如macOS `LaunchDaemon`或Windows无弹窗最高权限开机计划任务`XlinkDaemon`)；若已运行则通过本地鉴权IPC无缝接管，支持在界面直接热重载配置、测速与自检，关闭窗口退驻系统托盘，退出面板时不影响后台服务持续在线。
   - **内嵌引擎模式**：未安装系统服务时，双击桌面端即在进程内直接启动`xlink-core`引擎并同步暴露本地IPC控制端口，终端执行`xlink status`同样可实时联查。
6. **多Overlay网络组隔离与零IPv4冲突的`*.xlink`系统原生域名直通**：
   - 支持在同一节点上划分多个`Overlay网络组`，每个网络组拥有独立的`/64` RFC 4193 ULA子网、独立DNS子域(`<alias>.<network>.xlink`与`<alias>.xlink`)及可选的组级预共享密钥(`PSK`)。
   - 可按需在设置页一键开启`*.xlink`系统原生域名直通(或启动时传入`xlink up --native-dns`)：全系统任意软件无需设置代理或端口转发，直接访问`office-mac.xlink`、`office-mac.corp-rd.xlink`、`http://office-mac.xlink:8080`、`ssh user@office-mac.xlink`、`ping6 office-mac.xlink`即可直达远端节点上的IPv4/IPv6服务。
   - **与云厂商OpenVPN及TUN代理物理隔离**：虚拟网卡仅挂载基于节点公钥派生的RFC 4193私有IPv6前缀(`fd00::/8`)，**不分配任何IPv4地址、不添加任何IPv4路由、不抢53端口**(macOS采用`/etc/resolver/xlink`指向`127.0.0.1:19853`，三端同步受控`hosts`标记块并在关闭或退出时自动无痕清理)，与`10.0.0.0/8`、`172.16.0.0/12`云VPC OpenVPN及`198.18.0.0/15` Fake-IP代理完全互不干扰。
7. **内置在线热更新与历史版本切换**：
   - 桌面端与守护进程内置自动更新器(启动后后台静默检查，每2小时定期巡检)，默认直接通过GitHub公开源免配置匿名获取更新，在共享出口IP触发REST API限流时自动无感回退网页源，并复用纯净直连DNS免疫Fake-IP劫持。
   - 同时兼容企业自建GitHub私有分支仓库：当更新源指向私有库时，按需支持读取本机`gh` CLI登录态、面板内设备码浏览器授权，或配置只读Personal Access Token。
   - 下载完成后强制校验`SHA256SUMS.txt`(或Release Asset SHA-256摘要)，支持跨版本增量Release Notes预览、指定历史版本回退、macOS `.app`整包原子替换及Windows `.exe`防杀软锁死原子切换，替换后自动重启后台服务与桌面端。

---

## 在线自动更新与命令行版本管理

- **桌面端一键更新**：点击主界面左上角版本号徽章(发现新版本时自动高亮显示`↑`)或托盘菜单**检查版本更新**，选择目标版本后点击**立即更新**即可自动完成下载、SHA-256校验、原子替换与服务重启。
- **命令行检查与无人值守升级**：
  ```bash
  #查看当前版本与后台自动更新缓存状态
  xlink update status

  #立即向GitHub Releases检查新版本(可选传入--token保存私有库只读令牌)
  xlink update check

  #一键下载校验并原地升级至最新正式版(或通过--version指定目标版本)
  xlink update apply
  ```

---

## 编译与获取安装包

### GitHub Actions自动构建产物

推送到GitHub仓库后，[build.yml](.github/workflows/build.yml)会自动运行单元与混合负载压测，并在Actions页面产出多端构建包：
- `xlink-windows-x64`：包含标准图形化Windows安装程序(`Xlink_<版本>_x64-setup.exe`与`.msi`，已内置`xlink-gui.exe`、`xlink.exe`与官方签名`wintun.dll`，默认安装至用户目录`%LOCALAPPDATA%\Xlink`以支持免UAC应用内在线热更新，卸载时自动清理`XlinkDaemon`计划任务)及免安装便携包(`xlink-windows-x64-portable.zip`)。
- `xlink-macos-arm64` / `xlink-macos-x64`：包含`Xlink.dmg`与`xlink-macos-*.tar.gz`(`Xlink.app`已内置`xlink` CLI守护二进制)。
- `xlink-linux-x64`：包含`.deb`包与`xlink-linux-x64.tar.gz`。

打标签推送(如`git tag v0.1.0 && git push origin v0.1.0`)将自动发布到仓库私有Release页面。

### 本地编译

```bash
#编译CLI守护进程与Tauri桌面端
cargo build --release -p xlink-cli -p xlink-gui
```

---

## 跨网真机联调与排障流程(macOS无人值守端 + Windows客户端)

### 第一步：部署公司macOS端(无人值守开机入网 + 桌面端接管)

1. 从Actions下载`xlink-macos-arm64`(或`x64`)产物，将`Xlink.app`拖入`/Applications`。
2. 打开`Xlink.app`：
   - 进入**服务与设置 -> 网络与安全策略**，设置本机节点名称为`office-mac`，生成或填写共享鉴权密钥`Token`，点击**保存并热重载**。
   - 回到**总览**，点击右上角**复制本机凭证**(获取`xlk1:...`连接凭证或节点公钥`NodeId`)。
3. 若需断电重启后在未登录桌面状态下自动上线：
   - 进入**服务与设置 -> 开机后台服务部署**，复制界面已自动填好真实路径的`macOS LaunchDaemon`配置，写入`/Library/LaunchDaemons/com.xlink.daemon.plist`：
   ```bash
   sudo pmset -a sleep 0 disksleep 0 autorestart 1
   #先在Xlink桌面端点击“停止引擎”释放19820端口，再拉起系统级守护服务
   sudo chown root:wheel /Library/LaunchDaemons/com.xlink.daemon.plist
   sudo launchctl bootstrap system /Library/LaunchDaemons/com.xlink.daemon.plist
   ```
   - 随后在`Xlink.app`点击顶部**接管后台服务**，状态胶囊显示`已接管后台服务(PID ...)`即表示开机守护与桌面控制面板已打通。

### 第二步：安装家里Windows端并加入Overlay网络组

1. **安装运行**：从GitHub Releases下载`Xlink_<版本>_x64-setup.exe`双击完成安装(自动部署`xlink-gui.exe`、`xlink.exe`与官方签名`wintun.dll`，并创建开始菜单及桌面快捷方式；若偏好绿色版也可直接解压`xlink-windows-x64-portable.zip`到固定目录运行)。
2. **首次弹出Windows Defender防火墙提示时，务必同时勾选“专用网络”与“公用网络”并允许访问**，确保UDP打洞端口收发畅通。
3. 如需开启`*.xlink`全系统原生域名直通，在**服务与设置**点击**授权启用直通**(仅首次弹出一次UAC注册开机最高权限后台任务`XlinkDaemon`，此后开机与双击打开面板均零UAC、零黑框静默接管)。
4. 在首屏**Overlay拓扑**页：
   - **方式A(推荐，一键凭邀请码入组)**：在macOS端拓扑画布顶部点击**导出组邀请码**复制`xlknet1:...`凭证，在Windows端左侧栏点击**凭邀请码入组**并粘贴，即可一次性同步Overlay网络组配置、ULA子网、组PSK密钥与引导对等节点。
   - **方式B(手动添加对等节点)**：在拓扑画布点击**+ 添加对等节点**，填入别名`office-mac`并粘贴macOS端的`xlk1:`凭证保存。
   - 连入同一Overlay网络组后，节点间会自动通过`MeshSync`协议同步真实节点名称与组内成员列表；在拓扑图中点击发现的同组节点即可一键纳管建立P2P直连。
5. 开启原生直通后可直接`ssh user@office-mac.xlink`或浏览器访问`http://office-mac.xlink:端口`；未开启原生直通时，也可在**节点与转发**配置本地端口转发规则，或将应用SOCKS5/HTTP代理指向`127.0.0.1:1080`访问`office-mac.xlink`。

### 第三步：真机跨网不通时的一键排障定位

打开桌面端**网络诊断**页签(或终端执行`xlink doctor`)：

1. 点击**连通性自检**：
   - 检查**物理网卡与代理隔离**：确认已绑定真实联网网卡(如`en0`、`Ethernet`、`Wi-Fi`)且已跳过本机开启的`utun`、`wintun`、`Mihomo`等虚拟网卡。
   - 检查**NAT穿透与公网可达性**：
     - 若一端或双端显示`对称型NAT4`且无全局IPv6，纯零服务器UDP端口预测易受企业级防火墙随机端口策略阻断，直接点击自检建议右侧的**一键启用公共中继辅助**(切换为`public`或填入自定义Relay)，完成信令打洞与加密转发兜底。
   - 检查**节点探测**：
     - 报`QUIC握手超时`：核查对端是否在线、Windows防火墙是否拦截了`xlink-gui.exe`/`xlink.exe`的UDP入站，或尝试开启公共中继辅助。
     - 报`底层QUIC已连通，但应用层鉴权失败`：两端`Token`不一致，或被访问端开启了`allow_peers`白名单但未包含本机`NodeId`。
2. 连通后点击**带宽与抖动压测**(或终端`xlink bench office-mac --udp-mbps 100`)，实测当前跨网链路的BBRv3可靠吞吐、1316B实时UDP到达码率、丢包率与毫秒级抖动。
3. 若遇到复杂企业网策略，点击**复制排障快照**(或执行`xlink snapshot`)，系统会自动对`Token`脱敏并导出双端网卡、NAT观测样本与最近连接事件JSON，便于直接对比定位。
