# Xlink 项目协作与工程规范

## 1. 宿主机网络与架构红线
- **严禁干扰宿主机VPN与代理环境**：任何开发、测试与部署操作均不得修改或破坏宿主机现有的OpenVPN（如`utun5`，`10.0.0.0/8`、`172.16.0.0/12`路由）及代理虚拟网卡（如`utun99`、`198.18.0.0/15`）。`*.xlink`系统原生域名直通仅允许使用RFC 4193纯IPv6 ULA（`fd00::/8`）与独立本地Split-DNS端口（默认`127.0.0.1:19853`），禁止分配任何IPv4网段或下发IPv4路由。
- **双模式守护接管零竞态**：
  - 后台服务（macOS `LaunchDaemon`、Windows最高权限计划任务`XlinkDaemon`、Linux `systemd`）冷启动或重启时，会先绑定UDP监听端口（如`19820`），完成约2~3秒STUN探测后才写出`ipc.addr`。
  - 桌面端`xlink-gui`在遇到UDP端口已占用（`EADDRINUSE` / `os error 48` / `10048`）时必须轮询等待外部守护写出`ipc.addr`并自动接管，且在非用户主动停止的`Stopped`态轮询中一旦探测到后台服务上线即自动恢复`Attached`接管态，严禁向用户弹出裸露的底层英文端口占用报错横幅。
- **物理出口避让列表纯净性**：枚举`skipped_virtual_interfaces`时需排除纯链路本地`fe80::`与`xlink`自身创建的RFC 4193 ULA虚拟网卡（如`utun9`），仅展示真实被绕过的第三方VPN/代理TUN接口。
- **远端节点运维通道**：通过SSH升级或重启远端节点（如`office-mac`）的`xlink`守护服务时，必须走Underlay物理网络SSH主机名，禁止在承载该SSH会话自身的`*.xlink`隧道内执行服务重启以免会话挂死。

## 2. 界面视觉、圆角与文案准则
- **文案与代码注释风格**：全程禁用间隔号（U+00B7）；中文文案与注释去除中英、中数之间的盘古空格；新增或修改中文代码注释紧贴注释符不留空格（如`//备注`、`<!--顶栏-->`）。
- **专业术语与防截断排版**：使用准确简洁的标准网络工程术语（`Overlay网络组`、`本机端点`、`Underlay物理出口`、`对等节点`、`RFC 4193 ULA子网`、`预共享密钥PSK`、`端口转发`、`子网路由`）。窄列卡片头部保持单行不折行，拓扑节点卡片必须留足宽度确保IPv6 ULA地址与`:1080`/`:19820`等关键端口号完整显示不被`...`吞掉。
- **连续曲率圆角（Squircle）**：所有圆角容器与控件统一引用`crates/xlink-gui/ui/styles.css`中的`--radius-card`（`14px`）、`--radius-control`（`8px`）、`--radius-pill`（`999px`，仅限状态与计数胶囊），并在`@supports (corner-shape: squircle)`块中同步登记非胶囊圆角选择器。
- **严禁系统原生Tooltips（统一使用`XlinkTooltip`组件）**：前端HTML、SVG与JS代码严禁使用原生`title="..."`属性、`el.title = ...`、`setAttribute("title", ...)`或SVG `<title>`触发延迟且不可控的操作系统原生提示框；所有悬浮辅助说明必须统一使用`crates/xlink-gui/ui/components/tooltip.js`提供的`data-tooltip`声明式属性（支持`data-tooltip-pos`、`data-tooltip-mono="1"`、`data-tooltip-overflow="1"`）或`XlinkTooltip.set(el, text, opts)`接口，并由`scripts/lint-ui.mjs`门禁强制拦截。
- **严禁文字伪图标（统一使用`XlinkIcons` SVG矢量图标组件）**：前端严禁使用Unicode箭头、装饰符、几何字符或Emoji充当UI图标，也严禁在按钮/芯片开头写纯文本`+`或在界面提示中写ASCII `->`/`<-`伪箭头，且除拓扑连线层`#topo-svg-layer`外禁止散落手写`<svg>`；所有界面图标必须统一通过`crates/xlink-gui/ui/components/icons.js`（`16x16`光学网格、`vector-effect="non-scaling-stroke"`恒定`1.5px`线宽、Flex垂直居中）以`data-icon="..."`或`iconSvg(...)`渲染，并由`scripts/lint-ui.mjs`门禁强制校验。

## 3. 交付前必做真机检验清单（缺一不可）
每次完成功能开发或Bug修复后，汇报前必须依次执行并通过以下检验：
1. **前端UI Lint（含原生Tooltip禁令）、标点禁令与自动化测试**：
   ```bash
   node scripts/lint-ui.mjs
   node --test scripts/lint-ui.test.mjs
   ! grep -rnI $'\xc2\xb7' crates/ scripts/ README.md xlink.example.toml AGENTS.md
   cargo test --offline --workspace
   ```
2. **后台守护与跨网连通性实测**：
   - 更新本机`/Applications/Xlink.app`并重启守护服务后，执行`/Applications/Xlink.app/Contents/MacOS/xlink status`确认版本号、`Overlay Networks`、`MeshSync`对端名称识别及`DIRECT_IPV4`直连状态；
   - 若本机已开启原生直通，执行`ping6 -c 2 <peer>.xlink`验证`0%`丢包，并核查`netstat -rn -f inet`确认宿主机OpenVPN与代理路由未受影响。
3. **桌面端GUI真机视觉验收（`cua-driver`）**：
   - 启动或重开真实的`/Applications/Xlink.app`，调用`cua-driver`获取窗口可访问性树与真实窗口截图，并用`read_file`亲自查看截图：
   - 必须确认顶部胶囊显示`已接管后台服务(PID ...)`或`内嵌引擎运行中`、无`#error-banner`报错横幅、拓扑SVG连线正常贴合锚点、所有卡片标题与地址端口无异常折行或裁切；如发现任何视觉或状态异常，当轮修复复验通过后方可交付。
