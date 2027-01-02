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
- **连续曲率圆角（Squircle）**：所有非零圆角统一引用`crates/xlink-gui/ui/styles.css`中`:root`定义的共享令牌（`--radius-card: 12px`、`--radius-control: 8px`、`--radius-mark: 7px`、`--radius-chip: 6px`、`--radius-mini: 5px`、`--radius-pill: 999px`），禁止硬编码像素半径；在`@supports (corner-shape: squircle)`中无条件为`*, *::before, *::after`启用`corner-shape: squircle`，仅状态胶囊、计数徽标、进度条与圆形锚点（`.status-pill`、`.count-pill`、`.progress-track`、`.progress-fill`、`.status-dot`、`.topo-port-dot`）显式回退`corner-shape: round`，贴边分栏（`.topbar`、`.underlay-seg`、`.topo-stage-bar`、`.topo-inspector-bar`、`.modal-header`、`.modal-footer`）保持零半径直角，并由`scripts/corner-policy.mjs`与`scripts/lint-ui.mjs`门禁自动校验核心组件默认圆角与令牌合规性。
- **严禁系统原生Tooltips（统一使用`XlinkTooltip`组件）**：前端HTML、SVG与JS代码严禁使用原生`title="..."`（含`:title`）、`el.title = ...`、`setAttribute("title", ...)`或SVG `<title>`触发系统原生提示框（仅豁免`<head><title>`、`<iframe>`无障碍标题与`document.title`）；所有悬浮说明必须统一使用`crates/xlink-gui/ui/components/tooltip.js`提供的`data-tooltip`声明式属性（支持`data-tooltip-pos`视口碰撞翻转、`data-tooltip-mono="1"`等宽地址、`data-tooltip-overflow="1"`截断态按需触发及点击/滚动/`Escape`即刻收起）或`XlinkTooltip.set(el, text, opts)`接口，并由`scripts/lint-ui.mjs`（`no-native-tooltip`规则）强制拦截。
- **严禁文字伪图标（统一使用`XlinkIcons` SVG矢量图标组件）**：前端严禁使用Unicode箭头、装饰符、几何字符或Emoji充当UI图标，严禁在按钮/芯片开头写纯文本`+`或在界面提示中写ASCII `->`/`<-`伪箭头，且除拓扑连线画布`#topo-svg-layer`外禁止散落手写`<svg>`；所有界面图标必须统一通过`crates/xlink-gui/ui/components/icons.js`（`16x16`光学网格、`vector-effect="non-scaling-stroke"`恒定`1.5px`线宽、`inline-flex`垂直中轴对齐偏差`<=0.5px`）以`data-icon="..."`或`iconSvg(...)`渲染，并由`scripts/lint-ui.mjs`（`no-text-icon`与`svg-icon-component`规则）强制校验。
- **严禁UI组件使用括号承载数据（统一结构化子组件）**：前端HTML与JS界面组件（标题、按钮、分段页签、状态胶囊、徽标、键值行、表单`<label>`/`<summary>`/`<option>`、`placeholder`及`data-tooltip`）严禁使用半角`(...)`或全角`（...）`拼接计数、PID/ID、网卡名、IP端口、文件体积、时间戳、参数约束或英文副标（仅豁免`<pre id="svc-output-code">`系统服务配置代码预览框）；所有附加数据必须按语义拆分为并排的独立子组件——计数使用`.count-pill`、技术标识与协议/网卡/体积使用`<code class="mini-chip mono-chip">`、表单约束与字段代号使用`<label>`右侧`.label-hint`/`.label-code`或控件下方`.field-feedback`、原生`<option>`纯文本使用`/`或`—`分隔，并由`scripts/paren-data-policy.mjs`与`scripts/lint-ui.mjs`（`no-paren-data`规则）强制拦截。

## 3. 交付前必做真机检验清单（缺一不可）
每次完成功能开发或Bug修复后，汇报前必须依次执行并通过以下检验：
1. **前端四合一UI Lint（图标/自定义Tooltip/禁止括号承载数据/连续曲率圆角）、标点禁令与自动化测试**：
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
   - 必须确认顶部胶囊显示`已接管后台服务`（配独立`PID ...`等宽芯片）或`内嵌引擎运行中`、无`#error-banner`报错横幅、拓扑SVG连线正常贴合锚点、所有卡片标题与地址端口无异常折行或裁切且零圆括号承载数据；如发现任何视觉或状态异常，当轮修复复验通过后方可交付。

## 4. 本机双端打包与发版规范（严禁使用GitHub Actions）
- **全面本机打包，禁用云端CI/CD流水线**：本项目后续所有版本均在本机macOS上直接完成macOS（`aarch64-apple-darwin`、`x86_64-apple-darwin`）与Windows（`x86_64-pc-windows-gnu` + `mingw-w64` + `makensis`）双端编译与安装包生成；严禁在仓库中新增或恢复`.github/workflows`任何GitHub Actions构建流水线。
- **标准本机打包与GitHub Release发版步骤**：
  1. 同步递增`Cargo.toml`、`crates/xlink-gui/tauri.conf.json`、`crates/xlink-gui/ui/index.html`、`crates/xlink-gui/ui/app.js`中的版本号；
  2. 执行`bash scripts/package-local.sh`：自动完成全仓隐私脱敏扫描、前端四合一UI门禁、Rust全工作区测试，并在`dist/`目录直出`Xlink_<ver>_aarch64.dmg`、`xlink-macos-arm64.tar.gz`、`Xlink_<ver>_x64.dmg`、`xlink-macos-x64.tar.gz`、`Xlink_<ver>_x64-setup.exe`、`xlink-windows-x64-portable.zip`（含`xlink-gui.exe`、`xlink.exe`、`wintun.dll`与`WebView2Loader.dll`以确保Windows在线热更新完整可用）以及经自检通过的`SHA256SUMS.txt`；
  3. 提交代码、打标签`v<ver>`并推送至远端仓库后，直接通过`gh release create v<ver> dist/*`将本机产出的双端安装包与`SHA256SUMS.txt`上传发布至GitHub Releases。
