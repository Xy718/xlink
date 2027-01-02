import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { lintUiDirectory } from "./lint-ui.mjs";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const realUiDir = path.join(repoRoot, "crates/xlink-gui/ui");

function withTempUiFixture(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xlink-ui-lint-test-"));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const full = path.join(dir, relPath);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, "utf8");
    }
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("真实crates/xlink-gui/ui目录必须100%通过四合一UI Lint(图标/自定义Tooltip/禁止括号承载数据/连续曲率圆角)", () => {
  const res = lintUiDirectory(realUiDir);
  assert.ok(res.filesChecked >= 5, "应扫描HTML/CSS/JS与icons/tooltip组件文件");
  assert.deepEqual(res.violations, []);
});

test("HTML原生title/:title属性与SVG<title>必须触发no-native-tooltip失败，iframe与head<title>放行", () => {
  withTempUiFixture(
    {
      "index.html": `<!doctype html>
<html>
<head><title>Xlink</title></head>
<body>
  <iframe title="允许的无障碍框架标题" src="about:blank"></iframe>
  <button type="button" title="系统原生提示">按钮</button>
  <span :title="dynamicTip">动态原生提示</span>
  <svg id="topo-svg-layer" viewBox="0 0 10 10"><title>SVG原生提示</title></svg>
</body>
</html>`,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false });
      const rules = res.violations.filter((v) => v.rule === "no-native-tooltip");
      assert.equal(rules.length, 3);
      assert.equal(rules[0].line, 6);
      assert.equal(rules[1].line, 7);
      assert.equal(rules[2].line, 8);
    }
  );
});

test("JS中el.title赋值、setAttribute('title')、createElement('title')及模板title=必须被拦截，document.title放行", () => {
  withTempUiFixture(
    {
      "bad.js": `
const obj = { title: "业务对象同名字段读取允许" };
console.log(obj.title);
document.title = "Xlink控制台";
const btn = document.createElement("button");
btn.title = "违规1";
btn.setAttribute("title", "违规2");
const svgTitle = document.createElementNS("http://www.w3.org/2000/svg", "title");
const html = \`<span class="chip" title="\${obj.title}">违规4</span>\`;
`,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false });
      const rules = res.violations.filter((v) => v.rule === "no-native-tooltip");
      assert.equal(rules.length, 4, `期望检出4处违规，实际: ${JSON.stringify(rules)}`);
    }
  );
});

test("Unicode箭头/符号字符(↗ ↑ ↓ → ● ✕)及按钮前缀+/ASCII ->伪图标必须触发no-text-icon失败", () => {
  withTempUiFixture(
    {
      "index.html": `<!doctype html>
<html>
<head><title>Xlink</title></head>
<body>
  <button type="button">Xy718/xlink \u2197</button>
  <button type="button">+ 创建网络组</button>
  <span>本地 1080 -> 远端 22</span>
</body>
</html>`,
      "app.js": `
const rate = "\u2191 12.0 \u2193 34.5 Mbps";
const btnHtml = \`<button class="btn">+加节点</button>\`;
const flow = "127.0.0.1:2222 -> 127.0.0.1:22";
`,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false });
      const textIconViolations = res.violations.filter((v) => v.rule === "no-text-icon");
      assert.equal(
        textIconViolations.length,
        7,
        `期望检出7处文字伪图标违规，实际: ${JSON.stringify(textIconViolations)}`
      );
    }
  );
});

test("散落手写<svg>与未注册的XlinkIcons图标名必须触发svg-icon-component失败", () => {
  withTempUiFixture(
    {
      "components/icons.js": fs.readFileSync(
        path.join(realUiDir, "components/icons.js"),
        "utf8"
      ),
      "index.html": `<!doctype html>
<html>
<head><title>Xlink</title></head>
<body>
  <span data-icon="non-existent-icon"></span>
  <svg viewBox="0 0 24 24"><path d="M0 0L10 10"/></svg>
</body>
</html>`,
      "app.js": `
const a = iconSvg("unknown-arrow", "xs");
const b = \`<svg class="ad-hoc"><path d="M1 1"/></svg>\`;
`,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false });
      const iconViolations = res.violations.filter((v) => v.rule === "svg-icon-component");
      assert.equal(
        iconViolations.length,
        4,
        `期望检出4处图标组件化违规，实际: ${JSON.stringify(iconViolations)}`
      );
    }
  );
});

test("硬编码圆角、缺失全局::before/::after squircle、真圆缺失corner-shape:round及内联硬编码圆角必须触发continuous-corners失败", () => {
  withTempUiFixture(
    {
      "styles.css": `
:root {
  --radius-control: 8px;
  --radius-pill: 999px;
}
.btn { border-radius: 10px; }
.card { border-radius: var(--radius-pill); }
.status-dot { border-radius: 50%; }
@supports (corner-shape: squircle) {
  * { corner-shape: squircle; }
}
`,
      "index.html": `<!doctype html>
<html>
<head><title>Xlink</title></head>
<body><div style="border-radius: 6px">硬编码内联圆角</div></body>
</html>`,
      "app.js": `
el.style.borderRadius = "12px";
`,
    },
    (dir) => {
      const res = lintUiDirectory(dir, {
        checkSyntax: false,
        requireComponentInventory: false,
      });
      const cornerIssues = res.violations.filter((v) => v.rule === "continuous-corners");
      assert.ok(
        cornerIssues.some((v) => v.message.includes("10px")),
        "应拦截CSS硬编码10px圆角"
      );
      assert.ok(
        cornerIssues.some((v) => v.message.includes("--radius-pill")),
        "应拦截普通卡片借用真圆/胶囊令牌"
      );
      assert.ok(
        cornerIssues.some((v) => v.message.includes(".status-dot")),
        "应拦截.status-dot缺失corner-shape: round"
      );
      assert.ok(
        cornerIssues.some((v) => v.message.includes("::before, ::after")),
        "应拦截全局squircle漏掉伪元素"
      );
      assert.ok(
        cornerIssues.some((v) => v.file.endsWith("index.html")),
        "应拦截HTML内联style硬编码圆角"
      );
      assert.ok(
        cornerIssues.some((v) => v.file.endsWith("app.js")),
        "应拦截JS动态style.borderRadius硬编码圆角"
      );
    }
  );
});

test("删除真实styles.css中任一核心圆角组件的默认border-radius必须触发continuous-corners失败(红绿破坏性校验)", () => {
  const realCss = fs.readFileSync(path.join(realUiDir, "styles.css"), "utf8");
  //删除.ui-tooltip的默认圆角选择器，同时保留其余所有正常控件作为对照
  const brokenCss = realCss.replace(/^\s*\.ui-tooltip,\s*$/m, "");
  assert.notEqual(brokenCss, realCss, "应成功在副本中移除.ui-tooltip默认圆角");

  withTempUiFixture(
    {
      "styles.css": brokenCss,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false });
      const missingUiTooltip = res.violations.find(
        (v) => v.rule === "continuous-corners" && v.message.includes(".ui-tooltip")
      );
      assert.ok(
        missingUiTooltip,
        `删除.ui-tooltip默认圆角后必须精确报出.ui-tooltip缺失，实际: ${JSON.stringify(res.violations)}`
      );
    }
  );
});

test("HTML可见文本、表单label、按钮与placeholder中的半角()及全角（）承载数据必须触发no-paren-data失败，pre代码块与CSS var()放行", () => {
  withTempUiFixture(
    {
      "index.html": `<!doctype html>
<html>
<head><title>Xlink</title></head>
<body>
  <button type="button" style="color: var(--text-main)">连接 (51)</button>
  <span class="status-pill">已接管后台服务（PID 14819）</span>
  <label for="p">UDP监听端口(0为随机)</label>
  <input id="p" placeholder="默认19820(留空随机)" />
  <pre id="svc-output-code">ExecStart=/usr/bin/xlink (systemd raw preview)</pre>
</body>
</html>`,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false });
      const parenIssues = res.violations.filter((v) => v.rule === "no-paren-data");
      assert.equal(
        parenIssues.length,
        4,
        `期望检出4处HTML括号承载数据违规，实际: ${JSON.stringify(parenIssues)}`
      );
      assert.deepEqual(
        parenIssues.map((v) => v.line),
        [5, 6, 7, 8]
      );
    }
  );
});

test("JS跨${}插值模板字符串、option括号副标与DOM文本写入必须触发no-paren-data失败，SVG translate与CSS选择器放行", () => {
  withTempUiFixture(
    {
      "app.js": `
const el = document.querySelector(":not(.hidden)");
const mq = window.matchMedia("(prefers-color-scheme: dark)");
el.style.transform = "translate(12px, 24px)";
const svg = \`<g transform="translate(\${mx}, \${my})"><text style="fill:var(--ok-text)">QUIC v4</text></g>\`;

badge.textContent = \`已接管后台服务(PID \${daemonPid})\`;
const opt = \`<option value="\${id}">\${name} (\${id})</option>\`;
const countText = \`已选节点（\${selected.length}）\`;
const natMap = { cone: "锥型NAT(易直连)" };
`,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false });
      const parenIssues = res.violations.filter((v) => v.rule === "no-paren-data");
      assert.equal(
        parenIssues.length,
        4,
        `期望检出4处JS括号承载数据违规，实际: ${JSON.stringify(parenIssues)}`
      );
      assert.deepEqual(
        parenIssues.map((v) => v.line),
        [7, 8, 9, 10]
      );
    }
  );
});

test("向真实app.js回退注入括号承载数据必须触发no-paren-data失败(红绿破坏性校验)", () => {
  const realJs = fs.readFileSync(path.join(realUiDir, "app.js"), "utf8");
  const brokenJs = realJs.replace(
    'badge.textContent = "已接管后台服务";',
    'badge.textContent = `已接管后台服务(PID ${appState.daemonPid})`;'
  );
  assert.notEqual(brokenJs, realJs, "应成功在副本中注入括号承载数据反例");

  withTempUiFixture(
    {
      "app.js": brokenJs,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false, requireComponentInventory: false });
      const hit = res.violations.find((v) => v.rule === "no-paren-data");
      assert.ok(
        hit,
        `回退注入已接管后台服务(PID ...)后必须触发no-paren-data拦截，实际: ${JSON.stringify(res.violations)}`
      );
    }
  );
});

test("UI安全门禁必须拦截回退注入的开放无密钥状态文案", () => {
  withTempUiFixture(
    {
      "app.js": `const badge = "开放无密钥";\n`,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false });
      const hit = res.violations.find((v) => v.rule === "no-open-keyless");
      assert.ok(hit, "应检出no-open-keyless违规");
    }
  );
});

test("Tauri桌面窗口配置必须启用acceptFirstMouse避免macOS失焦首击被吞", () => {
  const confPath = path.join(repoRoot, "crates/xlink-gui/tauri.conf.json");
  const conf = JSON.parse(fs.readFileSync(confPath, "utf8"));
  const windows = conf?.app?.windows || [];
  assert.ok(windows.length > 0, "tauri.conf.json至少定义一个主窗口");
  for (const win of windows) {
    assert.equal(
      win.acceptFirstMouse,
      true,
      `窗口 ${win.label} 必须开启 acceptFirstMouse: true`
    );
  }
});

test("版本更新弹窗点击检查与立即更新必须零延迟反馈、单次点击直达且空闲零DOM重绘", async () => {
  const htmlRaw = fs.readFileSync(path.join(realUiDir, "index.html"), "utf8");
  const appJsRaw = fs.readFileSync(path.join(realUiDir, "app.js"), "utf8");

  //轻量级DOM桩:从真实index.html提取所有id元素，驱动真实app.js交互逻辑
  const elements = new Map();
  const makeClassList = (el) => {
    const set = new Set();
    const sync = () => {
      el._className = [...set].join(" ");
    };
    return {
      _setFromString(str) {
        set.clear();
        String(str || "")
          .split(/\s+/)
          .filter(Boolean)
          .forEach((c) => set.add(c));
        sync();
      },
      add(...cls) {
        cls.filter(Boolean).forEach((c) => set.add(c));
        sync();
      },
      remove(...cls) {
        cls.forEach((c) => set.delete(c));
        sync();
      },
      toggle(c, force) {
        const next = force === undefined ? !set.has(c) : Boolean(force);
        if (next) set.add(c);
        else set.delete(c);
        sync();
        return next;
      },
      contains(c) {
        return set.has(c);
      },
    };
  };

  function createStubEl(id = "", tag = "div", initialClass = "") {
    const listeners = new Map();
    const el = {
      id,
      tagName: tag.toUpperCase(),
      nodeType: 1,
      disabled: false,
      checked: false,
      open: false,
      value: "",
      type: "text",
      placeholder: "",
      textContent: "",
      style: {},
      dataset: {},
      options: [],
      children: [],
      _innerHTML: "",
      innerHTMLWrites: 0,
      _className: "",
      get className() {
        return this._className;
      },
      set className(v) {
        this.classList._setFromString(v);
      },
      get innerHTML() {
        return this._innerHTML;
      },
      set innerHTML(v) {
        this._innerHTML = String(v);
        this.innerHTMLWrites += 1;
        if (this.tagName === "SELECT") {
          const matches = [...this._innerHTML.matchAll(/<option value="([^"]*)">/g)];
          this.options = matches.map((m) => ({ value: m[1] }));
          if (!this.value && this.options[0]) {
            this.value = this.options[0].value;
          }
        } else {
          this.children = this._innerHTML.trim() ? [{ html: this._innerHTML }] : [];
        }
      },
      get childElementCount() {
        return this.children.length;
      },
      appendChild(child) {
        this.children.push(child);
        child.parentElement = this;
        return child;
      },
      remove() {
        if (this.parentElement) {
          this.parentElement.children = this.parentElement.children.filter((c) => c !== this);
        }
      },
      focus() {},
      select() {},
      setAttribute(k, v) {
        this[k] = v;
      },
      getAttribute(k) {
        return this[k] || null;
      },
      removeAttribute(k) {
        delete this[k];
      },
      hasAttribute(k) {
        return Object.prototype.hasOwnProperty.call(this, k);
      },
      addEventListener(evt, fn) {
        if (!listeners.has(evt)) listeners.set(evt, []);
        listeners.get(evt).push(fn);
      },
      dispatchEvent(evtObj) {
        const list = listeners.get(evtObj.type) || [];
        return list.map((fn) => fn(evtObj));
      },
      closest() {
        return null;
      },
      querySelectorAll() {
        return [];
      },
    };
    el.classList = makeClassList(el);
    el.classList._setFromString(initialClass);
    return el;
  }

  for (const m of htmlRaw.matchAll(/<([a-zA-Z0-9-]+)\b([^>]*)\bid="([^"]+)"([^>]*)>/g)) {
    const [, tag, before, id, after] = m;
    const attrs = `${before} ${after}`;
    const clsMatch = attrs.match(/\bclass="([^"]*)"/);
    elements.set(id, createStubEl(id, tag, clsMatch ? clsMatch[1] : ""));
  }

  const activeTimers = new Map();
  let nextTimerId = 1;
  const setTimeoutStub = (fn, ms) => {
    const id = nextTimerId++;
    activeTimers.set(id, { fn, ms });
    return id;
  };
  const clearTimeoutStub = (id) => {
    activeTimers.delete(id);
  };

  let pendingCheckResolve = null;
  let pendingApplyResolve = null;
  let currentStatusSnap = {
    state_seq: 10,
    pipeline_run_id: 0,
    current_version: "0.1.11",
    latest_version: "0.1.12",
    target_version: "",
    has_update: true,
    behind_count: 1,
    releases: [
      {
        version: "0.1.12",
        tag_name: "v0.1.12",
        relation: "newer",
        is_latest: true,
        published_at: "2027-01-01 11:01",
        release_url: "https://github.com/Xy718/xlink/releases/tag/v0.1.12",
        release_notes: "- 跨平台更新交互优化",
        asset_name: "xlink-macos-arm64.tar.gz",
        asset_size: 16043210,
      },
    ],
    repo: "Xy718/xlink",
    auth_source: "public",
    has_custom_token: false,
    gh_installed: false,
    gh_login_phase: "idle",
    gh_user_code: "",
    gh_verification_url: "",
    gh_login_error: "",
    phase: "idle",
    progress_pct: 0,
    downloaded_bytes: 0,
    total_bytes: 0,
    message: "",
    last_checked_at: "19:04:04",
    last_checked_unix: Math.floor(Date.now() / 1000),
    error: "",
  };

  const invokeCalls = [];
  const invokeStub = (cmd, args) => {
    invokeCalls.push({ cmd, args });
    if (cmd === "gui_bootstrap") {
      return Promise.resolve({
        version: "0.1.11",
        mode: "embedded",
        daemon_pid: 12345,
        config_path: "/tmp/xlink.toml",
        cli_binary_path: "/tmp/xlink",
        host_os: "macos",
        network_inventory: {
          physical_candidates: [],
          skipped_virtual_interfaces: [],
          detected_lan_subnets: [],
        },
        config: {
          node: { name: "macbook-pro", bind_port: 19820, relay_mode: "public" },
          security: { token: "0123456789abcdef0123456789abcdef01234567" },
          socks5: { listen: "127.0.0.1:1080" },
          update: { repo: "Xy718/xlink", auto_check: true },
          virtual_dns: { enabled: false, dns_listen: "127.0.0.1:19853" },
          networks: {},
          peers: {},
        },
        status: {
          version: "0.1.11",
          node_name: "dev-workstation",
          node_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          ticket: "xlk1:test",
          bound_addrs: ["192.168.10.50:19820"],
          physical_nic: { interface_name: "en0", ipv4: "192.168.10.50", skipped_virtual_interfaces: [] },
          nat_profile: { nat_kind: "cone_nat" },
          socks5_listen: "127.0.0.1:1080",
          virtual_dns: { enabled: false, active: false, peer_mappings: [] },
          active_forwards: [],
          overlay_networks: [],
          peers: [],
          recent_events: [],
        },
        update: structuredClone(currentStatusSnap),
        last_error: null,
      });
    }
    if (cmd === "gui_update_status") {
      return Promise.resolve(structuredClone(currentStatusSnap));
    }
    if (cmd === "gui_update_check") {
      return new Promise((resolve) => {
        pendingCheckResolve = resolve;
      });
    }
    if (cmd === "gui_update_apply") {
      return new Promise((resolve) => {
        pendingApplyResolve = resolve;
      });
    }
    if (cmd === "gui_render_service") {
      return Promise.resolve("#service");
    }
    return Promise.resolve(null);
  };

  const docListeners = new Map();
  const winListeners = new Map();
  const documentStub = {
    hidden: false,
    body: createStubEl("body", "body"),
    getElementById(id) {
      if (!elements.has(id)) {
        elements.set(id, createStubEl(id, "div"));
      }
      return elements.get(id);
    },
    createElement(tag) {
      return createStubEl("", tag);
    },
    querySelector() {
      return null;
    },
    querySelectorAll() {
      return [];
    },
    addEventListener(evt, fn) {
      docListeners.set(evt, fn);
    },
  };

  const windowStub = {
    __TAURI__: { core: { invoke: invokeStub }, event: { listen() {} } },
    XlinkTooltip: { set() {}, hide() {} },
    XlinkIcons: { svg: () => "" },
    document: documentStub,
    navigator: { clipboard: { writeText: () => Promise.resolve() } },
    ResizeObserver: class {
      observe() {}
      disconnect() {}
    },
    requestAnimationFrame: (fn) => fn(),
    setTimeout: setTimeoutStub,
    clearTimeout: clearTimeoutStub,
    structuredClone,
    addEventListener(evt, fn) {
      winListeners.set(evt, fn);
    },
  };

  const ctx = vm.createContext({
    ...windowStub,
    window: windowStub,
    document: documentStub,
    navigator: windowStub.navigator,
    Event: class {
      constructor(type) {
        this.type = type;
      }
    },
  });

  vm.runInContext(appJsRaw, ctx, { filename: "app.js" });
  await winListeners.get("DOMContentLoaded")();

  //打开更新弹窗(刚检查过未超60s):空闲态不得启动400ms高频轮询
  elements.get("btn-open-update").dispatchEvent({ type: "click" });
  await Promise.resolve();
  await Promise.resolve();
  const hasIdle400msTimer = [...activeTimers.values()].some((t) => t.ms === 400);
  assert.equal(hasIdle400msTimer, false, "弹窗空闲态不得启动400ms高频轮询");

  const selWritesBefore = elements.get("select-update-version").innerHTMLWrites;
  const notesWritesBefore = elements.get("upd-notes-list").innerHTMLWrites;

  //确认已彻底移除冗余的#upd-summary-sub副标题，且上次检查时间位于检查更新按钮左侧同行容器内
  assert.equal(
    htmlRaw.includes("upd-summary-sub"),
    false,
    "index.html中不得再保留冗余的#upd-summary-sub发现新版本副标题"
  );
  assert.match(
    htmlRaw,
    /<div class="update-check-actions">\s*<span id="upd-checked-chip"[^>]*><\/span>\s*<button[^>]*id="btn-check-update"/,
    "上次检查时间芯片必须紧邻在检查更新按钮左侧同行并排"
  );

  //1.点击检查更新:第0帧同步进入检查中...并禁用按钮，同时开启400ms轮询，而立即更新按钮保持可点击
  const checkBtn = elements.get("btn-check-update");
  const applyBtn = elements.get("btn-apply-update");
  const checkedChip = elements.get("upd-checked-chip");
  const toastBox = elements.get("toast-container");

  assert.equal(checkedChip.textContent, "上次检查 19:04:04");

  const checkClickRes = checkBtn.dispatchEvent({ type: "click" });
  assert.equal(checkBtn.disabled, true, "点击检查更新后按钮必须立即禁用防连点");
  assert.equal(checkBtn.textContent, "检查中...", "点击检查更新后按钮文案必须立即变为检查中...");
  assert.equal(
    applyBtn.disabled,
    false,
    "已有可用新版本时后台/手动检查不得锁死立即更新按钮"
  );
  assert.ok(
    [...activeTimers.values()].some((t) => t.ms === 400),
    "进入检查态后应按需启动400ms状态轮询"
  );

  const flushShortTimers = async () => {
    await new Promise((r) => setImmediate(r));
    for (const [tid, t] of [...activeTimers.entries()]) {
      if (t.ms <= 250) {
        activeTimers.delete(tid);
        t.fn();
      }
    }
    await new Promise((r) => setImmediate(r));
  };

  //释放220ms最短感知延迟定时器并完成检查响应:必须弹出完成Toast且恢复空闲零400ms轮询
  currentStatusSnap = {
    ...currentStatusSnap,
    state_seq: 11,
    last_checked_at: "19:36:10",
  };
  pendingCheckResolve(structuredClone(currentStatusSnap));
  await flushShortTimers();
  await checkClickRes[0];

  assert.equal(checkBtn.disabled, false);
  assert.equal(checkBtn.textContent, "检查更新");
  assert.equal(checkedChip.textContent, "上次检查 19:36:10");
  assert.ok(
    toastBox.children.some((c) => c.textContent.includes("检查完成，发现新版本v0.1.12")),
    "手动点击检查完成后必须弹出明确结果Toast"
  );
  assert.equal(
    elements.get("select-update-version").innerHTMLWrites,
    selWritesBefore,
    "版本列表未变时不得重复重写select.innerHTML"
  );
  assert.equal(
    elements.get("upd-notes-list").innerHTMLWrites,
    notesWritesBefore,
    "版本说明未变时不得重复重写notesList.innerHTML"
  );

  //2.模拟后台检查尚未返回时，用户单次点击立即更新:第1次点击必须立即进入启动态并展开进度条，且后台检查返回idle不得重置按钮
  checkBtn.dispatchEvent({ type: "click" });
  assert.ok(pendingCheckResolve, "检查请求在途");

  const applyClickPromise = applyBtn.dispatchEvent({ type: "click" })[0];
  assert.equal(applyBtn.disabled, true, "单次点击立即更新后必须立即锁定按钮");
  assert.equal(applyBtn.textContent, "正在启动更新...", "单次点击立即更新后必须立即反馈启动文案");
  assert.equal(
    elements.get("upd-progress-box").classList.contains("hidden"),
    false,
    "单次点击立即更新后必须立即展开进度条"
  );

  //后台在途检查先一步返回phase:idle时，严禁把正在启动的立即更新按钮刷回原状
  pendingCheckResolve(structuredClone(currentStatusSnap));
  await flushShortTimers();
  assert.equal(applyBtn.disabled, true, "在途检查返回idle不得覆盖正在启动的更新按钮");
  assert.equal(applyBtn.textContent, "正在启动更新...");

  //后端gui_update_apply返回downloading后无缝衔接下载进度
  pendingApplyResolve({
    ...structuredClone(currentStatusSnap),
    state_seq: 12,
    pipeline_run_id: 1,
    target_version: "0.1.12",
    phase: "downloading",
    progress_pct: 18,
    downloaded_bytes: 2880000,
    total_bytes: 16043210,
    message: "正在下载v0.1.12安装包...",
  });
  await applyClickPromise;
  assert.equal(applyBtn.disabled, true);
  assert.equal(applyBtn.textContent, "正在下载安装包...");
  assert.equal(elements.get("upd-progress-pct").textContent, "18%");
});

test("顶栏本地接入网关ULA待提权徽标必须为可点击按钮，单次点击直接拉起gui_elevate_native_daemon提权", () => {
  const html = fs.readFileSync(path.join(realUiDir, "index.html"), "utf8");
  assert.match(
    html,
    /<button[^>]+id="ov-vdns-badge"[^>]*class="[^"]*tag-action[^"]*"/,
    "#ov-vdns-badge必须渲染为交互式<button>控件"
  );
  const appJs = fs.readFileSync(path.join(realUiDir, "app.js"), "utf8");
  assert.match(
    appJs,
    /vdnsTopBadge\.addEventListener\("click",[\s\S]*?vd\?\.privilege_required[\s\S]*?triggerNativeUlaElevation\(\)/,
    "点击ULA待提权徽标时必须直接触发triggerNativeUlaElevation系统授权"
  );
});

test("版本更新弹窗严禁暴露无意义的GitHub CLI授权栏或gh_cli状态徽标", () => {
  const html = fs.readFileSync(path.join(realUiDir, "index.html"), "utf8");
  const appJs = fs.readFileSync(path.join(realUiDir, "app.js"), "utf8");
  assert.doesNotMatch(html, /GitHub CLI|upd-gh-cli-row|upd-gh-device-box/);
  assert.doesNotMatch(appJs, /GitHub CLI|upd-gh-cli-row|gh_cli/);
});

test("Windows打包配置与顶栏必须移除冗余系统原生标题栏并具备完整Tauri拖拽与窗口控制契约", () => {
  const winConfPath = path.resolve(realUiDir, "../tauri.windows.bundle.json");
  const baseConfPath = path.resolve(realUiDir, "../tauri.conf.json");
  const capPath = path.resolve(realUiDir, "../capabilities/default.json");

  const winConf = JSON.parse(fs.readFileSync(winConfPath, "utf8"));
  const baseConf = JSON.parse(fs.readFileSync(baseConfPath, "utf8"));
  const cap = JSON.parse(fs.readFileSync(capPath, "utf8"));

  const winMain = winConf?.app?.windows?.[0];
  const baseMain = baseConf?.app?.windows?.[0];
  assert.ok(winMain, "tauri.windows.bundle.json必须声明main窗口无边框覆盖配置");
  assert.equal(winMain.decorations, false, "Windows窗口必须禁用冗余系统原生蓝色标题栏");
  assert.equal(winMain.shadow, true, "Windows无边框窗口必须开启DWM原生阴影与Win11圆角");
  assert.equal(winMain.acceptFirstMouse, true);
  assert.equal(winMain.width, baseMain.width);
  assert.equal(winMain.height, baseMain.height);
  assert.equal(winMain.minWidth, baseMain.minWidth);
  assert.equal(winMain.minHeight, baseMain.minHeight);

  const perms = new Set(cap.permissions || []);
  for (const reqPerm of [
    "core:window:allow-start-dragging",
    "core:window:allow-minimize",
    "core:window:allow-maximize",
    "core:window:allow-unmaximize",
    "core:window:allow-toggle-maximize",
    "core:window:allow-close",
  ]) {
    assert.ok(perms.has(reqPerm), `capabilities/default.json缺少窗口控制权限: ${reqPerm}`);
  }

  const html = fs.readFileSync(path.join(realUiDir, "index.html"), "utf8");
  assert.match(
    html,
    /<header[^>]*class="topbar"[^>]*data-tauri-drag-region="deep"/,
    ".topbar必须声明data-tauri-drag-region=\"deep\"以支持空白区拖拽与双击最大化"
  );
  for (const btnId of ["btn-win-min", "btn-win-max", "btn-win-close"]) {
    assert.ok(html.includes(`id="${btnId}"`), `index.html必须包含窗口控制按钮#${btnId}`);
  }
});

test("去中心化群主签名账本UI必须包含治理模式切换、限时/定向通行证签发与联合群主任免踢人控件", () => {
  const html = fs.readFileSync(path.join(realUiDir, "index.html"), "utf8");
  const appJs = fs.readFileSync(path.join(realUiDir, "app.js"), "utf8");

  for (const id of [
    "net-gov-mode-group",
    "btn-upgrade-net-ledger",
    "modal-group-invite",
    "ginv-mode-tabs",
    "ginv-ttl-tabs",
    "input-ginv-peer",
    "output-ginv-code",
    "ginv-issued-list",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `index.html缺少群组治理控件#${id}`);
  }

  for (const cmd of [
    "gui_group_set_role",
    "gui_group_kick_member",
    "gui_group_revoke_grant",
    "gui_group_upgrade_ledger",
  ]) {
    assert.ok(appJs.includes(cmd), `app.js必须对接后端治理指令 ${cmd}`);
  }
});
