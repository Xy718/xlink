import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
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
