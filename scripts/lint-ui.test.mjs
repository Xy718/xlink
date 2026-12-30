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

test("真实crates/xlink-gui/ui目录必须零原生tooltip、零文字伪图标且100%通过UI Lint", () => {
  const res = lintUiDirectory(realUiDir);
  assert.ok(res.filesChecked >= 5, "应扫描HTML/CSS/JS与icons/tooltip组件文件");
  assert.deepEqual(res.violations, []);
});

test("HTML原生title属性与SVG<title>必须触发no-native-tooltip失败", () => {
  withTempUiFixture(
    {
      "index.html": `<!doctype html>
<html>
<head><title>Xlink</title></head>
<body>
  <button type="button" title="系统原生提示">按钮</button>
  <svg id="topo-svg-layer" viewBox="0 0 10 10"><title>SVG原生提示</title></svg>
</body>
</html>`,
    },
    (dir) => {
      const res = lintUiDirectory(dir, { checkSyntax: false });
      const rules = res.violations.filter((v) => v.rule === "no-native-tooltip");
      assert.equal(rules.length, 2);
      assert.equal(rules[0].line, 5);
      assert.equal(rules[1].line, 6);
    }
  );
});

test("JS中el.title赋值、setAttribute('title')、createElement('title')及模板title=必须被拦截", () => {
  withTempUiFixture(
    {
      "bad.js": `
const obj = { title: "业务对象同名字段读取允许" };
console.log(obj.title);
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
