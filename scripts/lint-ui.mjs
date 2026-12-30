#!/usr/bin/env node
//前端UI静态规范门禁：全局禁止系统原生title/SVG<title>提示框、校验JS语法、圆角登记与标点禁令
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

function walkFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (/\.(html|js|mjs|css)$/i.test(entry.name)) {
      out.push(full);
    }
  }
  return out.sort();
}

function lineNumberAt(source, index) {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

//将注释内容替换为等长空格以保留精确行号，避免注释文本产生误报
function blankOutHtmlComments(html) {
  return html.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " "));
}

function blankOutJsComments(code) {
  let out = "";
  let i = 0;
  let mode = "code";
  let quote = "";

  while (i < code.length) {
    const ch = code[i];
    const next = code[i + 1];

    if (mode === "code") {
      if (ch === "/" && next === "/") {
        mode = "line_comment";
        out += "  ";
        i += 2;
        continue;
      }
      if (ch === "/" && next === "*") {
        mode = "block_comment";
        out += "  ";
        i += 2;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === "`") {
        mode = "string";
        quote = ch;
        out += ch;
        i += 1;
        continue;
      }
      out += ch;
      i += 1;
    } else if (mode === "line_comment") {
      if (ch === "\n") {
        mode = "code";
        out += "\n";
      } else {
        out += " ";
      }
      i += 1;
    } else if (mode === "block_comment") {
      if (ch === "*" && next === "/") {
        mode = "code";
        out += "  ";
        i += 2;
      } else {
        out += ch === "\n" ? "\n" : " ";
        i += 1;
      }
    } else if (mode === "string") {
      out += ch;
      if (ch === "\\" && i + 1 < code.length) {
        out += code[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) {
        mode = "code";
        quote = "";
      }
      i += 1;
    }
  }
  return out;
}

function lintHtmlFile(filePath, raw, violations) {
  const clean = blankOutHtmlComments(raw);

  //1.禁止任何HTML标签携带原生title=...属性(应统一使用data-tooltip="...")
  const tagRe = /<[a-zA-Z][^>]*>/g;
  let m;
  while ((m = tagRe.exec(clean)) !== null) {
    const attrMatch = /\s+title\s*=/i.exec(m[0]);
    if (attrMatch) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index + attrMatch.index),
        rule: "no-native-tooltip",
        message: "禁止使用HTML原生title属性，请改用XlinkTooltip组件的data-tooltip属性",
      });
    }
  }

  //2.禁止在<head>之外出现<title>标签(如<svg><title>会触发浏览器原生悬浮提示)
  const withoutHead = clean.replace(/<head\b[^>]*>[\s\S]*?<\/head>/gi, (seg) =>
    seg.replace(/[^\n]/g, " ")
  );
  const svgTitleRe = /<title(?:\s|>)/gi;
  while ((m = svgTitleRe.exec(withoutHead)) !== null) {
    violations.push({
      file: filePath,
      line: lineNumberAt(withoutHead, m.index),
      rule: "no-native-tooltip",
      message: "禁止在<head>外使用<title>(如SVG <title>)触发系统原生提示框，请改用data-tooltip",
    });
  }
}

function lintJsFile(filePath, raw, violations, checkSyntax = true) {
  if (checkSyntax) {
    const res = spawnSync(process.execPath, ["--check", filePath], {
      encoding: "utf8",
    });
    if (res.status !== 0) {
      violations.push({
        file: filePath,
        line: 1,
        rule: "js-syntax",
        message: `JS语法校验失败: ${(res.stderr || res.stdout || "").trim()}`,
      });
    }
  }

  const clean = blankOutJsComments(raw);
  const patterns = [
    {
      re: /\.\s*title\s*=(?!=)/g,
      message: "禁止给DOM节点赋值el.title触发系统原生提示框，请改用XlinkTooltip.set(el, text)",
    },
    {
      re: /\[\s*["'`]title["'`]\s*\]\s*=(?!=)/g,
      message: "禁止通过el['title']=赋值触发系统原生提示框，请改用XlinkTooltip.set(el, text)",
    },
    {
      re: /\.setAttribute\s*\(\s*["'`]title["'`]\s*,/g,
      message: "禁止setAttribute('title', ...)触发系统原生提示框，请改用XlinkTooltip.set或data-tooltip",
    },
    {
      re: /\.createElement(?:NS)?\s*\([^)]*["'`]title["'`]\s*\)/g,
      message: "禁止动态创建<title>节点触发SVG原生提示框，请改用XlinkTooltip组件",
    },
    {
      re: /<[a-zA-Z][^>`]*\s+title\s*=\s*["'`$]/g,
      message: "禁止在前端模板字符串中拼接原生title=...属性，请改用data-tooltip",
    },
    {
      re: /<title(?:\s|>)/gi,
      message: "禁止在前端模板字符串中注入<title>元素，请改用data-tooltip",
    },
  ];

  for (const pat of patterns) {
    let m;
    while ((m = pat.re.exec(clean)) !== null) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index),
        rule: "no-native-tooltip",
        message: pat.message,
      });
    }
  }
}

function lintCssFile(filePath, raw, violations) {
  if (path.basename(filePath) === "styles.css" && raw.includes(".ui-tooltip")) {
    const squircleBlock = /@supports\s*\(\s*corner-shape\s*:\s*squircle\s*\)\s*\{([\s\S]*?)\}/.exec(
      raw
    );
    if (!squircleBlock || !squircleBlock[1].includes(".ui-tooltip")) {
      violations.push({
        file: filePath,
        line: 1,
        rule: "squircle-tooltip",
        message: ".ui-tooltip必须在@supports (corner-shape: squircle)块中同步登记连续曲率圆角",
      });
    }
  }
}

export function lintUiDirectory(uiDir, opts = {}) {
  const checkSyntax = opts.checkSyntax !== false;
  const files = walkFiles(uiDir);
  const violations = [];

  for (const file of files) {
    const raw = fs.readFileSync(file, "utf8");

    //全局标点禁令：禁止间隔号U+00B7
    let dotIdx = raw.indexOf("\u00b7");
    while (dotIdx !== -1) {
      violations.push({
        file,
        line: lineNumberAt(raw, dotIdx),
        rule: "no-middle-dot",
        message: "禁止在UI源码中使用间隔号(U+00B7)",
      });
      dotIdx = raw.indexOf("\u00b7", dotIdx + 1);
    }

    if (file.endsWith(".html")) {
      lintHtmlFile(file, raw, violations);
    } else if (file.endsWith(".js") || file.endsWith(".mjs")) {
      lintJsFile(file, raw, violations, checkSyntax);
    } else if (file.endsWith(".css")) {
      lintCssFile(file, raw, violations);
    }
  }

  return { filesChecked: files.length, violations };
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const targetDir = process.argv[2]
    ? path.resolve(process.argv[2])
    : path.join(repoRoot, "crates/xlink-gui/ui");

  const { filesChecked, violations } = lintUiDirectory(targetDir);
  if (violations.length > 0) {
    console.error(`UI Lint失败：共检出 ${violations.length} 处违规 (扫描 ${filesChecked} 个文件):`);
    for (const v of violations) {
      const rel = path.relative(repoRoot, v.file) || v.file;
      console.error(`  [${v.rule}] ${rel}:${v.line} - ${v.message}`);
    }
    process.exit(1);
  }
  console.log(`UI Lint通过：已扫描 ${filesChecked} 个前端文件，零系统原生tooltips，零违规项。`);
}
