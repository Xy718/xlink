#!/usr/bin/env node
//前端UI静态规范门禁：
//1.全局禁止系统原生title/SVG<title>提示框(强制使用XlinkTooltip)
//2.全局禁止用Unicode箭头/符号/Emoji或按钮前缀"+"/"->"充当伪图标(强制使用XlinkIcons统一1.5px线宽SVG组件)
//3.校验图标注册名完整性、圆角squircle登记、JS语法与间隔号禁令
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

//禁止用于充当UI图标的Unicode箭头、装饰符、几何图形、乘号叉与Emoji码位区间
const TEXT_ICON_CHAR_RE =
  /[\u00D7\u2022\u2190-\u21FF\u22EF\u25A0-\u25FF\u2600-\u27BF\u27F0-\u27FF\u2900-\u297F\u2B00-\u2BFF\u{1F300}-\u{1FAFF}]/gu;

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

function blankOutCssComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
}

//支持嵌套模板字符串`${... ? `...` : "..."}`的JS词法扫描器：
//同时产出剥离注释后的等长源码与纯字符串/模板文本片段，彻底杜绝嵌套反引号串行误判
function analyzeJsSource(code) {
  let clean = "";
  const literalChunks = [];
  let curChunk = "";
  let curChunkStart = 0;

  //栈顶元素: { kind: "code", templateBraceDepth: number } | { kind: "quote", quote: '"' | "'" } | { kind: "template" }
  const stack = [{ kind: "code", templateBraceDepth: -1 }];
  let i = 0;
  let lastSigChar = "(";

  const REGEX_PRECEDERS = new Set([
    "(",
    ",",
    "=",
    ":",
    "[",
    "!",
    "&",
    "|",
    "?",
    "{",
    "}",
    ";",
    "+",
    "-",
    "*",
    "%",
    "<",
    ">",
    "^",
    "~",
  ]);

  const flushChunk = () => {
    if (curChunk.length > 0) {
      literalChunks.push({ start: curChunkStart, text: curChunk });
      curChunk = "";
    }
  };

  while (i < code.length) {
    const top = stack[stack.length - 1];
    const ch = code[i];
    const next = code[i + 1];

    if (top.kind === "code") {
      if (ch === "/" && next === "/") {
        clean += "  ";
        i += 2;
        while (i < code.length && code[i] !== "\n") {
          clean += " ";
          i += 1;
        }
        continue;
      }
      if (ch === "/" && next === "*") {
        clean += "  ";
        i += 2;
        while (i < code.length && !(code[i] === "*" && code[i + 1] === "/")) {
          clean += code[i] === "\n" ? "\n" : " ";
          i += 1;
        }
        if (i < code.length) {
          clean += "  ";
          i += 2;
        }
        continue;
      }
      //跳过JS正则表达式字面量(如/"/g或/`([^`]+)`/g)，避免内部引号被误判为字符串起点
      if (ch === "/" && REGEX_PRECEDERS.has(lastSigChar)) {
        clean += ch;
        i += 1;
        let inCharClass = false;
        while (i < code.length && code[i] !== "\n") {
          const rc = code[i];
          clean += rc;
          if (rc === "\\" && i + 1 < code.length) {
            clean += code[i + 1];
            i += 2;
            continue;
          }
          if (rc === "[") inCharClass = true;
          else if (rc === "]") inCharClass = false;
          else if (rc === "/" && !inCharClass) {
            i += 1;
            break;
          }
          i += 1;
        }
        lastSigChar = "/";
        continue;
      }
      if (ch === '"' || ch === "'") {
        stack.push({ kind: "quote", quote: ch });
        clean += ch;
        curChunkStart = i + 1;
        curChunk = "";
        lastSigChar = ch;
        i += 1;
        continue;
      }
      if (ch === "`") {
        stack.push({ kind: "template" });
        clean += ch;
        curChunkStart = i + 1;
        curChunk = "";
        lastSigChar = ch;
        i += 1;
        continue;
      }
      if (top.templateBraceDepth >= 0) {
        if (ch === "{") {
          top.templateBraceDepth += 1;
        } else if (ch === "}") {
          if (top.templateBraceDepth === 0) {
            stack.pop();
            clean += ch;
            curChunkStart = i + 1;
            curChunk = "";
            i += 1;
            continue;
          }
          top.templateBraceDepth -= 1;
        }
      }
      if (!/\s/.test(ch)) {
        lastSigChar = ch;
      }
      clean += ch;
      i += 1;
    } else if (top.kind === "quote") {
      if (ch === "\\" && i + 1 < code.length) {
        clean += ch + code[i + 1];
        curChunk += ch + code[i + 1];
        i += 2;
        continue;
      }
      if (ch === top.quote) {
        flushChunk();
        stack.pop();
        clean += ch;
        i += 1;
        continue;
      }
      clean += ch;
      curChunk += ch;
      i += 1;
    } else if (top.kind === "template") {
      if (ch === "\\" && i + 1 < code.length) {
        clean += ch + code[i + 1];
        curChunk += ch + code[i + 1];
        i += 2;
        continue;
      }
      if (ch === "$" && next === "{") {
        flushChunk();
        stack.push({ kind: "code", templateBraceDepth: 0 });
        clean += "${";
        i += 2;
        continue;
      }
      if (ch === "`") {
        flushChunk();
        stack.pop();
        clean += ch;
        i += 1;
        continue;
      }
      clean += ch;
      curChunk += ch;
      i += 1;
    }
  }
  flushChunk();
  return { clean, literalChunks };
}

function extractRegisteredIconNames(uiDir) {
  const iconsFile = path.join(uiDir, "components/icons.js");
  if (!fs.existsSync(iconsFile)) return null;
  const raw = fs.readFileSync(iconsFile, "utf8");
  const blockMatch = /const\s+ICON_PATHS\s*=\s*\{([\s\S]*?)\};/.exec(raw);
  if (!blockMatch) return null;
  const names = new Set();
  const keyRe = /(?:["']([a-z0-9-]+)["']|([a-zA-Z0-9_]+))\s*:/g;
  let m;
  while ((m = keyRe.exec(blockMatch[1])) !== null) {
    names.add(m[1] || m[2]);
  }
  return names;
}

function checkUnicodeTextIcons(filePath, cleanSource, violations) {
  TEXT_ICON_CHAR_RE.lastIndex = 0;
  let m;
  while ((m = TEXT_ICON_CHAR_RE.exec(cleanSource)) !== null) {
    const ch = m[0];
    const cp = ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
    violations.push({
      file: filePath,
      line: lineNumberAt(cleanSource, m.index),
      rule: "no-text-icon",
      message: `禁止使用Unicode符号字符 "${ch}" (U+${cp}) 充当图标，请改用XlinkIcons SVG矢量图标组件`,
    });
  }
}

function lintHtmlFile(filePath, raw, violations, registeredIcons) {
  const clean = blankOutHtmlComments(raw);

  //1.禁止任何HTML标签携带原生title=...属性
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

    //除动态拓扑连线画布#topo-svg-layer外，禁止在HTML中散落手写<svg>图标(必须走data-icon统一线宽)
    if (/^<svg\b/i.test(m[0]) && !/\bid\s*=\s*["']topo-svg-layer["']/i.test(m[0])) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index),
        rule: "svg-icon-component",
        message: "禁止在HTML中直接手写散落<svg>图标，请统一使用<span data-icon=\"...\">组件保持线宽与居中一致",
      });
    }

    const iconAttr = /\bdata-icon\s*=\s*["']([^"']+)["']/i.exec(m[0]);
    if (iconAttr && registeredIcons && !registeredIcons.has(iconAttr[1])) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index + iconAttr.index),
        rule: "svg-icon-component",
        message: `未在components/icons.js中注册的data-icon名称 "${iconAttr[1]}"`,
      });
    }
  }

  //2.禁止在<head>之外出现<title>标签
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

  //3.禁止Unicode符号伪图标、按钮前缀"+"伪图标与文本"->"伪箭头
  checkUnicodeTextIcons(filePath, clean, violations);

  const btnLeadingPlusRe = /<(?:button|a)\b[^>]*>\s*\+(?:\s|[\u4e00-\u9fffA-Za-z0-9])/gi;
  while ((m = btnLeadingPlusRe.exec(clean)) !== null) {
    violations.push({
      file: filePath,
      line: lineNumberAt(clean, m.index),
      rule: "no-text-icon",
      message: "禁止在按钮或芯片开头用纯文本\"+\"充当加号图标，请使用<span data-icon=\"plus\">组件",
    });
  }

  const asciiArrowRe = /\s(?:->|<-)\s/g;
  while ((m = asciiArrowRe.exec(clean)) !== null) {
    violations.push({
      file: filePath,
      line: lineNumberAt(clean, m.index),
      rule: "no-text-icon",
      message: "禁止在界面文案中使用ASCII \"->\" / \"<-\" 伪箭头，请使用data-icon=\"arrow-right\"矢量图标",
    });
  }
}

function lintJsFile(filePath, raw, violations, checkSyntax, registeredIcons) {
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

  const { clean, literalChunks } = analyzeJsSource(raw);
  const isIconsComponent = path.basename(filePath) === "icons.js";

  //1.原生title提示框禁令
  const tooltipPatterns = [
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

  for (const pat of tooltipPatterns) {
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

  //2.禁止Unicode符号伪图标、按钮开头"+"伪图标与字符串" -> "伪箭头
  checkUnicodeTextIcons(filePath, clean, violations);

  let m;
  const tplBtnPlusRe = /<(?:button|a)\b[^>`]*>\s*\+(?:\s|[\u4e00-\u9fffA-Za-z0-9$])/gi;
  while ((m = tplBtnPlusRe.exec(clean)) !== null) {
    violations.push({
      file: filePath,
      line: lineNumberAt(clean, m.index),
      rule: "no-text-icon",
      message: "禁止在JS模板按钮中用纯文本\"+\"充当图标，请调用iconSvg('plus', ...)矢量组件",
    });
  }

  for (const chunk of literalChunks) {
    const arrowRe = /\s(?:->|<-)\s/g;
    while ((m = arrowRe.exec(chunk.text)) !== null) {
      violations.push({
        file: filePath,
        line: lineNumberAt(raw, chunk.start + m.index),
        rule: "no-text-icon",
        message: "禁止在JS界面文案中使用ASCII \"->\" / \"<-\" 伪箭头，请调用iconSvg('arrow-right', ...)矢量组件",
      });
    }
  }

  //3.SVG矢量图标组件一致性门禁
  if (isIconsComponent) {
    const requiredTokens = [
      'viewBox="0 0 16 16"',
      'stroke-width="1.5"',
      'stroke-linecap="round"',
      'stroke-linejoin="round"',
      'vector-effect="non-scaling-stroke"',
      'aria-hidden="true"',
    ];
    for (const tok of requiredTokens) {
      if (!clean.includes(tok)) {
        violations.push({
          file: filePath,
          line: 1,
          rule: "svg-icon-component",
          message: `icons.js必须保持统一光学网格与恒定线宽属性: 缺少 ${tok}`,
        });
      }
    }
  } else {
    const inlineSvgRe = /<svg(?:\s|>)/gi;
    while ((m = inlineSvgRe.exec(clean)) !== null) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index),
        rule: "svg-icon-component",
        message: "禁止在业务JS中直接拼接原始<svg>图标，请统一通过XlinkIcons.svg / iconSvg渲染以保持线宽一致",
      });
    }

    if (registeredIcons) {
      const callRe = /\b(?:iconSvg|XlinkIcons\.svg)\s*\(\s*["']([^"']+)["']/g;
      while ((m = callRe.exec(clean)) !== null) {
        if (!registeredIcons.has(m[1])) {
          violations.push({
            file: filePath,
            line: lineNumberAt(clean, m.index),
            rule: "svg-icon-component",
            message: `调用了未在components/icons.js中注册的图标 "${m[1]}"`,
          });
        }
      }
    }
  }
}

function lintCssFile(filePath, raw, violations) {
  const clean = blankOutCssComments(raw);
  checkUnicodeTextIcons(filePath, clean, violations);

  if (path.basename(filePath) === "styles.css" && clean.includes(".ui-tooltip")) {
    const squircleBlock = /@supports\s*\(\s*corner-shape\s*:\s*squircle\s*\)\s*\{([\s\S]*?)\}/.exec(
      clean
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
  const registeredIcons = extractRegisteredIconNames(uiDir);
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
      lintHtmlFile(file, raw, violations, registeredIcons);
    } else if (file.endsWith(".js") || file.endsWith(".mjs")) {
      lintJsFile(file, raw, violations, checkSyntax, registeredIcons);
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
  console.log(
    `UI Lint通过：已扫描 ${filesChecked} 个前端文件，零原生tooltips，零文字伪图标，零违规项。`
  );
}
