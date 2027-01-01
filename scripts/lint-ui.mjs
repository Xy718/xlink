#!/usr/bin/env node
//前端UI四合一静态规范门禁：
//1.custom-tooltips：全局禁止系统原生title/SVG<title>提示框(强制使用XlinkTooltip，仅豁免head<title>/iframe/document.title)
//2.svg-icons：全局禁止Unicode符号/Emoji/按钮前缀"+"/"->"伪图标与散落手写<svg>(强制使用XlinkIcons统一16x16与1.5px恒定线宽组件)
//3.no-paren-data：全局禁止UI组件使用半角()或全角（）圆括号承载计数、PID/ID、网卡、体积、时间戳或双语副标(强制使用结构化徽标与子组件)
//4.continuous-corners：全局校验:root圆角令牌、*,::before,::after连续曲率圆角覆盖、真圆round例外与核心组件默认圆角完整性
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { checkCornerDeclaration, lintCornerStyles, parseCssLite } from "./corner-policy.mjs";
import { lintHtmlParenData, lintScriptParenData } from "./paren-data-policy.mjs";

//禁止用于充当UI图标的Unicode箭头、装饰符、几何图形、乘号叉与Emoji码位区间
const TEXT_ICON_CHAR_RE =
  /[\u00D7\u2022\u2190-\u21FF\u22EF\u25A0-\u25FF\u2600-\u27BF\u27F0-\u27FF\u2900-\u297F\u2B00-\u2BFF\u{1F300}-\u{1FAFF}]/gu;

//项目已确认的:root连续曲率圆角令牌、真圆/胶囊例外选择器与必须保留默认圆角的核心组件契约
export const XLINK_SQUIRCLE_TOKENS = new Set([
  "--radius-card",
  "--radius-control",
  "--radius-mark",
  "--radius-chip",
  "--radius-mini",
]);

export const XLINK_CIRCLE_VALUES = new Set(["50%", "var(--radius-pill)"]);

export const XLINK_CIRCLE_SELECTORS = new Set([
  ".status-pill",
  ".count-pill",
  ".progress-track",
  ".progress-fill",
  ".status-dot",
  ".topo-port-dot",
  "::-webkit-scrollbar-thumb",
]);

export const XLINK_REQUIRED_ROUNDED_SELECTORS = [
  ".card",
  ".modal-card",
  ".alert-banner",
  ".nav-segmented",
  ".sub-segmented",
  ".nav-tab",
  ".sub-tab",
  ".btn",
  ".win-ctrl-btn",
  ".chip-btn",
  ".domain-chip",
  ".mini-chip",
  ".label-code",
  ".kv-copy-btn",
  ".version-badge",
  ".ver-pill",
  ".tag",
  ".brand-mark",
  ".list-row-card",
  ".check-row",
  ".kpi-tile",
  ".fold-panel",
  ".code-box",
  ".toast-item",
  ".ui-tooltip",
  ".version-setting-bar",
  ".update-summary-box",
  ".update-selector-bar",
  ".update-progress-card",
  ".update-error-card",
  ".update-notes-scroll",
  ".gh-device-card",
  ".net-group-card",
  ".topo-local-card",
  ".topo-group-zone",
  ".topo-peer-card",
  ".topo-add-slot",
  "input",
  "select",
  "textarea",
  ...XLINK_CIRCLE_SELECTORS,
];

function buildCornerPolicy(entryFile, requireComponentInventory) {
  return {
    entry: entryFile,
    radiusTokens: XLINK_SQUIRCLE_TOKENS,
    circleValues: XLINK_CIRCLE_VALUES,
    isCircle: (_file, selector) => XLINK_CIRCLE_SELECTORS.has(selector),
    definesTokens: (file, decl) =>
      path.basename(file) === "styles.css" && decl.parent?.selector === ":root",
    requiresRadius: (_file, selector) => XLINK_REQUIRED_ROUNDED_SELECTORS.includes(selector),
    requiredRadiusTokens: requireComponentInventory
      ? [...XLINK_SQUIRCLE_TOKENS, "--radius-pill"]
      : null,
    requiredRoundedSelectors: requireComponentInventory ? XLINK_REQUIRED_ROUNDED_SELECTORS : null,
  };
}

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

function blankOutHtmlComments(html) {
  return html.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " "));
}

function blankOutCssComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
}

//支持正则字面量与嵌套模板字符串`${... ? `...` : "..."}`的JS词法扫描器
function analyzeJsSource(code) {
  let clean = "";
  const literalChunks = [];
  let curChunk = "";
  let curChunkStart = 0;

  const stack = [{ kind: "code", templateBraceDepth: -1 }];
  let i = 0;
  let lastSigChar = "(";

  const REGEX_PRECEDERS = new Set([
    "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "<", ">", "^", "~",
  ]);

  const flushChunk = (isTemplate = false) => {
    if (curChunk.length > 0) {
      literalChunks.push({ start: curChunkStart, text: curChunk, isTemplate });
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
        flushChunk(false);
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
        flushChunk(true);
        stack.push({ kind: "code", templateBraceDepth: 0 });
        clean += "${";
        i += 2;
        continue;
      }
      if (ch === "`") {
        flushChunk(true);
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
  flushChunk(false);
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

function lintInlineStyleCorners(filePath, sourceForLine, styleContent, baseOffset, cornerPolicy, violations) {
  const pairs = styleContent.split(";");
  let relOffset = 0;
  for (const pair of pairs) {
    const colon = pair.indexOf(":");
    if (colon > 0) {
      const prop = pair.slice(0, colon).trim();
      const val = pair.slice(colon + 1).trim();
      if (prop && val && !val.includes("${")) {
        const issue = checkCornerDeclaration(prop, val, cornerPolicy);
        if (issue) {
          violations.push({
            file: filePath,
            line: lineNumberAt(sourceForLine, baseOffset + relOffset),
            rule: "continuous-corners",
            message: `内联样式违规: ${issue}`,
          });
        }
      }
    }
    relOffset += pair.length + 1;
  }
}

function lintHtmlFile(filePath, raw, violations, registeredIcons, cornerPolicy) {
  const clean = blankOutHtmlComments(raw);

  //1.禁止HTML标签携带原生title/:title/v-bind:title属性(豁免iframe无障碍标题与alternate样式表)
  const tagRe = /<([a-zA-Z][a-zA-Z0-9:-]*)([^>]*)>/g;
  let m;
  while ((m = tagRe.exec(clean)) !== null) {
    const tagName = m[1].toLowerCase();
    const attrs = m[2] || "";
    const isExemptTitleTag =
      tagName === "iframe" ||
      (tagName === "link" && /\brel\s*=\s*["'][^"']*alternate/i.test(attrs));

    if (!isExemptTitleTag) {
      const attrMatch = /\s+(?::|v-bind:)?title\s*=/i.exec(attrs);
      if (attrMatch) {
        violations.push({
          file: filePath,
          line: lineNumberAt(clean, m.index + 1 + m[1].length + attrMatch.index),
          rule: "no-native-tooltip",
          message: "禁止使用HTML原生title属性，请改用XlinkTooltip组件的data-tooltip属性",
        });
      }
    }

    //检查HTML内联style="..."中的圆角声明
    const styleMatch = /\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(attrs);
    if (styleMatch) {
      const styleVal = styleMatch[1] ?? styleMatch[2] ?? "";
      lintInlineStyleCorners(
        filePath,
        clean,
        styleVal,
        m.index + 1 + m[1].length + styleMatch.index,
        cornerPolicy,
        violations
      );
    }

    //除动态拓扑连线画布#topo-svg-layer外，禁止在HTML中散落手写<svg>图标
    if (tagName === "svg" && !/\bid\s*=\s*["']topo-svg-layer["']/i.test(attrs)) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index),
        rule: "svg-icon-component",
        message: '禁止在HTML中直接手写散落<svg>图标，请统一使用<span data-icon="...">组件保持线宽与居中一致',
      });
    }

    const iconAttr = /\bdata-icon\s*=\s*["']([^"']+)["']/i.exec(attrs);
    if (iconAttr && registeredIcons && !registeredIcons.has(iconAttr[1])) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index + 1 + m[1].length + iconAttr.index),
        rule: "svg-icon-component",
        message: `未在components/icons.js中注册的data-icon名称 "${iconAttr[1]}"`,
      });
    }
  }

  //2.禁止在<head>之外出现<title>标签(拦截SVG <title>)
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
      message: '禁止在按钮或芯片开头用纯文本"+"充当加号图标，请使用<span data-icon="plus">组件',
    });
  }

  const asciiArrowRe = /\s(?:->|<-)\s/g;
  while ((m = asciiArrowRe.exec(clean)) !== null) {
    violations.push({
      file: filePath,
      line: lineNumberAt(clean, m.index),
      rule: "no-text-icon",
      message: '禁止在界面文案中使用ASCII "->" / "<-" 伪箭头，请使用data-icon="arrow-right"矢量图标',
    });
  }

  //4.禁止UI组件使用()或（）承载数据或副标(豁免#svc-output-code系统服务代码生成框)
  const parenIssues = lintHtmlParenData(raw, filePath, {
    exemptIds: new Set(["svc-output-code"]),
  });
  for (const issue of parenIssues) {
    violations.push({
      file: issue.file,
      line: issue.line,
      rule: issue.rule,
      message: issue.message,
    });
  }
}

function lintJsFile(filePath, raw, violations, checkSyntax, registeredIcons, cornerPolicy) {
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

  //1.原生title提示框禁令(保留合法设置窗口标题的document.title = ...)
  const dotTitleRe = /([A-Za-z0-9_$?.]+)\s*\.\s*title\s*=(?!=)/g;
  let m;
  while ((m = dotTitleRe.exec(clean)) !== null) {
    const receiver = m[1].trim();
    if (receiver === "document" || receiver.endsWith(".document")) continue;
    violations.push({
      file: filePath,
      line: lineNumberAt(clean, m.index),
      rule: "no-native-tooltip",
      message: "禁止给DOM节点赋值el.title触发系统原生提示框，请改用XlinkTooltip.set(el, text)",
    });
  }

  const tooltipPatterns = [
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
      re: /<(?!iframe\b)[a-zA-Z][^>`]*\s+(?::|v-bind:)?title\s*=\s*["'`$]/g,
      message: "禁止在前端模板字符串中拼接原生title=...属性，请改用data-tooltip",
    },
    {
      re: /<title(?:\s|>)/gi,
      message: "禁止在前端模板字符串中注入<title>元素，请改用data-tooltip",
    },
  ];

  for (const pat of tooltipPatterns) {
    while ((m = pat.re.exec(clean)) !== null) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index),
        rule: "no-native-tooltip",
        message: pat.message,
      });
    }
  }

  //2.JS动态圆角写入门禁(style.borderRadius = ... / style.setProperty('border-radius', ...) / 模板style="...")
  const jsStyleAssignRe =
    /\.style\.(border(?:TopLeft|TopRight|BottomRight|BottomLeft)?Radius|corner(?:TopLeft|TopRight|BottomRight|BottomLeft)?Shape)\s*=\s*(["'])([^"']*)\2/g;
  while ((m = jsStyleAssignRe.exec(clean)) !== null) {
    const issue = checkCornerDeclaration(m[1], m[3], cornerPolicy);
    if (issue) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index),
        rule: "continuous-corners",
        message: `JS样式写入违规: ${issue}`,
      });
    }
  }

  const jsSetPropRe =
    /\.style\.setProperty\s*\(\s*(["'])((?:border|corner)[a-z-]*)\1\s*,\s*(["'])([^"']*)\3/gi;
  while ((m = jsSetPropRe.exec(clean)) !== null) {
    const issue = checkCornerDeclaration(m[2], m[4], cornerPolicy);
    if (issue) {
      violations.push({
        file: filePath,
        line: lineNumberAt(clean, m.index),
        rule: "continuous-corners",
        message: `JS setProperty违规: ${issue}`,
      });
    }
  }

  //3.禁止Unicode符号伪图标、按钮开头"+"伪图标与字符串" -> "伪箭头
  checkUnicodeTextIcons(filePath, clean, violations);

  const tplBtnPlusRe = /<(?:button|a)\b[^>`]*>\s*\+(?:\s|[\u4e00-\u9fffA-Za-z0-9$])/gi;
  while ((m = tplBtnPlusRe.exec(clean)) !== null) {
    violations.push({
      file: filePath,
      line: lineNumberAt(clean, m.index),
      rule: "no-text-icon",
      message: '禁止在JS模板按钮中用纯文本"+"充当图标，请调用iconSvg("plus", ...)矢量组件',
    });
  }

  for (const chunk of literalChunks) {
    const arrowRe = /\s(?:->|<-)\s/g;
    while ((m = arrowRe.exec(chunk.text)) !== null) {
      violations.push({
        file: filePath,
        line: lineNumberAt(raw, chunk.start + m.index),
        rule: "no-text-icon",
        message: '禁止在JS界面文案中使用ASCII "->" / "<-" 伪箭头，请调用iconSvg("arrow-right", ...)矢量组件',
      });
    }

    const tplStyleRe = /\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
    while ((m = tplStyleRe.exec(chunk.text)) !== null) {
      const styleVal = m[1] ?? m[2] ?? "";
      lintInlineStyleCorners(
        filePath,
        raw,
        styleVal,
        chunk.start + m.index,
        cornerPolicy,
        violations
      );
    }
  }

  //4.SVG矢量图标组件一致性门禁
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

  //5.禁止JS模板组件与UI文案使用()或（）承载数据或副标
  const parenIssues = lintScriptParenData(raw, filePath);
  for (const issue of parenIssues) {
    violations.push({
      file: issue.file,
      line: issue.line,
      rule: issue.rule,
      message: issue.message,
    });
  }
}

export function lintUiDirectory(uiDir, opts = {}) {
  const checkSyntax = opts.checkSyntax !== false;
  const files = walkFiles(uiDir);
  const registeredIcons = extractRegisteredIconNames(uiDir);
  const violations = [];
  const cssSheets = [];
  let mainCssFile = null;

  for (const file of files) {
    if (file.endsWith(".css")) {
      if (path.basename(file) === "styles.css" || !mainCssFile) {
        mainCssFile = file;
      }
    }
  }

  const requireComponentInventory =
    opts.requireComponentInventory !== undefined
      ? Boolean(opts.requireComponentInventory)
      : Boolean(mainCssFile && path.basename(mainCssFile) === "styles.css");

  const cornerPolicy = buildCornerPolicy(
    mainCssFile || path.join(uiDir, "styles.css"),
    requireComponentInventory
  );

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

    //安全规范门禁：禁止出现开放无密钥临时网络文案
    let openIdx = raw.indexOf("开放无密钥");
    while (openIdx !== -1) {
      violations.push({
        file,
        line: lineNumberAt(raw, openIdx),
        rule: "no-open-keyless",
        message: "安全门禁禁止在UI中保留开放无密钥网络状态",
      });
      openIdx = raw.indexOf("开放无密钥", openIdx + 1);
    }

    if (file.endsWith(".html")) {
      lintHtmlFile(file, raw, violations, registeredIcons, cornerPolicy);
    } else if (file.endsWith(".js") || file.endsWith(".mjs")) {
      lintJsFile(file, raw, violations, checkSyntax, registeredIcons, cornerPolicy);
    } else if (file.endsWith(".css")) {
      const cleanCss = blankOutCssComments(raw);
      checkUnicodeTextIcons(file, cleanCss, violations);
      cssSheets.push({
        file,
        global: path.basename(file) === "styles.css",
        root: parseCssLite(raw),
      });
    }
  }

  if (cssSheets.length > 0) {
    const cornerIssues = lintCornerStyles(cssSheets, cornerPolicy);
    for (const issue of cornerIssues) {
      violations.push({
        file: issue.file,
        line: issue.line,
        rule: "continuous-corners",
        message: issue.message,
      });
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
    `UI Lint通过：已扫描 ${filesChecked} 个前端文件，零原生tooltips，零文字伪图标，零圆括号承载数据，连续曲率圆角100%合规。`
  );
}
