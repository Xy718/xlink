//零依赖连续曲率圆角(Squircle)静态检查核心：内置轻量CSS语法树解析器，复用continuous-corners策略模型
const radiusProperty = /^border(?:-[a-z]+)*-radius$/;
const curveProperty = /^corner(?:-[a-z]+)*-shape$/;
const cornerShorthand =
  /^corner(?:-(?:top|bottom|right|left|(?:top|bottom)-(?:right|left)|(?:block|inline)-(?:start|end)|(?:start|end)-(?:start|end)))?$/;
const singleCorner =
  /-(?:(?:top|bottom)-(?:left|right)|(?:start|end)-(?:start|end))(?:-(?:shape|radius))?$/;
const zero = /^0(?:\.0+)?(?:px|em|rem|%)?$/i;

function lineAtOffset(source, index) {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

//按顶层逗号切分CSS选择器组，忽略:not(...)或属性选择器内部的逗号
function splitSelectors(rawSelector) {
  const out = [];
  let cur = "";
  let parenDepth = 0;
  let bracketDepth = 0;
  for (let i = 0; i < rawSelector.length; i += 1) {
    const ch = rawSelector[i];
    if (ch === "(") parenDepth += 1;
    else if (ch === ")" && parenDepth > 0) parenDepth -= 1;
    else if (ch === "[") bracketDepth += 1;
    else if (ch === "]" && bracketDepth > 0) bracketDepth -= 1;
    else if (ch === "," && parenDepth === 0 && bracketDepth === 0) {
      if (cur.trim()) out.push(cur.trim().replace(/\s+/g, " "));
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim().replace(/\s+/g, " "));
  return out;
}

//零依赖CSS语法树解析器：生成兼容PostCSS walkDecls契约的节点树(保留注释等长行号)
export function parseCssLite(rawCss) {
  const clean = rawCss.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  const root = {
    type: "root",
    parent: null,
    nodes: [],
    walkDecls(cb) {
      const visit = (node) => {
        if (!node.nodes) return;
        for (const child of node.nodes) {
          if (child.type === "decl") cb(child);
          else visit(child);
        }
      };
      visit(this);
    },
  };

  let i = 0;
  const n = clean.length;

  function parseDecls(blockText, blockStartOffset, parentRule) {
    let pos = 0;
    let declStart = 0;
    let paren = 0;
    let quote = "";

    const pushDecl = (endPos) => {
      const raw = blockText.slice(declStart, endPos);
      const trimmed = raw.trim();
      if (!trimmed) return;
      const colonIdx = trimmed.indexOf(":");
      if (colonIdx <= 0) return;
      const prop = trimmed.slice(0, colonIdx).trim();
      let val = trimmed.slice(colonIdx + 1).trim();
      let important = false;
      if (/!important$/i.test(val)) {
        important = true;
        val = val.replace(/\s*!important$/i, "").trim();
      }
      const leadWs = raw.search(/\S/);
      const absOffset = blockStartOffset + declStart + (leadWs >= 0 ? leadWs : 0);
      parentRule.nodes.push({
        type: "decl",
        prop,
        value: val,
        important,
        parent: parentRule,
        source: { start: { line: lineAtOffset(clean, absOffset) } },
      });
    };

    while (pos < blockText.length) {
      const ch = blockText[pos];
      if (quote) {
        if (ch === "\\" && pos + 1 < blockText.length) {
          pos += 2;
          continue;
        }
        if (ch === quote) quote = "";
        pos += 1;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        pos += 1;
        continue;
      }
      if (ch === "(") paren += 1;
      else if (ch === ")" && paren > 0) paren -= 1;
      else if (ch === ";" && paren === 0) {
        pushDecl(pos);
        declStart = pos + 1;
      }
      pos += 1;
    }
    pushDecl(blockText.length);
  }

  function parseContainer(parent) {
    while (i < n) {
      while (i < n && /\s/.test(clean[i])) i += 1;
      if (i >= n) break;
      if (clean[i] === "}") {
        i += 1;
        return;
      }

      const headerStart = i;
      let quote = "";
      while (i < n && (quote || (clean[i] !== "{" && clean[i] !== ";" && clean[i] !== "}"))) {
        const ch = clean[i];
        if (quote) {
          if (ch === "\\" && i + 1 < n) {
            i += 2;
            continue;
          }
          if (ch === quote) quote = "";
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        }
        i += 1;
      }

      const header = clean.slice(headerStart, i).trim();
      if (i < n && clean[i] === ";") {
        i += 1;
        continue;
      }
      if (i >= n || clean[i] !== "{") {
        if (i < n && clean[i] === "}") {
          i += 1;
          return;
        }
        break;
      }

      i += 1;
      const bodyStart = i;

      if (header.startsWith("@")) {
        const m = /^@([A-Za-z-]+)([\s\S]*)$/.exec(header);
        const atName = (m ? m[1] : "").toLowerCase();
        const atParams = (m ? m[2] : "").trim();
        const atNode = {
          type: "atrule",
          name: atName,
          params: atParams,
          parent,
          nodes: [],
          source: { start: { line: lineAtOffset(clean, headerStart) } },
        };
        parent.nodes.push(atNode);
        if (atName === "keyframes" || atName.endsWith("-keyframes") || atName === "font-face") {
          let depth = 1;
          while (i < n && depth > 0) {
            if (clean[i] === "{") depth += 1;
            else if (clean[i] === "}") depth -= 1;
            i += 1;
          }
        } else {
          parseContainer(atNode);
        }
      } else {
        let depth = 1;
        while (i < n && depth > 0) {
          if (clean[i] === "{") depth += 1;
          else if (clean[i] === "}") depth -= 1;
          if (depth > 0) i += 1;
        }
        const bodyEnd = i;
        if (i < n && clean[i] === "}") i += 1;
        const ruleNode = {
          type: "rule",
          selector: header,
          selectors: splitSelectors(header),
          parent,
          nodes: [],
          source: { start: { line: lineAtOffset(clean, headerStart) } },
        };
        parent.nodes.push(ruleNode);
        parseDecls(clean.slice(bodyStart, bodyEnd), bodyStart, ruleNode);
      }
    }
  }

  parseContainer(root);
  return root;
}

function cssProperty(name) {
  if (name.startsWith("--")) return name;
  if (name.includes("-") || !/[a-z][A-Z]/.test(name)) return name.toLowerCase();
  return name.replace(/[A-Z]/g, (letter) => "-" + letter.toLowerCase());
}

function allShapes(value, shape, max = 4) {
  const words = value.trim().toLowerCase().split(/\s+/);
  return words.length <= max && words.every((word) => word === shape);
}

function allowedSize(size, policy, circle) {
  if (zero.test(size)) return true;
  if (policy.circleValues?.has(size)) return circle;
  const token = /^var\((--[\w-]+)\)$/.exec(size)?.[1];
  return token !== undefined && policy.radiusTokens.has(token);
}

function normalizedValue(value) {
  return String(value)
    .trim()
    .replace(/\s*!important$/i, "")
    .trim()
    .replace(/var\(\s*(--[\w-]+)\s*\)/g, "var($1)");
}

function splitCorner(name, css) {
  const side = name.slice("corner".length);
  const words = css.replace(/\s*\/\s*/g, " / ").split(/\s+/);
  const isShape = (word) =>
    /^(?:squircle|round|bevel|scoop|notch|square|straight|superellipse\(.+\))$/i.test(word);
  const shapes = words.filter(isShape);
  const sizes = words.filter((word) => !isShape(word));
  const boundary = words.findIndex((word) => isShape(word) !== isShape(words[0]));
  const interleaved =
    boundary >= 0 && words.slice(boundary).some((word) => isShape(word) === isShape(words[0]));
  return {
    shape: shapes.join(" ") || "round",
    explicitShape: shapes.length > 0,
    radius: sizes.join(" ") || "0",
    interleaved,
    shapeName: name + "-shape",
    radiusName: "border" + side + "-radius",
  };
}

export function checkCornerDeclaration(
  property,
  value,
  policy,
  { circle = false, tokenDefinition = false } = {}
) {
  const name = cssProperty(property);
  if (
    policy.definesTokens &&
    (policy.radiusTokens.has(name) || policy.circleValues?.has(`var(${name})`))
  ) {
    return tokenDefinition ? null : `必须在:root主题中定义共享圆角令牌 ${name}`;
  }
  const css = normalizedValue(value);
  if (name === "all") {
    return /^(?:unset|initial|inherit|revert(?:-layer)?|var\(.+\))$/i.test(css)
      ? `all: ${css} 会重置圆角，请核对该表面最终生效的半径和曲线`
      : null;
  }
  if (cornerShorthand.test(name)) {
    const { shape, explicitShape, radius, shapeName, radiusName, interleaved } = splitCorner(
      name,
      css
    );
    if (interleaved) return `${name}: ${css} 的形状与尺寸应分别连续书写`;
    const sizeIssue = checkCornerDeclaration(radiusName, radius, policy, { circle });
    if (sizeIssue || (!explicitShape && radius.split(/[\s/]+/).every((size) => zero.test(size)))) {
      return sizeIssue;
    }
    return checkCornerDeclaration(shapeName, shape, policy, { circle });
  }
  if (!radiusProperty.test(name) && !curveProperty.test(name)) return null;
  if (curveProperty.test(name)) {
    const max = name === "corner-shape" ? 4 : singleCorner.test(name) ? 1 : 2;
    if (allShapes(css, circle ? "round" : "squircle", max)) return null;
    if (circle) return `${name}: ${css} 覆盖了真圆/胶囊控件要求的 round 曲线`;
    return `${name}: ${css} 覆盖了全局连续曲率圆角 squircle`;
  }

  const axes = css.split("/");
  if (
    axes.length <= (singleCorner.test(name) ? 1 : 2) &&
    axes.every((axis) => {
      const sizes = axis.trim().split(/\s+/);
      return (
        sizes.length <= (name === "border-radius" ? 4 : 2) &&
        sizes.every((size) => allowedSize(size, policy, circle))
      );
    })
  ) {
    return null;
  }
  return `${name}: ${css} 禁止使用硬编码或未授权圆角值，必须引用:root共享圆角令牌或零半径`;
}

function ruleContext(rule) {
  const guards = [];
  const layers = [];
  for (let parent = rule.parent; parent && parent.type !== "root"; parent = parent.parent) {
    if (parent.type !== "atrule") {
      guards.unshift(parent);
      continue;
    }
    const name = parent.name.toLowerCase();
    const params = parent.params.trim();
    if (name === "layer") {
      layers.unshift(params || parent);
      continue;
    }
    if (name === "media" && params.toLowerCase() === "all") continue;
    if (name === "supports" && /^\(\s*corner-shape\s*:\s*squircle\s*\)$/i.test(params)) continue;
    guards.unshift("@" + name + " " + params);
  }
  return { guards, layers };
}

function universalTarget(selector) {
  const target = selector.replace(/^:(?:is|where)\(\s*\*\s*\)/i, "*");
  if (target === "*") return "*";
  const pseudo = /^\*?:{1,2}(before|after)$/i.exec(target);
  return pseudo ? "::" + pseudo[1].toLowerCase() : null;
}

export function lintCornerStyles(sheets, policy) {
  const missing = new Set(["*", "::before", "::after"]);
  const definedTokens = new Set();
  const nonZeroRadiusSelectors = new Set();
  const issues = [];
  const shapes = [];
  const radii = [];
  const resets = [];
  const circleUses = [];
  const entryScope = Symbol("entry styles");
  let order = 0;

  for (const {
    root,
    file,
    global = false,
    scope = global ? entryScope : file,
    lineOffset = 0,
  } of sheets) {
    root.walkDecls((decl) => {
      const rule = decl.parent;
      const selectors = rule.type === "rule" ? rule.selectors : [];
      const circle =
        selectors.length > 0 &&
        selectors.every((selector) => policy.isCircle?.(file, selector) === true);
      const prop = cssProperty(decl.prop);
      const css = normalizedValue(decl.value);
      const line = lineOffset + decl.source.start.line;
      const isTokDef = decl.prop.startsWith("--") && policy.definesTokens?.(file, decl) === true;
      if (isTokDef) {
        definedTokens.add(prop);
      }
      const message = checkCornerDeclaration(prop, css, policy, {
        circle,
        tokenDefinition: isTokDef,
      });
      if (message && prop !== "all") issues.push({ file, line, message });
      if (
        !selectors.length ||
        (!radiusProperty.test(prop) &&
          !curveProperty.test(prop) &&
          !cornerShorthand.test(prop) &&
          prop !== "all")
      ) {
        return;
      }
      const context = ruleContext(rule);
      const combined = cornerShorthand.test(prop) ? splitCorner(prop, css) : null;
      if (
        combined &&
        !context.guards.some(
          (guard) =>
            typeof guard === "string" &&
            new RegExp("^@supports\\s+\\(\\s*" + prop + "\\s*:", "i").test(guard) &&
            !/\bor\b/i.test(guard)
        )
      ) {
        context.guards.push("combined property " + prop);
      }
      const radius = radiusProperty.test(prop) ? css : combined?.radius;
      const shape = prop === "corner-shape" ? css : prop === "corner" ? combined.shape : null;
      order += 1;
      for (const selector of selectors) {
        const fact = {
          file,
          line,
          selector,
          scope,
          ...context,
          order,
          important: Boolean(decl.important),
        };
        if (prop === "all" && message) resets.push({ ...fact, message });
        const localShape = curveProperty.test(prop) ? css : combined?.shape;
        if (!circle && localShape && policy.isCircle?.(file, selector) && !allShapes(localShape, "round")) {
          issues.push({
            file,
            line,
            message: `${selector} 与普通控件分组后覆盖了真圆 round 曲线`,
          });
        }
        if (radius && !message) {
          const sizes = radius.split(/[\s/]+/);
          if (sizes.some((size) => !zero.test(size))) {
            radii.push(fact);
            if (!context.guards.length) {
              nonZeroRadiusSelectors.add(selector);
            }
          }
          if (sizes.some((size) => policy.circleValues?.has(size))) circleUses.push(fact);
        }
        if (shape && !message) shapes.push({ ...fact, shape });
        if (
          global &&
          !context.guards.length &&
          prop === "corner-shape" &&
          allShapes(css, "squircle")
        ) {
          missing.delete(universalTarget(selector));
        }
      }
    });
  }

  const targetKey = (fact) => universalTarget(fact.selector) ?? fact.selector;
  const sameTarget = (a, b) => a.scope === b.scope && targetKey(a) === targetKey(b);
  const covers = (a, b) => a.scope === b.scope && a.guards.every((guard) => b.guards.includes(guard));
  function winsOver(fact, target) {
    if (!covers(fact, target)) return false;
    if (!sameTarget(fact, target)) {
      const pseudo = /:{1,2}(before|after)$/i.exec(target.selector);
      const universal = pseudo ? "::" + pseudo[1].toLowerCase() : "*";
      if (universalTarget(fact.selector) !== universal || (!pseudo && target.selector.includes("::"))) {
        return false;
      }
    }
    if (fact.important !== target.important) return fact.important;
    if (Boolean(fact.layers.length) !== Boolean(target.layers.length)) {
      return fact.important ? fact.layers.length > 0 : fact.layers.length === 0;
    }
    return (
      sameTarget(fact, target) &&
      fact.layers.length === target.layers.length &&
      fact.layers.every((layer, idx) => layer === target.layers[idx]) &&
      fact.order > target.order
    );
  }

  for (const use of circleUses) {
    const round = shapes.filter(
      (fact) => sameTarget(fact, use) && covers(fact, use) && allShapes(fact.shape, "round")
    );
    if (!round.length) {
      issues.push({
        file: use.file,
        line: use.line,
        message: `${use.selector} 使用真圆/胶囊尺寸，缺少在相同适用范围内生效的 corner-shape: round`,
      });
    } else if (
      round.every((local) =>
        shapes.some(
          (fact) =>
            universalTarget(fact.selector) &&
            allShapes(fact.shape, "squircle") &&
            winsOver(fact, local)
        )
      )
    ) {
      issues.push({
        file: use.file,
        line: use.line,
        message: `全局 squircle 曲线覆盖了 ${use.selector} 的真圆 round 曲线`,
      });
    }
  }

  for (const reset of resets) {
    const required = policy.requiresRadius?.(reset.file, reset.selector) === true;
    if (
      !required &&
      !universalTarget(reset.selector) &&
      !radii.some((size) => sameTarget(size, reset) && (covers(size, reset) || covers(reset, size)))
    ) {
      continue;
    }
    const expected = policy.isCircle?.(reset.file, reset.selector) ? "round" : "squircle";
    const restored = shapes.some((fact) => allShapes(fact.shape, expected) && winsOver(fact, reset));
    if (!restored || (required && !radii.some((size) => winsOver(size, reset)))) {
      issues.push({ file: reset.file, line: reset.line, message: reset.message });
    }
  }

  if (missing.size) {
    issues.push({
      file: policy.entry,
      line: 1,
      message: `全局 @supports (corner-shape: squircle) 缺少无条件覆盖目标: ${[...missing].join(", ")}`,
    });
  }

  if (policy.requiredRadiusTokens) {
    for (const tok of policy.requiredRadiusTokens) {
      if (!definedTokens.has(tok)) {
        issues.push({
          file: policy.entry,
          line: 1,
          message: `:root缺少必需的圆角设计令牌定义 ${tok}`,
        });
      }
    }
  }

  if (policy.requiredRoundedSelectors) {
    for (const sel of policy.requiredRoundedSelectors) {
      if (!nonZeroRadiusSelectors.has(sel)) {
        issues.push({
          file: policy.entry,
          line: 1,
          message: `核心圆角组件 ${sel} 缺失无条件生效的默认 border-radius 声明`,
        });
      }
    }
  }

  return issues;
}
