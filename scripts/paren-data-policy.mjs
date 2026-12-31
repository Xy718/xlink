//零依赖UI组件去括号承载数据静态门禁核心(no-paren-data)，可直接复制到任意前端或桌面WebView仓库运行
const EXPR_TOKEN = '\uE000EXPR\uE001'

const DEFAULT_UI_TEXT_ATTRS = new Set([
  'placeholder',
  'aria-label',
  'data-tooltip',
  'alt',
  'label',
])

const DEFAULT_EXEMPT_TAGS = new Set(['pre', 'script', 'style'])

const NON_UI_CALL_CALLEES = new Set([
  'querySelector',
  'querySelectorAll',
  'closest',
  'matches',
  'matchMedia',
  'RegExp',
  'Error',
  'TypeError',
  'RangeError',
  'SyntaxError',
  'URIError',
  'EvalError',
  'setProperty',
  'getPropertyValue',
  'removeProperty',
  'addEventListener',
  'removeEventListener',
  'getAttribute',
  'hasAttribute',
  'removeAttribute',
  'createElement',
  'createElementNS',
  'console.log',
  'console.info',
  'console.warn',
  'console.error',
  'console.debug',
])

const REGEX_PRECEDERS = new Set([
  '(', '[', '{', '=', ':', ',', ';', '!', '&', '|', '?', '+', '-', '*', '%', '~', '^', '<', '>',
  'return', 'case', 'throw', 'delete', 'void', 'typeof', 'instanceof', 'in', 'of',
])

const CSS_FUNC_STRIP_RE =
  /\b(?:var|calc|min|max|clamp|rgba?|hsla?|oklch|oklab|lch|lab|color|color-mix|linear-gradient|radial-gradient|conic-gradient|repeating-(?:linear|radial|conic)-gradient|url|env|attr|counter|counters|cubic-bezier|steps|translate(?:[XYZ]|3d)?|scale(?:[XYZ]|3d)?|rotate(?:[XYZ]|3d)?|skew[XY]?|matrix3d?|perspective|blur|brightness|contrast|drop-shadow|grayscale|hue-rotate|invert|opacity|saturate|sepia|minmax|fit-content|repeat|path|polygon|circle|ellipse|inset|rect|xywh)\s*\([^()]*\)/gi

const CSS_PSEUDO_OR_MEDIA_RE =
  /^(?:\s*(?:@media|@supports|@container)\b[\s\S]*|\s*\((?:prefers-[a-z-]+|min-[a-z-]+|max-[a-z-]+|orientation|hover|pointer|any-hover|any-pointer|display-mode|color-gamut)\s*:[^)]+\)\s*|[.#\[:*>+~\sA-Za-z0-9_-]*:(?:not|is|where|has|nth-[a-z-]+|lang|dir|host|host-context|slotted)\([^)]*\)[.#\[:*>+~\sA-Za-z0-9_-]*)$/i

export function buildLineStarts(text) {
  const starts = [0]
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1)
  }
  return starts
}

export function indexToLineCol(lineStarts, index) {
  let lo = 0
  let hi = lineStarts.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (lineStarts[mid] <= index) lo = mid + 1
    else hi = mid - 1
  }
  return { line: hi + 1, col: index - lineStarts[hi] + 1 }
}

function formatSnippet(raw) {
  return raw.replaceAll(EXPR_TOKEN, '${...}').replace(/\s+/g, ' ').trim()
}

export function isPureCodeOrCssParenString(raw) {
  const trimmed = raw.trim()
  if (!trimmed) return true
  if (/^(?:https?:\/\/|data:|blob:|mailto:|file:\/\/)\S+$/i.test(trimmed)) return true
  if (CSS_PSEUDO_OR_MEDIA_RE.test(trimmed)) return true

  //剥离嵌套CSS函数调用后若不再残留圆括号，且自身不含中文文案，则判定为纯CSS/SVG函数值
  if (!/[\u4e00-\u9fff\uFF08\uFF09]/.test(trimmed)) {
    let cur = trimmed
    for (let pass = 0; pass < 4; pass++) {
      const next = cur.replace(CSS_FUNC_STRIP_RE, ' ')
      if (next === cur) break
      cur = next
    }
    if (!/[()]/.test(cur)) {
      const hadCssFunc = cur !== trimmed
      if (hadCssFunc) return true
    }
  }
  return false
}

export function findParenDataMatches(text) {
  const matches = []
  if (!text || (!/[()（）]/.test(text))) return matches

  //1.全角圆括号（...）或孤立全角括号
  const fwPairRe = /\uFF08([^\uFF09\n]*)\uFF09/g
  const consumed = new Array(text.length).fill(false)
  let m
  while ((m = fwPairRe.exec(text)) !== null) {
    matches.push({ index: m.index, raw: m[0], inner: m[1], kind: 'fullwidth' })
    for (let k = m.index; k < m.index + m[0].length; k++) consumed[k] = true
  }
  for (let i = 0; i < text.length; i++) {
    if (!consumed[i] && (text[i] === '\uFF08' || text[i] === '\uFF09')) {
      matches.push({ index: i, raw: text[i], inner: '', kind: 'fullwidth-unmatched' })
    }
  }

  //2.半角圆括号(...)
  const hwPairRe = /\(([^()]*)\)/g
  while ((m = hwPairRe.exec(text)) !== null) {
    const inner = m[1].trim()
    //忽略纯空括号()例如代码块外偶发的函数名引用标记，但只要括号内承载了任何文本或${...}数据即命中
    if (!inner) continue
    matches.push({ index: m.index, raw: m[0], inner, kind: 'halfwidth' })
  }

  matches.sort((a, b) => a.index - b.index)
  return matches
}

function maskExemptHtmlBlocks(source, exemptTags, exemptIds) {
  let out = source.replace(/<!--[\s\S]*?-->/g, m => m.replace(/[^\n]/g, ' '))
  for (const tag of exemptTags) {
    const re = new RegExp(`<${tag}\\b[^>]*>[\\s\\S]*?<\\/${tag}>`, 'gi')
    out = out.replace(re, m => m.replace(/[^\n]/g, ' '))
  }
  if (exemptIds && exemptIds.size > 0) {
    const tagBlockRe = /<([a-zA-Z][a-zA-Z0-9:-]*)\b([^>]*)>[\s\S]*?<\/\1>/g
    out = out.replace(tagBlockRe, (full, _tag, attrs) => {
      const idMatch = /\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(attrs || '')
      const idVal = idMatch ? idMatch[1] || idMatch[2] : ''
      if (idVal && exemptIds.has(idVal)) {
        return full.replace(/[^\n]/g, ' ')
      }
      return full
    })
  }
  return out
}

function scanHtmlFragment(fragment, mapOffset, file, lineStarts, uiTextAttrs, contextPrefix, issues) {
  //匹配真实HTML/SVG标签(ASCII字母开头)，避免误把中文尖括号说明如"<别名>.xlink"当作HTML标签截断
  const tagRe = /<\/?[a-zA-Z][a-zA-Z0-9:-]*(?:\s[^<>]*?)?>/g
  let lastEnd = 0
  let m

  const checkSegment = (segText, segRelOffset, label) => {
    if (!segText || !/[()（）]/.test(segText)) return
    for (const hit of findParenDataMatches(segText)) {
      const srcIdx = mapOffset(segRelOffset + hit.index)
      const pos = indexToLineCol(lineStarts, srcIdx)
      issues.push({
        file,
        line: pos.line,
        col: pos.col,
        rule: 'no-paren-data',
        message: `${label}禁止使用圆括号 "${formatSnippet(hit.raw)}" 承载数据或副标，请拆分为独立徽标、芯片或结构化子元素`,
      })
    }
  }

  while ((m = tagRe.exec(fragment)) !== null) {
    if (m.index > lastEnd) {
      checkSegment(fragment.slice(lastEnd, m.index), lastEnd, `${contextPrefix}文本`)
    }
    const tagRaw = m[0]
    if (!tagRaw.startsWith('</')) {
      const nameMatch = /^<([a-zA-Z][a-zA-Z0-9:-]*)/.exec(tagRaw)
      const tagName = nameMatch ? nameMatch[1].toLowerCase() : ''
      const attrRe = /\b([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g
      let am
      let inputType = ''
      if (tagName === 'input') {
        const tm = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(tagRaw)
        inputType = (tm ? tm[1] ?? tm[2] : '').toLowerCase()
      }
      while ((am = attrRe.exec(tagRaw)) !== null) {
        const attrName = am[1].toLowerCase().replace(/^(?::|v-bind:)/, '')
        const isBtnValue =
          tagName === 'input' &&
          attrName === 'value' &&
          (inputType === 'button' || inputType === 'submit' || inputType === 'reset')
        if (!uiTextAttrs.has(attrName) && !isBtnValue) continue
        const val = am[2] ?? am[3] ?? ''
        const quoteIdx = tagRaw.indexOf(am[2] !== undefined ? '"' : "'", am.index + am[1].length)
        const valRelOffset = m.index + (quoteIdx >= 0 ? quoteIdx + 1 : am.index)
        checkSegment(val, valRelOffset, `${contextPrefix}属性[${attrName}]`)
      }
    }
    lastEnd = m.index + tagRaw.length
  }

  if (lastEnd < fragment.length) {
    checkSegment(fragment.slice(lastEnd), lastEnd, `${contextPrefix}文本`)
  }
}

export function lintHtmlParenData(source, file, {
  uiTextAttributes = DEFAULT_UI_TEXT_ATTRS,
  exemptTags = DEFAULT_EXEMPT_TAGS,
  exemptIds = new Set(),
} = {}) {
  const issues = []
  const lineStarts = buildLineStarts(source)
  const sanitized = maskExemptHtmlBlocks(source, exemptTags, exemptIds)
  scanHtmlFragment(
    sanitized,
    idx => idx,
    file,
    lineStarts,
    uiTextAttributes,
    'HTML组件',
    issues
  )
  return issues
}

//词法扫描JS/TS源码：精确跳过注释与正则，提取完整字符串与跨${...}重组后的模板字面量，并递归扫描${...}内部嵌套字面量
export function extractReconstructedScriptLiterals(source) {
  const literals = []
  let i = 0
  const n = source.length
  let lastToken = '('
  let prevIdent = ''
  let prevChain = ''

  function recordContextSnapshot() {
    //向前回溯紧邻的函数调用名或属性赋值目标(例如 querySelector(...) / el.style.transform = "..." / console.error(...))
    const lookback = source.slice(Math.max(0, i - 96), i)
    const callMatch = /([A-Za-z0-9_$.]+)\s*\(\s*(?:[^(),]*,\s*)*$/.exec(lookback)
    const assignMatch = /([A-Za-z0-9_$.]+)\s*=\s*$/.exec(lookback)
    return {
      callCallee: callMatch ? callMatch[1] : '',
      assignTarget: assignMatch ? assignMatch[1] : '',
      prevIdent,
      prevChain,
    }
  }

  function readQuoted(quote) {
    const ctx = recordContextSnapshot()
    const start = i
    i++
    let value = ''
    const offsets = []
    while (i < n) {
      const ch = source[i]
      if (ch === '\\' && i + 1 < n) {
        const esc = source.slice(i, i + 2)
        for (let k = 0; k < esc.length; k++) offsets.push(i + k)
        value += esc
        i += 2
        continue
      }
      if (ch === quote) {
        i++
        literals.push({ kind: 'quote', quote, start, value, offsets, ...ctx })
        lastToken = 'str'
        return
      }
      offsets.push(i)
      value += ch
      i++
    }
  }

  function skipInterpolationExpr() {
    let braceDepth = 1
    let localLastToken = '{'
    while (i < n && braceDepth > 0) {
      const ch = source[i]
      const next = source[i + 1]
      if (ch === '/' && next === '/') {
        i += 2
        while (i < n && source[i] !== '\n') i++
        continue
      }
      if (ch === '/' && next === '*') {
        i += 2
        while (i < n && !(source[i] === '*' && source[i + 1] === '/')) i++
        if (i < n) i += 2
        continue
      }
      if (ch === "'" || ch === '"') {
        readQuoted(ch)
        localLastToken = 'str'
        continue
      }
      if (ch === '`') {
        readTemplate()
        localLastToken = 'str'
        continue
      }
      if (ch === '/' && next !== '/' && next !== '*' && REGEX_PRECEDERS.has(localLastToken)) {
        skipRegex()
        localLastToken = 'regex'
        continue
      }
      if (ch === '{') {
        braceDepth++
        localLastToken = '{'
        i++
        continue
      }
      if (ch === '}') {
        braceDepth--
        i++
        if (braceDepth === 0) return
        localLastToken = '}'
        continue
      }
      if (/[A-Za-z0-9_$]/.test(ch)) {
        let word = ''
        while (i < n && /[A-Za-z0-9_$]/.test(source[i])) {
          word += source[i]
          i++
        }
        localLastToken = word
        continue
      }
      if (!/\s/.test(ch)) localLastToken = ch
      i++
    }
  }

  function readTemplate() {
    const ctx = recordContextSnapshot()
    const start = i
    i++
    let value = ''
    const offsets = []
    while (i < n) {
      const ch = source[i]
      if (ch === '\\' && i + 1 < n) {
        const esc = source.slice(i, i + 2)
        for (let k = 0; k < esc.length; k++) offsets.push(i + k)
        value += esc
        i += 2
        continue
      }
      if (ch === '$' && source[i + 1] === '{') {
        const exprStart = i
        i += 2
        skipInterpolationExpr()
        for (let k = 0; k < EXPR_TOKEN.length; k++) offsets.push(exprStart)
        value += EXPR_TOKEN
        continue
      }
      if (ch === '`') {
        i++
        literals.push({ kind: 'template', quote: '`', start, value, offsets, ...ctx })
        lastToken = 'str'
        return
      }
      offsets.push(i)
      value += ch
      i++
    }
  }

  function skipRegex() {
    i++
    let inClass = false
    while (i < n && source[i] !== '\n') {
      const rc = source[i]
      if (rc === '\\' && i + 1 < n) {
        i += 2
        continue
      }
      if (rc === '[') inClass = true
      else if (rc === ']') inClass = false
      else if (rc === '/' && !inClass) {
        i++
        while (i < n && /[a-z]/i.test(source[i])) i++
        return
      }
      i++
    }
  }

  while (i < n) {
    const ch = source[i]
    const next = source[i + 1]
    if (ch === '/' && next === '/') {
      i += 2
      while (i < n && source[i] !== '\n') i++
      continue
    }
    if (ch === '/' && next === '*') {
      i += 2
      while (i < n && !(source[i] === '*' && source[i + 1] === '/')) i++
      if (i < n) i += 2
      continue
    }
    if (ch === "'" || ch === '"') {
      readQuoted(ch)
      continue
    }
    if (ch === '`') {
      readTemplate()
      continue
    }
    if (ch === '/' && next !== '/' && next !== '*' && REGEX_PRECEDERS.has(lastToken)) {
      skipRegex()
      lastToken = 'regex'
      continue
    }
    if (/[A-Za-z0-9_$]/.test(ch)) {
      let word = ''
      while (i < n && /[A-Za-z0-9_$.]/.test(source[i])) {
        word += source[i]
        i++
      }
      const parts = word.split('.')
      prevIdent = parts[parts.length - 1] || word
      prevChain = word
      lastToken = prevIdent
      continue
    }
    if (!/\s/.test(ch)) lastToken = ch
    i++
  }

  return literals
}

function isNonUiCallOrAssign(lit) {
  const callee = lit.callCallee || ''
  if (NON_UI_CALL_CALLEES.has(callee)) return true
  const tail = callee.split('.').pop() || ''
  if (NON_UI_CALL_CALLEES.has(tail)) return true
  if (callee.startsWith('console.')) return true

  const target = lit.assignTarget || ''
  if (/\.style(?:\.[A-Za-z0-9_$]+)?$/.test(target)) return true
  return false
}

export function lintScriptParenData(source, file, {
  uiTextAttributes = DEFAULT_UI_TEXT_ATTRS,
  allowFiles = new Set(),
} = {}) {
  const issues = []
  if (allowFiles.has(file)) return issues

  const lineStarts = buildLineStarts(source)
  const literals = extractReconstructedScriptLiterals(source)
  const hasRealHtmlTagRe = /<\/?[a-zA-Z][a-zA-Z0-9:-]*(?:\s[^<>]*?)?>/

  for (const lit of literals) {
    if (!lit.value || !/[()（）]/.test(lit.value)) continue
    if (isNonUiCallOrAssign(lit)) continue

    const mapOffset = relIdx =>
      lit.offsets[Math.min(Math.max(0, relIdx), lit.offsets.length - 1)] ?? lit.start + 1

    if (hasRealHtmlTagRe.test(lit.value)) {
      scanHtmlFragment(
        lit.value,
        mapOffset,
        file,
        lineStarts,
        uiTextAttributes,
        'JS模板组件',
        issues
      )
      continue
    }

    if (isPureCodeOrCssParenString(lit.value)) continue

    for (const hit of findParenDataMatches(lit.value)) {
      const srcIdx = mapOffset(hit.index)
      const pos = indexToLineCol(lineStarts, srcIdx)
      issues.push({
        file,
        line: pos.line,
        col: pos.col,
        rule: 'no-paren-data',
        message: `UI文案禁止使用圆括号 "${formatSnippet(hit.raw)}" 承载数据或副标，请改用独立徽标、芯片或结构化子元素`,
      })
    }
  }

  //JSX/TSX组件子文本扫描(例如 <Button>连接 ({count})</Button> 或 <Tab>已选（{n}）</Tab>)
  if (/\.(?:jsx|tsx)$/i.test(file)) {
    const jsxTagTextRe = />([^<>]+)</g
    let jm
    while ((jm = jsxTagTextRe.exec(source)) !== null) {
      const rawSeg = jm[1]
      if (!/[()（）]/.test(rawSeg)) continue
      //将JSX行内单层表达式{count}折叠为占位符，避免把函数调用{fmt(x)}本身误判为UI圆括号
      const normalized = rawSeg.replace(/\{[^{}]*\}/g, EXPR_TOKEN)
      if (!/[()（）]/.test(normalized)) continue
      for (const hit of findParenDataMatches(normalized)) {
        const approxOffset = jm.index + 1 + Math.min(hit.index, rawSeg.length - 1)
        const pos = indexToLineCol(lineStarts, approxOffset)
        issues.push({
          file,
          line: pos.line,
          col: pos.col,
          rule: 'no-paren-data',
          message: `JSX组件文本禁止使用圆括号 "${formatSnippet(hit.raw)}" 承载数据，请拆分为独立Badge或子元素`,
        })
      }
    }
  }

  return issues
}
