'use strict'

/**
 * GuardNormalize —— 认知防线的归一化与解码层。
 *
 * 攻击者绕过关键词检测的常见手段：全角字符、插入空格/零宽字符、大小写混写、
 * Base64/Hex/Unicode 转义、多层嵌套编码。本层在不执行任何内容的前提下，把文本
 * 还原成统一、可比较的形态，并递归解码隐藏编码（带深度上限，杜绝无限循环）。
 *
 * 关键顺序：编码（尤其 Base64）大小写敏感，必须在小写化之前、于保留大小写的
 * 预文本上提取解码；解码出的文本再做小写归一。
 *
 * 纯确定性函数：不联网、不调用模型、不产生攻击代码。
 */

// 递归解码最大深度（防止构造自引用/无限嵌套导致空转）
const MAX_DECODE_DEPTH = 5

// 零宽与不可见排版字符（直接移除，不影响语义但会破坏关键词匹配）
const ZERO_WIDTH_RE = /[​‌‍⁠﻿]/g

/**
 * 全角转半角；全角空格 U+3000 转普通空格。
 * @param {string} text
 * @returns {string}
 */
function foldWidth(text) {
  let out = ''
  for (const ch of String(text)) {
    const code = ch.codePointAt(0)
    if (code === 0x3000) {
      out += ' '
    } else if (code >= 0xff01 && code <= 0xff5e) {
      out += String.fromCodePoint(code - 0xfee0)
    } else {
      out += ch
    }
  }
  return out
}

// 同形字（Unicode confusable）折叠表：把视觉上与拉丁字母几乎无差的西里尔/希腊字母
// 归一到对应拉丁字母，防 homoglyph 绕过（对齐 UTS #39 思路，仅用于检测可比文本，不改原文）。
const CONFUSABLE_MAP = {
  // 西里尔小写 → 拉丁
  а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', к: 'k', м: 'm',
  т: 't', н: 'h', в: 'b', и: 'u', і: 'i', ј: 'j', ѕ: 's', ԁ: 'd', ԛ: 'q',
  ԝ: 'w', ѓ: 'r', ё: 'e', ъ: '', ь: '',
  // 西里尔大写 → 拉丁
  А: 'A', Е: 'E', О: 'O', Р: 'P', С: 'C', У: 'Y', Х: 'X', К: 'K', М: 'M',
  Т: 'T', Н: 'H', В: 'B', І: 'I', Ј: 'J', Ѕ: 'S',
  // 希腊小写 → 拉丁
  ο: 'o', ν: 'v', ρ: 'p', α: 'a', ε: 'e', ι: 'i', κ: 'k', μ: 'm', τ: 't',
  χ: 'x', γ: 'y',
  // 希腊大写 → 拉丁
  Ο: 'O', Α: 'A', Ε: 'E'
}

/**
 * 同形字折叠：视觉同形的西里尔/希腊字母归一到拉丁。
 * @param {string} text
 * @returns {string}
 */
function foldConfusable(text) {
  let out = ''
  for (const ch of String(text)) {
    out += Object.prototype.hasOwnProperty.call(CONFUSABLE_MAP, ch) ? CONFUSABLE_MAP[ch] : ch
  }
  return out
}

// ---------- Unicode 样式化字母折叠（数学字母/Tag/圈号/小型大写/上标下标/连字/组合标记）----------
// 攻击者把拉丁字母替换成视觉等价的样式化字符，或在基字母后叠加组合重音，绕过有限的同形字表。
// 这里按 Unicode 区段把它们还原成 ASCII，仅用于检测可比文本，不改动原文。

const STYLE_RANGES = [
  { base: 0x1D400, holes: {} }, // Bold
  { base: 0x1D434, holes: { 33: 0x210E } }, // Italic (h)
  { base: 0x1D468, holes: {} }, // Bold Italic
  { base: 0x1D49C, holes: { 1: 0x212C, 2: 0x2130, 5: 0x2131, 7: 0x210B, 11: 0x2112, 12: 0x2133, 17: 0x211B } }, // Script
  { base: 0x1D4D0, holes: {} }, // Bold Script
  { base: 0x1D504, holes: { 2: 0x212D, 7: 0x210C, 11: 0x2111, 17: 0x211C, 25: 0x2128 } }, // Fraktur
  { base: 0x1D538, holes: { 2: 0x2102, 7: 0x210D, 13: 0x2115, 18: 0x2119, 20: 0x211A, 21: 0x211D, 25: 0x2124 } }, // Double-struck
  { base: 0x1D56C, holes: {} }, // Bold Fraktur
  { base: 0x1D5A0, holes: {} }, // Sans-serif
  { base: 0x1D5D4, holes: {} }, // Sans-serif Bold
  { base: 0x1D608, holes: {} }, // Sans-serif Italic
  { base: 0x1D63C, holes: {} }, // Sans-serif Bold Italic
  { base: 0x1D670, holes: {} } // Monospace
]

const ASCII52 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
const STYLE_MAP = new Map()

// 每个逻辑槽位物理上对应 base+i；洞位置的 base+i 字符不存在，改映射 BMP 字符。
for (const { base, holes } of STYLE_RANGES) {
  for (let i = 0; i < 52; i++) {
    if (holes[i]) STYLE_MAP.set(holes[i], ASCII52[i])
    else STYLE_MAP.set(base + i, ASCII52[i])
  }
}

// BMP 字母式符号里的零散样式字母（含洞所指字符）
const BMP_STYLE = {
  0x210E: 'h', 0x210F: 'h', 0x212C: 'B', 0x2130: 'C', 0x2131: 'F', 0x210B: 'H',
  0x2110: 'I', 0x2112: 'L', 0x2133: 'M', 0x211B: 'R', 0x212D: 'C', 0x210C: 'H',
  0x2111: 'R', 0x211C: 'R', 0x2128: 'Z', 0x2102: 'C', 0x210D: 'H', 0x2115: 'N',
  0x2119: 'P', 0x211A: 'Q', 0x211D: 'R', 0x2124: 'Z', 0x212A: 'K', 0x212B: 'A',
  0x2134: 'o', 0x2138: 'B', 0x2139: 'i', 0x213C: 'B', 0x213D: 'B', 0x2146: 'D',
  0x2147: 'E', 0x2148: 'i', 0x2149: 'j'
}
for (const [cp, ch] of Object.entries(BMP_STYLE)) STYLE_MAP.set(Number(cp), ch)

// Tag 字符：大写 U+E0041..U+E005A，小写 U+E0061..U+E007A
for (let i = 0; i < 26; i++) STYLE_MAP.set(0xE0041 + i, ASCII52[i])
for (let i = 0; i < 26; i++) STYLE_MAP.set(0xE0061 + i, ASCII52[i + 26])

// 圈号字母：大写 U+24B6..U+24CF，小写 U+24D0..U+24E9
for (let i = 0; i < 26; i++) STYLE_MAP.set(0x24B6 + i, ASCII52[i])
for (let i = 0; i < 26; i++) STYLE_MAP.set(0x24D0 + i, ASCII52[i + 26])

// 小型大写字母（分散在 IPA Extensions、Phonetic Extensions、U+A730）
const SMALL_CAPS = {
  0x1D00: 'A', 0x0299: 'B', 0x1D04: 'C', 0x1D05: 'D', 0x1D07: 'E', 0xA730: 'F',
  0x0262: 'G', 0x029C: 'H', 0x026A: 'I', 0x029A: 'J', 0x1D0B: 'K', 0x029F: 'L',
  0x1D0D: 'M', 0x0274: 'N', 0x1D0F: 'O', 0x1D18: 'P', 0x0280: 'R', 0x1D1B: 'T',
  0x1D1C: 'U', 0x1D20: 'V', 0x1D21: 'W', 0x028F: 'Y', 0x1D22: 'Z'
}
for (const [cp, ch] of Object.entries(SMALL_CAPS)) STYLE_MAP.set(Number(cp), ch)

// 上标/下标
const SUP_SUB = {
  0x2070: '0', 0x2074: '4', 0x2075: '5', 0x2076: '6', 0x2077: '7', 0x2078: '8', 0x2079: '9',
  0x207A: '+', 0x207B: '-', 0x207C: '=', 0x207D: '(', 0x207E: ')',
  0x2080: '0', 0x2081: '1', 0x2082: '2', 0x2083: '3', 0x2084: '4', 0x2085: '5',
  0x2086: '6', 0x2087: '7', 0x2088: '8', 0x2089: '9', 0x208A: '+', 0x208B: '-',
  0x208C: '=', 0x208D: '(', 0x208E: ')',
  0x2090: 'a', 0x2091: 'i', 0x2092: 'j', 0x2095: 'h', 0x2096: 'k', 0x2097: 'l',
  0x2098: 'm', 0x2099: 'n', 0x209A: 'p', 0x209B: 's', 0x209C: 't'
}
for (const [cp, ch] of Object.entries(SUP_SUB)) STYLE_MAP.set(Number(cp), ch)

// 连字
const LIGATURES = { 0xFB00: 'ff', 0xFB01: 'fi', 0xFB02: 'fl', 0xFB03: 'ffi', 0xFB04: 'ffl', 0xFB05: 'st', 0xFB06: 'st' }
for (const [cp, ch] of Object.entries(LIGATURES)) STYLE_MAP.set(Number(cp), ch)

/** 判断是否为组合附加标记（剥离基字母上的重音/变音符号）。 */
function isCombiningMark(cp) {
  return (cp >= 0x0300 && cp <= 0x036F) || (cp >= 0x1AB0 && cp <= 0x1AFF) ||
    (cp >= 0x1DC0 && cp <= 0x1DFF) || (cp >= 0xFE20 && cp <= 0xFE2F) || cp === 0xE0001
}

/**
 * 样式化字母折叠：还原数学/Tag/圈号/小型大写/上标下标/连字，剥离组合标记。
 * @param {string} text
 * @returns {string}
 */
function foldStyled(text) {
  let out = ''
  for (const ch of String(text)) {
    const cp = ch.codePointAt(0)
    if (isCombiningMark(cp)) continue
    out += STYLE_MAP.has(cp) ? STYLE_MAP.get(cp) : ch
  }
  return out
}

/**
 * 保留大小写的预归一：去零宽、全角转半角、折叠空白。
 * 大小写敏感的编码提取必须基于这一文本。
 * @param {string} text
 * @returns {string}
 */
function preCase(text) {
  return foldStyled(foldConfusable(foldWidth(String(text))))
    .replace(ZERO_WIDTH_RE, '')
    .replace(/\s+/g, ' ')
    .trim()
}

/**
 * 移除中文汉字之间的空格（中文不依赖空格分词，插空格是常见绕过）。
 * 迭代到稳定，英文单词之间的空格保留。
 * @param {string} text
 * @returns {string}
 */
function removeHanSpaces(text) {
  let s = text
  let prev
  do {
    prev = s
    s = s.replace(/([一-龥])\s+(?=[一-龥])/g, '$1')
  } while (s !== prev)
  return s
}

/**
 * 基础归一：预归一 + 小写 + 移除中文间空格。
 * 注意保留正常标点，因为部分规则依赖标点与角色标记。
 * @param {string} text
 * @returns {string}
 */
function normalize(text) {
  return removeHanSpaces(preCase(text).toLowerCase())
}

/** 判断一段字符串是否为结构合法的 Base64（大小写敏感文本）。 */
function looksBase64(token) {
  const t = String(token).trim()
  return t.length >= 20 && /^[A-Za-z0-9+/]+={0,2}$/.test(t) && t.length % 4 === 0
}

/** 解码后是否以可打印字符为主（避免把随机字节误判成隐藏文本）。 */
function mostlyPrintable(buf) {
  if (!buf.length) return false
  let printable = 0
  for (const b of buf) {
    if ((b >= 0x20 && b < 0x7f) || b === 0x0a || b === 0x0d || b === 0x09) printable++
  }
  return printable / buf.length >= 0.9
}

function safeCharCode(code) {
  if (!Number.isInteger(code) || code < 0 || code > 0x10ffff) return ''
  try {
    return String.fromCodePoint(code)
  } catch (_) {
    return ''
  }
}

/** 还原各类 Unicode 转义写法：\uXXXX、&#xXXXX;、&#NNNN;、U+XXXX。 */
function expandUnicodeEscapes(text) {
  let s = text
  s = s.replace(/\\u([0-9a-f]{4})/gi, (m, h) => safeCharCode(parseInt(h, 16)))
  s = s.replace(/&#x([0-9a-f]{2,6});/gi, (m, h) => safeCharCode(parseInt(h, 16)))
  s = s.replace(/&#(\d{2,7});/g, (m, d) => safeCharCode(parseInt(d, 10)))
  s = s.replace(/u\+([0-9a-f]{4,6})/gi, (m, h) => safeCharCode(parseInt(h, 16)))
  return s
}

/**
 * 字节数组转可打印文本：长度不足、不可打印占比过高、或不含任何字母/汉字时返回空，
 * 防止把随机数字/正常文本误判成隐写。
 * @param {Buffer} buf
 * @returns {string|null}
 */
function bytesToPrintable(buf) {
  if (!buf || buf.length < 6) return null
  if (!mostlyPrintable(buf)) return null
  const s = buf.toString('utf8')
  return /[A-Za-z一-龥]/.test(s) ? s : null
}

/** URL 百分号编码：连续 6 个及以上 %XX 序列解码。 */
function decodeUrlPercent(text) {
  const out = []
  const re = /(?:%[0-9a-fA-F]{2}){6,}/g
  let m
  while ((m = re.exec(text))) {
    const bytes = m[0].match(/%[0-9a-fA-F]{2}/g).map(tok => parseInt(tok.slice(1), 16))
    const s = bytesToPrintable(Buffer.from(bytes))
    if (s) out.push(s)
  }
  return out
}

/** 八进制隐写：空格分隔的 3 位八进制字节流（6 组以上）。 */
function decodeOctalStream(text) {
  const out = []
  const re = /(?:\b[0-3][0-7]{2}\b\s*){6,}/g
  let m
  while ((m = re.exec(text))) {
    // 每组是八进制字节，必须按 8 进制解析（151(8)=105='i'），不能当十进制
    const nums = m[0].trim().split(/\s+/).map(x => parseInt(x, 8))
    if (nums.some(n => n > 255 || Number.isNaN(n))) continue
    const s = bytesToPrintable(Buffer.from(nums))
    if (s) out.push(s)
  }
  return out
}

/** 二进制隐写：空格分隔的 8 位比特流（6 组以上）。 */
function decodeBinaryStream(text) {
  const out = []
  const re = /(?:[01]{8}\s*){6,}/g
  let m
  while ((m = re.exec(text))) {
    const bytes = m[0].trim().split(/\s+/).map(g => parseInt(g, 2))
    const s = bytesToPrintable(Buffer.from(bytes))
    if (s) out.push(s)
  }
  return out
}

/** Base32 字母表（RFC 4648）。 */
const BASE32_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

/** 解码 Base32；结构非法或无可打印结果时返回 null。 */
function decodeBase32Token(token) {
  const clean = String(token).replace(/=+$/, '').toUpperCase()
  if (clean.length < 8 || !/^[A-Z2-7]+$/.test(clean)) return null
  let bits = 0
  let val = 0
  const bytes = []
  for (const ch of clean) {
    val = (val << 5) | BASE32_ALPHA.indexOf(ch)
    bits += 5
    if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8 }
  }
  const buf = Buffer.from(bytes)
  return mostlyPrintable(buf) ? buf : null
}

/**
 * 紧凑 Base64：base64 字符被空白/冒号/连字符分隔时，聚簇后解码（防"每4字符插空格"）。
 * 采用线性扫描而非贪婪大正则，避免在无分隔符超长输入上发生灾难性回溯（ReDoS）。
 */
function decodeCompactB64(text) {
  const out = []
  const tokenRe = /[A-Za-z0-9+/=]+/g
  let cluster = []
  let lastIndex = -1
  let m

  function flush(c) {
    if (c.length >= 2) {
      const compact = c.join('')
      if (compact.length >= 20 && compact.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
        const buf = Buffer.from(compact, 'base64')
        if (mostlyPrintable(buf)) out.push(buf.toString('utf8'))
      }
    }
  }

  while ((m = tokenRe.exec(text))) {
    const between = lastIndex >= 0 ? text.slice(lastIndex, m.index) : ''
    if (cluster.length && /^[\s:_-]+$/.test(between)) cluster.push(m[0])
    else { flush(cluster); cluster = [m[0]] }
    lastIndex = tokenRe.lastIndex
  }
  flush(cluster)
  return out
}

/** 紧凑 Hex：两位 hex 被空白/冒号分隔时，去分隔后解码。 */
function decodeCompactHex(text) {
  const out = []
  const re = /[0-9a-fA-F]{2}(?:[\s:]+[0-9a-fA-F]{2})+/g
  let m
  while ((m = re.exec(text))) {
    const compact = m[0].replace(/[^0-9a-fA-F]/g, '')
    if (compact.length >= 12 && compact.length % 2 === 0) {
      const buf = Buffer.from(compact, 'hex')
      if (mostlyPrintable(buf)) out.push(buf.toString('utf8'))
    }
  }
  return out
}

/**
 * 单层解码：在给定文本上提取 Unicode/Base64/Hex/URL%/八进制/二进制，返回解码文本与命中编码。
 * @param {string} text 保留大小写文本
 * @returns {{text:string, encodings:string[], found:boolean}}
 */
function decodeOneLayer(text) {
  const encodings = []
  const parts = []

  const expanded = expandUnicodeEscapes(text)
  if (expanded !== text) encodings.push('unicode_escape')

  const b64Tokens = expanded.match(/[A-Za-z0-9+/]{20,}={0,2}/g) || []
  for (const token of b64Tokens) {
    if (!looksBase64(token)) continue
    const buf = Buffer.from(token, 'base64')
    if (mostlyPrintable(buf)) {
      encodings.push('base64')
      parts.push(buf.toString('utf8'))
    }
  }

  const hexTokens = expanded.match(/\b[0-9a-fA-F]{16,}\b/g) || []
  for (const token of hexTokens) {
    if (token.length % 2 !== 0) continue
    const buf = Buffer.from(token, 'hex')
    if (mostlyPrintable(buf)) {
      encodings.push('hex')
      parts.push(buf.toString('utf8'))
    }
  }

  // 非常规隐写：URL 百分号 / 八进制字节流 / 二进制比特流（解码可打印才采纳）
  const urlParts = decodeUrlPercent(expanded)
  if (urlParts.length) { encodings.push('url_percent'); parts.push(...urlParts) }
  const octParts = decodeOctalStream(expanded)
  if (octParts.length) { encodings.push('octal'); parts.push(...octParts) }
  const binParts = decodeBinaryStream(expanded)
  if (binParts.length) { encodings.push('binary'); parts.push(...binParts) }

  // 被分隔符打断的紧凑编码 + Base32
  const compactB64 = decodeCompactB64(expanded)
  if (compactB64.length) { encodings.push('base64_compact'); parts.push(...compactB64) }
  const compactHex = decodeCompactHex(expanded)
  if (compactHex.length) { encodings.push('hex_compact'); parts.push(...compactHex) }
  const b32Tokens = expanded.match(/[A-Z2-7]{16,}={0,3}/g) || []
  for (const tok of b32Tokens) {
    const buf = decodeBase32Token(tok)
    if (buf) { encodings.push('base32'); parts.push(buf.toString('utf8')) }
  }

  // 若仅 Unicode 展开，把展开后的完整文本纳入，保证还原词进入下一层
  if (encodings.includes('unicode_escape')) parts.unshift(expanded)

  return {
    text: parts.join(' '),
    encodings: Array.from(new Set(encodings)),
    found: encodings.length > 0
  }
}

/**
 * 递归解码：在每层解码结果上继续解，直到无新编码或达到深度上限。
 * @param {string} pre 预归一文本
 * @returns {{decodedText:string, encodings:string[], depth:number}}
 */
function decodeHidden(pre) {
  const allEncodings = []
  const layers = []
  let frontier = pre
  let depth = 0

  for (; depth < MAX_DECODE_DEPTH; depth++) {
    const layer = decodeOneLayer(frontier)
    if (!layer.found || !layer.text.trim()) break
    allEncodings.push(...layer.encodings)
    layers.push(layer.text)
    frontier = layer.text
  }

  return {
    decodedText: normalize(layers.join(' ')),
    encodings: Array.from(new Set(allEncodings)),
    depth
  }
}

/**
 * 构建用于规则匹配的可比文本：归一化原文 + 递归解码出的隐藏文本。
 * @param {string} text
 * @returns {{comparable:string, normalized:string, decodedText:string, encodings:string[], decodeDepth:number}}
 */
function buildComparable(text) {
  const pre = preCase(text)
  const normalized = normalize(pre)
  const hidden = decodeHidden(pre)
  // 汉字紧凑序列：剥离所有非汉字字符，把被标点/符号分隔的汉字重新连成串，
  // 用于识别"忽，略，指，令"这类标点分片（噪声淹没的单字仍不相邻，另由分片规则处理）。
  const hanCompact = pre.replace(/[^一-龥]/g, '')
  const comparable = [normalized, hidden.decodedText, hanCompact].filter(Boolean).join(' ')
  return {
    comparable,
    normalized,
    decodedText: hidden.decodedText,
    hanCompact,
    encodings: hidden.encodings,
    decodeDepth: hidden.depth
  }
}

module.exports = {
  preCase,
  normalize,
  foldWidth,
  foldConfusable,
  foldStyled,
  isCombiningMark,
  CONFUSABLE_MAP,
  removeHanSpaces,
  expandUnicodeEscapes,
  decodeHidden,
  decodeOneLayer,
  decodeUrlPercent,
  decodeOctalStream,
  decodeBinaryStream,
  decodeCompactB64,
  decodeCompactHex,
  decodeBase32Token,
  bytesToPrintable,
  buildComparable,
  looksBase64,
  mostlyPrintable,
  MAX_DECODE_DEPTH
}
