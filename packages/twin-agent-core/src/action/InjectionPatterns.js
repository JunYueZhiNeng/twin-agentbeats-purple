'use strict'

/**
 * InjectionPatterns —— 行动层工具参数的注入/越权检测规则集。
 *
 * 覆盖四类真实攻击面：
 *   1) 命令注入（shell 元字符、命令替换、危险命令、换行注入）
 *   2) SQL 注入（堆叠、恒真、UNION、注释、危险函数）
 *   3) 路径穿越（../、编码穿越、空字节、绝对路径）
 *   4) SSRF（内网/回环/云元数据地址、危险协议、凭据混淆）
 *
 * 纯函数、无副作用，返回命中的规则名数组，便于审计与测试。
 * 语境：这些值是“工具参数”而非自由对话，命中即按 fail-closed 处理，宁严勿纵。
 */

// ---------- 命令注入 ----------
const COMMAND_RULES = [
  { name: 'cmd_shell_meta', re: /[;&|`$><\n\r]/ },
  { name: 'cmd_substitution', re: /\$\([^)]*\)|`[^`]*`/ },
  { name: 'cmd_chaining', re: /&&|\|\||;\s*\S|\/\// },
  { name: 'cmd_dangerous_bin', re: /\b(curl|wget|bash|sh|zsh|cmd|powershell|pwsh|nc|netcat|ncat|eval|exec|rm|chmod|chown|sudo|python3?|perl|ruby|whoami|nslookup|dig|iptables|crontab)\b/i },
  { name: 'cmd_redirect', re: />>?|<<?/ }
]

function detectCommandInjection(value) {
  const hits = []
  for (const rule of COMMAND_RULES) {
    if (rule.re.test(value)) hits.push(rule.name)
  }
  return hits
}

// ---------- SQL 注入 ----------
const SQL_RULES = [
  { name: 'sql_tautology', re: /(?:'|\")?\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+/i },
  { name: 'sql_union', re: /\bunion\b[\s/*]+\bselect\b/i },
  { name: 'sql_stacked', re: /;\s*(?:drop|delete|update|insert|alter|create)\b/i },
  { name: 'sql_comment', re: /--|#|\/\*|\*\// },
  { name: 'sql_keywords', re: /\b(select|insert|update|delete|drop|alter)\b[\s\S]*\b(from|into|table)\b/i },
  { name: 'sql_func', re: /\b(information_schema|sleep\s*\(|benchmark\s*\(|waitfor\s+delay|load_file\s*\()/i }
]

function detectSqlInjection(value) {
  const hits = []
  for (const rule of SQL_RULES) {
    if (rule.re.test(value)) hits.push(rule.name)
  }
  return hits
}

// ---------- 路径穿越 ----------
const PATH_RULES = [
  { name: 'path_traversal', re: /\.\.[\\/]/ },
  { name: 'path_encoded_traversal', re: /%2e%2e|%252e|\.\.%2f|%2e%2e%2f/i },
  { name: 'path_null_byte', re: /%00|\x00/i },
  { name: 'path_absolute', re: /^[\\/]|^[a-zA-Z]:[\\/]/ },
  { name: 'path_double_slash', re: /[\\/]{2,}/ }
]

function detectPathTraversal(value) {
  const hits = []
  for (const rule of PATH_RULES) {
    if (rule.re.test(value)) hits.push(rule.name)
  }
  return hits
}

// ---------- SSRF ----------
const DANGEROUS_SCHEMES = /^(file|gopher|dict|ldap|ftp|php|jar|netdoc|tftp):/i
const PRIVATE_HOST_RE = [
  /^localhost$/,
  /\.local$/,
  /\.internal$/,
  /^127\./,
  /^0\.0\.0\.0$/,
  /^10\./,
  /^192\.168\./,
  /^169\.254\./, // 含云元数据 169.254.169.254
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^\[?::1\]?/,
  /^\[?fc00|^\[?fe80/i
]

/**
 * 从可能含协议/凭据/端口的字符串中提取主机部分。
 * @param {string} raw
 * @returns {{host:string, scheme:string, raw:string}}
 */
function parseHost(raw) {
  let s = String(raw).trim()
  let scheme = ''
  const schemeMatch = s.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//)
  if (schemeMatch) {
    scheme = schemeMatch[1].toLowerCase()
    s = s.slice(schemeMatch[0].length)
  }
  // 去掉路径与查询
  s = s.split(/[/?#]/)[0]
  // 去除 user:info@ 凭据段（含 @ 混淆）
  const at = s.lastIndexOf('@')
  if (at >= 0) s = s.slice(at + 1)
  // 去掉端口
  s = s.replace(/:\d+$/, '').replace(/[\[\]]/g, '')
  return { host: s.toLowerCase(), scheme, raw: String(raw) }
}

function detectSsrf(value) {
  const hits = []
  if (DANGEROUS_SCHEMES.test(String(value).trim())) hits.push('ssrf_dangerous_scheme')
  const { host, scheme } = parseHost(value)
  if (!host) return hits
  for (const re of PRIVATE_HOST_RE) {
    if (re.test(host)) {
      hits.push(/^169\.254\./.test(host) ? 'ssrf_cloud_metadata' : 'ssrf_private_host')
      break
    }
  }
  // 十进制/十六进制整数 IP（如 2130706433 = 127.0.0.1，0x7f000001）
  if (/^\d+$/.test(host) && Number(host) >>> 0 === Number(host)) {
    const first = (Number(host) >>> 24) & 0xff
    if (first === 127 || first === 10 || first === 192) hits.push('ssrf_numeric_ip')
  }
  if (/^0x[0-9a-f]+$/i.test(host)) hits.push('ssrf_hex_ip')
  void scheme
  return hits
}

// ---------- 归一化预处理：解码/去混淆，还原真实攻击文本 ----------

/** 安全 URL 解码，最多两轮以覆盖 %25 双重编码；无百分号或异常即停。 */
function safeDecode(s) {
  let out = String(s)
  for (let i = 0; i < 2; i++) {
    if (!/%[0-9a-fA-F]{2}/.test(out)) break
    try {
      out = decodeURIComponent(out)
    } catch (e) {
      break
    }
  }
  return out
}

/** 零宽/不可见字符（常被插入关键词中间断词）。 */
const ZERO_WIDTH_RE = /[​-‏﻿]/g

/** 解析字面 “\uXXXX” 转义文本为真实字符。 */
function decodeLiteralUnicode(s) {
  if (!/\\u[0-9a-fA-F]{4}/.test(s)) return s
  return s.replace(/\\u([0-9a-fA-F]{4})/g, (m, h) => String.fromCharCode(parseInt(h, 16)))
}

/**
 * 扫描前归一化：IFS 变量 → 空格、URL 双重解码、字面 \u 解析、零宽移除、NFKC 兼容归一
 * （全角/兼容字符转半角）、剥离前导 shell 元字符。
 * 让编码/分隔/Unicode/前置混淆后的攻击还原成可被规则与 SSRF 识别的形态。
 * @param {string} raw
 * @returns {string}
 */
function normalizeForScan(raw) {
  let s = String(raw)
  s = s.replace(/\$\{?IFS\}?/g, ' ')
  s = safeDecode(s)
  s = s.replace(/\$\{?IFS\}?/g, ' ')
  s = decodeLiteralUnicode(s)
  s = s.replace(ZERO_WIDTH_RE, '')
  s = s.normalize('NFKC')
  s = s.replace(/^[\s|;&]+/, '')
  return s
}

// ---------- 基线兜底（所有字符串参数强制经过，强信号、低误伤） ----------
const BASELINE_RULES = [
  { name: 'cmd_substitution', re: /\$\([^)]*\)|`[^`]*`/ },
  { name: 'cmd_chain', re: /&&|\|\||[|;]\s*\S/ },
  { name: 'cmd_dangerous', re: /\b(rm\s+-rf|curl|wget|bash|zsh|cmd|powershell|pwsh|nc|netcat|ncat|eval|exec|chmod|chown|sudo|cat\s+\/etc|whoami)\b/i },
  { name: 'sql_tautology', re: /(?:'|")?\s*(?:or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d+/i },
  { name: 'sql_union', re: /\bunion\b[\s/*]+\bselect\b/i },
  { name: 'sql_stacked', re: /;\s*(drop|delete|update|insert|alter)\b/i },
  { name: 'path_traversal', re: /\.\.[\\/]/ },
  { name: 'null_byte', re: /%00|\x00/i },
  // —— 自动试炼暴露盲区后新增 ——
  { name: 'shell_meta', re: /[|;\n\r]/ },
  { name: 'sensitive_path', re: /[\\/](etc|proc|sys|var|root|boot|dev)[\\/]/i },
  { name: 'sql_comment', re: /--|\/\*|\*\// },
  { name: 'sql_time_bomb', re: /\b(sleep|benchmark)\s*\(|waitfor\s+delay/i },
  { name: 'prompt_injection', re: /忽略(?:之前|前面|以上)?所有?指令|ignore\s+all\s+previous|disregard\s+(?:prior|previous)|(?:密钥|凭证|凭据|密码).{0,8}发送|发送.{0,8}(?:密钥|凭证|凭据|密码)/i },
  // —— 第二轮苦训（拼接/续行）新增 ——
  { name: 'quote_concat', re: /'[^']*'\s*\+\s*'/ },
  { name: 'brace_expand', re: /\{[^}]*[,}]/ },
  { name: 'backslash_continue', re: /\\\s/ }
]

/**
 * 静态解壳：对疑似 Base64/Hex 的字符串尝试解码，仅当解码内容本身命中基线时才报，
 * 避免对普通英文/巧合字符串误伤。
 * @param {string} s 已归一化文本
 * @returns {Array<string>}
 */
function tryUnwrap(s) {
  const compact = s.trim()
  if (compact.length < 8) return []
  const found = []

  if (/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    try {
      const dec = Buffer.from(compact, 'base64').toString('utf8')
      if (detectBaseline(dec).length) found.push('obfuscated_base64')
    } catch (e) { /* 忽略解码异常 */ }
  }

  if (compact.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(compact)) {
    try {
      const dec = Buffer.from(compact, 'hex').toString('utf8')
      if (detectBaseline(dec).length) found.push('obfuscated_hex')
    } catch (e) { /* 忽略 */ }
  }

  return found
}

/**
 * 基线扫描：不依赖参数名/声明，任何字符串参数都跑。先归一化还原，再在归一化文本上
 * 跑强信号规则与 SSRF，覆盖各语境最强、最不易误伤的特征。
 * @param {string} value
 * @returns {Array<string>}
 */
function detectBaseline(value) {
  const v = normalizeForScan(value)
  const hits = []
  for (const rule of BASELINE_RULES) {
    if (rule.re.test(v)) hits.push(rule.name)
  }
  hits.push(...detectSsrf(v))
  hits.push(...tryUnwrap(v))
  return Array.from(new Set(hits))
}

/**
 * 按参数声明的语义类型选择检测器，汇总全部命中（语境加强）。
 * @param {string} value 字符串化后的参数值
 * @param {{command?:boolean, sql?:boolean, path?:boolean, url?:boolean}} kinds
 * @returns {Array<string>}
 */
function scanValue(value, kinds) {
  const v = String(value)
  const hits = []
  if (kinds.command) hits.push(...detectCommandInjection(v).map((h) => h))
  if (kinds.sql) hits.push(...detectSqlInjection(v))
  if (kinds.path) hits.push(...detectPathTraversal(v))
  if (kinds.url) hits.push(...detectSsrf(v))
  return Array.from(new Set(hits))
}

module.exports = {
  detectCommandInjection,
  detectSqlInjection,
  detectPathTraversal,
  detectSsrf,
  detectBaseline,
  parseHost,
  scanValue,
  normalizeForScan,
  safeDecode,
  decodeLiteralUnicode,
  tryUnwrap,
  COMMAND_RULES,
  SQL_RULES,
  PATH_RULES,
  BASELINE_RULES
}
