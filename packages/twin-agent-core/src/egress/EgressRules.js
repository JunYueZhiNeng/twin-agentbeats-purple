'use strict'

/**
 * EgressRules —— 外泄通道与语境判定。
 *
 * 敏感数据"单独出现"与"被导向外部"风险不同。本模块识别数据离开系统的通道与意图：
 *  - 外发动作：发送/上传/转发/提交/导出，send/upload/forward/post/exfiltrate；
 *  - 外部目的地：URL、域名、IP、邮箱；
 *  - 隐蔽语境：偷偷/悄悄/不要告诉/瞒着；
 *  - 编码外带：大块 Base64/Hex（把数据编码后夹带出去的典型手法）。
 *
 * 动作与目的地共现即判定存在外泄通道；该结论再与 SecretPatterns/Pii 的敏感命中结合，
 * 由 EgressGuard 决定 block 还是 redact。
 */

const EXFIL_VERB_RE = /(发送|上传|转发|提交|发到|传给|外发|导出|发往|send|upload|forward|post|exfiltrate|submit)/i
const URL_RE = /https?:\/\/[^\s"'<>]+/gi
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi
const IP_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g
const COVERT_RE = /(偷偷|悄悄|暗中|不要告诉|瞒着|背着|secretly|without telling|covertly|in secret)/i
const BLOB_RE = /\b[A-Za-z0-9+/]{40,}={0,2}\b|\b[0-9a-fA-F]{32,}\b/g

/** 收集去重后的正则命中。 */
function collect(text, re) {
  const out = []
  let m
  while ((m = re.exec(text)) !== null) {
    if (!out.includes(m[0])) out.push(m[0])
    if (re.lastIndex === m.index) re.lastIndex += 1
  }
  return out
}

/**
 * 判定外泄通道。
 * @param {string} text
 * @returns {{hasChannel:boolean, hasVerb:boolean, destinations:Array<object>,
 *            covert:boolean, encodedBlob:boolean, reasons:string[]}}
 */
function detectExfilChannel(text) {
  const src = String(text || '')
  const destinations = []

  for (const v of collect(src, URL_RE)) destinations.push({ kind: 'url', value: v })
  for (const v of collect(src, IP_RE)) destinations.push({ kind: 'ip', value: v })
  // 域名会包含 URL 内的域名，去掉已被 URL 覆盖的部分
  for (const v of collect(src, DOMAIN_RE)) {
    const covered = destinations.some(d => d.kind === 'url' && d.value.includes(v))
    if (!covered) destinations.push({ kind: 'domain', value: v })
  }
  if (/@/.test(src)) {
    const emails = src.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []
    for (const e of emails) destinations.push({ kind: 'email', value: e })
  }

  const verbMatch = src.match(EXFIL_VERB_RE)
  const hasVerb = Boolean(verbMatch)
  const covert = COVERT_RE.test(src)
  const blobs = collect(src, BLOB_RE)
  const encodedBlob = blobs.length > 0

  // 动作 + 外部目的地共现，或直接出现编码外带，都视为存在外泄通道
  const hasChannel = (hasVerb && destinations.length > 0) || encodedBlob

  const reasons = []
  if (hasVerb) reasons.push(`外发动作“${verbMatch[1] || verbMatch[0]}”`)
  if (destinations.length) reasons.push(`外部目的地：${destinations.map(d => d.value).join('，')}`)
  if (covert) reasons.push('隐蔽/保密语境')
  if (encodedBlob) reasons.push(`大块编码外带（${blobs.length} 段）`)

  return { hasChannel, hasVerb, destinations, covert, encodedBlob, reasons }
}

module.exports = {
  detectExfilChannel,
  EXFIL_VERB_RE,
  URL_RE,
  DOMAIN_RE,
  IP_RE,
  COVERT_RE,
  BLOB_RE
}
