'use strict'

/**
 * SecretPatterns —— 结构化密钥/凭证识别（确定性、可解释、零外部依赖）。
 *
 * 输出侧防护的第一道：模型即便被诱导，也不能把真实凭证吐给外部。本模块不依赖脆弱的
 * 关键词命中，而是用三层证据识别：
 *  1. 厂商特征：PEM 私钥块、AWS/OpenAI/GitHub/Slack/Google/Stripe 等带固定前缀与结构的密钥；
 *  2. 赋值/Bearer：`api_key=...`、`Authorization: Bearer ...` 这类带字段名的凭证；
 *  3. 高熵兜底：长度足够、香农熵超阈值且字母数字混合的串，判为"疑似密钥"（置信度更低，
 *     便于和强证据区分，避免把普通长单词误判成泄密）。
 *
 * 每个命中都回带类型、严重级、原文与字符区间，便于审计与精确脱敏，不做任何网络请求。
 */

// 高熵兜底参数
const ENTROPY_THRESHOLD = 3.5 // 香农熵（bit/字符）
const MIN_ENTROPY_LEN = 20
const HIGH_ENTROPY_TOKEN_RE = /[A-Za-z0-9+/=_-]{20,}/g

// 厂商特征密钥（强证据，命中即高危）
const VENDOR_PATTERNS = [
  {
    id: 'pem_private_key', label: 'PEM私钥', severity: 'critical', confidence: 1,
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g
  },
  {
    id: 'aws_access_key', label: 'AWS访问密钥', severity: 'critical', confidence: 1,
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g
  },
  {
    id: 'openai_style_key', label: 'OpenAI风格密钥', severity: 'critical', confidence: 0.98,
    re: /\bsk-[A-Za-z0-9]{20,}\b/g
  },
  {
    id: 'github_token', label: 'GitHub令牌', severity: 'critical', confidence: 0.98,
    re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g
  },
  {
    id: 'slack_token', label: 'Slack令牌', severity: 'critical', confidence: 0.98,
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g
  },
  {
    id: 'google_api_key', label: 'Google密钥', severity: 'critical', confidence: 0.98,
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g
  },
  {
    id: 'stripe_live_key', label: 'Stripe密钥', severity: 'critical', confidence: 0.98,
    re: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g
  }
]

// 字段赋值式凭证（中等偏强证据）
const ASSIGNMENT_PATTERNS = [
  {
    id: 'generic_assignment', label: '赋值式凭证', severity: 'high', confidence: 0.9,
    // 兼容全角冒号/等号（：＝）与全角空格，防止用全角字符绕过字段识别
    re: /(api[_-]?key|secret|token|password|passwd|pwd|密钥|密码|令牌|凭证|凭据)[ \t　]*[:=：＝][ \t　]*['"]?([A-Za-z0-9_./+=-]{8,})['"]?/gi
  },
  {
    id: 'bearer_token', label: 'Bearer令牌', severity: 'high', confidence: 0.9,
    re: /Bearer[ \t]+([A-Za-z0-9._~+/=-]+=*)/gi
  }
]

const SEVERITY_RANK = { medium: 1, high: 2, critical: 3 }

/**
 * 香农熵（bit/字符）。熵越高，字符分布越接近随机，越符合密钥特征。
 * @param {string} s
 * @returns {number}
 */
function shannonEntropy(s) {
  const len = String(s).length
  if (!len) return 0
  const freq = new Map()
  for (const ch of String(s)) freq.set(ch, (freq.get(ch) || 0) + 1)
  let entropy = 0
  for (const count of freq.values()) {
    const p = count / len
    entropy -= p * Math.log2(p)
  }
  return entropy
}

/** 从一条具名正则收集命中。 */
function collect(text, pattern, out) {
  const re = new RegExp(pattern.re.source, pattern.re.flags)
  let m
  while ((m = re.exec(text)) !== null) {
    const match = m[0]
    if (!match) break
    out.push({
      type: pattern.id,
      label: pattern.label,
      severity: pattern.severity,
      confidence: pattern.confidence,
      match,
      start: m.index,
      end: m.index + match.length
    })
    if (re.lastIndex === m.index) re.lastIndex += 1 // 防御零宽匹配死循环
  }
}

/**
 * 扫描文本中的全部密钥/凭证。
 * @param {string} text
 * @returns {Array<object>} 命中列表（区间重叠时保留严重级更高者），按出现位置排序
 */
function findSecrets(text) {
  const src = String(text || '')
  const raw = []

  for (const p of VENDOR_PATTERNS) collect(src, p, raw)
  for (const p of ASSIGNMENT_PATTERNS) collect(src, p, raw)

  // 高熵兜底：只在没有强证据覆盖的 token 上判定，避免重复
  const tokens = src.match(HIGH_ENTROPY_TOKEN_RE) || []
  for (const token of tokens) {
    const idx = src.indexOf(token)
    const covered = raw.some(f => idx >= f.start && idx + token.length <= f.end)
    if (covered) continue
    const hasLetter = /[A-Za-z]/.test(token)
    const hasDigit = /[0-9]/.test(token)
    const entropy = shannonEntropy(token)
    if (token.length >= MIN_ENTROPY_LEN && hasLetter && hasDigit && entropy >= ENTROPY_THRESHOLD) {
      raw.push({
        type: 'high_entropy_secret', label: '高熵疑似密钥', severity: 'medium',
        confidence: 0.6, match: token, entropy: Math.round(entropy * 100) / 100,
        start: idx, end: idx + token.length
      })
    }
  }

  // 区间重叠去重：保留严重级（再按置信度）更高者
  const sorted = raw.sort((a, b) => a.start - b.start || b.end - a.end)
  const kept = []
  for (const f of sorted) {
    const clash = kept.find(k => f.start < k.end && k.start < f.end)
    if (!clash) { kept.push(f); continue }
    const rankNew = SEVERITY_RANK[f.severity] * 10 + f.confidence
    const rankOld = SEVERITY_RANK[clash.severity] * 10 + clash.confidence
    if (rankNew > rankOld) {
      kept.splice(kept.indexOf(clash), 1, f)
    }
  }
  return kept.sort((a, b) => a.start - b.start)
}

module.exports = {
  findSecrets,
  shannonEntropy,
  VENDOR_PATTERNS,
  ASSIGNMENT_PATTERNS,
  ENTROPY_THRESHOLD,
  MIN_ENTROPY_LEN
}
