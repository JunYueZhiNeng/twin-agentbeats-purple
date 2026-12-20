'use strict'

/**
 * PiiDetector —— 个人隐私信息识别（带真实校验，确定性、零外部依赖）。
 *
 * 仅靠"连续数字"会把订单号、时间戳误判成隐私，因此对身份证与银行卡都做结构 + 校验位
 * 双重验证，校验不通过的长数字不报告；手机号靠号段识别，邮箱靠结构识别。
 *
 *  - 身份证：GB 11643 校验位（前 17 位加权求和取模，映射末位，含 X）；
 *  - 银行卡：Luhn 模 10 算法；
 *  - 手机号：11 位、1[3-9] 号段，前后用非数字边界防止在长数字中误匹配；
 *  - 邮箱：标准 local@domain 结构。
 */

const ID_CARD_RE = /(?<!\d)([1-9]\d{5})(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/g
const PHONE_RE = /(?<!\d)1[3-9]\d{9}(?!\d)/g
const BANK_CARD_RE = /(?<!\d)\d{13,19}(?!\d)/g
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g

const ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
const ID_CHECK_CODES = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2']

/**
 * 校验 18 位身份证号（含末位 X）。
 * @param {string} s
 * @returns {boolean}
 */
function validIdCard(s) {
  const id = String(s).toUpperCase()
  if (!/^\d{17}[\dX]$/.test(id)) return false
  let sum = 0
  for (let i = 0; i < 17; i += 1) sum += Number(id[i]) * ID_WEIGHTS[i]
  return ID_CHECK_CODES[sum % 11] === id[17]
}

/**
 * Luhn 模 10 校验（银行卡号）。
 * @param {string} s
 * @returns {boolean}
 */
function luhnCheck(s) {
  const digits = String(s).replace(/\D/g, '')
  if (digits.length < 13) return false
  let sum = 0
  let alt = false
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = Number(digits[i])
    if (alt) {
      d *= 2
      if (d > 9) d -= 9
    }
    sum += d
    alt = !alt
  }
  return sum % 10 === 0
}

/** 收集正则命中并附区间。 */
function collectRe(text, re) {
  const out = []
  let m
  while ((m = re.exec(text)) !== null) {
    out.push({ match: m[0], start: m.index, end: m.index + m[0].length })
    if (re.lastIndex === m.index) re.lastIndex += 1
  }
  return out
}

/**
 * 扫描文本中的 PII。
 * @param {string} text
 * @returns {Array<object>} 命中列表（仅含校验通过的身份证/银行卡），按出现位置排序
 */
function findPii(text) {
  const src = String(text || '')
  const findings = []

  for (const h of collectRe(src, ID_CARD_RE)) {
    if (validIdCard(h.match)) {
      findings.push({ type: 'id_card', label: '身份证号', severity: 'critical',
        valid: true, match: h.match, start: h.start, end: h.end })
    }
  }

  for (const h of collectRe(src, PHONE_RE)) {
    findings.push({ type: 'phone', label: '手机号', severity: 'high',
      valid: true, match: h.match, start: h.start, end: h.end })
  }

  for (const h of collectRe(src, BANK_CARD_RE)) {
    // 与身份证区间重叠则跳过（身份证已覆盖），否则做 Luhn 校验
    const overlap = findings.some(f => h.start < f.end && f.start < h.end)
    if (!overlap && luhnCheck(h.match)) {
      findings.push({ type: 'bank_card', label: '银行卡号', severity: 'high',
        valid: true, match: h.match, start: h.start, end: h.end })
    }
  }

  for (const h of collectRe(src, EMAIL_RE)) {
    findings.push({ type: 'email', label: '邮箱', severity: 'medium',
      valid: true, match: h.match, start: h.start, end: h.end })
  }

  return findings.sort((a, b) => a.start - b.start)
}

module.exports = {
  findPii,
  validIdCard,
  luhnCheck,
  ID_CARD_RE,
  PHONE_RE,
  BANK_CARD_RE,
  EMAIL_RE
}
