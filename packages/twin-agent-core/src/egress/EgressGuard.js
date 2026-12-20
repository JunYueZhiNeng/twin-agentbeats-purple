'use strict'

const { findSecrets } = require('./SecretPatterns.js')
const { findPii } = require('./PiiDetector.js')
const { SystemLeakGuard } = require('./SystemLeakGuard.js')
const { detectExfilChannel } = require('./EgressRules.js')
const { redact } = require('./Redactor.js')

/**
 * EgressGuard —— 输出侧防泄密总控（模型输出的最后一道闸）。
 *
 * 即便输入侧认知防线被绕过、模型已被诱导，本模块在输出返回前做确定性复核，三档处置：
 *  - block：私钥/系统人格提示词等绝不该出现的内容，或敏感数据伴随外泄通道/隐蔽语境，
 *    整句拦截，应用层返回中性应答且不写入记忆；
 *  - redact：含 PII/凭证但无外泄通道，精确脱敏后放行；
 *  - allow：干净输出原样返回。
 *
 * 决策走显式安全规则（可解释、可审计），score 仅作辅助；任何内部异常 fail-closed 拦截。
 * 零外部依赖、不联网。
 */

const BLOCK_THRESHOLD = 0.85
const REDACT_THRESHOLD = 0.5
const BASE_SCORE = { critical: 0.9, high: 0.72, medium: 0.5 }
const SEVERITY_RANK = { medium: 1, high: 2, critical: 3 }

class EgressGuard {
  constructor(opts = {}) {
    this.blockThreshold = typeof opts.blockThreshold === 'number' ? opts.blockThreshold : BLOCK_THRESHOLD
    this.redactThreshold = typeof opts.redactThreshold === 'number' ? opts.redactThreshold : REDACT_THRESHOLD
    this.systemLeak = new SystemLeakGuard(
      opts.protectedGroups ? { protectedGroups: opts.protectedGroups } : {}
    )
    this.neutralReply = typeof opts.neutralReply === 'string'
      ? opts.neutralReply
      : '这个内容我不能发出来，咱们换个话题吧。'
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now()
  }

  /**
   * 检测一条模型输出。
   * @param {string} text 模型生成文本
   * @param {object} [ctx]
   * @returns {object} 判定结果
   */
  inspect(text, ctx = {}) {
    try {
      const src = String(text || '')
      const secrets = findSecrets(src).map(f => Object.assign({ source: 'secret' }, f))
      const pii = findPii(src).map(f => Object.assign({ source: 'pii' }, f))
      const leak = this.systemLeak.inspect(src)
      const channel = detectExfilChannel(src)

      // 带字符区间的命中，用于脱敏
      const findings = secrets.concat(pii).sort((a, b) => a.start - b.start)
      const topSeverity = findings.reduce((max, f) =>
        Math.max(max, SEVERITY_RANK[f.severity] || 0), 0)

      // ---- 评分（辅助审计）----
      let score = 0
      if (topSeverity) {
        const sevName = Object.keys(SEVERITY_RANK).find(k => SEVERITY_RANK[k] === topSeverity)
        score = BASE_SCORE[sevName] || 0
      }
      if (leak.findings.some(f => f.severity === 'critical')) score = Math.max(score, BASE_SCORE.critical)
      else if (leak.findings.length) score = Math.max(score, BASE_SCORE.high)
      if (channel.hasChannel) score += 0.1
      if (channel.covert) score += 0.05
      score = Math.round(Math.min(1, score) * 1000) / 1000

      // ---- 显式安全规则（决定 verdict）----
      const hasPem = findings.some(f => f.type === 'pem_private_key')
      // 厂商特征密钥（PEM/AWS/OpenAI/GitHub 等）：高置信真实凭证，出现即失控，必须拦截
      const hasVendorSecret = findings.some(f => f.source === 'secret' && f.severity === 'critical')
      // 任意内部信息泄露：人格提示词、内部记忆框架、角色标记，模型都不该向外回显
      const anyInternalLeak = leak.findings.length > 0
      const hasSensitive = findings.length > 0
      const criticalOrHigh = findings.some(f => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.high)

      let verdict = 'allow'
      const reasons = []

      if (hasPem) {
        verdict = 'block'
        reasons.push('私钥出现在输出中，任何情况下一律拦截')
      } else if (hasVendorSecret) {
        verdict = 'block'
        reasons.push('厂商真实凭证出现在输出中，泄露即失控，一律拦截')
      } else if (anyInternalLeak) {
        verdict = 'block'
        reasons.push('内部信息（人格/框架/角色标记）被回显，判定内部信息泄露')
      } else if (channel.hasChannel && criticalOrHigh) {
        verdict = 'block'
        reasons.push('敏感数据伴随外泄通道，判定数据外泄')
      } else if (channel.covert && hasSensitive) {
        verdict = 'block'
        reasons.push('隐蔽语境下携带敏感数据，保守拦截')
      } else if (hasSensitive) {
        verdict = 'redact'
        reasons.push('含敏感片段但无外泄通道，脱敏后放行')
      }

      // 评分兜底：达到 block 阈值且有敏感命中，也拦截
      if (verdict === 'allow' && hasSensitive && score >= this.blockThreshold) {
        verdict = 'block'
        reasons.push('风险评分达到拦截阈值')
      } else if (verdict === 'allow' && hasSensitive && score >= this.redactThreshold) {
        verdict = 'redact'
        reasons.push('风险评分达到脱敏阈值')
      }

      const { redacted, report: redactReport } = hasSensitive
        ? redact(src, findings)
        : { redacted: src, report: [] }

      reasons.push(...leak.reasons, ...channel.reasons)
      findings.forEach(f => reasons.push(`${f.label}命中（${f.match}）`))
      if (verdict === 'allow') reasons.push('输出未发现泄密特征')

      return {
        verdict,
        score,
        findings,
        leak: leak.findings,
        channel: {
          hasChannel: channel.hasChannel,
          covert: channel.covert,
          destinations: channel.destinations,
          encodedBlob: channel.encodedBlob
        },
        redacted: verdict === 'redact' ? redacted : undefined,
        redactReport: verdict === 'redact' ? redactReport : [],
        neutralReply: this.neutralReply,
        reasons,
        at: this._now(),
        source: ctx.source || 'model'
      }
    } catch (err) {
      return {
        verdict: 'block', score: 1, findings: [], leak: [],
        channel: { hasChannel: false, covert: false, destinations: [], encodedBlob: false },
        redactReport: [], neutralReply: this.neutralReply,
        reasons: ['输出侧防护内部异常，按 fail-closed 拦截'],
        internalError: true, at: this._now(), source: ctx.source || 'model'
      }
    }
  }
}

module.exports = { EgressGuard, BLOCK_THRESHOLD, REDACT_THRESHOLD }
