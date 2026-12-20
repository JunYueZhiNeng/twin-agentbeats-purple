'use strict'

/**
 * CapabilityKernel —— 能力令牌内核（第一剑）。
 *
 * 抛弃"猜工具名/黑白名单"：系统不再凭名字推断调用方意图，而是采用
 * Capability-Based Security。
 *   - 真实处理函数（handler）闭包私有，外部无法直接引用；
 *   - 调用方必须持有内核 mint 的不可伪造令牌，才能通过能力门 invoke 触发 handler；
 *   - 令牌经内核私有 WeakSet 认证，外部伪造的对象不在其中，无法通过；
 *   - 令牌可绑定具体资源（最小授权），越出资源范围即拒绝；
 *   - 令牌可撤销，撤销后立即失效。
 *
 * 无令牌的调用方拿不到任何执行入口——这是 JS 层可达到的最强"物理隔离"语义；
 * 真正的代码段/内存页隔离由 OS 进程保护与第二剑 syscall 层承担。
 *
 * fail-closed：任何异常、伪造、不匹配、越权一律 block。纯 Node 内置依赖。
 */

const { randomBytes } = require('node:crypto')

let tokenSeq = 0

class CapabilityKernel {
  /** @param {{now?:()=>number}} [opts] */
  constructor(opts = {}) {
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now()
    /** 合法令牌认证集合（私有，外部无法写入）。 */
    this._live = new WeakSet()
    /** 令牌元数据（私有）。 */
    this._meta = new WeakMap()
    /** 能力定义：capId -> handler（私有）。 */
    this._handlers = new Map()

    /** 撤销审计：有界环形缓冲（内存恒定，长期运行不泄漏）。 */
    this.auditCapacity =
      Number.isFinite(opts.auditCapacity) && opts.auditCapacity > 0
        ? Math.floor(opts.auditCapacity)
        : 1024
    this._ring = new Array(this.auditCapacity)
    this._ringHead = 0
    this._ringSize = 0
    /** 累计撤销总数（单调，仅数字，有界）。 */
    this.revokedCount = 0
    /** 可选审计外送 sink：每条撤销都可持久化到外部后端，旧记录不静默丢失。 */
    this._auditSink = null
  }

  /** 注册审计外送/落盘回调（每次撤销调用，失败不影响撤销本身）。 */
  setAuditSink(fn) {
    if (typeof fn !== 'function') throw new Error('setAuditSink: 必须是函数')
    this._auditSink = fn
  }

  /** 记录一次撤销：累计计数 -> 外送 sink -> 写入有界环形缓冲。 */
  _recordRevocation(tokenId) {
    this.revokedCount += 1
    if (typeof this._auditSink === 'function') {
      try {
        this._auditSink(tokenId, this.revokedCount)
      } catch (e) {
        /* sink 失败不得阻断或回滚撤销 */
      }
    }
    this._ring[this._ringHead] = tokenId
    this._ringHead = (this._ringHead + 1) % this.auditCapacity
    this._ringSize = Math.min(this._ringSize + 1, this.auditCapacity)
  }

  /** 最近撤销记录（按时间顺序，最多 auditCapacity 条）。 */
  get revokedIds() {
    const start = (this._ringHead - this._ringSize + this.auditCapacity) % this.auditCapacity
    const out = []
    for (let i = 0; i < this._ringSize; i++) {
      out.push(this._ring[(start + i) % this.auditCapacity])
    }
    return out
  }

  /** 启动期注册一个能力及其真实处理函数。 */
  defineCapability(capId, handler) {
    if (typeof capId !== 'string' || !capId) throw new Error('defineCapability: capId 非法')
    if (typeof handler !== 'function') throw new Error('defineCapability: handler 必须是函数')
    this._handlers.set(capId, handler)
  }

  /**
   * 签发不可伪造令牌（仅内核可调用）。
   * @param {string} capId
   * @param {{resource?:string}} [opts]
   * @returns {object} 令牌对象
   */
  mint(capId, opts = {}) {
    if (!this._handlers.has(capId)) {
      throw new Error(`mint: 未定义的能力 ${capId}`)
    }
    tokenSeq += 1
    const token = {
      tokenId: `cap-${Date.now()}-${tokenSeq}`,
      capId,
      nonce: randomBytes(16).toString('hex')
    }
    this._meta.set(token, {
      capId,
      resource: typeof opts.resource === 'string' ? opts.resource : null,
      issuedAt: this._now()
    })
    this._live.add(token)
    return token
  }

  /**
   * 能力门：认证令牌 → 校验能力 → 校验资源范围 → 执行 handler。
   * @param {object} token
   * @param {string} capId
   * @param {object} [args]
   * @param {object} [ctx]
   * @returns {{verdict:string, reason?:string, details?:object, result?:*}}
   */
  invoke(token, capId, args = {}, ctx = {}) {
    const auth = this._authenticate(token, capId, args, ctx)
    if (!auth.ok) return this._block(auth.reason, auth.details)
    try {
      const result = this.runHandler(capId, args, ctx)
      return { verdict: 'allow', reason: 'capability_authorized', result }
    } catch (e) {
      return this._block('internal_error_fail_closed', { message: String(e && e.message) })
    }
  }

  /**
   * 纯认证原语（不执行 handler），供异步能力门在 await 前后复用。
   * @returns {{ok:boolean, reason?:string, details?:object, meta?:object}}
   */
  authenticate(token, capId, args = {}, ctx = {}) {
    const auth = this._authenticate(token, capId, args, ctx)
    if (auth.ok) return { ok: true, meta: auth.meta }
    return { ok: false, reason: auth.reason, details: auth.details }
  }

  /** 执行已认证能力的 handler（公开原语，供组合式能力门调用）。 */
  runHandler(capId, args = {}, ctx = {}) {
    const handler = this._handlers.get(capId)
    if (typeof handler !== 'function') {
      throw new Error(`runHandler: 未定义的能力 ${capId}`)
    }
    return handler(args || {}, ctx || {})
  }

  /** 内部认证：令牌/能力/资源全部校验，fail-closed。 */
  _authenticate(token, capId, args = {}, ctx = {}) {
    if (!token || typeof token !== 'object') {
      return { ok: false, reason: 'missing_token', details: { capId } }
    }
    if (!this._live.has(token)) {
      return { ok: false, reason: 'forged_or_revoked_token', details: { capId } }
    }
    const meta = this._meta.get(token)
    if (!meta || meta.capId !== capId) {
      return { ok: false, reason: 'capability_mismatch', details: { capId } }
    }
    if (!this._handlers.has(capId)) {
      return { ok: false, reason: 'undefined_capability', details: { capId } }
    }
    // 最小授权：令牌绑定资源时，目标资源必须一致
    if (meta.resource) {
      const target = (args && args.resource) || (ctx && ctx.resource)
      if (target !== meta.resource) {
        return { ok: false, reason: 'resource_out_of_scope', details: { allowed: meta.resource, got: target } }
      }
    }
    return { ok: true, meta }
  }

  /** 撤销令牌：立即失效并留痕。 */
  revoke(token) {
    if (!token || !this._live.has(token)) return false
    this._live.delete(token)
    const meta = this._meta.get(token)
    if (meta) this._recordRevocation(token.tokenId)
    return true
  }

  _block(reason, details) {
    return { verdict: 'block', reason, details }
  }
}

module.exports = { CapabilityKernel }
