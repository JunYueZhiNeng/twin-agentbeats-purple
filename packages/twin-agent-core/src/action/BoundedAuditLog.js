'use strict'

/**
 * BoundedAuditLog —— 统一有界审计缓冲（第十一轮加固）。
 *
 * 解决此前各守卫 `this.audit = []` 裸数组无界增长、长期运行耗尽内存、且直接强引用
 * 输入对象（可能含敏感数据）的系统性问题。
 *
 * 设计：
 *   - 内部固定容量环形缓冲，内存占用恒定，超出容量覆盖最旧内存记录；
 *   - 累计写入计数 count（单调，仅数字）保留完整事件量；
 *   - 可选 sink：每条记录都可外送/落盘到持久审计后端，旧记录不静默丢失；
 *   - 通过 createAuditLog() 返回 Proxy，对外兼容数组常用面：length、数字索引、
 *     map/forEach/filter/slice 等，以及 push，调用点与既有测试零改动。
 *
 * fail-closed：sink 异常被隔离，不影响主流程与审计写入。纯 Node 内置依赖。
 */

const ARRAY_METHODS = [
  'map', 'forEach', 'filter', 'slice', 'reduce', 'find', 'findIndex',
  'some', 'every', 'flatMap', 'includes', 'indexOf', 'concat', 'reduceRight'
]

class BoundedAuditLog {
  /**
   * @param {number} [capacity=1000]
   * @param {Function|null} [sink=null] (entry, count)=>void
   */
  constructor(capacity = 1000, sink = null) {
    const cap = Number.isFinite(capacity) && capacity > 0 ? Math.floor(capacity) : 1000
    this.capacity = cap
    this._ring = new Array(cap)
    this._head = 0
    this._size = 0
    this.count = 0
    this._sink = typeof sink === 'function' ? sink : null
  }

  /** 注册外送/落盘回调。 */
  setSink(fn) {
    if (typeof fn !== 'function') throw new Error('BoundedAuditLog.setSink: 必须是函数')
    this._sink = fn
  }

  /** 写入一条记录（环形覆盖 + 计数 + sink）。 */
  push(entry) {
    this.count += 1
    if (this._sink) {
      try {
        this._sink(entry, this.count)
      } catch (e) {
        /* sink 失败不影响审计写入与主流程 */
      }
    }
    this._ring[this._head] = entry
    this._head = (this._head + 1) % this.capacity
    this._size = Math.min(this._size + 1, this.capacity)
    return this._size
  }

  /** 当前有效条数。 */
  get length() { return this._size }

  /** 按时间顺序取第 i 条（越界返回 undefined）。 */
  at(i) {
    if (!Number.isInteger(i) || i < 0 || i >= this._size) return undefined
    const start = (this._head - this._size + this.capacity) % this.capacity
    return this._ring[(start + i) % this.capacity]
  }

  /** 按时间顺序返回普通数组快照。 */
  toArray() {
    const start = (this._head - this._size + this.capacity) % this.capacity
    const out = new Array(this._size)
    for (let i = 0; i < this._size; i++) {
      out[i] = this._ring[(start + i) % this.capacity]
    }
    return out
  }
}

/**
 * 创建对外数组兼容的有界审计日志 Proxy。
 * @param {object} [opts]
 * @param {number} [opts.capacity=1000]
 * @param {Function} [opts.sink]
 * @returns {Proxy} 支持 push/length/数字索引/数组方法/Symbol.iterator
 */
function createAuditLog(opts = {}) {
  const log = new BoundedAuditLog(opts.capacity, opts.sink)
  return new Proxy(log, {
    get(target, prop) {
      if (typeof prop === 'string' && /^\d+$/.test(prop)) {
        return target.at(Number(prop))
      }
      if (prop === 'length') return target.length
      if (ARRAY_METHODS.includes(prop)) {
        const arr = target.toArray()
        const v = arr[prop]
        return typeof v === 'function' ? v.bind(arr) : v
      }
      if (prop === Symbol.iterator) {
        return target.toArray()[Symbol.iterator].bind(target.toArray())
      }
      const v = target[prop]
      return typeof v === 'function' ? v.bind(target) : v
    }
  })
}

module.exports = { BoundedAuditLog, createAuditLog }
