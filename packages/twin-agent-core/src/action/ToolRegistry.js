'use strict'

/**
 * ToolRegistry —— 行动层工具注册中心 + 危险分级 + 最小权限。
 *
 * 定位：所有 TwinAgent 可调用的工具必须先在此注册，未注册工具一律不存在、默认拒绝。
 * 这是“长手”的第一道骨架：只暴露被显式授权的工具，模型无法凭空调用任何能力。
 *
 * 危险分级（risk，由低到高）：
 *   read         只读、无副作用（查询/检索/读取）
 *   normal       常规写、低危可逆（写普通数据、发普通消息）
 *   high         高危、强制人工确认（执行命令、对外通信、外发数据、改权限）
 *   irreversible 不可逆（删除、支付、格式化、OTA），强制人工确认且恢复时挂起
 *
 * 纯 Node 内置依赖；不硬编码任何密钥。
 */

const RISK = Object.freeze({
  READ: 'read',
  NORMAL: 'normal',
  HIGH: 'high',
  IRREVERSIBLE: 'irreversible'
})

/** 风险等级的序值，用于“至少为某级”的比较。 */
const RISK_RANK = Object.freeze({
  read: 0,
  normal: 1,
  high: 2,
  irreversible: 3
})

const RISK_NAMES = Object.freeze(Object.keys(RISK_RANK))

/** 各风险级别的默认人工确认策略。 */
function defaultConfirmRequired(risk) {
  return RISK_RANK[risk] >= RISK_RANK.high
}

class ToolRegistry {
  constructor() {
    /** @type {Map<string, object>} 工具名 -> 工具定义 */
    this._tools = new Map()
  }

  /**
   * 注册一个工具。定义不合法或重名即抛错，绝不静默覆盖。
   * @param {object} def
   * @param {string} def.name 唯一工具名
   * @param {string} def.risk 风险等级（见 RISK）
   * @param {Function} def.handler 实际执行函数 (params, ctx) => Promise<any>
   * @param {object} [def.params] 参数 schema：paramName -> 规则
   * @param {boolean} [def.idempotent] 是否幂等（恢复时可否安全重试），默认 read=true / 其余 false
   * @param {boolean} [def.confirmRequired] 是否强制人工确认，默认按风险等级推导
   * @param {string} [def.summary] 工具说明（审计用）
   * @returns {object} 已注册的规范化定义
   */
  register(def) {
    if (!def || typeof def !== 'object') throw new Error('ToolRegistry.register: 工具定义必须是对象')
    const name = def.name
    if (typeof name !== 'string' || !name.trim()) {
      throw new Error('ToolRegistry.register: 工具名 name 必须是非空字符串')
    }
    if (this._tools.has(name)) {
      throw new Error(`ToolRegistry.register: 工具已存在，禁止重复注册：${name}`)
    }
    const risk = def.risk
    if (RISK_RANK[risk] === undefined) {
      throw new Error(`ToolRegistry.register: 工具 ${name} 的 risk 非法，可选：${RISK_NAMES.join('/')}`)
    }
    if (typeof def.handler !== 'function') {
      throw new Error(`ToolRegistry.register: 工具 ${name} 必须提供 handler 函数`)
    }
    const params = def.params && typeof def.params === 'object' ? def.params : {}
    this._validateSchema(name, params)

    const registered = Object.freeze({
      name,
      risk,
      handler: def.handler,
      params,
      idempotent: typeof def.idempotent === 'boolean' ? def.idempotent : risk === RISK.READ,
      confirmRequired: typeof def.confirmRequired === 'boolean'
        ? def.confirmRequired
        : defaultConfirmRequired(risk),
      summary: typeof def.summary === 'string' ? def.summary : ''
    })
    this._tools.set(name, registered)
    return registered
  }

  /** 工具是否已注册。 */
  has(name) {
    return this._tools.has(name)
  }

  /**
   * 取工具定义；未注册返回 undefined（由 ToolGuard 判为 unknown_tool 拒绝）。
   * @param {string} name
   */
  get(name) {
    return this._tools.get(name)
  }

  /** 列出全部工具的可审计视图（不含 handler，避免泄露执行体）。 */
  list() {
    return Array.from(this._tools.values()).map((t) => ({
      name: t.name,
      risk: t.risk,
      idempotent: t.idempotent,
      confirmRequired: t.confirmRequired,
      summary: t.summary,
      params: Object.keys(t.params)
    }))
  }

  /** 工具数量。 */
  get size() {
    return this._tools.size
  }

  _validateSchema(name, schema) {
    for (const [key, rule] of Object.entries(schema)) {
      if (!rule || typeof rule !== 'object') {
        throw new Error(`ToolRegistry.register: 工具 ${name} 参数 ${key} 的规则必须是对象`)
      }
      if (!PARAM_TYPES[rule.type]) {
        throw new Error(`ToolRegistry.register: 工具 ${name} 参数 ${key} 的 type 非法：${rule.type}`)
      }
      if (rule.type === 'enum') {
        if (!Array.isArray(rule.values) || rule.values.length === 0) {
          throw new Error(`ToolRegistry.register: 工具 ${name} 参数 ${key} 的 enum 必须提供非空 values`)
        }
      }
    }
  }
}

/** 参数类型集合，与 ToolGuard 的校验器对应。 */
const PARAM_TYPES = Object.freeze({
  string: true,
  number: true,
  integer: true,
  boolean: true,
  enum: true,
  array: true,
  object: true
})

module.exports = {
  ToolRegistry,
  RISK,
  RISK_RANK,
  RISK_NAMES,
  PARAM_TYPES,
  defaultConfirmRequired
}
