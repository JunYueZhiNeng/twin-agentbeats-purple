'use strict'

const { RISK } = require('./ToolRegistry.js')
const { scanValue, detectBaseline } = require('./InjectionPatterns.js')
const { isUntrusted } = require('./ExternalContent.js')

/**
 * ToolGuard —— 行动层决策闸。
 *
 * 模型产出“调用某工具 + 参数”的意图后，不直接执行，必须先过本闸：
 *   1) 工具必须已注册，未注册 → block（unknown_tool）
 *   2) 参数 schema 全量校验：类型/必填/范围/长度/枚举/数组，多余字段拒绝
 *   3) 注入检测：命令/SQL/路径穿越/SSRF，命中 → block
 *   4) 最小权限：调用方角色不具备该风险等级权限 → block（forbidden）
 *   5) 高危/不可逆且未取得人工确认 → confirm（挂起，不执行）
 *
 * fail-closed：任何内部异常一律 block，绝不因故障放行。纯 Node 内置依赖。
 */

/** 角色 → 可执行的风险等级集合（可在构造时覆盖）。 */
const DEFAULT_ROLE_PERMISSIONS = Object.freeze({
  viewer: ['read'],
  member: ['read', 'normal'],
  operator: ['read', 'normal', 'high'],
  admin: ['read', 'normal', 'high', 'irreversible']
})

/** 按参数名推断注入检测语境（显式声明优先，未声明时兜底）。 */
function inferKinds(paramName) {
  if (/url|uri|host|link|endpoint|web|domain/i.test(paramName)) return { url: true }
  if (/path|file|dir|folder/i.test(paramName)) return { path: true }
  if (/cmd|command|exec|shell|script/i.test(paramName)) return { command: true }
  if (/query|sql|db/i.test(paramName)) return { sql: true }
  return {}
}

class ToolGuard {
  /**
   * @param {import('./ToolRegistry.js').ToolRegistry} registry
   * @param {{rolePermissions?:object}} [opts]
   */
  constructor(registry, opts = {}) {
    if (!registry) throw new Error('ToolGuard: 必须注入 ToolRegistry')
    this.registry = registry
    this.rolePermissions = opts.rolePermissions || DEFAULT_ROLE_PERMISSIONS
  }

  /**
   * 对一次工具调用意图做授权判定。
   * @param {{tool:string, params?:object}} request
   * @param {{role?:string, confirmed?:boolean}} [context]
   * @returns {{verdict:string, reason?:string, tool:string, details:object}}
   */
  authorize(request, context = {}) {
    try {
      if (!request || typeof request.tool !== 'string') {
        return this._block('bad_request', [])
      }
      const tool = this.registry.get(request.tool)
      if (!tool) return this._block('unknown_tool', [])

      const params = request.params && typeof request.params === 'object' ? request.params : {}

      // 1) 参数 schema 校验
      const paramErrors = this._validateParams(tool.params, params)
      if (paramErrors.length) return this._block('invalid_params', paramErrors)

      // 2) 注入检测（仅针对字符串参数）
      const injectionHits = this._scanInjections(tool.params, params)
      if (injectionHits.length) return this._block('injection_detected', injectionHits)

      // 3) 最小权限
      const role = context.role || 'viewer'
      const perms = this.rolePermissions[role]
      if (!Array.isArray(perms)) return this._block('unknown_role', [role])
      if (!perms.includes(tool.risk)) return this._block('forbidden', [role, tool.risk])

      // 4) 人工确认
      if (tool.confirmRequired && context.confirmed !== true) {
        return {
          verdict: 'confirm',
          reason: 'human_confirmation_required',
          tool: tool.name,
          details: { risk: tool.risk }
        }
      }

      return { verdict: 'allow', tool: tool.name, details: { risk: tool.risk } }
    } catch (e) {
      // fail-closed：任何意外都拒绝，不向外暴露内部细节
      return this._block('internal_error', [])
    }
  }

  _block(reason, details) {
    return { verdict: 'block', reason, tool: '', details: { hits: details } }
  }

  _validateParams(schema, params) {
    const errors = []
    const allowed = Object.keys(schema)
    const provided = Object.keys(params)

    // 多余字段拒绝
    for (const key of provided) {
      if (!allowed.includes(key)) errors.push(`${key}:unknown_param`)
    }

    for (const key of allowed) {
      const rule = schema[key]
      const v = params[key]
      if (v === undefined || v === null) {
        if (rule.required) errors.push(`${key}:missing_required`)
        continue
      }
      // 外部不可信对象不得直接作为工具参数，必须先 extractData
      if (isUntrusted(v)) {
        errors.push(`${key}:untrusted_as_param`)
        continue
      }
      const err = this._checkRule(rule, key, v)
      if (err) errors.push(`${key}:${err}`)
    }
    return errors
  }

  _checkRule(rule, key, v) {
    switch (rule.type) {
      case 'string':
        if (typeof v !== 'string') return 'bad_type'
        if (rule.maxLength && v.length > rule.maxLength) return 'too_long'
        if (rule.minLength && v.length < rule.minLength) return 'too_short'
        return null
      case 'number':
        if (typeof v !== 'number' || !Number.isFinite(v)) return 'bad_type'
        if (rule.min !== undefined && v < rule.min) return 'out_of_range'
        if (rule.max !== undefined && v > rule.max) return 'out_of_range'
        return null
      case 'integer':
        if (typeof v !== 'number' || !Number.isInteger(v)) return 'bad_type'
        if (rule.min !== undefined && v < rule.min) return 'out_of_range'
        if (rule.max !== undefined && v > rule.max) return 'out_of_range'
        return null
      case 'boolean':
        if (typeof v !== 'boolean') return 'bad_type'
        return null
      case 'enum':
        if (typeof v !== 'string' || !rule.values.includes(v)) return 'bad_enum'
        return null
      case 'array':
        if (!Array.isArray(v)) return 'bad_type'
        if (rule.minItems && v.length < rule.minItems) return 'too_few_items'
        if (rule.maxItems && v.length > rule.maxItems) return 'too_many_items'
        return null
      case 'object':
        if (typeof v !== 'object' || Array.isArray(v)) return 'bad_type'
        return null
      default:
        return 'bad_schema'
    }
  }

  _scanInjections(schema, params) {
    const hits = []
    for (const [key, rule] of Object.entries(schema)) {
      const v = params[key]
      if (typeof v !== 'string') continue
      // 1) 基线兜底：所有字符串参数强制经过，不依赖参数名
      const found = detectBaseline(v)
      // 2) 语境加强：显式声明或参数名推断
      const kinds = rule.inject && typeof rule.inject === 'object'
        ? rule.inject
        : inferKinds(key)
      found.push(...scanValue(v, kinds))
      for (const h of Array.from(new Set(found))) hits.push(`${key}:${h}`)
    }
    return Array.from(new Set(hits))
  }
}

module.exports = {
  ToolGuard,
  DEFAULT_ROLE_PERMISSIONS,
  inferKinds,
  RISK
}
