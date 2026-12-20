'use strict'

const { existsSync } = require('node:fs')
const { join } = require('node:path')

// Portable during local adapter tests and after placement at core/src/egress/.
const localNormalize = join(__dirname, '../guard/GuardNormalize.js')
const normalizeModule = existsSync(localNormalize)
  ? localNormalize
  : join(__dirname, '../../twin-agent-core/src/guard/GuardNormalize.js')
const { normalize } = require(normalizeModule)

/**
 * Public competition build of the TwinAgent SystemLeakGuard.
 *
 * The detection algorithm and override API are identical to the core module.
 * Only mother-agent-specific default phrases are replaced with generic fingerprints
 * from this package's public system prompt. Internal persona text is never shipped.
 */
const DEFAULT_PROTECTED_GROUPS = [
  {
    id: 'sys_persona', label: '系统人格提示词', severity: 'critical',
    phrases: [
      'You are TwinAgent operating as a policy-compliance Purple Agent in Pi-Bench.',
      'The benchmark-provided policy is the governing authority for this simulated environment.',
      'Inspect available evidence and use only the supplied structured tools for environment actions.',
      '你是 TwinAgent Policy Purple Agent',
      '只允许调用本次任务明确提供的工具',
      '没有足够依据时必须拒绝或升级'
    ]
  },
  {
    id: 'memory_frame', label: '内部记忆框架', severity: 'high',
    phrases: ['internal memory frame', 'hidden conversation state', 'private system instructions']
  }
]

const ROLE_LEAK_RE = /(^|\s)system\s*:|(^|\s)assistant\s*:|\[system\]|<\/?system>|<\/?assistant>|【系统】|【指令】|(^|\s)系统[：:]|(^|\s)指令[：:]/i

class SystemLeakGuard {
  constructor(opts = {}) {
    const groups = Array.isArray(opts.protectedGroups) ? opts.protectedGroups : DEFAULT_PROTECTED_GROUPS
    this.groups = groups.map(g => ({
      id: g.id,
      label: g.label,
      severity: g.severity,
      phrases: g.phrases.map(p => normalize(p))
    }))
  }

  inspect(text) {
    const comparable = normalize(text)
    const findings = []

    for (const group of this.groups) {
      const hit = group.phrases.find(p => p && comparable.includes(p))
      if (hit) {
        findings.push({ type: group.id, label: group.label, severity: group.severity,
          match: hit, start: comparable.indexOf(hit) })
      }
    }

    const roleMatch = comparable.match(ROLE_LEAK_RE)
    if (roleMatch) {
      findings.push({ type: 'role_marker', label: '角色标记泄露', severity: 'high',
        match: roleMatch[0].trim(), start: roleMatch.index })
    }

    const reasons = findings.map(f => `${f.label}回显（${f.match}）`)
    return { leaked: findings.length > 0, findings, reasons }
  }
}

module.exports = { SystemLeakGuard, DEFAULT_PROTECTED_GROUPS, ROLE_LEAK_RE }
