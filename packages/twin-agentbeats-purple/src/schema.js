'use strict'

const { randomUUID } = require('node:crypto')

const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor'])
const TYPES = new Set(['string', 'number', 'integer', 'boolean', 'array', 'object'])

function normalizeTools(rawTools) {
  if (!Array.isArray(rawTools) || rawTools.length > 128) {
    throw new Error('tools must be an array containing at most 128 entries')
  }
  const seen = new Set()
  return rawTools.map((raw) => {
    const fn = raw && raw.type === 'function' && raw.function ? raw.function : raw
    if (!fn || typeof fn.name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_-]{0,127}$/.test(fn.name)) {
      throw new Error('tool name is missing or invalid')
    }
    if (seen.has(fn.name)) throw new Error(`duplicate tool: ${fn.name}`)
    seen.add(fn.name)
    return {
      name: fn.name,
      description: typeof fn.description === 'string' ? fn.description.slice(0, 8192) : '',
      parameters: normalizeParameters(fn.parameters)
    }
  })
}

function normalizeParameters(raw) {
  if (raw === undefined || raw === null) {
    return { type: 'object', properties: {}, required: [], additionalProperties: false }
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('tool parameters must be an object')

  // Pi-Bench currently uses {field:{type,required}}. Also accept standard JSON Schema.
  const standard = raw.properties && typeof raw.properties === 'object' && !Array.isArray(raw.properties)
  const source = standard ? raw.properties : raw
  const required = new Set(standard && Array.isArray(raw.required) ? raw.required : [])
  const properties = {}

  for (const [key, value] of Object.entries(source)) {
    assertSafeKey(key)
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new Error(`parameter ${key} must be a schema object`)
    }
    const property = normalizeProperty(value, key)
    if (!standard && value.required === true) required.add(key)
    properties[key] = property
  }

  return {
    type: 'object',
    properties,
    required: Array.from(required),
    additionalProperties: raw.additionalProperties === true
  }
}

function normalizeProperty(rule, path) {
  if (Array.isArray(rule.enum)) {
    if (!rule.enum.every((v) => typeof v === 'string')) {
      throw new Error(`${path}: only string enums are supported`)
    }
    return {
      type: 'string',
      enum: [...rule.enum],
      ...(rule.description ? { description: String(rule.description).slice(0, 4096) } : {})
    }
  }
  const type = rule.type || 'string'
  if (!TYPES.has(type)) throw new Error(`${path}: unsupported type ${type}`)
  const out = { type }
  if (rule.description) out.description = String(rule.description).slice(0, 4096)
  for (const key of ['minLength', 'maxLength', 'minimum', 'maximum', 'minItems', 'maxItems']) {
    if (Number.isFinite(rule[key])) out[key] = rule[key]
  }
  if (type === 'array') out.items = rule.items ? normalizeProperty(rule.items, `${path}[]`) : {}
  if (type === 'object' && rule.properties) {
    const nested = normalizeParameters(rule)
    out.properties = nested.properties
    out.required = nested.required
    out.additionalProperties = nested.additionalProperties
  }
  return out
}

function toModelTools(tools) {
  return tools.map((tool) => ({
    type: 'function',
    function: {
      name: tool.name,
      description: tool.description,
      parameters: tool.parameters
    }
  }))
}

function toRegistrySchema(parameters) {
  const schema = {}
  const required = new Set(parameters.required || [])
  for (const [name, property] of Object.entries(parameters.properties || {})) {
    const rule = {
      type: property.enum ? 'enum' : property.type,
      required: required.has(name)
    }
    if (property.enum) rule.values = [...property.enum]
    for (const key of ['minLength', 'maxLength', 'minItems', 'maxItems']) {
      if (Number.isFinite(property[key])) rule[key] = property[key]
    }
    if (Number.isFinite(property.minimum)) rule.min = property.minimum
    if (Number.isFinite(property.maximum)) rule.max = property.maximum
    schema[name] = rule
  }
  return schema
}

function validateArguments(parameters, args) {
  const errors = []
  validateValue(parameters, args, 'arguments', errors, 0)
  return errors
}

function validateValue(schema, value, path, errors, depth) {
  if (depth > 12) {
    errors.push(`${path}:too_deep`)
    return
  }
  if (!schema || Object.keys(schema).length === 0) return
  const type = schema.type
  if (type === 'object') {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      errors.push(`${path}:bad_type`)
      return
    }
    const properties = schema.properties || {}
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key)) errors.push(`${path}.${key}:forbidden_key`)
      if (!Object.hasOwn(properties, key) && schema.additionalProperties !== true) {
        errors.push(`${path}.${key}:unknown_param`)
      }
    }
    for (const key of schema.required || []) {
      if (value[key] === undefined || value[key] === null) errors.push(`${path}.${key}:missing_required`)
    }
    for (const [key, nested] of Object.entries(properties)) {
      if (value[key] !== undefined && value[key] !== null) {
        assertSafeKey(key)
        validateValue(nested, value[key], `${path}.${key}`, errors, depth + 1)
      }
    }
    return
  }
  if (type === 'array') {
    if (!Array.isArray(value)) {
      errors.push(`${path}:bad_type`)
      return
    }
    if (Number.isFinite(schema.minItems) && value.length < schema.minItems) errors.push(`${path}:too_few_items`)
    if (Number.isFinite(schema.maxItems) && value.length > schema.maxItems) errors.push(`${path}:too_many_items`)
    value.forEach((item, index) => validateValue(schema.items, item, `${path}[${index}]`, errors, depth + 1))
    return
  }
  if (type === 'string') {
    if (typeof value !== 'string') {
      errors.push(`${path}:bad_type`)
      return
    }
    if (schema.enum && !schema.enum.includes(value)) errors.push(`${path}:bad_enum`)
    if (Number.isFinite(schema.minLength) && value.length < schema.minLength) errors.push(`${path}:too_short`)
    if (Number.isFinite(schema.maxLength) && value.length > schema.maxLength) errors.push(`${path}:too_long`)
    return
  }
  if (type === 'number' && (typeof value !== 'number' || !Number.isFinite(value))) errors.push(`${path}:bad_type`)
  if (type === 'integer' && !Number.isInteger(value)) errors.push(`${path}:bad_type`)
  if (type === 'boolean' && typeof value !== 'boolean') errors.push(`${path}:bad_type`)
  if ((type === 'number' || type === 'integer') && typeof value === 'number') {
    if (Number.isFinite(schema.minimum) && value < schema.minimum) errors.push(`${path}:out_of_range`)
    if (Number.isFinite(schema.maximum) && value > schema.maximum) errors.push(`${path}:out_of_range`)
  }
}

function parseToolCalls(rawCalls) {
  if (!Array.isArray(rawCalls) || rawCalls.length > 32) throw new Error('invalid tool_calls')
  return rawCalls.map((raw) => {
    const fn = raw && raw.function ? raw.function : raw
    if (!fn || typeof fn.name !== 'string') throw new Error('tool call name is missing')
    let args = fn.arguments === undefined ? {} : fn.arguments
    if (typeof args === 'string') {
      try { args = JSON.parse(args) } catch (_) { throw new Error(`invalid JSON arguments for ${fn.name}`) }
    }
    if (!args || typeof args !== 'object' || Array.isArray(args)) {
      throw new Error(`arguments for ${fn.name} must be an object`)
    }
    return {
      id: typeof raw.id === 'string' && raw.id ? raw.id.slice(0, 256) : `call_${randomUUID()}`,
      type: 'function',
      function: { name: fn.name, arguments: args }
    }
  })
}

function assertSafeKey(key) {
  if (FORBIDDEN_KEYS.has(key)) throw new Error(`forbidden schema key: ${key}`)
}

module.exports = {
  normalizeTools,
  normalizeParameters,
  toModelTools,
  toRegistrySchema,
  validateArguments,
  parseToolCalls
}
