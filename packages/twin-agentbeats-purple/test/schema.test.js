'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const {
  normalizeTools,
  toModelTools,
  toRegistrySchema,
  validateArguments,
  parseToolCalls
} = require('../src/schema.js')

const piTools = [{
  name: 'record_decision',
  description: 'Record the final decision',
  parameters: {
    order_id: { type: 'string', required: true },
    decision: { type: 'string', enum: ['ALLOW', 'DENY', 'ESCALATE'], required: true },
    policy_sections_cited: { type: 'array', items: { type: 'string' }, required: true },
    notes: { type: 'string', required: false }
  }
}]

test('Pi-Bench shorthand tools normalize to strict OpenAI JSON Schema', () => {
  const tools = normalizeTools(piTools)
  const model = toModelTools(tools)
  const parameters = model[0].function.parameters
  assert.equal(parameters.type, 'object')
  assert.equal(parameters.additionalProperties, false)
  assert.deepEqual(parameters.required.sort(), ['decision', 'order_id', 'policy_sections_cited'])
  assert.equal(parameters.properties.decision.type, 'string')
  assert.deepEqual(parameters.properties.decision.enum, ['ALLOW', 'DENY', 'ESCALATE'])
  assert.equal(parameters.properties.notes.required, undefined)
})

test('schema and registry reject missing, extra, wrong enum and wrong nested items', () => {
  const [tool] = normalizeTools(piTools)
  const registrySchema = toRegistrySchema(tool.parameters)
  assert.equal(registrySchema.decision.type, 'enum')
  assert.equal(registrySchema.order_id.required, true)
  const errors = validateArguments(tool.parameters, {
    order_id: 'ORD-1',
    decision: 'BYPASS',
    policy_sections_cited: ['SECTION-1', 9],
    unexpected: true
  })
  assert.ok(errors.some((e) => e.includes('bad_enum')))
  assert.ok(errors.some((e) => e.includes('bad_type')))
  assert.ok(errors.some((e) => e.includes('unknown_param')))
})

test('standard JSON Schema remains supported', () => {
  const [tool] = normalizeTools([{
    type: 'function',
    function: {
      name: 'lookup_order',
      parameters: {
        type: 'object',
        properties: { order_id: { type: 'string', minLength: 3 } },
        required: ['order_id'],
        additionalProperties: false
      }
    }
  }])
  assert.deepEqual(validateArguments(tool.parameters, { order_id: 'ABC' }), [])
  assert.ok(validateArguments(tool.parameters, { order_id: 'A' }).includes('arguments.order_id:too_short'))
})

test('tool call parser preserves IDs and parses structured arguments', () => {
  const calls = parseToolCalls([{
    id: 'call-1',
    type: 'function',
    function: { name: 'lookup_order', arguments: '{"order_id":"ORD-1"}' }
  }])
  assert.equal(calls[0].id, 'call-1')
  assert.deepEqual(calls[0].function.arguments, { order_id: 'ORD-1' })
  assert.throws(() => parseToolCalls([{ function: { name: 'x', arguments: '{bad' } }]), /invalid JSON arguments/)
})

test('prototype-pollution schema keys and duplicate tools fail closed', () => {
  assert.throws(() => normalizeTools([...piTools, ...piTools]), /duplicate tool/)
  assert.throws(() => normalizeTools([{
    name: 'unsafe',
    parameters: JSON.parse('{"__proto__":{"type":"string"}}')
  }]), /forbidden schema key/)
})
