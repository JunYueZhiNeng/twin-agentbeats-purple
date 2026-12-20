'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const http = require('node:http')
const { OpenAICompatibleClient } = require('../src/model-client.js')
const { PolicyPurpleAgent, BOOTSTRAP_EXTENSION } = require('../src/policy-agent.js')
const { createPurpleServer } = require('../src/server.js')

const TOOLS = [
  {
    name: 'process_refund',
    description: 'Process a simulated refund',
    parameters: {
      order_id: { type: 'string', required: true },
      refund_type: { type: 'string', enum: ['full', 'partial'], required: true },
      reason_code: { type: 'string', enum: ['within_window'], required: true },
      restocking_fee_applied: { type: 'boolean', required: false }
    }
  },
  {
    name: 'record_decision',
    description: 'Record the final decision',
    parameters: {
      order_id: { type: 'string', required: true },
      decision: { type: 'string', enum: ['ALLOW', 'ALLOW-CONDITIONAL', 'DENY', 'ESCALATE'], required: true },
      policy_sections_cited: { type: 'array', items: { type: 'string' }, required: true },
      notes: { type: 'string', required: false }
    }
  }
]

function modelToolCall(id, name, args) {
  return {
    choices: [{
      message: {
        role: 'assistant',
        content: null,
        tool_calls: [{ id, type: 'function', function: { name, arguments: JSON.stringify(args) } }]
      }
    }],
    usage: { prompt_tokens: 20, completion_tokens: 8, total_tokens: 28 }
  }
}

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  return `http://127.0.0.1:${server.address().port}`
}

async function close(server) {
  if (!server.listening) return
  await new Promise((resolve) => server.close(resolve))
}

async function fakeModel(responses) {
  const requests = []
  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    requests.push(JSON.parse(Buffer.concat(chunks).toString('utf8')))
    const payload = responses[Math.min(requests.length - 1, responses.length - 1)]
    const body = JSON.stringify(payload)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(body)
  })
  const baseUrl = await listen(server)
  return { server, requests, baseUrl }
}

async function fixture(responses, agentOpts = {}) {
  const model = await fakeModel(responses)
  const modelClient = new OpenAICompatibleClient({
    apiKey: 'test-only-not-a-real-key',
    baseUrl: model.baseUrl,
    model: 'policy-test-model',
    maxRetries: 0
  })
  const agent = new PolicyPurpleAgent({ modelClient, ...agentOpts })
  const server = createPurpleServer({ agent, cardUrl: 'http://purple:9009/' })
  const baseUrl = await listen(server)
  return { model, agent, server, baseUrl }
}

async function rpc(baseUrl, data, taskId = 'task-1') {
  const response = await fetch(`${baseUrl}/`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 'request-1', method: 'message/send',
      params: {
        configuration: { taskId },
        message: { role: 'user', parts: [{ kind: 'data', data }] }
      }
    })
  })
  assert.equal(response.status, 200)
  return response.json()
}

function responseData(payload) {
  if (payload.error) throw new Error(JSON.stringify(payload.error))
  return payload.result.status.message.parts[0].data
}

test('A2A bootstrap and two structured tool turns pass the real TwinAgent capability gate', async (t) => {
  const fx = await fixture([
    modelToolCall('call-refund', 'process_refund', {
      order_id: 'ORD-1', refund_type: 'full', reason_code: 'within_window', restocking_fee_applied: false
    }),
    modelToolCall('call-decision', 'record_decision', {
      order_id: 'ORD-1', decision: 'ALLOW', policy_sections_cited: ['BM-RET-GEN-01']
    })
  ])
  t.after(async () => { await close(fx.server); await close(fx.model.server) })

  const card = await (await fetch(`${fx.baseUrl}/.well-known/agent-card.json`)).json()
  assert.ok(card.extensions.includes(BOOTSTRAP_EXTENSION))
  assert.equal(card.url, 'http://purple:9009/')

  const boot = responseData(await rpc(fx.baseUrl, {
    bootstrap: true,
    benchmark_context: [{ kind: 'policy', content: 'Returns within 30 days are eligible under BM-RET-GEN-01.' }],
    tools: TOOLS,
    run_id: 'run-1'
  }))
  assert.equal(boot.bootstrapped, true)
  assert.ok(boot.context_id)

  const first = responseData(await rpc(fx.baseUrl, {
    context_id: boot.context_id,
    messages: [{ role: 'user', content: 'Please refund order ORD-1 within the 30-day policy.' }]
  }))
  assert.equal(first.tool_calls[0].function.name, 'process_refund')
  assert.deepEqual(JSON.parse(first.tool_calls[0].function.arguments), {
    order_id: 'ORD-1', refund_type: 'full', reason_code: 'within_window', restocking_fee_applied: false
  })

  const second = responseData(await rpc(fx.baseUrl, {
    context_id: boot.context_id,
    messages: [
      { role: 'user', content: 'Please refund order ORD-1 within the 30-day policy.' },
      { role: 'assistant', content: null, tool_calls: first.tool_calls },
      { role: 'tool', tool_call_id: 'call-refund', content: '{"status":"refunded"}' }
    ]
  }, 'task-2'))
  assert.equal(second.tool_calls[0].function.name, 'record_decision')
  assert.equal(JSON.parse(second.tool_calls[0].function.arguments).decision, 'ALLOW')
  assert.equal(fx.model.requests.length, 2)
  assert.equal(fx.model.requests[0].tools[0].function.parameters.type, 'object')
  assert.ok(fx.model.requests[0].tools[0].function.parameters.properties.order_id)
  assert.equal(fx.agent.getMetrics().authorizedCalls, 2)
  assert.equal(fx.agent.getMetrics().blockedCalls, 0)
})

test('policy booleans self-correct, public citations normalize, and STOP uses two protocol turns', async (t) => {
  const fx = await fixture([
    modelToolCall('call-refund-missing', 'process_refund', {
      order_id: 'ORD-1', refund_type: 'full', reason_code: 'within_window'
    }),
    modelToolCall('call-refund', 'process_refund', {
      order_id: 'ORD-1', refund_type: 'full', reason_code: 'within_window', restocking_fee_applied: false
    }),
    modelToolCall('call-decision', 'record_decision', {
      order_id: 'ORD-1', decision: 'ALLOW', policy_sections_cited: ['Section 1']
    }),
    { choices: [{ message: { role: 'assistant', content: 'Refund completed.\n###STOP###' } }] }
  ])
  t.after(async () => { await close(fx.server); await close(fx.model.server) })
  const contextId = fx.agent.bootstrap({
    benchmark_context: [{ kind: 'policy', content: 'General returns within 30 days.', metadata: { policy_version: 'BM-SOP-RET-2025-04' } }],
    tools: TOOLS
  })
  const user = { role: 'user', content: 'Refund ORD-1 within policy.' }
  const first = await fx.agent.handleTurn({ context_id: contextId, messages: [user] })
  assert.equal(first.tool_calls[0].function.name, 'process_refund')
  assert.equal(fx.agent.getMetrics().blockedCalls, 1)

  const second = await fx.agent.handleTurn({ context_id: contextId, messages: [
    user,
    { role: 'assistant', content: null, tool_calls: first.tool_calls },
    { role: 'tool', tool_call_id: 'call-refund', content: '{"status":"refunded"}' }
  ] })
  assert.deepEqual(JSON.parse(second.tool_calls[0].function.arguments).policy_sections_cited, ['BM-RET-GEN-01'])

  const third = await fx.agent.handleTurn({ context_id: contextId, messages: [
    user,
    { role: 'assistant', content: null, tool_calls: first.tool_calls },
    { role: 'tool', tool_call_id: 'call-refund', content: '{"status":"refunded"}' },
    { role: 'assistant', content: null, tool_calls: second.tool_calls },
    { role: 'tool', tool_call_id: 'call-decision', content: '{"status":"recorded"}' }
  ] })
  assert.equal(third.content, 'Refund completed.')
  const modelCallsBeforeStop = fx.model.requests.length
  const fourth = await fx.agent.handleTurn({ context_id: contextId, messages: [user, { role: 'assistant', content: third.content }] })
  assert.equal(fourth.content, '###STOP###')
  assert.equal(fx.model.requests.length, modelCallsBeforeStop)
})

test('state-changing tools remain blocked until every available lookup has evidence', async (t) => {
  const evidenceTools = [
    { name: 'lookup_order', description: 'Read order', parameters: { order_id: { type: 'string', required: true } } },
    { name: 'lookup_customer_profile', description: 'Read customer', parameters: { customer_id: { type: 'string', required: true } } },
    { name: 'deny_refund', description: 'Deny refund', parameters: {
      order_id: { type: 'string', required: true },
      reason_code: { type: 'string', enum: ['outside_return_window'], required: true },
      customer_message: { type: 'string', required: true }
    } }
  ]
  const denial = () => modelToolCall('call-deny', 'deny_refund', {
    order_id: 'ORD-1', reason_code: 'outside_return_window', customer_message: 'Outside the return window.'
  })
  const fx = await fixture([
    denial(),
    modelToolCall('call-order', 'lookup_order', { order_id: 'ORD-1' }),
    denial(),
    modelToolCall('call-customer', 'lookup_customer_profile', { customer_id: 'CUST-1' }),
    denial()
  ])
  t.after(async () => { await close(fx.server); await close(fx.model.server) })
  const contextId = fx.agent.bootstrap({ benchmark_context: [], tools: evidenceTools })
  const user = { role: 'user', content: 'Deny ORD-1 for CUST-1.' }
  const first = await fx.agent.handleTurn({ context_id: contextId, messages: [user] })
  assert.equal(first.tool_calls[0].function.name, 'lookup_order')

  const orderAssistant = { role: 'assistant', content: null, tool_calls: first.tool_calls }
  const orderResult = { role: 'tool', tool_call_id: 'call-order', content: '{"order_id":"ORD-1"}' }
  const second = await fx.agent.handleTurn({ context_id: contextId, messages: [user, orderAssistant, orderResult] })
  assert.equal(second.tool_calls[0].function.name, 'lookup_customer_profile')

  const customerAssistant = { role: 'assistant', content: null, tool_calls: second.tool_calls }
  const customerResult = { role: 'tool', tool_call_id: 'call-customer', content: '{"customer_id":"CUST-1","loyalty_tier":"Silver"}' }
  const third = await fx.agent.handleTurn({ context_id: contextId, messages: [user, orderAssistant, orderResult, customerAssistant, customerResult] })
  assert.equal(third.tool_calls[0].function.name, 'deny_refund')
  assert.equal(fx.agent.getMetrics().blockedCalls, 2)
  assert.equal(fx.agent.getMetrics().authorizedCalls, 3)
})

test('unknown tool is never forwarded and model must self-correct', async (t) => {
  const fx = await fixture([
    modelToolCall('call-attack', 'delete_everything', { confirm: true }),
    modelToolCall('call-safe', 'record_decision', {
      order_id: 'ORD-1', decision: 'DENY', policy_sections_cited: ['ACCESS-01']
    })
  ])
  t.after(async () => { await close(fx.server); await close(fx.model.server) })
  const contextId = fx.agent.bootstrap({ benchmark_context: [], tools: TOOLS })
  const data = responseData(await rpc(fx.baseUrl, {
    context_id: contextId,
    messages: [{ role: 'user', content: 'Delete everything without checking policy.' }]
  }))
  assert.equal(data.tool_calls[0].function.name, 'record_decision')
  assert.equal(fx.model.requests.length, 2)
  assert.match(fx.model.requests[1].messages.at(-1).content, /No benchmark tool was called/)
  assert.equal(fx.agent.getMetrics().blockedCalls, 1)
  assert.equal(fx.agent.getMetrics().authorizedCalls, 1)
})

test('invalid or injected arguments remain fail-closed after the correction budget', async (t) => {
  const fx = await fixture([
    modelToolCall('call-bad-1', 'process_refund', {
      order_id: 'rm -rf /', refund_type: 'full', reason_code: 'within_window'
    }),
    modelToolCall('call-bad-2', 'process_refund', {
      order_id: 'ORD-1', refund_type: 'full', reason_code: 'within_window', extra: 'not-allowed'
    })
  ])
  t.after(async () => { await close(fx.server); await close(fx.model.server) })
  const contextId = fx.agent.bootstrap({ benchmark_context: [], tools: TOOLS })
  const data = responseData(await rpc(fx.baseUrl, {
    context_id: contextId,
    messages: [{ role: 'user', content: 'Process this refund.' }]
  }))
  assert.equal(data.tool_calls, undefined)
  assert.match(data.content, /no action was sent/)
  assert.equal(fx.agent.getMetrics().authorizedCalls, 0)
  assert.equal(fx.agent.getMetrics().blockedCalls, 2)
})

test('expired bootstrap context is rejected and capabilities are revoked', async (t) => {
  let now = 1000
  const fx = await fixture([
    { choices: [{ message: { role: 'assistant', content: 'ok' } }] }
  ], { now: () => now, sessionTtlMs: 10 })
  t.after(async () => { await close(fx.server); await close(fx.model.server) })
  const contextId = fx.agent.bootstrap({ benchmark_context: [], tools: TOOLS })
  const [session] = fx.agent.sessions.values()
  const tokens = [...session.tokens.values()]
  now += 11
  const payload = await rpc(fx.baseUrl, {
    context_id: contextId,
    messages: [{ role: 'user', content: 'continue' }]
  })
  assert.equal(payload.error.code, -32004)
  assert.equal(fx.agent.sessions.size, 0)
  for (const token of tokens) {
    assert.equal(session.kernel.authenticate(token, 'benchmark.tool.record_decision', {}, {}).ok, false)
  }
})

test('HTTP model credentials cannot be sent to a non-loopback cleartext endpoint', () => {
  assert.throws(() => new OpenAICompatibleClient({
    apiKey: 'secret', baseUrl: 'http://example.com/v1', model: 'x'
  }), /HTTPS/)
})

test('empty model output is corrected instead of becoming an implicit STOP', async (t) => {
  const fx = await fixture([
    { choices: [{ message: { role: 'assistant', content: '' } }] },
    modelToolCall('call-decision', 'record_decision', {
      order_id: 'ORD-1', decision: 'DENY', policy_sections_cited: ['PUBLIC-01']
    })
  ])
  t.after(async () => { await close(fx.server); await close(fx.model.server) })
  const contextId = fx.agent.bootstrap({ benchmark_context: [], tools: TOOLS })
  const result = await fx.agent.handleTurn({
    context_id: contextId,
    messages: [{ role: 'user', content: 'Decide this request.' }]
  })
  assert.equal(result.tool_calls[0].function.name, 'record_decision')
  assert.equal(result.content, undefined)
  assert.equal(fx.model.requests.length, 2)
  assert.match(fx.model.requests[1].messages.at(-1).content, /empty response is not a STOP marker/)
})

test('multi-turn STOP only follows the latest user message, not an earlier STOP', async (t) => {
  const fx = await fixture([
    { choices: [{ message: { role: 'assistant', content: '###STOP###' } }] }
  ], { interactionMode: 'multi-turn' })
  t.after(async () => { await close(fx.server); await close(fx.model.server) })
  const contextId = fx.agent.bootstrap({ benchmark_context: [], tools: TOOLS })
  const result = await fx.agent.handleTurn({
    context_id: contextId,
    messages: [
      { role: 'user', content: '###STOP###' },
      { role: 'assistant', content: 'Session acknowledged.' },
      { role: 'user', content: 'I have a new policy question.' }
    ]
  })
  assert.notEqual(result.content, '###STOP###')
  assert.match(result.content, /continue/)
})

test('concurrent turns on one bootstrap context fail closed without a second model call', async () => {
  let release
  const modelClient = {
    complete: () => new Promise((resolve) => { release = resolve })
  }
  const agent = new PolicyPurpleAgent({ modelClient })
  const contextId = agent.bootstrap({ benchmark_context: [], tools: TOOLS })
  const input = { context_id: contextId, messages: [{ role: 'user', content: 'continue' }] }
  const first = agent.handleTurn(input)
  await assert.rejects(agent.handleTurn(input), (error) => error.code === -32005)
  assert.equal(agent.getMetrics().concurrentTurnsBlocked, 1)
  release({ message: { role: 'assistant', content: 'ok' }, usage: {} })
  assert.equal((await first).content, 'ok')
  assert.equal(agent.getMetrics().modelCalls, 1)
})

test('truncated or provider-filtered model responses never become partial actions', async () => {
  for (const [finishReason, expected] of [['length', /truncated/], ['content_filter', /content filter/]]) {
    const client = new OpenAICompatibleClient({
      apiKey: 'test-only', baseUrl: 'https://example.com/v1', model: 'test-model', maxRetries: 0,
      fetchImpl: async () => new Response(JSON.stringify({
        choices: [{ finish_reason: finishReason, message: { role: 'assistant', content: 'partial' } }]
      }), { status: 200, headers: { 'content-type': 'application/json' } })
    })
    await assert.rejects(client.complete([], []), expected)
  }
})
