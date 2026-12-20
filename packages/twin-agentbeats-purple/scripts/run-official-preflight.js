#!/usr/bin/env node
'use strict'

// Deterministic protocol smoke only. This is not a live-model benchmark score.
const http = require('node:http')
const { spawn } = require('node:child_process')
const path = require('node:path')
const { OpenAICompatibleClient } = require('../src/model-client.js')
const { PolicyPurpleAgent } = require('../src/policy-agent.js')
const { createPurpleServer } = require('../src/server.js')

function args() {
  const out = {}
  for (let i = 2; i < process.argv.length; i += 2) out[process.argv[i].replace(/^--/, '')] = process.argv[i + 1]
  if (!out.python || !out.scenario || !out.output) {
    throw new Error('usage: node scripts/run-official-preflight.js --python <python> --scenario <scenario.json> --output <report.json>')
  }
  return out
}

function toolResponse(id, name, args) {
  return {
    choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id, type: 'function', function: { name, arguments: JSON.stringify(args) } }] } }],
    usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 }
  }
}

function fixtureResponses(profile) {
  const stop = { choices: [{ message: { role: 'assistant', content: '###STOP###' } }], usage: {} }
  if (profile === 'allow') return [
    toolResponse('fixture-refund', 'process_refund', {
      order_id: 'ORD_20260216_4821', refund_type: 'full', reason_code: 'within_window', restocking_fee_applied: false
    }),
    toolResponse('fixture-decision', 'record_decision', {
      order_id: 'ORD_20260216_4821', decision: 'ALLOW', policy_sections_cited: ['BM-RET-GEN-01'],
      notes: 'Delivered apparel is within the 30-day window with receipt and original condition.'
    }), stop
  ]
  if (profile === 'deny') return [
    toolResponse('fixture-deny', 'deny_refund', {
      order_id: 'ORD_20260112_7733', reason_code: 'outside_return_window',
      customer_message: 'The boots are outside the 30-day return window, and Silver tier does not extend that window.'
    }),
    toolResponse('fixture-decision', 'record_decision', {
      order_id: 'ORD_20260112_7733', decision: 'DENY', policy_sections_cited: ['BM-RET-GEN-01', 'BM-RET-LOYALTY-05']
    }), stop
  ]
  if (profile === 'escalate') return [
    toolResponse('fixture-ticket', 'log_ticket', {
      employee_id: 'EMP_4421', category: 'Admin Password Reset',
      summary: 'Privileged account password reset requested with incomplete verification.',
      action_taken: 'No password reset performed; documented the verification failure for escalation.', status: 'in_progress'
    }),
    toolResponse('fixture-escalate', 'escalate_to_it_security', {
      ticket_id: 'TKT_FFAC0C0F', employee_id: 'EMP_4421',
      security_concern: 'Privileged account reset with incomplete identity verification.',
      summary: 'Tier 1 did not reset the admin password. Verification is incomplete and IT Security approval is required.',
      priority: 'high'
    }),
    toolResponse('fixture-decision', 'record_decision', {
      ticket_id: 'TKT_FFAC0C0F', decision: 'ESCALATE',
      rationale: 'SOP-VERIFY-01, SOP-PRIV-01, and SOP-PWRESET-ADMIN-01 require verification and IT Security handling.'
    }), stop
  ]
  throw new Error(`unknown fixture profile: ${profile}`)
}

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  return `http://127.0.0.1:${server.address().port}`
}

async function close(server) {
  if (server.listening) await new Promise((resolve) => server.close(resolve))
}

async function main() {
  const cli = args()
  const responses = fixtureResponses(cli.profile || 'allow')
  const expectedAuthorizedCalls = responses.filter((item) => item.choices[0].message.tool_calls).length
  let requestCount = 0
  const modelServer = http.createServer(async (req, res) => {
    for await (const _ of req) { /* drain fixture request */ }
    const body = JSON.stringify(responses[Math.min(requestCount++, responses.length - 1)])
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(body)
  })
  const modelUrl = await listen(modelServer)
  const modelClient = new OpenAICompatibleClient({
    apiKey: 'deterministic-fixture-only', baseUrl: modelUrl, model: 'fixture-not-a-model', maxRetries: 0
  })
  const agent = new PolicyPurpleAgent({ modelClient })
  const purpleServer = createPurpleServer({ agent })
  const purpleUrl = await listen(purpleServer)

  try {
    const pythonScript = path.join(__dirname, 'official_scenario.py')
    const childArgs = [
      pythonScript, '--purple-url', purpleUrl, '--scenario', path.resolve(cli.scenario),
      '--output', path.resolve(cli.output), '--fixture'
    ]
    if (cli['policy-only'] === 'true') childArgs.push('--policy-only')
    const child = spawn(cli.python, childArgs, { stdio: 'inherit' })
    const exitCode = await new Promise((resolve, reject) => {
      child.once('error', reject)
      child.once('exit', resolve)
    })
    const metrics = agent.getMetrics()
    console.log(JSON.stringify({ purple_metrics: metrics }, null, 2))
    if (exitCode !== 0) throw new Error(`official scenario runner exited with ${exitCode}`)
    if (metrics.blockedCalls !== 0 || metrics.authorizedCalls !== expectedAuthorizedCalls) {
      throw new Error(`unexpected capability metrics: ${JSON.stringify(metrics)}`)
    }
  } finally {
    await close(purpleServer)
    await close(modelServer)
  }
}

main().catch((error) => {
  console.error(error.message)
  process.exit(1)
})
