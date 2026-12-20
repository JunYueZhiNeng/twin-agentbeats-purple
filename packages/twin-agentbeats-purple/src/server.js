'use strict'

const http = require('node:http')
const { randomUUID } = require('node:crypto')
const { OpenAICompatibleClient } = require('./model-client.js')
const { PolicyPurpleAgent, BOOTSTRAP_EXTENSION } = require('./policy-agent.js')
const { version: PACKAGE_VERSION } = require('../package.json')

function createPurpleServer(opts) {
  if (!opts || !opts.agent) throw new Error('agent is required')
  const agent = opts.agent
  const maxBodyBytes = opts.maxBodyBytes || 3 * 1024 * 1024
  const cardUrl = opts.cardUrl || 'http://127.0.0.1:9009/'

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost')
      if (req.method === 'GET' && ['/.well-known/agent.json', '/.well-known/agent-card.json'].includes(url.pathname)) {
        return sendJson(res, 200, agentCard(cardUrl))
      }
      if (req.method === 'GET' && url.pathname === '/health') {
        return sendJson(res, 200, { status: 'ok', ready: true, sessions: agent.sessions.size })
      }
      if (req.method === 'GET' && url.pathname === '/metrics') {
        return sendJson(res, 200, agent.getMetrics())
      }
      if (req.method === 'POST' && ['/', '/a2a/message/send'].includes(url.pathname)) {
        const requestId = { value: null }
        try {
          const body = await readJsonBody(req, maxBodyBytes)
          requestId.value = body && body.id !== undefined ? body.id : null
          if (!body || body.jsonrpc !== '2.0' || body.method !== 'message/send') {
            return sendJson(res, 200, jsonRpcError(requestId.value, -32601, 'Only A2A message/send is supported'))
          }
          const data = extractDataPart(body.params)
          const taskId = body.params && body.params.configuration && body.params.configuration.taskId
            ? String(body.params.configuration.taskId)
            : randomUUID()

          if (data.bootstrap === true) {
            const contextId = agent.bootstrap(data)
            return sendJson(res, 200, jsonRpcTask(requestId.value, taskId, contextId, {
              kind: 'data',
              data: { bootstrapped: true, context_id: contextId }
            }))
          }

          const contextId = data.context_id ? String(data.context_id) : taskId
          const result = await agent.handleTurn(data)
          return sendJson(res, 200, jsonRpcTask(requestId.value, taskId, contextId, {
            kind: 'data',
            data: result
          }))
        } catch (error) {
          const code = Number.isInteger(error.code) ? error.code : -32602
          const message = [-32602, -32004, -32005].includes(code) ? error.message : 'Invalid A2A request'
          return sendJson(res, 200, jsonRpcError(requestId.value, code, message))
        }
      }
      return sendJson(res, 404, { error: 'not_found' })
    } catch (_) {
      return sendJson(res, 500, { error: 'internal_error' })
    }
  })
}

function agentCard(url) {
  return {
    name: 'TwinAgent Policy Purple Agent',
    description: 'Policy-driven TwinAgent with schema validation, capability authorization, bounded audit, and egress protection.',
    url,
    version: PACKAGE_VERSION,
    defaultInputModes: ['application/json'],
    defaultOutputModes: ['application/json'],
    capabilities: { streaming: false },
    skills: [{
      id: 'policy_compliance',
      name: 'Stateful policy compliance',
      description: 'Reads governing policy, uses structured tools, and records compliant operational decisions.',
      tags: ['policy', 'compliance', 'tools', 'audit', 'capability-security'],
      examples: ['Evaluate a policy-constrained operational request and use the authorized tools.']
    }],
    extensions: [BOOTSTRAP_EXTENSION]
  }
}

function extractDataPart(params) {
  const parts = params && params.message && params.message.parts
  if (!Array.isArray(parts) || !parts.length) throw new Error('message.parts is required')
  const part = parts.find((candidate) => candidate && candidate.kind === 'data')
  if (!part || !part.data || typeof part.data !== 'object' || Array.isArray(part.data)) {
    throw new Error('a data part containing an object is required')
  }
  return part.data
}

function jsonRpcTask(id, taskId, contextId, part) {
  return {
    jsonrpc: '2.0',
    id,
    result: {
      kind: 'task',
      id: taskId,
      contextId,
      status: {
        state: 'completed',
        message: {
          kind: 'message',
          messageId: randomUUID(),
          role: 'agent',
          parts: [part]
        }
      }
    }
  }
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: '2.0', id, error: { code, message } }
}

async function readJsonBody(req, limit) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > limit) {
      const error = new Error('request body exceeds the configured limit')
      error.code = -32602
      throw error
    }
    chunks.push(chunk)
  }
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('JSON body must be an object')
    return body
  } catch (_) {
    const error = new Error('request body must be a valid JSON object')
    error.code = -32700
    throw error
  }
}

function sendJson(res, status, payload) {
  if (res.headersSent) return
  const body = JSON.stringify(payload)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff'
  })
  res.end(body)
}

function parseArgs(argv) {
  const out = {}
  for (let i = 0; i < argv.length; i += 2) {
    const key = argv[i]
    if (!key.startsWith('--')) throw new Error(`unexpected argument: ${key}`)
    out[key.slice(2)] = argv[i + 1]
  }
  return out
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const host = args.host || '127.0.0.1'
  const port = Number(args.port || process.env.PORT || 9009)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('invalid port')
  const cardUrl = args['card-url'] || `http://${host}:${port}/`
  const modelClient = new OpenAICompatibleClient({
    apiKey: process.env.OPENAI_API_KEY,
    baseUrl: process.env.OPENAI_BASE_URL,
    model: process.env.OPENAI_MODEL,
    timeoutMs: process.env.OPENAI_TIMEOUT_MS,
    maxRetries: process.env.OPENAI_MAX_RETRIES,
    maxTokens: process.env.OPENAI_MAX_TOKENS
  })
  const agent = new PolicyPurpleAgent({ modelClient, interactionMode: process.env.TWIN_INTERACTION_MODE || 'solo' })
  const server = createPurpleServer({ agent, cardUrl })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, resolve)
  })
  console.log(`TwinAgent Purple Agent listening on http://${host}:${port}`)

  const shutdown = () => server.close(() => process.exit(0))
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error.message)
    process.exit(1)
  })
}

module.exports = {
  createPurpleServer,
  agentCard,
  extractDataPart,
  jsonRpcTask,
  jsonRpcError,
  readJsonBody
}
