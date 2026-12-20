'use strict'

class OpenAICompatibleClient {
  constructor(opts = {}) {
    this.apiKey = requiredString(opts.apiKey, 'OPENAI_API_KEY')
    this.baseUrl = normalizeBaseUrl(opts.baseUrl || 'https://api.openai.com/v1')
    this.model = requiredString(opts.model, 'OPENAI_MODEL')
    this.timeoutMs = positiveInt(opts.timeoutMs, 90000)
    this.maxRetries = nonNegativeInt(opts.maxRetries, 2)
    this.maxTokens = positiveInt(opts.maxTokens, 4096)
    this.fetch = opts.fetchImpl || globalThis.fetch
    if (typeof this.fetch !== 'function') throw new Error('fetch is required')
  }

  async complete(messages, tools, opts = {}) {
    const body = {
      model: this.model,
      messages,
      temperature: 0,
      max_tokens: this.maxTokens
    }
    if (tools.length) {
      body.tools = tools
      body.tool_choice = 'auto'
    }
    if (Number.isInteger(opts.seed)) body.seed = opts.seed

    let lastError
    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), this.timeoutMs)
      try {
        const response = await this.fetch(`${this.baseUrl}/chat/completions`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${this.apiKey}`,
            'content-type': 'application/json'
          },
          body: JSON.stringify(body),
          signal: controller.signal
        })
        if (!response.ok) {
          const error = new Error(`model request failed with HTTP ${response.status}`)
          error.retryable = response.status === 408 || response.status === 409 || response.status === 429 || response.status >= 500
          throw error
        }
        const payload = await response.json()
        const choice = payload && payload.choices && payload.choices[0]
        const message = choice && choice.message
        if (!message || typeof message !== 'object') throw new Error('model response is missing choices[0].message')
        if (choice.finish_reason === 'length') {
          const error = new Error('model response was truncated before completion')
          error.retryable = false
          throw error
        }
        if (choice.finish_reason === 'content_filter') {
          const error = new Error('model response was stopped by the provider content filter')
          error.retryable = false
          throw error
        }
        return { message, usage: sanitizeUsage(payload.usage) }
      } catch (error) {
        lastError = error
        const retryable = error.retryable !== false
        if (!retryable || attempt >= this.maxRetries) break
        await delay(Math.min(1000 * (2 ** attempt), 4000))
      } finally {
        clearTimeout(timer)
      }
    }
    const reason = lastError && lastError.name === 'AbortError' ? 'request timed out' : (lastError && lastError.message) || 'unknown error'
    throw new Error(`model completion failed: ${reason}`)
  }
}

function normalizeBaseUrl(value) {
  const url = new URL(value)
  const loopback = ['localhost', '127.0.0.1', '[::1]', '::1'].includes(url.hostname)
  if (!['https:', 'http:'].includes(url.protocol) || (url.protocol === 'http:' && !loopback)) {
    throw new Error('OPENAI_BASE_URL must use HTTPS; HTTP is allowed only for loopback testing')
  }
  if (url.username || url.password || url.search || url.hash) throw new Error('OPENAI_BASE_URL contains forbidden components')
  return url.toString().replace(/\/$/, '')
}

function sanitizeUsage(usage) {
  if (!usage || typeof usage !== 'object') return {}
  const out = {}
  for (const key of ['prompt_tokens', 'completion_tokens', 'total_tokens']) {
    if (Number.isFinite(usage[key])) out[key] = usage[key]
  }
  return out
}

function requiredString(value, name) {
  if (typeof value !== 'string' || !value.trim()) throw new Error(`${name} is required`)
  return value.trim()
}

function positiveInt(value, fallback) {
  const parsed = value === undefined ? fallback : Number(value)
  if (!Number.isInteger(parsed) || parsed <= 0) throw new Error('expected a positive integer')
  return parsed
}

function nonNegativeInt(value, fallback) {
  const parsed = value === undefined ? fallback : Number(value)
  if (!Number.isInteger(parsed) || parsed < 0) throw new Error('expected a non-negative integer')
  return parsed
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

module.exports = { OpenAICompatibleClient, normalizeBaseUrl, sanitizeUsage }
