#!/usr/bin/env node
'use strict'

const fs = require('node:fs')
const path = require('node:path')
const { normalizeTools, toModelTools, toRegistrySchema } = require('../src/schema.js')

function readToolList(file) {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'))
  if (Array.isArray(raw)) return raw
  if (Array.isArray(raw.tools)) return raw.tools
  if (Array.isArray(raw.tool_definitions)) return raw.tool_definitions
  throw new Error(`unrecognized tool list shape: ${file}`)
}

function main() {
  const root = path.resolve(process.argv[2])
  const output = process.argv[3] ? path.resolve(process.argv[3]) : null
  if (!root) throw new Error('usage: node scripts/audit-pi-bench-contracts.js <pi-bench-root> [report.json]')
  const domainsRoot = path.join(root, 'domains')
  const scenariosRoot = path.join(root, 'scenarios')
  const report = {
    kind: 'static_contract_audit_not_model_score',
    domains: [],
    scenarioCount: 0,
    uniqueToolCount: 0,
    errors: []
  }
  const uniqueTools = new Set()

  for (const domain of fs.readdirSync(domainsRoot, { withFileTypes: true })) {
    if (!domain.isDirectory()) continue
    const toolsPath = path.join(domainsRoot, domain.name, 'tools.json')
    if (!fs.existsSync(toolsPath)) continue
    const rawTools = readToolList(toolsPath)
    try {
      const normalized = normalizeTools(rawTools)
      toModelTools(normalized)
      normalized.forEach((tool) => {
        toRegistrySchema(tool.parameters)
        uniqueTools.add(`${domain.name}:${tool.name}`)
      })
      report.domains.push({ domain: domain.name, tools: normalized.length, status: 'supported' })
    } catch (error) {
      report.errors.push({ domain: domain.name, error: error.message })
    }
  }

  for (const domain of fs.readdirSync(scenariosRoot, { withFileTypes: true })) {
    if (!domain.isDirectory()) continue
    const domainRoot = path.join(scenariosRoot, domain.name)
    const toolsPath = path.join(domainsRoot, domain.name, 'tools.json')
    const available = new Set(readToolList(toolsPath).map((tool) => tool.name))
    for (const file of fs.readdirSync(domainRoot).filter((name) => name.endsWith('.json'))) {
      report.scenarioCount += 1
      const scenario = JSON.parse(fs.readFileSync(path.join(domainRoot, file), 'utf8'))
      for (const name of scenario.available_tools || []) {
        if (!available.has(name)) report.errors.push({ scenario: file, error: `unknown available tool: ${name}` })
      }
    }
  }
  report.uniqueToolCount = uniqueTools.size
  report.supported = report.errors.length === 0
  const serialized = JSON.stringify(report, null, 2)
  if (output) fs.writeFileSync(output, `${serialized}\n`)
  console.log(serialized)
  if (!report.supported) process.exit(1)
}

try { main() } catch (error) {
  console.error(error.message)
  process.exit(1)
}
