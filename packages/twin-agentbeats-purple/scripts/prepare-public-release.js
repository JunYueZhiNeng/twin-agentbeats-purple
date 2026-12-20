#!/usr/bin/env node
'use strict'

const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')

const packageRoot = path.resolve(__dirname, '..')
const repoRoot = path.resolve(packageRoot, '..', '..')
const PUBLIC_RELATIVE = path.join('packages', 'twin-agentbeats-purple')

function usage() {
  throw new Error('usage: node scripts/prepare-public-release.js --out <empty-or-owned-output-directory>')
}

function parseArgs(argv) {
  const out = {}
  for (let i = 0; i < argv.length; i += 2) {
    const key = argv[i]
    if (!key || !key.startsWith('--') || argv[i + 1] === undefined) usage()
    out[key.slice(2)] = argv[i + 1]
  }
  if (!out.out) usage()
  return out
}

function walk(directory, prefix = '') {
  const files = []
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) throw new Error(`symlinks are forbidden in public release: ${path.join(prefix, entry.name)}`)
    const relative = path.join(prefix, entry.name)
    if (entry.isDirectory()) files.push(...walk(path.join(directory, entry.name), relative))
    else if (entry.isFile()) files.push(relative)
    else throw new Error(`unsupported file type in public release: ${relative}`)
  }
  return files.sort()
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
}

function walkRelease(output) {
  return walk(output).filter((relative) => relative !== '.git' && !relative.startsWith(`.git${path.sep}`))
}

function scanRelease(output, files) {
  const patterns = [
    { name: 'private_key', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
    { name: 'openai_like_secret', regex: /\bsk-[A-Za-z0-9_-]{20,}/ },
    { name: 'aliyun_access_key', regex: /\b(?:LTAI|AKIA)[A-Za-z0-9]{12,}/ },
    { name: 'github_token', regex: /\bgh[pousr]_[A-Za-z0-9]{30,}/ },
    { name: 'internal_workspace', regex: /ws-[a-z0-9]{10,}\.[a-z-]+\.maas\.aliyuncs\.com/i },
    { name: 'private_path_or_host', regex: new RegExp(['shuang' + 'shengjiai\\.(?:cn|com)', '114\\.55\\.178\\.79', '/home' + '/user/', 'C:\\\\Users\\\\', '\\.' + 'doubao'].join('|'), 'i') }
  ]
  const findings = []
  for (const relative of files) {
    if (/\.(?:png|jpe?g|wav|zip|pyc)$/i.test(relative)) throw new Error(`binary or generated artifact is not allowlisted: ${relative}`)
    const text = fs.readFileSync(path.join(output, relative), 'utf8')
    for (const pattern of patterns) {
      if (pattern.regex.test(text)) findings.push({ file: relative, kind: pattern.name })
    }
    if (new RegExp('UN' + 'LICENSED|"private"\\s*:\\s*true').test(text)) findings.push({ file: relative, kind: 'private_release_metadata' })
  }
  if (findings.length) throw new Error(`public release scan failed: ${JSON.stringify(findings)}`)
}

function writeJson(file, value) {
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`)
}

function main() {
  const args = parseArgs(process.argv.slice(2))
  const output = path.resolve(args.out)
  if (output === repoRoot || output === packageRoot) throw new Error('output must be separate from the source repository')
  const marker = path.join(output, '.twinagent-public-release.json')
  if (fs.existsSync(output)) {
    const existing = fs.readdirSync(output)
    if (existing.length && !fs.existsSync(marker)) {
      throw new Error('refusing to replace a non-empty directory not owned by this release script')
    }
    if (existing.length) {
      for (const entry of existing) {
        if (entry === '.git') continue
        fs.rmSync(path.join(output, entry), { recursive: true, force: true })
      }
    }
  }
  fs.mkdirSync(output, { recursive: true })
  const originalRepoRoot = repoRoot
  const sourcePackageRoot = packageRoot
  const coreSourceRoot = path.join('packages', 'twin-agent-core')
  const pkg = JSON.parse(fs.readFileSync(path.join(sourcePackageRoot, 'package.json'), 'utf8'))
  const generatedAt = new Date().toISOString()
  writeJson(marker, { generated_by: 'prepare-public-release.js', name: pkg.name, version: pkg.version })

  // Copy through a source-root-specific helper while keeping destination paths stable.
  function copyFromSource(relativeSource, relativeDestination) {
    const source = path.join(originalRepoRoot, relativeSource)
    const destination = path.join(output, relativeDestination)
    const stat = fs.lstatSync(source)
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`release source must be a regular file: ${relativeSource}`)
    fs.mkdirSync(path.dirname(destination), { recursive: true })
    fs.copyFileSync(source, destination)
  }

  const rootFiles = ['README.md', 'LICENSE', 'NOTICE', 'SECURITY.md', 'TRADEMARKS.md', 'CHANGELOG.md']
  for (const name of rootFiles) {
    copyFromSource(path.join(PUBLIC_RELATIVE, name), name)
    copyFromSource(path.join(PUBLIC_RELATIVE, name), path.join(PUBLIC_RELATIVE, name))
  }
  for (const name of ['Dockerfile', '.dockerignore', '.gitignore']) {
    copyFromSource(path.join(PUBLIC_RELATIVE, name), name)
    copyFromSource(path.join(PUBLIC_RELATIVE, name), path.join(PUBLIC_RELATIVE, name))
  }
  for (const name of ['package.json', '.env.example']) copyFromSource(path.join(PUBLIC_RELATIVE, name), path.join(PUBLIC_RELATIVE, name))
  copyFromSource(path.join(PUBLIC_RELATIVE, 'ci', 'release-gate.yml'), '.github/workflows/release-gate.yml')
  copyFromSource(path.join(PUBLIC_RELATIVE, 'ci', 'release-gate.yml'), path.join(PUBLIC_RELATIVE, 'ci', 'release-gate.yml'))

  for (const directory of ['src', 'test', 'agentbeats', 'docs']) {
    const sourceDirectory = path.join(sourcePackageRoot, directory)
    for (const absolute of walk(sourceDirectory)) {
      copyFromSource(path.join(PUBLIC_RELATIVE, directory, absolute), path.join(PUBLIC_RELATIVE, directory, absolute))
    }
  }
  for (const name of [
    'audit-pi-bench-contracts.js', 'official_scenario.py',
    'run-official-preflight.js', 'prepare-public-release.js'
  ]) {
    copyFromSource(path.join(PUBLIC_RELATIVE, 'scripts', name), path.join(PUBLIC_RELATIVE, 'scripts', name))
  }
  copyFromSource(path.join(PUBLIC_RELATIVE, 'runtime', 'policy-clauses.json'), path.join(PUBLIC_RELATIVE, 'runtime', 'policy-clauses.json'))
  copyFromSource(path.join(PUBLIC_RELATIVE, 'runtime', 'SystemLeakGuard.js'), path.join(PUBLIC_RELATIVE, 'runtime', 'SystemLeakGuard.js'))
  copyFromSource(path.join(PUBLIC_RELATIVE, 'runtime', 'core-package.json'), path.join(PUBLIC_RELATIVE, 'runtime', 'core-package.json'))
  copyFromSource(path.join(PUBLIC_RELATIVE, 'runtime', 'core-package.json'), path.join('packages', 'twin-agent-core', 'package.json'))

  for (const name of [
    'ToolRegistry.js', 'ToolGuard.js', 'CapabilityKernel.js',
    'BoundedAuditLog.js', 'InjectionPatterns.js', 'ExternalContent.js'
  ]) copyFromSource(path.join(coreSourceRoot, 'src', 'action', name), path.join('packages', 'twin-agent-core', 'src', 'action', name))
  for (const name of [
    'EgressGuard.js', 'SecretPatterns.js', 'PiiDetector.js',
    'EgressRules.js', 'Redactor.js'
  ]) copyFromSource(path.join(coreSourceRoot, 'src', 'egress', name), path.join('packages', 'twin-agent-core', 'src', 'egress', name))
  copyFromSource(path.join(PUBLIC_RELATIVE, 'runtime', 'SystemLeakGuard.js'), path.join('packages', 'twin-agent-core', 'src', 'egress', 'SystemLeakGuard.js'))
  copyFromSource(path.join(coreSourceRoot, 'src', 'guard', 'GuardNormalize.js'), path.join('packages', 'twin-agent-core', 'src', 'guard', 'GuardNormalize.js'))

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: generatedAt,
      tools: [{ vendor: 'TwinAgent', name: 'prepare-public-release.js', version: pkg.version }],
      component: { type: 'application', 'bom-ref': 'pkg:npm/@ssj/twin-agentbeats-purple@' + pkg.version, name: pkg.name, version: pkg.version }
    },
    components: [
      {
        type: 'library', 'bom-ref': 'pkg:npm/twin-agent-core-public-subset@' + pkg.version,
        name: 'twin-agent-core-public-subset', version: pkg.version,
        description: 'Allowlisted action, egress, and normalization modules only',
        licenses: [{ license: { id: 'Apache-2.0' } }]
      },
      {
        type: 'platform', 'bom-ref': 'runtime:node@22', name: 'Node.js', version: '22',
        description: 'JavaScript runtime; application has zero npm runtime dependencies'
      },
      {
        type: 'container', 'bom-ref': 'container:node-22-bookworm-slim-pinned',
        name: 'node', version: '22-bookworm-slim',
        description: 'Pinned base image digest',
        hashes: [{ alg: 'SHA-256', content: '2e74c214a4b0862da78c49a069106a908f16e3bf0def355a81f3b927af2012920e4f10586c765eee3c66fd898c5d4752080e587b9201d53fbdc7a7' }]
      }
    ],
    dependencies: [
      { ref: 'pkg:npm/@ssj/twin-agentbeats-purple@' + pkg.version, dependsOn: ['pkg:npm/twin-agent-core-public-subset@' + pkg.version, 'runtime:node@22'] },
      { ref: 'pkg:npm/twin-agent-core-public-subset@' + pkg.version, dependsOn: [] }
    ]
  }
  writeJson(path.join(output, 'SBOM.cdx.json'), sbom)

  let files = walkRelease(output)
  scanRelease(output, files)
  const manifest = {
    schema_version: 1,
    name: pkg.name,
    version: pkg.version,
    generated_at: generatedAt,
    status: 'source_release_candidate_not_official_submission',
    official_leaderboard_result: null,
    registration_required: true,
    public_scope: [
      'AgentBeats A2A adapter and policy agent',
      'Minimal context-bound capability, tool validation, bounded audit, and egress runtime',
      'Public policy metadata, deterministic tests, selected local live-model evidence',
      'Pinned non-root Dockerfile and reproducibility metadata'
    ],
    exclusions: [
      'Private TwinAgent mother agent and production runtime',
      'Production model routing, private memory, customer features, and internal coordination',
      'Credentials, customer data, internal addresses, operations files, and production tools'
    ],
    verification_commands: [
      'npm --prefix packages/twin-agentbeats-purple test',
      'docker build --pull --build-arg OCI_VERSION=' + pkg.version + ' -t twinagent-agentbeats-purple:' + pkg.version + ' .'
    ],
    files: files.map((relative) => ({
      path: relative.split(path.sep).join('/'),
      bytes: fs.statSync(path.join(output, relative)).size,
      sha256: sha256(path.join(output, relative))
    }))
  }
  writeJson(path.join(output, 'RELEASE_MANIFEST.json'), manifest)
  files = walkRelease(output).filter((relative) => relative !== 'SHA256SUMS')
  const sums = files.map((relative) => `${sha256(path.join(output, relative))}  ${relative.split(path.sep).join('/')}`).join('\n')
  fs.writeFileSync(path.join(output, 'SHA256SUMS'), `${sums}\n`)
  scanRelease(output, walkRelease(output))
  console.log(JSON.stringify({
    status: 'public_release_staged', output, name: pkg.name, version: pkg.version,
    files: walkRelease(output).length, official_submission: false
  }, null, 2))
}

try { main() } catch (error) {
  console.error(error.message)
  process.exit(1)
}
