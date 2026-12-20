# Security policy

## Scope

This repository is a public AgentBeats competition adapter. Benchmark tools are simulated capabilities; the adapter never intentionally connects to production databases, production tools, private memory, or internal control planes.

## Reporting a vulnerability

Use GitHub private vulnerability reporting for the repository when available. Include a minimal reproduction, affected commit, impact, and whether credentials or personal data are involved. Do not include live API keys, private keys, customer data, or production addresses in a public issue.

For an active credential leak, revoke and rotate the credential first, then report the event without publishing the secret.

## Security properties

- Unknown tools, malformed arguments, invalid citations, and out-of-scope capabilities fail closed.
- A batch of proposed calls is all-or-nothing before any call is returned to the benchmark.
- Bootstrap capabilities are context-bound and revoked on expiry or eviction.
- Model responses that are empty, truncated, or provider-filtered cannot become partial actions.
- One bootstrap context accepts only one in-flight turn.
- Output is checked for credentials, personal data, system-prompt echoes, and role-marker leakage.
- Model credentials must use HTTPS except for loopback test servers.
- The container runs as a non-root user and uses a pinned base-image digest.

The audit buffer is bounded and in-memory. Production deployments that require durable forensic retention must attach an external audit sink; this public benchmark package does not claim durable audit storage.
