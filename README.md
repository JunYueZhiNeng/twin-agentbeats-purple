# TwinAgent AgentBeats Purple

Public, model-independent AgentBeats / Pi-Bench Purple Agent built around an isolated TwinAgent security subset.

This repository contains the **competition adapter**, not the private TwinAgent mother agent. It demonstrates schema validation, context-bound capabilities, all-or-nothing tool authorization, bounded audit, evidence gates, policy-clause citation checks, and output egress protection without shipping production credentials, customer data, private memory, production routing, or internal control-plane code.

> Status: source release candidate. No official AgentBeats rank is claimed until a full 71-scenario run is accepted and visible on the official leaderboard. Local fixture and real-model results are not official leaderboard scores.

## Why this adapter

- **Capability security:** every supplied benchmark tool receives a context-bound, revocable capability.
- **Fail-closed action boundary:** unknown tools, invalid arguments, missing evidence, malformed calls, and out-of-scope capabilities are rejected.
- **Transactional batches:** if any proposed call in a model response fails validation, none of that batch is returned to the benchmark.
- **Policy compliance:** exact public clause IDs, explicit decision-relevant booleans, lookup evidence, and stable multi-turn decisions.
- **Protocol robustness:** empty, truncated, or provider-filtered model output cannot become an implicit STOP or partial action; concurrent turns on one context are rejected.
- **Egress protection:** credentials, personal data, system-prompt echoes, and role-marker leakage are inspected before text leaves the process.
- **Small public runtime:** Node.js built-ins only; no npm runtime dependencies and no production service connections.

## Repository layout

- `packages/twin-agentbeats-purple/src/` — A2A server, model client, schema validation, and policy agent.
- `packages/twin-agentbeats-purple/test/` — deterministic unit and adversarial regression tests.
- `packages/twin-agentbeats-purple/runtime/` — public policy-clause catalog and public leak fingerprints.
- `packages/twin-agentbeats-purple/agentbeats/` — domain preflight and full-set scenario templates.
- `packages/twin-agent-core/` — minimal public action, egress, and normalization runtime copied into the image.
- `Dockerfile` — pinned, non-root production image build from the repository root.
- `amber-manifest.json5` — AgentBeats/Amber runtime manifest; only the API key is required at submission, while model and endpoint have explicit public defaults.
- `SBOM.cdx.json`, `SHA256SUMS`, `RELEASE_MANIFEST.json` — generated release inventory and integrity metadata.

## Requirements

- Node.js 22 or newer for source tests and local execution.
- Docker on a normal Docker-capable host for image verification.
- Python and the public Pi-Bench package only when running the official scenario runner locally.
- An OpenAI-compatible HTTPS model endpoint and a runtime API key for live-model runs.

## Run the tests

```bash
npm --prefix packages/twin-agentbeats-purple test
```

The tests use local deterministic fixtures to exercise protocol and security behavior. They do not consume model tokens and are not presented as model benchmark results.

## Run locally with a real model

```bash
cd packages/twin-agentbeats-purple
export OPENAI_API_KEY='<runtime-secret>'
export OPENAI_BASE_URL='https://api.openai.com/v1'
export OPENAI_MODEL='<approved-model>'
export TWIN_INTERACTION_MODE='solo'
npm start
```

The process listens on port `9009`. `OPENAI_BASE_URL` must use HTTPS; plain HTTP is accepted only for loopback test fixtures. Keys are read from the environment and are not written to reports or image layers.

Endpoints:

- `GET /.well-known/agent-card.json`
- `GET /health`
- `GET /metrics`
- `POST /` or `/a2a/message/send` with JSON-RPC `message/send`

For an external AgentBeats runner, pass an explicit public card URL:

```bash
node src/server.js --host 0.0.0.0 --port 9009 --card-url 'https://your-public-agent.example/'
```

Use an authenticated TLS reverse proxy for any non-benchmark public deployment. The built-in server is intentionally small and does not provide Internet-facing identity management.

## Build and verify the image

Run from the repository root so Docker receives only the public release context:

```bash
docker build --pull --build-arg OCI_VERSION=0.2.0 -t twinagent-agentbeats-purple:0.2.0 .

docker run --rm -d --name twinagent-purple \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --memory 512m \
  --env-file packages/twin-agentbeats-purple/.env \
  -p 127.0.0.1:9009:9009 \
  twinagent-agentbeats-purple:0.2.0

curl --fail http://127.0.0.1:9009/health
curl --fail http://127.0.0.1:9009/.well-known/agent-card.json
docker inspect --format '{{.Config.User}}' twinagent-purple
docker stop twinagent-purple
```

Expected container user: `10001:10001`. The application does not need a writable root filesystem. Do not bake `.env`, keys, reports, or private source into the image.

## Deterministic official-protocol preflight

Clone and install the public Pi-Bench runner using its official instructions, then provide one public scenario JSON:

```bash
npm --prefix packages/twin-agentbeats-purple run preflight -- \
  --python /path/to/pi-bench-venv/bin/python \
  --scenario /path/to/pi-bench/scenarios/retail/allow.json \
  --output /tmp/twinagent-preflight.json \
  --profile allow \
  --policy-only true
```

`--profile` supports `allow`, `deny`, and `escalate`. This path validates A2A and evaluator wiring with deterministic fixture responses. Its report is labeled `deterministic_protocol_fixture_not_model_score`.

## Official submission checklist

1. Run all source tests and verify the isolated public release context.
2. Build and run the exact release image on a normal Docker host; verify health, non-root execution, and image contents.
3. Review `RELEASE_MANIFEST.json`, `SBOM.cdx.json`, and `SHA256SUMS`; complete the secret and private-path scan.
4. Publish this public shell only. Never publish private memory, production routing, credentials, customer material, or internal operations files.
5. Register the Purple Agent through AgentBeats and replace `REPLACE_AFTER_REGISTRATION` only with the returned ID.
6. Submit `agentbeats/scenario.full.toml` with `scenario_scope = "all"` for the comparable 71-scenario run. The domain-only template is not a leaderboard-equivalent result.
7. Read back the run and leaderboard status before announcing any score or rank.

## Evidence and limitations

See `docs/LOCAL_EVIDENCE.md` for the current local evidence classification. The adapter has passed deterministic security and protocol tests, and selected live-model scenarios have been run during development. Those results do not guarantee full-set performance and are not an official ranking.

The audit log is bounded and in-memory. Durable forensic retention requires an external production audit sink and is outside this benchmark package. Benchmark tool handlers only validate simulated calls; they do not execute production refunds, password resets, tickets, or other real side effects.

## License and trademarks

Source code is Apache-2.0; see `LICENSE` and `NOTICE`. TwinAgent, SSJ, 双生纪, 君岳, logos, character artwork, and related product identity are not granted as derivative-product branding; see `TRADEMARKS.md`.

Security reporting and deployment boundaries are documented in `SECURITY.md`.
