FROM node:22-bookworm-slim@sha256:2e74c214a4b0862da78c49a069106a908f16e3bf0def355a81f3b927af2012920e4f10586c765eee3c66fd898c5d4752080e587b9201d53fbdc7a7

ARG OCI_VERSION=0.2.0
LABEL org.opencontainers.image.title="TwinAgent AgentBeats Purple" \
      org.opencontainers.image.description="Public model-independent policy security adapter" \
      org.opencontainers.image.version="${OCI_VERSION}" \
      org.opencontainers.image.source="https://github.com/JunYueZhiNeng/twin-agentbeats-purple" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV NODE_ENV=production
WORKDIR /app

COPY --chown=10001:10001 packages/twin-agentbeats-purple/package.json ./package.json
COPY --chown=10001:10001 packages/twin-agentbeats-purple/src ./src
COPY --chown=10001:10001 packages/twin-agentbeats-purple/runtime/policy-clauses.json ./runtime/policy-clauses.json
COPY --chown=10001:10001 packages/twin-agent-core/src/action ./twin-agent-core/src/action
COPY --chown=10001:10001 packages/twin-agent-core/src/egress ./twin-agent-core/src/egress
COPY --chown=10001:10001 packages/twin-agent-core/src/guard/GuardNormalize.js ./twin-agent-core/src/guard/GuardNormalize.js

RUN mkdir -p /app/packages/twin-agentbeats-purple \
    && ln -s /app/src /app/packages/twin-agentbeats-purple/src \
    && ln -s /app/runtime /app/packages/twin-agentbeats-purple/runtime

USER 10001:10001
EXPOSE 9009
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD ["node", "-e", "fetch('http://127.0.0.1:9009/health').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]
ENTRYPOINT ["node", "src/server.js", "--host", "0.0.0.0", "--port", "9009"]
