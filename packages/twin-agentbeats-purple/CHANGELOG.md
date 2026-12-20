# Changelog

## 0.2.0 — 2026-12-21

- Added real-model Pi-Bench policy compliance and multi-turn state handling.
- Added exact public policy-clause citation normalization and evidence gates.
- Added fail-closed handling for empty, truncated, and provider-filtered model responses.
- Added per-context concurrent-turn rejection.
- Corrected multi-turn STOP handling to consider only the latest user message.
- Aligned public system-prompt leakage fingerprints with the actual public prompt.
- Added release-only public core subset, pinned non-root Docker build, Apache-2.0 licensing, SBOM, checksums, and reproducible release staging.
- Local evidence remains explicitly separate from official leaderboard results.

## 0.1.0 — 2026-12-20

- Initial isolated AgentBeats Purple adapter and deterministic protocol preflight.
