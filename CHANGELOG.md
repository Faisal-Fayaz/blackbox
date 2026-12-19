# Changelog

All notable changes to `blackbox` are documented here.

## [Unreleased]

- Added tag-triggered release workflow (`.github/workflows/release.yml`) using npm Trusted Publishing (OIDC + `--provenance`).
- Dropped leading `./` from `package.json` `bin.blackbox` to silence npm's normalize warning, added `homepage`/`bugs`, and included `docs/timeline.svg` in the npm tarball.
- Added CI/npm/Node/license badges, `npm`/`npx` install commands, and MCP security suite cross-links to `README.md`.

## 0.2.0 — 2026-12-19

- Added one-command launcher (`blackbox run`), Streamable HTTP/SSE MCP recorder (`record-mcp-http`), and idempotent MCP config/hook generators (`wrap-config`, `install-hooks`).
- Added git-aware workspace snapshots (`git ls-files`) with per-session `statCache`, path-jailed `blackbox restore`, and unified CLI diffs in replay output.
- Added fork-and-resume counterfactual replay (`blackbox fork`) with isolated sandbox restoration, live MCP/LLM handoff, and trajectory branch graph (`blackbox branches`).
- Added zero-LLM indirect prompt-injection taint lineage auditor (`blackbox taint`) leveraging deterministic `<REDACTED:8hex>` secret fingerprints.
- Added cross-platform portable `.bbx.gz` bundles (`pack` / `unpack` with `--scrub-bodies`), declarative CI assertions (`assert`), ddmin minimal-repro reducer (`shrink`), and GitHub Action (`action.yml`).
- Added frozen 18-case benchmark scorecard (`blackbox scorecard`), generated `docs/timeline.svg`, CI workflow, and `SECURITY.md`.

## 0.1.0 — 2026-12-19

- Initial release: tamper-evident content-addressed cassette store, write-time secret redaction, MCP stdio recorder, OpenAI/Anthropic HTTP+SSE recorder, combined correlated `record` mode, appendable session hooks, offline `replay-mcp`/`replay-llm`, counterfactual replay engine with `--policy-cmd`, `tooldrift` snapshot export, `toolwall` log import/export, and self-contained HTML timeline reports.
