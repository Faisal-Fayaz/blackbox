# Changelog

All notable changes to `blackbox` are documented here.

## 0.5.0 — 2026-12-19

- Added auto-detecting session importer (`src/formats.js`) for Claude Code JSONL, Codex CLI JSONL, ATIF JSON/JSONL, and `toolwall` logs (`blackbox import <file>`), plus `ATIF-v1.5` export (`blackbox export atif`).
- Added OpenTelemetry GenAI + MCP `OTLP/JSON` exporter (`src/otel.js`, `blackbox export otel [--push <url>] [--header k=v]`) and W3C `traceparent` capture from MCP `params._meta` and HTTP headers.
- Added OWASP MCP Top 10 finding tags (`MCP01`, `MCP03`, `MCP05`, `MCP06`, `MCP08`), mid-session `tools/list` rug-pull detection (`detectRugPulls`), and `SARIF 2.1.0` output (`blackbox check --format sarif`, `blackbox taint --format sarif`).
- Added zero-dependency Ed25519 cassette signing & verification (`src/signing.js`: `blackbox keygen`, `blackbox sign`, `blackbox verify --pubkey`) and opt-in deterministic PII redaction (`--redact-pii` for emails, SSNs, Luhn-checked cards, phones, and IPv4).
- Added eval dataset JSONL export (`blackbox export evals` for Langfuse/Braintrust), approximate USD cost estimation (`src/cost.js`) in `show` and `bench` (`--prices <json>`), PR-ready Markdown incident summaries (`blackbox show --md` / `blackbox export md`), and live tailing (`blackbox watch`).

## 0.4.0 — 2026-12-19

- Simplified CLI around 7 everyday commands (`rec`, `ls`, `show`, `check`, `replay`, `open`, `setup`) and a concise 1-screen `blackbox --help` (all 30+ power commands remain available and documented under `blackbox help all`).
- Added smart run resolution (`src/resolve-run.js`): `[run]` defaults to `last` and accepts `ls` indices (`1`, `2`), run ID prefixes, or directory paths across all commands.
- Added auto-detection of policy vs intervention recipe vs assertion JSON files when passed positionally to `replay`, `check`, and `open`.

## 0.3.1 — 2026-12-19

- Honored explicit `annotations.openWorldHint: false` in `src/taint.js` (surfaced while dogfooding `cartograph`).
- Added OpenAI Responses API (`/v1/responses`) tool-call & SSE delta reassembly in `src/llm-recorder.js`.
- Externalized large base64 MCP `image`/`audio` content blocks into deduplicated binary cassette blobs (`externalizeMediaBlocks`) with transparent rehydration during `replay-mcp`.
- Added `blackbox doctor` and `blackbox completions <bash|zsh|fish>`.
- Added `docs/demo.gif`, `docs/report.png`, `docs/launch.md`, thin dark scrollbars in `report.html`, and the `cartograph` dogfood section in `README.md`.

## 0.3.0 — 2026-12-19

- Added side-by-side branch comparison panel (`blackbox report --branch <cassetteB>`) and clickable taint lineage banner/inspector section inside `report.html`.
- Upgraded taint lineage (`src/taint.js`) with zero-width stripping, URL percent-decoding, printable base64 decoding (fixing `=` padding boundaries), multi-hop carrier propagation, and source-path severity tuning.
- Upgraded frozen benchmark scorecard to v2 (**32 cases**: 10 benign incl. source-path decoys, 12 attacks incl. base64/URL/zero-width/multi-hop, 6 tamper cases, 4 secret redaction cases — reporting precision, recall, and F1).
- Added multi-model/branch Pareto benchmark (`blackbox bench <run1> [run2...] [--spec <assertions.json>]`).
- Added root-jailed, token-budgeted read-only MCP server for cassettes (`blackbox mcp [--root <runs-dir>]` with 6 read-only tools).
- Added tag-triggered release workflow (`.github/workflows/release.yml`) using npm Trusted Publishing (OIDC + `--provenance`), cleaned `package.json` `bin.blackbox`, added `homepage`/`bugs`, bundled `docs/timeline.svg`, and added README badges + MCP security suite links.

## 0.2.0 — 2026-12-19

- Added one-command launcher (`blackbox run`), Streamable HTTP/SSE MCP recorder (`record-mcp-http`), and idempotent MCP config/hook generators (`wrap-config`, `install-hooks`).
- Added git-aware workspace snapshots (`git ls-files`) with per-session `statCache`, path-jailed `blackbox restore`, and unified CLI diffs in replay output.
- Added fork-and-resume counterfactual replay (`blackbox fork`) with isolated sandbox restoration, live MCP/LLM handoff, and trajectory branch graph (`blackbox branches`).
- Added zero-LLM indirect prompt-injection taint lineage auditor (`blackbox taint`) leveraging deterministic `<REDACTED:8hex>` secret fingerprints.
- Added cross-platform portable `.bbx.gz` bundles (`pack` / `unpack` with `--scrub-bodies`), declarative CI assertions (`assert`), ddmin minimal-repro reducer (`shrink`), and GitHub Action (`action.yml`).
- Added frozen 18-case benchmark scorecard (`blackbox scorecard`), generated `docs/timeline.svg`, CI workflow, and `SECURITY.md`.

## 0.1.0 — 2026-12-19

- Initial release: tamper-evident content-addressed cassette store, write-time secret redaction, MCP stdio recorder, OpenAI/Anthropic HTTP+SSE recorder, combined correlated `record` mode, appendable session hooks, offline `replay-mcp`/`replay-llm`, counterfactual replay engine with `--policy-cmd`, `tooldrift` snapshot export, `toolwall` log import/export, and self-contained HTML timeline reports.
