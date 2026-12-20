# Changelog

All notable changes to `blackbox` are documented here.

## 0.6.1 — 2026-12-20

- Preserved `signature.json` across `pack`/`unpack` `.bbx.gz` bundles (`src/bundle.js`) while omitting stale signatures on `--scrub-bodies` re-chaining; updated `pack`/`unpack` CLI summaries to note signed bundles.
- Surfaced estimated USD cost, Ed25519 signature status/fingerprint (`SIGNED <fp>` / `SIG STALE`), and OWASP MCP tags (`MCP01`/`MCP03`/`MCP05`/`MCP06`) on taint banner chips in `report.html` (`src/report.js`).
- Added `test/step13-v061.test.js`, including an end-to-end composite `action.yml` smoke test (`verify --pubkey`, `check` + `sarif-out` + `md-out`, `md`, and `replay`).

## 0.6.0 — 2026-12-19

- Centralized version reporting (`src/version.js`) reading from `package.json` across ATIF, OTLP, SARIF, and `blackbox mcp`.
- Upgraded `action.yml` for `v0.5+` CI workflows: added `check` and `md` modes, `pubkey` verification, `sarif-out` (GitHub Code Scanning), and `md-out` (PR incident summary) outputs.
- Hardened Claude Code and Codex CLI importers (`src/formats.js`) against real-world transcripts (scanning past 15 prelude lines, recognizing `permission-mode` / `file-history-snapshot` / `turn_context` / `token_usage_record` / `custom_tool_call`, skipping empty `thinking` blocks, extracting array `tool_result` text), and added `blackbox import --latest [auto|claude-code|codex]`.
- Added prompt-caching token cost adjustments (`cache_read_input_tokens`, `cached_input_tokens`, `cache_write_input_tokens`) in `src/cost.js`.
- Upgraded `blackbox watch` (`src/watch.js`) to detect description/schema/annotation rug pulls (`MCP03`) via `diffToolSurfaces` and live indirect prompt-injection taint alerts (`MCP01`/`MCP06`).
- Expanded `blackbox mcp` (`src/mcp-server.js`) from 6 to 9 read-only tools (`rug_pulls`, `cost_summary`, `incident_markdown`) and added OWASP/category metadata to `taint_summary`.
- Upgraded frozen benchmark scorecard to v3 (**42 cases**: adds 3 mid-session `MCP03` rug pulls, 3 Ed25519 signature checks, and 4 opt-in PII redaction checks) and refreshed `docs/launch.md`.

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
