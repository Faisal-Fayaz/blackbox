# Changelog

All notable changes to `blackbox` are documented here.

## 1.0.0 — 2027-01-01

- **First stable `1.0.0` release:** consolidates the `0.7.0`–`0.10.0` and `1.0.0-rc.1`/`rc.2` feature set behind the public contract in [docs/contract.md](docs/contract.md), JSON Schemas in `docs/schemas/`, and the frozen `v0.6.1` compatibility fixture (`fixtures/compat/v0.6.1/cassette`). Experimental commands remain explicitly labeled (`fork` live handoff, `watch`, `record-mcp-http`).
- **Full cross-platform CI green:** 7/7 hosted GitHub Actions jobs pass on `19dae67` (`run 53141847867`: Ubuntu, macOS, and Windows on Node `22` and Node `24`, plus the composite `action` dogfood job), incorporating Windows portability fixes (`fb90b75`, `cd1014b`, `19dae67`), `.github/ISSUE_TEMPLATE/*`, and `CONTRIBUTING.md`.
- **Packaging fix & expanded tarball checks:** bundled `fixtures/compat/v0.6.1/cassette/` and `fixtures/cases/retry-auth-guard/` in `package.json` `files` so `blackbox eval-suite` passes from the published npm package (previously 20/26, exit `1`), and expanded `scripts/test-package.mjs` to smoke-test `scorecard`, `eval-suite`, `generate-check`, `shrink`, `share`, and `regress`.
- **Pre-1.0.0 audit hardening:** addressed security, integrity, redaction, regression-runner, CLI/exit-code, transcript/format, schema, `action.yml`, and documentation findings across the codebase; see [docs/evidence.md](docs/evidence.md) for current verification status and remaining open external gates.
- **Intentional hardening changes (security/UX):** server-supplied `annotations.openWorldHint: false` no longer suppresses `sourceRe` taint heuristics (`src/taint.js`, `src/watch.js`); recorded `sessionId` / `mcp-session-id` values are deterministically redacted on disk (`src/redact.js`); regression `case.json` `env` is restricted to safe allowlisted variables (`TZ`, `LANG`, `LC_ALL`, `LC_CTYPE`, `NO_COLOR`, `CI`); `open --latest` no longer falls back to an unrelated single-project transcript when `cwd` does not match; and `signature.json` v2 binds a canonical `manifestHash` alongside `runId`, `rootHash`, and `eventCount` (legacy v1 signatures remain verifiable).

## 1.0.0-rc.2 — 2026-12-25

- **macOS compatibility fixes (from `87e585e`):** canonicalized `cwd`, `--project`, and recorded session `project` paths via `realpathSync` in `src/formats.js` (handling macOS `/var` → `/private/var` symlinks), replaced Bash 4+ `mapfile` with a portable `while IFS= read -r -d ''` loop in `action.yml` (macOS Bash 3.2), and isolated `TMPDIR` in `test/phase4-regression.test.js` so parallel `eval-suite` runs do not race temp cleanup assertions.
- **Prerelease publishing:** updated `.github/workflows/release.yml` to publish prereleases to npm `--tag next` (`--prerelease` on GitHub Releases) and run `eval-suite` before publishing.
- **Docs & demo:** linked the live GitHub Pages synthetic demo (`https://faisal-fayaz.github.io/blackbox/`) in `README.md` and updated `docs/evidence.md` and `docs/contract.md` with hosted CI verification status (Ubuntu Node `22`/`24`, `action`, and macOS Node `22` green; macOS Node `24`, Windows CI, independent cases, and external testers remain open).

## 1.0.0-rc.1 — 2026-12-23

- Published the public contract ([docs/contract.md](docs/contract.md)): supported formats, Node/OS support matrix, CLI exit codes, experimental command labels (`fork` live handoff, `watch`, `record-mcp-http`), upgrade notes from `v0.6.1`, retention/cleanup rules, and JSON Schemas (`docs/schemas/assertion-spec.schema.json`, `docs/schemas/regression-case.schema.json`).
- Captured a genuine frozen `v0.6.1` compatibility cassette at `fixtures/compat/v0.6.1/cassette` directly from tag `v0.6.1` (`daece52`).
- Added a separate **26-case** evaluation suite (`src/eval-suite.js`, `blackbox eval-suite`, `npm run eval-suite`) and methodology/exclusions summary ([docs/evidence.md](docs/evidence.md)) while keeping the original 42-case scorecard (`src/scorecard.js`) completely frozen. All 26 cases are explicitly labeled synthetic maintainer-authored cases and do not claim general detection accuracy.
- Release candidate status keeps unverified gates (Node 22, macOS/Windows CI, hosted GitHub CI, 5+ independently authored cases, and external tester/maintainer pilots) explicitly open in `docs/evidence.md`.

## 0.10.0 — Included in 1.0.0

- Added allowlist-based public incident exports (`src/public-export.js`, `blackbox share`, and `blackbox pack --public`). `share --preview` lists all paths, labels, working directories, commands, source IDs, tool names, policy rules, URLs, string snippets, attachments, and metadata keys before writing anything. Default public exports emit a freshly hash-chained bundle (`bundle.bbx.gz`), HTML report, Markdown summary, and SARIF report containing only allowlisted structural fields and deterministic placeholders (`tool_1`, `file_1`, `rule_1`), labeled view-only and never uploaded automatically. Explicit opt-in flags (`--allow-tool`, `--allow-path`, `--allow-rule`, `--allow-label`) warn on every retained identifier.
- Guarded `renderHtmlReport` (`src/report.js`) so in-memory readers never read an ambient `signature.json` from the current working directory.
- Upgraded `writeDerivedCassette` (`src/bundle.js`) and `shrinkCassette` (`src/assert-shrink.js`) to support `--spec`, copy referenced snapshot/delta/payload blobs recursively, remap `parentSeq`/`causedByLlmSeq`, preserve prerequisite lifecycle and snapshot events, record distinct derived provenance, and run a separate on-disk round-trip verification check confirming the same failing assertions still fail (not `insufficient_evidence`). Added `--scrub-bodies` and `--format json` to `shrink`, marking scrubbed exports as `viewOnly: true` / `runnable: false`.

## 0.9.0 — Included in 1.0.0

- Added `requiredWorkspaceChangesMatching` to assertion specs (`src/check-inputs.js`, `src/assert-shrink.js`) so negative file guards can be paired with positive proof that an intended fix actually modified the expected file.
- Added `blackbox generate-check` (`src/check-gen.js`) to propose the narrowest plain-JSON assertion spec from a recorded event or file diff, warn on negative-only guards, reject secret-like values and executable commands, and verify that the guard actually fails on the original recording (returning `insufficient_evidence` or `needs_revision` with exit code `5` instead of saving a misleading check).
- Added `blackbox regress <caseDir> -- <runner>` (`src/regression.js`) with a strict `schemaVersion: 1` case format (`case.json`, `workspace/`, `stubs.json`, `requests.json`, `assertions.json`). Case files cannot select executables or escape the case directory; offline mode uses fixed stub fixtures and strips ambient credential env vars while executing live/writer tools against a fresh temporary workspace copy. Results distinguish fresh regression runs (`executionMode: "regression"`, `executedFresh: true`) from static audits across text, JSON, Markdown job summaries, and SARIF, and clean up temporary sandboxes and cassettes by default.
- Added the dogfood fixture case at `fixtures/cases/retry-auth-guard/` (proving `broken -> fixed -> broken` and `noop -> fail` without API keys), extended `action.yml` with `mode: regress` (`case`, `runner`, JSON-array `runner-args`), added dogfood steps to `.github/workflows/ci.yml`, and added a copyable pinned-SHA workflow template at `docs/regression-ci.yml`.

## 0.8.0 — Included in 1.0.0

- Added shared read-only investigation model (`src/investigation.js`) consumed consistently across CLI text/JSON, Markdown summaries, CI SARIF properties, and HTML reports, with explicit `recorded`, `inferred`, and `simulated` basis labels, rule IDs, event references, coverage gaps, and suggested next checks.
- Redesigned the self-contained offline HTML report (`src/report-view/`) with summary-first layout, turn-grouped timeline, pagination (up to 80 rendered rows for large runs), search and status filters, jump controls, keyboard navigation, `#event-N` permalinks, lazy raw JSON expansion, branch comparison modal, run details modal, and copy-only suggested check previews.
- Upgraded `diff` (`src/alignment.js`, `src/replay-engine.js`) with unique shared-ID matching and bounded-window normalized-input alignment (`--align auto`, default) so an inserted retry appears as one addition and parallel calls stay paired when results return out of order. Repeated ambiguous inputs are labeled explicitly; `--align position` keeps legacy positional comparison.
- Kept Playwright outside runtime dependencies via optional browser QA (`scripts/test-report.mjs`). On a synthetic 10,000-event report (Node `v24.22.0`, Chrome `159.0.8154.58`, Ryzen 7 4800H): `7,278,047` bytes, `334 ms` generate, `231–366 ms` initial load, and `22–36 ms` filter interactions.

## 0.7.0 — Included in 1.0.0

- Added `blackbox demo [--launch]` with a bundled local MCP server, disposable workspace, observed auth diff, simulated denial and offline HTML report. The demo leaves real recordings untouched. `npm run demo:fixtures` now creates the fixed source fixture and refuses to replace it.
- Added `open --latest codex|claude-code`, explicit JSONL paths, `--preview` and `--project`. The CLI favors the current project and requires an explicit choice when candidates are ambiguous.
- Codex and Claude Code imports preserve user text, source lines and identifiers, request order, paired results, interruption markers and coverage counts. Re-import original transcripts for these fields. Review imported user prompts before sharing.
- Strict MCP replay respects request order and returns an error for an incomplete result. Reports distinguish transcript evidence from filesystem snapshots.
- The package test runs the quickstart twice with offline npx, checks the installed CLI and opens both agents' synthetic transcripts in a mock home.

### Check and reporting fixes carried forward from the 0.6.2 candidate

- `check` now evaluates both `--policy` and `--spec`, including from the composite Action. Relative policy references use the spec directory. Invalid and conflicting inputs fail explicitly.
- Integrity checks are mandatory. Verification failures exit 2. Required checks with missing evidence exit 5 and report `insufficient_evidence` alongside the existing boolean result. Re-import older Claude Code and Codex transcripts to capture missing calls and process exits.
- Text, JSON, SARIF and reports distinguish tool errors, process status and incomplete calls. HTML reports show whether a trusted public key verified the signature.
- Scrubbed bundles omit snapshot references and common source metadata. Review remaining metadata before sharing. Live forks provide a working directory and may inherit credentials and network access.
- Composite Action inputs use environment variables. Specs and recipes cannot launch embedded policy commands. Use the explicit `--policy-cmd` flag for trusted commands.
- Added a local Action CI job and offline npm package checks before release.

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
