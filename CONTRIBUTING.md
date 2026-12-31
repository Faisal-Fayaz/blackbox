# Contributing to Blackbox

Thanks for helping improve Blackbox. We keep the codebase small, zero-runtime-dependency, and evidence-first (Node.js 22+).

## Local checks

```bash
npm test              # full unit and integration suite
npm run scorecard     # frozen 42-case baseline (do not edit src/scorecard.js)
npm run eval-suite    # separate 26-case expanded suite
npm run test:package  # pack tarball and test clean offline npx/install workflow
```

If you touch the HTML report (`src/report.js` or `src/report-view/`), also run the optional browser QA script (`scripts/test-report.mjs`) with `playwright-core` installed outside runtime dependencies.

## Contributing a synthetic fixture or regression case

We are actively looking for **independently authored synthetic cases** across Codex CLI, Claude Code, MCP servers, and CI workflows.

**Privacy rule:** Never submit real user transcripts, personal file paths, company names, API keys, or unreviewed session exports. Create a minimal synthetic fixture instead.

1. For a **transcript import fixture**, add a minimal `.jsonl` sample under `fixtures/transcripts/` with fake IDs/paths and add a test covering expected call order, error/exit status, or `insufficient_evidence` behavior.
2. For a **fresh-code regression case**, follow [docs/schemas/regression-case.schema.json](docs/schemas/regression-case.schema.json) (`schemaVersion: 1`, `case.json`, `workspace/`, `stubs.json`, `requests.json`, `assertions.json`). Never put executables inside `case.json` or `assertions.json`.
3. Confirm the case fails on a broken implementation (`exit 5`) and passes on the fixed one (`exit 0`).

## Before opening a PR

- Keep runtime dependencies at **zero**.
- Preserve `v0.6.1` compatibility (`fixtures/compat/v0.6.1/cassette`).
- Keep `src/scorecard.js` frozen; add new benchmark cases to `src/eval-suite.js` instead.
- Never silently downgrade `insufficient_evidence` or a denied policy into a pass.
- Report security issues privately via GitHub Security Advisories (see [SECURITY.md](SECURITY.md)).
