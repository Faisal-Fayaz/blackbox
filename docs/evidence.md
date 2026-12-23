# Evidence and Evaluation Summary (`v1.0.0-rc.1`)

Blackbox reports two **separate** suites:

1. **Frozen scorecard v3 (`42` cases):** unchanged baseline for historical comparison (`npm run scorecard` / `blackbox scorecard`).
2. **Expanded eval suite v1 (`26` cases):** covers Codex and Claude Code import semantics, evidence gaps, combined policy+spec checks, retry-aware diff alignment, fresh-code regression execution, allowlist public exports, scrubbed `shrink`, and frozen `v0.6.1` compatibility (`npm run eval-suite` / `blackbox eval-suite`).

> **Scope warning:** Both suites are synthetic, maintainer-authored regression suites. Passing them confirms the documented cases behave as tested; it does **not** establish general detection accuracy on arbitrary real-world agents or transcripts.

## Reproduce locally

```bash
npm test
npm run scorecard
npm run eval-suite
npm run test:package
```

For Markdown output:

```bash
node bin/blackbox.js eval-suite --format markdown
node bin/blackbox.js scorecard --format markdown
```

## Exclusions and remaining release gates

Items below are **not yet verified** and are intentionally listed before declaring a final `1.0.0`:

- [ ] **Independent cases:** add at least 5 independently authored external cases (currently 0).
- [ ] **Node 22 verification:** local checks ran on Node `24.22.0`; verify Node `22` in hosted CI.
- [ ] **OS matrix:** verify macOS and Windows workflows in hosted CI before claiming parity.
- [ ] **Hosted GitHub CI:** local Action checks passed; remote GitHub Actions runs are pending push.
- [ ] **Browser QA script:** `scripts/test-report.mjs` passed earlier on Chrome `159.0.8154.58` (`10,000` events: `334 ms` generate, `231–366 ms` load, `22–36 ms` filter); keep `playwright-core` installed outside runtime dependencies when running it.
- [ ] **External testers:** 5-user usability check and 2 independent pilot maintainers reproducing a failure and verifying a fix.
