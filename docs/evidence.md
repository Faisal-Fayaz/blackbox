# Evidence and Evaluation Summary (`v1.0.0-rc.2`)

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

Items below reflect exact verified status before declaring a final `1.0.0`:

- [x] **Live synthetic demo:** deployed via GitHub Pages at [faisal-fayaz.github.io/blackbox](https://faisal-fayaz.github.io/blackbox/) (`run 51373144302`, HTTP `200`).
- [x] **Node 22 verification (Linux & macOS):** passed in hosted GitHub Actions on `87e585e` (`run 51345755051`), alongside Ubuntu Node `24` and the composite `action` dogfood job.
- [ ] **macOS Node 24 runner run:** `87e585e` was cancelled due to GitHub hosted macOS arm64 runner capacity (not a test failure); re-verify on the `v1.0.0-rc.2` CI run.
- [ ] **Windows OS matrix:** no Windows CI job has run yet.
- [ ] **Independent cases:** add at least 5 independently authored external cases (currently 0).
- [ ] **Browser QA script:** `scripts/test-report.mjs` passed earlier on Chrome `159.0.8154.58` (`10,000` events: `334 ms` generate, `231–366 ms` load, `22–36 ms` filter); keep `playwright-core` installed outside runtime dependencies when running it.
- [ ] **External testers:** 5-user usability check and 2 independent pilot maintainers reproducing a failure and verifying a fix.
