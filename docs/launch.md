# Launch Kit — `blackbox` (`v1.0.0`)

> Publish/post after tagging `v1.0.0` and confirming `blackbox-agent@1.0.0` is live on npm `latest`.

Live synthetic demo: https://faisal-fayaz.github.io/blackbox/
Try locally (zero API keys, zero setup):

```bash
npx --yes --package=blackbox-agent -- blackbox demo --launch
```

## Show HN

**Title:** Show HN: Blackbox turns a coding agent's bad file edit into a local regression test

**Body:**

When a coding agent breaks something, logs usually show *which tool* ran — not what the server returned, which file actually changed on disk, or how to catch the same mistake next time.

I built **blackbox** (Node 22+, zero runtime dependencies, local-first) around one workflow:

1. Open the interactive synthetic report (or your latest Codex / Claude Code session):
   - Live demo: https://faisal-fayaz.github.io/blackbox/
   - Local demo: `npx --yes --package=blackbox-agent -- blackbox demo --launch`
   - Your project: `blackbox open --latest codex --preview` (or `claude-code`)
2. Find the exact step and evidence behind a failure. Blackbox separates `recorded` facts, `inferred` associations, and `simulated` policy denials, and fails closed with `insufficient_evidence` when snapshots or tool results are missing.
3. Generate a narrow plain-JSON guard with `blackbox generate-check` and confirm it fails on the original bug before saving.
4. Re-run changed code against fixed external stubs with `blackbox regress` (live/writer tools execute for real in a temp workspace; ambient credentials are stripped in offline mode).
5. Share a reviewed view-only public bundle/HTML/Markdown/SARIF report via `blackbox share --preview` — allowlist-only with placeholders (`tool_1`, `file_1`, `rule_1`) and no automatic uploads.

Repo: https://github.com/Faisal-Fayaz/blackbox
Contract & schemas: https://github.com/Faisal-Fayaz/blackbox/blob/main/docs/contract.md
Evidence & open gates: https://github.com/Faisal-Fayaz/blackbox/blob/main/docs/evidence.md

Honest caveats: CI is green 7/7 across Linux, macOS, and Windows (Node 22 and 24), plus the composite Action dogfood job. Our 42-case frozen scorecard and 26-case expanded eval suite are both synthetic maintainer-authored suites — they do not establish general detection accuracy. Looking for 5 developers (Codex / Claude Code / MCP maintainers) to try the demo, reproduce a failure in a pilot repo, and contribute minimal synthetic cases.

---

## X / Twitter

Built **blackbox** `v1.0.0` — a zero-dep local debugger that turns a coding agent's bad file edit into a regression test.

- Live demo: https://faisal-fayaz.github.io/blackbox/
- `npx --yes --package=blackbox-agent -- blackbox demo --launch`
- Fails closed on missing snapshots/tool outcomes (`insufficient_evidence`)
- `generate-check` -> plain-JSON guard verified against the original bug
- `regress` -> runs changed code live against fixed stubs (offline, zero API keys)
- `share --preview` -> view-only allowlist exports (`tool_1`, `file_1`, `rule_1`)

https://github.com/Faisal-Fayaz/blackbox

---

## 30-second captioned demo shotlist

1. **0–5 s:** Show the `config/auth.json` diff (`"strict"` -> `"permissive"`) in the live HTML report.
2. **5–15 s:** Click step `#8` (`write_file`), inspect arguments/result, and point out the `Simulated` denial badge vs `Recorded` edit.
3. **15–20 s:** Click **Guard this file** and run `blackbox generate-check ... --require-tool run_check --out guard.json`.
4. **20–30 s:** Run `blackbox regress` against `--impl broken` (exit `5`, red) then `--impl fixed` (exit `0`, green).

Keep captions concise; avoid personal transcripts or machine paths.

---

## 5-tester outreach script

> Hey — I'm testing a small open-source local debugger for coding agents (Node 22+, zero deps, no account/API keys).
> Could you open https://faisal-fayaz.github.io/blackbox/ without coaching and tell me how long it takes to answer: **"Which step changed the file, and how do you know?"**
> If you're up for step 2, run `npx --yes --package=blackbox-agent -- blackbox demo --launch` or `open --latest codex --preview` on your own machine and send back whatever felt confusing (no transcripts needed).
