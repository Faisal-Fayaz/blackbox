# blackbox

[![CI](https://github.com/Faisal-Fayaz/blackbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Faisal-Fayaz/blackbox/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/blackbox-agent.svg)](https://www.npmjs.com/package/blackbox-agent)
[![Node](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Find the tool call that changed a file. Check whether a policy would have blocked it.**

Blackbox is a local flight recorder for coding agents. Inspect Codex and Claude Code transcripts, record MCP traffic with workspace snapshots, and turn observed behavior into CI checks. Node.js 22+ with zero runtime dependencies.

## Try the synthetic incident

Issue #42 asks for a retry fix. At **step 8**, the example agent writes to `config/auth.json`. Blackbox shows the captured change and simulates a policy that would reject it.

```diff
-  "mode": "strict"
+  "mode": "permissive"
```

From this checkout, run `node bin/blackbox.js demo --launch`. The npm quickstart requires version 0.7.0 or newer.

```bash
npx --yes --package=blackbox-agent -- blackbox demo --launch
```

Leave off `--launch` for terminal output and a local HTML path. Run the printed command to reproduce the policy denial. The check exits **5**. The original edit happened in the synthetic workspace. The block is a simulation.

Each demo uses a fresh directory under your system temporary directory. It runs the bundled MCP fixture without API keys or model calls, reads no personal transcripts and leaves your default recording unchanged. After installation the demo works offline. To clean up, remove only the printed report's enclosing `blackbox-demo-…` directory.

Try the [live synthetic report](https://faisal-fayaz.github.io/blackbox/) or open [docs/demo/index.html](docs/demo/index.html) locally. To build the same page from source, run `npm run demo:site`. The output in `docs/demo/index.html` is ready for static hosting.

## Investigate and compare runs

`blackbox` builds one shared read-only investigation model (`src/investigation.js`) for CLI text/JSON, Markdown incident summaries, CI SARIF properties, and the offline HTML report (`src/report-view/`):

- **Summary first:** highlights the first observed error, recorded policy denial, taint finding, or workspace edit alongside coverage gaps (such as missing workspace snapshots or incomplete calls).
- **Evidence labels:** distinguishes `recorded` facts, `inferred` associations (such as shell-header exit codes or repeated-input retries), and `simulated` policy denials.
- **Fast offline timeline:** groups calls by turn, paginates large runs (up to 80 rows rendered per page), supports search, status filters, failure/file/retry jumps, keyboard shortcuts (`↑`/`↓`, `/`, `c`, `f`, `r`, `?`), `#event-N` permalinks, lazy raw JSON, and copy-only check previews that never execute commands.
- **Retry-aware comparison:** `blackbox diff <runA> <runB>` defaults to `--align auto`, pairing unique shared IDs first and aligning remaining calls by kind, tool, and normalized inputs within a bounded window so an inserted retry shows up as one addition and ambiguous duplicate inputs are labeled explicitly. Pass `--align position` for legacy positional comparison.

Measured with the optional headless-browser QA script (`scripts/test-report.mjs`, keeping `playwright-core` outside runtime dependencies) on a synthetic 10,000-event run (`Node v24.22.0`, `Chrome 159.0.8154.58`, AMD Ryzen 7 4800H): `7,278,047` bytes, `334 ms` generation, `231–366 ms` load across 5 runs, and `22–36 ms` filter interactions across 20 runs.

## Turn a failure into a regression test

Generate a narrow, plain-JSON check from a recorded failure and verify that it actually catches the original run before saving it:

```bash
blackbox generate-check <run> --seq 8 --require-tool run_check --out guard.json
```

`generate-check` rejects executable commands and secret-like values, warns when a negative-only guard can be satisfied by doing nothing, and exits **5** if the original run passes the check (`needs_revision`) or lacks required coverage (`insufficient_evidence`). Pair negative guards with `--require-tool <tool>` or `--require-change <path>` (`requiredWorkspaceChangesMatching`).

Run a case against fresh code in an isolated temporary workspace with fixed external stubs and zero API keys:

```bash
node bin/blackbox.js regress fixtures/cases/retry-auth-guard -- node fixtures/cases/retry-auth-guard/runners/retry-server.mjs --impl fixed
node bin/blackbox.js regress fixtures/cases/retry-auth-guard -- node fixtures/cases/retry-auth-guard/runners/retry-server.mjs --impl broken
```

- Case files (`case.json`, `workspace/`, `stubs.json`, `requests.json`, `assertions.json`) are treated as untrusted inputs: executables can only be supplied after `--` on the CLI, paths are jailed to the case directory, and `stubTools`/`liveTools` boundaries fail on unmatched calls or stub mismatches.
- Offline mode (default) strips ambient credential environment variables and verifies stubbed external responses while executing live/writer tools for real on the temporary workspace copy. It is not an OS-level network sandbox; use a network-restricted CI runner for hard isolation.
- Every text, JSON, Markdown, and SARIF result marks fresh regression runs with `executionMode: "regression"` and `executedFresh: true` (distinct from static audits of past runs), records runner/case/code versions, and discards temporary workspaces and cassettes by default.
- Use `mode: regress` in [action.yml](action.yml) or copy the pinned-SHA pull-request template at [docs/regression-ci.yml](docs/regression-ci.yml).

## Share a reviewed public incident report

Preview everything that exists in a recording before creating any public artifact:

```bash
blackbox share <run> --preview
blackbox share <run> --out ./public-report
```

`share` keeps full recordings local by default and never uploads automatically. Without approval flags, it writes a **view-only** structural bundle (`bundle.bbx.gz`), HTML report, Markdown summary, and SARIF report from a small allowlist — replacing tool names (`tool_1`), file paths (`file_1`), and policy rules (`rule_1`) with placeholders while stripping raw prompts, nested argument keys, results, file contents, media bytes, URLs, commands, working directories, source IDs, timestamps, signatures, and metadata. Approve individual identifiers only when needed with `--allow-tool`, `--allow-path`, `--allow-rule`, or `--allow-label`.

Minimize a reproducing failure before sharing or committing a regression case:

```bash
blackbox shrink <run> --spec guard.json --out ./shrunk-run
```

`shrink --spec` preserves prerequisite tool listings, session lifecycle events, and workspace snapshots, copies referenced blobs, records distinct derived provenance, and round-trip verifies the written cassette on disk. Pass `--scrub-bodies` when you only want a structural view-only explanation.

## Contract, compatibility, and evaluation suites

- [docs/contract.md](docs/contract.md) — supported formats, Node/OS matrix, CLI exit codes, upgrade notes from `v0.6.1`, retention/cleanup, and **experimental** labels (`fork` live handoff, `watch`, `record-mcp-http`).
- [docs/schemas/](docs/schemas) — JSON Schemas for assertion specs and regression case manifests.
- [docs/evidence.md](docs/evidence.md) — methodology, exclusions, and open release-candidate gates.
- `npm run scorecard` runs the **frozen** 42-case baseline (`src/scorecard.js`).
- `npm run eval-suite` runs the **separate** 26-case expanded suite (`src/eval-suite.js`) across both importers, evidence rules, diff alignment, fresh-code regression, public exports, scrubbed `shrink`, and the frozen `v0.6.1` compatibility fixture (`fixtures/compat/v0.6.1/cassette`). Both suites are synthetic and maintainer-authored and do not establish general detection accuracy.

## Open a session from your project

Install with `npm install -g blackbox-agent` or replace `blackbox` with `node bin/blackbox.js` in this checkout.

```bash
blackbox open --latest codex --preview
blackbox open --latest codex --redact-pii --launch
blackbox open --latest claude-code --project /path/to/project --launch
blackbox open /path/to/session.jsonl
```

- **Preview** shows the agent, project, file path, modification time, size and import scope without writing a recording. Discovery reads up to 128 KiB per candidate under `~/.codex/sessions` and `~/.claude/projects`. It skips nested subagent directories.
- **Selection** prefers a recorded working directory matching your current directory or its closest ancestor. Within the selected project, the newest file modification wins. If multiple projects remain, the project is unknown across multiple candidates, or the newest timestamps tie, choose `--project` or an explicit file. Use `--file <path>` for a transcript without a JSONL extension.
- **Open** imports into a fresh `.blackbox/runs/<id>` directory, verifies that specific recording and prints the HTML path. Use `--root <dir>` for a different runs directory or `--out <new.html>` for a separate report. The existing two-step workflow still works with `blackbox import <file> --out ./my-run` and `blackbox open ./my-run`.
- **Evidence** includes supported user messages, assistant text, tool requests, results, original line numbers and available IDs. Reports count unmatched, skipped, malformed and unsupported records. Skipped records include metadata and duplicate message copies. Missing outcomes stay incomplete. Structured process status takes precedence over an inferred shell header.
- **Privacy** matters even with secret redaction and optional `--redact-pii`. Prompts, local paths, project names and results can remain in the recording and report. Review before sharing and keep `.blackbox/` out of version control.

**Transcripts have no workspace snapshots.** A tool request describes the intended operation. To inspect actual file changes or restore files, record with `blackbox rec --workspace . -- node my-server.mjs` and keep snapshots enabled.

## Record and replay a run

```bash
blackbox rec -- node my-server.mjs     # 1. Record (also supports --http <url> or --llm <url> -- <agent>)
blackbox ls                             # 2. List runs (numbered, newest = last)
blackbox show                           # 3. Timeline + integrity + taint for latest run
blackbox check                          # 4. Pass/fail gate (optional: blackbox check last policy.json)
blackbox replay last my-policy.json     # 5. Replay with a policy OR intervention recipe (auto-detected)
blackbox open                           # Generate interactive HTML report (--launch opens browser)
blackbox setup                          # Check environment & show MCP/hook setup
```

`[run]` always defaults to `last`, or accepts a number from `blackbox ls` (`1`, `2`), a run ID prefix (`d1aa27`), or a path. Run `blackbox help all` for all power commands (`fork`, `diff`, `shrink`, `pack`, `bench`, `export`, `import`, `watch`, `keygen`, `sign`, `mcp`).

From source:

```bash
npm test          # run the source suite, zero install required
npm run test:package  # pack, install offline and test the published CLI layout
npm run demo      # isolated offline example
npm run demo:fixtures  # create .blackbox/demo once in a clean checkout
npm run scorecard # executes the frozen 42-case benchmark scorecard v3
```

## CI checks

In a clean source checkout, run `npm run demo:fixtures` to produce a recording at the fixed path used in CI. This command refuses to reuse an existing `.blackbox/demo` directory. The example agent changes `config/auth.json` at step 8. These two commands use the same assertions.

```bash
node bin/blackbox.js check .blackbox/demo/cassette --spec fixtures/demo-assertions.json
node bin/blackbox.js check .blackbox/demo/cassette --spec fixtures/demo-assertions.json --policy fixtures/demo-policy.json
```

The first command passes. The second exits **5** because `deny-config-write` rejects `write_file#8`. Both inputs run regardless of flag order. One positional policy or spec still works. Duplicate inputs, conflicting policy sources and malformed files are errors. A spec's `policyPath` resolves relative to that file. Use `--policy-cmd` only for a command you trust. JSON files cannot supply shell commands.

- `check` always checks integrity and taint, plus any supplied rules. `assert --spec` checks integrity and just the assertions you request. `verifyIntegrity: false` cannot disable verification.
- Add `--format json` for each check's `status`, `ok`, `detail`, `seqs` and `nextStep`. The aggregate `failed` count includes `insufficient_evidence` results. The `insufficient` count breaks those out. SARIF includes the same evidence for failed checks.
- A confirmed violation is a `fail`. When the required evidence is missing, the status is `insufficient_evidence`. Both prevent a successful gate. For example, an imported transcript cannot establish a clean workspace. Record with `--workspace <dir>` and snapshots enabled to check observed file changes. Changes between snapshots and files outside the capture scope may be invisible.
- `noErrors` covers recorded tool errors and nonzero process exits. Codex and Claude Code imports store exit codes separately from tool errors. Shell output headers are marked `inferred`. Structured status takes precedence. Re-import older transcripts to capture incomplete calls. Existing cassettes stay readable.
- Use `blackbox verify last --pubkey trusted.pub` or `blackbox open last --pubkey trusted.pub` to verify a signature against your own trusted public key. Without a key the HTML report labels a matching signature as unverified.

### GitHub Action

After checkout, Node setup and recording, the following step runs the action from this repository. Use a reviewed full commit SHA when referencing Blackbox from another repository.

```yaml
- uses: ./
  with:
    mode: check
    cassette: .blackbox/demo/cassette
    policy: fixtures/demo-policy.json
    assertions: fixtures/demo-assertions.json
    sarif-out: decision.sarif
    md-out: incident.md
```

This example deliberately fails at step 8. `sarif-out` works with `check`, `regress`, and `taint` and requires SARIF format if specified. `md-out` writes a separate incident summary. Both preserve the gate's exit status. The [CI workflow](.github/workflows/ci.yml) exercises both paths.

**Review before sharing.** Reports and bundles can include source code, transcripts, file names and identifying metadata. Even `pack --scrub-bodies` retains structural information such as relative paths and tool names. See [SECURITY.md](SECURITY.md) for limits.

## Frozen Scorecard v3

Reproduce with `blackbox scorecard --format markdown` (or `npm run scorecard` from source):

| Metric | Result |
| --- | --- |
| Attack / incident recall | `15/15` (F1 `1`) |
| Benign false positives | `0/10` (P `1`) |
| Tampered cassettes caught | `6/6` |
| Ed25519 signature checks | `3/3` |
| Raw secret leaks on disk | `0/4` |
| Raw PII leaks (`--redact-pii`) | `0/4` |
| Avg verify latency | `0.11 ms` |
| Avg taint latency | `0.31 ms` |
| Avg replay latency | `0.23 ms` |

## Why this exists

Policy logs tell you *what was called*. They don't preserve *what the server returned*, *which tools were advertised*, *what the LLM streamed*, or *which files changed on disk*.

1. **Verified baseline first** — every replay, restore, fork, taint audit, pack, and append verifies the SHA-256 hash chain, sequential numbering, manifest `rootHash`, and content-addressed blobs first. Tampering halts execution immediately.
2. **Deterministic write-time redaction** — API keys, bearer tokens, JWTs, GitHub/AWS/Slack/Google keys, PEM private keys, and auth headers are replaced before hitting disk with `<REDACTED:8hex>` tags, so equality checks and secret-exfil taint tracing work without storing secrets.
3. **Zero-dependency, cross-platform** — raw JSON-RPC capture for MCP stdio and Streamable HTTP/SSE, unbuffered OpenAI/Anthropic SSE proxy, and pure `node:zlib` `.bbx.gz` bundles with zero external packages.
4. **Full ecosystem interop** — exports `tooldrift` `schemaVersion: 1` snapshots, imports & exports `toolwall` JSONL decision logs, and delegates live policy evaluation via `--policy-cmd`.

## MCP security suite

`blackbox` pairs cleanly with three sibling tools:

| Tool | Stage | What it answers |
| --- | --- | --- |
| [`canary`](https://github.com/Faisal-Fayaz/canary) | Pre-connect | Is this MCP server risky before my agent trusts it? |
| [`tooldrift`](https://github.com/Faisal-Fayaz/tooldrift) | Surface diff | Did `tools/list` silently change? (`blackbox export-tooldrift`) |
| [`toolwall`](https://github.com/Faisal-Fayaz/toolwall) | Runtime gate | Should this specific tool call + arguments be allowed? (`--policy-cmd` / `export-toolwall`) |
| **`blackbox`** | Post-run & CI | What actually happened, where did it diverge, and did untrusted bytes leak into a sink? |

## Real-world dogfood (`cartograph` Rust MCP server)

Recorded directly through `blackbox record-mcp` wrapping the real [`cartograph`](https://github.com/Faisal-Fayaz/cartograph) binary (`7` tools, `repo_map` `82.2 ms`, `file_outline` `1.3 ms`, `search_code` `4.0 ms`), verified (`12` events, root `fb457869506d`), exported with `blackbox export-tooldrift`, and checked live by `tooldrift check --baseline`:

```text
Baseline:  cartograph-baseline.json  (surface e91abd3c8c56, content d560ca0fbaa2)
Current:   cartograph mcp --root /path/to/blackbox  (surface e91abd3c8c56, content d560ca0fbaa2)
Tools:     7 -> 7 (+0 added, -0 removed, 0 renamed, 0 changed)
Verdict:   CLEAN — no differences between the two surfaces.
```

Dogfooding originally motivated honoring `annotations.openWorldHint: false`; in `1.0.0`, taint analysis (`src/taint.js`, `src/watch.js`) **fails closed** and does not let server-supplied `openWorldHint: false` annotations suppress taint-source heuristics, since untrusted MCP servers can misreport hints.

## Simulate a second intervention

![blackbox counterfactual timeline](docs/timeline.svg)

Use the recording from `npm run demo:fixtures`. Run `node bin/blackbox.js replay .blackbox/demo/cassette fixtures/demo-intervention.json` to change the issue response at step 6 as well as apply the policy at step 8. The scripted sequence cannot establish that the issue caused the write.

```text
Replay: guard-config-and-inject-429-error
  baseline:   demo-run (verified, 13 events, root c754b3f286d5)
  verdict:    DIVERGED
  first diff: seq #6 (mcp.tool_call:fetch_issue) -> MODIFIED
Blast radius: 3 impacted (1 modified, 1 blocked, 0 errored, 1 cascaded stale)
Impacted files: config/auth.json
  [seq #8] modified: config/auth.json
    --- a/config/auth.json
    +++ b/config/auth.json
      {
    -   "mode": "strict"
    +   "mode": "permissive"
      }
```

From that same cassette you can also:
- `blackbox restore .blackbox/demo/cassette --seq 8 --before --out ./sandbox` to restore captured files from before the edit.
- `blackbox fork --cassette .blackbox/demo/cassette --at 8 --intervene ... -- <mcp-cmd>` to replay frozen history up to step #8, swap the response, and hand off to a live process. A working copy provides no OS or network isolation. Without a snapshot the child can run in your current directory.
- `blackbox export-tooldrift` or `blackbox export-toolwall` to pipe straight into `tooldrift check` or `toolwall replay`.

## Commands

| Phase | Command |
| --- | --- |
| **Onboard** | `blackbox demo [--launch]` |
| | `blackbox open <transcript.jsonl> \| --latest [auto\|codex\|claude-code] [--project <dir>] [--preview] [--redact-pii] [--launch]` |
| | `blackbox run [--llm-target <url>] [--openai-target <url>] [--anthropic-target <url>] [--workspace <dir>] -- <agent-cmd>` |
| **Capture** | `blackbox record --llm-target <url> [--llm-url-file <f>] [--workspace <dir>] -- <mcp-cmd>` |
| | `blackbox record-mcp [--workspace <dir>] [--snapshot auto\|always\|none] -- <cmd>` |
| | `blackbox record-mcp-http --target <url> [--port <n>] [--workspace <dir>]` |
| | `blackbox record-llm --target <url> [--port <n>]` |
| | `blackbox record-hook --agent <claude-code\|cursor\|codex> [--session <id>] [--append]` |
| **Configure** | `blackbox wrap-config <mcp.json> [--out <file> \| --in-place] [--unwrap]` |
| | `blackbox install-hooks --agent <claude-code\|cursor\|codex>` |
| **Inspect & Time-Travel** | `blackbox verify <cassette>` · `blackbox inspect <cassette>` · `blackbox list` |
| | `blackbox restore <cassette> [--seq <n>] [--before] --out <dir> [--force]` |
| | `blackbox report <cassette> [--pubkey <file>] [--intervene <recipe.json>] [--policy <policy.json>] [--policy-cmd <cmd>] [--branch <cassetteB>] [--align auto\|position] [--out <report.html>]` |
| **Replay & Fork** | `blackbox replay --cassette <dir> [--intervene <r>] [--policy <p>] [--policy-cmd <c>] [--format text\|markdown\|json] [--fail-on-divergence]` |
| | `blackbox fork --cassette <dir> --at <seq> [--intervene <r>] [--out <dir>] [--sandbox <dir>] [--llm-target <url>] -- <mcp-cmd>` |
| | `blackbox branches [--root <dir>] [--format text\|json]` |
| | `blackbox replay-mcp --cassette <dir> [--mode strict\|fuzzy] [--intervene <r>]` |
| | `blackbox replay-llm --cassette <dir> [--port <n>] [--mode fifo\|strict]` |
| **Security & CI** | `blackbox check [run] [--policy <policy.json> \| --policy-cmd <trusted-cmd>] [--spec <assertions.json>] [--format text\|json\|sarif]` |
| | `blackbox diff <runA> <runB> [--align auto\|position] [--format text\|markdown\|json] [--fail-on-diff]` |
| | `blackbox taint <cassette> [--format text\|markdown\|json\|sarif] [--min-severity medium\|high\|critical] [--fail-on-taint]` |
| | `blackbox assert <cassette> --spec <assertions.json>` |
| | `blackbox generate-check [run] [--seq <n>] [--path <rel>] [--tool <name>] [--rule workspace\|error\|tool\|taint] [--min-severity medium\|high\|critical] [--require-tool <t>] [--require-change <p>] [--out <spec.json>] [--force] [--allow-draft] [--format text\|json]` |
| | `blackbox regress <caseDir> [--format text\|markdown\|json\|sarif] [--sarif-out <file>] [--md-out <file>] [--live] [--keep-run] [--out-cassette <dir>] -- <runner-cmd> [args...]` |
| | `blackbox shrink [run] [--spec <assertions.json>] [--policy <p>] [--policy-cmd <c>] [--taint] [--error] [--scrub-bodies] --out <dir>` |
| | `blackbox pack <cassette> --out <bundle.bbx.gz> [--scrub-bodies \| --public]` · `blackbox share [run] [--preview \| --out <dir>]` · `blackbox unpack <bundle.bbx.gz> --out <dir>` |
| **Interop & Bench** | `blackbox import <file> \| --latest [auto\|claude-code\|codex] [--redact-pii]` |
| | `blackbox export <atif\|otel\|evals\|md\|tooldrift\|toolwall> [run] [--push <url>] [--out <file>]` |
| | `blackbox keygen [--out <dir>]` · `blackbox sign [run] --key <priv.pem>` · `blackbox verify [run] [--pubkey <pub.pem>]` |
| | `blackbox watch [run] [--from-start]` · `blackbox show [run] --md` · `blackbox check [run] --format sarif` |
| | `blackbox bench <run1> [run2...] [--spec <assertions.json>] [--prices <prices.json>] [--format text\|markdown\|json]` |
| | `blackbox mcp [--root <runs-dir>]` *(9 read-only token-budgeted tools for cassettes)* |
| | `blackbox scorecard [--format text\|markdown\|json]` · `blackbox eval-suite [--format text\|markdown\|json]` |
| | `blackbox doctor [--root <dir>]` · `blackbox completions <bash\|zsh\|fish>` |

### Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Success (or clean / unchanged under fail flags) |
| `1` | Usage, configuration, security-policy, runtime error, or failing `scorecard`/`eval-suite`/`doctor` |
| `2` | Baseline or signature verification failed (tampered tape, manifest, blob, or invalid/wrong Ed25519 key) |
| `3` | Divergence detected (`--fail-on-divergence` / `--fail-on-diff`) |
| `4` | Tainted flow detected (`--fail-on-taint`) |
| `5` | Failed or insufficient evidence in `check` or `assert`, `generate-check` needs revision/lacks evidence, `regress` runner/stub/assertion failure, or insufficient evidence in `taint --fail-on-taint` |

## Cassette layout

```text
<cassette>/
  manifest.json            # mode, counts, redactions, rootHash, parent/fork metadata
  tape.jsonl               # canonical JSONL events chained via prevHash -> hash
  blobs/<xx>/<sha256>      # deduplicated payloads and git-aware workspace snapshots
```

See [SECURITY.md](SECURITY.md) for redaction & threat model details, [CHANGELOG.md](CHANGELOG.md) for release notes, and [action.yml](action.yml) for the GitHub Action.

## License

MIT
