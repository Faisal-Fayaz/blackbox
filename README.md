# blackbox

[![CI](https://github.com/Faisal-Fayaz/blackbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Faisal-Fayaz/blackbox/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/blackbox-agent.svg)](https://www.npmjs.com/package/blackbox-agent)
[![Node](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Record an agent run once. Replay it offline. Fork from any step, audit taint lineage, and prove what changed.**

`blackbox` is a zero-dependency flight recorder and counterfactual replay harness for AI agents (`node >= 22`). It captures MCP stdio & Streamable HTTP traffic, OpenAI/Anthropic HTTP + SSE traffic, hook events, and git-aware workspace mutations into tamper-evident, content-addressed cassettes — then lets you restore past workspace states, fork-and-resume live against isolated sandboxes, trace indirect prompt-injection taint lineage, shrink failing sessions, and gate CI.

![blackbox demo](docs/demo.gif)

## Interactive HTML timeline

![blackbox flight recorder HTML report](docs/report.png)

## Install

```bash
npm install -g blackbox-agent

# Or run without installing
npx --package=blackbox-agent blackbox --help
```

## Simple 5-command workflow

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
npm test          # 47 tests, zero install required
npm run demo      # records MCP session, runs replay, writes report.html + docs/timeline.svg
npm run scorecard # executes the frozen 42-case benchmark scorecard v3
```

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
Current:   cartograph mcp --root /home/faisal/projects/blackbox  (surface e91abd3c8c56, content d560ca0fbaa2)
Tools:     7 -> 7 (+0 added, -0 removed, 0 renamed, 0 changed)
Verdict:   CLEAN — no differences between the two surfaces.
```

Dogfooding also surfaced a taint-heuristic improvement: `src/taint.js` now respects explicit `annotations.openWorldHint: false` so local read-only search tools declaring closed-world hints aren't treated as untrusted open-world sources.

## Flagship case study (from `npm run demo`)

![blackbox counterfactual timeline](docs/timeline.svg)

An agent fetches issue `#42`, modifies `config/auth.json` from `"strict"` to `"permissive"`, and runs a check. Running counterfactual replay with `fixtures/demo-intervention.json` (`replace_tool_result` + `swap_policy`):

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
- `blackbox restore .blackbox/demo/cassette --seq 8 --before --out ./sandbox` to materialize the exact pre-mutation workspace.
- `blackbox fork --cassette .blackbox/demo/cassette --at 8 --intervene ... -- <mcp-cmd>` to replay frozen history up to step #8, swap the response, and hand off live in an isolated sandbox.
- `blackbox export-tooldrift` or `blackbox export-toolwall` to pipe straight into `tooldrift check` or `toolwall replay`.

## Commands

| Phase | Command |
| --- | --- |
| **Onboard** | `blackbox run [--llm-target <url>] [--openai-target <url>] [--anthropic-target <url>] [--workspace <dir>] -- <agent-cmd>` |
| **Capture** | `blackbox record --llm-target <url> [--llm-url-file <f>] [--workspace <dir>] -- <mcp-cmd>` |
| | `blackbox record-mcp [--workspace <dir>] [--snapshot auto\|always\|none] -- <cmd>` |
| | `blackbox record-mcp-http --target <url> [--port <n>] [--workspace <dir>]` |
| | `blackbox record-llm --target <url> [--port <n>]` |
| | `blackbox record-hook --agent <claude-code\|cursor\|codex> [--session <id>] [--append]` |
| **Configure** | `blackbox wrap-config <mcp.json> [--out <file> \| --in-place] [--unwrap]` |
| | `blackbox install-hooks --agent <claude-code\|cursor\|codex>` |
| **Inspect & Time-Travel** | `blackbox verify <cassette>` · `blackbox inspect <cassette>` · `blackbox list` |
| | `blackbox restore <cassette> [--seq <n>] [--before] --out <dir> [--force]` |
| | `blackbox report <cassette> [--intervene <recipe.json>] [--policy <policy.json>] [--policy-cmd <cmd>] [--branch <cassetteB>] [--out <report.html>]` |
| **Replay & Fork** | `blackbox replay --cassette <dir> [--intervene <r>] [--policy <p>] [--policy-cmd <c>] [--format text\|markdown\|json] [--fail-on-divergence]` |
| | `blackbox fork --cassette <dir> --at <seq> [--intervene <r>] [--sandbox <dir>] [--llm-target <url>] -- <mcp-cmd>` |
| | `blackbox branches [--root <dir>] [--format text\|json]` |
| | `blackbox replay-mcp --cassette <dir> [--mode strict\|fuzzy] [--intervene <r>]` |
| | `blackbox replay-llm --cassette <dir> [--port <n>] [--mode fifo\|strict]` |
| **Security & CI** | `blackbox diff <runA> <runB> [--format text\|markdown\|json] [--fail-on-diff]` |
| | `blackbox taint <cassette> [--format text\|markdown\|json] [--min-severity medium\|high\|critical] [--fail-on-taint]` |
| | `blackbox assert <cassette> --spec <assertions.json>` |
| | `blackbox shrink <cassette> [--policy <p>] [--policy-cmd <c>] [--taint] [--error] --out <dir>` |
| | `blackbox pack <cassette> --out <bundle.bbx.gz> [--scrub-bodies]` · `blackbox unpack <bundle.bbx.gz> --out <dir>` |
| **Interop & Bench** | `blackbox import <file> \| --latest [auto\|claude-code\|codex] [--redact-pii]` |
| | `blackbox export <atif\|otel\|evals\|md\|tooldrift\|toolwall> [run] [--push <url>] [--out <file>]` |
| | `blackbox keygen [--out <dir>]` · `blackbox sign [run] --key <priv.pem>` · `blackbox verify [run] [--pubkey <pub.pem>]` |
| | `blackbox watch [run] [--from-start]` · `blackbox show [run] --md` · `blackbox check [run] --format sarif` |
| | `blackbox bench <run1> [run2...] [--spec <assertions.json>] [--prices <prices.json>] [--format text\|markdown\|json]` |
| | `blackbox mcp [--root <runs-dir>]` *(9 read-only token-budgeted tools for cassettes)* |
| | `blackbox scorecard [--format text\|markdown\|json]` |
| | `blackbox doctor [--root <dir>]` · `blackbox completions <bash\|zsh\|fish>` |

### Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Success (or clean / unchanged under fail flags) |
| `1` | Usage or runtime error |
| `2` | Baseline verification failed (tampered tape, manifest, or blob) |
| `3` | Divergence detected (`--fail-on-divergence` / `--fail-on-diff`) |
| `4` | Tainted flow detected (`--fail-on-taint`) |
| `5` | One or more regression assertions failed (`assert`) |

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
