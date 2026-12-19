# blackbox

**Record an agent run once. Replay it offline. Change one thing, and see where the trajectory diverges.**

`blackbox` is a zero-dependency flight recorder and counterfactual replay harness for AI agents (`node >= 22`). It captures MCP stdio traffic, OpenAI/Anthropic HTTP + SSE traffic, hook events, and workspace mutations into tamper-evident, content-addressed cassettes — then lets you replay sessions offline, swap policies or tool responses, compute downstream blast radius, and export `tooldrift` snapshots.

## Why this exists

Policy logs tell you *what was called*. They don't preserve *what the server returned*, *which tools were advertised*, *what the LLM streamed*, or *which files changed on disk*. `blackbox` brings counterfactual debugging to agent runs:

1. **Baseline verified first** — every replay and diff checks the cassette's SHA-256 hash chain, sequential numbering, manifest `rootHash`, and content-addressed blob checksums. A tampered cassette halts replay immediately.
2. **Write-time secret redaction** — API keys, bearer tokens, GitHub/AWS/Slack/Google tokens, auth headers, and private keys are replaced before touching disk with deterministic `<REDACTED:8hex>` tags, so equality checks across replays keep working without storing secrets.
3. **Zero-dependency, transparent wire capture** — wraps any MCP stdio server directly without hiding raw JSON-RPC frames, and proxies OpenAI/Anthropic SSE streams without buffering chunks.
4. **Ecosystem interop** — exports recorded `tools/list` surfaces directly in `tooldrift` `schemaVersion: 1` format, imports and exports `toolwall` JSONL decision logs, and delegates policy evaluation to external engines (including `toolwall`'s OPA WASM engine) via `--policy-cmd`.

## Quick start

```bash
# Run the test suite (17 tests, zero install required)
npm test

# Run the end-to-end demo (records MCP session, replays intervention, writes HTML report)
npm run demo
```

## Cassette layout

```
<cassette>/
  manifest.json            # mode, counts, redactions, rootHash, server metadata
  tape.jsonl               # canonical JSONL events chained via prevHash -> hash
  blobs/<xx>/<sha256>      # deduplicated payloads and workspace snapshots
```

Workspace snapshots skip `.git`, `node_modules`, `.blackbox`, build directories, symlinks, binaries, and sensitive files (`.env*`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`).

## Commands

```bash
# 1. Combined session recorder (correlates LLM turns + MCP calls onto one tape)
node bin/blackbox.js record \
  --llm-target https://api.openai.com \
  --llm-url-file .blackbox/llm.url \
  --workspace . \
  --out .blackbox/runs/full1 \
  -- node my-mcp-server.mjs

# 2. Record an MCP stdio server (+ optional workspace delta snapshots)
node bin/blackbox.js record-mcp \
  --workspace . \
  --snapshot auto \
  --out .blackbox/runs/session1 \
  -- node my-mcp-server.mjs

# 3. Record OpenAI / Anthropic LLM traffic (supports JSON + streaming SSE)
node bin/blackbox.js record-llm --target https://api.openai.com --port 8787

# 4. Record agent hook events (single cassette or grouped onto one session tape)
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","session_id":"s1"}' \
  | node bin/blackbox.js record-hook --agent claude-code --append

# 5. Import an existing toolwall decision log
node bin/blackbox.js import --toolwall ~/.toolwall/decisions.jsonl --out .blackbox/runs/tw1

# 6. Verify integrity or inspect the timeline
node bin/blackbox.js verify .blackbox/runs/session1
node bin/blackbox.js inspect .blackbox/runs/session1

# 7. Counterfactual replay (JSON policy, external policy command, or recipe)
node bin/blackbox.js replay --cassette .blackbox/runs/session1 --policy fixtures/demo-policy.json
node bin/blackbox.js replay --cassette .blackbox/runs/session1 --policy-cmd './eval-policy.sh'
node bin/blackbox.js replay --cassette .blackbox/runs/session1 --intervene fixtures/demo-intervention.json --format markdown --fail-on-divergence

# 8. Offline deterministic replay servers (zero upstream API spend)
node bin/blackbox.js replay-mcp --cassette .blackbox/runs/session1 --mode strict
node bin/blackbox.js replay-mcp --cassette .blackbox/runs/session1 --mode fuzzy --intervene fixtures/demo-intervention.json
node bin/blackbox.js replay-llm --cassette .blackbox/runs/llm1 --mode fifo

# 9. Diff two recorded cassettes
node bin/blackbox.js diff runA runB --format markdown --fail-on-diff

# 10. Generate a self-contained instrument-panel HTML report
node bin/blackbox.js report .blackbox/runs/session1 --intervene fixtures/demo-intervention.json --out report.html

# 11. Export to tooldrift / toolwall
node bin/blackbox.js export-tooldrift .blackbox/runs/session1 --out baseline.json
tooldrift check --baseline baseline.json -- node my-mcp-server.mjs

node bin/blackbox.js export-toolwall .blackbox/runs/session1 --out decisions.jsonl
toolwall replay --against decisions.jsonl --no-grants
```

> Using `toolwall` as a live policy evaluator inside `blackbox replay`: pass `--policy-cmd` with a small script that reads the `CallInput` JSON from stdin, calls `PolicyEngine.load(wasmPath).decide(call)`, and prints the JSON decision to stdout.

### Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Success (or unchanged when `--fail-on-divergence` / `--fail-on-diff` is set) |
| `1` | Usage or runtime error |
| `2` | Baseline verification failed (tampered tape, manifest, or blob) |
| `3` | Divergence detected with `--fail-on-divergence` or `--fail-on-diff` |

## Intervention recipe types

| `type` | What it does |
| --- | --- |
| `replace_tool_result` | Swaps a matching `mcp.tool_call` response (`seq`, `callIndex`, `tool`, `argContains`) |
| `swap_policy` | Re-evaluates every `mcp.tool_call` against a declarative rule file (`policy`/`policyPath`) or external evaluator (`policyCmd`) |
| `inject_tool_drift` | Replaces `mcp.tools_list` with a `tooldrift` snapshot JSON and reports added/removed/weakened tools |
| `stub_fault` | Injects an error/timeout at a matching tool call or LLM turn |
| `swap_llm_response` | Overrides a recorded `llm.call` turn's response or tool calls |

Once an event diverges, subsequent causal events (`mcp.tools_list`, `mcp.tool_call`, `llm.call`) are marked `cascaded_stale`, and workspace deltas from impacted steps are aggregated into `impactedWorkspacePaths`.

## License

MIT
