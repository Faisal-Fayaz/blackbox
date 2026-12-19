# Launch Drafts — `blackbox`

## Show HN

**Title:** Show HN: Blackbox – Zero-dep flight recorder & fork-and-resume replay for MCP agents

**Body:**

Most AI agent guardrails log *which tool* got called. When something goes wrong, they don't keep what the server returned, which `tools/list` schema was advertised, what the LLM streamed, or what changed on disk.

I built **blackbox** (`npx -p blackbox-agent blackbox`, zero runtime dependencies, Node >= 22) to make agent runs behave like deterministic, diffable, tamper-evident artifacts:

- **Tamper-evident cassettes:** `manifest.json` + SHA-256 hash-chained `tape.jsonl` + deduplicated blobs. Secrets (API keys, bearer tokens, JWTs, GitHub/AWS/Slack/Google keys, PEM blocks) are redacted at write time with deterministic `<REDACTED:8hex>` tags so equality checks and secret-exfil lineage keep working without writing raw secrets to disk.
- **Full-stack capture:** MCP stdio and Streamable HTTP/SSE proxies, unbuffered OpenAI/Anthropic SSE proxy, appendable session hooks, combined correlated `record` mode (`causedByLlmSeq` / `causedByToolCallId`), and one-command `blackbox run` / `wrap-config`.
- **Time-travel & fork-and-resume replay:** git-aware workspace snapshots with stat caching, path-jailed `blackbox restore`, and `blackbox fork --at <seq>` — replays frozen history up to step #k, restores the pre-step workspace into an isolated sandbox, injects an intervention (swapped tool result, `tooldrift` surface, policy, or fault), and hands off live to a child cassette.
- **Zero-LLM taint lineage:** tracks untrusted external outputs through zero-width stripping, URL/base64 decoding, and multi-hop carriers into destructive sinks — plus `shrink` (ddmin reducer), `.bbx.gz` sharing (`--scrub-bodies`), `bench` (Pareto frontier), a read-only `blackbox mcp` server for agents, and a GitHub Action.

Repo: https://github.com/Faisal-Fayaz/blackbox
npm: https://www.npmjs.com/package/blackbox-agent

On a frozen 32-case scorecard (`blackbox scorecard`): 12/12 recall (F1 1.0), 0/10 benign FPs, 6/6 tamper caught, 0/4 secret leaks, ~0.24 ms avg replay latency. Also dogfooded against a real Rust MCP server (`cartograph`), exporting straight into `tooldrift` with an exact surface hash match (`e91abd3c8c56`).

Would love feedback on what real-world capture transports or agent frameworks would make this most useful to you.

---

## X / Twitter

Built **blackbox** — a zero-dep flight recorder & fork-and-resume replay harness for MCP + LLM agents.

• Record MCP (stdio + Streamable HTTP), OpenAI/Anthropic SSE, hooks, and git-aware workspace diffs
• Hash-chained cassettes with write-time `<REDACTED:8hex>` redaction
• `blackbox fork --at 8`: replay frozen prefix, restore pre-mutation sandbox, intervene, hand off live
• Zero-LLM indirect prompt-injection taint lineage (base64, URL-enc, zero-width, multi-hop)
• Portable `.bbx.gz` bundles, ddmin `shrink`, Pareto `bench`, read-only `blackbox mcp`

`npx -p blackbox-agent blackbox --help`
https://github.com/Faisal-Fayaz/blackbox

---

## awesome-mcp submission line

- **[blackbox](https://github.com/Faisal-Fayaz/blackbox)** — Zero-dependency flight recorder, fork-and-resume counterfactual replay harness, taint lineage auditor, and read-only cassette MCP server for AI agents.
