# Launch Drafts — `blackbox`

## Quickstart for 0.7.0

After the npm release, lead with `npx --yes --package=blackbox-agent -- blackbox demo --launch`. Show the captured file diff at step 8, then run the printed policy check. Explain that the denial is simulated. Keep personal transcripts out of public demos.

For the static sample, run `npm run demo:site` in a clean checkout. Review `docs/demo/index.html` offline and publish only the generated synthetic page when ready. The local demo and the page share the same fixture. The manual **Publish synthetic demo** workflow rebuilds the page and deploys just that HTML file to GitHub Pages. Running it replaces the current Pages site for the repository.

## Show HN

**Title:** Show HN: Blackbox – Zero-dep flight recorder, taint auditor & replay harness for AI agents

**Body:**

Most AI agent guardrails log *which tool* got called. When something goes wrong, they don't preserve *what the server returned*, *which `tools/list` schema was advertised*, *what the LLM streamed*, or *what changed on disk*.

I built **blackbox** (`npm i -g blackbox-agent`, or `npx -p blackbox-agent blackbox --help`; zero runtime dependencies, Node >= 22) to turn agent runs into deterministic, diffable, tamper-evident artifacts:

```bash
blackbox rec -- node my-server.mjs     # record MCP (or --http <url>, --llm <url> -- <agent>)
blackbox ls                             # list runs (numbered, newest = last)
blackbox show                           # timeline + integrity + taint + est. USD cost
blackbox check --format sarif           # CI gate: integrity + taint + MCP rug pulls + policy
blackbox replay last my-policy.json     # counterfactual replay (auto-detects policy vs recipe)
blackbox open                           # self-contained HTML report (--launch opens browser)
```

What's inside:
- **Tamper-evident & signed cassettes:** `manifest.json` + SHA-256 hash-chained `tape.jsonl` + deduplicated blobs (incl. base64 MCP media), optional Ed25519 `keygen` / `sign` / `verify --pubkey`, deterministic write-time `<REDACTED:8hex>` secret redaction, and opt-in `--redact-pii` (emails, SSNs, Luhn-checked cards, phones, IPv4).
- **Zero-friction capture & import:** MCP stdio and Streamable HTTP/SSE proxies, unbuffered OpenAI (incl. Responses API) / Anthropic SSE proxy, W3C `traceparent` capture, appendable hooks, `wrap-config`, plus `blackbox import --latest` for real Claude Code & Codex CLI JSONL transcripts and ATIF / `toolwall` logs.
- **Time-travel, fork-and-resume & live tail:** git-aware workspace snapshots, path-jailed `restore`, `blackbox fork --at <seq>` with a restored working copy when available and live handoff, `blackbox watch` with real-time rug-pull & taint alerts, ddmin `shrink`, `.bbx.gz` bundles, and Pareto `bench`.
- **OWASP MCP Top 10 & ecosystem export:** zero-LLM taint lineage (zero-width, URL, base64, multi-hop) + mid-session `tools/list` rug-pull detection (`MCP03`), SARIF 2.1.0 for GitHub Code Scanning, OpenTelemetry GenAI + MCP `OTLP/JSON` (`export otel --push`), `ATIF-v1.5` (`export atif`), eval JSONL (`export evals`), PR-ready Markdown incident summaries (`show --md`), and a root-jailed read-only `blackbox mcp` server (9 tools).

Repo: https://github.com/Faisal-Fayaz/blackbox
npm: https://www.npmjs.com/package/blackbox-agent

On a frozen 42-case scorecard (`blackbox scorecard`): `15/15` attack recall (incl. obfuscated prompt injection + mid-session `MCP03` rug pulls, F1 `1.0`), `0/10` benign false positives, `6/6` tamper caught, `3/3` Ed25519 signature checks, `0/4` secret leaks, and `0/4` opt-in PII leaks.

Would love feedback on which agent frameworks, OTel backends, or MCP transports you'd want supported next.

---

## X / Twitter

Built **blackbox** v0.8.0 — a zero-dep flight recorder & counterfactual replay harness for MCP + LLM agents.

• 5-command UX: `rec`, `ls`, `show`, `check`, `replay` (plus `open` for interactive HTML)
• Summary-first offline HTML report with evidence labels, permalinks, & retry-aware `diff --align auto`
• Import real Claude Code / Codex transcripts (`blackbox import --latest`) & ATIF
• Export OTel GenAI+MCP OTLP, SARIF 2.1.0, ATIF-v1.5, eval JSONL, & PR Markdown
• Ed25519 cassette signing, `<REDACTED:8hex>` secret tags, & opt-in `--redact-pii`
• Zero-LLM taint lineage + mid-session `MCP03` rug-pull detection + live `watch`
• `fork --at <seq>`, ddmin `shrink`, Pareto `bench`, read-only `blackbox mcp`

`npx -p blackbox-agent blackbox --help`
https://github.com/Faisal-Fayaz/blackbox

---

## awesome-mcp submission line

- **[blackbox](https://github.com/Faisal-Fayaz/blackbox)** — Zero-dependency flight recorder, fork-and-resume counterfactual replay harness, OWASP MCP taint & rug-pull auditor (SARIF / OTel / ATIF / Ed25519), and read-only cassette MCP server for AI agents.
