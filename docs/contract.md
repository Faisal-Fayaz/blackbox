# Blackbox Public Contract (`v1.0.0-rc.2`)

This document defines the supported interfaces, formats, exit codes, compatibility guarantees, experimental boundaries, upgrade notes, and data-retention guidance for `blackbox-agent`.

## Support Matrix

| Dimension | Status | Notes |
| --- | --- | --- |
| Node.js | `>= 22` | Zero runtime dependencies. Verified in hosted CI on Linux Node `22`/`24` and macOS Node `22` (`87e585e`). |
| Linux | Supported | Primary development platform; Ubuntu Node `22`, Node `24`, and `action` dogfood jobs pass in CI. |
| macOS | Node `22` verified | `87e585e` passed `test (macos-latest, 22)` in hosted CI; `test (macos-latest, 24)` pending runner capacity. |
| Windows | Unverified | Launcher fallback (`explorer.exe`) exists; add and pass Windows CI before claiming parity. |
| Compatibility baseline | `v0.6.1` (`daece52`) | Frozen fixture at [`fixtures/compat/v0.6.1/cassette`](../fixtures/compat/v0.6.1/cassette). |

## Stability Labels

| Area | Status | Notes |
| --- | --- | --- |
| `demo`, `open`, `show`, `ls`, `verify`, `inspect`, `restore` | Stable candidate | Core local inspection and verification commands. |
| `check`, `assert`, `generate-check`, `regress`, `taint`, `diff`, `shrink` | Stable candidate | Mandatory integrity, `insufficient_evidence` fail-closed semantics, and `--align auto\|position`. |
| `pack`, `unpack`, `share`, `keygen`, `sign` | Stable candidate | `share` and `pack --public` emit view-only allowlist exports; `pack --scrub-bodies` retains structural metadata. |
| `import` (`codex`, `claude-code`, `atif`, `toolwall`) | Stable candidate | Re-import original transcripts to gain `tracksIncompleteCalls` coverage. |
| `export` (`atif`, `otel`, `evals`, `md`, `tooldrift`, `toolwall`), `bench`, `mcp`, `scorecard`, `eval-suite` | Stable candidate | Read-only export/audit surfaces. |
| `fork` (live handoff) | **Experimental** | Restores a working directory copy only; no OS-level process/network isolation. Behavior varies by client/server. |
| `watch` | **Experimental** | Best-effort live file tailing; final checks should run on finalized cassettes. |
| `record-mcp-http` | **Experimental** | Streamable HTTP/SSE proxy; transport quirks vary by MCP server implementation. |

## CLI Exit Codes

| Code | Meaning |
| ---: | --- |
| `0` | Success (or clean/unchanged under fail flags). |
| `1` | Usage, configuration, security-policy, or runtime error (e.g. duplicate flags, embedded `policyCmd`/`runner`, invalid JSON, path traversal). |
| `2` | Integrity or signature verification failed (tampered tape, manifest, blob, or invalid/wrong Ed25519 key). |
| `3` | Divergence detected (`replay --fail-on-divergence` or `diff --fail-on-diff`). |
| `4` | Tainted flow detected (`taint --fail-on-taint`). |
| `5` | Check/assertion failed, `insufficient_evidence` on a required check, `generate-check` needs revision/lacks evidence, `regress` runner/stub/assertion failure, or `taint --fail-on-taint` with insufficient evidence. |

## Supported Formats & Schemas

| Format | Schema / Location | Example command |
| --- | --- | --- |
| Cassette (`manifest.json`, `tape.jsonl`, `blobs/`) | `schemaVersion: 1`, SHA-256 hash-chained | `blackbox verify <run>` |
| Portable bundle (`.bbx.gz`) | `blackbox-bundle-v1` (gzip JSON) | `blackbox pack <run> --out out.bbx.gz` |
| Public view-only export | Allowlist projection (`viewOnly: true`, `runnable: false`) | `blackbox share <run> --preview` |
| Assertion spec | [`assertion-spec.schema.json`](schemas/assertion-spec.schema.json) | `blackbox assert <run> --spec spec.json` |
| Regression case directory | [`regression-case.schema.json`](schemas/regression-case.schema.json) | `blackbox regress <caseDir> -- <runner>` |
| Codex / Claude Code JSONL | Auto-detected transcript importers | `blackbox open --latest codex --preview` |
| ATIF-v1.5 / Eval JSONL / OTel OTLP | Read/write interop exporters | `blackbox export atif <run>` |
| SARIF `2.1.0` | GitHub Code Scanning / IDE output | `blackbox check <run> --format sarif` |
| `tooldrift` / `toolwall` | Ecosystem snapshot and decision-log JSONL | `blackbox export tooldrift <run>` |

## Small Example for Each Core Path

```bash
# 1. Offline synthetic demo (zero setup, isolated temp dir)
blackbox demo

# 2. Preview & inspect a local transcript
blackbox open --latest codex --preview
blackbox open --latest claude-code --redact-pii --launch

# 3. Record an MCP server with workspace snapshots
blackbox rec --workspace . -- node my-server.mjs

# 4. Combined CI gate (policy + assertions both run)
blackbox check <run> --policy fixtures/demo-policy.json --spec fixtures/demo-assertions.json

# 5. Compare two runs without retry-shift noise
blackbox diff <runA> <runB> --align auto

# 6. Turn a failure into a verified plain-JSON check
blackbox generate-check <run> --seq 8 --require-tool run_check --out guard.json

# 7. Execute fresh code against fixed external stubs
blackbox regress fixtures/cases/retry-auth-guard -- node fixtures/cases/retry-auth-guard/runners/retry-server.mjs --impl fixed

# 8. Preview and write a view-only public export
blackbox share <run> --preview
blackbox share <run> --out ./public-report

# 9. Minimize and round-trip verify a reproducing cassette
blackbox shrink <run> --spec guard.json --out ./shrunk-run
```

## Upgrade Notes (`v0.6.1` -> `v1.0.0-rc.2`)

- **Combined `check` flags:** `--policy` and `--spec` are now both enforced; passing a green `--spec` can no longer silence a denied policy.
- **`insufficient_evidence` fails closed:** required checks without complete snapshots, tool outcomes, or transcript completion tracking exit `5` instead of passing. Re-import older Codex and Claude Code JSONL transcripts to gain `tracksIncompleteCalls`.
- **No embedded commands:** JSON assertion specs, replay recipes, and regression `case.json` files reject embedded `policyCmd`/`runner`/`command` fields. Supply trusted executables explicitly via `--policy-cmd` or after `--`.
- **Diff alignment:** `diff` defaults to `--align auto`. Pass `--align position` to preserve strict positional alignment.
- **Public sharing:** prefer `blackbox share` or `pack --public` for external sharing. Older `pack --scrub-bodies` bundles can still retain relative paths, tool names, and metadata.
- **Compatibility:** `v0.6.1` cassettes remain readable and verifiable (`fixtures/compat/v0.6.1/cassette`).

## Retention and Cleanup

- **Project runs (`.blackbox/runs/`):** keep out of version control (`.gitignore`). Delete individual run directories under `.blackbox/runs/<id>` when no longer needed.
- **Demo runs (`<tmpdir>/blackbox-demo-*`):** each `blackbox demo` prints its enclosing directory; remove only that directory to clean up.
- **Regression runs (`<tmpdir>/blackbox-regress-*`):** deleted automatically after evaluation unless `--keep-run` or `--out-cassette <dir>` is passed.
- **Public exports (`blackbox share --out <dir>`):** local only; nothing is uploaded automatically. Delete or move after review.
