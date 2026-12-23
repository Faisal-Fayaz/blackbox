# Security policy

## Capture and sharing

Treat recordings, HTML, Markdown, JSON and SARIF as private. Review the exact files before sharing. They can include prompts, tool results, local paths, project names, commands and file contents.

- Transcript imports include user messages, source identifiers and tool activity. `open --latest … --preview` reads local headers and prints paths without saving a cassette. Normal imports persist data under `.blackbox/runs` by default. Keep this directory private and review terminal logs for paths. A verified import cannot prove the original transcript was complete.
- `blackbox demo` runs only the synthetic example and keeps its temporary workspace separate. The static demo generator uses the same fixture. Never substitute a personal transcript for the public sample.
- Blackbox replaces recognized credential patterns with deterministic placeholders during capture. Detection is best effort. Use `--redact-pii` for additional patterns and reserve `--no-redact` for synthetic test data.
- Snapshot capture skips sensitive file bodies, symlinks, binaries and files larger than 512 KiB. Some metadata and file hashes remain. Capture scope, file limits and timing affect which changes can be observed.
- `pack --scrub-bodies` removes payload strings, snapshot references and common local source metadata from a derived bundle. Relative file paths, tool names, run identifiers, timing, field names and other event metadata can remain. The derived recording has its own integrity chain and does not inherit the original signature. Use it for structural review. Keep the full recording private.
- `blackbox share` and `pack --public` build **view-only** exports from a strict structural allowlist, replacing tool names, paths, and rule IDs with placeholders (`tool_1`, `file_1`, `rule_1`) and dropping raw prompts, object keys, media bytes, URLs, commands, working directories, timestamps, source IDs, signatures, and metadata unless explicitly approved (`--allow-tool`, `--allow-path`, `--allow-rule`, `--allow-label`). Preview with `blackbox share <run> --preview` before exporting; nothing is uploaded automatically.
- If you shared a bundle from an earlier release, check its manifest and event metadata for paths and identifying details. Scrubbing a new copy does not change an older export.

## Verification and execution

Integrity verification checks the event sequence, chain, recorded root, count and referenced blobs. An internally consistent recording alone cannot establish who created it. Verify against an independently trusted Ed25519 public key with `verify --pubkey` or `report --pubkey`. A signature covers the run ID, root hash and event count. Additional manifest metadata is outside that scope.

Only run reviewed commands. A live fork can inherit environment variables and access local files, credentials, networks or paid services. A restored directory changes the working directory only. When restoration is unavailable, a child can run in the current directory. Use separate process isolation and restricted credentials when needed. `restore` rejects absolute paths and parent traversal and requires explicit overwrite permission for a nonempty destination.

Treat policies, assertions, recipes and CI output paths as trusted configuration. File-based specs and recipes reject embedded `policyCmd`. An explicit CLI `--policy-cmd` runs a local shell command. The GitHub Action accepts declarative files only. Choose trusted workflow inputs, avoid running unreviewed code with secrets and limit workflow permissions.

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories on this repository. Include a minimal synthetic example and the Blackbox version. Avoid attaching private transcripts or real credentials.
