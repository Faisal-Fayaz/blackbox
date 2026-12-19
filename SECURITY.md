# Security Policy

## Threat Model & Guarantees

- **Write-time secret redaction:** API keys, bearer tokens, GitHub/AWS/Slack/Google credentials, PEM private keys, and sensitive auth headers are replaced before touching disk with deterministic `<REDACTED:8hex>` tags. Use `--no-redact` only for isolated synthetic test data.
- **Workspace snapshot exclusions:** `.env*` (except `.example`/`.sample`/`.template`), `*.pem`, `*.key`, `id_rsa`/`id_ed25519`, `.npmrc`, `.pypirc`, `credentials.json`, symlinks, binaries, and files larger than 512 KB are excluded from blob content capture.
- **Tamper detection:** Every cassette event is SHA-256 hash-chained (`prevHash -> hash`) and every stored blob is verified against its content hash before replay, restore, fork, taint audit, pack, or append.
- **Path-traversal protection:** `restore` rejects absolute paths, `..` segments, and writes escaping the target directory, and refuses non-empty target directories without `--force`.
- **Safe issue sharing:** `blackbox pack --scrub-bodies` replaces all payload strings and raw SSE text with SHA-256 tombstones while keeping a freshly valid hash chain and structural deltas.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on the repository rather than opening a public issue.
