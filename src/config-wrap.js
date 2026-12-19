import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";

const DEFAULT_BIN = resolve(dirname(fileURLToPath(import.meta.url)), "..", "bin", "blackbox.js");

/**
 * Idempotently wrap stdio MCP server entries in an MCP config JSON
 * (`{ mcpServers: { ... } }`, compatible with Claude Code `.mcp.json`,
 * Cursor `.cursor/mcp.json`, and Claude Desktop) so calls record through
 * `blackbox record-mcp`.
 */
export function wrapMcpConfig(config, options = {}) {
  const {
    binPath = DEFAULT_BIN,
    nodePath = process.execPath,
    outRoot = ".blackbox/runs",
    workspace = null,
    only = null,
    unwrap = false,
  } = options;

  const cloned = structuredClone(config);
  const servers = cloned?.mcpServers;
  if (!servers || typeof servers !== "object") {
    throw new Error("Config JSON must contain an `mcpServers` object.");
  }

  const filter = only ? new Set(String(only).split(",").map((s) => s.trim()).filter(Boolean)) : null;
  const changes = [];

  for (const [name, entry] of Object.entries(servers)) {
    if (!entry || typeof entry !== "object") continue;
    if (filter && !filter.has(name)) continue;
    // Skip remote URL servers (handled separately via record-mcp-http).
    if (!entry.command) continue;

    const alreadyWrapped = isWrappedEntry(entry, binPath);
    if (unwrap) {
      if (!alreadyWrapped) continue;
      const dashIdx = entry.args.indexOf("--");
      if (dashIdx === -1 || dashIdx + 1 >= entry.args.length) continue;
      const origCmd = entry.args[dashIdx + 1];
      const origArgs = entry.args.slice(dashIdx + 2);
      entry.command = origCmd;
      entry.args = origArgs;
      changes.push({ name, action: "unwrapped" });
      continue;
    }

    if (alreadyWrapped) {
      changes.push({ name, action: "skipped_already_wrapped" });
      continue;
    }

    const origArgs = Array.isArray(entry.args) ? entry.args : [];
    const safeName = name.replace(/[^A-Za-z0-9._-]+/g, "_");
    const wrapArgs = [binPath, "record-mcp", "--label", name, "--out", join(outRoot, safeName)];
    if (workspace) wrapArgs.push("--workspace", workspace);
    wrapArgs.push("--", entry.command, ...origArgs);

    entry.command = nodePath;
    entry.args = wrapArgs;
    changes.push({ name, action: "wrapped" });
  }

  return { config: cloned, changes };
}

function isWrappedEntry(entry, binPath) {
  if (!Array.isArray(entry.args) || entry.args.length < 3) return false;
  const first = String(entry.args[0]);
  return (
    (first === binPath || first.endsWith("/blackbox.js") || first === "blackbox") &&
    entry.args[1] === "record-mcp"
  );
}

/**
 * Emit ready-to-merge hook configuration snippets for supported coding agents.
 */
export function generateHookConfig(agent = "claude-code", options = {}) {
  const {
    binPath = DEFAULT_BIN,
    nodePath = process.execPath,
    outDir = null,
    session = null,
  } = options;

  const cmdParts = [
    shellQuote(nodePath),
    shellQuote(binPath),
    "record-hook",
    "--agent",
    agent,
    "--append",
  ];
  if (outDir) cmdParts.push("--out", shellQuote(outDir));
  if (session) cmdParts.push("--session", shellQuote(session));
  const command = cmdParts.join(" ");

  if (agent === "claude-code") {
    return {
      format: "claude-code",
      pathHint: ".claude/settings.json",
      config: {
        hooks: {
          PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command }] }],
          PostToolUse: [{ matcher: "*", hooks: [{ type: "command", command }] }],
          Stop: [{ hooks: [{ type: "command", command }] }],
        },
      },
    };
  }

  if (agent === "cursor") {
    return {
      format: "cursor",
      pathHint: ".cursor/hooks.json",
      config: {
        version: 1,
        hooks: {
          beforeShellExecution: [{ command }],
          afterFileEdit: [{ command }],
          beforeMCPExecution: [{ command }],
        },
      },
    };
  }

  if (agent === "codex") {
    return {
      format: "codex",
      pathHint: "~/.codex/config.toml (notify hook)",
      command,
      config: {
        notify: [nodePath, binPath, "record-hook", "--agent", "codex", "--append"],
      },
    };
  }

  throw new Error(`Unsupported agent dialect: ${agent} (expected claude-code | cursor | codex)`);
}

function shellQuote(s) {
  return /^[A-Za-z0-9_./:-]+$/.test(s) ? s : `'${String(s).replace(/'/g, `'\\''`)}'`;
}
