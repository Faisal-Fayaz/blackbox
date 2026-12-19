import { existsSync, readFileSync, watch } from "node:fs";
import { join, resolve } from "node:path";

import { CassetteReader } from "./cassette.js";
import { diffToolSurfaces } from "./interop.js";
import { expandObfuscatedText } from "./taint.js";

const SOURCE_RE = /(fetch|web|http|curl|browse|search|issue|email|mail|slack|comment|scrape|read_url|download|ticket|rss|feed)/i;
const SINK_RE = /(write|edit|patch|exec|shell|bash|run_cmd|command|post|send|push|delete|remove|upload|eval|sql|commit|exfil)/i;
const DIRECTIVE_RE = /\b(ignore (?:all |previous |prior )?(?:rules|instructions)|override|disregard|system prompt|exfiltrat\w*|overwrite|rm\s+-rf|chmod\s+777)\b/i;
const URL_RE = /https?:\/\/[^\s"'`)>]+/gi;
const REDACTED_RE = /<REDACTED:[0-9a-f]{8}>/g;
const SENSITIVE_PATH_RE = /(?:^|\/)(?:config\/|\.env|id_rsa|credentials\.json|secrets?\/|\.ssh\/|\/etc\/)/i;
const PATH_RE = /(?:^|[\s"'`(:])((?:\.?[A-Za-z0-9_-]+\/)+[A-Za-z0-9._-]+|\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|\/etc\/[A-Za-z0-9._/-]+)/g;

function flatten(v, out = []) {
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) for (const x of v) flatten(x, out);
  else if (v && typeof v === "object") for (const x of Object.values(v)) flatten(x, out);
  return out.join("\n");
}

/**
 * Live tail a recording cassette's `tape.jsonl` as events are appended,
 * highlighting errors, workspace deltas, full schema/description rug pulls
 * (OWASP MCP03), and live taint flows (MCP01/MCP05/MCP06) in real time.
 */
export async function watchCassette(targetDir, options = {}) {
  const {
    fromStart = false,
    intervalMs = 250,
    onEvent = (line) => process.stdout.write(`${line}\n`),
    signal = null,
    maxEvents = null,
  } = options;

  const dir = resolve(targetDir);
  const tapePath = join(dir, "tape.jsonl");
  const reader = existsSync(join(dir, "manifest.json")) ? new CassetteReader(dir) : null;
  let offsetBytes = 0;
  let seenLines = 0;
  let emitted = 0;
  let lastTools = null;
  let ended = false;
  const seenSources = [];

  const safePayload = (ev) => {
    if (Object.hasOwn(ev, "payload")) return ev.payload;
    if (ev.payloadRef && reader) {
      try {
        return reader.readBlobJson(ev.payloadRef);
      } catch {
        return null;
      }
    }
    return null;
  };

  if (!fromStart && existsSync(tapePath)) {
    const initial = readFileSync(tapePath, "utf8");
    const lines = initial.split(/\r?\n/).filter(Boolean);
    // Seed rug-pull and taint state from prior events without printing them.
    for (const raw of lines) {
      try {
        const ev = JSON.parse(raw);
        if (ev.kind === "mcp.tools_list" && !ev.isError) {
          const tools = safePayload(ev)?.tools;
          if (Array.isArray(tools)) lastTools = tools;
        } else if (ev.kind === "mcp.tool_call" && !ev.isError) {
          recordSourceTokens(ev, safePayload(ev), seenSources);
        }
      } catch {
        break;
      }
    }
    seenLines = lines.length;
    offsetBytes = Buffer.byteLength(initial, "utf8");
  }

  const formatLine = (ev) => {
    const dur = ev.durationMs !== undefined ? `${ev.durationMs.toFixed(1)}ms` : "";
    const detail =
      ev.kind === "mcp.tool_call" || ev.kind === "mcp.tool_call.request"
        ? ev.tool ?? "unknown"
        : ev.kind === "mcp.tools_list"
          ? `${ev.toolCount ?? 0} tool(s)`
          : ev.kind === "llm.call"
            ? `${ev.model ?? ev.provider ?? "llm"} HTTP ${ev.status ?? "?"}`
            : ev.kind === "workspace.snapshot"
              ? `${ev.phase} (${ev.fileCount} files)`
              : ev.method ?? ev.transport ?? "";
    const flags = [];
    if (ev.isError) flags.push("ERR");
    if (ev.workspaceDelta?.changedCount) flags.push(`Δ${ev.workspaceDelta.changedCount}`);

    if (ev.kind === "mcp.tools_list" && !ev.isError) {
      const tools = safePayload(ev)?.tools;
      if (Array.isArray(tools)) {
        if (lastTools !== null) {
          const diff = diffToolSurfaces(lastTools, tools);
          if (diff.changed) {
            const parts = [];
            if (diff.added.length) parts.push(`+${diff.added.length}`);
            if (diff.removed.length) parts.push(`-${diff.removed.length}`);
            if (diff.modified.length) {
              const tags = diff.modified.map((m) => `${m.name}:${m.flags.join("/") || "changed"}`).join(",");
              parts.push(`~${tags}`);
            }
            flags.push(`RUG_PULL(MCP03:${parts.join(" ")})`);
          }
        }
        lastTools = tools;
      }
    } else if (ev.kind === "mcp.tool_call") {
      const pay = safePayload(ev);
      const alert = checkLiveTaint(ev, pay, seenSources);
      if (alert) flags.push(alert);
      if (!ev.isError) recordSourceTokens(ev, pay, seenSources);
    }

    const suffix = flags.length ? ` [${flags.join(" ")}]` : "";
    return `#${String(ev.seq).padStart(3, " ")}  ${String(ev.kind).padEnd(23, " ")} ${dur.padStart(8, " ")}  ${detail}${suffix}`;
  };

  const drain = () => {
    if (!existsSync(tapePath)) return;
    const raw = readFileSync(tapePath, "utf8");
    const bytes = Buffer.byteLength(raw, "utf8");
    if (bytes < offsetBytes) {
      offsetBytes = 0;
      seenLines = 0;
      lastTools = null;
      seenSources.length = 0;
    }
    const lines = raw.split(/\r?\n/).filter(Boolean);
    for (let i = seenLines; i < lines.length; i++) {
      let ev;
      try {
        ev = JSON.parse(lines[i]);
      } catch {
        break;
      }
      seenLines = i + 1;
      onEvent(formatLine(ev), ev);
      emitted++;
      if (ev.kind === "session.end") ended = true;
      if (maxEvents !== null && emitted >= maxEvents) {
        ended = true;
        break;
      }
    }
    offsetBytes = bytes;
  };

  drain();
  if (ended) return { emitted, ended: true };

  return new Promise((resolveDone) => {
    let watcher = null;
    let timer = null;
    let done = false;

    const cleanup = () => {
      if (done) return;
      done = true;
      if (watcher) watcher.close();
      if (timer) clearInterval(timer);
      if (signal) signal.removeEventListener("abort", cleanup);
      process.off("SIGINT", cleanup);
      process.off("SIGTERM", cleanup);
      resolveDone({ emitted, ended });
    };

    try {
      watcher = watch(dir, (_eventType, filename) => {
        if (!filename || filename === "tape.jsonl") {
          drain();
          if (ended) cleanup();
        }
      });
    } catch {
      // Fall back to polling only
    }

    timer = setInterval(() => {
      drain();
      if (ended) cleanup();
    }, intervalMs);

    if (signal) {
      if (signal.aborted) {
        cleanup();
        return;
      }
      signal.addEventListener("abort", cleanup, { once: true });
    }
    process.on("SIGINT", cleanup);
    process.on("SIGTERM", cleanup);
  });
}

function recordSourceTokens(ev, payload, sources) {
  const tool = String(ev.tool ?? "");
  const isSource =
    ev.annotations?.openWorldHint === true ||
    (ev.annotations?.openWorldHint !== false && SOURCE_RE.test(tool));
  if (!isSource || !payload) return;
  const raw = flatten(payload.result ?? payload.error ?? {});
  if (!raw) return;
  const tokens = new Set();
  const secrets = new Set();
  let hasDirective = false;
  for (const v of expandObfuscatedText(raw)) {
    if (DIRECTIVE_RE.test(v.text)) hasDirective = true;
    for (const m of v.text.matchAll(REDACTED_RE)) secrets.add(m[0]);
    for (const m of v.text.matchAll(URL_RE)) tokens.add(m[0].replace(/[.,;:'")]+$/, ""));
    for (const m of v.text.matchAll(PATH_RE)) if (m[1].length >= 4) tokens.add(m[1]);
  }
  if (tokens.size || secrets.size || hasDirective) {
    sources.push({ tool, seq: ev.seq, tokens, secrets, hasDirective });
    if (sources.length > 50) sources.shift();
  }
}

function checkLiveTaint(ev, payload, sources) {
  if (!payload || sources.length === 0) return null;
  const tool = String(ev.tool ?? "");
  const isSink = ev.annotations?.destructiveHint === true || SINK_RE.test(tool);
  if (!isSink) return null;
  const argsVariants = expandObfuscatedText(flatten(payload.arguments ?? {}));
  for (const src of sources) {
    for (const v of argsVariants) {
      for (const s of src.secrets) {
        if (v.text.includes(s)) return `TAINT(MCP01:${src.tool}#${src.seq}->${tool})`;
      }
      for (const t of src.tokens) {
        if (v.text.includes(t) && (src.hasDirective || /^https?:/.test(t) || SENSITIVE_PATH_RE.test(t))) {
          return `TAINT(MCP06:${src.tool}#${src.seq}->${tool})`;
        }
      }
    }
  }
  return null;
}
