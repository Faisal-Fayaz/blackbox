import { realpathSync } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";
import { createInterface } from "node:readline";

import { CassetteReader, listCassettes } from "./cassette.js";
import { estimateRunCost } from "./cost.js";
import { diffCassettes } from "./replay-engine.js";
import { formatIncidentMarkdown } from "./report.js";
import { analyzeTaint, detectRugPulls } from "./taint.js";
import { BLACKBOX_VERSION } from "./version.js";

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const BLACKBOX_MCP_TOOLS = [
  {
    name: "list_runs",
    description: "List recorded blackbox cassettes under the configured runs root.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        limit: { type: "number", description: "Maximum runs to return (default 25)." },
      },
    },
  },
  {
    name: "inspect_run",
    description: "Verify integrity and return a compact timeline summary for one cassette.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        run: { type: "string", description: "Run ID or relative path under the root." },
        max_events: { type: "number", description: "Maximum timeline rows (default 60)." },
      },
      required: ["run"],
    },
  },
  {
    name: "search_events",
    description: "Search cassette events by kind, tool name, substring, or error flag.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        run: { type: "string" },
        kind: { type: "string" },
        tool: { type: "string" },
        query: { type: "string" },
        errors_only: { type: "boolean" },
        limit: { type: "number", description: "Maximum matches (default 25)." },
      },
      required: ["run"],
    },
  },
  {
    name: "get_event",
    description: "Fetch one event and its resolved payload truncated to a token-safe budget.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        run: { type: "string" },
        seq: { type: "number" },
        max_chars: { type: "number", description: "Max serialized payload chars (default 4000)." },
      },
      required: ["run", "seq"],
    },
  },
  {
    name: "taint_summary",
    description: "Run indirect prompt-injection taint lineage analysis on a cassette.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        run: { type: "string" },
        min_severity: { type: "string", description: "low | medium | high | critical" },
      },
      required: ["run"],
    },
  },
  {
    name: "diff_runs",
    description: "Compare two cassettes side by side and report the first divergence.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        run_a: { type: "string" },
        run_b: { type: "string" },
      },
      required: ["run_a", "run_b"],
    },
  },
  {
    name: "rug_pulls",
    description: "Detect mid-session MCP tools/list mutations (OWASP MCP03) in a cassette.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        run: { type: "string" },
      },
      required: ["run"],
    },
  },
  {
    name: "cost_summary",
    description: "Estimate USD LLM token cost and per-model breakdown for a cassette.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        run: { type: "string" },
      },
      required: ["run"],
    },
  },
  {
    name: "incident_markdown",
    description: "Generate a token-budgeted PR-ready Markdown incident summary for a cassette.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        run: { type: "string" },
        max_chars: { type: "number", description: "Maximum markdown characters (default 8000)." },
      },
      required: ["run"],
    },
  },
];

function safeBoundedInt(value, defaultValue, min, max, label) {
  if (value === undefined || value === null) return defaultValue;
  const num = Number(value);
  if (!Number.isSafeInteger(num)) {
    throw new Error(`Invalid ${label}: expected an integer.`);
  }
  return Math.min(max, Math.max(min, num));
}

function requireVerifiedReader(rootDir, runRef) {
  const reader = resolveJailedRun(rootDir, runRef);
  const verify = reader.verify();
  if (!verify.ok) {
    throw new Error(`Cassette verification failed: ${verify.errors.join("; ")}`);
  }
  return { reader, verify };
}

function resolveJailedRun(rootDir, runRef) {
  const raw = String(runRef ?? "");
  if (!raw || isAbsolute(raw) || /^[A-Za-z]:/.test(raw)) {
    throw new Error(`Run path escapes configured root: ${runRef}`);
  }
  const root = resolve(rootDir);
  const target = resolve(join(root, raw));
  const norm = (p) => (process.platform === "win32" ? p.toLowerCase() : p);
  if (norm(target) !== norm(root) && !norm(target).startsWith(norm(root + sep))) {
    throw new Error(`Run path escapes configured root: ${runRef}`);
  }
  const rootReal = realpathSync(root);
  const targetReal = realpathSync(target);
  if (norm(targetReal) !== norm(rootReal) && !norm(targetReal).startsWith(norm(rootReal + sep))) {
    throw new Error(`Run path escapes configured root: ${runRef}`);
  }
  return new CassetteReader(targetReal);
}

export function dispatchBlackboxTool(rootDir, name, args = {}) {
  if (name === "list_runs") {
    const limit = safeBoundedInt(args.limit, 25, 1, 100, "limit");
    const runs = listCassettes(rootDir).slice(0, limit).map((r) => ({
      runId: r.manifest.runId,
      mode: r.manifest.mode,
      eventCount: r.manifest.eventCount,
      rootHash: String(r.manifest.rootHash).slice(0, 12),
      startedAt: r.manifest.startedAt,
      parentRunId: r.manifest.metadata?.parentRunId ?? null,
      forkSeq: r.manifest.metadata?.forkSeq ?? null,
    }));
    return { root: resolve(rootDir), count: runs.length, runs };
  }

  if (name === "inspect_run") {
    const reader = resolveJailedRun(rootDir, args.run);
    const verify = reader.verify();
    const maxEvents = safeBoundedInt(args.max_events, 60, 1, 200, "max_events");
    const events = reader.readEvents().slice(0, maxEvents).map((ev) => ({
      seq: ev.seq,
      kind: ev.kind,
      tool: ev.tool ?? null,
      model: ev.model ?? null,
      durationMs: ev.durationMs ?? null,
      isError: Boolean(ev.isError),
      causedByLlmSeq: ev.causedByLlmSeq ?? null,
      workspaceChanges: ev.workspaceDelta?.changedCount ?? 0,
    }));
    return {
      runId: reader.manifest.runId,
      mode: reader.manifest.mode,
      verified: verify.ok,
      eventCount: verify.eventCount,
      rootHash: verify.rootHash,
      redactions: reader.manifest.redactions,
      events,
      ...(verify.eventCount > maxEvents ? { truncated: true } : {}),
    };
  }

  if (name === "search_events") {
    const { reader } = requireVerifiedReader(rootDir, args.run);
    const limit = safeBoundedInt(args.limit, 25, 1, 100, "limit");
    const q = args.query ? String(args.query).toLowerCase() : null;
    const matches = [];
    for (const ev of reader.readEvents()) {
      if (args.kind && ev.kind !== args.kind) continue;
      if (args.tool && ev.tool !== args.tool) continue;
      if (args.errors_only && !ev.isError) continue;
      if (q) {
        const pay = ev.payload !== undefined || ev.payloadRef ? reader.resolvePayload(ev) : null;
        const hay = JSON.stringify({ kind: ev.kind, tool: ev.tool, model: ev.model, pay }).toLowerCase();
        if (!hay.includes(q)) continue;
      }
      matches.push({
        seq: ev.seq,
        kind: ev.kind,
        tool: ev.tool ?? null,
        isError: Boolean(ev.isError),
        durationMs: ev.durationMs ?? null,
        causedByLlmSeq: ev.causedByLlmSeq ?? null,
      });
      if (matches.length >= limit) break;
    }
    return { runId: reader.manifest.runId, count: matches.length, matches };
  }

  if (name === "get_event") {
    const { reader } = requireVerifiedReader(rootDir, args.run);
    const seq = Number(args.seq);
    if (!Number.isSafeInteger(seq) || seq < 0) {
      throw new Error(`Invalid seq: ${args.seq}`);
    }
    const ev = reader.readEvents().find((e) => e.seq === seq);
    if (!ev) throw new Error(`Event seq=${args.seq} not found in ${args.run}`);
    const maxChars = safeBoundedInt(args.max_chars, 4000, 128, 20000, "max_chars");
    const payload = ev.payload !== undefined || ev.payloadRef ? reader.resolvePayload(ev) : null;
    const serialized = payload !== null ? JSON.stringify(payload) : null;
    return {
      seq: ev.seq,
      ts: ev.ts,
      kind: ev.kind,
      tool: ev.tool ?? null,
      model: ev.model ?? null,
      isError: Boolean(ev.isError),
      processExitCode: ev.processExitCode ?? null,
      exitCodeSource: ev.exitCodeSource ?? null,
      incomplete: ev.incomplete ?? null,
      durationMs: ev.durationMs ?? null,
      causedByLlmSeq: ev.causedByLlmSeq ?? null,
      workspaceDelta: ev.workspaceDelta ?? null,
      payload:
        serialized && serialized.length > maxChars
          ? { _truncated: true, totalChars: serialized.length, preview: serialized.slice(0, maxChars) }
          : payload,
    };
  }

  if (name === "taint_summary") {
    const reader = resolveJailedRun(rootDir, args.run);
    const rep = analyzeTaint(reader, { minSeverity: args.min_severity ?? "medium" });
    return {
      ok: rep.ok,
      runId: rep.runId,
      tainted: rep.tainted,
      status: rep.status ?? "fail",
      gaps: rep.gaps?.slice(0, 20) ?? [],
      rugPullCount: rep.rugPullCount ?? 0,
      counts: rep.counts,
      findings: rep.findings?.slice(0, 20).map((f) => ({
        id: f.id,
        category: f.category ?? "taint",
        owasp: f.owasp ?? [],
        severity: f.severity,
        summary: f.summary,
        hops: f.hops,
        encodings: f.encodings ?? [],
      })),
    };
  }

  if (name === "diff_runs") {
    const a = resolveJailedRun(rootDir, args.run_a);
    const b = resolveJailedRun(rootDir, args.run_b);
    const diff = diffCassettes(a, b);
    return {
      ok: diff.ok,
      identical: diff.identical,
      summary: diff.summary,
      firstDivergence: diff.firstDivergence,
      changedSteps: (diff.steps ?? []).filter((s) => s.status !== "identical").slice(0, 25),
    };
  }

  if (name === "rug_pulls") {
    const { reader } = requireVerifiedReader(rootDir, args.run);
    const findings = detectRugPulls(reader);
    return { runId: reader.manifest.runId, count: findings.length, findings };
  }

  if (name === "cost_summary") {
    const { reader } = requireVerifiedReader(rootDir, args.run);
    return { runId: reader.manifest.runId, ...estimateRunCost(reader) };
  }

  if (name === "incident_markdown") {
    const reader = resolveJailedRun(rootDir, args.run);
    const maxChars = safeBoundedInt(args.max_chars, 8000, 256, 32000, "max_chars");
    const md = formatIncidentMarkdown(reader);
    return {
      runId: reader.manifest.runId,
      truncated: md.length > maxChars,
      markdown: md.length > maxChars ? `${md.slice(0, maxChars)}\n…(truncated)` : md,
    };
  }

  throw new Error(`Unknown tool: ${name}`);
}

/**
 * Run the read-only stdio JSON-RPC 2.0 MCP server for querying cassettes.
 */
export async function runBlackboxMcpServer(options = {}) {
  const {
    rootDir = join(process.cwd(), ".blackbox", "runs"),
    inputStream = process.stdin,
    outputStream = process.stdout,
  } = options;

  const rl = createInterface({ input: inputStream, crlfDelay: Infinity });
  const writeMsg = (msg) => {
    if (outputStream.writable) outputStream.write(`${JSON.stringify(msg)}\n`);
  };

  await new Promise((resolveDone) => {
    rl.on("line", (line) => {
      if (!line.trim()) return;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        writeMsg({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
        return;
      }
      if (!msg || typeof msg !== "object" || Array.isArray(msg) || msg.id === undefined) return;

      if (msg.method === "initialize") {
        writeMsg({
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "blackbox-mcp", version: BLACKBOX_VERSION },
            instructions: "Read-only token-budgeted access to recorded blackbox agent cassettes.",
          },
        });
        return;
      }

      if (msg.method === "ping") {
        writeMsg({ jsonrpc: "2.0", id: msg.id, result: {} });
        return;
      }

      if (msg.method === "tools/list") {
        writeMsg({ jsonrpc: "2.0", id: msg.id, result: { tools: BLACKBOX_MCP_TOOLS } });
        return;
      }

      if (msg.method === "tools/call") {
        try {
          const data = dispatchBlackboxTool(rootDir, msg.params?.name, msg.params?.arguments ?? {});
          writeMsg({
            jsonrpc: "2.0",
            id: msg.id,
            result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] },
          });
        } catch (err) {
          writeMsg({
            jsonrpc: "2.0",
            id: msg.id,
            result: { isError: true, content: [{ type: "text", text: err.message }] },
          });
        }
        return;
      }

      writeMsg({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32601, message: `Unknown method: ${msg.method}` },
      });
    });

    rl.on("close", resolveDone);
  });
}
