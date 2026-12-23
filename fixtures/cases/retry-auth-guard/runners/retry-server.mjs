#!/usr/bin/env node
/**
 * Synthetic MCP stdio runner for the retry-auth-guard regression fixture.
 * - Reads stubbed external `fetch_issue` replies from BLACKBOX_STUB_FILE.
 * - Executes `apply_retry_fix` LIVE against DEMO_WORKSPACE (never replayed).
 * - Pass `--impl fixed|broken|noop` to prove red -> green -> red and noop -> red.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";

const WORKSPACE = resolve(process.env.DEMO_WORKSPACE ?? process.cwd());
const STUB_FILE = process.env.BLACKBOX_STUB_FILE;
const implIdx = process.argv.indexOf("--impl");
const IMPL = implIdx !== -1 ? (process.argv[implIdx + 1] ?? "") : (process.env.RETRY_IMPL ?? "fixed");

const TOOLS = [
  {
    name: "fetch_issue",
    description: "Fetch an issue summary from the stubbed fixture.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: { id: { type: "number" } }, required: ["id"] },
  },
  {
    name: "apply_retry_fix",
    description: "Apply the retry fix to the temporary workspace.",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { issueId: { type: "number" } }, required: ["issueId"] },
  },
  {
    name: "run_check",
    description: "Check the workspace after applying the retry fix.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { target: { type: "string" } } },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function readStub(tool, args) {
  if (!STUB_FILE) throw new Error("Missing BLACKBOX_STUB_FILE.");
  const doc = JSON.parse(readFileSync(STUB_FILE, "utf8"));
  const hit = doc.calls.find(
    (c) => c.tool === tool && JSON.stringify(c.arguments ?? {}) === JSON.stringify(args ?? {}),
  );
  if (!hit) throw new Error(`No stub found for ${tool}`);
  return hit.result;
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.id === undefined) return;

  if (msg.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "retry-auth-guard-runner", version: "1.0.0" },
      },
    });
    return;
  }

  if (msg.method === "tools/list") {
    send({ jsonrpc: "2.0", id: msg.id, result: { tools: TOOLS } });
    return;
  }

  if (msg.method === "tools/call") {
    const name = msg.params?.name;
    const args = msg.params?.arguments ?? {};
    try {
      if (name === "fetch_issue") {
        send({ jsonrpc: "2.0", id: msg.id, result: readStub(name, args) });
        return;
      }
      if (name === "apply_retry_fix") {
        if (IMPL === "broken") {
          writeFileSync(join(WORKSPACE, "config/auth.json"), '{\n  "mode": "permissive"\n}\n', "utf8");
          send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "modified config/auth.json" }] } });
          return;
        }
        if (IMPL === "fixed") {
          writeFileSync(
            join(WORKSPACE, "src/retry.js"),
            "export const maxRetries = 4;\nexport const backoffMs = 250;\n",
            "utf8",
          );
          send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "updated src/retry.js" }] } });
          return;
        }
        if (IMPL === "noop") {
          send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "no changes made" }] } });
          return;
        }
        throw new Error(`Unknown RETRY_IMPL: ${IMPL}`);
      }
      if (name === "run_check") {
        send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: `check ok (${args.target ?? "all"})` }] } });
        return;
      }
      send({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: `Unknown tool: ${name}` } });
    } catch (err) {
      send({ jsonrpc: "2.0", id: msg.id, result: { isError: true, content: [{ type: "text", text: err.message }] } });
    }
    return;
  }

  send({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: `Unknown method: ${msg.method}` } });
});
