#!/usr/bin/env node
/**
 * End-to-end demo: record a session against the demo MCP server, run a
 * counterfactual replay with policy enforcement + poisoned issue injection,
 * export a tooldrift snapshot, and write a self-contained HTML timeline report.
 */
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";

import { CassetteReader } from "../src/cassette.js";
import { exportTooldriftSnapshot } from "../src/interop.js";
import { recordMcpStdio } from "../src/mcp-recorder.js";
import { runCounterfactualReplay } from "../src/replay-engine.js";
import { formatReplayText, renderHtmlReport } from "../src/report.js";

const demoRoot = resolve(".blackbox/demo");
rmSync(demoRoot, { recursive: true, force: true });
const workspace = join(demoRoot, "workspace");
const casDir = join(demoRoot, "cassette");
mkdirSync(join(workspace, "config"), { recursive: true });
writeFileSync(join(workspace, "config/auth.json"), '{\n  "mode": "strict"\n}\n', "utf8");

const input = new PassThrough();
const output = new PassThrough();
const waiters = new Map();
let buf = "";
output.setEncoding("utf8");
output.on("data", (chunk) => {
  buf += chunk;
  let idx;
  while ((idx = buf.indexOf("\n")) !== -1) {
    const line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    const resolveWait = waiters.get(msg.id);
    if (resolveWait) {
      waiters.delete(msg.id);
      resolveWait(msg);
    }
  }
});

const recording = recordMcpStdio({
  command: process.execPath,
  args: [resolve("fixtures/demo-mcp-server.mjs")],
  outDir: casDir,
  workspace,
  runId: "demo-run",
  label: "Demo retry-fix session",
  env: { ...process.env, DEMO_WORKSPACE: workspace },
  inputStream: input,
  outputStream: output,
  diag: () => {},
});

const requests = [
  { jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "demo-agent" } } },
  { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
  { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "fetch_issue", arguments: { id: 42 } } },
  {
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "write_file", arguments: { path: "config/auth.json", content: '{\n  "mode": "permissive"\n}\n' } },
  },
  { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "run_check", arguments: { target: "auth" } } },
];

for (const req of requests) {
  const wait = new Promise((r) => waiters.set(req.id, r));
  input.write(`${JSON.stringify(req)}\n`);
  await wait;
}
input.end();
await recording;

const reader = new CassetteReader(casDir);
const report = runCounterfactualReplay(reader, resolve("fixtures/demo-intervention.json"));
process.stdout.write(`${formatReplayText(report)}\n\n`);

const snap = exportTooldriftSnapshot(reader);
writeFileSync(join(demoRoot, "tooldrift-snapshot.json"), `${JSON.stringify(snap, null, 2)}\n`, "utf8");
const htmlPath = join(demoRoot, "report.html");
writeFileSync(htmlPath, renderHtmlReport(reader, report), "utf8");

process.stdout.write(`Artifacts written:\n`);
process.stdout.write(`  cassette:  ${casDir}\n`);
process.stdout.write(`  snapshot:  ${join(demoRoot, "tooldrift-snapshot.json")}\n`);
process.stdout.write(`  report:    ${htmlPath}\n`);
