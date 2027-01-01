import { copyFileSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";

import { CassetteReader } from "./cassette.js";
import { exportTooldriftSnapshot } from "./interop.js";
import { recordMcpStdio } from "./mcp-recorder.js";
import { runCounterfactualReplay } from "./replay-engine.js";
import { renderHtmlReport } from "./report.js";

const fixture = name => fileURLToPath(new URL("../fixtures/" + name, import.meta.url));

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

// Send the next request only after the previous snapshot has been captured.
async function record(workspace, outDir) {
  const input = new PassThrough();
  const output = new PassThrough();
  const replies = createInterface({ input: output })[Symbol.asyncIterator]();
  const recording = recordMcpStdio({
    command: process.execPath,
    args: [fixture("demo-mcp-server.mjs")],
    outDir, workspace,
    runId: "demo-run",
    label: "Synthetic retry-fix session",
    env: { DEMO_WORKSPACE: workspace },
    inputStream: input,
    outputStream: output,
    diag: () => {},
  }).finally(() => output.end());
  try {
    for (const request of requests) {
      input.write(JSON.stringify(request) + "\n");
      const { done, value } = await replies.next();
      if (done) throw new Error("Demo server closed before replying.");
      const reply = JSON.parse(value);
      if (reply.id !== request.id || reply.error || reply.result?.isError) {
        throw new Error("Demo server failed on " + request.method);
      }
    }
  } finally {
    input.end();
    const result = await recording;
    if (result.exitCode !== 0) throw new Error("Demo server exited with code " + result.exitCode);
  }
}

export async function runDemo({ fixtureDir } = {}) {
  // Only the source fixture builder requests a fixed path. Never reuse one.
  const root = fixtureDir ? resolve(fixtureDir) : mkdtempSync(join(tmpdir(), "blackbox-demo-"));
  if (fixtureDir) mkdirSync(root, { mode: 0o700 });
  const workspace = join(root, "workspace");
  const cassette = join(root, "cassette");
  const policy = join(root, "policy.json");
  const report = join(root, "report.html");
  mkdirSync(join(workspace, "config"), { recursive: true });
  writeFileSync(join(workspace, "config/auth.json"), '{\n  "mode": "strict"\n}\n');
  copyFileSync(fixture("demo-policy.json"), policy);
  await record(workspace, cassette);

  const reader = new CassetteReader(cassette);
  const replay = runCounterfactualReplay(reader, { type: "swap_policy", policyPath: policy });
  const blocked = replay.timeline?.find(row => row.status === "blocked" && row.tool === "write_file");
  if (!replay.ok || !blocked) throw new Error("Could not verify the demo or reproduce the policy denial.");
  const change = reader.readEvents()[blocked.seq].workspaceDelta;
  const path = "config/auth.json";
  function modeAt(ref) {
    const file = reader.readBlobJson(ref).files[path];
    return JSON.parse(reader.readBlobText(file.ref)).mode;
  }
  const incident = "#" + blocked.seq + "  write_file changed " + path + " from " +
    modeAt(change.beforeRef) + " to " + modeAt(change.afterRef) + ".";
  const simulation = "Policy simulation · " + blocked.verdict.rule + " would block this write.";
  const html = renderHtmlReport(reader, replay, { demo: { incident, simulation } });
  writeFileSync(report, html, { mode: 0o600 });
  if (fixtureDir) {
    writeFileSync(join(root, "tooldrift-snapshot.json"), JSON.stringify(exportTooldriftSnapshot(reader), null, 2) + "\n");
  }
  return { root, report, cassette, policy, incident, simulation };
}
