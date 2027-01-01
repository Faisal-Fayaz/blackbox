import assert from "node:assert/strict";
import http from "node:http";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CassetteReader } from "../src/cassette.js";
import { generateHookConfig, wrapMcpConfig } from "../src/config-wrap.js";
import { runWithRecording } from "../src/launcher.js";
import { startMcpHttpRecorder } from "../src/mcp-http-recorder.js";

test("wrapMcpConfig wraps idempotently, skips remote servers, and unwraps cleanly", () => {
  const orig = {
    mcpServers: {
      fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "."], env: { FOO: "1" } },
      remote: { url: "https://mcp.example.com/mcp" },
    },
  };

  const w1 = wrapMcpConfig(orig, { workspace: "/repo", outRoot: ".blackbox/runs" });
  assert.equal(w1.changes[0].action, "wrapped");
  assert.equal(w1.config.mcpServers.fs.args[1], "record-mcp");
  assert.deepEqual(w1.config.mcpServers.fs.env, { FOO: "1" });
  assert.equal(w1.config.mcpServers.remote.url, "https://mcp.example.com/mcp");

  // Second wrap is a no-op
  const w2 = wrapMcpConfig(w1.config, { workspace: "/repo", outRoot: ".blackbox/runs" });
  assert.equal(w2.changes[0].action, "skipped_already_wrapped");

  // Unwrap restores original command + args
  const u = wrapMcpConfig(w2.config, { unwrap: true });
  assert.equal(u.changes[0].action, "unwrapped");
  assert.deepEqual(u.config.mcpServers.fs, orig.mcpServers.fs);

  // Hook config generator supports all three dialects
  for (const agent of ["claude-code", "cursor", "codex"]) {
    const h = generateHookConfig(agent);
    assert.equal(h.format, agent);
    assert.ok(h.pathHint);
  }
});

test("startMcpHttpRecorder proxies JSON and SSE Streamable HTTP MCP traffic", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-mcphttp-"));
  const casDir = join(tmp, "cas");
  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const msg = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (msg.method === "initialize") {
        res.writeHead(200, { "content-type": "application/json", "mcp-session-id": "sess-99" });
        res.end(JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id,
          result: { protocolVersion: "2025-03-26", serverInfo: { name: "http-demo", version: "1.0.0" } },
        }));
        return;
      }
      if (msg.method === "tools/list") {
        res.writeHead(200, { "content-type": "application/json", "mcp-session-id": "sess-99" });
        res.end(JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id,
          result: { tools: [{ name: "ping", description: "Ping", inputSchema: { type: "object" } }] },
        }));
        return;
      }
      // Return SSE stream for tools/call
      res.writeHead(200, { "content-type": "text/event-stream", "mcp-session-id": "sess-99" });
      res.end(
        `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "pong" }] } })}\n\n`,
      );
    });
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const proxy = await startMcpHttpRecorder({
    target: `http://127.0.0.1:${upstream.address().port}`,
    outDir: casDir,
    diag: () => {},
  });

  try {
    await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": "sess-99" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    const r3 = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": "sess-99" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "ping", arguments: {} } }),
    });
    assert.match(await r3.text(), /pong/);
    await proxy.close();

    const reader = new CassetteReader(casDir);
    assert.equal(reader.verify().ok, true);
    const call = reader.readEvents().find((e) => e.kind === "mcp.tool_call");
    const toolsList = reader.readEvents().find((e) => e.kind === "mcp.tools_list");
    assert.equal(call.tool, "ping");
    assert.match(call.sessionId, /^<REDACTED:[0-9a-f]{8}>$/);
    assert.equal(call.sessionId, toolsList.sessionId);
    assert.equal(call.transport, "streamable-http");
    assert.equal(reader.resolvePayload(call).result.content[0].text, "pong");
  } finally {
    await new Promise((r) => upstream.close(r));
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("runWithRecording injects proxy env vars and captures LLM traffic + exit code", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-run-"));
  const ws = join(tmp, "ws");
  const casDir = join(tmp, "cas");
  mkdirSync(ws, { recursive: true });
  writeFileSync(join(ws, "a.txt"), "before\n", "utf8");

  const mockLlm = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ id: "r1", model: "test-model", choices: [{ message: { content: "hi" } }] }));
  });
  await new Promise((r) => mockLlm.listen(0, "127.0.0.1", r));

  try {
    const script = [
      `import { writeFileSync } from "node:fs";`,
      `const r = await fetch(process.env.OPENAI_BASE_URL + "/chat/completions", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model: "test-model", messages: [] }) });`,
      `if (r.status !== 200) process.exit(5);`,
      `writeFileSync("a.txt", "after\\n");`,
    ].join(" ");

    const res = await runWithRecording({
      command: process.execPath,
      args: ["--input-type=module", "-e", script],
      llmTarget: `http://127.0.0.1:${mockLlm.address().port}`,
      workspace: ws,
      outDir: casDir,
      diag: () => {},
    });
    assert.equal(res.exitCode, 0);
    const reader = new CassetteReader(casDir);
    assert.equal(reader.verify().ok, true);
    assert.equal(reader.manifest.mode, "run");
    assert.equal(reader.readEvents().filter((e) => e.kind === "llm.call").length, 1);
    assert.equal(reader.readEvents().filter((e) => e.kind === "workspace.snapshot").length, 2);
  } finally {
    await new Promise((r) => mockLlm.close(r));
    rmSync(tmp, { recursive: true, force: true });
  }
});
