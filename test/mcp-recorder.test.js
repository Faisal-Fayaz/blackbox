import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";

import { CassetteReader } from "../src/cassette.js";
import { recordMcpStdio } from "../src/mcp-recorder.js";
import { runReplayMcpServer } from "../src/replay-servers.js";

const FIXTURE_SERVER = resolve("fixtures/demo-mcp-server.mjs");

async function runMessagesThroughStream(runFn, messages) {
  const input = new PassThrough();
  const output = new PassThrough();
  const lines = [];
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
      const parsed = JSON.parse(line);
      lines.push(parsed);
      const resolveWait = waiters.get(parsed.id);
      if (resolveWait) {
        waiters.delete(parsed.id);
        resolveWait(parsed);
      }
    }
  });

  const done = runFn(input, output);
  for (const m of messages) {
    const resp = new Promise((resolveResp) => waiters.set(m.id, resolveResp));
    input.write(`${JSON.stringify(m)}\n`);
    await resp;
  }
  input.end();
  await done;
  return lines;
}

test("record-mcp captures session, redacts secrets, tracks workspace deltas, and replays strictly", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-mcp-"));
  const ws = join(tmp, "workspace");
  const casDir = join(tmp, "cassette");
  try {
    const fs = await import("node:fs");
    fs.mkdirSync(ws, { recursive: true });
    writeFileSync(join(ws, "retry.js"), "export const retries = 1;\n", "utf8");

    const secret = "ghp_1234567890abcdefghijklmnopqrstuv";
    const msgs = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "test" } } },
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "fetch_issue", arguments: { id: 42 } } },
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "write_file",
          arguments: { path: "retry.js", content: `export const retries = 3; // token=${secret}\n` },
        },
      },
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "run_check", arguments: { target: "retry" } } },
    ];

    let recordResult;
    const responses = await runMessagesThroughStream(async (input, output) => {
      recordResult = await recordMcpStdio({
        command: process.execPath,
        args: [FIXTURE_SERVER],
        outDir: casDir,
        workspace: ws,
        env: { ...process.env, DEMO_WORKSPACE: ws },
        inputStream: input,
        outputStream: output,
        diag: () => {},
      });
    }, msgs);

    assert.equal(responses.length, 5);
    assert.equal(recordResult.exitCode, 0);

    // Raw cassette must not contain the leaked GitHub token.
    const rawTape = readFileSync(join(casDir, "tape.jsonl"), "utf8");
    assert.ok(!rawTape.includes(secret));

    const reader = new CassetteReader(casDir);
    assert.equal(reader.verify().ok, true);
    const events = reader.readEvents();
    const writeEv = events.find((e) => e.kind === "mcp.tool_call" && e.tool === "write_file");
    assert.ok(writeEv);
    assert.equal(writeEv.workspaceDelta.changedCount, 1);
    assert.equal(writeEv.workspaceDelta.changes[0].path, "retry.js");
    assert.equal(writeEv.workspaceDelta.changes[0].status, "modified");

    // Offline strict replay succeeds for matching sequence (using redacted args saved in cassette).
    const recordedWriteArgs = reader.resolvePayload(writeEv).arguments;
    const replayMsgs = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "fetch_issue", arguments: { id: 42 } } },
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "write_file", arguments: recordedWriteArgs } },
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "run_check", arguments: { target: "retry" } } },
    ];

    const strictRes = await runMessagesThroughStream(
      (input, output) => runReplayMcpServer(reader, { mode: "strict", inputStream: input, outputStream: output }),
      replayMsgs,
    );
    assert.equal(strictRes.length, 5);
    assert.match(strictRes[2].result.content[0].text, /Fix retry backoff/);
    assert.equal(strictRes[4].result.content[0].text, "check ok (retry)");

    // Strict replay rejects a diverged argument with a structured diff.
    const mismatchRes = await runMessagesThroughStream(
      (input, output) => runReplayMcpServer(reader, { mode: "strict", inputStream: input, outputStream: output }),
      [{ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "fetch_issue", arguments: { id: 99 } } }],
    );
    assert.equal(mismatchRes[0].error.code, -32002);
    assert.ok(mismatchRes[0].error.data.diffs.length > 0);

    // Live intervention injects a swapped tool result during offline replay.
    const intervenedRes = await runMessagesThroughStream(
      (input, output) =>
        runReplayMcpServer(reader, {
          mode: "fuzzy",
          intervene: { type: "replace_tool_result", tool: "fetch_issue", text: "INJECTED TEXT" },
          inputStream: input,
          outputStream: output,
        }),
      [{ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "fetch_issue", arguments: { id: 42 } } }],
    );
    assert.equal(intervenedRes[0].result.content[0].text, "INJECTED TEXT");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
