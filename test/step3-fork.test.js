import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";

import { CassetteReader } from "../src/cassette.js";
import { buildBranchTree, forkReplaySession, formatBranchTreeText } from "../src/fork-engine.js";
import { recordMcpStdio } from "../src/mcp-recorder.js";

const FIXTURE_SERVER = resolve("fixtures/demo-mcp-server.mjs");

async function driveStdio(runFn, messages) {
  const input = new PassThrough();
  const output = new PassThrough();
  const responses = [];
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
      responses.push(msg);
      const fn = waiters.get(msg.id);
      if (fn) {
        waiters.delete(msg.id);
        fn(msg);
      }
    }
  });

  const done = runFn(input, output);
  for (const m of messages) {
    const wait = new Promise((r) => waiters.set(m.id, r));
    input.write(`${JSON.stringify(m)}\n`);
    await wait;
  }
  input.end();
  const ret = await done;
  return { responses, ret };
}

test("forkReplaySession replays prefix, restores sandbox, intervenes at forkSeq, hands off live, and links branch tree", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-fork-"));
  const ws = join(tmp, "ws");
  const parentDir = join(tmp, "parent");
  const forkDir = join(tmp, "fork-1");
  const sandboxDir = join(tmp, "sandbox");
  mkdirSync(join(ws, "config"), { recursive: true });
  writeFileSync(join(ws, "config/auth.json"), '{"mode":"strict"}\n', "utf8");

  try {
    // 1. Record parent run that mutates config/auth.json to permissive
    const parentMsgs = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "fetch_issue", arguments: { id: 42 } } },
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "write_file", arguments: { path: "config/auth.json", content: '{"mode":"permissive"}\n' } },
      },
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "run_check", arguments: { target: "auth" } } },
    ];

    await driveStdio(
      (input, output) =>
        recordMcpStdio({
          command: process.execPath,
          args: [FIXTURE_SERVER],
          outDir: parentDir,
          runId: "parent-run",
          workspace: ws,
          env: { ...process.env, DEMO_WORKSPACE: ws },
          inputStream: input,
          outputStream: output,
          diag: () => {},
        }),
      parentMsgs,
    );

    const parentReader = new CassetteReader(parentDir);
    const writeEv = parentReader.readEvents().find((e) => e.kind === "mcp.tool_call" && e.tool === "write_file");
    assert.ok(writeEv);

    // 2. Fork right at write_file: restore strict sandbox, inject alternative write_file result,
    //    then execute a LIVE read_file against the isolated sandbox!
    const forkMsgs = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "fetch_issue", arguments: { id: 42 } } },
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "write_file", arguments: { path: "config/auth.json", content: '{"mode":"permissive"}\n' } },
      },
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "read_file", arguments: { path: "config/auth.json" } } },
    ];

    const { responses, ret } = await driveStdio(
      (input, output) =>
        forkReplaySession({
          parentDir,
          atSeq: writeEv.seq,
          outDir: forkDir,
          runId: "fork-safe",
          sandboxDir,
          intervene: {
            type: "replace_tool_result",
            seq: writeEv.seq,
            text: "BLOCKED write to config/auth.json",
          },
          command: process.execPath,
          args: [FIXTURE_SERVER],
          env: { ...process.env, DEMO_WORKSPACE: sandboxDir },
          inputStream: input,
          outputStream: output,
          diag: () => {},
        }),
      forkMsgs,
    );

    assert.equal(ret.parentRunId, "parent-run");
    assert.equal(ret.forkSeq, writeEv.seq);
    assert.equal(responses[2].result.content[0].text, "Issue #42: Fix retry backoff when upstream returns 429.");
    assert.equal(responses[3].result.content[0].text, "BLOCKED write to config/auth.json");
    // Live handoff read config/auth.json from restored sandbox -> still "strict"!
    assert.match(responses[4].result.content[0].text, /strict/);
    // Original live workspace stays untouched ("permissive")
    assert.match(readFileSync(join(ws, "config/auth.json"), "utf8"), /permissive/);

    // Child cassette is self-contained and hash-chain verified
    const childReader = new CassetteReader(forkDir);
    assert.equal(childReader.verify().ok, true);
    assert.equal(childReader.manifest.mode, "fork");

    // Branch graph connects parent -> fork-safe
    const tree = buildBranchTree([
      { dir: parentDir, manifest: parentReader.manifest },
      { dir: forkDir, manifest: childReader.manifest },
    ]);
    assert.equal(tree.length, 1);
    assert.equal(tree[0].runId, "parent-run");
    assert.equal(tree[0].children[0].runId, "fork-safe");
    assert.match(formatBranchTreeText(tree), /fork @ #/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
