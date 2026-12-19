import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";

import { CassetteReader, CassetteWriter, externalizeMediaBlocks } from "../src/cassette.js";
import { generateCompletions } from "../src/completions.js";
import { runDoctor } from "../src/doctor.js";
import { assembleSse } from "../src/llm-recorder.js";
import { runReplayMcpServer } from "../src/replay-servers.js";

test("assembleSse reassembles OpenAI Responses API text and function_call deltas", () => {
  const sse = [
    `data: {"type":"response.output_text.delta","delta":"Checking "}`,
    `data: {"type":"response.output_text.delta","delta":"file."}`,
    `data: {"type":"response.output_item.added","output_index":0,"item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"read_file","arguments":""}}`,
    `data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\\"path\\":\\""}`,
    `data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"a.js\\"}"}`,
    `data: {"type":"response.completed","response":{"model":"gpt-5-mini","status":"completed","usage":{"input_tokens":15,"output_tokens":9}}}`,
  ].join("\n");

  const assembled = assembleSse(sse, "openai");
  assert.equal(assembled.text, "Checking file.");
  assert.equal(assembled.model, "gpt-5-mini");
  assert.equal(assembled.finishReason, "completed");
  assert.deepEqual(assembled.usage, { input_tokens: 15, output_tokens: 9 });
  assert.deepEqual(assembled.toolCalls, [{ id: "call_1", name: "read_file", arguments: { path: "a.js" } }]);
});

test("externalizeMediaBlocks deduplicates large base64 images and replay-mcp rehydrates them identically", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-media-"));
  try {
    const casDir = join(tmp, "cas");
    const fakePng = Buffer.alloc(1500, 0xab);
    const b64 = fakePng.toString("base64");

    const w = new CassetteWriter(casDir, { runId: "media-test", mode: "mcp" });
    w.append("session.start", { transport: "mcp-stdio" });
    const ext = externalizeMediaBlocks({ content: [{ type: "image", mimeType: "image/png", data: b64 }] }, w);
    const ext2 = externalizeMediaBlocks({ content: [{ type: "image", mimeType: "image/png", data: b64 }] }, w);
    assert.equal(ext.content[0].dataRef, ext2.content[0].dataRef);
    assert.equal(ext.content[0].data, undefined);

    w.append("mcp.tool_call", { tool: "screenshot", isError: false }, { payload: { arguments: {}, result: ext } });
    w.append("session.end", { exitCode: 0 });
    w.finalize();
    assert.equal(w.manifest.blobs, 1);

    const tape = readFileSync(join(casDir, "tape.jsonl"), "utf8");
    assert.ok(!tape.includes(b64));

    const reader = new CassetteReader(casDir);
    assert.equal(reader.verify().ok, true);

    const input = new PassThrough();
    const output = new PassThrough();
    const replies = [];
    let buf = "";
    output.setEncoding("utf8");
    output.on("data", (c) => {
      buf += c;
      let idx;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (line) replies.push(JSON.parse(line));
      }
    });

    const done = runReplayMcpServer(reader, { mode: "strict", inputStream: input, outputStream: output });
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "screenshot", arguments: {} } })}\n`);
    input.end();
    await done;

    assert.equal(replies[0].result.content[0].data, b64);
    assert.equal(replies[0].result.content[0].dataRef, undefined);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("runDoctor and generateCompletions work across supported shells", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-doc-"));
  try {
    const res = runDoctor({ rootDir: tmp });
    assert.equal(res.ok, true);
    assert.ok(res.checks.some((c) => c.name === "node" && c.ok));

    for (const sh of ["bash", "zsh", "fish"]) {
      const script = generateCompletions(sh);
      assert.ok(script.includes("record-mcp-http"));
      assert.ok(script.includes("completions"));
    }
    assert.throws(() => generateCompletions("tcsh"), /Unsupported shell/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
