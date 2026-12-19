import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CassetteReader } from "../src/cassette.js";
import { startLlmRecorder } from "../src/llm-recorder.js";
import { startReplayLlmServer } from "../src/replay-servers.js";

const OPENAI_SSE = [
  `data: {"id":"c1","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello "}}]}`,
  ``,
  `data: {"id":"c1","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"world"}}]}`,
  ``,
  `data: {"id":"c1","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"tc1","function":{"name":"read_file","arguments":"{\\"path\\":"}}]}}]}`,
  ``,
  `data: {"id":"c1","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\"a.js\\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":8}}`,
  ``,
  `data: [DONE]`,
  ``,
].join("\n");

test("record-llm proxies JSON + SSE, redacts auth headers, and replays byte-faithfully offline", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-llm-"));
  const casDir = join(tmp, "llm-cas");
  const mockServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (body.stream) {
        res.writeHead(200, { "content-type": "text/event-stream; charset=utf-8" });
        res.end(OPENAI_SSE);
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          id: "r1",
          model: "claude-test",
          content: [{ type: "text", text: "ok" }],
          usage: { input_tokens: 5, output_tokens: 2 },
        }),
      );
    });
  });

  await new Promise((r) => mockServer.listen(0, "127.0.0.1", r));
  const mockPort = mockServer.address().port;

  let recorder;
  let replay;
  try {
    recorder = await startLlmRecorder({
      target: `http://127.0.0.1:${mockPort}`,
      outDir: casDir,
      diag: () => {},
    });

    const apiKey = "sk-ant-api03-secretsecretsecretsecret";
    const r1 = await fetch(`${recorder.url}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": apiKey },
      body: JSON.stringify({ model: "claude-test", messages: [{ role: "user", content: "hi" }] }),
    });
    assert.equal(r1.status, 200);
    const j1 = await r1.json();
    assert.equal(j1.content[0].text, "ok");

    const bearer = "sk-proj-supersecretkeyvalue1234567890";
    const r2 = await fetch(`${recorder.url}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${bearer}` },
      body: JSON.stringify({
        model: "gpt-4o-mini",
        stream: true,
        messages: [{ role: "user", content: "read a.js" }],
      }),
    });
    assert.equal(r2.status, 200);
    const sseOut = await r2.text();
    assert.equal(sseOut, OPENAI_SSE);

    await recorder.close();

    // Ensure raw secrets never hit disk in tape or blobs.
    const reader = new CassetteReader(casDir);
    assert.equal(reader.verify().ok, true);
    const events = reader.readEvents().filter((e) => e.kind === "llm.call");
    assert.equal(events.length, 2);

    const p1 = reader.resolvePayload(events[0]);
    assert.ok(!JSON.stringify(p1).includes(apiKey));
    assert.ok(p1.requestHeaders["x-api-key"].startsWith("<REDACTED:"));

    const p2 = reader.resolvePayload(events[1]);
    assert.ok(!JSON.stringify(p2).includes(bearer));
    assert.equal(p2.response.assembled.text, "Hello world");
    assert.deepEqual(p2.response.assembled.toolCalls, [
      { id: "tc1", name: "read_file", arguments: { path: "a.js" } },
    ]);

    // Replay offline via replay-llm
    replay = await startReplayLlmServer(reader, { mode: "fifo" });
    const rr1 = await fetch(`${replay.url}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    assert.deepEqual(await rr1.json(), j1);

    const rr2 = await fetch(`${replay.url}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    assert.equal(await rr2.text(), OPENAI_SSE);
    assert.equal(replay.getServedCount(), 2);

    // Exhausted replay returns 404
    const rr3 = await fetch(`${replay.url}/v1/messages`, { method: "POST", body: "{}" });
    assert.equal(rr3.status, 404);
  } finally {
    if (replay) await replay.close();
    await new Promise((r) => mockServer.close(r));
    rmSync(tmp, { recursive: true, force: true });
  }
});
