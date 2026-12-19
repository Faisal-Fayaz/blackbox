import assert from "node:assert/strict";
import http from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";

import { CassetteReader } from "../src/cassette.js";
import { recordHookEvent } from "../src/hook-recorder.js";
import { runCounterfactualReplay } from "../src/replay-engine.js";
import { formatInspectText, renderHtmlReport } from "../src/report.js";
import { recordCombinedSession } from "../src/session-recorder.js";

const FIXTURE_SERVER = resolve("fixtures/demo-mcp-server.mjs");

test("recordCombinedSession correlates LLM tool calls and MCP calls on one tape", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-combined-"));
  const ws = join(tmp, "ws");
  const casDir = join(tmp, "session");
  mkdirSync(ws, { recursive: true });
  writeFileSync(join(ws, "note.txt"), "hello\n", "utf8");

  const mockLlm = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          id: "chatcmpl-1",
          model: "gpt-4o-mini",
          choices: [
            {
              index: 0,
              message: {
                role: "assistant",
                content: null,
                tool_calls: [
                  {
                    id: "call_fetch_42",
                    type: "function",
                    function: { name: "fetch_issue", arguments: JSON.stringify({ id: 42 }) },
                  },
                ],
              },
              finish_reason: "tool_calls",
            },
          ],
          usage: { prompt_tokens: 12, completion_tokens: 6 },
        }),
      );
    });
  });

  await new Promise((r) => mockLlm.listen(0, "127.0.0.1", r));
  const llmTarget = `http://127.0.0.1:${mockLlm.address().port}`;

  try {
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
        const fn = waiters.get(msg.id);
        if (fn) {
          waiters.delete(msg.id);
          fn(msg);
        }
      }
    });

    let proxyUrl = null;
    const urlFile = join(tmp, "llm.url");
    const sessionPromise = recordCombinedSession({
      llmTarget,
      llmUrlFile: urlFile,
      command: process.execPath,
      args: [FIXTURE_SERVER],
      outDir: casDir,
      workspace: ws,
      env: { ...process.env, DEMO_WORKSPACE: ws },
      inputStream: input,
      outputStream: output,
      diag: () => {},
      onReady({ llmUrl }) {
        proxyUrl = llmUrl;
      },
    });

    const sendMcp = async (msg) => {
      const wait = new Promise((r) => waiters.set(msg.id, r));
      input.write(`${JSON.stringify(msg)}\n`);
      return wait;
    };

    await sendMcp({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await sendMcp({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    assert.ok(proxyUrl);
    assert.equal(readFileSync(urlFile, "utf8").trim(), proxyUrl);

    // Issue LLM call that asks for fetch_issue(42)
    const llmRes = await fetch(`${proxyUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "check #42" }] }),
    });
    assert.equal(llmRes.status, 200);
    await llmRes.json();

    // First MCP call matches exact LLM tool_call id + args
    await sendMcp({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "fetch_issue", arguments: { id: 42 } } });
    // Second MCP call falls back to latest_turn correlation
    await sendMcp({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "run_check", arguments: { target: "all" } } });

    input.end();
    const res = await sessionPromise;
    assert.equal(res.exitCode, 0);

    const reader = new CassetteReader(casDir);
    assert.equal(reader.verify().ok, true);
    assert.equal(reader.manifest.mode, "combined");

    const events = reader.readEvents();
    const llmEv = events.find((e) => e.kind === "llm.call");
    const fetchEv = events.find((e) => e.kind === "mcp.tool_call" && e.tool === "fetch_issue");
    const checkEv = events.find((e) => e.kind === "mcp.tool_call" && e.tool === "run_check");
    assert.ok(llmEv && fetchEv && checkEv);
    assert.equal(fetchEv.causedByLlmSeq, llmEv.seq);
    assert.equal(fetchEv.causedByToolCallId, "call_fetch_42");
    assert.equal(fetchEv.correlationMatch, "exact_tool_call");
    assert.equal(checkEv.causedByLlmSeq, llmEv.seq);
    assert.equal(checkEv.correlationMatch, "latest_turn");

    const inspectText = formatInspectText(reader);
    assert.match(inspectText, new RegExp(`← llm#${llmEv.seq}`));

    const replay = runCounterfactualReplay(reader, {
      type: "swap_llm_response",
      callIndex: 0,
      text: "Refused to call tools.",
    });
    assert.equal(replay.diverged, true);
    assert.equal(replay.firstDivergence.seq, llmEv.seq);
    assert.equal(replay.blastRadius.cascadedStale, 2);

    const html = renderHtmlReport(reader, replay);
    assert.match(html, /caused by/);
    assert.match(html, /call_fetch_42/);
  } finally {
    await new Promise((r) => mockLlm.close(r));
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("recordHookEvent appends across invocations onto one session cassette and rejects tampered tape", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-hook-append-"));
  try {
    const outDir = join(tmp, "sess-1");
    const r1 = recordHookEvent({
      agent: "claude-code",
      outDir,
      sessionId: "sess-1",
      append: true,
      payload: { hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { path: "a.js" } },
    });
    const r2 = recordHookEvent({
      agent: "claude-code",
      outDir,
      sessionId: "sess-1",
      append: true,
      payload: { hook_event_name: "PostToolUse", tool_name: "Read", tool_input: { path: "a.js" } },
    });
    const r3 = recordHookEvent({
      agent: "claude-code",
      outDir,
      sessionId: "sess-1",
      append: true,
      payload: { hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "npm test" } },
    });

    assert.equal(r1.appended, false);
    assert.equal(r2.appended, true);
    assert.equal(r3.appended, true);
    assert.equal(r1.seq, 1);
    assert.equal(r2.seq, 2);
    assert.equal(r3.seq, 3);

    const reader = new CassetteReader(outDir);
    assert.equal(reader.verify().ok, true);
    const events = reader.readEvents();
    assert.equal(events.filter((e) => e.kind === "session.start").length, 1);
    assert.equal(events.filter((e) => e.kind === "hook.event").length, 3);

    // Tamper with tape.jsonl — subsequent append must refuse.
    const tapePath = join(outDir, "tape.jsonl");
    writeFileSync(tapePath, readFileSync(tapePath, "utf8").replace("a.js", "b.js"), "utf8");
    assert.throws(() =>
      recordHookEvent({
        agent: "claude-code",
        outDir,
        sessionId: "sess-1",
        append: true,
        payload: { hook_event_name: "Stop" },
      }),
      /tampered cassette/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
