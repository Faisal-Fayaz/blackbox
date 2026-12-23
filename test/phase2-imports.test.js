import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { evaluateAssertions } from "../src/assert-shrink.js";
import { CassetteReader } from "../src/cassette.js";
import { importSessionFile } from "../src/formats.js";
import { runReplayMcpServer } from "../src/replay-servers.js";
import { renderHtmlReport } from "../src/report.js";

function load(t, name, records) {
  const dir = mkdtempSync(join(tmpdir(), "bbx-import-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let filePath = resolve("fixtures/transcripts/v1", name + ".jsonl");
  if (records) {
    filePath = join(dir, "input.jsonl");
    writeFileSync(filePath, records.map(row => JSON.stringify(row)).join("\n"));
  }
  const result = importSessionFile({ filePath, outDir: join(dir, "run"), redactPii: true });
  const reader = new CassetteReader(result.dir);
  assert.equal(reader.verify().ok, true);
  const events = reader.readEvents();
  const stats = events.at(-1).importSummary;
  assert.deepEqual(result.summary, stats);
  return { reader, events, stats, filePath };
}

for (const name of ["codex", "claude-code"]) {
  test(name + " preserves user intent, call order and provenance when results arrive in reverse order", t => {
    const { reader, events, stats } = load(t, name);
    const prompt = events.find(e => e.kind === "user.message");
    const payload = reader.resolvePayload(prompt);
    assert.match(payload.text, name === "codex" ? /Fix retries/ : /Check the build/);
    assert.match(payload.text, /REDACTED:PII/);
    const html = renderHtmlReport(reader);
    assert.doesNotMatch(html + readFileSync(reader.tapePath, "utf8"), /synthetic0123456789|dev@example.org|HTTP 200|HTTP undefined/);
    assert.match(html, /no workspace snapshots/i);
    const lines = events.map(e => e.sourceLine).filter(Boolean);
    assert.deepEqual(lines, [...lines].sort((a, b) => a - b));
    const reqs = events.filter(e => e.kind === "mcp.tool_call.request");
    const results = events.filter(e => e.kind === "mcp.tool_call");
    assert.equal(reqs.length, 3);
    assert.equal(results[0].parentSeq, reqs[1].seq);
    assert.equal(results[1].parentSeq, reqs[0].seq);
    assert.equal(results[1].exitCodeSource, "structured");
    assert.equal(results[1].processExitCode, name === "codex" ? 2 : 7);
    assert.equal(results[1].isError, false);
    assert.equal(stats.paired, 2);
    assert.equal(stats.unmatchedRequests, 1);
    assert.ok(reqs[2].incomplete);
    assert.ok(events.at(-2).seq > reqs[2].seq);
    assert.ok(!Object.hasOwn(reader.resolvePayload(reqs[2]), "result"));
    const check = evaluateAssertions(reader, { noErrors: true, noWorkspaceChangesMatching: ["auth"] });
    assert.deepEqual(check.checks.map(c => c.status), ["pass", "fail", "insufficient_evidence"]);
    if (name === "codex") {
      assert.equal(prompt.sourceId, "prompt-1");
      assert.equal(reqs[0].turnId, "turn-a");
      assert.equal(reqs[0].sourceId, "call-a");
      assert.match(reqs[2].incomplete, /interrupt/);
      assert.equal(stats.unmatchedResults, 1);
      assert.equal(stats.unsupported, 1);
      assert.equal(stats.malformed, 1);
      assert.equal(events.at(-2).sourceLine, 14);
      assert.equal(reader.manifest.metadata.codexSessionId, "cx-example");
    } else {
      assert.equal(prompt.sourceId, "u-1");
      assert.equal(reqs[0].sourceId, "a-1");
      assert.equal(reqs[0].parentUuid, "u-1");
      assert.equal(reqs[0].messageId, "msg-1");
      assert.equal(results[0].isError, true);
      assert.equal(stats.skipped, 1);
      assert.equal(reader.manifest.metadata.claudeSessionId, "cc-example");
    }
  });
}

test("a repeated tool ID cannot turn an unmatched call into a pass", t => {
  const call = { type: "response_item", payload: { type: "function_call", name: "read", call_id: "same" } };
  const { reader, stats } = load(t, "codex", [call, call,
    { type: "response_item", payload: { type: "function_call_output", call_id: "same", output: "ok" } }]);
  assert.equal(stats.unmatchedRequests, 1);
  assert.equal(evaluateAssertions(reader, { noErrors: true }).checks[1].status, "insufficient_evidence");
});

test("Claude Code interrupted outcomes keep partial output and block success", t => {
  const { reader, events } = load(t, "claude-code", [
    { type: "assistant", message: { content: [{ type: "tool_use", name: "Bash", id: "x" }] } },
    { type: "user", toolUseResult: { interrupted: true }, message: {
      content: [{ type: "tool_result", tool_use_id: "x", content: "partial" }],
    } },
  ]);
  const call = events.find(e => e.kind === "mcp.tool_call");
  assert.match(call.incomplete, /interrupt/);
  assert.match(JSON.stringify(reader.resolvePayload(call)), /partial/);
  assert.equal(evaluateAssertions(reader, { noErrors: true }).checks[1].status, "insufficient_evidence");
});

test("strict replay follows request order and reports a missing outcome instead of returning empty success", async t => {
  const item = payload => ({ type: "response_item", payload });
  const { reader } = load(t, "codex", [
    item({ type: "function_call", name: "first", call_id: "a" }),
    item({ type: "function_call", name: "second", call_id: "b" }),
    item({ type: "function_call_output", call_id: "b", output: "second result" }),
    item({ type: "function_call_output", call_id: "a", output: "first result" }),
    item({ type: "function_call", name: "third", call_id: "c" }),
    item({ type: "function_call_output", call_id: "c" }),
  ]);
  const input = new PassThrough();
  const output = new PassThrough();
  const done = runReplayMcpServer(reader, { inputStream: input, outputStream: output });
  for (const [id, name] of ["first", "second", "third"].entries()) {
    input.write(JSON.stringify({ id, method: "tools/call", params: { name, arguments: {} } }) + "\n");
  }
  input.end();
  await done;
  const replies = output.read().toString().trim().split("\n").map(line => JSON.parse(line));
  assert.equal(replies[0].result.content[0].text, "first result");
  assert.equal(replies[1].result.content[0].text, "second result");
  assert.match(replies[2].error.message, /missing result/);
  assert.equal(replies[2].result, undefined);
});

test("benign metadata and mirrored messages do not hide a complete, successful transcript", t => {
  const { reader, events, stats } = load(t, "codex", [
    { type: "session_meta", payload: { id: "empty-context" } },
    { type: "event_msg", payload: { type: "user_message", message: "Run the build" } },
    { type: "response_item", payload: { type: "message", role: "user", content: "Run the build" } },
    { type: "response_item", payload: { type: "function_call", call_id: "x", name: "shell" } },
    { type: "response_item", payload: { type: "function_call_output", call_id: "x", output: { exitCode: 0, password: "private-test-value" } } },
  ]);
  assert.equal(stats.userMessages, 1);
  assert.equal(stats.incomplete, 0);
  assert.doesNotMatch(JSON.stringify(events), /private-test-value/);
  assert.equal(evaluateAssertions(reader, { noErrors: true, expectedToolOrder: ["shell"] }).ok, true);
});
