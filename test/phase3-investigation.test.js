import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { CassetteReader, CassetteWriter } from "../src/cassette.js";
import { evaluateAssertions } from "../src/assert-shrink.js";
import { investigate } from "../src/investigation.js";
import { diffCassettes, runCounterfactualReplay } from "../src/replay-engine.js";
import { formatDiffMarkdown, formatDiffText, formatIncidentMarkdown, formatInspectText, renderHtmlReport } from "../src/report.js";

function record(t, build, mode = "mcp") {
  const dir = mkdtempSync(join(tmpdir(), "bbx-p3-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const writer = new CassetteWriter(dir, { mode });
  const call = (tool, args = {}, result = "ok", extra = {}) =>
    writer.append("mcp.tool_call", { tool, ...extra }, { payload: { arguments: args, result } });
  build(writer, call);
  writer.finalize();
  return new CassetteReader(dir);
}

test("one retry is one insertion and duplicate inputs are marked, with positional comparison available", t => {
  const build = retry => record(t, (_, call) => {
    call("read", { b: 1, a: 2 });
    if (retry) call("read", { a: 2, b: 1 });
    call("update");
    call("test");
  });
  const a = build(false), b = build(true);
  const diff = diffCassettes(a, b);
  assert.deepEqual(diff.steps.map(s => s.status), ["identical", "added", "identical", "identical"]);
  assert.equal(diff.summary.different, 1);
  assert.match(formatDiffMarkdown(diff), /ambiguous/);
  assert.match(formatDiffText(diff), /AMBIGUOUS/);
  assert.equal(diffCassettes(b, a).firstDivergence.status, "removed");
  const cli = args => spawnSync(process.execPath, ["bin/blackbox.js", "diff", a.dir, b.dir, ...args], { encoding: "utf8" });
  const positional = cli(["--align", "position", "--format", "json", "--fail-on-diff"]);
  assert.equal(positional.status, 3);
  assert.equal(JSON.parse(positional.stdout).summary.different, 3);
  assert.equal(cli(["--align", "wrong"]).status, 1);
  assert.equal(investigate(b).steps[1].retryOf, 0);
});

test("shared IDs and request order align parallel calls without trading results", t => {
  const build = reversed => record(t, (_, call) => {
    for (const id of reversed ? ["beta", "alpha"] : ["alpha", "beta"]) {
      call("read", {}, id, { causedByToolCallId: id });
    }
  });
  const result = diffCassettes(build(false), build(true));
  assert.equal(result.identical, true);
  assert.deepEqual(result.steps.map(s => [s.match, s.seqB, s.ambiguous]), [["id", 1, false], ["id", 0, false]]);
  const parallel = reversed => record(t, (w, call) => {
    for (const tool of ["a", "b"]) w.append("mcp.tool_call.request", { tool });
    for (const i of reversed ? [1, 0] : [0, 1]) call(["a", "b"][i], {}, i, { parentSeq: i });
  });
  assert.equal(diffCassettes(parallel(true), parallel(false)).identical, true);
});

test("missing results, changed models, process exits and file edits remain visible", t => {
  const build = changed => record(t, (w, call) => {
    w.append("llm.call", { model: changed ? "B" : "A" });
    w.append("mcp.tool_call.request", { tool: "read" }, { payload: { arguments: {} } });
    if (!changed) call("read", {}, "ok", { parentSeq: 1 });
    call("test", {}, "output", { processExitCode: changed ? 2 : 0 });
    call("write", {}, "ok", { workspaceDelta: { changedCount: 1,
      changes: [{ path: changed ? "config.json" : "file.json", status: "modified" }] } });
    call("done");
  });
  const diff = diffCassettes(build(false), build(true));
  assert.equal(diff.summary.different, 4);
  for (const key of ["model", "incomplete", "processExitCode", "fileChanges"]) {
    assert.ok(diff.steps.some(s => s.diffs?.some(d => d.path.startsWith("$." + key))));
  }
  assert.equal(diff.steps.at(-1).status, "identical");
});

test("the investigation agrees across text, CLI JSON, HTML, CI and Markdown on incomplete runs", t => {
  const reader = record(t, (w, call) => {
    w.append("user.message", {}, { payload: { text: "Build" } });
    call("build", {}, "failed", { processExitCode: 3, exitCodeSource: "inferred" });
    w.append("mcp.tool_call.request", { tool: "read" });
    w.append("session.end", { tracksIncompleteCalls: true });
  }, "codex-import");
  const model = investigate(reader);
  assert.equal(model.observations[0].basis, "inferred");
  assert.equal(model.observations[0].ruleId, "blackbox/error");
  assert.deepEqual(model.observations[0].seqs, [1]);
  assert.equal(model.focusSeq, 1);
  assert.ok(model.gaps.some(g => g.reason.includes("No workspace snapshots")));
  assert.equal(model.capabilities.completeWorkspace, false);
  assert.equal(model.steps[2].turn, 1);
  assert.equal(evaluateAssertions(reader, { noErrors: true }).investigation.summary, model.summary);
  for (const text of [formatIncidentMarkdown(reader), formatInspectText(reader)]) assert.ok(text.includes(model.summary));
  const data = JSON.parse(renderHtmlReport(reader).match(/const DATA = (.+);/)[1]);
  assert.deepEqual(data.investigation, model);
  for (const [cmd, format] of [["show", "json"], ["check", "json"], ["check", "sarif"]]) {
    const { stdout } = spawnSync(process.execPath, ["bin/blackbox.js", cmd, reader.dir, "--format", format]);
    const json = JSON.parse(stdout);
    assert.equal((json.investigation ?? json.runs[0].properties).summary, model.summary);
  }
});

test("snapshot-only changes generate a narrow working guard and simulations remain separate", t => {
  const make = (before, after) => record(t, (w, call) => {
    for (const phase of ["start", "end"]) {
      const file = w.putBytes(phase === "start" ? before : after);
      const { ref } = w.putJson({ files: { "a[0].txt": { ...file, ref: "sha256:" + file.hash, stored: true } } });
      w.append("workspace.snapshot", { phase, snapshotRef: ref });
      if (phase === "start") call("write");
    }
  });
  const reader = make("before", "after");
  const model = investigate(reader);
  assert.equal(model.focusSeq, 2);
  assert.equal(model.counts.edits, 1);
  assert.equal(evaluateAssertions(reader, model.suggestion.spec).ok, false);
  const other = make("before", "other");
  assert.equal(diffCassettes(reader, other).summary.different, 1);
  const replayReport = runCounterfactualReplay(reader, { type: "swap_policy", policy: { rules: [], defaultEffect: "deny" } });
  const withPolicy = investigate(reader, { replayReport });
  assert.equal(withPolicy.observations[0].basis, "simulated");
  assert.equal(withPolicy.focusSeq, 1);
  assert.equal(reader.verify().ok, true);
});
