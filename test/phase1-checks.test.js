import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { evaluateAssertions } from "../src/assert-shrink.js";
import { CassetteReader, CassetteWriter } from "../src/cassette.js";
import { importSessionFile } from "../src/formats.js";
import { generateSigningKeypair, signCassette } from "../src/signing.js";

const bin = resolve("bin/blackbox.js");
const policy = resolve("fixtures/demo-policy.json");

function temp(t) {
  const dir = mkdtempSync(join(tmpdir(), "bbx-checks-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function json(dir, name, value) {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
}

function cli(status, ...args) {
  const r = spawnSync(process.execPath, [bin, ...args], { encoding: "utf8" });
  assert.equal(r.status, status, args.join(" ") + "\n" + r.stderr + r.stdout.slice(0, 900));
  return r;
}

function recording(dir) {
  const writer = new CassetteWriter(join(dir, "run"));
  writer.append("session.start");
  writer.append("mcp.tool_call", { tool: "write_file", isError: false },
    { payload: { arguments: { path: "config/auth.json" }, result: { ok: true } } });
  writer.append("session.end", { exitCode: 0 });
  writer.finalize();
  return writer.dir;
}

test("check composes policy and spec, in all output formats and either order", (t) => {
  const dir = temp(t);
  const run = recording(dir);
  const pass = json(dir, "pass.json", { noErrors: true });
  const fail = json(dir, "fail.json", { forbiddenTools: ["write_file"] });
  const allow = json(dir, "allow.json", { rules: [] });
  assert.match(cli(5, "check", run, "--policy", policy, "--spec", pass).stdout, /deny-config-write/);
  for (const [p, s, failures] of [[policy, pass, 1], [allow, fail, 1], [allow, pass, 0], [policy, fail, 2]]) {
    const args = ["check", run, "--spec", s, "--policy", p, "--format"];
    const code = failures ? 5 : 0;
    const result = JSON.parse(cli(code, ...args, "json").stdout);
    assert.equal(result.failed, failures);
    assert.equal(result.total, 4);
    assert.equal(result.checks.find((c) => c.name === "policy").status, p === policy ? "fail" : "pass");
    const sarif = JSON.parse(cli(code, ...args, "sarif").stdout);
    assert.equal(sarif.runs[0].results.length, failures);
    if (p === policy) assert.match(JSON.stringify(sarif), /deny-config-write/);
  }
  cli(5, "check", run, policy, "--spec", pass);
  cli(5, "check", "--cassette", run, pass, "--policy", policy);
  const relative = json(dir, "relative.json", { policyPath: "deny.json" });
  writeFileSync(join(dir, "deny.json"), readFileSync(policy));
  cli(5, "check", run, "--spec", relative);
  cli(5, "assert", run, "--spec", relative);
});

test("invalid, conflicting or repeated inputs never silently bypass a check", (t) => {
  const dir = temp(t);
  const run = recording(dir);
  const pass = json(dir, "spec.json", { noErrors: true });
  const conflict = json(dir, "both.json", { policy: { rules: [] }, policyPath: policy });
  const embedded = json(dir, "embedded.json", { policyCmd: "echo unavailable" });
  const recipe = json(dir, "recipe.json", { type: "swap_policy", policyCmd: "echo unavailable" });
  for (const args of [
    ["--policy"], ["--spec"], ["--policy="], ["--policy", pass], ["--spec", policy],
    ["--spec", pass, "--policy", join(dir, "absent")], ["--policy", policy, "--policy", policy],
    ["--spec", pass, "--spec", pass], [policy, "--policy", policy], [pass, "--spec", pass],
    ["--spec", conflict], ["--spec", embedded], ["--policy", policy, "--policy-cmd", "true"],
    ["--policy", json(dir, "invalid.json", { rules: [{ effect: "unknown" }] })],
    ["--spec", json(dir, "typo.json", { noErroors: true })], ["--format", "xml"], ["--polciy", policy],
    [recipe], [resolve("fixtures/demo-intervention.json"), "--spec", pass],
  ]) assert.ok(cli(1, "check", run, ...args).stderr);
  cli(1, "replay", run, "--intervene", recipe);
  cli(1, "verify", run, "--pubkey");
});

test("mandatory integrity fails closed for CLI, JSON, and SARIF even if spec opts out", (t) => {
  const dir = temp(t);
  const run = recording(dir);
  const spec = json(dir, "spec.json", { verifyIntegrity: false, noErrors: true });
  const tape = join(run, "tape.jsonl");
  writeFileSync(tape, readFileSync(tape, "utf8").replace("write_file", "other_tool"));
  for (const cmd of ["check", "assert"]) {
    const r = JSON.parse(cli(2, cmd, run, "--spec", spec, "--format", "json").stdout);
    assert.equal(r.checks[0].name, "integrity");
    assert.equal(r.checks[0].status, "fail");
    assert.equal(r.ok, false);
  }
  for (const cmd of ["check", "taint"]) {
    assert.match(cli(2, cmd, run, "--format", "sarif").stdout, /blackbox\/check\/integrity/);
  }
  for (const cmd of ["open", "report", "inspect", "show"]) cli(2, cmd, run);
  assert.equal(existsSync(join(run, "report.html")), false);
});

function importLog(dir, rows) {
  const filePath = join(dir, "sample.jsonl");
  writeFileSync(filePath, rows.map(r => typeof r === "string" ? r : JSON.stringify(r)).join("\n"));
  return new CassetteReader(importSessionFile({ filePath, outDir: join(dir, "import") }).dir);
}

const codex = (type, id, extra) => ({ type: "response_item", payload: { type, call_id: id, ...extra } });
const claudeCall = (id) => ({ type: "assistant", message: { content: [{ type: "tool_use", name: "Bash", id, input: {} }] } });
const claudeResult = (id, extra) => ({ type: "user", message: { content: [{ type: "tool_result", tool_use_id: id, ...extra }] } });

test("Codex process failures, pending calls, and absent workspace evidence remain visible", (t) => {
  const dir = temp(t);
  const reader = importLog(dir, [
    codex("function_call", "c1", { name: "exec_command", arguments: "{}" }),
    codex("function_call_output", "c1", { output: "Process exited with code 1\nOutput:\n2 tests failed" }),
    codex("function_call", "c2", { name: "read_file", arguments: "{}" }),
  ]);
  const call = reader.readEvents().find(e => e.kind === "mcp.tool_call");
  assert.equal(call.processExitCode, 1);
  assert.equal(call.exitCodeSource, "inferred");
  assert.equal(call.isError, false);
  const spec = json(dir, "guard.json", { noErrors: true, noWorkspaceChangesMatching: ["^config/"] });
  const result = JSON.parse(cli(5, "assert", reader.dir, "--spec", spec, "--format", "json").stdout);
  const error = result.checks.find(c => c.name === "noErrors");
  assert.equal(error.status, "fail");
  assert.ok(error.seqs.includes(call.seq));
  const workspace = result.checks.find(c => c.name === "noWorkspaceChangesMatching");
  assert.equal(workspace.status, "insufficient_evidence");
  assert.ok(workspace.nextStep);
  const md = cli(0, "show", reader.dir, "--md").stdout;
  assert.match(md, /exit 1.*inferred/i);
  assert.match(md, /read_file.*incomplete/i);
  assert.match(cli(5, "check", reader.dir).stdout, /insufficient_evidence/i);
});

test("Claude and Codex distinguish explicit tool errors, structured exits and ordinary output", (t) => {
  const reader = importLog(temp(t), [
    claudeCall("a"), claudeResult("a", { is_error: true, content: "denied" }),
    claudeCall("b"), claudeResult("b", { content: "Exit code 3\nfailure" }),
    claudeCall("c"), claudeResult("c", { content: "log mentions exit code 4" }),
  ]);
  const calls = reader.readEvents().filter(e => e.kind === "mcp.tool_call");
  assert.equal(calls[0].isError, true);
  assert.equal(calls[1].processExitCode, 3);
  assert.equal(calls[2].processExitCode, undefined);
  const r = evaluateAssertions(reader, { noErrors: true });
  assert.deepEqual(r.checks[1].seqs, [calls[0].seq, calls[1].seq]);
  const cx = importLog(temp(t), [
    codex("function_call", "c", { name: "shell" }),
    codex("function_call_output", "c", { output: { exit_code: 2, output: "failure" } }),
    codex("function_call", "d", { name: "read_file" }),
    codex("function_call_output", "d", { output: "Process exited with code 3" }),
  ]);
  const [a,b] = cx.readEvents().filter(e => e.kind === "mcp.tool_call");
  assert.equal(a.exitCodeSource, "structured");
  assert.equal(a.processExitCode, 2);
  assert.equal(b.processExitCode, undefined);
});

test("incomplete and malformed transcripts cannot satisfy noErrors", (t) => {
  for (const rows of [
    [claudeCall("unfinished")], [claudeResult("missing", { content: "orphan" })],
    [codex("custom_tool_call", "pending", { name: "shell" })],
    [claudeCall("a"), claudeResult("a", { content: "ok" }), "{truncated"],
    [codex("function_call", "x", { name: "shell" }), codex("function_call_output", "x", {})],
  ]) {
    const res = evaluateAssertions(importLog(temp(t), rows), { noErrors: true });
    assert.equal(res.checks[1].status, "insufficient_evidence");
    assert.equal(res.ok, false);
  }
});

test("workspace checks require complete coverage and still report observed violations", (t) => {
  for (const [truncated, modified, expected] of [[false, false, "pass"], [true, false, "insufficient_evidence"], [true, true, "fail"], [false, true, "fail"]]) {
    const w = new CassetteWriter(temp(t));
    for (const phase of ["start", "end"]) {
      const files = modified && phase === "end" ? { "config/auth.json": { hash: "new" } } : {};
      const { ref } = w.putJson({ files, skipped: { truncated } });
      w.append("workspace.snapshot", { phase, snapshotRef: ref });
    }
    w.finalize();
    const res = evaluateAssertions(new CassetteReader(w.dir), { noWorkspaceChangesMatching: ["^config/"] });
    assert.equal(res.checks[1].status, expected);
  }
  const w = new CassetteWriter(temp(t));
  w.append("mcp.tool_call.request", { tool: "unfinished", rpcId: 12 });
  w.finalize();
  const res = evaluateAssertions(new CassetteReader(w.dir), { noErrors: true });
  assert.equal(res.checks[1].status, "insufficient_evidence");
});

test("report makes signature trust and sharing limits explicit", (t) => {
  const dir = temp(t);
  const run = recording(dir);
  const keys = generateSigningKeypair(join(dir, "keys"));
  const wrong = generateSigningKeypair(join(dir, "wrong"));
  signCassette(new CassetteReader(run), keys.privateKeyPath);
  const html = join(run, "report.html");
  assert.match(cli(0, "open", run).stderr, /review/i);
  assert.match(readFileSync(html, "utf8"), /"verified":null/);
  cli(0, "report", run, "--pubkey", keys.publicKeyPath);
  assert.match(readFileSync(html, "utf8"), /"verified":true/);
  cli(2, "open", run, "--pubkey", wrong.publicKeyPath);
  assert.match(cli(0, "pack", run, "--scrub-bodies", "--out", join(dir,"b.gz")).stderr, /metadata/i);
});

test("scrubbed workspace bundles reopen without snapshot data or local source names", (t) => {
  const dir = temp(t);
  const marker = "private-project-4421";
  const w = new CassetteWriter(join(dir, "run"), {
    label: marker, cwd: marker, command: marker, source: { path: marker }, metadata: { codexSessionId: marker },
  });
  const { ref } = w.putJson({ files: {}, root: marker });
  w.append("workspace.snapshot", { root: marker, phase: "start", snapshotRef: ref });
  w.append("session.start", { sourcePath: marker, snapshotRef: ref, args: [marker] });
  w.append("mcp.tool_call", { tool: "read_file", isError: false }, { payload: { result: { text: marker } } });
  w.append("workspace.snapshot", { root: marker, phase: "end", snapshotRef: ref });
  w.append("session.end", { snapshotRef: ref, exitCode: 0 });
  w.finalize();
  const archive = join(dir, "bundle.bbx.gz");
  const unpacked = join(dir, "unpacked");
  cli(0, "pack", w.dir, "--out", archive, "--scrub-bodies");
  cli(0, "unpack", archive, "--out", unpacked);
  const reader = new CassetteReader(unpacked);
  assert.ok(reader.verify().ok);
  assert.ok(!JSON.stringify([reader.manifest, reader.readEvents()]).includes(marker));
  const { checks } = evaluateAssertions(reader, { noTaint: true, noWorkspaceChangesMatching: ["^config/"] });
  assert.deepEqual(checks.map(c => c.status), ["pass", "insufficient_evidence", "insufficient_evidence"]);
});

test("partial evidence cannot produce a clean taint verdict in automation or reports", (t) => {
  const reader = importLog(temp(t), [claudeCall("pending")]);
  const result = cli(5, "taint", reader.dir, "--fail-on-taint", "--format", "sarif");
  assert.match(result.stdout, /insufficient_evidence/);
  assert.match(cli(0, "show", reader.dir, "--md").stdout, /insufficient.evidence/i);
  const { checks } = evaluateAssertions(reader, { noErrors: true, requiredTools: ["Bash"] });
  assert.ok(checks.slice(1).every(c => c.status === "insufficient_evidence" && c.seqs.length > 0));
});

test("unavailable tool evidence cannot satisfy a policy or noErrors, including empty tool listings", (t) => {
  const w = new CassetteWriter(temp(t));
  w.append("mcp.tools_list", { toolCount: 0 }, { payload: { tools: [] } });
  w.finalize();
  const result = evaluateAssertions(new CassetteReader(w.dir), { policyPath: policy, noErrors: true });
  assert.equal(result.insufficient, 2);
});

test("a failed recorded process counts even when the tools succeeded", (t) => {
  const w = new CassetteWriter(temp(t));
  w.append("mcp.tool_call", { tool: "test", isError: false }, { payload: { result: { ok: true } } });
  w.append("session.end", { exitCode: 7 });
  w.finalize();
  const result = evaluateAssertions(new CassetteReader(w.dir), { noErrors: true });
  assert.equal(result.checks[1].status, "fail");
  assert.match(result.checks[1].detail, /exit 7/);
});

test("legacy transcripts need reimport and explicit CLI commands remain supported", (t) => {
  const dir = temp(t);
  const w = new CassetteWriter(join(dir, "legacy"), { mode: "codex-import" });
  w.append("mcp.tool_call", { tool: "exec_command", isError: false }, { payload: { result: { text: "ok" } } });
  w.append("session.end", { imported: 1 });
  w.finalize();
  const result = evaluateAssertions(new CassetteReader(w.dir), { noErrors: true });
  assert.equal(result.checks[1].status, "insufficient_evidence");
  assert.match(result.checks[1].detail, /re-import/);
  const run = recording(dir);
  const path = join(dir, "policy.mjs");
  writeFileSync(path, 'console.log(JSON.stringify({ effect: "deny", rule: "test-rule" }))');
  const command = "node " + JSON.stringify(path);
  assert.match(cli(5, "check", run, "--policy-cmd", command).stdout, /test-rule/);
  const config = json(dir, "untrusted.json", { interventions: [{ type: "swap_policy", policyCmd: command }] });
  cli(1, "open", run, "--intervene", config);
});

test("invalid JSONL arguments cannot silently defeat an argument-based policy", (t) => {
  const reader = importLog(temp(t), [
    codex("function_call", "a", { name: "write_file", arguments: "{truncated" }),
    codex("function_call_output", "a", { output: "ok" }),
  ]);
  const result = evaluateAssertions(reader, { policyPath: policy });
  assert.equal(result.checks[1].status, "insufficient_evidence");
});
