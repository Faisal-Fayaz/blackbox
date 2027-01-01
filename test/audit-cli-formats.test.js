import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { evaluateAssertions } from "../src/assert-shrink.js";
import { CassetteReader, CassetteWriter } from "../src/cassette.js";
import { parseArgs } from "../src/cli.js";
import { runDemo } from "../src/demo.js";
import { exportAtif, findLatestLocalSession, importSessionFile, sessionPreview } from "../src/formats.js";
import { diffCassettes, runCounterfactualReplay } from "../src/replay-engine.js";
import { formatDiffMarkdown, formatIncidentMarkdown, formatReplayMarkdown, renderHtmlReport } from "../src/report.js";

const BIN = resolve("bin/blackbox.js");
const COMPAT = resolve("fixtures/compat/v0.6.1/cassette");
const CASE_DIR = resolve("fixtures/cases/retry-auth-guard");
const RUNNER = join(CASE_DIR, "runners", "retry-server.mjs");

function makeTmp(t, prefix = "bbx-trackc-") {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function cli(args, cwd) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf8",
    cwd,
    env: { ...process.env, HOME: cwd, USERPROFILE: cwd },
  });
}

function makeTampered(dir) {
  const dest = join(dir, "tampered");
  cpSync(COMPAT, dest, { recursive: true });
  const tape = readFileSync(join(dest, "tape.jsonl"), "utf8");
  writeFileSync(join(dest, "tape.jsonl"), tape.replace("Fix retry backoff", "Tampered"));
  return dest;
}

test("parseArgs handles boolean =true/=false, rejects non-boolean, and stops swallowing positionals", () => {
  const p1 = parseArgs(["regress", "case", "--live=false", "--", "node", "r.mjs"]);
  assert.equal(p1.flags.live, false);
  const p2 = parseArgs(["pack", "run", "--public=true", "--scrub-bodies=false", "--out", "x.bbx.gz"]);
  assert.equal(p2.flags.public, true);
  assert.equal(p2.flags["scrub-bodies"], false);
  assert.throws(() => parseArgs(["regress", "case", "--live=maybe"]), /boolean/i);

  for (const [cmd, flag, target] of [
    ["restore", "--before", "cassette"],
    ["shrink", "--error", "cassette"],
    ["shrink", "--taint", "cassette"],
    ["wrap-config", "--in-place", "mcp.json"],
    ["wrap-config", "--unwrap", "mcp.json"],
    ["watch", "--from-start", "cassette"],
    ["record-hook", "--append", "extra"],
  ]) {
    const parsed = parseArgs([cmd, flag, target]);
    assert.equal(parsed.flags[flag.slice(2)], true, `${cmd} ${flag}`);
    assert.deepEqual(parsed.args, [target], `${cmd} ${flag} should keep positional`);
  }
});

test("CLI --live=false stays offline, --public=false/--scrub-bodies=false stay off, and missing values fail", (t) => {
  const tmp = makeTmp(t);
  const regOff = cli(["regress", CASE_DIR, "--live=false", "--format", "json", "--", process.execPath, RUNNER, "--impl", "fixed"], tmp);
  assert.equal(regOff.status, 0, regOff.stderr);
  assert.equal(JSON.parse(regOff.stdout).offline, true);

  const pubOut = join(tmp, "normal.bbx.gz");
  const packOff = cli(["pack", COMPAT, "--public=false", "--scrub-bodies=false", "--out", pubOut], tmp);
  assert.equal(packOff.status, 0, packOff.stderr);
  assert.doesNotMatch(packOff.stdout, /public|scrubbed/i);

  const missingArgs = [
    ["regress", CASE_DIR, "--sarif-out", "--", process.execPath, RUNNER, "--impl", "fixed"],
    ["regress", CASE_DIR, "--md-out", "--", process.execPath, RUNNER, "--impl", "fixed"],
    ["regress", CASE_DIR, "--out-cassette", "--", process.execPath, RUNNER, "--impl", "fixed"],
    ["import", "--toolwall"],
    ["pack", COMPAT, "--public", "--allow-tool", "--out", join(tmp, "bad.bbx.gz")],
    ["share", COMPAT, "--allow-tool=", "--preview"],
  ];
  for (const args of missingArgs) {
    const res = cli(args, tmp);
    assert.equal(res.status, 1, args.join(" ") + ": " + res.stdout + res.stderr);
    assert.match(res.stderr, /requires a value/i, args.join(" "));
  }
});

test("tampered cassettes consistently exit 2 across export-*, share, pack, shrink, and restore", (t) => {
  const tmp = makeTmp(t);
  const tampered = makeTampered(tmp);
  const cases = [
    ["export-tooldrift", tampered],
    ["export-toolwall", tampered],
    ["share", tampered, "--preview"],
    ["pack", tampered, "--out", join(tmp, "a.bbx.gz")],
    ["pack", tampered, "--public", "--out", join(tmp, "b.bbx.gz")],
    ["shrink", tampered, "--error"],
    ["restore", tampered, "--out", join(tmp, "restored")],
  ];
  for (const args of cases) {
    const res = cli(args, tmp);
    assert.equal(res.status, 2, `${args.join(" ")} expected exit 2, got ${res.status}: ${res.stderr}`);
  }
});

test("restore rejects invalid --seq and commands reject unsupported --format", (t) => {
  const tmp = makeTmp(t);
  for (const badSeq of ["abc", "-1", "1.5", ""]) {
    const res = cli(["restore", COMPAT, "--seq", badSeq, "--out", join(tmp, "r")], tmp);
    assert.equal(res.status, 1, `--seq ${JSON.stringify(badSeq)}`);
    assert.match(res.stderr, /--seq/i);
  }
  const badFormats = [
    ["show", COMPAT, "--format", "bogus"],
    ["inspect", COMPAT, "--format", "bogus"],
    ["diff", COMPAT, COMPAT, "--format", "bogus"],
    ["shrink", COMPAT, "--error", "--format", "bogus"],
    ["share", COMPAT, "--preview", "--format", "bogus"],
    ["bench", COMPAT, "--format", "bogus"],
    ["scorecard", "--format", "bogus"],
    ["eval-suite", "--format", "bogus"],
    ["doctor", "--format", "bogus"],
  ];
  for (const args of badFormats) {
    const res = cli(args, tmp);
    assert.equal(res.status, 1, args.join(" "));
    assert.match(res.stderr, /unsupported .* format/i, args.join(" "));
  }
});

test("generate-check supports --tool and HELP_ALL lists previously omitted flags", (t) => {
  const tmp = makeTmp(t);
  const res = cli(["generate-check", COMPAT, "--seq", "4", "--rule", "tool", "--tool", "write_file"], tmp);
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stdout, /forbiddenTools/);

  const help = cli(["help", "all"], tmp);
  assert.equal(help.status, 0);
  for (const snippet of [
    "--toolwall <log.jsonl>",
    "--min-severity medium|high|critical",
    "--tool <t>",
    "--fail-on-divergence",
    "--align auto|position",
    "--html [--pubkey <file>]",
  ]) {
    assert.ok(help.stdout.includes(snippet), `HELP_ALL missing ${snippet}`);
  }
});

test("Codex exec_command_end exit code survives exit_code:null and turn_aborted resets prompt dedup", (t) => {
  const tmp = makeTmp(t);
  const file = join(tmp, "codex.jsonl");
  writeFileSync(file, [
    { type: "session_meta", payload: { id: "s1", cwd: "/proj" } },
    { type: "response_item", payload: { type: "message", role: "user", content: [{ type: "input_text", text: "fix bug" }] } },
    { type: "response_item", payload: { type: "function_call", name: "shell", call_id: "c1", arguments: '{"cmd":"false"}' } },
    { type: "event_msg", payload: { type: "exec_command_end", call_id: "c1", exit_code: 2 } },
    { type: "response_item", payload: { type: "function_call_output", call_id: "c1", output: "some text", exit_code: null } },
    { type: "event_msg", payload: { type: "turn_aborted" } },
    { type: "response_item", payload: { type: "message", role: "user", content: [{ type: "input_text", text: "fix bug" }] } },
  ].map((r) => JSON.stringify(r)).join("\n"));
  const reader = new CassetteReader(importSessionFile({ filePath: file, outDir: join(tmp, "out") }).dir);
  const check = evaluateAssertions(reader, { noErrors: true });
  assert.equal(check.ok, false);
  assert.equal(check.checks.find((c) => c.name === "noErrors").status, "fail");
  assert.equal(reader.readEvents().filter((e) => e.kind === "user.message").length, 2);
});

test("ATIF import/export preserves user messages, cross-step observations, incomplete calls, and no duplicate llm.call", (t) => {
  const tmp = makeTmp(t);
  const atifPath = join(tmp, "atif.json");
  writeFileSync(atifPath, JSON.stringify({
    schema_version: "ATIF-v1.5",
    steps: [
      { step_id: 1, source: "user", message: "Inspect repo" },
      { step_id: 2, source: "agent", message: "Calling tool", tool_calls: [{ tool_call_id: "c1", function_name: "read", arguments: { path: "a" } }] },
      { step_id: 3, source: "tool", observation: { results: [{ source_call_id: "c1", content: "ok" }] } },
    ],
  }));
  const imported = importSessionFile({ filePath: atifPath, outDir: join(tmp, "atif-run") });
  const r1 = new CassetteReader(imported.dir);
  const events1 = r1.readEvents();
  assert.equal(events1.filter((e) => e.kind === "user.message").length, 1);
  assert.equal(events1.filter((e) => e.kind === "llm.call").length, 1);
  assert.equal(events1.at(-1).tracksIncompleteCalls, false);
  assert.equal(events1.find((e) => e.kind === "mcp.tool_call").incomplete, undefined);

  const exported = exportAtif(r1);
  const roundPath = join(tmp, "atif-round.json");
  writeFileSync(roundPath, JSON.stringify(exported));
  const r2 = new CassetteReader(importSessionFile({ filePath: roundPath, outDir: join(tmp, "atif-run2") }).dir);
  assert.equal(r2.readEvents().filter((e) => e.kind === "llm.call").length, 1);
  assert.equal(r2.readEvents().filter((e) => e.kind === "mcp.tool_call").length, 1);

  const incPath = join(tmp, "inc.jsonl");
  writeFileSync(incPath, [
    { type: "session_meta", payload: { id: "inc", cwd: "/proj" } },
    { type: "response_item", payload: { type: "function_call", name: "write_file", call_id: "c9", arguments: '{"path":"a"}' } },
  ].map((r) => JSON.stringify(r)).join("\n"));
  const incReader = new CassetteReader(importSessionFile({ filePath: incPath, outDir: join(tmp, "inc-run") }).dir);
  const incAtif = exportAtif(incReader);
  assert.equal(incAtif.steps.length, 1);
  assert.deepEqual(incAtif.steps[0].observation.results, []);
});

test("sessionPreview handles >128KB first line and findLatestLocalSession avoids unrelated single-project cwd fallback", (t) => {
  const tmp = makeTmp(t);
  const huge = join(tmp, "huge.jsonl");
  writeFileSync(huge, JSON.stringify({ type: "user", cwd: "/proj", message: { role: "user", content: "x".repeat(150_000) } }) + "\n");
  const prev = sessionPreview(huge);
  assert.equal(prev.format, "claude-code");
  assert.equal(prev.project, resolve("/proj"));

  const home = join(tmp, "home");
  const otherDir = join(home, ".claude", "projects", "other");
  const unrelated = join(tmp, "unrelated");
  mkdirSync(otherDir, { recursive: true });
  mkdirSync(unrelated, { recursive: true });
  writeFileSync(join(otherDir, "s.jsonl"), JSON.stringify({ type: "user", cwd: "/other/repo", message: { role: "user", content: "hi" } }) + "\n");
  assert.throws(
    () => findLatestLocalSession("claude-code", { homeDir: home, cwd: unrelated }),
    /No matching transcripts.*--project/i,
  );
});

test("Markdown tables escape pipes and newlines; HTML report uses skip link, aria-current, and policy denial label", (t) => {
  const tmp = makeTmp(t);
  const w = new CassetteWriter(join(tmp, "md"), { runId: "md-test" });
  w.append("mcp.tool_call", { tool: "t|evil\n# heading", policyEffect: "deny", policyRule: "r1" }, { payload: { arguments: {}, result: "denied" } });
  w.finalize();
  const r = new CassetteReader(join(tmp, "md"));

  const incMd = formatIncidentMarkdown(r);
  assert.match(incMd, /t\\\|evil # heading/);
  const diffMd = formatDiffMarkdown(diffCassettes(r, new CassetteReader(COMPAT)));
  assert.match(diffMd, /t\\\|evil # heading/);
  const repMd = formatReplayMarkdown(runCounterfactualReplay(r, null));
  assert.match(repMd, /t\\\|evil # heading/);

  const html = renderHtmlReport(r);
  assert.match(html, /class="skip-link" href="#main"/);
  assert.match(html, /aria-current="true"/);
  assert.doesNotMatch(html, /aria-pressed="/);
  assert.match(html, /Recorded policy denial/);
});

test("demo writes report.html with 0600 permissions on POSIX", async (t) => {
  const demo = await runDemo();
  t.after(() => rmSync(demo.root, { recursive: true, force: true }));
  assert.ok(existsSync(demo.report));
  if (process.platform !== "win32") {
    assert.equal(statSync(demo.report).mode & 0o777, 0o600);
  }
});
