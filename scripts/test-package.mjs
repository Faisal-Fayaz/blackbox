// Run the quickstart against an actual tarball with a fresh home, cache and project.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, join, resolve } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "blackbox-package-"));
const project = join(dir, "empty");
const npm = process.env.npm_execpath;
const bin = process.platform === "win32"
  ? join(project, "node_modules", "blackbox-agent", "bin", "blackbox.js")
  : join(project, "node_modules", ".bin", "blackbox");
const spec = resolve("fixtures/demo-assertions.json");
const env = {
  HOME: dir, USERPROFILE: dir, TMPDIR: dir, TEMP: dir, TMP: dir,
  npm_config_cache: join(dir, "cache"), npm_config_offline: "true",
  PATH: [dir, dirname(process.execPath), process.env.PATH].join(delimiter),
};

function execute(expected, ...args) {
  const child = spawnSync(process.execPath, args, { cwd: project, env, encoding: "utf8", timeout: 30000 });
  if (child.error) throw child.error;
  assert.equal(child.status, expected, args.join(" ") + "\n" + child.stdout + child.stderr);
  return child.stdout;
}

function parseQuotedArgs(line) {
  const args = [];
  const re = /'((?:[^']|'\\'')*)'|(\S+)/g;
  let match;
  while ((match = re.exec(line.trim()))) {
    args.push(match[1] !== undefined ? match[1].replaceAll("'\\''", "'") : match[2]);
  }
  return args;
}

const reports = new Set();
function checkDemo(output) {
  assert.match(output, /#8.*write_file.*strict.*permissive/);
  const command = output.split("\n").find(line => line.startsWith("  node "));
  assert.ok(command, "demo must print a command that also works after npx exits");
  const tokens = parseQuotedArgs(command);
  assert.equal(tokens[0], "node");
  const check = spawnSync(process.execPath, tokens.slice(1), { cwd: project, env, encoding: "utf8" });
  assert.equal(check.status, 5, check.stderr);
  assert.match(check.stdout, /write_file#8 .*deny-config-write/);
  const report = output.match(/^Report\s+(.+\.html)$/m)[1];
  assert.ok(!reports.has(report));
  reports.add(report);
  assert.match(readFileSync(report, "utf8"), /Synthetic demo/);
  assert.ok(!existsSync(join(project, ".blackbox")));
  return dirname(report);
}

try {
  assert.ok(npm, "Use npm run test:package");
  mkdirSync(project);
  const npx = join(dirname(npm), "npx-cli.js");
  const archive = execute(0, npm, "pack", resolve("."), "--silent", "--ignore-scripts",
    "--pack-destination", dir).trim();
  assert.equal(basename(archive), archive);
  const tarball = join(dir, archive);
  // Exercise --launch without opening a real browser on POSIX developer machines.
  const canStubLauncher = process.platform !== "win32";
  if (canStubLauncher) {
    const launcher = process.platform === "darwin" ? "open" : "xdg-open";
    writeFileSync(join(dir, launcher), '#!/bin/sh\nprintf "%s" "$1" > "$HOME/launched"\n', { mode: 0o700 });
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    const demoArgs = canStubLauncher ? ["blackbox", "demo", "--launch"] : ["blackbox", "demo"];
    const output = execute(0, npx, "--yes", "--package=" + tarball, "--", ...demoArgs);
    const root = checkDemo(output);
    if (canStubLauncher) assert.equal(readFileSync(join(dir, "launched"), "utf8"), join(root, "report.html"));
    assert.deepEqual(readdirSync(project), []);
  }
  writeFileSync(join(project, "package.json"), '{"private":true}\n');
  execute(0, npm, "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", tarball);
  const sample = checkDemo(execute(0, bin, "demo"));
  const run = join(sample, "cassette");
  const policy = join(sample, "policy.json");
  execute(0, bin, "check", run, "--spec", spec);
  const denied = execute(5, bin, "check", run, "--policy", policy, "--spec", spec);
  assert.match(denied, /write_file#8 .*deny-config-write/);
  const sarif = JSON.parse(execute(5, bin, "check", run, "--spec", spec, "--policy", policy, "--format", "sarif"));
  assert.deepEqual(sarif.runs[0].results.map(r => r.ruleId), ["blackbox/check/policy"]);
  execute(1, bin, "check", run, "--spec", spec, "--policy", "missing.json");
  execute(0, bin, "pack", run, "--scrub-bodies", "--out", "structural.bbx.gz");
  execute(0, bin, "unpack", "structural.bbx.gz", "--out", "structural");
  execute(0, bin, "verify", "structural");
  execute(5, bin, "check", "structural");
  const scorecard = JSON.parse(execute(0, bin, "scorecard", "--format", "json"));
  assert.equal(scorecard.ok, true);
  const evalSuite = JSON.parse(execute(0, bin, "eval-suite", "--format", "json"));
  assert.equal(evalSuite.ok, true);
  assert.equal(evalSuite.passed, evalSuite.total);
  assert.ok(evalSuite.total >= 26);
  const gen = JSON.parse(execute(0, bin, "generate-check", run, "--seq", "8", "--require-tool", "run_check", "--out", "guard.json", "--format", "json"));
  assert.equal(gen.ok, true);
  assert.equal(gen.status, "verified_repro");
  assert.ok(existsSync(join(project, "guard.json")));
  const shrunk = JSON.parse(execute(0, bin, "shrink", run, "--spec", "guard.json", "--out", "shrunk", "--format", "json"));
  assert.equal(shrunk.roundTripVerified, true);
  execute(0, bin, "verify", "shrunk");
  execute(5, bin, "check", "shrunk", "--spec", "guard.json");
  const preview = JSON.parse(execute(0, bin, "share", run, "--preview", "--format", "json"));
  assert.equal(preview.viewOnly, true);
  const shared = JSON.parse(execute(0, bin, "share", run, "--out", "public-export", "--format", "json"));
  assert.equal(shared.viewOnly, true);
  for (const name of ["bundle.bbx.gz", "report.html", "summary.md", "report.sarif"]) {
    assert.ok(existsSync(join(project, "public-export", name)), `missing shared artifact ${name}`);
  }
  const caseDir = join(project, "node_modules", "blackbox-agent", "fixtures", "cases", "retry-auth-guard");
  const runnerScript = join(caseDir, "runners", "retry-server.mjs");
  const regFixed = JSON.parse(execute(0, bin, "regress", caseDir, "--format", "json", "--", process.execPath, runnerScript, "--impl", "fixed"));
  assert.equal(regFixed.ok, true);
  assert.equal(regFixed.executedFresh, true);
  const regBroken = JSON.parse(execute(5, bin, "regress", caseDir, "--format", "json", "--", process.execPath, runnerScript, "--impl", "broken"));
  assert.equal(regBroken.ok, false);
  assert.equal(regBroken.executedFresh, true);
  for (const agent of ["codex", "claude-code"]) {
    const path = join(dir, agent === "codex" ? ".codex/sessions" : ".claude/projects/example");
    mkdirSync(path, { recursive: true });
    const fixture = readFileSync("fixtures/transcripts/v1/" + agent + ".jsonl", "utf8");
    writeFileSync(join(path, "sample.jsonl"), fixture.replace(/\/examples\/(retry|checkout)/, () => JSON.stringify(project).slice(1, -1)));
    const html = execute(0, bin, "open", "--latest", agent, "--redact-pii").trim();
    assert.match(readFileSync(html, "utf8"), /No workspace snapshots/);
    execute(0, bin, "verify", dirname(html));
  }
  console.log(archive + " passed two offline npx runs, installation, CLI, SARIF, bundle, scorecard, eval-suite, generate-check, shrink, share, regress and transcript checks.");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
