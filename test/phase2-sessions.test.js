import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { CassetteReader, CassetteWriter } from "../src/cassette.js";

const bin = resolve("bin/blackbox.js");
function setup(t) {
  const home = mkdtempSync(join(tmpdir(), "bbx-select-"));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const cwd = join(home, "retry service");
  mkdirSync(cwd);
  const root = join(cwd, ".blackbox", "runs");
  function cli(code, ...args) {
    const result = spawnSync(process.execPath, [bin, ...args], {
      env: { HOME: home, USERPROFILE: home, PATH: "" }, cwd, encoding: "utf8",
    });
    assert.equal(result.status, code, args.join(" ") + "\n" + result.stdout + result.stderr);
    return result;
  }
  function session(agent, project, time, file) {
    const base = agent === "codex" ? ".codex/sessions/2026/01/03" : ".claude/projects/encoded";
    const path = join(home, base, file + ".jsonl");
    mkdirSync(dirname(path), { recursive: true });
    const body = readFileSync(resolve("fixtures/transcripts/v1", agent + ".jsonl"), "utf8");
    writeFileSync(path, body.replace(/\/examples\/(retry|checkout)/, JSON.stringify(project).slice(1, -1)));
    utimesSync(path, time, time);
    return path;
  }
  return { home, root, cwd, cli, session };
}

for (const agent of ["codex", "claude-code"]) {
  test("open --latest " + agent + " previews locally and opens the exact import in the current project", t => {
    const { cwd, root, cli, session } = setup(t);
    const path = session(agent, cwd, 500, "chosen");
    session(agent, cwd + "-copy", 1000, "newer");
    const preview = cli(0, "open", "--latest", agent, "--preview");
    assert.match(preview.stdout, /retry service.*1970|1970.*retry service/);
    assert.match(preview.stdout, /chosen\.jsonl/);
    assert.match(preview.stdout, /no workspace snapshots/i);
    assert.doesNotMatch(preview.stdout, /Bearer|dev@example|newer\.jsonl/);
    assert.ok(!existsSync(root));
    const future = new CassetteWriter(join(root, "future"));
    future.manifest.startedAt = "2099-01-01T00:00:00Z";
    future.finalize();
    const result = cli(0, "open", "--latest", agent, "--redact-pii");
    assert.match(result.stderr, /unmatched requests.*skipped.*malformed.*unsupported/);
    const html = result.stdout.trim();
    const reader = new CassetteReader(dirname(html));
    assert.equal(reader.manifest.source.path, path);
    assert.equal(reader.verify().ok, true);
    assert.ok(!existsSync(join(future.dir, "report.html")));
    assert.doesNotMatch(readFileSync(html, "utf8"), /dev@example.org|synthetic0123456789/);
    assert.equal(readdirSync(root).length, 2);
  });
}

test("conflicting projects and ties require selection before writing any cassette", t => {
  const { home, root, session, cli } = setup(t);
  const a = join(home, "alpha");
  const b = join(home, "beta");
  const file = session("codex", a, 10, "a");
  session("codex", b, 11, "b");
  for (const cmd of ["open", "import"]) {
    const problem = cli(1, cmd, "--latest", "codex");
    assert.match(problem.stderr, /ambiguous/i);
    assert.match(problem.stderr, /alpha/);
    assert.match(problem.stderr, /beta/);
    assert.match(problem.stderr, /--project/);
    assert.ok(!existsSync(root));
  }
  const result = cli(0, "open", "--latest", "codex", "--project", a);
  assert.equal(new CassetteReader(dirname(result.stdout.trim())).manifest.source.path, file);
  session("codex", a, 10, "a2");
  assert.match(cli(1, "open", "--latest", "codex", "--project", a).stderr, /ambiguous/i);
  const exact = cli(0, "open", file);
  assert.equal(new CassetteReader(dirname(exact.stdout.trim())).manifest.source.path, file);
  const out = join(home, "old-workflow");
  assert.match(cli(0, "import", file, "--out", out).stdout, /1 malformed/);
  assert.equal(cli(0, "open", out).stdout.trim(), join(out, "report.html"));
  cli(1, "import", file, "--out", out);
  assert.equal(new CassetteReader(out).verify().ok, true);
});

test("no session suggests the demo, and invalid selectors never fall back to the last recording", t => {
  const { cwd, root, session, cli } = setup(t);
  assert.match(cli(1, "open", "--latest", "codex").stderr, /blackbox demo/);
  assert.match(cli(1, "open").stderr, /blackbox demo/);
  const file = session("codex", cwd, 300, "a");
  for (const args of [
    ["open", "last", "--latest", "codex"], ["import", file, "--latest", "codex"],
    ["open", "--cassette", "last", "--latest", "codex"], ["open", "--project", cwd],
    ["open", "--latest", "unknown"], ["open", "--latest="], ["open", "--latest", "codex", "--project"],
    ["open", "--latest", "codex", "--preview", "--launch"], ["open", file, "--out", file],
    ["import", "--latest", "codex", "--format", "claude-code"],
  ]) cli(1, ...args);
  assert.ok(!existsSync(root));
});
