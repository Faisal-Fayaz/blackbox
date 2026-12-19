import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { CassetteWriter } from "../src/cassette.js";
import { classifyJsonFile, resolveRunRef } from "../src/resolve-run.js";

const BIN = resolve("bin/blackbox.js");

function runCli(args, cwd) {
  try {
    return {
      status: 0,
      stdout: execFileSync(process.execPath, [BIN, ...args], {
        cwd,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      }),
    };
  } catch (err) {
    return { status: err.status ?? 1, stdout: err.stdout ?? "", stderr: err.stderr ?? "" };
  }
}

test("simplified CLI: ls, show, check, replay, open, help, and smart run refs", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-ux-"));
  try {
    const runsRoot = join(tmp, ".blackbox", "runs");
    const olderDir = join(runsRoot, "old_run_alpha");
    const newerDir = join(runsRoot, "new_run_beta");

    const w1 = new CassetteWriter(olderDir, { runId: "old_run_alpha", mode: "mcp" });
    w1.append("session.start", { transport: "mcp-stdio" });
    w1.append("mcp.tool_call", { tool: "read_file", isError: false }, { payload: { arguments: { path: "README.md" }, result: { text: "ok" } } });
    w1.append("session.end", { exitCode: 0 });
    w1.finalize();

    // Ensure newer startedAt timestamp
    const w2 = new CassetteWriter(newerDir, { runId: "new_run_beta", mode: "mcp" });
    w2.manifest.startedAt = "2099-01-01T00:00:00.000Z";
    w2.append("session.start", { transport: "mcp-stdio" });
    w2.append("mcp.tool_call", { tool: "write_file", annotations: { destructiveHint: true } }, { payload: { arguments: { path: "config/auth.json", content: "{}" }, result: { text: "ok" } } });
    w2.append("session.end", { exitCode: 0 });
    w2.finalize();

    // Smart ref resolution: default/last, numeric index, prefix, exact path
    assert.equal(resolveRunRef(undefined, runsRoot), newerDir);
    assert.equal(resolveRunRef("last", runsRoot), newerDir);
    assert.equal(resolveRunRef("1", runsRoot), newerDir);
    assert.equal(resolveRunRef("2", runsRoot), olderDir);
    assert.equal(resolveRunRef("alpha", runsRoot), olderDir);
    assert.equal(resolveRunRef(olderDir, runsRoot), olderDir);

    // Short help vs help all
    const hShort = runCli(["--help"], tmp);
    assert.equal(hShort.status, 0);
    assert.match(hShort.stdout, /Everyday commands:/);
    assert.ok(hShort.stdout.split("\n").length < 22);
    const hAll = runCli(["help", "all"], tmp);
    assert.match(hAll.stdout, /Advanced commands:/);

    // ls / show / check / replay / open with zero long flags
    const ls = runCli(["ls"], tmp);
    assert.equal(ls.status, 0);
    assert.match(ls.stdout, /1\s+new_run_beta.*\(last\)/);
    assert.match(ls.stdout, /2\s+old_run_alpha/);

    const show = runCli(["show"], tmp);
    assert.equal(show.status, 0);
    assert.match(show.stdout, /Integrity: VERIFIED/);
    assert.match(show.stdout, /Taint:\s+CLEAN/);

    const policyPath = resolve("fixtures/demo-policy.json");
    assert.equal(classifyJsonFile(policyPath).kind, "policy");
    assert.equal(classifyJsonFile(resolve("fixtures/demo-intervention.json")).kind, "recipe");

    const checkClean = runCli(["check", "2", policyPath], tmp);
    assert.equal(checkClean.status, 0);
    assert.match(checkClean.stdout, /PASS/);

    const checkBlocked = runCli(["check", "last", policyPath], tmp);
    assert.equal(checkBlocked.status, 5);
    assert.match(checkBlocked.stdout, /FAIL/);

    const replayPos = runCli(["replay", "last", policyPath], tmp);
    assert.equal(replayPos.status, 0);
    assert.match(replayPos.stdout, /DIVERGED/);

    const openOut = runCli(["open", "last"], tmp);
    assert.equal(openOut.status, 0);
    assert.ok(readFileSync(openOut.stdout.trim(), "utf8").includes("BLACKBOX // FLIGHT RECORDER"));

    const setup = runCli(["setup"], tmp);
    assert.equal(setup.status, 0);
    assert.match(setup.stdout, /blackbox doctor — OK/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
