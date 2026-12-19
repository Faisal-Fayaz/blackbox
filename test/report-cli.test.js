import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { CassetteWriter } from "../src/cassette.js";

const BIN = resolve("bin/blackbox.js");

function runCli(args) {
  try {
    const stdout = execFileSync(process.execPath, [BIN, ...args], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    return {
      status: err.status ?? 1,
      stdout: err.stdout ?? "",
      stderr: err.stderr ?? "",
    };
  }
}

test("CLI verify, replay exit codes, and self-contained HTML report escaping", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-cli-"));
  try {
    const casDir = join(tmp, "cas");
    const writer = new CassetteWriter(casDir, { runId: "cli-test", mode: "mcp" });
    writer.append("session.start", { transport: "mcp-stdio" });
    writer.append(
      "mcp.tool_call",
      { tool: "write_file", isError: false, annotations: { destructiveHint: true } },
      { payload: { arguments: { path: "config/a.json", content: "</script><script>alert(1)</script>" } } },
    );
    writer.append("session.end", { exitCode: 0 });
    writer.finalize();

    const vOk = runCli(["verify", casDir]);
    assert.equal(vOk.status, 0);
    assert.match(vOk.stdout, /^OK /);

    const policyPath = resolve("fixtures/demo-policy.json");
    const rDiv = runCli([
      "replay",
      "--cassette",
      casDir,
      "--policy",
      policyPath,
      "--format",
      "markdown",
      "--fail-on-divergence",
    ]);
    assert.equal(rDiv.status, 3);
    assert.match(rDiv.stdout, /\*\*DIVERGED\*\*/);

    const reportPath = join(tmp, "report.html");
    const rep = runCli(["report", casDir, "--policy", policyPath, "--out", reportPath]);
    assert.equal(rep.status, 0);
    const html = readFileSync(reportPath, "utf8");
    assert.ok(!html.includes("https://"));
    assert.ok(!html.includes("http://"));
    assert.ok(!html.includes("</script><script>alert(1)"));
    assert.ok(html.includes("\\u003c/script>"));

    // Tamper and verify exit code 2
    const tapePath = join(casDir, "tape.jsonl");
    writeFileSync(tapePath, readFileSync(tapePath, "utf8").replace("config/a.json", "config/b.json"));
    assert.equal(runCli(["verify", casDir]).status, 2);
    assert.equal(runCli(["replay", "--cassette", casDir, "--policy", policyPath]).status, 2);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
